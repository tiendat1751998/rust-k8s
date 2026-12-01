//! Minimal pure-Rust YAML 1.2 subset and JSON parser for Kubernetes manifests and kubeconfigs.

use common::ErrorCode;
use serde_json::{Map, Number, Value};

use crate::error::AppError;

pub const MAX_MANIFEST_BYTES: usize = 256 * 1024;
pub const MAX_YAML_MULTI_DOCS: usize = 16;
const MAX_YAML_DEPTH: usize = 32;

#[derive(Debug, Clone)]
struct Line<'a> {
    indent: usize,
    text: &'a str,
}

fn bad_yaml(msg: impl Into<String>) -> AppError {
    AppError::new(ErrorCode::InvalidInput, msg)
}

/// Parses either JSON or a Kubernetes YAML document (`<= 256 KiB`, single document) into [`Value`].
pub fn parse_yaml_or_json(raw: &str) -> Result<Value, AppError> {
    if raw.len() > MAX_MANIFEST_BYTES {
        return Err(bad_yaml("manifest exceeds maximum 256 KiB limit"));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(bad_yaml("manifest or kubeconfig must not be empty"));
    }
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return serde_json::from_str(trimmed)
            .map_err(|err| bad_yaml(format!("invalid JSON manifest: {err}")));
    }

    let lines = preprocess_lines(raw)?;
    if lines.is_empty() {
        return Err(bad_yaml("YAML document contains no entries"));
    }
    let (val, next_idx) = parse_block(&lines, 0, lines[0].indent, 0)?;
    if next_idx < lines.len() {
        return Err(bad_yaml(format!(
            "unexpected trailing YAML content near '{}'",
            lines[next_idx].text
        )));
    }
    Ok(val)
}

/// Parses 1..=`max_docs` YAML (`---`-separated) or JSON documents (`<= 256 KiB` total), skipping empty/comment blocks cleanly.
pub fn parse_yaml_documents_bounded(raw: &str, max_docs: usize) -> Result<Vec<Value>, AppError> {
    if max_docs == 0 {
        return Err(bad_yaml("max_docs must be at least 1"));
    }
    if raw.len() > MAX_MANIFEST_BYTES {
        return Err(bad_yaml("manifest exceeds maximum 256 KiB limit"));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(bad_yaml("manifest must not be empty"));
    }
    if trimmed.starts_with('{') {
        let single: Value = serde_json::from_str(trimmed)
            .map_err(|err| bad_yaml(format!("invalid JSON manifest: {err}")))?;
        return Ok(vec![single]);
    }
    if trimmed.starts_with('[') {
        let arr: Vec<Value> = serde_json::from_str(trimmed)
            .map_err(|err| bad_yaml(format!("invalid JSON manifest array: {err}")))?;
        if arr.is_empty() || arr.len() > max_docs {
            return Err(bad_yaml(format!(
                "JSON manifest array must contain 1..={max_docs} documents"
            )));
        }
        return Ok(arr);
    }

    let doc_blocks = split_yaml_document_blocks(raw, max_docs)?;
    if doc_blocks.is_empty() {
        return Err(bad_yaml("YAML stream contains no documents"));
    }
    let mut parsed_docs = Vec::with_capacity(doc_blocks.len());
    for block in doc_blocks {
        let (val, next_idx) = parse_block(&block, 0, block[0].indent, 0)?;
        if next_idx < block.len() {
            return Err(bad_yaml(format!(
                "unexpected trailing YAML content near '{}'",
                block[next_idx].text
            )));
        }
        parsed_docs.push(val);
    }
    Ok(parsed_docs)
}

fn split_yaml_document_blocks<'a>(
    raw: &'a str,
    max_docs: usize,
) -> Result<Vec<Vec<Line<'a>>>, AppError> {
    let mut docs: Vec<Vec<Line<'a>>> = Vec::new();
    let mut current: Vec<Line<'a>> = Vec::new();

    for raw_line in raw.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let leading = line
            .bytes()
            .take_while(|b| *b == b' ' || *b == b'\t')
            .count();
        if line[..leading].contains('\t') {
            return Err(bad_yaml("YAML indentation cannot contain tab characters"));
        }
        let cleaned = strip_yaml_comment(line).trim_end();
        let trimmed = cleaned.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "---" || trimmed.starts_with("--- ") {
            if !current.is_empty() {
                if docs.len() >= max_docs {
                    return Err(bad_yaml(format!(
                        "YAML stream exceeds maximum {max_docs} documents"
                    )));
                }
                docs.push(std::mem::take(&mut current));
            }
            let rest = trimmed.strip_prefix("---").unwrap_or("").trim();
            if !rest.is_empty() {
                current.push(Line {
                    indent: leading,
                    text: rest,
                });
            }
            continue;
        }
        if trimmed == "..." {
            if !current.is_empty() {
                if docs.len() >= max_docs {
                    return Err(bad_yaml(format!(
                        "YAML stream exceeds maximum {max_docs} documents"
                    )));
                }
                docs.push(std::mem::take(&mut current));
            }
            continue;
        }
        current.push(Line {
            indent: leading,
            text: &cleaned[leading..],
        });
    }
    if !current.is_empty() {
        if docs.len() >= max_docs {
            return Err(bad_yaml(format!(
                "YAML stream exceeds maximum {max_docs} documents"
            )));
        }
        docs.push(current);
    }
    Ok(docs)
}

fn preprocess_lines(raw: &str) -> Result<Vec<Line<'_>>, AppError> {
    let mut out = Vec::new();
    let mut started_doc = false;
    let mut saw_doc_end = false;

    for raw_line in raw.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let leading = line
            .bytes()
            .take_while(|b| *b == b' ' || *b == b'\t')
            .count();
        if line[..leading].contains('\t') {
            return Err(bad_yaml("YAML indentation cannot contain tab characters"));
        }
        let cleaned = strip_yaml_comment(line).trim_end();
        let trimmed = cleaned.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "---" || trimmed.starts_with("--- ") {
            if started_doc || !out.is_empty() {
                return Err(bad_yaml(
                    "multi-document YAML streams are not supported; supply one document",
                ));
            }
            started_doc = true;
            let rest = trimmed.strip_prefix("---").unwrap_or("").trim();
            if !rest.is_empty() {
                out.push(Line {
                    indent: leading,
                    text: rest,
                });
            }
            continue;
        }
        if trimmed == "..." {
            saw_doc_end = true;
            continue;
        }
        if saw_doc_end {
            return Err(bad_yaml(
                "multi-document YAML streams are not supported; trailing document found",
            ));
        }
        started_doc = true;
        out.push(Line {
            indent: leading,
            text: &cleaned[leading..],
        });
    }
    Ok(out)
}

fn strip_yaml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            continue;
        }
        match b {
            b'"' => in_double = true,
            b'\'' => in_single = true,
            b'#' if idx == 0 || bytes[idx - 1].is_ascii_whitespace() => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn parse_block(
    lines: &[Line<'_>],
    idx: usize,
    expected_indent: usize,
    depth: usize,
) -> Result<(Value, usize), AppError> {
    if depth >= MAX_YAML_DEPTH {
        return Err(bad_yaml("YAML nesting depth exceeds limit"));
    }
    if idx >= lines.len() {
        return Ok((Value::Null, idx));
    }
    let cur = &lines[idx];
    if is_seq_item(cur.text) {
        parse_sequence(lines, idx, expected_indent, depth + 1)
    } else if split_map_entry(cur.text).is_some() {
        parse_mapping(lines, idx, expected_indent, depth + 1)
    } else {
        let val = parse_inline_value(cur.text, depth + 1)?;
        Ok((val, idx + 1))
    }
}

fn is_seq_item(text: &str) -> bool {
    text == "-" || text.starts_with("- ")
}

fn parse_sequence(
    lines: &[Line<'_>],
    mut idx: usize,
    seq_indent: usize,
    depth: usize,
) -> Result<(Value, usize), AppError> {
    let mut items = Vec::new();
    while idx < lines.len() {
        let line = &lines[idx];
        if line.indent < seq_indent || !is_seq_item(line.text) {
            break;
        }
        if line.indent > seq_indent {
            return Err(bad_yaml("unexpected YAML sequence indentation"));
        }
        let rest = line.text.strip_prefix('-').unwrap_or("").trim_start();
        if rest.is_empty() {
            idx += 1;
            if idx < lines.len() && lines[idx].indent > seq_indent {
                let child_indent = lines[idx].indent;
                let (val, next) = parse_block(lines, idx, child_indent, depth + 1)?;
                items.push(val);
                idx = next;
            } else {
                items.push(Value::Null);
            }
        } else if let Some((k, v)) = split_map_entry(rest) {
            let item_indent = seq_indent + (line.text.len() - rest.len());
            let (first_val, next) = parse_map_value(lines, idx, item_indent, v, depth + 1)?;
            let mut obj = Map::new();
            obj.insert(k, first_val);
            idx = next;
            if idx < lines.len()
                && lines[idx].indent >= item_indent
                && !is_seq_item(lines[idx].text)
            {
                let (rest_val, after) = parse_mapping(lines, idx, lines[idx].indent, depth + 1)?;
                if let Value::Object(extra) = rest_val {
                    obj.extend(extra);
                }
                idx = after;
            }
            items.push(Value::Object(obj));
        } else {
            items.push(parse_inline_value(rest, depth + 1)?);
            idx += 1;
        }
    }
    Ok((Value::Array(items), idx))
}

fn parse_mapping(
    lines: &[Line<'_>],
    mut idx: usize,
    map_indent: usize,
    depth: usize,
) -> Result<(Value, usize), AppError> {
    let mut obj = Map::new();
    while idx < lines.len() {
        let line = &lines[idx];
        if line.indent < map_indent || is_seq_item(line.text) {
            break;
        }
        if line.indent > map_indent {
            return Err(bad_yaml(format!(
                "unexpected indentation at YAML line '{}'",
                line.text
            )));
        }
        let Some((key, rest)) = split_map_entry(line.text) else {
            return Err(bad_yaml(format!(
                "expected YAML key: value pair near '{}'",
                line.text
            )));
        };
        let (val, next) = parse_map_value(lines, idx, map_indent, rest, depth + 1)?;
        obj.insert(key, val);
        idx = next;
    }
    Ok((Value::Object(obj), idx))
}

fn parse_map_value(
    lines: &[Line<'_>],
    idx: usize,
    key_indent: usize,
    rest: &str,
    depth: usize,
) -> Result<(Value, usize), AppError> {
    let trimmed = rest.trim();
    if matches!(trimmed, "|" | "|-" | "|+" | ">" | ">-" | ">+") {
        return parse_block_scalar(lines, idx + 1, key_indent, trimmed.starts_with('>'));
    }
    if trimmed.is_empty() {
        let next_idx = idx + 1;
        if next_idx >= lines.len() {
            return Ok((Value::Null, next_idx));
        }
        let next = &lines[next_idx];
        if is_seq_item(next.text) && next.indent >= key_indent {
            return parse_sequence(lines, next_idx, next.indent, depth + 1);
        }
        if next.indent > key_indent {
            return parse_block(lines, next_idx, next.indent, depth + 1);
        }
        return Ok((Value::Null, next_idx));
    }
    Ok((parse_inline_value(trimmed, depth + 1)?, idx + 1))
}

fn parse_block_scalar(
    lines: &[Line<'_>],
    mut idx: usize,
    parent_indent: usize,
    folded: bool,
) -> Result<(Value, usize), AppError> {
    let mut parts = Vec::new();
    let mut block_indent: Option<usize> = None;
    while idx < lines.len() {
        let line = &lines[idx];
        if line.indent <= parent_indent {
            break;
        }
        let base = *block_indent.get_or_insert(line.indent);
        let pad = " ".repeat(line.indent.saturating_sub(base));
        parts.push(format!("{pad}{}", line.text));
        idx += 1;
    }
    let sep = if folded { " " } else { "\n" };
    Ok((Value::String(parts.join(sep)), idx))
}

fn split_map_entry(text: &str) -> Option<(String, &str)> {
    let bytes = text.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            continue;
        }
        match b {
            b'"' => in_double = true,
            b'\'' => in_single = true,
            b':' if idx + 1 == bytes.len() || bytes[idx + 1].is_ascii_whitespace() => {
                let raw_key = text[..idx].trim();
                let key = unquote_scalar(raw_key)?;
                let rest = text[idx + 1..].trim_start();
                return Some((key, rest));
            }
            _ => {}
        }
    }
    None
}

fn unquote_scalar(raw: &str) -> Option<String> {
    if raw.is_empty() {
        return None;
    }
    if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
        return serde_json::from_str::<String>(raw).ok();
    }
    if raw.len() >= 2 && raw.starts_with('\'') && raw.ends_with('\'') {
        return Some(raw[1..raw.len() - 1].replace("''", "'"));
    }
    Some(raw.to_owned())
}

fn parse_inline_value(raw: &str, depth: usize) -> Result<Value, AppError> {
    if depth >= MAX_YAML_DEPTH {
        return Err(bad_yaml("YAML inline nesting depth exceeds limit"));
    }
    let t = raw.trim();
    if t.starts_with('{') && t.ends_with('}') {
        return parse_flow_map(&t[1..t.len() - 1], depth + 1);
    }
    if t.starts_with('[') && t.ends_with(']') {
        return parse_flow_array(&t[1..t.len() - 1], depth + 1);
    }
    if (t.starts_with('"') && t.ends_with('"') && t.len() >= 2)
        || (t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2)
    {
        let s = unquote_scalar(t).ok_or_else(|| bad_yaml("invalid quoted YAML string"))?;
        return Ok(Value::String(s));
    }
    match t {
        "null" | "~" => Ok(Value::Null),
        "true" => Ok(Value::Bool(true)),
        "false" => Ok(Value::Bool(false)),
        _ => {
            if let Ok(i) = t.parse::<i64>() {
                return Ok(Value::Number(Number::from(i)));
            }
            if let Ok(f) = t.parse::<f64>()
                && f.is_finite()
                && let Some(num) = Number::from_f64(f)
            {
                return Ok(Value::Number(num));
            }
            Ok(Value::String(t.to_owned()))
        }
    }
}

fn split_flow_items(inner: &str) -> Result<Vec<&str>, AppError> {
    let mut parts = Vec::new();
    let (mut start, mut brace_d, mut brack_d) = (0usize, 0usize, 0usize);
    let (mut in_s, mut in_d, mut esc) = (false, false, false);
    for (idx, b) in inner.bytes().enumerate() {
        if in_d {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_d = false;
            }
            continue;
        }
        if in_s {
            if b == b'\'' {
                in_s = false;
            }
            continue;
        }
        match b {
            b'"' => in_d = true,
            b'\'' => in_s = true,
            b'{' => brace_d += 1,
            b'}' => brace_d = brace_d.saturating_sub(1),
            b'[' => brack_d += 1,
            b']' => brack_d = brack_d.saturating_sub(1),
            b',' if brace_d == 0 && brack_d == 0 => {
                parts.push(inner[start..idx].trim());
                start = idx + 1;
            }
            _ => {}
        }
    }
    if in_s || in_d || brace_d != 0 || brack_d != 0 {
        return Err(bad_yaml("unterminated YAML flow collection"));
    }
    let tail = inner[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    Ok(parts)
}

fn parse_flow_array(inner: &str, depth: usize) -> Result<Value, AppError> {
    if inner.trim().is_empty() {
        return Ok(Value::Array(Vec::new()));
    }
    let mut items = Vec::new();
    for part in split_flow_items(inner)? {
        items.push(parse_inline_value(part, depth + 1)?);
    }
    Ok(Value::Array(items))
}

fn parse_flow_map(inner: &str, depth: usize) -> Result<Value, AppError> {
    if inner.trim().is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    let mut map = Map::new();
    for part in split_flow_items(inner)? {
        let Some((k, v)) = split_map_entry(part) else {
            return Err(bad_yaml("invalid entry inside YAML flow map"));
        };
        map.insert(k, parse_inline_value(v, depth + 1)?);
    }
    Ok(Value::Object(map))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn parses_k8s_deployment_kubeconfig_and_rejects_multi_doc() {
        let yaml = r#"
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: prod
spec:
  replicas: 3
  template:
    spec:
      containers:
      - name: api
        image: "nginx:1.27"
        ports:
        - containerPort: 8080
        env:
        - name: DB_PASS
          value: "s3cr3t"
"#;
        let v = parse_yaml_or_json(yaml).unwrap();
        assert_eq!(v["kind"], "Deployment");
        assert_eq!(v["spec"]["replicas"], 3);
        assert_eq!(
            v["spec"]["template"]["spec"]["containers"][0]["name"],
            "api"
        );
        assert_eq!(
            v["spec"]["template"]["spec"]["containers"][0]["ports"][0]["containerPort"],
            8080
        );

        let multi = "kind: ConfigMap\n---\nkind: Service\n";
        assert!(parse_yaml_or_json(multi).is_err());
    }
}
