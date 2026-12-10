//! Pure-Rust YAML 1.2 subset / JSON parser and deterministic YAML emitter for Kubernetes & Helm.

use common::ErrorCode;
use serde_json::{Map, Number, Value};

use crate::error::AppError;

pub const MAX_MANIFEST_BYTES: usize = 256 * 1024;
pub const MAX_HELM_INDEX_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_YAML_MULTI_DOCS: usize = 16;
pub const MAX_YAML_DEPTH: usize = 32;

#[derive(Debug, Clone)]
struct Line<'a> {
    indent: usize,
    text: &'a str,
    is_block_blank: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockChomp {
    Clip,
    Strip,
    Keep,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BlockScalarHeader {
    folded: bool,
    chomp: BlockChomp,
}

fn bad_yaml(msg: impl Into<String>) -> AppError {
    AppError::new(ErrorCode::InvalidInput, msg)
}

fn parse_block_scalar_header(trimmed: &str) -> Option<BlockScalarHeader> {
    let (folded, chomp) = match trimmed {
        "|" => (false, BlockChomp::Clip),
        "|-" => (false, BlockChomp::Strip),
        "|+" => (false, BlockChomp::Keep),
        ">" => (true, BlockChomp::Clip),
        ">-" => (true, BlockChomp::Strip),
        ">+" => (true, BlockChomp::Keep),
        _ => return None,
    };
    Some(BlockScalarHeader { folded, chomp })
}

/// Parses either JSON or a single Kubernetes YAML document (`<= 256 KiB`) into [`Value`].
pub fn parse_yaml_or_json(raw: &str) -> Result<Value, AppError> {
    parse_yaml_with_limit(raw, MAX_MANIFEST_BYTES, MAX_YAML_DEPTH)
}

/// Parses JSON or a single YAML document enforcing caller byte (`max_bytes`) and depth (`<= MAX_YAML_DEPTH`) limits.
pub fn parse_yaml_with_limit(
    raw: &str,
    max_bytes: usize,
    max_depth: usize,
) -> Result<Value, AppError> {
    if raw.len() > max_bytes {
        return Err(bad_yaml(format!(
            "YAML document exceeds maximum {max_bytes} byte limit"
        )));
    }
    let effective_max_depth = max_depth.clamp(1, MAX_YAML_DEPTH);
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(bad_yaml("manifest or kubeconfig must not be empty"));
    }
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        let val: Value = serde_json::from_str(trimmed)
            .map_err(|err| bad_yaml(format!("invalid JSON manifest: {err}")))?;
        verify_json_depth(&val, 0, effective_max_depth)?;
        return Ok(val);
    }

    let lines = preprocess_lines(raw)?;
    if lines.is_empty() {
        return Err(bad_yaml("YAML document contains no entries"));
    }
    let (val, next_idx) = parse_block(&lines, 0, lines[0].indent, 0, effective_max_depth)?;
    if next_idx < lines.len() {
        return Err(bad_yaml(format!(
            "unexpected trailing YAML content near '{}'",
            lines[next_idx].text
        )));
    }
    Ok(val)
}

/// Parses `1..=max_docs` YAML (`---`-separated) or JSON documents (`<= 256 KiB` total).
pub fn parse_yaml_documents_bounded(raw: &str, max_docs: usize) -> Result<Vec<Value>, AppError> {
    parse_yaml_documents_with_limit(raw, max_docs, MAX_MANIFEST_BYTES, MAX_YAML_DEPTH)
}

/// Parses `1..=max_docs` YAML (`---`-separated) or JSON documents with explicit byte and depth caps.
pub fn parse_yaml_documents_with_limit(
    raw: &str,
    max_docs: usize,
    max_bytes: usize,
    max_depth: usize,
) -> Result<Vec<Value>, AppError> {
    if max_docs == 0 {
        return Err(bad_yaml("max_docs must be at least 1"));
    }
    if raw.len() > max_bytes {
        return Err(bad_yaml(format!(
            "manifest exceeds maximum {max_bytes} byte limit"
        )));
    }
    let effective_max_depth = max_depth.clamp(1, MAX_YAML_DEPTH);
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(bad_yaml("manifest must not be empty"));
    }
    if trimmed.starts_with('{') {
        let single: Value = serde_json::from_str(trimmed)
            .map_err(|err| bad_yaml(format!("invalid JSON manifest: {err}")))?;
        verify_json_depth(&single, 0, effective_max_depth)?;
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
        for item in &arr {
            verify_json_depth(item, 0, effective_max_depth)?;
        }
        return Ok(arr);
    }

    let doc_blocks = split_yaml_document_blocks(raw, max_docs)?;
    if doc_blocks.is_empty() {
        return Err(bad_yaml("YAML stream contains no documents"));
    }
    let mut parsed_docs = Vec::with_capacity(doc_blocks.len());
    for block in doc_blocks {
        let (val, next_idx) = parse_block(&block, 0, block[0].indent, 0, effective_max_depth)?;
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

fn verify_json_depth(val: &Value, depth: usize, max_depth: usize) -> Result<(), AppError> {
    if depth >= max_depth {
        return Err(bad_yaml("JSON nesting depth exceeds limit"));
    }
    match val {
        Value::Array(items) => {
            for item in items {
                verify_json_depth(item, depth + 1, max_depth)?;
            }
        }
        Value::Object(map) => {
            for child in map.values() {
                verify_json_depth(child, depth + 1, max_depth)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn detect_block_scalar_parent_indent(leading: usize, text: &str) -> Option<usize> {
    if let Some(after_dash) = text.strip_prefix('-')
        && (after_dash.is_empty() || after_dash.starts_with(' '))
    {
        let rest = after_dash.trim_start();
        if parse_block_scalar_header(rest).is_some() {
            return Some(leading);
        }
        if let Some((_, val_rest)) = split_map_entry(rest)
            && parse_block_scalar_header(val_rest.trim()).is_some()
        {
            return Some(leading + (text.len() - rest.len()));
        }
        return None;
    }
    if let Some((_, rest)) = split_map_entry(text)
        && parse_block_scalar_header(rest.trim()).is_some()
    {
        return Some(leading);
    }
    None
}

fn push_block_blanks(dst: &mut Vec<Line<'_>>, indent: usize, count: usize) {
    for _ in 0..count {
        dst.push(Line {
            indent,
            text: "",
            is_block_blank: true,
        });
    }
}

fn scan_yaml_lines<'a>(
    raw: &'a str,
    allow_multi_doc: bool,
    max_docs: usize,
) -> Result<Vec<Vec<Line<'a>>>, AppError> {
    let (mut docs, mut current) = (Vec::new(), Vec::new());
    let (mut started_doc, mut saw_doc_end) = (false, false);
    let (mut block_parent_indent, mut pending_block_blanks) = (None::<usize>, 0usize);

    for raw_line in raw.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let leading = line
            .bytes()
            .take_while(|b| matches!(b, b' ' | b'\t'))
            .count();

        if let Some(parent_indent) = block_parent_indent {
            if line.trim().is_empty() {
                pending_block_blanks += 1;
                continue;
            }
            let leading_spaces = line.bytes().take_while(|b| *b == b' ').count();
            push_block_blanks(&mut current, parent_indent + 1, pending_block_blanks);
            pending_block_blanks = 0;
            if leading_spaces > parent_indent {
                current.push(Line {
                    indent: leading_spaces,
                    text: &line[leading_spaces..],
                    is_block_blank: false,
                });
                continue;
            }
            block_parent_indent = None;
        }

        if line[..leading].contains('\t') {
            return Err(bad_yaml("YAML indentation cannot contain tab characters"));
        }
        let cleaned = strip_yaml_comment(line).trim_end();
        let trimmed = cleaned.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "---" || trimmed.starts_with("--- ") {
            if allow_multi_doc {
                if !current.is_empty() {
                    if docs.len() >= max_docs {
                        return Err(bad_yaml(format!(
                            "YAML stream exceeds maximum {max_docs} documents"
                        )));
                    }
                    docs.push(std::mem::take(&mut current));
                }
            } else if started_doc || !current.is_empty() {
                return Err(bad_yaml(
                    "multi-document YAML streams are not supported; supply one document",
                ));
            }
            started_doc = true;
            let rest = trimmed.strip_prefix("---").unwrap_or("").trim();
            if !rest.is_empty() {
                block_parent_indent = detect_block_scalar_parent_indent(leading, rest);
                current.push(Line {
                    indent: leading,
                    text: rest,
                    is_block_blank: false,
                });
            }
            continue;
        }
        if trimmed == "..." {
            if allow_multi_doc {
                if !current.is_empty() {
                    if docs.len() >= max_docs {
                        return Err(bad_yaml(format!(
                            "YAML stream exceeds maximum {max_docs} documents"
                        )));
                    }
                    docs.push(std::mem::take(&mut current));
                }
            } else {
                saw_doc_end = true;
            }
            continue;
        }
        if !allow_multi_doc && saw_doc_end {
            return Err(bad_yaml(
                "multi-document YAML streams are not supported; trailing document found",
            ));
        }
        started_doc = true;
        let text = &cleaned[leading..];
        block_parent_indent = detect_block_scalar_parent_indent(leading, text);
        current.push(Line {
            indent: leading,
            text,
            is_block_blank: false,
        });
    }

    if let Some(parent_indent) = block_parent_indent {
        push_block_blanks(&mut current, parent_indent + 1, pending_block_blanks);
    }
    if !current.is_empty() {
        if allow_multi_doc && docs.len() >= max_docs {
            return Err(bad_yaml(format!(
                "YAML stream exceeds maximum {max_docs} documents"
            )));
        }
        docs.push(current);
    }
    Ok(docs)
}

fn split_yaml_document_blocks<'a>(
    raw: &'a str,
    max_docs: usize,
) -> Result<Vec<Vec<Line<'a>>>, AppError> {
    scan_yaml_lines(raw, true, max_docs)
}

fn preprocess_lines(raw: &str) -> Result<Vec<Line<'_>>, AppError> {
    let mut docs = scan_yaml_lines(raw, false, 1)?;
    Ok(docs.pop().unwrap_or_default())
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
    max_depth: usize,
) -> Result<(Value, usize), AppError> {
    if depth >= max_depth {
        return Err(bad_yaml("YAML nesting depth exceeds limit"));
    }
    if idx >= lines.len() {
        return Ok((Value::Null, idx));
    }
    let cur = &lines[idx];
    if is_seq_item(cur.text) {
        parse_sequence(lines, idx, expected_indent, depth, max_depth)
    } else if split_map_entry(cur.text).is_some() {
        parse_mapping(lines, idx, expected_indent, depth, max_depth)
    } else {
        Ok((parse_inline_value(cur.text, depth, max_depth)?, idx + 1))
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
    max_depth: usize,
) -> Result<(Value, usize), AppError> {
    if depth >= max_depth {
        return Err(bad_yaml("YAML nesting depth exceeds limit"));
    }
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
                let (val, next) = parse_block(lines, idx, lines[idx].indent, depth + 1, max_depth)?;
                items.push(val);
                idx = next;
            } else {
                items.push(Value::Null);
            }
        } else if let Some(header) = parse_block_scalar_header(rest.trim()) {
            let (val, next) = parse_block_scalar(lines, idx + 1, seq_indent, header);
            items.push(val);
            idx = next;
        } else if let Some((k, v)) = split_map_entry(rest) {
            let item_indent = seq_indent + (line.text.len() - rest.len());
            let (first_val, next) =
                parse_map_value(lines, idx, item_indent, v, depth + 1, max_depth)?;
            let mut obj = Map::new();
            obj.insert(k, first_val);
            idx = next;
            if idx < lines.len()
                && lines[idx].indent >= item_indent
                && !is_seq_item(lines[idx].text)
            {
                let (rest_val, after) =
                    parse_mapping(lines, idx, lines[idx].indent, depth + 1, max_depth)?;
                if let Value::Object(extra) = rest_val {
                    obj.extend(extra);
                }
                idx = after;
            }
            items.push(Value::Object(obj));
        } else {
            items.push(parse_inline_value(rest, depth + 1, max_depth)?);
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
    max_depth: usize,
) -> Result<(Value, usize), AppError> {
    if depth >= max_depth {
        return Err(bad_yaml("YAML nesting depth exceeds limit"));
    }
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
        let (val, next) = parse_map_value(lines, idx, map_indent, rest, depth, max_depth)?;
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
    max_depth: usize,
) -> Result<(Value, usize), AppError> {
    let trimmed = rest.trim();
    if let Some(header) = parse_block_scalar_header(trimmed) {
        return Ok(parse_block_scalar(lines, idx + 1, key_indent, header));
    }
    if trimmed.is_empty() {
        let next_idx = idx + 1;
        if next_idx >= lines.len() {
            return Ok((Value::Null, next_idx));
        }
        let next = &lines[next_idx];
        if is_seq_item(next.text) && next.indent >= key_indent {
            return parse_sequence(lines, next_idx, next.indent, depth + 1, max_depth);
        }
        if next.indent > key_indent {
            return parse_block(lines, next_idx, next.indent, depth + 1, max_depth);
        }
        return Ok((Value::Null, next_idx));
    }
    Ok((parse_inline_value(trimmed, depth + 1, max_depth)?, idx + 1))
}

fn parse_block_scalar(
    lines: &[Line<'_>],
    mut idx: usize,
    parent_indent: usize,
    header: BlockScalarHeader,
) -> (Value, usize) {
    let mut parts: Vec<String> = Vec::new();
    let mut block_indent: Option<usize> = None;
    let mut trailing_blanks: usize = 0;

    while idx < lines.len() {
        let line = &lines[idx];
        if !line.is_block_blank && line.indent <= parent_indent {
            break;
        }
        if line.is_block_blank {
            trailing_blanks += 1;
            idx += 1;
            continue;
        }
        let base = *block_indent.get_or_insert(line.indent);
        for _ in 0..trailing_blanks {
            parts.push(String::new());
        }
        trailing_blanks = 0;
        let pad = " ".repeat(line.indent.saturating_sub(base));
        parts.push(format!("{pad}{}", line.text));
        idx += 1;
    }

    let mut rendered = if header.folded {
        fold_block_lines(&parts)
    } else {
        parts.join("\n")
    };

    match header.chomp {
        BlockChomp::Strip => {}
        BlockChomp::Clip => {
            if !parts.is_empty() {
                rendered.push('\n');
            }
        }
        BlockChomp::Keep => {
            if !parts.is_empty() {
                rendered.push('\n');
            }
            for _ in 0..trailing_blanks {
                rendered.push('\n');
            }
        }
    }

    (Value::String(rendered), idx)
}

fn fold_block_lines(parts: &[String]) -> String {
    let mut out = String::new();
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            if part.is_empty() || parts[i - 1].is_empty() {
                out.push('\n');
            } else {
                out.push(' ');
            }
        }
        out.push_str(part);
    }
    out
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

fn parse_inline_value(raw: &str, depth: usize, max_depth: usize) -> Result<Value, AppError> {
    if depth >= max_depth {
        return Err(bad_yaml("YAML inline nesting depth exceeds limit"));
    }
    let t = raw.trim();
    if t.starts_with('{') && t.ends_with('}') {
        return parse_flow_map(&t[1..t.len() - 1], depth, max_depth);
    }
    if t.starts_with('[') && t.ends_with(']') {
        return parse_flow_array(&t[1..t.len() - 1], depth, max_depth);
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

fn parse_flow_array(inner: &str, depth: usize, max_depth: usize) -> Result<Value, AppError> {
    if inner.trim().is_empty() {
        return Ok(Value::Array(Vec::new()));
    }
    let mut items = Vec::new();
    for part in split_flow_items(inner)? {
        items.push(parse_inline_value(part, depth + 1, max_depth)?);
    }
    Ok(Value::Array(items))
}

fn parse_flow_map(inner: &str, depth: usize, max_depth: usize) -> Result<Value, AppError> {
    if inner.trim().is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    let mut map = Map::new();
    for part in split_flow_items(inner)? {
        let Some((k, v)) = split_map_entry(part) else {
            return Err(bad_yaml("invalid entry inside YAML flow map"));
        };
        map.insert(k, parse_inline_value(v, depth + 1, max_depth)?);
    }
    Ok(Value::Object(map))
}

// =============================================================================
// Deterministic YAML 1.2 Emitter
// =============================================================================

const K8S_ROOT_KEY_ORDER: &[&str] = &[
    "apiVersion",
    "kind",
    "metadata",
    "type",
    "immutable",
    "spec",
    "data",
    "stringData",
    "binaryData",
    "rules",
    "roleRef",
    "subjects",
];

/// Emits deterministic, round-trip-safe YAML 1.2 from a [`Value`].
pub fn json_to_yaml(value: &Value) -> String {
    let mut out = String::new();
    emit_value(value, 0, true, &mut out);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn emit_value(val: &Value, indent: usize, is_root: bool, out: &mut String) {
    match val {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => emit_string(s, indent, out),
        Value::Array(items) if items.is_empty() => out.push_str("[]"),
        Value::Array(items) => emit_array(items, indent, out),
        Value::Object(map) if map.is_empty() => out.push_str("{}"),
        Value::Object(map) => emit_object(map, indent, is_root, out),
    }
}

fn emit_object(map: &Map<String, Value>, indent: usize, is_root: bool, out: &mut String) {
    let mut keys: Vec<&str> = map.keys().map(String::as_str).collect();
    keys.sort_unstable_by(|a, b| {
        if is_root {
            let pa = K8S_ROOT_KEY_ORDER
                .iter()
                .position(|k| k == a)
                .unwrap_or(usize::MAX);
            let pb = K8S_ROOT_KEY_ORDER
                .iter()
                .position(|k| k == b)
                .unwrap_or(usize::MAX);
            pa.cmp(&pb).then_with(|| a.cmp(b))
        } else {
            a.cmp(b)
        }
    });
    for (idx, key) in keys.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
            push_indent(out, indent);
        }
        emit_map_entry(key, &map[*key], indent, out);
    }
}

fn emit_map_entry(key: &str, val: &Value, indent: usize, out: &mut String) {
    out.push_str(&format_yaml_key(key));
    match val {
        Value::Object(m) if !m.is_empty() => {
            out.push_str(":\n");
            push_indent(out, indent + 2);
            emit_object(m, indent + 2, false, out);
        }
        Value::Array(arr) if !arr.is_empty() => {
            out.push_str(":\n");
            push_indent(out, indent + 2);
            emit_array(arr, indent + 2, out);
        }
        Value::String(s) if can_emit_block_scalar(s) => {
            out.push_str(": ");
            emit_block_scalar(s, indent + 2, out);
        }
        _ => {
            out.push_str(": ");
            emit_value(val, indent + 2, false, out);
        }
    }
}

fn emit_array(items: &[Value], indent: usize, out: &mut String) {
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
            push_indent(out, indent);
        }
        match item {
            Value::Object(m) if !m.is_empty() => {
                out.push_str("- ");
                emit_object(m, indent + 2, false, out);
            }
            Value::Array(sub) if !sub.is_empty() => {
                out.push_str("-\n");
                push_indent(out, indent + 2);
                emit_array(sub, indent + 2, out);
            }
            Value::String(s) if can_emit_block_scalar(s) => {
                out.push_str("- ");
                emit_block_scalar(s, indent + 2, out);
            }
            _ => {
                out.push_str("- ");
                emit_value(item, indent + 2, false, out);
            }
        }
    }
}

fn push_indent(out: &mut String, indent: usize) {
    out.extend(std::iter::repeat_n(' ', indent));
}

fn can_emit_block_scalar(s: &str) -> bool {
    if !s.contains('\n') || s.contains('\r') || s.ends_with("\n\n") {
        return false;
    }
    if s.chars().any(|c| c.is_control() && c != '\n') {
        return false;
    }
    let body = s.strip_suffix('\n').unwrap_or(s);
    body.split('\n')
        .find(|l| !l.is_empty())
        .is_some_and(|first| !first.starts_with(' '))
}

fn emit_block_scalar(s: &str, content_indent: usize, out: &mut String) {
    let (header, body) = match s.strip_suffix('\n') {
        Some(stripped) => ("|", stripped),
        None => ("|-", s),
    };
    out.push_str(header);
    for line in body.split('\n') {
        out.push('\n');
        if !line.is_empty() {
            push_indent(out, content_indent);
            out.push_str(line);
        }
    }
}

fn emit_string(s: &str, indent: usize, out: &mut String) {
    if can_emit_block_scalar(s) {
        emit_block_scalar(s, indent + 2, out);
    } else if needs_yaml_quotes(s) {
        out.push_str(&serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_owned()));
    } else {
        out.push_str(s);
    }
}

fn format_yaml_key(key: &str) -> String {
    if key.is_empty()
        || key.contains(':')
        || key.contains('#')
        || key.contains('\n')
        || key.chars().any(|c| c.is_whitespace() || c.is_control())
        || needs_yaml_quotes(key)
    {
        serde_json::to_string(key).unwrap_or_else(|_| "\"\"".to_owned())
    } else {
        key.to_owned()
    }
}

fn needs_yaml_quotes(s: &str) -> bool {
    if s.is_empty()
        || s.starts_with(char::is_whitespace)
        || s.ends_with(char::is_whitespace)
        || s.chars()
            .any(|c| c.is_control() || matches!(c, '"' | '\'' | '\\' | '[' | ']' | '{' | '}' | ','))
        || s.starts_with(['-', '?', ':', '#', '&', '*', '!', '|', '>', '%', '@', '`'])
        || s.ends_with(':')
        || s.contains(": ")
        || s.contains(":\t")
        || s.contains(" #")
    {
        return true;
    }
    let lower = s.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "true"
            | "false"
            | "yes"
            | "no"
            | "on"
            | "off"
            | "y"
            | "n"
            | "null"
            | "~"
            | ".inf"
            | "+.inf"
            | "-.inf"
            | ".nan"
    ) || s.parse::<i64>().is_ok()
        || s.parse::<f64>().is_ok_and(f64::is_finite)
        || lower.starts_with("0x")
        || lower.starts_with("0o")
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

    #[test]
    fn preserves_hash_comments_and_blank_lines_inside_block_scalars() {
        let cm = r#"
apiVersion: v1
kind: ConfigMap
metadata:
  name: scripts
  namespace: prod
data:
  init.sh: |
    #!/bin/sh
    # bootstrap comment
    set -eu # inline comment

    echo "done # not stripped"
  folded.txt: >-
    line one # keep hash
    line two
"#;
        let parsed = parse_yaml_or_json(cm).unwrap();
        let script = parsed["data"]["init.sh"].as_str().unwrap();
        assert!(script.contains("#!/bin/sh"), "got: {script:?}");
        assert!(script.contains("# bootstrap comment"), "got: {script:?}");
        assert!(
            script.contains("set -eu # inline comment"),
            "got: {script:?}"
        );
        assert!(script.contains("\n\necho"), "blank line lost: {script:?}");
        assert!(
            script.ends_with('\n'),
            "clip chomp should keep single trailing newline"
        );
        assert_eq!(
            parsed["data"]["folded.txt"].as_str().unwrap(),
            "line one # keep hash line two"
        );
    }

    #[test]
    fn parse_yaml_with_limit_enforces_byte_and_depth_caps() {
        let big_index = format!("apiVersion: v1\npad: \"{}\"\n", "a".repeat(300 * 1024));
        assert!(parse_yaml_or_json(&big_index).is_err());
        let ok = parse_yaml_with_limit(&big_index, MAX_HELM_INDEX_BYTES, MAX_YAML_DEPTH).unwrap();
        assert_eq!(ok["apiVersion"], "v1");

        let mut deep = String::new();
        for i in 0..10 {
            deep.push_str(&format!("{}k{i}:\n", "  ".repeat(i)));
        }
        deep.push_str(&format!("{}leaf: ok\n", "  ".repeat(10)));
        assert!(parse_yaml_with_limit(&deep, 4096, 6).is_err());
        assert!(parse_yaml_with_limit(&deep, 4096, MAX_YAML_DEPTH).is_ok());

        // Alternating `- k:` sequence-mapping levels must ALSO respect MAX_YAML_DEPTH (no bypass!).
        let mut alt = String::new();
        for i in 0..36 {
            alt.push_str(&format!("{}- k{i}:\n", "  ".repeat(i)));
        }
        alt.push_str(&format!("{}leaf: boom\n", "  ".repeat(36)));
        assert!(
            parse_yaml_or_json(&alt).is_err(),
            "alternating - k: depth > MAX_YAML_DEPTH must be rejected"
        );
    }

    #[test]
    fn json_to_yaml_emits_deterministic_quoted_and_block_yaml_and_round_trips() {
        let val = serde_json::json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": "app-cfg",
                "namespace": "default",
                "labels": {
                    "bool_str": "true",
                    "yes_str": "yes",
                    "off_str": "off",
                    "num_str": "08080",
                    "colon_str": "a: b",
                    "hash_str": "foo # bar",
                    "indented_multi": "  lead\nnext"
                }
            },
            "data": {
                "script.sh": "#!/bin/sh\n# keep comment\necho ok\n",
                "no_trail.conf": "a=1\n# cmt\nb=2",
                "empty_map": {},
                "empty_arr": [],
                "list": [
                    { "name": "first", "enabled": true, "count": 3 },
                    "plain-item",
                    "no"
                ]
            }
        });
        let yaml_a = json_to_yaml(&val);
        let yaml_b = json_to_yaml(&val);
        assert_eq!(yaml_a, yaml_b);
        assert!(yaml_a.contains("script.sh: |\n"));
        assert!(yaml_a.contains("no_trail.conf: |-\n"));
        assert!(yaml_a.contains("\"yes\""));
        assert!(yaml_a.contains("\"off\""));
        assert!(yaml_a.contains("\"true\""));
        let roundtrip = parse_yaml_or_json(&yaml_a).unwrap();
        assert_eq!(roundtrip, val);
    }
}
