//! Strict Pure-Rust YAML 1.2 subset & duplicate-key-rejecting JSON parser for Docker Compose v2.
//!
//! Rejects NUL bytes, tab indentation, multi-document streams, YAML directives, anchors/aliases,
//! custom tags, merge keys (`<<`), excessive nesting (`>= 32`), and duplicate mapping keys.

#![forbid(unsafe_code)]

use std::fmt;

use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

use crate::docker_stacks::MAX_COMPOSE_YAML_BYTES;
use crate::error::DomainError;

const MAX_YAML_DEPTH: usize = 32;

fn bad_compose(msg: impl Into<String>) -> DomainError {
    DomainError::InvalidInput(msg.into())
}

#[derive(Debug, Clone)]
struct Line<'a> {
    indent: usize,
    text: &'a str,
}

/// Parses a single-document Compose YAML subset or JSON document (`<= MAX_COMPOSE_YAML_BYTES`),
/// rejecting NUL bytes, tabs, multi-doc streams, anchors/aliases/merge keys/tags, and duplicate mapping keys.
pub fn parse_compose_yaml_subset(raw: &str) -> Result<Value, DomainError> {
    if raw.len() > MAX_COMPOSE_YAML_BYTES {
        return Err(bad_compose(format!(
            "compose YAML exceeds maximum {MAX_COMPOSE_YAML_BYTES} byte limit"
        )));
    }
    if raw.contains('\0') {
        return Err(bad_compose("compose YAML must not contain NUL bytes"));
    }
    if raw.contains('\u{FEFF}') {
        return Err(bad_compose(
            "compose YAML must not contain UTF-8 BOM (U+FEFF)",
        ));
    }
    let raw_bytes = raw.as_bytes();
    if raw_bytes
        .iter()
        .enumerate()
        .any(|(i, &b)| b == b'\r' && raw_bytes.get(i + 1) != Some(&b'\n'))
    {
        return Err(bad_compose(
            "compose YAML forbids bare CR (\\r) line breaks; use LF or CRLF",
        ));
    }
    if raw.contains(['\u{0085}', '\u{2028}', '\u{2029}']) {
        return Err(bad_compose(
            "compose YAML forbids Unicode line breaks (U+0085, U+2028, U+2029)",
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(bad_compose("compose YAML must not be empty"));
    }
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return parse_json_no_duplicate_keys(trimmed);
    }

    let lines = preprocess_lines(raw)?;
    if lines.is_empty() {
        return Err(bad_compose("compose YAML document contains no entries"));
    }
    let (val, next_idx) = parse_block(&lines, 0, lines[0].indent, 0)?;
    if next_idx < lines.len() {
        return Err(bad_compose(format!(
            "unexpected trailing YAML content near '{}'",
            lines[next_idx].text
        )));
    }
    Ok(val)
}

fn parse_json_no_duplicate_keys(raw: &str) -> Result<Value, DomainError> {
    let mut de = serde_json::Deserializer::from_str(raw);
    let value = UniqueJsonValueSeed
        .deserialize(&mut de)
        .map_err(|err| bad_compose(format!("invalid JSON compose document: {err}")))?;
    de.end()
        .map_err(|err| bad_compose(format!("trailing JSON compose content: {err}")))?;
    Ok(value)
}

struct UniqueJsonValueSeed;

impl<'de> DeserializeSeed<'de> for UniqueJsonValueSeed {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(UniqueJsonVisitor)
    }
}

struct UniqueJsonVisitor;

impl<'de> Visitor<'de> for UniqueJsonVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("valid JSON value without duplicate object keys")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(Number::from(v)))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(Number::from(v)))
    }

    fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Value, E> {
        Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite JSON number"))
    }

    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(elem) = seq.next_element_seed(UniqueJsonValueSeed)? {
            out.push(elem);
        }
        Ok(Value::Array(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Value, A::Error> {
        let mut map = Map::new();
        while let Some(key) = access.next_key::<String>()? {
            if key == "<<" {
                return Err(serde::de::Error::custom(
                    "YAML/JSON merge key '<<' is forbidden",
                ));
            }
            if map.contains_key(&key) {
                return Err(serde::de::Error::custom(format!(
                    "duplicate compose key '{key}' is forbidden"
                )));
            }
            let val = access.next_value_seed(UniqueJsonValueSeed)?;
            map.insert(key, val);
        }
        Ok(Value::Object(map))
    }
}

fn preprocess_lines(raw: &str) -> Result<Vec<Line<'_>>, DomainError> {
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
            return Err(bad_compose(
                "YAML indentation cannot contain tab characters",
            ));
        }
        let cleaned = strip_yaml_comment(line).trim_end();
        let trimmed = cleaned.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('%') {
            return Err(bad_compose("YAML directives (%YAML/%TAG) are not allowed"));
        }
        if trimmed == "---" || trimmed.starts_with("--- ") {
            if started_doc || !out.is_empty() {
                return Err(bad_compose(
                    "multi-document YAML streams are not supported; supply one compose document",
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
            return Err(bad_compose(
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

fn reject_yaml_anchor_or_tag(raw: &str) -> Result<(), DomainError> {
    let t = raw.trim();
    if t.starts_with('&') || t.starts_with('*') || t.starts_with('!') {
        return Err(bad_compose(
            "YAML anchors (&), aliases (*), and custom tags (!) are forbidden in compose files",
        ));
    }
    Ok(())
}

fn parse_block(
    lines: &[Line<'_>],
    idx: usize,
    expected_indent: usize,
    depth: usize,
) -> Result<(Value, usize), DomainError> {
    if depth >= MAX_YAML_DEPTH {
        return Err(bad_compose("YAML nesting depth exceeds limit"));
    }
    if idx >= lines.len() {
        return Ok((Value::Null, idx));
    }
    let cur = &lines[idx];
    if is_seq_item(cur.text) {
        parse_sequence(lines, idx, expected_indent, depth + 1)
    } else if !cur.text.starts_with('{')
        && !cur.text.starts_with('[')
        && split_map_entry(cur.text).is_some()
    {
        parse_mapping(lines, idx, expected_indent, depth + 1)
    } else {
        let val = parse_inline_value(cur.text, depth + 1)?;
        Ok((val, idx + 1))
    }
}

fn is_seq_item(text: &str) -> bool {
    text == "-" || text.starts_with("- ")
}

fn insert_unique_key(
    obj: &mut Map<String, Value>,
    key: String,
    val: Value,
) -> Result<(), DomainError> {
    if key == "<<" {
        return Err(bad_compose(
            "YAML merge key '<<' is permanently forbidden in compose files",
        ));
    }
    if obj.contains_key(&key) {
        return Err(bad_compose(format!(
            "duplicate YAML mapping key '{key}' is forbidden"
        )));
    }
    obj.insert(key, val);
    Ok(())
}

fn parse_sequence(
    lines: &[Line<'_>],
    mut idx: usize,
    seq_indent: usize,
    depth: usize,
) -> Result<(Value, usize), DomainError> {
    if depth >= MAX_YAML_DEPTH {
        return Err(bad_compose("YAML nesting depth exceeds limit"));
    }
    let mut items = Vec::new();
    while idx < lines.len() {
        let line = &lines[idx];
        if line.indent < seq_indent || !is_seq_item(line.text) {
            break;
        }
        if line.indent > seq_indent {
            return Err(bad_compose("unexpected YAML sequence indentation"));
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
        } else if rest.starts_with('{') || rest.starts_with('[') {
            items.push(parse_inline_value(rest, depth + 1)?);
            idx += 1;
        } else if let Some((k, v)) = split_map_entry(rest) {
            reject_yaml_anchor_or_tag(&k)?;
            let item_indent = seq_indent + (line.text.len() - rest.len());
            let (first_val, next) = parse_map_value(lines, idx, item_indent, v, depth + 1)?;
            let mut obj = Map::new();
            insert_unique_key(&mut obj, k, first_val)?;
            idx = next;
            if idx < lines.len()
                && lines[idx].indent >= item_indent
                && !is_seq_item(lines[idx].text)
            {
                let (rest_val, after) = parse_mapping(lines, idx, lines[idx].indent, depth + 1)?;
                if let Value::Object(extra) = rest_val {
                    for (ek, ev) in extra {
                        insert_unique_key(&mut obj, ek, ev)?;
                    }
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
) -> Result<(Value, usize), DomainError> {
    if depth >= MAX_YAML_DEPTH {
        return Err(bad_compose("YAML nesting depth exceeds limit"));
    }
    let mut obj = Map::new();
    while idx < lines.len() {
        let line = &lines[idx];
        if line.indent < map_indent || is_seq_item(line.text) {
            break;
        }
        if line.indent > map_indent {
            return Err(bad_compose(format!(
                "unexpected indentation at YAML line '{}'",
                line.text
            )));
        }
        let Some((key, rest)) = split_map_entry(line.text) else {
            return Err(bad_compose(format!(
                "expected YAML key: value pair near '{}'",
                line.text
            )));
        };
        reject_yaml_anchor_or_tag(&key)?;
        let (val, next) = parse_map_value(lines, idx, map_indent, rest, depth + 1)?;
        insert_unique_key(&mut obj, key, val)?;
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
) -> Result<(Value, usize), DomainError> {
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
) -> Result<(Value, usize), DomainError> {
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
    let (mut in_single, mut in_double, mut escaped) = (false, false, false);
    let (mut brace_d, mut brack_d) = (0usize, 0usize);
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
            b'{' => brace_d += 1,
            b'}' => brace_d = brace_d.saturating_sub(1),
            b'[' => brack_d += 1,
            b']' => brack_d = brack_d.saturating_sub(1),
            b':' if brace_d == 0
                && brack_d == 0
                && (idx + 1 == bytes.len() || bytes[idx + 1].is_ascii_whitespace()) =>
            {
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

fn parse_inline_value(raw: &str, depth: usize) -> Result<Value, DomainError> {
    if depth >= MAX_YAML_DEPTH {
        return Err(bad_compose("YAML inline nesting depth exceeds limit"));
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
        let s = unquote_scalar(t).ok_or_else(|| bad_compose("invalid quoted YAML string"))?;
        return Ok(Value::String(s));
    }
    reject_yaml_anchor_or_tag(t)?;
    match t {
        "null" | "~" => Ok(Value::Null),
        "true" | "True" | "TRUE" => Ok(Value::Bool(true)),
        "false" | "False" | "FALSE" => Ok(Value::Bool(false)),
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

fn split_flow_items(inner: &str) -> Result<Vec<&str>, DomainError> {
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
        return Err(bad_compose("unterminated YAML flow collection"));
    }
    let tail = inner[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    Ok(parts)
}

fn parse_flow_array(inner: &str, depth: usize) -> Result<Value, DomainError> {
    if inner.trim().is_empty() {
        return Ok(Value::Array(Vec::new()));
    }
    let mut items = Vec::new();
    for part in split_flow_items(inner)? {
        items.push(parse_inline_value(part, depth + 1)?);
    }
    Ok(Value::Array(items))
}

fn parse_flow_map(inner: &str, depth: usize) -> Result<Value, DomainError> {
    if inner.trim().is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    let mut map = Map::new();
    for part in split_flow_items(inner)? {
        let Some((k, v)) = split_map_entry(part) else {
            return Err(bad_compose("invalid entry inside YAML flow map"));
        };
        reject_yaml_anchor_or_tag(&k)?;
        let val = parse_inline_value(v, depth + 1)?;
        insert_unique_key(&mut map, k, val)?;
    }
    Ok(Value::Object(map))
}
