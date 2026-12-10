//! Pure-Rust YAML 1.2 subset / JSON parser and deterministic YAML emitter for Kubernetes & Helm.

use std::borrow::Cow;

use common::ErrorCode;
use serde_json::{Map, Number, Value};

use crate::error::AppError;

pub const MAX_MANIFEST_BYTES: usize = 256 * 1024;
pub const MAX_HELM_INDEX_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_YAML_MULTI_DOCS: usize = 16;
pub const MAX_YAML_DEPTH: usize = 32;

#[derive(Debug, Clone, Default)]
struct Line<'a> {
    indent: usize,
    text: Cow<'a, str>,
    is_block_blank: bool,
    blank_lines_before: usize,
    had_comment_before: bool,
    ended_with_comment: bool,
}

struct ActiveQuote {
    quote: u8,
    indent: usize,
    blanks: usize,
    had_cmt: bool,
    buf: String,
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
    explicit_indent: Option<usize>,
}

fn bad_yaml(msg: impl Into<String>) -> AppError {
    AppError::new(ErrorCode::InvalidInput, msg)
}

fn parse_block_scalar_header(trimmed: &str) -> Option<BlockScalarHeader> {
    let mut chars = trimmed.chars();
    let folded = match chars.next()? {
        '|' => false,
        '>' => true,
        _ => return None,
    };
    let (mut chomp, mut explicit_indent) = (BlockChomp::Clip, None);
    for ch in chars {
        match ch {
            '-' if chomp == BlockChomp::Clip => chomp = BlockChomp::Strip,
            '+' if chomp == BlockChomp::Clip => chomp = BlockChomp::Keep,
            '1'..='9' if explicit_indent.is_none() => {
                explicit_indent = Some((ch as u8 - b'0') as usize)
            }
            _ => return None,
        }
    }
    Some(BlockScalarHeader {
        folded,
        chomp,
        explicit_indent,
    })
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

    let lines = scan_yaml_lines(raw, false, 1)?.pop().unwrap_or_default();
    if lines.is_empty() {
        return Err(bad_yaml("YAML document contains no entries"));
    }
    parse_single_doc(&lines, effective_max_depth)
}

fn parse_single_doc(lines: &[Line<'_>], max_depth: usize) -> Result<Value, AppError> {
    let (val, next_idx) = parse_block(lines, 0, lines[0].indent, 0, max_depth)?;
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

    let doc_blocks = scan_yaml_lines(raw, true, max_docs)?;
    if doc_blocks.is_empty() {
        return Err(bad_yaml("YAML stream contains no documents"));
    }
    doc_blocks
        .iter()
        .map(|block| parse_single_doc(block, effective_max_depth))
        .collect()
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
        return split_map_entry(rest)
            .filter(|(_, v)| parse_block_scalar_header(v.trim()).is_some())
            .map(|_| leading + (text.len() - rest.len()));
    }
    split_map_entry(text)
        .filter(|(_, v)| parse_block_scalar_header(v.trim()).is_some())
        .map(|_| leading)
}

fn push_block_blanks(dst: &mut Vec<Line<'_>>, indent: usize, count: usize) {
    dst.extend((0..count).map(|_| Line {
        indent,
        is_block_blank: true,
        ..Line::default()
    }));
}

fn flush_doc<'a>(
    docs: &mut Vec<Vec<Line<'a>>>,
    current: &mut Vec<Line<'a>>,
    max_docs: usize,
) -> Result<(), AppError> {
    if !current.is_empty() {
        if docs.len() >= max_docs {
            return Err(bad_yaml(format!(
                "YAML stream exceeds maximum {max_docs} documents"
            )));
        }
        docs.push(std::mem::take(current));
    }
    Ok(())
}

fn is_quote_start_boundary(bytes: &[u8], idx: usize) -> bool {
    idx == 0 || matches!(bytes[idx - 1], b' ' | b'\t' | b':' | b',' | b'[' | b'{')
}

fn find_unquoted_byte(text: &str, pred: impl Fn(&[u8], usize) -> bool) -> Option<usize> {
    let bytes = text.as_bytes();
    let (mut in_s, mut in_d, mut esc, mut i) = (false, false, false, 0usize);
    while i < bytes.len() {
        let b = bytes[i];
        if in_d {
            (in_d, esc) = if esc {
                (true, false)
            } else if b == b'\\' {
                (true, true)
            } else {
                (b != b'"', false)
            };
        } else if in_s {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_s = false;
            }
        } else if b == b'"' && is_quote_start_boundary(bytes, i) {
            in_d = true;
        } else if b == b'\'' && is_quote_start_boundary(bytes, i) {
            in_s = true;
        } else if pred(bytes, i) {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn scan_quote_close_from(s: &str, start: usize, quote: u8) -> Option<usize> {
    let bytes = s.as_bytes();
    let (mut i, mut esc) = (start, false);
    while i < bytes.len() {
        let b = bytes[i];
        if quote == b'"' {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                return Some(i + 1);
            }
        } else if b == b'\'' {
            if bytes.get(i + 1) == Some(&b'\'') {
                i += 2;
                continue;
            }
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

fn unclosed_quote_on_value(val: &str) -> Option<u8> {
    match val.as_bytes().first().copied() {
        Some(q @ (b'"' | b'\'')) if scan_quote_close_from(val, 1, q).is_none() => Some(q),
        _ => None,
    }
}

fn detect_unclosed_quote(text: &str) -> Option<u8> {
    if let Some(q) = unclosed_quote_on_value(text) {
        return Some(q);
    }
    if let Some(after_dash) = text.strip_prefix('-')
        && (after_dash.is_empty() || after_dash.starts_with(' '))
    {
        let rest = after_dash.trim_start();
        return unclosed_quote_on_value(rest)
            .or_else(|| split_map_entry(rest).and_then(|(_, v)| unclosed_quote_on_value(v)));
    }
    split_map_entry(text).and_then(|(_, v)| unclosed_quote_on_value(v))
}

fn scan_yaml_lines<'a>(
    raw: &'a str,
    allow_multi_doc: bool,
    max_docs: usize,
) -> Result<Vec<Vec<Line<'a>>>, AppError> {
    let (mut docs, mut current) = (Vec::new(), Vec::new());
    let (mut started_doc, mut saw_doc_end) = (false, false);
    let (mut block_parent_indent, mut pending_block_blanks) = (None::<usize>, 0usize);
    let (mut pending_blanks, mut pending_comment) = (0usize, false);
    let mut active_quote: Option<ActiveQuote> = None;

    for raw_line in raw.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if let Some(mut aq) = active_quote.take() {
            if line == "---" || line == "..." {
                return Err(bad_yaml(
                    "unterminated multi-line quoted YAML scalar before document marker",
                ));
            }
            aq.buf.push('\n');
            if let Some(end) = scan_quote_close_from(line, 0, aq.quote) {
                aq.buf.push_str(&line[..end]);
                let (tail, had_cmt) = strip_yaml_comment_checked(&line[end..]);
                aq.buf.push_str(tail.trim_end());
                current.push(Line {
                    indent: aq.indent,
                    text: Cow::Owned(aq.buf),
                    blank_lines_before: aq.blanks,
                    had_comment_before: aq.had_cmt,
                    ended_with_comment: had_cmt,
                    ..Line::default()
                });
                (pending_blanks, pending_comment) = (0, false);
            } else {
                aq.buf.push_str(line);
                active_quote = Some(aq);
            }
            continue;
        }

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
                    text: Cow::Borrowed(&line[leading_spaces..]),
                    ..Line::default()
                });
                continue;
            }
            block_parent_indent = None;
        }

        if line[..leading].contains('\t') {
            return Err(bad_yaml("YAML indentation cannot contain tab characters"));
        }
        if line.trim().is_empty() {
            pending_blanks += 1;
            continue;
        }
        let (cleaned_raw, had_cmt) = strip_yaml_comment_checked(line);
        let cleaned = cleaned_raw.trim_end();
        let trimmed = cleaned.trim();
        if trimmed.is_empty() {
            pending_comment = true;
            continue;
        }
        let raw_body = &cleaned_raw[leading..];
        if trimmed == "---" || trimmed.starts_with("--- ") {
            if allow_multi_doc {
                flush_doc(&mut docs, &mut current, max_docs)?;
            } else if started_doc || !current.is_empty() {
                return Err(bad_yaml(
                    "multi-document YAML streams are not supported; supply one document",
                ));
            }
            started_doc = true;
            (pending_blanks, pending_comment) = (0, false);
            let raw_rest = raw_body.strip_prefix("---").unwrap_or("").trim_start();
            if let Some(quote) = detect_unclosed_quote(raw_rest) {
                active_quote = Some(ActiveQuote {
                    quote,
                    indent: leading,
                    blanks: 0,
                    had_cmt: false,
                    buf: raw_rest.to_owned(),
                });
                continue;
            }
            let rest = trimmed.strip_prefix("---").unwrap_or("").trim();
            if !rest.is_empty() {
                block_parent_indent = detect_block_scalar_parent_indent(leading, rest);
                current.push(Line {
                    indent: leading,
                    text: Cow::Borrowed(rest),
                    ended_with_comment: had_cmt,
                    ..Line::default()
                });
            }
            continue;
        }
        if trimmed == "..." {
            if allow_multi_doc {
                flush_doc(&mut docs, &mut current, max_docs)?;
            } else {
                saw_doc_end = true;
            }
            (pending_blanks, pending_comment) = (0, false);
            continue;
        }
        if !allow_multi_doc && saw_doc_end {
            return Err(bad_yaml(
                "multi-document YAML streams are not supported; trailing document found",
            ));
        }
        started_doc = true;
        if let Some(quote) = detect_unclosed_quote(raw_body) {
            active_quote = Some(ActiveQuote {
                quote,
                indent: leading,
                blanks: pending_blanks,
                had_cmt: pending_comment,
                buf: raw_body.to_owned(),
            });
            (pending_blanks, pending_comment) = (0, false);
            continue;
        }
        let text = &cleaned[leading..];
        block_parent_indent = detect_block_scalar_parent_indent(leading, text);
        current.push(Line {
            indent: leading,
            text: Cow::Borrowed(text),
            blank_lines_before: pending_blanks,
            had_comment_before: pending_comment,
            ended_with_comment: had_cmt,
            ..Line::default()
        });
        (pending_blanks, pending_comment) = (0, false);
    }

    if active_quote.is_some() {
        return Err(bad_yaml("unterminated multi-line quoted YAML scalar"));
    }
    if let Some(parent_indent) = block_parent_indent {
        push_block_blanks(&mut current, parent_indent + 1, pending_block_blanks);
    }
    if allow_multi_doc {
        flush_doc(&mut docs, &mut current, max_docs)?;
    } else if !current.is_empty() {
        docs.push(current);
    }
    Ok(docs)
}

fn strip_yaml_comment_checked(line: &str) -> (&str, bool) {
    match find_unquoted_byte(line, |b, i| {
        b[i] == b'#' && (i == 0 || b[i - 1].is_ascii_whitespace())
    }) {
        Some(idx) => (&line[..idx], true),
        None => (line, false),
    }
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
    if is_seq_item(&cur.text) {
        parse_sequence(lines, idx, expected_indent, depth, max_depth)
    } else if split_map_entry(&cur.text).is_some() {
        parse_mapping(lines, idx, expected_indent, depth, max_depth)
    } else {
        parse_plain_or_inline_scalar(lines, idx, &cur.text, expected_indent, depth, max_depth)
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
        if line.indent < seq_indent || !is_seq_item(&line.text) {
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
                && !is_seq_item(&lines[idx].text)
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
            let (val, next) = parse_plain_or_inline_scalar(
                lines,
                idx,
                rest,
                seq_indent + 1,
                depth + 1,
                max_depth,
            )?;
            items.push(val);
            idx = next;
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
        if line.indent < map_indent || is_seq_item(&line.text) {
            break;
        }
        if line.indent > map_indent {
            return Err(bad_yaml(format!(
                "unexpected indentation at YAML line '{}'",
                line.text
            )));
        }
        let Some((key, rest)) = split_map_entry(&line.text) else {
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
        if is_seq_item(&next.text) && next.indent >= key_indent {
            return parse_sequence(lines, next_idx, next.indent, depth + 1, max_depth);
        }
        if next.indent > key_indent {
            return parse_block(lines, next_idx, next.indent, depth + 1, max_depth);
        }
        return Ok((Value::Null, next_idx));
    }
    parse_plain_or_inline_scalar(lines, idx, trimmed, key_indent + 1, depth + 1, max_depth)
}

fn is_plain_scalar_start(trimmed: &str) -> bool {
    !trimmed.is_empty() && !trimmed.starts_with(['"', '\'', '{', '['])
}

fn find_unquoted_colon_idx(text: &str) -> Option<usize> {
    find_unquoted_byte(text, |b, i| {
        b[i] == b':' && (i + 1 == b.len() || b[i + 1].is_ascii_whitespace())
    })
}

fn parse_plain_or_inline_scalar(
    lines: &[Line<'_>],
    start_idx: usize,
    first_text: &str,
    min_cont_indent: usize,
    depth: usize,
    max_depth: usize,
) -> Result<(Value, usize), AppError> {
    let trimmed = first_text.trim();
    if !is_plain_scalar_start(trimmed) || lines[start_idx].ended_with_comment {
        return Ok((
            parse_inline_value(trimmed, depth, max_depth)?,
            start_idx + 1,
        ));
    }
    let mut idx = start_idx + 1;
    let mut folded: Option<String> = None;
    while idx < lines.len() {
        let next = &lines[idx];
        if next.is_block_blank
            || next.had_comment_before
            || next.indent < min_cont_indent
            || is_seq_item(&next.text)
            || find_unquoted_colon_idx(&next.text).is_some()
        {
            break;
        }
        let buf = folded.get_or_insert_with(|| trimmed.to_owned());
        if next.blank_lines_before == 0 {
            buf.push(' ');
        } else {
            buf.extend(std::iter::repeat_n('\n', next.blank_lines_before));
        }
        buf.push_str(next.text.trim());
        idx += 1;
        if next.ended_with_comment {
            break;
        }
    }
    match folded {
        Some(s) => Ok((Value::String(s), idx)),
        None => Ok((parse_inline_value(trimmed, depth, max_depth)?, idx)),
    }
}

fn parse_block_scalar(
    lines: &[Line<'_>],
    mut idx: usize,
    parent_indent: usize,
    header: BlockScalarHeader,
) -> (Value, usize) {
    let mut parts: Vec<String> = Vec::new();
    let mut block_indent: Option<usize> = header.explicit_indent.map(|rel| parent_indent + rel);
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
        parts.extend((0..trailing_blanks).map(|_| String::new()));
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
    if !parts.is_empty() && header.chomp != BlockChomp::Strip {
        rendered.push('\n');
    }
    if header.chomp == BlockChomp::Keep {
        rendered.extend(std::iter::repeat_n('\n', trailing_blanks));
    }
    (Value::String(rendered), idx)
}

fn fold_block_lines(parts: &[String]) -> String {
    let mut out = String::new();
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            out.push(if part.is_empty() || parts[i - 1].is_empty() {
                '\n'
            } else {
                ' '
            });
        }
        out.push_str(part);
    }
    out
}

fn split_map_entry(text: &str) -> Option<(String, &str)> {
    let idx = find_unquoted_colon_idx(text)?;
    let key = unquote_scalar(text[..idx].trim())?;
    Some((key, text[idx + 1..].trim_start()))
}

fn consume_flow_folded_breaks(bytes: &[u8], i: &mut usize) -> usize {
    let mut empty_lines = 0usize;
    loop {
        while *i < bytes.len() && matches!(bytes[*i], b' ' | b'\t') {
            *i += 1;
        }
        if *i < bytes.len() && bytes[*i] == b'\n' {
            empty_lines += 1;
            *i += 1;
        } else {
            return empty_lines;
        }
    }
}

fn parse_hex_escape(inner: &str, start: usize, len: usize) -> Result<u32, AppError> {
    inner
        .get(start..start + len)
        .filter(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
        .and_then(|s| u32::from_str_radix(s, 16).ok())
        .ok_or_else(|| bad_yaml("invalid hex escape in double-quoted YAML string"))
}

const SIMPLE_ESC_BYTES: &[u8] = b"0abtnvfre \"/\\N_LP\t";
const SIMPLE_ESC_CHARS: &[char] = &[
    '\0', '\u{0007}', '\u{0008}', '\t', '\n', '\u{000B}', '\u{000C}', '\r', '\u{001B}', ' ', '"',
    '/', '\\', '\u{0085}', '\u{00A0}', '\u{2028}', '\u{2029}', '\t',
];
const _: () = assert!(SIMPLE_ESC_BYTES.len() == SIMPLE_ESC_CHARS.len());

fn unescape_unicode_escape(inner: &str, i: &mut usize, esc: u8) -> Result<char, AppError> {
    let (digits, label) = match esc {
        b'x' => (2, "\\x"),
        b'u' => (4, "\\u"),
        b'U' => (8, "\\U"),
        _ => return Err(bad_yaml("invalid escape sequence in YAML string")),
    };
    let code = parse_hex_escape(inner, *i + 1, digits)?;
    *i += 1 + digits;
    if esc == b'u' && (0xD800..=0xDBFF).contains(&code) {
        if inner.as_bytes().get(*i..*i + 2) != Some(b"\\u") {
            return Err(bad_yaml("unpaired high surrogate in YAML string"));
        }
        let low = parse_hex_escape(inner, *i + 2, 4)?;
        if !(0xDC00..=0xDFFF).contains(&low) {
            return Err(bad_yaml("invalid low surrogate in YAML string"));
        }
        *i += 6;
        let cp = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
        return char::from_u32(cp).ok_or_else(|| bad_yaml("invalid surrogate pair in YAML string"));
    }
    char::from_u32(code).ok_or_else(|| bad_yaml(format!("invalid {label} escape in YAML string")))
}

fn unescape_quoted(raw: &str, quote: u8) -> Result<String, AppError> {
    let qch = quote as char;
    if raw.len() < 2 || !raw.starts_with(qch) || !raw.ends_with(qch) {
        return Err(bad_yaml("invalid quoted YAML string"));
    }
    let inner = &raw[1..raw.len() - 1];
    let bytes = inner.as_bytes();
    let (mut out, mut non_trim_len, mut i) = (String::with_capacity(inner.len()), 0usize, 0usize);
    while i < bytes.len() {
        let b = bytes[i];
        if b == quote {
            if quote == b'\'' && bytes.get(i + 1) == Some(&b'\'') {
                out.push('\'');
                i += 2;
                non_trim_len = out.len();
                continue;
            }
            return Err(bad_yaml("unexpected unescaped quote in YAML string"));
        }
        if matches!(b, b' ' | b'\t') {
            out.push(b as char);
            i += 1;
            continue;
        }
        if b == b'\n' {
            out.truncate(non_trim_len);
            i += 1;
            let empty = consume_flow_folded_breaks(bytes, &mut i);
            if empty == 0 {
                out.push(' ');
            } else {
                out.extend(std::iter::repeat_n('\n', empty));
            }
            non_trim_len = out.len();
            continue;
        }
        if quote == b'"' && b == b'\\' {
            i += 1;
            let Some(&esc) = bytes.get(i) else {
                return Err(bad_yaml("unterminated escape in double-quoted YAML string"));
            };
            if esc == b'\n' {
                i += 1;
                let empty = consume_flow_folded_breaks(bytes, &mut i);
                out.extend(std::iter::repeat_n('\n', empty));
            } else if let Some(pos) = SIMPLE_ESC_BYTES.iter().position(|&k| k == esc) {
                out.push(SIMPLE_ESC_CHARS[pos]);
                i += 1;
            } else {
                out.push(unescape_unicode_escape(inner, &mut i, esc)?);
            }
            non_trim_len = out.len();
            continue;
        }
        let Some(ch) = inner[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
        non_trim_len = out.len();
    }
    Ok(out)
}

fn unquote_scalar(raw: &str) -> Option<String> {
    match raw.as_bytes().first().copied()? {
        q @ (b'"' | b'\'') => unescape_quoted(raw, q).ok(),
        _ => Some(raw.to_owned()),
    }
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
    if let Some(q @ (b'"' | b'\'')) = t.as_bytes().first().copied() {
        return Ok(Value::String(unescape_quoted(t, q)?));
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

const MAX_YAML_EMIT_DEPTH: usize = 16;

/// Emits deterministic, depth-bounded (`<= 16`), round-trip-safe YAML 1.2 from a [`Value`].
pub fn json_to_yaml(value: &Value) -> String {
    let mut out = String::new();
    emit_value(value, 0, 0, true, &mut out);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn emit_value(val: &Value, indent: usize, depth: usize, is_root: bool, out: &mut String) {
    if depth >= MAX_YAML_EMIT_DEPTH {
        out.push_str(&serde_json::to_string(val).unwrap_or_else(|_| "null".to_owned()));
        return;
    }
    match val {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => emit_string(s, indent, out),
        Value::Array(items) if items.is_empty() => out.push_str("[]"),
        Value::Array(items) => emit_array(items, indent, depth, out),
        Value::Object(map) if map.is_empty() => out.push_str("{}"),
        Value::Object(map) => emit_object(map, indent, depth, is_root, out),
    }
}

fn emit_object(
    map: &Map<String, Value>,
    indent: usize,
    depth: usize,
    is_root: bool,
    out: &mut String,
) {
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
        emit_map_entry(key, &map[*key], indent, depth, out);
    }
}

fn emit_map_entry(key: &str, val: &Value, indent: usize, depth: usize, out: &mut String) {
    out.push_str(&format_yaml_key(key));
    match val {
        Value::Object(m) if !m.is_empty() && depth + 1 < MAX_YAML_EMIT_DEPTH => {
            out.push_str(":\n");
            push_indent(out, indent + 2);
            emit_object(m, indent + 2, depth + 1, false, out);
        }
        Value::Array(arr) if !arr.is_empty() && depth + 1 < MAX_YAML_EMIT_DEPTH => {
            out.push_str(":\n");
            push_indent(out, indent + 2);
            emit_array(arr, indent + 2, depth + 1, out);
        }
        Value::String(s) if can_emit_block_scalar(s) => {
            out.push_str(": ");
            emit_block_scalar(s, indent + 2, out);
        }
        _ => {
            out.push_str(": ");
            emit_value(val, indent + 2, depth + 1, false, out);
        }
    }
}

fn emit_array(items: &[Value], indent: usize, depth: usize, out: &mut String) {
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
            push_indent(out, indent);
        }
        match item {
            Value::Object(m) if !m.is_empty() && depth + 1 < MAX_YAML_EMIT_DEPTH => {
                out.push_str("- ");
                emit_object(m, indent + 2, depth + 1, false, out);
            }
            Value::Array(sub) if !sub.is_empty() && depth + 1 < MAX_YAML_EMIT_DEPTH => {
                out.push_str("-\n");
                push_indent(out, indent + 2);
                emit_array(sub, indent + 2, depth + 1, out);
            }
            Value::String(s) if can_emit_block_scalar(s) => {
                out.push_str("- ");
                emit_block_scalar(s, indent + 2, out);
            }
            _ => {
                out.push_str("- ");
                emit_value(item, indent + 2, depth + 1, false, out);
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
    const RESERVED: &[&str] = &[
        "true", "false", "yes", "no", "on", "off", "y", "n", "null", "~", ".inf", "+.inf", "-.inf",
        ".nan",
    ];
    RESERVED.contains(&lower.as_str())
        || s.parse::<i64>().is_ok()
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

    #[test]
    fn parses_multiline_plain_scalars_in_mappings_and_sequences_with_blank_line_folding() {
        let yaml = r#"
apiVersion: v1
entries:
  ingress-nginx:
  - apiVersion: v2
    description: Ingress controller for Kubernetes using NGINX as a reverse proxy
      and load balancer
    notes: First paragraph
      continues on next line

      Second paragraph


      Third paragraph
    apostrophe: Don't break on NGINX's apostrophe
      and keep folding https://kubernetes.github.io/ingress-nginx
    nextLinePlain:
      starts on next indented line
      and continues cleanly
    keywords:
    - ingress controller for kubernetes
      using nginx as a reverse proxy
    - plain item # trailing comment ends plain scalar
    version: 4.15.1
  - description: First key in sequence mapping wraps
      across a continuation line
    name: second-entry
"#;
        let parsed = parse_yaml_or_json(yaml).unwrap();
        let entry = &parsed["entries"]["ingress-nginx"][0];
        assert_eq!(
            parsed["entries"]["ingress-nginx"][1]["description"],
            "First key in sequence mapping wraps across a continuation line"
        );
        assert_eq!(
            parsed["entries"]["ingress-nginx"][1]["name"],
            "second-entry"
        );
        assert_eq!(
            entry["description"],
            "Ingress controller for Kubernetes using NGINX as a reverse proxy and load balancer"
        );
        assert_eq!(
            entry["notes"],
            "First paragraph continues on next line\nSecond paragraph\n\nThird paragraph"
        );
        assert_eq!(
            entry["apostrophe"],
            "Don't break on NGINX's apostrophe and keep folding https://kubernetes.github.io/ingress-nginx"
        );
        assert_eq!(
            entry["nextLinePlain"],
            "starts on next indented line and continues cleanly"
        );
        assert_eq!(
            entry["keywords"][0],
            "ingress controller for kubernetes using nginx as a reverse proxy"
        );
        assert_eq!(entry["keywords"][1], "plain item");
        assert_eq!(entry["version"], "4.15.1");

        // Bad indentation of a mapping key must still be rejected (not swallowed as plain continuation).
        assert!(parse_yaml_or_json("a: 1\n  b: 2\n").is_err());
        // Comment-only line terminates plain scalar so indented line after it is invalid.
        assert!(parse_yaml_or_json("a: hello\n# comment\n  world\n").is_err());
        // Inline comment terminates plain scalar.
        assert!(parse_yaml_or_json("a: hello # cmt\n  world\n").is_err());
    }

    #[test]
    fn parses_multiline_double_and_single_quoted_scalars_and_yaml_escapes() {
        let yaml = concat!(
            "annotations:\n",
            "  artifacthub.io/changes: \"- \\\"#8219 Some change\\n  \\   Add keepalive\\\"\\n- \\\"next\\\"\"\n",
            "  wrapped_double: \"- \\\"#8219 Some change\\n\\\n",
            "    \\   Add keepalive\\\"\\n\n",
            "    # hash inside double quotes\n",
            "\n",
            "    second para\" # trailing comment stripped\n",
            "  escaped_slash_eol: \"path\\\\\n",
            "    next\"\n",
            "  space_before_cont: \"hello \\\n",
            "    world\"\n",
            "  wrapped_single: 'it''s a multi-line\n",
            "    # hash inside single quotes\n",
            "    with literal \\n backslash\n",
            "\n",
            "    second para' # trailing comment stripped\n",
            "items:\n",
            "- \"seq double\n",
            "  continued\"\n",
            "- 'seq single\n",
            "  ''quoted'' continued'\n",
        );
        let parsed = parse_yaml_or_json(yaml).unwrap();
        let ann = &parsed["annotations"];
        assert_eq!(
            ann["artifacthub.io/changes"],
            "- \"#8219 Some change\n     Add keepalive\"\n- \"next\""
        );
        assert_eq!(
            ann["wrapped_double"],
            "- \"#8219 Some change\n   Add keepalive\"\n # hash inside double quotes\nsecond para"
        );
        assert_eq!(ann["escaped_slash_eol"], "path\\ next");
        assert_eq!(ann["space_before_cont"], "hello world");
        assert_eq!(
            ann["wrapped_single"],
            "it's a multi-line # hash inside single quotes with literal \\n backslash\nsecond para"
        );
        assert_eq!(parsed["items"][0], "seq double continued");
        assert_eq!(parsed["items"][1], "seq single 'quoted' continued");

        // Unterminated quotes and invalid escapes must fail closed.
        assert!(parse_yaml_or_json("a: \"unterminated\n  line\n").is_err());
        assert!(parse_yaml_or_json("a: 'unterminated\n  line\n").is_err());
        assert!(parse_yaml_or_json("a: \"bad \\q escape\"\n").is_err());
        assert!(parse_yaml_or_json("a: \"unterminated\n---\nb: 2\n").is_err());

        // Comments containing unmatched quotes must never trigger multi-line quote mode.
        let doc_cmt = parse_yaml_or_json("--- # source: \"chart\napiVersion: v1\n").unwrap();
        assert_eq!(doc_cmt["apiVersion"], "v1");
        let seq_cmt = parse_yaml_or_json("args:\n- --foo # ref: \"123\n- --bar=\"baz\"\n").unwrap();
        assert_eq!(seq_cmt["args"][0], "--foo");
        assert_eq!(seq_cmt["args"][1], "--bar=\"baz\"");

        // Multi-byte UTF-8, surrogate pairs, and malformed UTF-8 escapes must never panic.
        let utf8 = parse_yaml_or_json("msg: \"café 🚀\n  日本語\\uD83D\\uDE80\"\n").unwrap();
        assert_eq!(utf8["msg"], "café 🚀 日本語🚀");
        assert!(parse_yaml_or_json("a: \"\\é\"\n").is_err());
        assert!(parse_yaml_or_json("a: \"\\u12é\"\n").is_err());
    }
}
