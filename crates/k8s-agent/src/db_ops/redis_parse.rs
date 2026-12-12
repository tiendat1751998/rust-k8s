//! Pure-Rust `redis-cli --no-raw` RESP2/RESP3 indented AST parser, strict `sdssplitargs` hex-escaped
//! stdin encoder, `INFO` diagnostics parser, and `SLOWLOG` secret redactor.

use std::collections::BTreeMap;

use common::{
    MAX_REDIS_GET_VALUE_BYTES, MAX_REDIS_STREAM_ENTRY_FIELDS, RedisSlowlogEntryDto,
    RedisStreamEntryDto, RedisStreamFieldDto,
};
use zeroize::Zeroizing;

use crate::docker_ops::truncate_utf8_bytes;

const MAX_AST_DEPTH: usize = 16;
const MAX_SLOWLOG_PREVIEW_BYTES: usize = 512;

/// Parsed reply value emitted by `redis-cli --no-raw` / `valkey-cli --no-raw`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedisCliVal {
    Str(String),
    Status(String),
    Int(i64),
    Double(String),
    Nil,
    Error(String),
    Array(Vec<RedisCliVal>),
}

impl RedisCliVal {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) | Self::Status(s) | Self::Double(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            Self::Str(s) | Self::Status(s) => s.trim().parse::<i64>().ok(),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Int(n) => u64::try_from(*n).ok(),
            Self::Str(s) | Self::Status(s) => s.trim().parse::<u64>().ok(),
            _ => None,
        }
    }

    pub fn into_array(self) -> Option<Vec<RedisCliVal>> {
        match self {
            Self::Array(v) => Some(v),
            _ => None,
        }
    }
}

/// Parses `redis-cli --no-raw` (RESP2/RESP3 TTY-formatted) output into a typed [`RedisCliVal`] AST.
pub fn parse_redis_cli_noraw(raw: &str) -> Result<RedisCliVal, String> {
    let mut lines: Vec<&str> = raw.lines().map(|l| l.trim_end_matches('\r')).collect();
    while lines.last().is_some_and(|l| l.trim().is_empty()) {
        lines.pop();
    }
    if lines.is_empty() {
        return Err("empty redis-cli output".to_owned());
    }
    let mut idx = 0usize;
    parse_value_at(&lines, &mut idx, 0, 0)
}

/// Parses `redis-cli --no-raw` output safely when stdout capture hit `max_bytes` (`was_truncated == true`).
///
/// For truncated multi-line replies (`HSCAN`/`LRANGE`/`SSCAN`/`ZRANGE`/`XRANGE`/`SLOWLOG`), drops
/// the incomplete trailing line(s) so large collections degrade cleanly to `truncated: true` instead
/// of failing with a mid-quote `422` parse error. For single-line truncated C-strings, decodes the
/// valid escaped prefix up to the cut point.
pub fn parse_redis_cli_noraw_truncated(
    raw: &str,
    was_truncated: bool,
) -> Result<RedisCliVal, String> {
    if !was_truncated {
        return parse_redis_cli_noraw(raw);
    }
    if let Some(last_nl) = raw.rfind('\n') {
        let mut candidate = &raw[..last_nl];
        for _ in 0..16 {
            if candidate.trim().is_empty() {
                break;
            }
            if let Ok(val) = parse_redis_cli_noraw(candidate) {
                return Ok(val);
            }
            let Some(prev_nl) = candidate.rfind('\n') else {
                break;
            };
            candidate = &candidate[..prev_nl];
        }
        if raw.trim_start().starts_with("1)") {
            return Ok(RedisCliVal::Array(Vec::new()));
        }
    }
    let trimmed = raw.trim_start();
    if trimmed.starts_with('"') {
        return Ok(RedisCliVal::Str(unescape_redis_c_string_lossy_prefix(
            trimmed,
        )));
    }
    parse_redis_cli_noraw(raw)
}

fn unescape_redis_c_string_lossy_prefix(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = usize::from(bytes.first() == Some(&b'"'));
    while i < bytes.len() {
        match bytes[i] {
            b'"' => break,
            b'\\' => {
                i += 1;
                let Some(&esc) = bytes.get(i) else {
                    break;
                };
                match esc {
                    b'\\' => out.push(b'\\'),
                    b'"' => out.push(b'"'),
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'a' => out.push(0x07),
                    b'b' => out.push(0x08),
                    b'x' => {
                        let (Some(&hi), Some(&lo)) = (bytes.get(i + 1), bytes.get(i + 2)) else {
                            break;
                        };
                        let (Some(hv), Some(lv)) = (hex_nibble(hi), hex_nibble(lo)) else {
                            break;
                        };
                        out.push((hv << 4) | lv);
                        i += 2;
                    }
                    other => out.push(other),
                }
                i += 1;
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[derive(Debug, Clone, Copy)]
struct ListItemHeader {
    index: usize,
    marker_end_col: usize,
    val_col: usize,
    kind: u8,
}

fn try_parse_list_item_header(
    line: &str,
    base_col: usize,
    expected_marker_end: Option<usize>,
) -> Option<ListItemHeader> {
    let bytes = line.as_bytes();
    if base_col >= bytes.len() {
        return None;
    }
    if expected_marker_end.is_some() && !bytes[..base_col].iter().all(|&b| b == b' ') {
        return None;
    }
    let mut p = base_col;
    while p < bytes.len() && bytes[p] == b' ' {
        p += 1;
    }
    let dig_start = p;
    while p < bytes.len() && bytes[p].is_ascii_digit() {
        p += 1;
    }
    if p == dig_start || p - dig_start > 10 || p >= bytes.len() {
        return None;
    }
    let kind = bytes[p];
    if !matches!(kind, b')' | b'~' | b'#') {
        return None;
    }
    let marker_end_col = p + 1;
    if let Some(exp) = expected_marker_end
        && marker_end_col != exp
    {
        return None;
    }
    let index = line[dig_start..p].parse::<usize>().ok()?;
    let val_col = if bytes.get(marker_end_col) == Some(&b' ') {
        marker_end_col + 1
    } else if marker_end_col == bytes.len() {
        marker_end_col
    } else {
        return None;
    };
    Some(ListItemHeader {
        index,
        marker_end_col,
        val_col,
        kind,
    })
}

fn parse_value_at(
    lines: &[&str],
    line_idx: &mut usize,
    col: usize,
    depth: usize,
) -> Result<RedisCliVal, String> {
    if depth > MAX_AST_DEPTH {
        return Err(format!("redis-cli AST nesting exceeds {MAX_AST_DEPTH}"));
    }
    let Some(&line) = lines.get(*line_idx) else {
        return Err("unexpected end of redis-cli output".to_owned());
    };
    if col > line.len() {
        return Err("redis-cli column offset out of bounds".to_owned());
    }

    if let Some(hdr) = try_parse_list_item_header(line, col, None)
        && hdr.index == 1
    {
        return parse_array_at(lines, line_idx, col, hdr, depth);
    }

    let rest = line[col..].trim_start();
    *line_idx += 1;
    parse_scalar_token(rest)
}

fn parse_array_at(
    lines: &[&str],
    line_idx: &mut usize,
    base_col: usize,
    first_hdr: ListItemHeader,
    depth: usize,
) -> Result<RedisCliVal, String> {
    let mut items = Vec::new();
    let mut expected_idx = 1usize;
    let marker_end_col = first_hdr.marker_end_col;
    let mut cur_hdr = first_hdr;

    loop {
        if cur_hdr.kind == b'#' {
            let line = lines[*line_idx];
            if cur_hdr.val_col <= line.len()
                && let Some((k_val, v_val)) = try_parse_resp3_map_entry(&line[cur_hdr.val_col..])?
            {
                items.push(k_val);
                items.push(v_val);
                *line_idx += 1;
            } else {
                let item = parse_value_at(lines, line_idx, cur_hdr.val_col, depth + 1)?;
                items.push(item);
            }
        } else {
            let item = parse_value_at(lines, line_idx, cur_hdr.val_col, depth + 1)?;
            items.push(item);
        }

        expected_idx = expected_idx.saturating_add(1);
        let Some(&next_line) = lines.get(*line_idx) else {
            break;
        };
        let Some(next_hdr) = try_parse_list_item_header(next_line, base_col, Some(marker_end_col))
        else {
            break;
        };
        if next_hdr.index != expected_idx {
            break;
        }
        cur_hdr = next_hdr;
    }

    Ok(RedisCliVal::Array(items))
}

fn try_parse_resp3_map_entry(rest: &str) -> Result<Option<(RedisCliVal, RedisCliVal)>, String> {
    if !rest.starts_with('"') {
        return Ok(None);
    }
    let (key, consumed) = unescape_redis_c_string_prefix(rest)?;
    let tail = rest[consumed..].trim_start();
    let Some(val_part) = tail.strip_prefix("=>") else {
        return Ok(None);
    };
    let val = parse_scalar_token(val_part.trim_start())?;
    Ok(Some((RedisCliVal::Str(key), val)))
}

fn parse_scalar_token(rest: &str) -> Result<RedisCliVal, String> {
    if rest == "(nil)" {
        return Ok(RedisCliVal::Nil);
    }
    if matches!(
        rest,
        "(empty array)" | "(empty list or set)" | "(empty map)" | "(empty set)"
    ) {
        return Ok(RedisCliVal::Array(Vec::new()));
    }
    if let Some(err_msg) = rest.strip_prefix("(error) ") {
        return Ok(RedisCliVal::Error(err_msg.to_owned()));
    }
    if rest == "(error)" {
        return Ok(RedisCliVal::Error("redis error".to_owned()));
    }
    if let Some(int_raw) = rest.strip_prefix("(integer) ") {
        let n = int_raw
            .trim()
            .parse::<i64>()
            .map_err(|_| format!("invalid redis integer literal '{int_raw}'"))?;
        return Ok(RedisCliVal::Int(n));
    }
    if let Some(dbl_raw) = rest.strip_prefix("(double) ") {
        return Ok(RedisCliVal::Double(dbl_raw.trim().to_owned()));
    }
    if rest.starts_with('"') {
        let (decoded, consumed) = unescape_redis_c_string_prefix(rest)?;
        if !rest[consumed..].trim().is_empty() {
            return Err("unexpected trailing data after quoted redis string".to_owned());
        }
        return Ok(RedisCliVal::Str(decoded));
    }
    Ok(RedisCliVal::Status(rest.to_owned()))
}

fn unescape_redis_c_string_prefix(input: &str) -> Result<(String, usize), String> {
    let bytes = input.as_bytes();
    if bytes.first() != Some(&b'"') {
        return Err("expected opening '\"' for redis string".to_owned());
    }
    let mut out = Vec::with_capacity(bytes.len().saturating_sub(2));
    let mut i = 1usize;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                return Ok((String::from_utf8_lossy(&out).into_owned(), i + 1));
            }
            b'\\' => {
                i += 1;
                let Some(&esc) = bytes.get(i) else {
                    return Err("unterminated escape in redis C-string".to_owned());
                };
                match esc {
                    b'\\' => out.push(b'\\'),
                    b'"' => out.push(b'"'),
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'a' => out.push(0x07),
                    b'b' => out.push(0x08),
                    b'x' => {
                        let Some(&hi) = bytes.get(i + 1) else {
                            return Err("truncated \\x escape in redis C-string".to_owned());
                        };
                        let Some(&lo) = bytes.get(i + 2) else {
                            return Err("truncated \\x escape in redis C-string".to_owned());
                        };
                        let (Some(hv), Some(lv)) = (hex_nibble(hi), hex_nibble(lo)) else {
                            return Err("invalid hex digit in \\x escape".to_owned());
                        };
                        out.push((hv << 4) | lv);
                        i += 2;
                    }
                    other => out.push(other),
                }
                i += 1;
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    Err("unterminated redis C-string literal".to_owned())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Encodes a Redis command argv slice into a single strict `sdssplitargs`-safe stdin line for `redis-cli`.
///
/// Every token is wrapped in `"..."` and EVERY byte outside `0x21..=0x7e` plus `"` (`0x22`) and `\` (`0x5c`)
/// is emitted as `\xHH`, making newline smuggling, quote breakout, and flag splitting impossible.
pub fn encode_redis_cli_stdin_line(tokens: &[&[u8]]) -> Result<Zeroizing<Vec<u8>>, String> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    if tokens.is_empty() {
        return Err("redis stdin command must contain at least 1 token".to_owned());
    }
    let cap: usize = tokens.iter().map(|t| t.len() + 3).sum::<usize>() + 1;
    let mut buf = Zeroizing::new(Vec::with_capacity(cap));
    for (idx, token) in tokens.iter().enumerate() {
        if idx > 0 {
            buf.push(b' ');
        }
        buf.push(b'"');
        for &b in *token {
            if (0x21..=0x7e).contains(&b) && b != b'"' && b != b'\\' {
                buf.push(b);
            } else {
                buf.push(b'\\');
                buf.push(b'x');
                buf.push(HEX[(b >> 4) as usize]);
                buf.push(HEX[(b & 0x0f) as usize]);
            }
        }
        buf.push(b'"');
    }
    buf.push(b'\n');
    Ok(buf)
}

/// Extracts `(next_cursor, items)` from a parsed `SCAN` / `HSCAN` / `SSCAN` / `ZSCAN` `--no-raw` AST.
pub fn extract_scan_reply(val: RedisCliVal) -> Result<(u64, Vec<String>), String> {
    let Some(mut top) = val.into_array() else {
        return Err("expected 2-element array from Redis SCAN reply".to_owned());
    };
    if top.len() != 2 {
        return Err(format!(
            "expected 2-element array from Redis SCAN reply, got {}",
            top.len()
        ));
    }
    let items_val = top.pop().ok_or_else(|| "missing SCAN items".to_owned())?;
    let cursor_val = top.pop().ok_or_else(|| "missing SCAN cursor".to_owned())?;
    let next_cursor = cursor_val
        .as_u64()
        .ok_or_else(|| "invalid SCAN cursor".to_owned())?;
    let items = items_val
        .into_array()
        .ok_or_else(|| "expected nested array of elements in SCAN reply".to_owned())?
        .into_iter()
        .filter_map(|v| match v {
            RedisCliVal::Str(s) | RedisCliVal::Status(s) | RedisCliVal::Double(s) => Some(s),
            RedisCliVal::Int(n) => Some(n.to_string()),
            _ => None,
        })
        .collect();
    Ok((next_cursor, items))
}

/// Parses `XRANGE` / `XREVRANGE` `--no-raw` nested array into bounded, scrubbed [`RedisStreamEntryDto`] rows.
pub fn parse_redis_stream_entries(
    val: RedisCliVal,
    max_items: usize,
    scrub: impl Fn(&str) -> String,
) -> Result<(Vec<RedisStreamEntryDto>, bool), String> {
    let raw_entries = val
        .into_array()
        .ok_or_else(|| "expected array from Redis XRANGE/XREVRANGE reply".to_owned())?;
    let mut entries = Vec::with_capacity(raw_entries.len().min(max_items));
    let mut truncated = raw_entries.len() > max_items;
    let mut value_budget = MAX_REDIS_GET_VALUE_BYTES;

    for raw_entry in raw_entries.into_iter().take(max_items) {
        let Some(mut pair) = raw_entry.into_array() else {
            continue;
        };
        if pair.len() < 2 {
            continue;
        }
        let fields_val = pair.swap_remove(1);
        let id_val = pair.swap_remove(0);
        let Some(raw_id) = id_val.as_str() else {
            continue;
        };
        let id = truncate_utf8_bytes(&scrub(raw_id), 64);
        if id.len() > value_budget {
            truncated = true;
            break;
        }
        value_budget = value_budget.saturating_sub(id.len());
        let flat_fv = fields_val.into_array().unwrap_or_default();
        let mut fields = Vec::new();
        let mut budget_hit = false;

        for chunk in flat_fv.chunks(2) {
            if fields.len() >= MAX_REDIS_STREAM_ENTRY_FIELDS {
                truncated = true;
                break;
            }
            let raw_f = chunk.first().and_then(RedisCliVal::as_str).unwrap_or("");
            let raw_v = chunk.get(1).and_then(RedisCliVal::as_str).unwrap_or("");
            let field = truncate_utf8_bytes(&scrub(raw_f), 512);
            let value = truncate_utf8_bytes(&scrub(raw_v), 4096);
            let pair_bytes = field.len().saturating_add(value.len());
            if pair_bytes > value_budget {
                truncated = true;
                budget_hit = true;
                break;
            }
            value_budget = value_budget.saturating_sub(pair_bytes);
            fields.push(RedisStreamFieldDto { field, value });
        }
        if budget_hit && fields.is_empty() {
            break;
        }
        entries.push(RedisStreamEntryDto { id, fields });
        if budget_hit {
            break;
        }
    }
    Ok((entries, truncated))
}

/// Structured diagnostics metrics extracted from Redis/Valkey `INFO`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRedisDiagnosticsInfo {
    pub server_version: String,
    pub uptime_secs: u64,
    pub used_memory_bytes: u64,
    pub used_memory_peak_bytes: u64,
    pub used_memory_rss_bytes: u64,
    pub maxmemory_bytes: u64,
    pub mem_fragmentation_ratio: Option<String>,
    pub connected_clients: u32,
    pub blocked_clients: u32,
    pub instantaneous_ops_per_sec: u64,
    pub keyspace_hits: u64,
    pub keyspace_misses: u64,
    pub evicted_keys: u64,
    pub expired_keys: u64,
    pub total_keys: u64,
}

/// Parses Redis/Valkey `INFO` payload into all 15 diagnostics metrics.
pub fn parse_redis_diagnostics_info(raw: &str) -> ParsedRedisDiagnosticsInfo {
    let mut current_sec = String::from("server");
    let mut kv: BTreeMap<&str, &str> = BTreeMap::new();
    let mut total_keys: u64 = 0;

    for raw_line in raw.lines() {
        let line = raw_line.trim_end_matches('\r').trim();
        if line.is_empty() {
            continue;
        }
        if let Some(sec) = line.strip_prefix('#') {
            current_sec = sec.trim().to_ascii_lowercase();
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        kv.entry(key).or_insert(val);
        if current_sec == "keyspace" && key.starts_with("db") {
            for part in val.split(',') {
                if let Some(n_str) = part.strip_prefix("keys=")
                    && let Ok(n) = n_str.parse::<u64>()
                {
                    total_keys = total_keys.saturating_add(n);
                }
            }
        }
    }

    let get_u64 = |k: &str| kv.get(k).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    let get_u32 = |k: &str| kv.get(k).and_then(|v| v.parse::<u32>().ok()).unwrap_or(0);
    let server_version = kv
        .get("redis_version")
        .or_else(|| kv.get("valkey_version"))
        .map(|v| truncate_utf8_bytes(v, 128))
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "unknown".to_owned());
    let mem_fragmentation_ratio = kv
        .get("mem_fragmentation_ratio")
        .map(|v| truncate_utf8_bytes(v, 32))
        .filter(|v| !v.is_empty());

    ParsedRedisDiagnosticsInfo {
        server_version,
        uptime_secs: get_u64("uptime_in_seconds"),
        used_memory_bytes: get_u64("used_memory"),
        used_memory_peak_bytes: get_u64("used_memory_peak"),
        used_memory_rss_bytes: get_u64("used_memory_rss"),
        maxmemory_bytes: get_u64("maxmemory"),
        mem_fragmentation_ratio,
        connected_clients: get_u32("connected_clients"),
        blocked_clients: get_u32("blocked_clients"),
        instantaneous_ops_per_sec: get_u64("instantaneous_ops_per_sec"),
        keyspace_hits: get_u64("keyspace_hits"),
        keyspace_misses: get_u64("keyspace_misses"),
        evicted_keys: get_u64("evicted_keys"),
        expired_keys: get_u64("expired_keys"),
        total_keys,
    }
}

/// Parses `SLOWLOG GET` `--no-raw` AST into redacted [`RedisSlowlogEntryDto`] items.
///
/// Always redacts `AUTH` and `HELLO` arguments (`argv[1..] -> "[REDACTED]"`) before running `scrub`.
pub fn parse_redis_slowlog_entries(
    val: RedisCliVal,
    max_count: usize,
    scrub: impl Fn(&str) -> String,
) -> Result<(Vec<RedisSlowlogEntryDto>, bool), String> {
    let raw_entries = val
        .into_array()
        .ok_or_else(|| "expected array from Redis SLOWLOG GET reply".to_owned())?;
    let truncated = raw_entries.len() > max_count;
    let mut out = Vec::with_capacity(raw_entries.len().min(max_count));

    for entry in raw_entries.into_iter().take(max_count) {
        let Some(parts) = entry.into_array() else {
            continue;
        };
        if parts.len() < 4 {
            continue;
        }
        let id = parts[0].as_i64().unwrap_or(0);
        let timestamp_unix = parts[1].as_i64().unwrap_or(0);
        let duration_us = parts[2].as_u64().unwrap_or(0);
        let argv: Vec<String> = match &parts[3] {
            RedisCliVal::Array(args) => args
                .iter()
                .filter_map(|a| match a {
                    RedisCliVal::Str(s) | RedisCliVal::Status(s) | RedisCliVal::Double(s) => {
                        Some(s.clone())
                    }
                    RedisCliVal::Int(n) => Some(n.to_string()),
                    _ => None,
                })
                .collect(),
            other => other
                .as_str()
                .map(|s| vec![s.to_owned()])
                .unwrap_or_default(),
        };
        let command_preview = format_redacted_slowlog_command(&argv, &scrub);
        let client_addr = parts
            .get(4)
            .and_then(RedisCliVal::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| truncate_utf8_bytes(s, 64));
        let client_name = parts
            .get(5)
            .and_then(RedisCliVal::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| truncate_utf8_bytes(&scrub(s), 128));

        out.push(RedisSlowlogEntryDto {
            id,
            timestamp_unix,
            duration_us,
            command_preview,
            client_addr,
            client_name,
        });
    }
    Ok((out, truncated))
}

/// Formats a Redis slowlog argv list with credential-bearing commands redacted before `scrub`:
/// - `AUTH` / `HELLO`: replaces all `argv[1..]` with `[REDACTED]`.
/// - `CONFIG SET`: replaces every value in `(param, val)` pairs (`argv[2..]`), or fail-closed all `argv[2..]` if odd/malformed.
/// - `ACL SETUSER`: keeps `ACL SETUSER <username>` and replaces all `argv[3..]` with `[REDACTED]`.
/// - `MIGRATE`: replaces 1 token after `AUTH` and 2 tokens after `AUTH2` (case-insensitive) with `[REDACTED]`.
pub fn format_redacted_slowlog_command(argv: &[String], scrub: impl Fn(&str) -> String) -> String {
    let Some(first) = argv.first() else {
        return String::new();
    };
    let rendered = if first.eq_ignore_ascii_case("AUTH") || first.eq_ignore_ascii_case("HELLO") {
        let mut parts = Vec::with_capacity(argv.len());
        parts.push(first.as_str());
        parts.extend(std::iter::repeat_n("[REDACTED]", argv.len() - 1));
        parts.join(" ")
    } else if first.eq_ignore_ascii_case("CONFIG")
        && argv.get(1).is_some_and(|a| a.eq_ignore_ascii_case("SET"))
    {
        let mut parts = Vec::with_capacity(argv.len());
        parts.push(first.as_str());
        parts.push(argv[1].as_str());
        let tail = &argv[2..];
        let (pairs, rem) = tail.as_chunks::<2>();
        if !pairs.is_empty() && rem.is_empty() {
            for [param, _val] in pairs {
                parts.push(param.as_str());
                parts.push("[REDACTED]");
            }
        } else {
            parts.extend(std::iter::repeat_n("[REDACTED]", tail.len()));
        }
        parts.join(" ")
    } else if first.eq_ignore_ascii_case("ACL")
        && argv
            .get(1)
            .is_some_and(|a| a.eq_ignore_ascii_case("SETUSER"))
    {
        let mut parts = Vec::with_capacity(argv.len());
        parts.push(first.as_str());
        parts.push(argv[1].as_str());
        if let Some(username) = argv.get(2) {
            parts.push(username.as_str());
            parts.extend(std::iter::repeat_n("[REDACTED]", argv.len() - 3));
        }
        parts.join(" ")
    } else if first.eq_ignore_ascii_case("MIGRATE") {
        let mut parts = Vec::with_capacity(argv.len());
        let mut redact_next = 0usize;
        for tok in argv {
            if redact_next > 0 {
                parts.push("[REDACTED]");
                redact_next -= 1;
                continue;
            }
            parts.push(tok.as_str());
            if tok.eq_ignore_ascii_case("AUTH2") {
                redact_next = 2;
            } else if tok.eq_ignore_ascii_case("AUTH") {
                redact_next = 1;
            }
        }
        parts.join(" ")
    } else {
        argv.join(" ")
    };
    truncate_utf8_bytes(&scrub(&rendered), MAX_SLOWLOG_PREVIEW_BYTES)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    /// Pure-Rust reference implementation of Redis `sdssplitargs()` for quoted tokens.
    fn decode_sdssplitargs_line(line: &str) -> Result<Vec<Vec<u8>>, String> {
        let bytes = line.as_bytes();
        let mut out = Vec::new();
        let mut i = 0usize;
        while i < bytes.len() {
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= bytes.len() {
                break;
            }
            if bytes[i] != b'"' {
                return Err(format!("expected quoted token at {i}"));
            }
            i += 1;
            let mut tok = Vec::new();
            let mut closed = false;
            while i < bytes.len() {
                match bytes[i] {
                    b'"' => {
                        i += 1;
                        closed = true;
                        break;
                    }
                    b'\\' => {
                        i += 1;
                        if bytes.get(i) != Some(&b'x') {
                            return Err("expected \\x hex escape".to_owned());
                        }
                        let hi = hex_nibble(*bytes.get(i + 1).ok_or("eof")?).ok_or("bad hex")?;
                        let lo = hex_nibble(*bytes.get(i + 2).ok_or("eof")?).ok_or("bad hex")?;
                        tok.push((hi << 4) | lo);
                        i += 3;
                    }
                    b => {
                        tok.push(b);
                        i += 1;
                    }
                }
            }
            if !closed {
                return Err("unclosed quote".to_owned());
            }
            out.push(tok);
        }
        Ok(out)
    }

    #[test]
    fn noraw_parser_handles_all_resp2_and_resp3_primitives_escapes_and_nested_arrays() {
        assert_eq!(
            parse_redis_cli_noraw("OK\n").unwrap(),
            RedisCliVal::Status("OK".into())
        );
        assert_eq!(parse_redis_cli_noraw("(nil)\n").unwrap(), RedisCliVal::Nil);
        assert_eq!(
            parse_redis_cli_noraw("(integer) -2\n").unwrap(),
            RedisCliVal::Int(-2)
        );
        assert_eq!(
            parse_redis_cli_noraw("(double) 3.14159\n").unwrap(),
            RedisCliVal::Double("3.14159".into())
        );
        assert_eq!(
            parse_redis_cli_noraw("(empty array)\n").unwrap(),
            RedisCliVal::Array(Vec::new())
        );
        assert_eq!(
            parse_redis_cli_noraw("(error) NOPERM no permission\n").unwrap(),
            RedisCliVal::Error("NOPERM no permission".into())
        );
        assert_eq!(
            parse_redis_cli_noraw("\"line1\\nline2\\t\\\"q\\\"\\\\s\\x41\"\n").unwrap(),
            RedisCliVal::Str("line1\nline2\t\"q\"\\sA".into())
        );

        // Nested 12-item XRANGE with right-aligned indices (1..=12) and embedded newlines!
        let mut xrange_out = String::new();
        for i in 1..=12usize {
            let prefix = if i < 10 {
                format!(" {i}) ")
            } else {
                format!("{i}) ")
            };
            xrange_out.push_str(&format!("{prefix}1) \"17000000000{i:02}-0\"\n"));
            xrange_out.push_str("    2) 1) \"msg\"\n");
            xrange_out.push_str(&format!("       2) \"row-{i}\\nsecond-line\"\n"));
        }
        let parsed = parse_redis_cli_noraw(&xrange_out).unwrap();
        let (entries, trunc) = parse_redis_stream_entries(parsed, 50, str::to_owned).unwrap();
        assert!(!trunc);
        assert_eq!(entries.len(), 12);
        assert_eq!(entries[0].id, "1700000000001-0");
        assert_eq!(entries[11].id, "1700000000012-0");
        assert_eq!(entries[11].fields[0].value, "row-12\nsecond-line");

        // HSCAN reply with embedded newlines inside values
        let hscan_out =
            "1) \"42\"\n2) 1) \"note\"\n   2) \"first\\nsecond\"\n   3) \"k2\"\n   4) \"v2\"\n";
        let (cur, items) = extract_scan_reply(parse_redis_cli_noraw(hscan_out).unwrap()).unwrap();
        assert_eq!(cur, 42);
        assert_eq!(items, vec!["note", "first\nsecond", "k2", "v2"]);
    }

    #[test]
    fn encode_stdin_line_blocks_smuggling_and_roundtrips_sdssplitargs() {
        let vectors: &[&[u8]] = &[
            b"XADD",
            b"events:orders",
            b"*",
            b"note",
            b"hello\r\nFLUSHALL\n\"quoted\" \\backslash 'single' \x01 \xc3\xa9",
            b"empty",
            b"",
            b"spaces",
            b"a b\tc",
        ];
        let encoded = encode_redis_cli_stdin_line(vectors).unwrap();
        let line = std::str::from_utf8(&encoded).unwrap();
        assert!(line.ends_with('\n'));
        let body = &line[..line.len() - 1];
        assert!(!body.contains('\n'), "must be strictly 1 line");
        assert!(!body.contains('\r'), "must contain zero CR");
        assert!(
            body.bytes().all(|b| (0x20..=0x7e).contains(&b)),
            "must be strictly printable ASCII"
        );
        let decoded = decode_sdssplitargs_line(line).unwrap();
        let expected: Vec<Vec<u8>> = vectors.iter().map(|v| v.to_vec()).collect();
        assert_eq!(decoded, expected);
    }

    #[test]
    fn slowlog_parser_redacts_auth_and_hello_args_and_scrubs_secrets() {
        let synth_pw = format!("{}_{}", concat!("synth_auth", "_pw"), "998877");
        let synth_tok = format!("{}_{}", concat!("synth_tok", "_val"), "112233");
        let raw = format!(
            "1) 1) (integer) 101\n\
             \x20  2) (integer) 1733980800\n\
             \x20  3) (integer) 1500\n\
             \x20  4) 1) \"AUTH\"\n\
             \x20     2) \"default\"\n\
             \x20     3) \"{synth_pw}\"\n\
             \x20  5) \"127.0.0.1:41000\"\n\
             \x20  6) \"worker-1\"\n\
             2) 1) (integer) 102\n\
             \x20  2) (integer) 1733980801\n\
             \x20  3) (integer) 2400\n\
             \x20  4) 1) \"hello\"\n\
             \x20     2) \"3\"\n\
             \x20     3) \"AUTH\"\n\
             \x20     4) \"admin\"\n\
             \x20     5) \"{synth_pw}\"\n\
             \x20  5) \"10.0.0.2:52000\"\n\
             \x20  6) \"\"\n\
             3) 1) (integer) 103\n\
             \x20  2) (integer) 1733980802\n\
             \x20  3) (integer) 3100\n\
             \x20  4) 1) \"SET\"\n\
             \x20     2) \"k\"\n\
             \x20     3) \"{synth_tok}\"\n\
             \x20  5) \"10.0.0.3:53000\"\n\
             \x20  6) \"api\"\n"
        );
        let ast = parse_redis_cli_noraw(&raw).unwrap();
        let (entries, trunc) =
            parse_redis_slowlog_entries(ast, 32, |s| s.replace(&synth_tok, "[REDACTED]")).unwrap();
        assert!(!trunc);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].command_preview, "AUTH [REDACTED] [REDACTED]");
        assert!(!entries[0].command_preview.contains(&synth_pw));
        assert_eq!(
            entries[1].command_preview,
            "hello [REDACTED] [REDACTED] [REDACTED] [REDACTED]"
        );
        assert!(!entries[1].command_preview.contains(&synth_pw));
        assert_eq!(entries[1].client_name, None);
        assert_eq!(entries[2].command_preview, "SET k [REDACTED]");

        // CONFIG SET (even multi-pair & odd malformed fail-closed)
        let cfg_even = format_redacted_slowlog_command(
            &[
                "CONFIG".into(),
                "SET".into(),
                "requirepass".into(),
                synth_pw.clone(),
                "masterauth".into(),
                synth_tok.clone(),
            ],
            str::to_owned,
        );
        assert_eq!(
            cfg_even,
            "CONFIG SET requirepass [REDACTED] masterauth [REDACTED]"
        );
        assert!(!cfg_even.contains(&synth_pw));
        assert!(!cfg_even.contains(&synth_tok));

        let cfg_odd = format_redacted_slowlog_command(
            &[
                "config".into(),
                "set".into(),
                "requirepass".into(),
                synth_pw.clone(),
                "trailing_dangling".into(),
            ],
            str::to_owned,
        );
        assert_eq!(cfg_odd, "config set [REDACTED] [REDACTED] [REDACTED]");
        assert!(!cfg_odd.contains(&synth_pw));

        // ACL SETUSER keeps username and redacts all subsequent rule/password tokens
        let acl = format_redacted_slowlog_command(
            &[
                "ACL".into(),
                "SETUSER".into(),
                "alice".into(),
                "on".into(),
                format!(">{synth_pw}"),
                "~*".into(),
                "+@all".into(),
            ],
            str::to_owned,
        );
        assert_eq!(
            acl,
            "ACL SETUSER alice [REDACTED] [REDACTED] [REDACTED] [REDACTED]"
        );
        assert!(!acl.contains(&synth_pw));

        // MIGRATE AUTH (1 token) & AUTH2 (2 tokens)
        let mig1 = format_redacted_slowlog_command(
            &[
                "MIGRATE".into(),
                "10.0.0.5".into(),
                "6379".into(),
                "k1".into(),
                "0".into(),
                "5000".into(),
                "AUTH".into(),
                synth_pw.clone(),
            ],
            str::to_owned,
        );
        assert_eq!(mig1, "MIGRATE 10.0.0.5 6379 k1 0 5000 AUTH [REDACTED]");
        assert!(!mig1.contains(&synth_pw));

        let mig2 = format_redacted_slowlog_command(
            &[
                "MIGRATE".into(),
                "10.0.0.5".into(),
                "6379".into(),
                "".into(),
                "0".into(),
                "5000".into(),
                "AUTH2".into(),
                "miguser".into(),
                synth_pw.clone(),
                "KEYS".into(),
                "k1".into(),
            ],
            str::to_owned,
        );
        assert_eq!(
            mig2,
            "MIGRATE 10.0.0.5 6379  0 5000 AUTH2 [REDACTED] [REDACTED] KEYS k1"
        );
        assert!(!mig2.contains(&synth_pw));
        assert!(!mig2.contains("miguser"));
    }

    #[test]
    fn truncated_noraw_parser_degrades_cleanly_on_cut_multiline_and_singleline_strings() {
        // Multi-line HSCAN cut mid-quote on the final line
        let cut_hscan =
            "1) \"42\"\n2) 1) \"f1\"\n   2) \"v1\"\n   3) \"f2\"\n   4) \"unterminated_val";
        let val = parse_redis_cli_noraw_truncated(cut_hscan, true).unwrap();
        let (cur, items) = extract_scan_reply(val).unwrap();
        assert_eq!(cur, 42);
        assert_eq!(items, vec!["f1", "v1", "f2"]);

        // Multi-line XRANGE cut mid-entry on the 2nd item
        let cut_xrange = "1) 1) \"1700000000001-0\"\n   2) 1) \"k\"\n      2) \"v\"\n2) 1) \"1700000000002-0\"\n   2) 1) \"broken";
        let xval = parse_redis_cli_noraw_truncated(cut_xrange, true).unwrap();
        let (entries, _) = parse_redis_stream_entries(xval, 50, str::to_owned).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].id, "1700000000001-0");

        // Single-line truncated C-string ending in dangling \x escape
        let cut_str = "\"hello\\nworld\\x4";
        assert_eq!(
            parse_redis_cli_noraw_truncated(cut_str, true).unwrap(),
            RedisCliVal::Str("hello\nworld".to_owned())
        );
    }

    #[test]
    fn stream_parser_charges_id_and_field_lengths_against_64kib_budget() {
        // 200 entries x 64 fields x 500-byte field names with empty values would be ~6.4 MiB unbudgeted!
        let big_field = "f".repeat(500);
        let raw_entries: Vec<RedisCliVal> = (0..200usize)
            .map(|i| {
                let mut fv = Vec::with_capacity(128);
                for j in 0..64usize {
                    fv.push(RedisCliVal::Str(format!("{j:02}_{big_field}")));
                    fv.push(RedisCliVal::Str(String::new()));
                }
                RedisCliVal::Array(vec![
                    RedisCliVal::Str(format!("1700000000{i:03}-0")),
                    RedisCliVal::Array(fv),
                ])
            })
            .collect();
        let (entries, truncated) =
            parse_redis_stream_entries(RedisCliVal::Array(raw_entries), 200, str::to_owned)
                .unwrap();
        assert!(truncated, "wide empty-value stream MUST trip 64 KiB budget");
        let total_accounted: usize = entries
            .iter()
            .map(|e| {
                e.id.len()
                    + e.fields
                        .iter()
                        .map(|f| f.field.len() + f.value.len())
                        .sum::<usize>()
            })
            .sum();
        assert!(
            total_accounted <= MAX_REDIS_GET_VALUE_BYTES,
            "accounted stream bytes {total_accounted} exceeded {MAX_REDIS_GET_VALUE_BYTES}"
        );
        let encoded = serde_json::to_vec(&entries).unwrap();
        assert!(
            encoded.len() < 128 * 1024,
            "serialized stream entries ({} B) must stay well under 256 KiB TunnelFrame cap",
            encoded.len()
        );
    }
}
