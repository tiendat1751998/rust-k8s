//! Pure zero-regex Nginx access/error log parsers, domain matcher, path normalizer, and bounded latency reservoir.

use chrono::{DateTime, NaiveDateTime, Utc};
use common::{InStreamRedactor, MAX_NGINX_LATENCY_SAMPLES_PER_VHOST};

use super::sanitize_single_line;

const MAX_NORMALIZED_PATH_BYTES: usize = 160;
const MAX_METHOD_BYTES: usize = 16;
const MAX_REMOTE_ADDR_BYTES: usize = 64;
const MAX_HOST_BYTES: usize = 255;

/// Parsed fields extracted from a single Nginx access log line (JSON, `combined`, or `vhost_combined`).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ParsedAccessLine {
    pub ts: Option<DateTime<Utc>>,
    pub vhost_host: Option<String>,
    pub remote_addr: Option<String>,
    pub method: Option<String>,
    pub path: Option<String>,
    pub status: Option<u16>,
    pub bytes_sent: u64,
    pub latency_ms: Option<f64>,
}

/// Parsed fields extracted from a single Nginx error log line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedErrorLine {
    pub ts: Option<DateTime<Utc>>,
    pub vhost_host: Option<String>,
    pub remote_addr: Option<String>,
    pub method: Option<String>,
    pub path: Option<String>,
}

/// Bounded deterministic reservoir sampler (cap = [`MAX_NGINX_LATENCY_SAMPLES_PER_VHOST`]) for p50/p95/p99 latency ms.
#[derive(Debug, Clone)]
pub(crate) struct LatencyReservoir {
    samples: Vec<f32>,
    seen: u64,
    rng_state: u64,
}

impl Default for LatencyReservoir {
    fn default() -> Self {
        Self {
            samples: Vec::new(),
            seen: 0,
            rng_state: 0x9e37_79b9_7f4a_7c15,
        }
    }
}

impl LatencyReservoir {
    pub(crate) fn push(&mut self, latency_ms: f64) {
        if !latency_ms.is_finite() || latency_ms < 0.0 {
            return;
        }
        let sample = latency_ms as f32;
        self.seen = self.seen.saturating_add(1);
        if self.samples.len() < MAX_NGINX_LATENCY_SAMPLES_PER_VHOST {
            self.samples.push(sample);
            return;
        }
        // Deterministic Algorithm R replacement using xorshift64 (zero RNG syscalls on hot path).
        let idx = (self.next_u64() % self.seen) as usize;
        if idx < self.samples.len() {
            self.samples[idx] = sample;
        }
    }

    pub(crate) fn percentiles(&self) -> (Option<f64>, Option<f64>, Option<f64>) {
        if self.samples.is_empty() {
            return (None, None, None);
        }
        let mut sorted = self.samples.clone();
        sorted.sort_by(|a, b| a.total_cmp(b));
        (
            Some(percentile_sorted(&sorted, 0.50)),
            Some(percentile_sorted(&sorted, 0.95)),
            Some(percentile_sorted(&sorted, 0.99)),
        )
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.rng_state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng_state = x;
        x
    }
}

fn percentile_sorted(sorted: &[f32], q: f64) -> f64 {
    let n = sorted.len();
    if n == 1 {
        return round2(f64::from(sorted[0]));
    }
    let rank = ((n - 1) as f64 * q).clamp(0.0, (n - 1) as f64);
    let lo = rank.floor() as usize;
    let hi = rank.ceil() as usize;
    let frac = rank - (lo as f64);
    let val = f64::from(sorted[lo]) * (1.0 - frac) + f64::from(sorted[hi]) * frac;
    round2(val)
}

pub(crate) fn round2(v: f64) -> f64 {
    if !v.is_finite() {
        return 0.0;
    }
    (v * 100.0).round() / 100.0
}

/// Normalizes a Host / `server_name` token: lowercases, strips optional `:port` (preserving IPv6 brackets), trims trailing dot.
pub(crate) fn normalize_host_header(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches(|c| matches!(c, '"' | '\''));
    if trimmed.is_empty() || trimmed == "-" || trimmed == "_" {
        return None;
    }
    let host_part = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split_once(']').map(|(ip, _)| ip).unwrap_or(trimmed)
    } else if let Some((h, port_str)) = trimmed.rsplit_once(':') {
        if !h.contains(':') && port_str.bytes().all(|b| b.is_ascii_digit()) {
            h
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    let clean = sanitize_single_line(host_part, MAX_HOST_BYTES)
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if clean.is_empty() || clean == "-" || clean == "_" {
        None
    } else {
        Some(clean)
    }
}

/// Returns `true` when `host` matches one of a vhost's `server_names` (exact, `*.domain`, or `.domain`; ignores catch-all `_`).
pub(crate) fn host_matches_server_names(host: &str, server_names: &[String]) -> bool {
    let Some(norm_host) = normalize_host_header(host) else {
        return false;
    };
    for name in server_names {
        let pat = name.trim().trim_end_matches('.').to_ascii_lowercase();
        if pat.is_empty() || pat == "_" || pat == "*" {
            continue;
        }
        if pat == norm_host {
            return true;
        }
        if let Some(suffix) = pat.strip_prefix("*.") {
            if norm_host.len() > suffix.len()
                && norm_host.ends_with(suffix)
                && norm_host.as_bytes()[norm_host.len() - suffix.len() - 1] == b'.'
            {
                return true;
            }
        } else if let Some(suffix) = pat.strip_prefix('.')
            && (norm_host == suffix
                || (norm_host.len() > suffix.len()
                    && norm_host.ends_with(suffix)
                    && norm_host.as_bytes()[norm_host.len() - suffix.len() - 1] == b'.'))
        {
            return true;
        }
    }
    false
}

/// Strips query string (`?`) and fragment (`#`) and scrubs secrets for bounded `top_paths` aggregation.
pub(crate) fn normalize_top_path(raw: &str) -> String {
    let without_query = raw.split(['?', '#']).next().unwrap_or(raw).trim();
    let scrubbed = InStreamRedactor::redact_str(without_query);
    let clean = sanitize_single_line(&scrubbed, MAX_NORMALIZED_PATH_BYTES);
    if clean.is_empty() {
        "/".to_owned()
    } else {
        clean
    }
}

/// Parses a single Nginx access log line (JSON object OR `combined` / `vhost_combined` text format).
pub(crate) fn parse_access_log_line(raw: &str) -> Option<ParsedAccessLine> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('{') {
        return parse_json_access_line(trimmed);
    }
    parse_clf_access_line(trimmed)
}

fn parse_json_access_line(line: &str) -> Option<ParsedAccessLine> {
    let val: serde_json::Value = serde_json::from_str(line).ok()?;
    let obj = val.as_object()?;

    let ts = ["time_iso8601", "ts", "timestamp", "time", "time_local"]
        .iter()
        .find_map(|k| obj.get(*k).and_then(parse_json_timestamp));
    let vhost_host = ["host", "http_host", "server_name", "vhost"]
        .iter()
        .find_map(|k| obj.get(*k).and_then(|v| v.as_str()))
        .and_then(normalize_host_header);
    let remote_addr = ["remote_addr", "client_ip", "remote_ip", "ip"]
        .iter()
        .find_map(|k| obj.get(*k).and_then(|v| v.as_str()))
        .map(|s| sanitize_single_line(s, MAX_REMOTE_ADDR_BYTES))
        .filter(|s| !s.is_empty() && s != "-");
    let status = obj
        .get("status")
        .and_then(parse_json_u64)
        .and_then(|n| u16::try_from(n).ok())
        .filter(|&s| (100..=599).contains(&s));
    let bytes_sent = ["body_bytes_sent", "bytes_sent", "bytes"]
        .iter()
        .find_map(|k| obj.get(*k).and_then(parse_json_u64))
        .unwrap_or(0);

    let (req_method, req_path) = obj
        .get("request")
        .and_then(|v| v.as_str())
        .map(split_request_line)
        .unwrap_or((None, None));
    let method = ["request_method", "method"]
        .iter()
        .find_map(|k| obj.get(*k).and_then(|v| v.as_str()))
        .map(|s| sanitize_single_line(s, MAX_METHOD_BYTES))
        .filter(|s| !s.is_empty() && s != "-")
        .or(req_method);
    let path = ["request_uri", "uri", "path"]
        .iter()
        .find_map(|k| obj.get(*k).and_then(|v| v.as_str()))
        .map(|s| sanitize_single_line(&InStreamRedactor::redact_str(s), MAX_NORMALIZED_PATH_BYTES))
        .filter(|s| !s.is_empty() && s != "-")
        .or(req_path);

    let latency_ms = ["latency_ms", "request_time_ms"]
        .iter()
        .find_map(|k| obj.get(*k).and_then(parse_json_f64))
        .or_else(|| {
            ["request_time", "rt", "upstream_response_time"]
                .iter()
                .find_map(|k| obj.get(*k).and_then(parse_json_f64))
                .map(|secs| secs * 1000.0)
        })
        .filter(|v| v.is_finite() && *v >= 0.0);

    if status.is_none() && path.is_none() && ts.is_none() {
        return None;
    }

    Some(ParsedAccessLine {
        ts,
        vhost_host,
        remote_addr,
        method,
        path,
        status,
        bytes_sent,
        latency_ms,
    })
}

fn parse_clf_access_line(line: &str) -> Option<ParsedAccessLine> {
    let open_bracket = line.find('[')?;
    let after_open = &line[open_bracket + 1..];
    let close_rel = after_open.find(']')?;
    let ts_raw = after_open[..close_rel].trim();
    let ts = parse_clf_timestamp(ts_raw);

    let prefix_tokens: Vec<&str> = line[..open_bracket].split_whitespace().collect();
    let (vhost_host, remote_addr) = if prefix_tokens.len() >= 4 {
        (
            normalize_host_header(prefix_tokens[0]),
            Some(sanitize_single_line(
                prefix_tokens[1],
                MAX_REMOTE_ADDR_BYTES,
            ))
            .filter(|s| !s.is_empty() && s != "-"),
        )
    } else if let Some(&first) = prefix_tokens.first() {
        (
            None,
            Some(sanitize_single_line(first, MAX_REMOTE_ADDR_BYTES))
                .filter(|s| !s.is_empty() && s != "-"),
        )
    } else {
        (None, None)
    };

    let after_bracket = after_open[close_rel + 1..].trim_start();
    let (req_str, rest_after_req) = take_quoted_token(after_bracket)?;
    let (method, path) = split_request_line(req_str);

    let mut tail_iter = rest_after_req.split_whitespace();
    let status = tail_iter
        .next()
        .and_then(|tok| tok.parse::<u16>().ok())
        .filter(|&s| (100..=599).contains(&s))?;
    let bytes_sent = tail_iter
        .next()
        .and_then(|tok| tok.parse::<u64>().ok())
        .unwrap_or(0);

    let latency_ms = extract_clf_latency_ms(rest_after_req);

    Some(ParsedAccessLine {
        ts,
        vhost_host,
        remote_addr,
        method,
        path,
        status: Some(status),
        bytes_sent,
        latency_ms,
    })
}

fn extract_clf_latency_ms(rest_after_req: &str) -> Option<f64> {
    // 1. Explicit key=value tokens: `rt=0.042`, `request_time=0.042`, `rt="0.042"`
    for tok in rest_after_req.split_whitespace() {
        let candidate = tok
            .strip_prefix("rt=")
            .or_else(|| tok.strip_prefix("request_time="));
        if let Some(raw_val) = candidate {
            let clean = raw_val.trim_matches(|c| matches!(c, '"' | '\'' | ','));
            if let Ok(secs) = clean.parse::<f64>()
                && secs.is_finite()
                && secs >= 0.0
            {
                return Some(secs * 1000.0);
            }
        }
    }
    // 2. Trailing unquoted float after the final quoted field (e.g. `combined` + `$request_time`).
    let after_quotes = rest_after_req
        .rsplit_once('"')
        .map(|(_, tail)| tail.trim())
        .unwrap_or("");
    if !after_quotes.is_empty()
        && let Some(last_tok) = after_quotes.split_whitespace().last()
        && last_tok.contains('.')
        && let Ok(secs) = last_tok.parse::<f64>()
        && secs.is_finite()
        && (0.0..=3_600.0).contains(&secs)
    {
        return Some(secs * 1000.0);
    }
    None
}

/// Parses a single Nginx error log line (`YYYY/MM/DD HH:MM:SS [level] ...`).
pub(crate) fn parse_error_log_line(raw: &str) -> Option<ParsedErrorLine> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let ts = trimmed
        .get(..19)
        .and_then(|s| NaiveDateTime::parse_from_str(s, "%Y/%m/%d %H:%M:%S").ok())
        .map(|ndt| ndt.and_utc());
    let vhost_host = extract_error_kv(trimmed, "server:").and_then(normalize_host_header);
    let remote_addr = extract_error_kv(trimmed, "client:")
        .map(|s| sanitize_single_line(s, MAX_REMOTE_ADDR_BYTES))
        .filter(|s| !s.is_empty() && s != "-");
    let (method, path) = trimmed
        .find("request:")
        .and_then(|idx| take_quoted_token(trimmed[idx + "request:".len()..].trim_start()))
        .map(|(req, _)| split_request_line(req))
        .unwrap_or((None, None));

    Some(ParsedErrorLine {
        ts,
        vhost_host,
        remote_addr,
        method,
        path,
    })
}

fn extract_error_kv<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let idx = line.find(key)?;
    let rest = line[idx + key.len()..].trim_start();
    let end = rest.find([',', ' ', '\t']).unwrap_or(rest.len());
    let val = rest[..end].trim();
    if val.is_empty() { None } else { Some(val) }
}

fn take_quoted_token(s: &str) -> Option<(&str, &str)> {
    let rest = s.strip_prefix('"')?;
    let mut escaped = false;
    for (idx, ch) in rest.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '"' {
            return Some((&rest[..idx], &rest[idx + 1..]));
        }
    }
    None
}

fn split_request_line(req: &str) -> (Option<String>, Option<String>) {
    let mut parts = req.split_whitespace();
    let Some(first) = parts.next() else {
        return (None, None);
    };
    if let Some(second) = parts.next() {
        let method = sanitize_single_line(first, MAX_METHOD_BYTES);
        let path = sanitize_single_line(
            &InStreamRedactor::redact_str(second),
            MAX_NORMALIZED_PATH_BYTES,
        );
        (
            (!method.is_empty() && method != "-").then_some(method),
            (!path.is_empty() && path != "-").then_some(path),
        )
    } else if first.starts_with('/') {
        let path = sanitize_single_line(
            &InStreamRedactor::redact_str(first),
            MAX_NORMALIZED_PATH_BYTES,
        );
        (None, (!path.is_empty()).then_some(path))
    } else {
        (None, None)
    }
}

fn parse_clf_timestamp(raw: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_str(raw, "%d/%b/%Y:%H:%M:%S %z")
        .or_else(|_| DateTime::parse_from_rfc3339(raw))
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

fn parse_json_timestamp(val: &serde_json::Value) -> Option<DateTime<Utc>> {
    if let Some(s) = val.as_str() {
        return parse_clf_timestamp(s.trim());
    }
    if let Some(secs) = val.as_f64()
        && secs.is_finite()
        && secs > 0.0
    {
        let whole = secs.trunc() as i64;
        let nanos = ((secs.fract()) * 1_000_000_000.0).round() as u32;
        return DateTime::from_timestamp(whole, nanos.min(999_999_999));
    }
    None
}

fn parse_json_u64(val: &serde_json::Value) -> Option<u64> {
    val.as_u64()
        .or_else(|| val.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
}

fn parse_json_f64(val: &serde_json::Value) -> Option<f64> {
    val.as_f64()
        .or_else(|| val.as_str().and_then(|s| s.trim().parse::<f64>().ok()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn parses_combined_vhost_combined_json_and_error_logs_zero_regex() {
        let combined = r#"192.0.2.10 - - [12/Dec/2026:10:00:00 +0000] "GET /api/orders?secret=123 HTTP/1.1" 200 1024 "-" "curl/8.0" rt=0.045"#;
        let p1 = parse_access_log_line(combined).expect("combined");
        assert_eq!(p1.vhost_host, None);
        assert_eq!(p1.remote_addr.as_deref(), Some("192.0.2.10"));
        assert_eq!(p1.method.as_deref(), Some("GET"));
        assert_eq!(p1.status, Some(200));
        assert_eq!(p1.bytes_sent, 1024);
        assert!((p1.latency_ms.unwrap() - 45.0).abs() < 0.01);
        assert_eq!(
            normalize_top_path(p1.path.as_deref().unwrap()),
            "/api/orders"
        );

        let vhost_combined = r#"api.example.com:443 198.51.100.7 - - [12/Dec/2026:10:01:00 +0000] "POST /v1/pay HTTP/2.0" 502 512 "-" "Mozilla/5.0" 0.125"#;
        let p2 = parse_access_log_line(vhost_combined).expect("vhost_combined");
        assert_eq!(p2.vhost_host.as_deref(), Some("api.example.com"));
        assert_eq!(p2.status, Some(502));
        assert!((p2.latency_ms.unwrap() - 125.0).abs() < 0.01);

        let json_line = r#"{"time_iso8601":"2026-12-12T10:02:00Z","host":"shop.example.com","remote_addr":"10.0.0.5","request_method":"GET","request_uri":"/items?page=2","status":404,"body_bytes_sent":256,"request_time":0.018}"#;
        let p3 = parse_access_log_line(json_line).expect("json");
        assert_eq!(p3.vhost_host.as_deref(), Some("shop.example.com"));
        assert_eq!(p3.status, Some(404));
        assert_eq!(p3.bytes_sent, 256);
        assert!((p3.latency_ms.unwrap() - 18.0).abs() < 0.01);

        let err_line = r#"2026/12/12 10:03:00 [error] 123#0: *4 connect() failed, client: 10.0.0.9, server: api.example.com, request: "GET /health HTTP/1.1""#;
        let pe = parse_error_log_line(err_line).expect("error");
        assert_eq!(pe.vhost_host.as_deref(), Some("api.example.com"));
        assert_eq!(pe.remote_addr.as_deref(), Some("10.0.0.9"));
        assert_eq!(pe.method.as_deref(), Some("GET"));
        assert_eq!(pe.path.as_deref(), Some("/health"));
    }

    #[test]
    fn reservoir_caps_memory_and_domain_matcher_supports_wildcards() {
        let mut r = LatencyReservoir::default();
        for i in 1..=5_000 {
            r.push(i as f64);
        }
        assert_eq!(r.samples.len(), MAX_NGINX_LATENCY_SAMPLES_PER_VHOST);
        let (p50, p95, p99) = r.percentiles();
        assert!(p50.unwrap() < p95.unwrap());
        assert!(p95.unwrap() <= p99.unwrap());

        let names = vec![
            "api.example.com".to_owned(),
            "*.cdn.example.com".to_owned(),
            "_".to_owned(),
        ];
        assert!(host_matches_server_names("API.EXAMPLE.COM:443", &names));
        assert!(host_matches_server_names("a.cdn.example.com", &names));
        assert!(!host_matches_server_names("cdn.example.com", &names));
        assert!(!host_matches_server_names("other.example.com", &names));
    }

    #[test]
    fn multibyte_utf8_error_log_line_spanning_byte_19_does_not_panic() {
        // 18 ASCII bytes + 4-byte emoji spanning bytes 18..22 -> byte 19 is mid-char!
        let line = "0123456789abcdef12\u{1F680} [error] server: api.example.com";
        assert!(line.len() >= 19 && !line.is_char_boundary(19));
        let parsed = parse_error_log_line(line).expect("must return Some without panicking");
        assert_eq!(parsed.ts, None);
        assert_eq!(parsed.vhost_host.as_deref(), Some("api.example.com"));
    }
}
