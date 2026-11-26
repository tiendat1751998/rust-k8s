//! Trigger scanning, pattern matching, UTF-8 safe splitting, and boundary holdback helpers.

use memchr::{memchr, memchr2, memchr3, memmem};

use super::{
    ContState, PEM_BEGIN_PREFIX, PEM_KEY_SUFFIX, REDACTED, REDACTOR_TAIL_CAPACITY, is_uri_stop,
};

const KV_KEYS: [&[u8]; 15] = [
    b"password",
    b"secret",
    b"token",
    b"api_key",
    b"database_url",
    b"redis_url",
    b"database_uri",
    b"redis_uri",
    b"postgres_url",
    b"mongo_url",
    b"amqp_url",
    b"pgpass",
    b"apikey",
    b"basic_auth",
    b"authorization",
];
const MAX_KV_KEY_LEN: usize = 13;

pub(super) enum Match {
    None,
    Hold(usize),
    Pem(usize, usize),
    Sub {
        hold: usize,
        start: usize,
        end: usize,
        open: bool,
        cont: Option<ContState>,
    },
}

fn hold_if(cond: bool, idx: usize) -> Match {
    if cond { Match::Hold(idx) } else { Match::None }
}

fn check_prefix(rem: &[u8], pfx: &[u8], idx: usize) -> Result<(), Match> {
    if rem.len() < pfx.len() {
        Err(hold_if(pfx.starts_with(rem), idx))
    } else if !rem.starts_with(pfx) {
        Err(Match::None)
    } else {
        Ok(())
    }
}

pub(super) fn scan_while(buf: &[u8], mut pos: usize, pred: impl Fn(u8) -> bool) -> usize {
    while pos < buf.len() && pred(buf[pos]) {
        pos += 1;
    }
    pos
}

fn scan_unquoted_secret(buf: &[u8], hold: usize, val_start: usize) -> Match {
    if let Some(after) = buf[val_start..].strip_prefix(REDACTED) {
        if after.is_empty() {
            return Match::Hold(hold);
        }
        if is_token_delim(after[0]) {
            return Match::None;
        }
    }
    if buf.len() - val_start < REDACTED.len() && REDACTED.starts_with(&buf[val_start..]) {
        return Match::Hold(hold);
    }
    if is_token_delim(buf[val_start]) {
        return Match::None;
    }
    let end = scan_while(buf, val_start, |b| !is_token_delim(b));
    let open = end == buf.len();
    Match::Sub {
        hold,
        start: val_start,
        end,
        open,
        cont: open.then_some(ContState::UnquotedSecret),
    }
}

pub(super) fn find_next_trigger(buf: &[u8], from: usize, end: usize) -> Option<usize> {
    let s = &buf[from..end];
    let mut best = memchr3(b'=', b':', b'-', s);
    for h in [memchr2(b'B', b'b', s), memchr3(b'e', b'A', b'g', s)]
        .into_iter()
        .flatten()
    {
        best = Some(best.map_or(h, |b| b.min(h)));
    }
    best.map(|rel| from + rel)
}

pub(super) fn match_trigger_at(buf: &[u8], idx: usize) -> Match {
    match buf[idx] {
        b'-' => match_pem_begin(buf, idx),
        b':' => match_uri_password(buf, idx),
        b'B' | b'b' => match_bearer(buf, idx),
        b'e' => match_jwt(buf, idx),
        b'A' => match_aws_key(buf, idx),
        b'g' => match_github_token(buf, idx),
        b'=' => match_kv_secret(buf, idx),
        _ => Match::None,
    }
}

fn match_pem_begin(buf: &[u8], idx: usize) -> Match {
    let rem = &buf[idx..];
    if let Err(m) = check_prefix(rem, PEM_BEGIN_PREFIX, idx) {
        return m;
    }
    if let Some(hdr_end) = find_pem_header_end(buf, idx) {
        return Match::Pem(idx, hdr_end);
    }
    hold_if(
        memchr(b'\n', rem).is_none() && rem.len() <= REDACTOR_TAIL_CAPACITY,
        idx,
    )
}

pub(super) fn find_pem_header_end(buf: &[u8], start: usize) -> Option<usize> {
    let limit = buf.len().min(start + 80);
    let line_end = memchr(b'\n', &buf[start..limit]).map_or(limit, |nl| start + nl);
    memmem::find(&buf[start..line_end], PEM_KEY_SUFFIX).map(|r| start + r + PEM_KEY_SUFFIX.len())
}

fn find_scheme_start(buf: &[u8], end: usize, allow_trailing_sep: bool) -> usize {
    let mut start = end;
    let min_start = end.saturating_sub(17);
    while start > min_start {
        let b = buf[start - 1];
        let is_internal_sep = matches!(b, b'+' | b'.' | b'-')
            && (allow_trailing_sep || start < end)
            && start >= 2
            && buf[start - 2].is_ascii_alphanumeric();
        if b.is_ascii_alphanumeric() || is_internal_sep {
            start -= 1;
        } else {
            break;
        }
    }
    start
}

fn match_uri_password(buf: &[u8], idx: usize) -> Match {
    let start = find_scheme_start(buf, idx, false);
    if !(2..=16).contains(&(idx - start)) || !buf[start].is_ascii_alphabetic() {
        return Match::None;
    }
    if let Err(m) = check_prefix(&buf[idx..], b"://", start) {
        return m;
    }
    let body_start = idx + 3;
    let (mut scan, mut colon_pos) = (body_start, None);
    while scan < buf.len() {
        match buf[scan] {
            b'@' => {
                let redacted_start = match colon_pos {
                    Some(c) if scan.saturating_sub(c) > 1 => Some(c + 1),
                    None if scan > body_start => Some(body_start),
                    _ => None,
                };
                return match redacted_start {
                    Some(s) if &buf[s..scan] != REDACTED => Match::Sub {
                        hold: start,
                        start: s,
                        end: scan,
                        open: false,
                        cont: None,
                    },
                    _ => Match::None,
                };
            }
            b':' if colon_pos.is_none() => colon_pos = Some(scan),
            b if is_uri_stop(b) => return Match::None,
            _ => {}
        }
        scan += 1;
    }
    if let Some(c) = colon_pos
        && scan > c + 1
        && buf.len() - start > REDACTOR_TAIL_CAPACITY
    {
        return Match::Sub {
            hold: start,
            start: c + 1,
            end: scan,
            open: true,
            cont: Some(ContState::UriUserinfo {
                bytes: scan - (c + 1),
            }),
        };
    }
    Match::Hold(start)
}

fn match_bearer(buf: &[u8], idx: usize) -> Match {
    if idx > 0 && buf[idx - 1].is_ascii_alphanumeric() {
        return Match::None;
    }
    let rem = &buf[idx..];
    if rem.len() < 7 {
        return hold_if(b"bearer "[..rem.len()].eq_ignore_ascii_case(rem), idx);
    }
    if !rem[..6].eq_ignore_ascii_case(b"bearer") || !matches!(rem[6], b' ' | b'\t') {
        return Match::None;
    }
    let tok_start = scan_while(buf, idx + 7, |b| matches!(b, b' ' | b'\t'));
    if tok_start >= buf.len() {
        Match::Hold(idx)
    } else {
        scan_unquoted_secret(buf, idx, tok_start)
    }
}

fn match_jwt(buf: &[u8], idx: usize) -> Match {
    if idx > 0 && is_jwt_char(buf[idx - 1]) {
        return Match::None;
    }
    if let Err(m) = check_prefix(&buf[idx..], b"eyJ", idx) {
        return m;
    }
    let (mut i, mut dots, mut seg1_len, mut dot0_idx) = (idx + 3, 0u8, 0usize, 0usize);
    while i < buf.len() {
        match buf[i] {
            b'.' if dots < 2 => {
                if dots == 0 {
                    dot0_idx = i;
                }
                dots += 1;
            }
            b if is_jwt_char(b) => seg1_len += usize::from(dots == 1),
            _ => break,
        }
        i += 1;
    }
    if i == buf.len() {
        let confirmed =
            (dots == 2 && seg1_len > 0) || (dots == 1 && dot0_idx - idx >= 11 && seg1_len > 0);
        return if confirmed {
            Match::Sub {
                hold: idx,
                start: idx,
                end: i,
                open: true,
                cont: Some(ContState::JwtToken { dots }),
            }
        } else {
            Match::Hold(idx)
        };
    }
    if dots == 2 && seg1_len > 0 {
        Match::Sub {
            hold: idx,
            start: idx,
            end: i,
            open: false,
            cont: None,
        }
    } else {
        Match::None
    }
}

fn match_aws_key(buf: &[u8], idx: usize) -> Match {
    if idx > 0 && buf[idx - 1].is_ascii_alphanumeric() {
        return Match::None;
    }
    let rem = &buf[idx..];
    if rem.len() < 4 {
        return hold_if(b"AKIA".starts_with(rem) || b"ASIA".starts_with(rem), idx);
    }
    if !rem.starts_with(b"AKIA") && !rem.starts_with(b"ASIA") {
        return Match::None;
    }
    let is_key_char = |b: &u8| matches!(b, b'0'..=b'9' | b'A'..=b'Z');
    if rem.len() < 20 {
        return hold_if(rem[4..].iter().all(is_key_char), idx);
    }
    let end = idx + 20;
    if rem[4..20].iter().all(is_key_char) && (end == buf.len() || !buf[end].is_ascii_alphanumeric())
    {
        Match::Sub {
            hold: idx,
            start: idx,
            end,
            open: end == buf.len(),
            cont: None,
        }
    } else {
        Match::None
    }
}

fn match_github_token(buf: &[u8], idx: usize) -> Match {
    if idx > 0 && buf[idx - 1].is_ascii_alphanumeric() {
        return Match::None;
    }
    let rem = &buf[idx..];
    let prefix_len = if rem.starts_with(b"ghp_") {
        4
    } else if rem.starts_with(b"github_pat_") {
        11
    } else {
        let hold = (rem.len() < 4 && b"ghp_".starts_with(rem))
            || (rem.len() < 11 && b"github_pat_".starts_with(rem));
        return hold_if(hold, idx);
    };
    if rem.len() == prefix_len {
        return Match::Hold(idx);
    }
    if is_token_delim(buf[idx + prefix_len]) {
        return Match::None;
    }
    scan_unquoted_secret(buf, idx, idx)
}

fn match_kv_secret(buf: &[u8], eq_idx: usize) -> Match {
    let Some(key) = KV_KEYS.iter().copied().find(|k| {
        eq_idx >= k.len()
            && buf[eq_idx - k.len()..eq_idx].eq_ignore_ascii_case(k)
            && (eq_idx == k.len() || !buf[eq_idx - k.len() - 1].is_ascii_alphanumeric())
    }) else {
        return Match::None;
    };
    let (hold, val_start) = (eq_idx - key.len(), eq_idx + 1);
    if val_start >= buf.len() {
        return Match::Hold(hold);
    }
    let first = buf[val_start];
    if first == b'"' || first == b'\'' {
        let end = scan_while(buf, val_start + 1, |b| {
            b != first && !matches!(b, b'\n' | b'\r')
        });
        let open = end == buf.len();
        return if !open && (end == val_start + 1 || &buf[val_start + 1..end] == REDACTED) {
            Match::None
        } else {
            Match::Sub {
                hold,
                start: val_start + 1,
                end,
                open,
                cont: open.then_some(ContState::QuotedSecret { quote: first }),
            }
        };
    }
    scan_unquoted_secret(buf, hold, val_start)
}

pub(super) fn holdback_tail(buf: &[u8], pos: usize, floor: usize, utf8_end: usize) -> usize {
    let start = pos.max(floor);
    if start >= utf8_end {
        return utf8_end;
    }
    let tail = &buf[start..utf8_end];
    let mut hold = utf8_end;

    // 1. KV keys & `bearer` after any non-alnum boundary.
    for p in tail.len().saturating_sub(MAX_KV_KEY_LEN)..tail.len() {
        let prev_ok = p == 0 || !tail[p - 1].is_ascii_alphanumeric();
        if prev_ok {
            let cand = &tail[p..];
            let is_kv = KV_KEYS
                .iter()
                .any(|kw| kw.len() >= cand.len() && kw[..cand.len()].eq_ignore_ascii_case(cand));
            let is_bearer = cand.len() <= 6 && b"bearer"[..cand.len()].eq_ignore_ascii_case(cand);
            if is_kv || is_bearer {
                hold = hold.min(start + p);
            }
        }
    }
    // 2. Partial JWT (`eyJ`), AWS (`AKIA`/`ASIA`), GitHub (`ghp_`/`github_pat_`), or PEM begin.
    for p in tail.len().saturating_sub(PEM_BEGIN_PREFIX.len() - 1)..tail.len() {
        let cand = &tail[p..];
        let prev_byte = if p > 0 {
            Some(tail[p - 1])
        } else {
            start.checked_sub(1).map(|i| buf[i])
        };
        let jwt_ok =
            cand.len() < 3 && b"eyJ".starts_with(cand) && prev_byte.is_none_or(|b| !is_jwt_char(b));
        let aws_ok = cand.len() < 4
            && (b"AKIA".starts_with(cand) || b"ASIA".starts_with(cand))
            && prev_byte.is_none_or(|b| !b.is_ascii_alphanumeric());
        let gh_ok = ((cand.len() < 4 && b"ghp_".starts_with(cand))
            || (cand.len() < 11 && b"github_pat_".starts_with(cand)))
            && prev_byte.is_none_or(|b| !b.is_ascii_alphanumeric());
        let pem_ok = cand.len() < PEM_BEGIN_PREFIX.len() && PEM_BEGIN_PREFIX.starts_with(cand);
        if jwt_ok || aws_ok || gh_ok || pem_ok {
            hold = hold.min(start + p);
        }
    }
    // 3. Partial or complete URI scheme (`[A-Za-z][A-Za-z0-9+.-]{0,15}`) right before chunk end.
    let scheme_start = find_scheme_start(buf, utf8_end, true);
    let scheme_len = utf8_end - scheme_start;
    if (1..=16).contains(&scheme_len)
        && scheme_start >= start
        && buf[scheme_start].is_ascii_alphabetic()
    {
        hold = hold.min(scheme_start);
    }
    hold
}

pub(super) fn utf8_safe_split(bytes: &[u8]) -> usize {
    let len = bytes.len();
    for idx in (len.saturating_sub(3)..len).rev() {
        let b = bytes[idx];
        if (b & 0b1100_0000) != 0b1000_0000 {
            let need = match b {
                0xC2..=0xDF => 2,
                0xE0..=0xEF => 3,
                0xF0..=0xF4 => 4,
                _ => 1,
            };
            return if len - idx < need { idx } else { len };
        }
    }
    len
}

pub(super) const fn is_jwt_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

pub(super) const fn is_token_delim(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b',' | b';' | b')' | b']' | b'}' | b'&')
}
