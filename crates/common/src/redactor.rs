//! Streaming log secret redactor with `memchr` fast-path and bounded cross-chunk carry-over.

use memchr::{memchr, memchr2, memchr3, memmem};

pub const REDACTOR_TAIL_CAPACITY: usize = 256;
const REDACTED: &[u8] = b"[REDACTED]";
const PEM_BEGIN_PREFIX: &[u8] = b"-----BEGIN ";
const PEM_END_PREFIX: &[u8] = b"-----END ";
const PEM_KEY_SUFFIX: &[u8] = b"PRIVATE KEY-----";
const PEM_END_HOLD_BYTES: usize = 80;
const MAX_PEM_BLOCK_BYTES: usize = 65_536;
const MAX_URI_CONT_BYTES: usize = 1024;
const MAX_KV_KEY_LEN: usize = 13;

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

#[derive(Debug, Clone, Copy, Default)]
enum ContState {
    #[default]
    Normal,
    Pem {
        skipped: usize,
    },
    QuotedSecret {
        quote: u8,
    },
    UnquotedSecret,
    JwtToken {
        dots: u8,
    },
    UriUserinfo {
        bytes: usize,
    },
}

enum PemStep {
    Closed(usize),
    ResetFailsafe(usize),
    Continue(usize, usize),
    NeedMore { tail_from: usize, skipped: usize },
}

enum Match {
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

#[derive(Debug, Clone, Default)]
pub struct InStreamRedactor {
    tail: Vec<u8>,
    state: ContState,
}

impl InStreamRedactor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn tail_len(&self) -> usize {
        self.tail.len()
    }

    /// Scrubs secrets across an incoming byte chunk while keeping carry-over `<= 256` bytes.
    pub fn redact_chunk(&mut self, chunk: &[u8]) -> Vec<u8> {
        if chunk.is_empty() {
            return Vec::new();
        }
        let combined: Vec<u8>;
        let work: &[u8] = if self.tail.is_empty() {
            chunk
        } else {
            let mut buf = core::mem::take(&mut self.tail);
            buf.extend_from_slice(chunk);
            combined = buf;
            &combined
        };
        let mut out = Vec::with_capacity(work.len());
        self.process_buffer(work, &mut out, false);
        out
    }

    /// Flushes any trailing buffered bytes at end-of-stream.
    pub fn finish(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        let buffered = core::mem::take(&mut self.tail);
        if !matches!(self.state, ContState::Normal) {
            self.state = ContState::Normal;
            return out;
        }
        if !buffered.is_empty() {
            self.process_buffer(&buffered, &mut out, true);
        }
        out
    }

    pub fn redact_all(input: &[u8]) -> Vec<u8> {
        let mut redactor = Self::new();
        let mut out = redactor.redact_chunk(input);
        out.extend_from_slice(&redactor.finish());
        out
    }

    pub fn redact_str(input: &str) -> String {
        String::from_utf8_lossy(&Self::redact_all(input.as_bytes())).into_owned()
    }

    fn process_buffer(&mut self, work: &[u8], out: &mut Vec<u8>, eof: bool) {
        let mut emit_pos = self.consume_continued(work, out);
        if emit_pos >= work.len() {
            return;
        }
        let scan_end = if eof {
            work.len()
        } else {
            utf8_safe_split(work)
        };
        let tail_floor = scan_end.saturating_sub(REDACTOR_TAIL_CAPACITY);
        let mut scan_pos = emit_pos;

        while scan_pos < scan_end
            || (matches!(self.state, ContState::Pem { .. }) && scan_pos < work.len())
        {
            if let ContState::Pem { skipped } = self.state {
                match handle_pem_block(work, scan_pos, skipped, eof) {
                    PemStep::Closed(hdr_end) => {
                        self.state = ContState::Normal;
                        (emit_pos, scan_pos) = (hdr_end, hdr_end);
                    }
                    PemStep::ResetFailsafe(next_pos) => {
                        self.state = ContState::Normal;
                        (emit_pos, scan_pos) = (next_pos, next_pos);
                    }
                    PemStep::Continue(next_pos, new_skipped) => {
                        self.state = ContState::Pem {
                            skipped: new_skipped,
                        };
                        scan_pos = next_pos;
                    }
                    PemStep::NeedMore {
                        tail_from,
                        skipped: new_skipped,
                    } => {
                        self.state = if eof {
                            ContState::Normal
                        } else {
                            ContState::Pem {
                                skipped: new_skipped,
                            }
                        };
                        self.set_tail(work, tail_from, PEM_END_HOLD_BYTES, eof);
                        return;
                    }
                }
                continue;
            }
            let Some(trig_idx) = find_next_trigger(work, scan_pos, scan_end) else {
                break;
            };
            match match_trigger_at(work, trig_idx) {
                Match::None => scan_pos = trig_idx + 1,
                Match::Hold(raw) => {
                    let hold_at = raw.min(holdback_tail(work, emit_pos, tail_floor, scan_end));
                    if self.try_hold(work, emit_pos, hold_at, eof, out) {
                        return;
                    }
                    scan_pos = trig_idx + 1;
                }
                Match::Pem(start_idx, body_at) => {
                    out.extend_from_slice(&work[emit_pos..start_idx]);
                    out.extend_from_slice(REDACTED);
                    self.state = ContState::Pem { skipped: 0 };
                    (emit_pos, scan_pos) = (body_at, body_at);
                }
                Match::Sub {
                    hold,
                    start,
                    end,
                    open,
                    cont,
                } => {
                    let hold_at = hold.min(holdback_tail(work, emit_pos, tail_floor, scan_end));
                    if open && self.try_hold(work, emit_pos, hold_at, eof, out) {
                        return;
                    }
                    out.extend_from_slice(&work[emit_pos..start]);
                    out.extend_from_slice(REDACTED);
                    if !eof
                        && open
                        && let Some(next_state) = cont
                    {
                        self.state = next_state;
                        return;
                    }
                    (emit_pos, scan_pos) = (end, end);
                }
            }
        }
        let hold = if eof {
            work.len()
        } else {
            holdback_tail(work, emit_pos, tail_floor, scan_end).max(emit_pos)
        };
        out.extend_from_slice(&work[emit_pos..hold]);
        self.set_tail(work, hold, REDACTOR_TAIL_CAPACITY, eof);
    }

    fn try_hold(
        &mut self,
        work: &[u8],
        emit: usize,
        raw: usize,
        eof: bool,
        out: &mut Vec<u8>,
    ) -> bool {
        let hold = raw.max(emit);
        if eof || work.len() - hold > REDACTOR_TAIL_CAPACITY {
            return false;
        }
        out.extend_from_slice(&work[emit..hold]);
        self.set_tail(work, hold, REDACTOR_TAIL_CAPACITY, false);
        true
    }

    fn set_tail(&mut self, work: &[u8], from: usize, max_cap: usize, eof: bool) {
        if !eof && from < work.len() {
            self.tail.clear();
            let slice = &work[from..];
            let start = slice
                .len()
                .saturating_sub(max_cap.min(REDACTOR_TAIL_CAPACITY));
            self.tail.extend_from_slice(&slice[start..]);
        }
    }

    fn consume_continued(&mut self, work: &[u8], out: &mut Vec<u8>) -> usize {
        match self.state {
            ContState::Normal | ContState::Pem { .. } => 0,
            ContState::QuotedSecret { quote } => {
                let Some(pos) = memchr3(quote, b'\n', b'\r', work) else {
                    return work.len();
                };
                if work[pos] == quote {
                    out.push(quote);
                }
                self.state = ContState::Normal;
                pos + usize::from(work[pos] == quote)
            }
            ContState::UnquotedSecret => {
                let pos = scan_while(work, 0, |b| !is_token_delim(b));
                if pos < work.len() {
                    self.state = ContState::Normal;
                }
                pos
            }
            ContState::JwtToken { mut dots } => {
                for (pos, &b) in work.iter().enumerate() {
                    if b == b'.' && dots < 2 {
                        dots += 1;
                    } else if !is_jwt_char(b) {
                        self.state = ContState::Normal;
                        return pos;
                    }
                }
                self.state = ContState::JwtToken { dots };
                work.len()
            }
            ContState::UriUserinfo { mut bytes } => {
                for (pos, &b) in work.iter().enumerate() {
                    if b == b'@' || is_uri_stop(b) || bytes >= MAX_URI_CONT_BYTES {
                        self.state = ContState::Normal;
                        return pos;
                    }
                    bytes += 1;
                }
                self.state = ContState::UriUserinfo { bytes };
                work.len()
            }
        }
    }
}

fn handle_pem_block(work: &[u8], scan_pos: usize, skipped: usize, eof: bool) -> PemStep {
    let budget = MAX_PEM_BLOCK_BYTES.saturating_sub(skipped);
    let search_end = work.len().min(scan_pos + budget);
    if let Some(end_rel) = memmem::find(&work[scan_pos..search_end], PEM_END_PREFIX) {
        let end_start = scan_pos + end_rel;
        if let Some(hdr_end) = find_pem_header_end(work, end_start) {
            return PemStep::Closed(hdr_end);
        }
        let line_limit = work.len().min(end_start + PEM_END_HOLD_BYTES);
        let has_nl = memchr(b'\n', &work[end_start..line_limit]).is_some();
        if has_nl || work.len() - end_start >= PEM_END_HOLD_BYTES {
            let next_pos = end_start + PEM_END_PREFIX.len();
            let new_skipped = skipped + (next_pos - scan_pos);
            return if new_skipped >= MAX_PEM_BLOCK_BYTES {
                PemStep::ResetFailsafe(next_pos)
            } else {
                PemStep::Continue(next_pos, new_skipped)
            };
        }
        return PemStep::NeedMore {
            tail_from: end_start,
            skipped: skipped + (end_start - scan_pos),
        };
    }
    if search_end < work.len() || skipped + (search_end - scan_pos) >= MAX_PEM_BLOCK_BYTES {
        return PemStep::ResetFailsafe(search_end);
    }
    let tail_from = if eof {
        work.len()
    } else {
        scan_pos.max(work.len().saturating_sub(PEM_END_HOLD_BYTES))
    };
    PemStep::NeedMore {
        tail_from,
        skipped: skipped + (tail_from - scan_pos),
    }
}

const fn is_uri_stop(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b'/' | b'?' | b'#' | b'"' | b'\'' | b'<' | b'>')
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

fn scan_while(buf: &[u8], mut pos: usize, pred: impl Fn(u8) -> bool) -> usize {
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

fn find_next_trigger(buf: &[u8], from: usize, end: usize) -> Option<usize> {
    let s = &buf[from..end];
    let mut best = memchr3(b'=', b':', b'-', s);
    for h in [
        memchr2(b'B', b'b', s),
        memchr3(b'e', b'A', b'g', s),
        memchr2(b'k', b's', s),
    ]
    .into_iter()
    .flatten()
    {
        best = Some(best.map_or(h, |b| b.min(h)));
    }
    best.map(|rel| from + rel)
}

fn match_trigger_at(buf: &[u8], idx: usize) -> Match {
    match buf[idx] {
        b'-' => match_pem_begin(buf, idx),
        b':' => match_uri_password(buf, idx),
        b'B' | b'b' => match_bearer(buf, idx),
        b'e' => match_jwt(buf, idx),
        b'A' => match_aws_key(buf, idx),
        b'g' => match_g_token(buf, idx),
        b'k' => match_k8sa_token(buf, idx),
        b's' => match_sk_token(buf, idx),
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

fn find_pem_header_end(buf: &[u8], start: usize) -> Option<usize> {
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
    // 1. Match `Bearer <token>` (case-insensitive)
    if rem.len() < 7 && b"bearer "[..rem.len()].eq_ignore_ascii_case(rem) {
        return Match::Hold(idx);
    }
    if rem.len() >= 7 && rem[..6].eq_ignore_ascii_case(b"bearer") && matches!(rem[6], b' ' | b'\t')
    {
        let tok_start = scan_while(buf, idx + 7, |b| matches!(b, b' ' | b'\t'));
        return if tok_start >= buf.len() {
            Match::Hold(idx)
        } else {
            scan_unquoted_secret(buf, idx, tok_start)
        };
    }
    // 2. Match `Basic <base64_token>` (case-insensitive)
    if rem.len() < 6 {
        return hold_if(b"basic "[..rem.len()].eq_ignore_ascii_case(rem), idx);
    }
    if !rem[..5].eq_ignore_ascii_case(b"basic") || !matches!(rem[5], b' ' | b'\t') {
        return Match::None;
    }
    let tok_start = scan_while(buf, idx + 6, |b| matches!(b, b' ' | b'\t'));
    if tok_start >= buf.len() {
        return Match::Hold(idx);
    }
    let m = scan_unquoted_secret(buf, idx, tok_start);
    match m {
        Match::Sub {
            hold,
            start,
            end,
            open,
            cont,
        } => {
            let tok = &buf[start..end];
            let is_b64 = !tok.is_empty()
                && tok.iter().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_')
                });
            if !is_b64 {
                Match::None
            } else if open && tok.len() < 4 {
                Match::Hold(hold)
            } else if !open && tok.len() < 4 {
                Match::None
            } else {
                Match::Sub {
                    hold,
                    start,
                    end,
                    open,
                    cont,
                }
            }
        }
        other => other,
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

const G_TOKEN_PREFIXES: &[&[u8]] = &[
    b"ghp_",
    b"gho_",
    b"ghs_",
    b"ghu_",
    b"github_pat_",
    b"glpat-",
];

fn match_g_token(buf: &[u8], idx: usize) -> Match {
    if idx > 0 && buf[idx - 1].is_ascii_alphanumeric() {
        return Match::None;
    }
    let rem = &buf[idx..];
    let Some(prefix_len) = G_TOKEN_PREFIXES
        .iter()
        .find(|p| rem.starts_with(p))
        .map(|p| p.len())
    else {
        let hold = G_TOKEN_PREFIXES
            .iter()
            .any(|p| rem.len() < p.len() && p.starts_with(rem));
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

fn match_k8sa_token(buf: &[u8], idx: usize) -> Match {
    if idx > 0 && buf[idx - 1].is_ascii_alphanumeric() {
        return Match::None;
    }
    let rem = &buf[idx..];
    let pfx = b"k8sa_";
    if rem.len() < pfx.len() {
        return hold_if(pfx.starts_with(rem), idx);
    }
    if !rem.starts_with(pfx) {
        return Match::None;
    }
    if rem.len() == pfx.len() {
        return Match::Hold(idx);
    }
    if is_token_delim(buf[idx + pfx.len()]) {
        return Match::None;
    }
    scan_unquoted_secret(buf, idx, idx)
}

fn match_sk_token(buf: &[u8], idx: usize) -> Match {
    if idx > 0 && (buf[idx - 1].is_ascii_alphanumeric() || matches!(buf[idx - 1], b'_' | b'-')) {
        return Match::None;
    }
    let rem = &buf[idx..];
    let pfx = b"sk-";
    if rem.len() < pfx.len() {
        return hold_if(pfx.starts_with(rem), idx);
    }
    if !rem.starts_with(pfx) {
        return Match::None;
    }
    let end = scan_while(buf, idx + pfx.len(), |b| !is_token_delim(b));
    let body_len = end - (idx + pfx.len());
    let open = end == buf.len();
    // Require >= 12 non-delimiter chars after `sk-` (covers OpenAI/Anthropic/Stripe keys without false positives on short flags).
    if open && body_len < 12 {
        return Match::Hold(idx);
    }
    if body_len < 12 {
        return Match::None;
    }
    Match::Sub {
        hold: idx,
        start: idx,
        end,
        open,
        cont: open.then_some(ContState::UnquotedSecret),
    }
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

fn holdback_tail(buf: &[u8], pos: usize, floor: usize, utf8_end: usize) -> usize {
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
            let is_auth_scheme = (cand.len() <= 6
                && b"bearer"[..cand.len()].eq_ignore_ascii_case(cand))
                || (cand.len() <= 5 && b"basic"[..cand.len()].eq_ignore_ascii_case(cand));
            if is_kv || is_auth_scheme {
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
        let gh_ok = G_TOKEN_PREFIXES
            .iter()
            .any(|p| cand.len() < p.len() && p.starts_with(cand))
            && prev_byte.is_none_or(|b| !b.is_ascii_alphanumeric());
        let k8sa_ok = cand.len() < 5
            && b"k8sa_".starts_with(cand)
            && prev_byte.is_none_or(|b| !b.is_ascii_alphanumeric());
        let sk_ok = cand.len() < 3
            && b"sk-".starts_with(cand)
            && prev_byte.is_none_or(|b| !b.is_ascii_alphanumeric() && !matches!(b, b'_' | b'-'));
        let pem_ok = cand.len() < PEM_BEGIN_PREFIX.len() && PEM_BEGIN_PREFIX.starts_with(cand);
        if jwt_ok || aws_ok || gh_ok || k8sa_ok || sk_ok || pem_ok {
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

fn utf8_safe_split(bytes: &[u8]) -> usize {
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

const fn is_jwt_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

const fn is_token_delim(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b',' | b';' | b')' | b']' | b'}' | b'&')
}

#[cfg(test)]
mod tests {
    use super::InStreamRedactor;

    #[test]
    fn redacts_basic_auth_header_case_insensitively_and_across_chunks() {
        let b64_tok = concat!("YWxpY2U6", "c3VwZXJzZWNyZXQ=");
        let line = format!("Authorization: Basic {b64_tok} next=ok\n");
        let out = InStreamRedactor::redact_str(&line);
        assert_eq!(out, "Authorization: Basic [REDACTED] next=ok\n");
        assert_eq!(InStreamRedactor::redact_str(&out), out);

        let lower = format!("header: basic {b64_tok}\n");
        let mut r = InStreamRedactor::new();
        let mut streamed = Vec::new();
        for ch in lower.as_bytes().chunks(2) {
            streamed.extend_from_slice(&r.redact_chunk(ch));
        }
        streamed.extend_from_slice(&r.finish());
        assert_eq!(streamed, b"header: basic [REDACTED]\n");
    }
}
