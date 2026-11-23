//! Streaming log secret redactor with `memchr` fast-path and bounded cross-chunk carry-over.

use memchr::{memchr, memchr2, memchr3, memmem};

pub const REDACTOR_TAIL_CAPACITY: usize = 256;
const REDACTED: &[u8] = b"[REDACTED]";
const PEM_BEGIN_PREFIX: &[u8] = b"-----BEGIN ";
const PEM_END_PREFIX: &[u8] = b"-----END ";
const PEM_KEY_SUFFIX: &[u8] = b"PRIVATE KEY-----";
const PEM_END_HOLD_BYTES: usize = 64;

#[derive(Debug, Clone, Default)]
pub struct InStreamRedactor {
    tail: Vec<u8>,
    in_pem_block: bool,
    in_secret_value: bool,
    secret_quote: Option<u8>,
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
        if self.in_pem_block || self.in_secret_value {
            self.in_pem_block = false;
            self.in_secret_value = false;
            self.secret_quote = None;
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
        let mut emit_pos = if self.in_secret_value {
            self.consume_continued_secret(work, out)
        } else {
            0
        };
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

        while scan_pos < scan_end {
            if self.in_pem_block {
                if let Some(end_rel) = memmem::find(&work[scan_pos..], PEM_END_PREFIX) {
                    let end_start = scan_pos + end_rel;
                    if let Some(hdr_end) = find_pem_header_end(work, end_start) {
                        self.in_pem_block = false;
                        (emit_pos, scan_pos) = (hdr_end, hdr_end);
                        continue;
                    }
                    self.set_tail(work, end_start, PEM_END_HOLD_BYTES, eof);
                    return;
                }
                let from = work.len().saturating_sub(PEM_END_HOLD_BYTES);
                self.set_tail(work, from, PEM_END_HOLD_BYTES, eof);
                return;
            }
            let Some(trig_idx) = find_next_trigger(work, scan_pos, scan_end) else {
                break;
            };
            match match_trigger_at(work, trig_idx) {
                Match::None => scan_pos = trig_idx + 1,
                Match::Hold(raw) => {
                    if self.try_hold(work, emit_pos, raw, eof, out) {
                        return;
                    }
                    scan_pos = trig_idx + 1;
                }
                Match::Pem(start_idx, body_at) => {
                    out.extend_from_slice(&work[emit_pos..start_idx]);
                    out.extend_from_slice(REDACTED);
                    self.in_pem_block = true;
                    (emit_pos, scan_pos) = (body_at, body_at);
                }
                Match::Sub(hold, start, end, open, quote) => {
                    if open && self.try_hold(work, emit_pos, hold, eof, out) {
                        return;
                    }
                    out.extend_from_slice(&work[emit_pos..start]);
                    out.extend_from_slice(REDACTED);
                    if !eof && open {
                        (self.in_secret_value, self.secret_quote) = (true, quote);
                        return;
                    }
                    (emit_pos, scan_pos) = (end, end);
                }
            }
        }
        let hold = if eof {
            scan_end
        } else {
            holdback_tail(work, emit_pos, tail_floor, scan_end)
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

    fn consume_continued_secret(&mut self, work: &[u8], out: &mut Vec<u8>) -> usize {
        if let Some(q) = self.secret_quote {
            let Some(pos) = memchr3(q, b'\n', b'\r', work) else {
                return work.len();
            };
            if work[pos] == q {
                out.push(q);
            }
            (self.in_secret_value, self.secret_quote) = (false, None);
            return pos + usize::from(work[pos] == q);
        }
        let pos = scan_while(work, 0, |b| !is_token_delim(b));
        if pos < work.len() {
            self.in_secret_value = false;
        }
        pos
    }
}

const KV_KEYS: [&[u8]; 4] = [b"password", b"secret", b"token", b"api_key"];

enum Match {
    None,
    Hold(usize),
    Pem(usize, usize),
    Sub(usize, usize, usize, bool, Option<u8>),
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
    if is_token_delim(buf[val_start]) {
        return Match::None;
    }
    let end = scan_while(buf, val_start, |b| !is_token_delim(b));
    if &buf[val_start..end] == REDACTED {
        Match::None
    } else {
        Match::Sub(hold, val_start, end, end == buf.len(), None)
    }
}

fn find_next_trigger(buf: &[u8], from: usize, end: usize) -> Option<usize> {
    let s = &buf[from..end];
    let mut best = memchr3(b'=', b':', b'-', s);
    for h in [memchr2(b'B', b'b', s), memchr2(b'e', b'A', s)]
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
        b'A' => match_aws_akia(buf, idx),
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

fn match_uri_password(buf: &[u8], idx: usize) -> Match {
    let mut start = idx;
    while start > 0
        && (buf[start - 1].is_ascii_alphanumeric() || matches!(buf[start - 1], b'+' | b'.' | b'-'))
    {
        start -= 1;
    }
    if !(2..=16).contains(&(idx - start)) || !buf[start].is_ascii_alphabetic() {
        return Match::None;
    }
    if let Err(m) = check_prefix(&buf[idx..], b"://", start) {
        return m;
    }
    let (mut scan, mut colon_pos) = (idx + 3, None);
    while scan < buf.len() {
        match buf[scan] {
            b'@' => match colon_pos {
                Some(c) if scan.saturating_sub(c) > 1 => {
                    return Match::Sub(start, c + 1, scan, false, None);
                }
                _ => return Match::None,
            },
            b':' if colon_pos.is_none() => colon_pos = Some(scan),
            b if b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b'<' | b'>') => {
                return Match::None;
            }
            _ => {}
        }
        scan += 1;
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
    let (mut i, mut dots, mut seg1_len) = (idx + 3, 0u8, 0usize);
    while i < buf.len() {
        match buf[i] {
            b'.' if dots < 2 => dots += 1,
            b if is_jwt_char(b) => seg1_len += usize::from(dots == 1),
            _ => break,
        }
        i += 1;
    }
    if i == buf.len() && dots < 2 {
        return Match::Hold(idx);
    }
    if dots == 2 && seg1_len > 0 {
        Match::Sub(idx, idx, i, i == buf.len(), None)
    } else {
        Match::None
    }
}

fn match_aws_akia(buf: &[u8], idx: usize) -> Match {
    if idx > 0 && buf[idx - 1].is_ascii_alphanumeric() {
        return Match::None;
    }
    let rem = &buf[idx..];
    if let Err(m) = check_prefix(rem, b"AKIA", idx) {
        return m;
    }
    let is_akia = |b: &u8| matches!(b, b'0'..=b'9' | b'A'..=b'Z');
    if rem.len() < 20 {
        return hold_if(rem[4..].iter().all(is_akia), idx);
    }
    let end = idx + 20;
    if rem[4..20].iter().all(is_akia) && (end == buf.len() || !buf[end].is_ascii_alphanumeric()) {
        Match::Sub(idx, idx, end, end == buf.len(), None)
    } else {
        Match::None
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
            Match::Sub(hold, val_start + 1, end, open, open.then_some(first))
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
    let ws = tail
        .iter()
        .rposition(|&b| is_token_delim(b))
        .map_or(0, |i| i + 1);
    let word = &tail[ws..];
    if word.is_empty() {
        return utf8_end;
    }
    let holds = (word.len() <= 6 && b"bearer"[..word.len()].eq_ignore_ascii_case(word))
        || KV_KEYS
            .iter()
            .any(|kw| kw.len() >= word.len() && kw[..word.len()].eq_ignore_ascii_case(word))
        || (word.len() < 3 && b"eyJ".starts_with(word))
        || (word.len() < 4 && b"AKIA".starts_with(word))
        || (word.len() < PEM_BEGIN_PREFIX.len() && PEM_BEGIN_PREFIX.starts_with(word));
    if holds { start + ws } else { utf8_end }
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
