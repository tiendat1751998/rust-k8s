//! Streaming log secret redactor with `memchr` fast-path and bounded cross-chunk carry-over.

mod scan;

use memchr::{memchr3, memmem};

use scan::{
    Match, find_next_trigger, find_pem_header_end, holdback_tail, is_jwt_char, is_token_delim,
    match_trigger_at, scan_while, utf8_safe_split,
};

pub const REDACTOR_TAIL_CAPACITY: usize = 256;
pub(super) const REDACTED: &[u8] = b"[REDACTED]";
pub(super) const PEM_BEGIN_PREFIX: &[u8] = b"-----BEGIN ";
const PEM_END_PREFIX: &[u8] = b"-----END ";
pub(super) const PEM_KEY_SUFFIX: &[u8] = b"PRIVATE KEY-----";
const PEM_END_HOLD_BYTES: usize = 80;
const MAX_PEM_BLOCK_BYTES: usize = 65_536;
const MAX_URI_CONT_BYTES: usize = 1024;

#[derive(Debug, Clone, Copy, Default)]
pub(super) enum ContState {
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
                    if self.try_hold(work, emit_pos, raw, eof, out) {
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
                    if open && self.try_hold(work, emit_pos, hold, eof, out) {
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
        let has_nl = memchr::memchr(b'\n', &work[end_start..line_limit]).is_some();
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

pub(super) const fn is_uri_stop(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b'/' | b'?' | b'#' | b'"' | b'\'' | b'<' | b'>')
}
