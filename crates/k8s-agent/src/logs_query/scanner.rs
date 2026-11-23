use std::cmp::Ordering;
use std::collections::VecDeque;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::time::Instant;

use chrono::{DateTime, Utc};
use common::{InStreamRedactor, LogBatchItem, LogLevel};
use memchr::{memchr, memmem, memrchr};

use super::{MAX_PEM_BODY_BUFFER_BYTES, MAX_PEM_SKIP_LINES, MAX_SCAN_LINE_BYTES, SCAN_CHUNK_BYTES};
use crate::logs_ring::parse_log_line_meta;
use crate::logs_watcher::LogSourceSpec;

#[derive(Debug, Clone, Eq, PartialEq)]
pub(super) struct MergeRecord {
    pub(super) ts: DateTime<Utc>,
    pub(super) source_idx: usize,
    pub(super) byte_offset: u64,
    pub(super) item: LogBatchItem,
}

impl Ord for MergeRecord {
    fn cmp(&self, other: &Self) -> Ordering {
        self.ts
            .cmp(&other.ts)
            .then_with(|| self.source_idx.cmp(&other.source_idx))
            .then_with(|| self.byte_offset.cmp(&other.byte_offset))
    }
}

impl PartialOrd for MergeRecord {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

pub(super) struct ReverseFileScanner {
    file: File,
    pos: u64,
    bytes_scanned: u64,
    max_scan_bytes: u64,
    deadline: Instant,
    pub(super) limit_truncated: bool,
    trailing_carry: Vec<u8>,
    work: Vec<u8>,
    chunk: Vec<u8>,
    lines_desc: VecDeque<(u64, Vec<u8>)>,
    pem_pending_body: VecDeque<(u64, Vec<u8>)>,
    pem_pending_bytes: usize,
    ready_flush: VecDeque<(u64, Vec<u8>)>,
    source: String,
    node_name: String,
    fallback_ts: DateTime<Utc>,
    pub(super) source_idx: usize,
    pem_skip_remaining: usize,
}

impl ReverseFileScanner {
    pub(super) fn open(
        spec: &LogSourceSpec,
        source_idx: usize,
        node_name: &str,
        max_scan_bytes: u64,
        deadline: Instant,
    ) -> anyhow::Result<Option<Self>> {
        let file = match File::open(&spec.path) {
            Ok(f) => f,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        let meta = file.metadata()?;
        let fallback_ts = meta
            .modified()
            .map(DateTime::<Utc>::from)
            .unwrap_or_else(|_| Utc::now());
        Ok(Some(Self {
            file,
            pos: meta.len(),
            bytes_scanned: 0,
            max_scan_bytes,
            deadline,
            limit_truncated: false,
            trailing_carry: Vec::with_capacity(512),
            work: Vec::with_capacity(SCAN_CHUNK_BYTES + 512),
            chunk: vec![0u8; SCAN_CHUNK_BYTES],
            lines_desc: VecDeque::new(),
            pem_pending_body: VecDeque::new(),
            pem_pending_bytes: 0,
            ready_flush: VecDeque::new(),
            source: spec.source.clone(),
            node_name: node_name.to_owned(),
            fallback_ts,
            source_idx,
            pem_skip_remaining: 0,
        }))
    }

    pub(super) fn next_match(
        &mut self,
        finder: Option<&memmem::Finder<'_>>,
    ) -> anyhow::Result<Option<MergeRecord>> {
        loop {
            if let Some((byte_offset, raw_line)) = self.ready_flush.pop_front() {
                if let Some(record) = self.emit_plain_line(byte_offset, &raw_line, finder) {
                    return Ok(Some(record));
                }
                continue;
            }
            while let Some((byte_offset, raw_line)) = self.lines_desc.pop_front() {
                if let Some(record) = self.process_candidate(byte_offset, &raw_line, finder) {
                    return Ok(Some(record));
                }
                if !self.ready_flush.is_empty() {
                    break;
                }
            }
            if !self.ready_flush.is_empty() {
                continue;
            }
            if !self.refill_chunk()? {
                if !self.pem_pending_body.is_empty() {
                    self.ready_flush.append(&mut self.pem_pending_body);
                    self.pem_pending_bytes = 0;
                    continue;
                }
                return Ok(None);
            }
        }
    }

    fn refill_chunk(&mut self) -> anyhow::Result<bool> {
        if self.pos == 0 {
            if !self.trailing_carry.is_empty() {
                let carry = core::mem::take(&mut self.trailing_carry);
                let trimmed = carry.strip_suffix(b"\r").unwrap_or(&carry);
                if !trimmed.is_empty() {
                    self.lines_desc.push_back((0, trimmed.to_vec()));
                }
                return Ok(!self.lines_desc.is_empty());
            }
            return Ok(false);
        }

        while self.pos > 0 && self.lines_desc.is_empty() {
            if self.bytes_scanned >= self.max_scan_bytes || Instant::now() >= self.deadline {
                self.limit_truncated = true;
                break;
            }
            let read_start = self.pos.saturating_sub(SCAN_CHUNK_BYTES as u64);
            let read_len = (self.pos - read_start) as usize;
            self.file.seek(SeekFrom::Start(read_start))?;
            self.file.read_exact(&mut self.chunk[..read_len])?;
            self.pos = read_start;
            self.bytes_scanned = self.bytes_scanned.saturating_add(read_len as u64);

            self.work.clear();
            self.work.extend_from_slice(&self.chunk[..read_len]);
            self.work.extend_from_slice(&self.trailing_carry);
            self.trailing_carry.clear();

            let slice_start = if read_start > 0 {
                if let Some(first_nl) = memchr(b'\n', &self.work) {
                    let keep = first_nl.min(MAX_SCAN_LINE_BYTES);
                    self.trailing_carry.extend_from_slice(&self.work[..keep]);
                    first_nl + 1
                } else {
                    let keep_start = self.work.len().saturating_sub(MAX_SCAN_LINE_BYTES);
                    self.trailing_carry
                        .extend_from_slice(&self.work[keep_start..]);
                    continue;
                }
            } else {
                0
            };

            let slice = &self.work[slice_start..];
            let mut end = slice.len();
            while end > 0 {
                let start = match memrchr(b'\n', &slice[..end]) {
                    Some(nl) => nl + 1,
                    None => 0,
                };
                let line_bytes = slice[start..end]
                    .strip_suffix(b"\r")
                    .unwrap_or(&slice[start..end]);
                if !line_bytes.is_empty() {
                    let abs_offset = read_start + (slice_start + start) as u64;
                    self.lines_desc.push_back((abs_offset, line_bytes.to_vec()));
                }
                if start == 0 {
                    break;
                }
                end = start - 1;
            }
        }
        Ok(!self.lines_desc.is_empty())
    }

    fn process_candidate(
        &mut self,
        byte_offset: u64,
        raw_line: &[u8],
        finder: Option<&memmem::Finder<'_>>,
    ) -> Option<MergeRecord> {
        if self.pem_skip_remaining > 0 {
            self.pem_skip_remaining -= 1;
            if is_pem_begin_pk(raw_line) {
                self.pem_skip_remaining = 0;
            }
            return None;
        }

        let has_begin = memmem::find(raw_line, b"-----BEGIN ").is_some();
        let has_end = memmem::find(raw_line, b"-----END ").is_some();
        let has_pk = memmem::find(raw_line, b"PRIVATE KEY-----").is_some();

        // Single-line PEM: scrub via InStreamRedactor without setting pem_skip_remaining.
        if has_begin && has_end {
            if !self.pem_pending_body.is_empty() {
                self.flush_pending_before(byte_offset, raw_line);
                return None;
            }
            return self.emit_plain_line(byte_offset, raw_line, finder);
        }

        if has_end && has_pk {
            if !self.pem_pending_body.is_empty() {
                self.flush_pending_before(byte_offset, raw_line);
                return None;
            }
            self.pem_skip_remaining = MAX_PEM_SKIP_LINES;
            return self.emit_redacted_placeholder(byte_offset, finder);
        }

        // Unclosed PEM header at EOF/rotation: discard buffered body lines below it.
        if has_begin && has_pk {
            self.pem_pending_body.clear();
            self.pem_pending_bytes = 0;
            return self.emit_plain_line(byte_offset, raw_line, finder);
        }

        if is_pem_body_like(raw_line) {
            let next_bytes = self.pem_pending_bytes.saturating_add(raw_line.len());
            if next_bytes <= MAX_PEM_BODY_BUFFER_BYTES {
                self.pem_pending_body
                    .push_back((byte_offset, raw_line.to_vec()));
                self.pem_pending_bytes = next_bytes;
                return None;
            }
            self.ready_flush.append(&mut self.pem_pending_body);
            self.pem_pending_bytes = 0;
            self.ready_flush.push_back((byte_offset, raw_line.to_vec()));
            return None;
        }

        if !self.pem_pending_body.is_empty() {
            self.ready_flush.append(&mut self.pem_pending_body);
            self.pem_pending_bytes = 0;
            self.ready_flush.push_back((byte_offset, raw_line.to_vec()));
            return None;
        }

        self.emit_plain_line(byte_offset, raw_line, finder)
    }

    fn flush_pending_before(&mut self, byte_offset: u64, raw_line: &[u8]) {
        self.ready_flush.append(&mut self.pem_pending_body);
        self.pem_pending_bytes = 0;
        self.lines_desc.push_front((byte_offset, raw_line.to_vec()));
    }

    fn emit_redacted_placeholder(
        &self,
        byte_offset: u64,
        finder: Option<&memmem::Finder<'_>>,
    ) -> Option<MergeRecord> {
        if finder.is_some_and(|f| f.find(b"[REDACTED]").is_none()) {
            return None;
        }
        Some(MergeRecord {
            ts: self.fallback_ts,
            source_idx: self.source_idx,
            byte_offset,
            item: LogBatchItem {
                ts: self.fallback_ts,
                node: self.node_name.clone(),
                source: self.source.clone(),
                level: LogLevel::Info,
                line: "[REDACTED]".to_owned(),
            },
        })
    }

    fn emit_plain_line(
        &self,
        byte_offset: u64,
        raw_line: &[u8],
        finder: Option<&memmem::Finder<'_>>,
    ) -> Option<MergeRecord> {
        let scrubbed = InStreamRedactor::redact_all(raw_line);
        if finder.is_some_and(|f| f.find(&scrubbed).is_none()) {
            return None;
        }
        let line = String::from_utf8_lossy(&scrubbed).into_owned();
        let (ts, level) = parse_log_line_meta(&line, self.fallback_ts);
        Some(MergeRecord {
            ts,
            source_idx: self.source_idx,
            byte_offset,
            item: LogBatchItem {
                ts,
                node: self.node_name.clone(),
                source: self.source.clone(),
                level,
                line,
            },
        })
    }
}

fn is_pem_begin_pk(line: &[u8]) -> bool {
    memmem::find(line, b"-----BEGIN ").is_some()
        && memmem::find(line, b"PRIVATE KEY-----").is_some()
}

fn is_pem_body_like(line: &[u8]) -> bool {
    let trimmed = line.trim_ascii();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.starts_with(b"Proc-Type:") || trimmed.starts_with(b"DEK-Info:") {
        return true;
    }
    trimmed
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}
