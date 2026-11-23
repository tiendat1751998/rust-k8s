//! SIMD `8 KB` `memchr` reverse chunk log scanner and `BinaryHeap` k-way merge (`limit <= 100`).

use std::cmp::{Ordering, Reverse};
use std::collections::{BinaryHeap, HashSet, VecDeque};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use common::{AgentResponse, ErrorCode, InStreamRedactor, LogBatchItem};
use memchr::{memchr, memmem, memrchr};

use crate::logs_ring::{LogRingSlab, parse_log_line_meta};
use crate::logs_watcher::LogSourceSpec;

pub const SCAN_CHUNK_BYTES: usize = 8192;
const MAX_SCAN_LINE_BYTES: usize = 65_536;
const MAX_PEM_SKIP_LINES: usize = 512;

#[derive(Debug, Clone, Eq, PartialEq)]
struct MergeRecord {
    ts: DateTime<Utc>,
    source_idx: usize,
    byte_offset: u64,
    item: LogBatchItem,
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

struct ReverseFileScanner {
    file: File,
    pos: u64,
    trailing_carry: Vec<u8>,
    lines_desc: VecDeque<(u64, Vec<u8>)>,
    source: String,
    node_name: String,
    fallback_ts: DateTime<Utc>,
    source_idx: usize,
    pem_skip_remaining: usize,
}

impl ReverseFileScanner {
    fn open(
        spec: &LogSourceSpec,
        source_idx: usize,
        node_name: &str,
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
            trailing_carry: Vec::new(),
            lines_desc: VecDeque::new(),
            source: spec.source.clone(),
            node_name: node_name.to_owned(),
            fallback_ts,
            source_idx,
            pem_skip_remaining: 0,
        }))
    }

    fn next_match(
        &mut self,
        finder: Option<&memmem::Finder<'_>>,
    ) -> anyhow::Result<Option<MergeRecord>> {
        loop {
            while let Some((byte_offset, raw_line)) = self.lines_desc.pop_front() {
                if let Some(record) = self.process_candidate(byte_offset, &raw_line, finder) {
                    return Ok(Some(record));
                }
            }
            if !self.refill_chunk()? {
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

        let mut chunk = [0u8; SCAN_CHUNK_BYTES];
        while self.pos > 0 && self.lines_desc.is_empty() {
            let read_start = self.pos.saturating_sub(SCAN_CHUNK_BYTES as u64);
            let read_len = (self.pos - read_start) as usize;
            self.file.seek(SeekFrom::Start(read_start))?;
            self.file.read_exact(&mut chunk[..read_len])?;
            self.pos = read_start;

            let mut work = Vec::with_capacity(read_len + self.trailing_carry.len());
            work.extend_from_slice(&chunk[..read_len]);
            work.extend_from_slice(&self.trailing_carry);
            self.trailing_carry.clear();

            let slice_start = if read_start > 0 {
                if let Some(first_nl) = memchr(b'\n', &work) {
                    let keep = first_nl.min(MAX_SCAN_LINE_BYTES);
                    self.trailing_carry.extend_from_slice(&work[..keep]);
                    first_nl + 1
                } else {
                    let keep_start = work.len().saturating_sub(MAX_SCAN_LINE_BYTES);
                    self.trailing_carry.extend_from_slice(&work[keep_start..]);
                    continue;
                }
            } else {
                0
            };

            let slice = &work[slice_start..];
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
            if memmem::find(raw_line, b"-----BEGIN ").is_some()
                && memmem::find(raw_line, b"PRIVATE KEY-----").is_some()
            {
                self.pem_skip_remaining = 0;
            }
            return None;
        }
        if memmem::find(raw_line, b"-----END ").is_some()
            && memmem::find(raw_line, b"PRIVATE KEY-----").is_some()
        {
            self.pem_skip_remaining = MAX_PEM_SKIP_LINES;
            let scrubbed = b"[REDACTED]";
            if finder.is_some_and(|f| f.find(scrubbed).is_none()) {
                return None;
            }
            return Some(MergeRecord {
                ts: self.fallback_ts,
                source_idx: self.source_idx,
                byte_offset,
                item: LogBatchItem {
                    ts: self.fallback_ts,
                    node: self.node_name.clone(),
                    source: self.source.clone(),
                    level: common::LogLevel::Info,
                    line: "[REDACTED]".to_owned(),
                },
            });
        }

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

/// Scans `sources` backward in `8 KB` chunks via `memchr` and merges chronologically via `BinaryHeap`.
pub fn query_files_reverse_8kb(
    sources: &[LogSourceSpec],
    source_filter: Option<&str>,
    query: Option<&str>,
    limit: u16,
    node_name: &str,
) -> anyhow::Result<(Vec<LogBatchItem>, bool)> {
    let cap = usize::from(limit.clamp(1, 100));
    let src_filter = source_filter.map(str::trim).filter(|s| !s.is_empty());
    let finder = query
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|q| memmem::Finder::new(q.as_bytes()));

    let mut scanners = Vec::new();
    for (idx, spec) in sources.iter().enumerate() {
        if src_filter.is_some_and(|f| spec.source != f) {
            continue;
        }
        if let Some(scanner) = ReverseFileScanner::open(spec, idx, node_name)? {
            scanners.push(scanner);
        }
    }

    let mut max_heap: BinaryHeap<MergeRecord> = BinaryHeap::with_capacity(scanners.len());
    for scanner in &mut scanners {
        if let Some(rec) = scanner.next_match(finder.as_ref())? {
            max_heap.push(rec);
        }
    }

    let mut min_heap: BinaryHeap<Reverse<MergeRecord>> = BinaryHeap::with_capacity(cap);
    while min_heap.len() < cap {
        let Some(newest) = max_heap.pop() else {
            break;
        };
        let src_idx = newest.source_idx;
        min_heap.push(Reverse(newest));
        if let Some(scanner) = scanners.iter_mut().find(|s| s.source_idx == src_idx)
            && let Some(next_rec) = scanner.next_match(finder.as_ref())?
        {
            max_heap.push(next_rec);
        }
    }

    let has_more = !max_heap.is_empty();
    let mut items = Vec::with_capacity(min_heap.len());
    while let Some(Reverse(rec)) = min_heap.pop() {
        items.push(rec.item);
    }
    Ok((items, has_more))
}

/// Queries both the in-memory `4 MiB` slab and disk `log_sources` via `spawn_blocking`, merging up to `100` items.
pub async fn execute_query_logs(
    slab: Option<&Arc<Mutex<LogRingSlab>>>,
    log_sources: &[LogSourceSpec],
    node_name: &str,
    source: Option<String>,
    query: Option<String>,
    limit: u16,
) -> AgentResponse {
    let clamped = limit.clamp(1, 100);
    let (slab_items, slab_more) = match slab {
        Some(ring) => {
            let guard = ring.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.query(source.as_deref(), query.as_deref(), clamped)
        }
        None => (Vec::new(), false),
    };

    if log_sources.is_empty() {
        return AgentResponse::LogQueryResult {
            items: slab_items,
            has_more: slab_more,
        };
    }

    let sources = log_sources.to_vec();
    let node = node_name.to_owned();
    let file_res = tokio::task::spawn_blocking(move || {
        query_files_reverse_8kb(
            &sources,
            source.as_deref(),
            query.as_deref(),
            clamped,
            &node,
        )
    })
    .await;

    let (file_items, file_more) = match file_res {
        Ok(Ok(res)) => res,
        Ok(Err(err)) => {
            tracing::warn!(error = %err, "8 KB reverse log scan failed");
            return AgentResponse::Error {
                code: ErrorCode::InternalError,
                message: "failed to scan host logs".to_owned(),
            };
        }
        Err(err) => {
            tracing::error!(error = %err, "log query task join error");
            return AgentResponse::Error {
                code: ErrorCode::InternalError,
                message: "log query task failed".to_owned(),
            };
        }
    };

    if file_items.is_empty() {
        return AgentResponse::LogQueryResult {
            items: slab_items,
            has_more: slab_more,
        };
    }

    let mut merged = file_items;
    let mut seen: HashSet<(i64, String, String)> = merged
        .iter()
        .map(|it| {
            (
                it.ts.timestamp_nanos_opt().unwrap_or(0),
                it.source.clone(),
                it.line.clone(),
            )
        })
        .collect();
    for item in slab_items {
        let key = (
            item.ts.timestamp_nanos_opt().unwrap_or(0),
            item.source.clone(),
            item.line.clone(),
        );
        if seen.insert(key) {
            merged.push(item);
        }
    }
    merged.sort_by_key(|a| a.ts);
    let cap = usize::from(clamped);
    let overflow = merged.len() > cap;
    if overflow {
        merged.drain(..(merged.len() - cap));
    }
    AgentResponse::LogQueryResult {
        items: merged,
        has_more: file_more || slab_more || overflow,
    }
}
