//! SIMD `8 KB` `memchr` reverse chunk log scanner and `BinaryHeap` k-way merge (`limit <= 100`).

use std::cmp::{Ordering, Reverse};
use std::collections::{BinaryHeap, HashSet, VecDeque};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use common::{AgentResponse, ErrorCode, InStreamRedactor, LogBatchItem, LogLevel};
use memchr::{memchr, memmem, memrchr};

use crate::logs_ring::{LogRingSlab, parse_log_line_meta};
use crate::logs_watcher::LogSourceSpec;

pub const SCAN_CHUNK_BYTES: usize = 8192;
pub const MAX_SCAN_BYTES_PER_SOURCE: u64 = 16 * 1024 * 1024;
const SCAN_DEADLINE: Duration = Duration::from_secs(4);
const MAX_SCAN_LINE_BYTES: usize = 65_536;
const MAX_PEM_BODY_BUFFER_BYTES: usize = 65_536;
const MAX_PEM_SKIP_LINES: usize = 512;

/// Scans `sources` backward in `8 KB` chunks via `memchr` and merges chronologically via `BinaryHeap`.
pub fn query_files_reverse_8kb(
    sources: &[LogSourceSpec],
    source_filter: Option<&str>,
    query: Option<&str>,
    limit: u16,
    node_name: &str,
) -> anyhow::Result<(Vec<LogBatchItem>, bool)> {
    query_files_reverse_8kb_with_limits(
        sources,
        source_filter,
        query,
        limit,
        node_name,
        MAX_SCAN_BYTES_PER_SOURCE,
        SCAN_DEADLINE,
    )
}

fn query_files_reverse_8kb_with_limits(
    sources: &[LogSourceSpec],
    source_filter: Option<&str>,
    query: Option<&str>,
    limit: u16,
    node_name: &str,
    max_scan_bytes: u64,
    budget: Duration,
) -> anyhow::Result<(Vec<LogBatchItem>, bool)> {
    let cap = usize::from(limit.clamp(1, 100));
    let deadline = Instant::now() + budget;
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
        if let Some(scanner) =
            ReverseFileScanner::open(spec, idx, node_name, max_scan_bytes, deadline)?
        {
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

    let has_more = !max_heap.is_empty() || scanners.iter().any(|s| s.limit_truncated);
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
    bytes_scanned: u64,
    max_scan_bytes: u64,
    deadline: Instant,
    limit_truncated: bool,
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
    source_idx: usize,
    pem_skip_remaining: usize,
}

impl ReverseFileScanner {
    fn open(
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

    fn next_match(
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::io::Write;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    fn temp_log_dir(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("k8sagents-query-{tag}-{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn single_line_pem_keeps_preceding_lines_and_unclosed_pem_at_eof_redacts_body() {
        let dir = temp_log_dir("pem-cases");
        let single_path = dir.join("single.log");
        std::fs::write(
            &single_path,
            concat!(
                "2026-11-23T08:00:01Z INFO innocent-before-1\n",
                "2026-11-23T08:00:02Z INFO innocent-before-2\n",
                "2026-11-23T08:00:03Z ERROR key=\"-----BEGIN RSA PRIVATE KEY-----MIIE_SINGLE_SECRET-----END RSA PRIVATE KEY-----\"\n",
                "2026-11-23T08:00:04Z INFO innocent-after\n",
            ),
        )
        .unwrap();

        let (single_items, _) = query_files_reverse_8kb(
            &[LogSourceSpec {
                path: single_path,
                source: "svc".into(),
            }],
            None,
            None,
            50,
            "edge-pem",
        )
        .unwrap();
        assert_eq!(single_items.len(), 4);
        assert!(single_items[0].line.contains("innocent-before-1"));
        assert!(single_items[1].line.contains("innocent-before-2"));
        assert!(single_items[2].line.contains("[REDACTED]"));
        assert!(!single_items[2].line.contains("MIIE_SINGLE_SECRET"));
        assert!(single_items[3].line.contains("innocent-after"));

        let unclosed_path = dir.join("unclosed.log");
        std::fs::write(
            &unclosed_path,
            concat!(
                "2026-11-23T08:01:01Z INFO before-unclosed\n",
                "2026-11-23T08:01:02Z ERROR -----BEGIN RSA PRIVATE KEY-----\n",
                "Proc-Type: 4,ENCRYPTED\n",
                "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7M5J2k3mN4oP5qR6s\n",
                "8kL9mN0oP1qR2sT3uV4w==\n",
            ),
        )
        .unwrap();
        let (unclosed_items, _) = query_files_reverse_8kb(
            &[LogSourceSpec {
                path: unclosed_path,
                source: "svc".into(),
            }],
            None,
            None,
            50,
            "edge-pem",
        )
        .unwrap();
        assert_eq!(unclosed_items.len(), 2);
        assert!(unclosed_items[0].line.contains("before-unclosed"));
        assert!(unclosed_items[1].line.contains("[REDACTED]"));
        for item in &unclosed_items {
            assert!(!item.line.contains("MIIEowIBAAKCAQEA"));
            assert!(!item.line.contains("8kL9mN0oP1qR2sT3uV4w=="));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_pem_base64_and_16mib_scan_cap_flush_and_truncate_cleanly() {
        let dir = temp_log_dir("cap-cases");
        let b64_path = dir.join("b64.log");
        std::fs::write(
            &b64_path,
            concat!(
                "2026-11-23T08:02:01Z INFO normal-above\n",
                "dGhpcyBpcyBub3QgYSBwZW0=\n",
                "recovered\n",
            ),
        )
        .unwrap();
        let (b64_items, _) = query_files_reverse_8kb(
            &[LogSourceSpec {
                path: b64_path,
                source: "svc".into(),
            }],
            None,
            None,
            50,
            "edge-cap",
        )
        .unwrap();
        assert_eq!(b64_items.len(), 3);
        assert!(b64_items[0].line.contains("normal-above"));
        assert_eq!(b64_items[1].line, "dGhpcyBpcyBub3QgYSBwZW0=");
        assert_eq!(b64_items[2].line, "recovered");

        let large_path = dir.join("large.log");
        {
            let mut f = std::fs::File::create(&large_path).unwrap();
            for idx in 0..800usize {
                writeln!(
                    f,
                    "2026-11-23T08:03:00Z INFO line={idx:04} {}",
                    "X".repeat(180)
                )
                .unwrap();
            }
            f.flush().unwrap();
        }
        let (capped_items, capped_more) = query_files_reverse_8kb_with_limits(
            &[LogSourceSpec {
                path: large_path,
                source: "svc".into(),
            }],
            None,
            Some("never_found_token"),
            50,
            "edge-cap",
            32 * 1024,
            Duration::from_secs(4),
        )
        .unwrap();
        assert!(capped_items.is_empty());
        assert!(capped_more);

        // > 64 KiB of contiguous base64 lines without BEGIN flushes cleanly in reverse order.
        let overflow_b64_path = dir.join("overflow_b64.log");
        {
            let mut f = std::fs::File::create(&overflow_b64_path).unwrap();
            let b64_row = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU2Nzg5+/=";
            for _ in 0..1400usize {
                writeln!(f, "{b64_row}").unwrap();
            }
            writeln!(f, "LATESTTOKEN999").unwrap();
            f.flush().unwrap();
        }
        let (ov_items, ov_more) = query_files_reverse_8kb(
            &[LogSourceSpec {
                path: overflow_b64_path,
                source: "svc".into(),
            }],
            None,
            None,
            10,
            "edge-cap",
        )
        .unwrap();
        assert_eq!(ov_items.len(), 10);
        assert!(ov_more);
        assert_eq!(ov_items[9].line, "LATESTTOKEN999");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
