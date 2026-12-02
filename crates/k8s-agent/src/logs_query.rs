//! SIMD `8 KB` `memchr` reverse chunk log scanner, `O(log N)` `50+ GB` binary-seek, and `BinaryHeap` k-way merge (`limit <= 100`).

use std::cmp::{Ordering, Reverse};
use std::collections::{BinaryHeap, HashSet, VecDeque};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use common::{
    AgentResponse, ErrorCode, InStreamRedactor, LogBatchItem, LogHistogramBucket, LogLevel,
};
use memchr::{memchr, memmem, memrchr};

use crate::logs_ring::{
    LogRingSlab, MAX_HISTOGRAM_BUCKETS, parse_explicit_log_timestamp, parse_log_line_meta,
};
use crate::logs_rotated::{
    MAX_ROTATED_INFLATE_BYTES, RotatedReadError, discover_rotated_segments,
    open_jailed_regular_file, stream_redacted_lines,
};
use crate::logs_watcher::LogSourceSpec;

pub const SCAN_CHUNK_BYTES: usize = 8192;
pub const MAX_SCAN_BYTES_PER_SOURCE: u64 = 16 * 1024 * 1024;
const SCAN_DEADLINE: Duration = Duration::from_secs(4);
const MAX_SCAN_LINE_BYTES: usize = 65_536;
const MAX_PEM_BODY_BUFFER_BYTES: usize = 65_536;
const MAX_PEM_SKIP_LINES: usize = 512;

const BINARY_SEEK_MIN_BYTES: u64 = 64 * 1024;
const MAX_BINARY_SEEK_PROBES: usize = 48;
const PROBE_WINDOW_BYTES: usize = 16 * 1024;
const PROBE_MAX_LINES: usize = 32;

#[derive(Clone)]
pub struct LogQueryOptions<'a> {
    pub slab: Option<&'a Arc<Mutex<LogRingSlab>>>,
    pub log_sources: &'a [LogSourceSpec],
    pub allowed_log_roots: &'a [PathBuf],
    pub node_name: &'a str,
    pub source: Option<String>,
    pub query: Option<String>,
    pub limit: u16,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
    pub include_rotated: bool,
}

#[derive(Clone)]
pub struct LogHistogramOptions<'a> {
    pub slab: Option<&'a Arc<Mutex<LogRingSlab>>>,
    pub log_sources: &'a [LogSourceSpec],
    pub allowed_log_roots: &'a [PathBuf],
    pub source: Option<String>,
    pub query: Option<String>,
    pub window_secs: u32,
    pub bucket_secs: u32,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
    pub include_rotated: bool,
    pub now: DateTime<Utc>,
}

/// Scans `sources` backward in `8 KB` chunks via `memchr` (test/compat helper deriving `allowed_roots` from parents).
#[cfg(any(test, feature = "test-support"))]
pub fn query_files_reverse_8kb(
    sources: &[LogSourceSpec],
    source_filter: Option<&str>,
    query: Option<&str>,
    limit: u16,
    node_name: &str,
) -> anyhow::Result<(Vec<LogBatchItem>, bool)> {
    let mut derived_roots = Vec::new();
    for spec in sources {
        if let Some(parent) = spec.path.parent()
            && !derived_roots.iter().any(|r| r == parent)
        {
            derived_roots.push(parent.to_path_buf());
        }
    }
    query_files_reverse_8kb_window(
        sources,
        &derived_roots,
        source_filter,
        query,
        limit,
        node_name,
        None,
        None,
        MAX_SCAN_BYTES_PER_SOURCE,
        Instant::now() + SCAN_DEADLINE,
    )
    .map_err(|err| anyhow::anyhow!("{}", err.into_error_message()))
}

#[allow(clippy::too_many_arguments)]
fn query_files_reverse_8kb_window(
    sources: &[LogSourceSpec],
    allowed_roots: &[PathBuf],
    source_filter: Option<&str>,
    query: Option<&str>,
    limit: u16,
    node_name: &str,
    since: Option<DateTime<Utc>>,
    until: Option<DateTime<Utc>>,
    max_scan_bytes: u64,
    deadline: Instant,
) -> Result<(Vec<LogBatchItem>, bool), LogScanErr> {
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
        if let Some(scanner) = ReverseFileScanner::open(
            spec,
            allowed_roots,
            idx,
            node_name,
            max_scan_bytes,
            deadline,
            since,
            until,
        )? {
            scanners.push(scanner);
        }
    }

    let mut max_heap: BinaryHeap<MergeRecord> = BinaryHeap::with_capacity(scanners.len());
    for scanner in &mut scanners {
        if let Some(rec) = scanner
            .next_match(finder.as_ref())
            .map_err(|err| LogScanErr::Internal(err.to_string()))?
        {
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
            && let Some(next_rec) = scanner
                .next_match(finder.as_ref())
                .map_err(|err| LogScanErr::Internal(err.to_string()))?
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

/// Windowed + rotated-capable `QueryLogs` execution (`since`/`until`, `O(log N)` binary seek, `.gz`/`.zst` streaming).
pub async fn execute_query_logs_with_options(opts: LogQueryOptions<'_>) -> AgentResponse {
    if let (Some(s), Some(u)) = (opts.since, opts.until)
        && u < s
    {
        return AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message: "until must be >= since".to_owned(),
        };
    }

    let clamped = opts.limit.clamp(1, 100);
    let (slab_items, slab_more) = match opts.slab {
        Some(ring) => {
            let guard = ring.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.query_window(
                opts.source.as_deref(),
                opts.query.as_deref(),
                clamped,
                opts.since,
                opts.until,
            )
        }
        None => (Vec::new(), false),
    };

    if opts.log_sources.is_empty() {
        return AgentResponse::LogQueryResult {
            items: slab_items,
            has_more: slab_more,
        };
    }

    let sources = opts.log_sources.to_vec();
    let allowed_roots = opts.allowed_log_roots.to_vec();
    let node = opts.node_name.to_owned();
    let source = opts.source;
    let query = opts.query;
    let since = opts.since;
    let until = opts.until;
    let include_rotated = opts.include_rotated;

    let file_res =
        tokio::task::spawn_blocking(move || -> Result<(Vec<LogBatchItem>, bool), LogScanErr> {
            let deadline = Instant::now() + SCAN_DEADLINE;
            let (mut items, mut has_more) = query_files_reverse_8kb_window(
                &sources,
                &allowed_roots,
                source.as_deref(),
                query.as_deref(),
                clamped,
                &node,
                since,
                until,
                MAX_SCAN_BYTES_PER_SOURCE,
                deadline,
            )?;

            if include_rotated {
                let (rot_items, rot_more) = query_rotated_segments_bounded(
                    &sources,
                    &allowed_roots,
                    source.as_deref(),
                    query.as_deref(),
                    clamped,
                    &node,
                    since,
                    until,
                    deadline,
                )?;
                items.extend(rot_items);
                has_more |= rot_more;
            }
            Ok((items, has_more))
        })
        .await;

    let (file_items, file_more) = match file_res {
        Ok(Ok(res)) => res,
        Ok(Err(err)) => return err.into_agent_response(),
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

/// Executes windowed `QueryLogHistogram` across the `4 MiB` slab, binary-seeked active files, and optional rotated `.gz`/`.zst` segments.
pub async fn execute_query_log_histogram(opts: LogHistogramOptions<'_>) -> AgentResponse {
    if opts.window_secs == 0
        || opts.bucket_secs == 0
        || opts.window_secs.div_ceil(opts.bucket_secs) > MAX_HISTOGRAM_BUCKETS
    {
        return AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message: "invalid histogram window_secs / bucket_secs".to_owned(),
        };
    }
    if let (Some(s), Some(u)) = (opts.since, opts.until)
        && u < s
    {
        return AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message: "until must be >= since".to_owned(),
        };
    }

    let end_ts = opts.until.unwrap_or(opts.now);
    let b_secs = opts.bucket_secs.max(1);
    let w_secs = opts.window_secs.max(1);
    let start_ts = end_ts - ChronoDuration::seconds(i64::from(w_secs));
    let effective_since = opts.since.map_or(start_ts, |s| s.max(start_ts));

    let (mut buckets, seen_slab) = match opts.slab {
        Some(ring) => {
            let guard = ring.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.histogram_window(
                opts.source.as_deref(),
                opts.query.as_deref(),
                w_secs,
                b_secs,
                Some(effective_since),
                Some(end_ts),
                opts.now,
            )
        }
        None => {
            let bucket_count = w_secs.div_ceil(b_secs).clamp(1, MAX_HISTOGRAM_BUCKETS) as usize;
            let init = (0..bucket_count)
                .map(|idx| LogHistogramBucket {
                    bucket_at: start_ts + ChronoDuration::seconds(i64::from(b_secs) * (idx as i64)),
                    error_count: 0,
                    warn_count: 0,
                    info_count: 0,
                })
                .collect();
            (init, HashSet::new())
        }
    };

    if opts.log_sources.is_empty() {
        return AgentResponse::LogHistogramResult { buckets };
    }

    let sources = opts.log_sources.to_vec();
    let allowed_roots = opts.allowed_log_roots.to_vec();
    let source = opts.source;
    let query = opts.query;
    let include_rotated = opts.include_rotated;

    let res =
        tokio::task::spawn_blocking(move || -> Result<Vec<LogHistogramBucket>, LogScanErr> {
            let deadline = Instant::now() + SCAN_DEADLINE;
            let src_filter = source.as_deref().map(str::trim).filter(|s| !s.is_empty());
            let finder = query
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|q| memmem::Finder::new(q.as_bytes()));

            for (idx, spec) in sources.iter().enumerate() {
                if src_filter.is_some_and(|f| spec.source != f) {
                    continue;
                }
                let Some(mut scanner) = ReverseFileScanner::open(
                    spec,
                    &allowed_roots,
                    idx,
                    "",
                    MAX_SCAN_BYTES_PER_SOURCE,
                    deadline,
                    Some(effective_since),
                    Some(end_ts),
                )?
                else {
                    continue;
                };
                while let Some(rec) = scanner
                    .next_match(finder.as_ref())
                    .map_err(|err| LogScanErr::Internal(err.to_string()))?
                {
                    let key = (
                        rec.item.ts.timestamp_nanos_opt().unwrap_or(0),
                        rec.item.source.clone(),
                        rec.item.line.clone(),
                    );
                    if !seen_slab.contains(&key) {
                        record_histogram_hit(
                            &mut buckets,
                            start_ts,
                            b_secs,
                            rec.item.ts,
                            rec.item.level,
                        );
                    }
                }
            }

            if include_rotated {
                let mut total_inflated = 0usize;
                for spec in &sources {
                    if src_filter.is_some_and(|f| spec.source != f) {
                        continue;
                    }
                    let segs = discover_rotated_segments(&spec.path, &allowed_roots, false);
                    for seg in segs {
                        let fallback_ts = DateTime::from_timestamp(seg.modified_epoch_secs, 0)
                            .unwrap_or_else(Utc::now);
                        stream_redacted_lines(
                            &seg,
                            &allowed_roots,
                            &mut total_inflated,
                            MAX_ROTATED_INFLATE_BYTES,
                            deadline,
                            |line| {
                                let (ts, level) = parse_log_line_meta(line, fallback_ts);
                                if ts >= effective_since
                                    && ts <= end_ts
                                    && finder
                                        .as_ref()
                                        .is_none_or(|f| f.find(line.as_bytes()).is_some())
                                {
                                    record_histogram_hit(&mut buckets, start_ts, b_secs, ts, level);
                                }
                                true
                            },
                        )
                        .map_err(LogScanErr::from_rotated)?;
                    }
                }
            }

            Ok(buckets)
        })
        .await;

    match res {
        Ok(Ok(b)) => AgentResponse::LogHistogramResult { buckets: b },
        Ok(Err(err)) => err.into_agent_response(),
        Err(err) => {
            tracing::error!(error = %err, "log histogram task join error");
            AgentResponse::Error {
                code: ErrorCode::InternalError,
                message: "log histogram task failed".to_owned(),
            }
        }
    }
}

fn record_histogram_hit(
    buckets: &mut [LogHistogramBucket],
    start_ts: DateTime<Utc>,
    bucket_secs: u32,
    ts: DateTime<Utc>,
    level: LogLevel,
) {
    if buckets.is_empty() {
        return;
    }
    let elapsed = (ts - start_ts).num_seconds().max(0) as u64;
    let idx = ((elapsed / u64::from(bucket_secs.max(1))) as usize).min(buckets.len() - 1);
    match level {
        LogLevel::Error => buckets[idx].error_count += 1,
        LogLevel::Warn => buckets[idx].warn_count += 1,
        LogLevel::Info => buckets[idx].info_count += 1,
        LogLevel::Debug => {}
    }
}

enum LogScanErr {
    Forbidden(String),
    InvalidInput(String),
    Timeout(String),
    Internal(String),
}

impl LogScanErr {
    fn from_rotated(err: RotatedReadError) -> Self {
        match err {
            RotatedReadError::Forbidden(msg) => Self::Forbidden(msg),
            RotatedReadError::DeadlineExceeded => Self::Timeout(err.to_string()),
            RotatedReadError::BombExceeded(_) | RotatedReadError::CorruptStream(_) => {
                Self::InvalidInput(err.to_string())
            }
            RotatedReadError::Io(io_err) => Self::Internal(io_err.to_string()),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    fn into_error_message(self) -> String {
        match self {
            Self::Forbidden(m) | Self::InvalidInput(m) | Self::Timeout(m) | Self::Internal(m) => m,
        }
    }

    fn into_agent_response(self) -> AgentResponse {
        match self {
            Self::Forbidden(message) => AgentResponse::Error {
                code: ErrorCode::Forbidden,
                message,
            },
            Self::InvalidInput(message) => AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                message,
            },
            Self::Timeout(message) => AgentResponse::Error {
                code: ErrorCode::UpstreamTimeout,
                message,
            },
            Self::Internal(err) => {
                tracing::warn!(error = %err, "host log scan failed");
                AgentResponse::Error {
                    code: ErrorCode::InternalError,
                    message: "failed to scan host logs".to_owned(),
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn query_rotated_segments_bounded(
    sources: &[LogSourceSpec],
    allowed_roots: &[PathBuf],
    source_filter: Option<&str>,
    query: Option<&str>,
    limit: u16,
    node_name: &str,
    since: Option<DateTime<Utc>>,
    until: Option<DateTime<Utc>>,
    deadline: Instant,
) -> Result<(Vec<LogBatchItem>, bool), LogScanErr> {
    let cap = usize::from(limit.clamp(1, 100));
    let src_filter = source_filter.map(str::trim).filter(|s| !s.is_empty());
    let finder = query
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|q| memmem::Finder::new(q.as_bytes()));

    let mut total_inflated = 0usize;
    let mut has_more = false;
    let mut seq = 0u64;
    let mut min_heap: BinaryHeap<Reverse<MergeRecord>> = BinaryHeap::with_capacity(cap);

    for (src_idx, spec) in sources.iter().enumerate() {
        if src_filter.is_some_and(|f| spec.source != f) {
            continue;
        }
        let segs = discover_rotated_segments(&spec.path, allowed_roots, false);
        for seg in segs {
            let fallback_ts =
                DateTime::from_timestamp(seg.modified_epoch_secs, 0).unwrap_or_else(Utc::now);
            stream_redacted_lines(
                &seg,
                allowed_roots,
                &mut total_inflated,
                MAX_ROTATED_INFLATE_BYTES,
                deadline,
                |line| {
                    let (ts, level) = parse_log_line_meta(line, fallback_ts);
                    if since.is_some_and(|s| ts < s) || until.is_some_and(|u| ts > u) {
                        return true;
                    }
                    if finder
                        .as_ref()
                        .is_some_and(|f| f.find(line.as_bytes()).is_none())
                    {
                        return true;
                    }
                    seq = seq.saturating_add(1);
                    let rec = MergeRecord {
                        ts,
                        source_idx: src_idx.saturating_add(10_000),
                        byte_offset: seq,
                        item: LogBatchItem {
                            ts,
                            node: node_name.to_owned(),
                            source: spec.source.clone(),
                            level,
                            line: line.to_owned(),
                        },
                    };
                    if min_heap.len() < cap {
                        min_heap.push(Reverse(rec));
                    } else if let Some(Reverse(oldest)) = min_heap.peek()
                        && rec > *oldest
                    {
                        min_heap.pop();
                        min_heap.push(Reverse(rec));
                        has_more = true;
                    } else {
                        has_more = true;
                    }
                    true
                },
            )
            .map_err(LogScanErr::from_rotated)?;
        }
    }

    let mut items = Vec::with_capacity(min_heap.len());
    while let Some(Reverse(rec)) = min_heap.pop() {
        items.push(rec.item);
    }
    Ok((items, has_more))
}

struct ProbeWindowBounds {
    min_ts: DateTime<Utc>,
    max_ts: DateTime<Utc>,
    block_end: u64,
}

/// Bounded `O(log N)` binary-search seek to `until` byte boundary (`<= 48` seek probes, `O(1)` RAM).
pub fn binary_seek_until_probe_with_stats(
    file: &mut File,
    file_len: u64,
    until: DateTime<Utc>,
) -> anyhow::Result<(u64, usize)> {
    if file_len <= BINARY_SEEK_MIN_BYTES {
        return Ok((file_len, 0));
    }

    let mut buf = [0u8; PROBE_WINDOW_BYTES];
    let mut seeks = 0usize;

    let eof_off = file_len.saturating_sub(PROBE_WINDOW_BYTES as u64);
    seeks += 1;
    if let Some(bounds) = probe_window_at(file, eof_off, file_len, &mut buf)?
        && bounds.max_ts <= until
    {
        return Ok((file_len, seeks));
    }

    let mut low = 0u64;
    let mut high = file_len;

    while high.saturating_sub(low) > (SCAN_CHUNK_BYTES as u64 * 2) && seeks < MAX_BINARY_SEEK_PROBES
    {
        let mid = low + (high - low) / 2;
        seeks += 1;
        match probe_window_at(file, mid, file_len, &mut buf)? {
            Some(bounds) => {
                if bounds.min_ts <= until && bounds.max_ts > until {
                    return Ok((bounds.block_end.min(file_len), seeks));
                } else if bounds.max_ts <= until {
                    let next_low = bounds.block_end.max(mid.saturating_add(1)).min(high);
                    if next_low <= low {
                        break;
                    }
                    low = next_low;
                } else {
                    high = mid;
                }
            }
            None => {
                high = mid;
            }
        }
    }

    Ok((high.min(file_len), seeks))
}

fn probe_window_at(
    file: &mut File,
    offset: u64,
    file_len: u64,
    buf: &mut [u8; PROBE_WINDOW_BYTES],
) -> anyhow::Result<Option<ProbeWindowBounds>> {
    if offset >= file_len {
        return Ok(None);
    }
    let to_read = ((file_len - offset).min(PROBE_WINDOW_BYTES as u64)) as usize;
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(&mut buf[..to_read])?;
    Ok(probe_window_timestamps(&buf[..to_read], offset, file_len))
}

fn probe_window_timestamps(buf: &[u8], offset: u64, file_len: u64) -> Option<ProbeWindowBounds> {
    if buf.is_empty() {
        return None;
    }
    let start_in_buf = if offset == 0 {
        0usize
    } else {
        memchr(b'\n', buf)? + 1
    };
    let mut cursor = start_in_buf;
    let mut lines_checked = 0usize;
    let mut min_ts: Option<DateTime<Utc>> = None;
    let mut max_ts: Option<DateTime<Utc>> = None;
    let mut last_end = offset + start_in_buf as u64;
    let reaches_eof = offset + buf.len() as u64 >= file_len;

    while cursor < buf.len() && lines_checked < PROBE_MAX_LINES {
        let line_end = match memchr(b'\n', &buf[cursor..]) {
            Some(rel) => cursor + rel + 1,
            None if reaches_eof => buf.len(),
            None => break,
        };
        let raw_line = &buf[cursor..line_end];
        let no_lf = raw_line.strip_suffix(b"\n").unwrap_or(raw_line);
        let trimmed = no_lf.strip_suffix(b"\r").unwrap_or(no_lf);
        cursor = line_end;
        lines_checked += 1;
        if trimmed.is_empty() || trimmed.contains(&b'\0') {
            continue;
        }
        let text = String::from_utf8_lossy(trimmed);
        if let Some(ts) = parse_explicit_log_timestamp(&text) {
            min_ts = Some(min_ts.map_or(ts, |m| m.min(ts)));
            max_ts = Some(max_ts.map_or(ts, |m| m.max(ts)));
            last_end = offset + line_end as u64;
        }
    }

    match (min_ts, max_ts) {
        (Some(lo), Some(hi)) => Some(ProbeWindowBounds {
            min_ts: lo,
            max_ts: hi,
            block_end: last_end,
        }),
        _ => None,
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
    last_seen_ts: Option<DateTime<Utc>>,
    source_idx: usize,
    pem_skip_remaining: usize,
    since: Option<DateTime<Utc>>,
    until: Option<DateTime<Utc>>,
}

impl ReverseFileScanner {
    #[allow(clippy::too_many_arguments)]
    fn open(
        spec: &LogSourceSpec,
        allowed_roots: &[PathBuf],
        source_idx: usize,
        node_name: &str,
        max_scan_bytes: u64,
        deadline: Instant,
        since: Option<DateTime<Utc>>,
        until: Option<DateTime<Utc>>,
    ) -> Result<Option<Self>, LogScanErr> {
        let Some(mut file) = open_jailed_regular_file(&spec.path, allowed_roots)
            .map_err(LogScanErr::from_rotated)?
        else {
            return Ok(None);
        };
        let meta = file
            .metadata()
            .map_err(|err| LogScanErr::Internal(err.to_string()))?;
        let file_len = meta.len();
        let fallback_ts = meta
            .modified()
            .map(DateTime::<Utc>::from)
            .unwrap_or_else(|_| Utc::now());

        let start_pos = if let Some(u) = until
            && file_len > BINARY_SEEK_MIN_BYTES
        {
            binary_seek_until_probe_with_stats(&mut file, file_len, u)
                .map_err(|err| LogScanErr::Internal(err.to_string()))?
                .0
        } else if let Some(s) = since
            && file_len > BINARY_SEEK_MIN_BYTES
        {
            let mut probe_buf = [0u8; PROBE_WINDOW_BYTES];
            let eof_off = file_len.saturating_sub(PROBE_WINDOW_BYTES as u64);
            if let Some(bounds) = probe_window_at(&mut file, eof_off, file_len, &mut probe_buf)
                .map_err(|err| LogScanErr::Internal(err.to_string()))?
                && bounds.max_ts < s
            {
                0
            } else {
                file_len
            }
        } else {
            file_len
        };

        Ok(Some(Self {
            file,
            pos: start_pos,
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
            last_seen_ts: None,
            source_idx,
            pem_skip_remaining: 0,
            since,
            until,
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
                if !trimmed.is_empty() && trimmed.iter().any(|&b| b != 0) {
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
                if !line_bytes.is_empty() && line_bytes.iter().any(|&b| b != 0) {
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
        let ts = self.last_seen_ts.unwrap_or(self.fallback_ts);
        if self.until.is_some_and(|u| ts > u) || self.since.is_some_and(|s| ts < s) {
            return None;
        }
        if finder.is_some_and(|f| f.find(b"[REDACTED]").is_none()) {
            return None;
        }
        Some(MergeRecord {
            ts,
            source_idx: self.source_idx,
            byte_offset,
            item: LogBatchItem {
                ts,
                node: self.node_name.clone(),
                source: self.source.clone(),
                level: LogLevel::Info,
                line: "[REDACTED]".to_owned(),
            },
        })
    }

    fn emit_plain_line(
        &mut self,
        byte_offset: u64,
        raw_line: &[u8],
        finder: Option<&memmem::Finder<'_>>,
    ) -> Option<MergeRecord> {
        if raw_line.iter().all(|&b| b == 0) {
            return None;
        }
        let scrubbed = InStreamRedactor::redact_all(raw_line);
        let line = String::from_utf8_lossy(&scrubbed).into_owned();
        let explicit_ts = parse_explicit_log_timestamp(&line);
        let effective_fallback = self.last_seen_ts.unwrap_or(self.fallback_ts);
        let (ts, level) = parse_log_line_meta(&line, effective_fallback);
        if let Some(ex) = explicit_ts {
            self.last_seen_ts = Some(ex);
        }

        if self.until.is_some_and(|u| ts > u) {
            return None;
        }
        if self.since.is_some_and(|s| ts < s) {
            if explicit_ts.is_some() {
                self.pos = 0;
                self.lines_desc.clear();
                self.pem_pending_body.clear();
                self.ready_flush.clear();
            }
            return None;
        }
        if finder.is_some_and(|f| f.find(&scrubbed).is_none()) {
            return None;
        }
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

        let (single_items, _) = query_files_reverse_8kb_window(
            &[LogSourceSpec {
                path: single_path,
                source: "svc".into(),
            }],
            std::slice::from_ref(&dir),
            None,
            None,
            50,
            "edge-pem",
            None,
            None,
            MAX_SCAN_BYTES_PER_SOURCE,
            Instant::now() + SCAN_DEADLINE,
        )
        .map_err(|e| anyhow::anyhow!(e.into_error_message()))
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
        let (unclosed_items, _) = query_files_reverse_8kb_window(
            &[LogSourceSpec {
                path: unclosed_path,
                source: "svc".into(),
            }],
            std::slice::from_ref(&dir),
            None,
            None,
            50,
            "edge-pem",
            None,
            None,
            MAX_SCAN_BYTES_PER_SOURCE,
            Instant::now() + SCAN_DEADLINE,
        )
        .map_err(|e| anyhow::anyhow!(e.into_error_message()))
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
        let (b64_items, _) = query_files_reverse_8kb_window(
            &[LogSourceSpec {
                path: b64_path,
                source: "svc".into(),
            }],
            std::slice::from_ref(&dir),
            None,
            None,
            50,
            "edge-cap",
            None,
            None,
            MAX_SCAN_BYTES_PER_SOURCE,
            Instant::now() + SCAN_DEADLINE,
        )
        .map_err(|e| anyhow::anyhow!(e.into_error_message()))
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
        let (capped_items, capped_more) = query_files_reverse_8kb_window(
            &[LogSourceSpec {
                path: large_path,
                source: "svc".into(),
            }],
            std::slice::from_ref(&dir),
            None,
            Some("never_found_token"),
            50,
            "edge-cap",
            None,
            None,
            32 * 1024,
            Instant::now() + Duration::from_secs(4),
        )
        .map_err(|e| anyhow::anyhow!(e.into_error_message()))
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
        let (ov_items, ov_more) = query_files_reverse_8kb_window(
            &[LogSourceSpec {
                path: overflow_b64_path,
                source: "svc".into(),
            }],
            std::slice::from_ref(&dir),
            None,
            None,
            10,
            "edge-cap",
            None,
            None,
            MAX_SCAN_BYTES_PER_SOURCE,
            Instant::now() + SCAN_DEADLINE,
        )
        .map_err(|e| anyhow::anyhow!(e.into_error_message()))
        .unwrap();
        assert_eq!(ov_items.len(), 10);
        assert!(ov_more);
        assert_eq!(ov_items[9].line, "LATESTTOKEN999");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn contiguous_file_binary_seek_honors_since_and_until() {
        let dir = temp_log_dir("contig-seek");
        let log_path = dir.join("contig.log");
        let base_ts = DateTime::parse_from_rfc3339("2026-12-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        {
            let mut f = std::fs::File::create(&log_path).unwrap();
            for i in 0..2500i64 {
                let ts = base_ts + ChronoDuration::seconds(i);
                writeln!(
                    f,
                    "{} INFO contig-seq={i:04} {}",
                    ts.to_rfc3339(),
                    "P".repeat(90)
                )
                .unwrap();
            }
            f.flush().unwrap();
        }
        let since = base_ts + ChronoDuration::seconds(1100);
        let until = base_ts + ChronoDuration::seconds(1109);
        let (items, _) = query_files_reverse_8kb_window(
            &[LogSourceSpec {
                path: log_path,
                source: "svc".into(),
            }],
            std::slice::from_ref(&dir),
            None,
            None,
            50,
            "edge-contig",
            Some(since),
            Some(until),
            MAX_SCAN_BYTES_PER_SOURCE,
            Instant::now() + SCAN_DEADLINE,
        )
        .map_err(|e| anyhow::anyhow!(e.into_error_message()))
        .unwrap();
        assert_eq!(items.len(), 10);
        assert!(items[0].line.contains("contig-seq=1100"));
        assert!(items[9].line.contains("contig-seq=1109"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
