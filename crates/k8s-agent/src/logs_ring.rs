//! Fixed `4 MiB` (`dmesg`-style) circular byte slab with zero-allocation ingest and `memchr` queries.

use std::collections::VecDeque;

use anyhow::anyhow;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use common::{InStreamRedactor, LogBatchItem, LogHistogramBucket, LogLevel};
use memchr::memmem;

pub const LOG_RING_SLAB_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_LOG_LINE_BYTES: usize = 16_384;
pub const MAX_LOG_SOURCE_BYTES: usize = 255;
pub const MAX_HISTOGRAM_BUCKETS: u32 = 240;

const HEADER_LEN: usize = 20;
const RECORD_MAGIC: u8 = 0xA5;

/// Fixed-size `4 MiB` circular byte slab keeping intact scrubbed UTF-8 log records.
pub struct LogRingSlab {
    node_name: String,
    buf: Box<[u8; LOG_RING_SLAB_BYTES]>,
    head: u64,
    tail: u64,
    records: usize,
}

impl LogRingSlab {
    /// Allocates the `4 MiB` circular slab directly on the heap without stack overflow.
    pub fn new(node_name: impl Into<String>) -> anyhow::Result<Self> {
        let boxed: Box<[u8]> = vec![0u8; LOG_RING_SLAB_BYTES].into_boxed_slice();
        let buf: Box<[u8; LOG_RING_SLAB_BYTES]> = boxed
            .try_into()
            .map_err(|_| anyhow!("log ring slab allocation length mismatch"))?;
        Ok(Self {
            node_name: node_name.into(),
            buf,
            head: 0,
            tail: 0,
            records: 0,
        })
    }

    pub fn node_name(&self) -> &str {
        &self.node_name
    }

    pub fn len_bytes(&self) -> usize {
        (self.head - self.tail) as usize
    }

    pub const fn record_count(&self) -> usize {
        self.records
    }

    pub fn raw_slab_bytes(&self) -> &[u8; LOG_RING_SLAB_BYTES] {
        &self.buf
    }

    /// Appends an already-scrubbed log line directly into the `4 MiB` ring with zero heap allocation.
    pub fn push_scrubbed(
        &mut self,
        ts: DateTime<Utc>,
        level: LogLevel,
        source: &str,
        scrubbed_line: &str,
    ) {
        let src = truncate_utf8(source, MAX_LOG_SOURCE_BYTES);
        let max_line = MAX_LOG_LINE_BYTES.min(LOG_RING_SLAB_BYTES - HEADER_LEN - src.len());
        let line = truncate_utf8(scrubbed_line, max_line);

        let src_len = src.len();
        let line_len = line.len();
        let rec_len = (HEADER_LEN + src_len + line_len) as u64;

        while self.head - self.tail + rec_len > LOG_RING_SLAB_BYTES as u64 {
            let mut hdr = [0u8; HEADER_LEN];
            self.read_ring_slice(self.tail, &mut hdr);
            if hdr[13] != RECORD_MAGIC {
                self.tail = self.head;
                self.records = 0;
                break;
            }
            let old_src = usize::from(u16::from_le_bytes([hdr[14], hdr[15]]));
            let old_line = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]) as usize;
            let old_len = (HEADER_LEN + old_src + old_line) as u64;
            self.tail = (self.tail + old_len).min(self.head);
            self.records = self.records.saturating_sub(1);
        }

        let hdr = encode_header(ts, level, src_len as u16, line_len as u32);
        self.write_ring_slice(self.head, &hdr);
        self.write_ring_slice(self.head + HEADER_LEN as u64, src.as_bytes());
        self.write_ring_slice(
            self.head + HEADER_LEN as u64 + src_len as u64,
            line.as_bytes(),
        );
        self.head += rec_len;
        self.records += 1;
    }

    /// Scrubs `raw_line` through [`InStreamRedactor`] and stores the masked output in the slab.
    pub fn push_and_redact(
        &mut self,
        ts: DateTime<Utc>,
        level: LogLevel,
        source: &str,
        raw_line: &str,
    ) -> String {
        let scrubbed = InStreamRedactor::redact_str(raw_line);
        self.push_scrubbed(ts, level, source, &scrubbed);
        scrubbed
    }

    /// Queries intact slab records in chronological order, clamped to `1..=100`.
    pub fn query(
        &self,
        source_filter: Option<&str>,
        query: Option<&str>,
        limit: u16,
    ) -> (Vec<LogBatchItem>, bool) {
        self.query_window(source_filter, query, limit, None, None)
    }

    /// Queries intact slab records in chronological order within `[since, until]`, clamped to `1..=100`.
    pub fn query_window(
        &self,
        source_filter: Option<&str>,
        query: Option<&str>,
        limit: u16,
        since: Option<DateTime<Utc>>,
        until: Option<DateTime<Utc>>,
    ) -> (Vec<LogBatchItem>, bool) {
        self.query_bounded(
            source_filter,
            query,
            usize::from(limit.clamp(1, 100)),
            since,
            until,
        )
    }

    /// Queries up to `max_items` (clamped `<= 1000`) recent slab records for live `StreamLogs` tailing.
    pub fn query_tail(
        &self,
        source_filter: Option<&str>,
        query: Option<&str>,
        max_items: u16,
    ) -> Vec<LogBatchItem> {
        let cap = usize::from(max_items.min(1000));
        if cap == 0 {
            return Vec::new();
        }
        self.query_bounded(source_filter, query, cap, None, None).0
    }

    fn query_bounded(
        &self,
        source_filter: Option<&str>,
        query: Option<&str>,
        cap: usize,
        since: Option<DateTime<Utc>>,
        until: Option<DateTime<Utc>>,
    ) -> (Vec<LogBatchItem>, bool) {
        struct SlabRecordRef {
            pos: u64,
            ts: DateTime<Utc>,
            level: LogLevel,
            src_len: usize,
            line_len: usize,
        }

        let src_filter = source_filter.map(str::trim).filter(|s| !s.is_empty());
        let needle = query
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|q| memmem::Finder::new(q.as_bytes()));

        let mut matches: VecDeque<SlabRecordRef> = VecDeque::with_capacity(cap);
        let mut has_more = false;
        let mut pos = self.tail;
        let mut hdr = [0u8; HEADER_LEN];
        let mut src_buf = [0u8; MAX_LOG_SOURCE_BYTES];
        let mut line_buf = Vec::with_capacity(512);

        while pos < self.head {
            self.read_ring_slice(pos, &mut hdr);
            if hdr[13] != RECORD_MAGIC {
                break;
            }
            let Some((ts, level, src_len, line_len)) = decode_header(&hdr) else {
                break;
            };
            let rec_len = (HEADER_LEN + src_len + line_len) as u64;
            if pos + rec_len > self.head || src_len > MAX_LOG_SOURCE_BYTES {
                break;
            }

            let ts_ok = since.is_none_or(|s| ts >= s) && until.is_none_or(|u| ts <= u);
            let src_ok = if ts_ok {
                match src_filter {
                    Some(filter) => {
                        self.read_ring_slice(pos + HEADER_LEN as u64, &mut src_buf[..src_len]);
                        std::str::from_utf8(&src_buf[..src_len]).is_ok_and(|src| src == filter)
                    }
                    None => true,
                }
            } else {
                false
            };

            if src_ok {
                let q_ok = match needle.as_ref() {
                    Some(finder) => {
                        line_buf.resize(line_len, 0);
                        self.read_ring_slice(pos + (HEADER_LEN + src_len) as u64, &mut line_buf);
                        finder.find(&line_buf).is_some()
                    }
                    None => true,
                };
                if q_ok {
                    if matches.len() == cap {
                        matches.pop_front();
                        has_more = true;
                    }
                    matches.push_back(SlabRecordRef {
                        pos,
                        ts,
                        level,
                        src_len,
                        line_len,
                    });
                }
            }
            pos += rec_len;
        }

        let mut items = Vec::with_capacity(matches.len());
        for rec in matches {
            self.read_ring_slice(rec.pos + HEADER_LEN as u64, &mut src_buf[..rec.src_len]);
            let source = std::str::from_utf8(&src_buf[..rec.src_len])
                .unwrap_or("")
                .to_owned();
            line_buf.resize(rec.line_len, 0);
            self.read_ring_slice(rec.pos + (HEADER_LEN + rec.src_len) as u64, &mut line_buf);
            let line = String::from_utf8_lossy(&line_buf).into_owned();
            items.push(LogBatchItem {
                ts: rec.ts,
                node: self.node_name.clone(),
                source,
                level: rec.level,
                line,
            });
        }

        (items, has_more)
    }

    /// Aggregates `ERROR`, `WARN`, and `INFO` log counts into up to `240` time buckets.
    pub fn histogram(
        &self,
        source_filter: Option<&str>,
        query: Option<&str>,
        window_secs: u32,
        bucket_secs: u32,
        now: DateTime<Utc>,
    ) -> Vec<LogHistogramBucket> {
        self.histogram_window(
            source_filter,
            query,
            window_secs,
            bucket_secs,
            None,
            None,
            now,
        )
        .0
    }

    /// Aggregates `ERROR`, `WARN`, and `INFO` log counts within `[since, until]` and returns seen slab dedup hashes.
    #[allow(clippy::too_many_arguments)]
    pub fn histogram_window(
        &self,
        source_filter: Option<&str>,
        query: Option<&str>,
        window_secs: u32,
        bucket_secs: u32,
        since: Option<DateTime<Utc>>,
        until: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> (
        Vec<LogHistogramBucket>,
        std::collections::HashSet<(i64, String, String)>,
    ) {
        let end_ts = until.unwrap_or(now);
        let b_secs = bucket_secs.max(1);
        let w_secs = window_secs.max(1);
        let bucket_count = w_secs.div_ceil(b_secs).clamp(1, MAX_HISTOGRAM_BUCKETS) as usize;
        let start_ts = end_ts - ChronoDuration::seconds(i64::from(w_secs));

        let mut buckets: Vec<LogHistogramBucket> = (0..bucket_count)
            .map(|idx| LogHistogramBucket {
                bucket_at: start_ts + ChronoDuration::seconds(i64::from(b_secs) * (idx as i64)),
                error_count: 0,
                warn_count: 0,
                info_count: 0,
            })
            .collect();
        let mut seen = std::collections::HashSet::new();

        let src_filter = source_filter.map(str::trim).filter(|s| !s.is_empty());
        let needle = query
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|q| memmem::Finder::new(q.as_bytes()));

        let mut pos = self.tail;
        let mut hdr = [0u8; HEADER_LEN];
        let mut src_buf = [0u8; MAX_LOG_SOURCE_BYTES];
        let mut line_buf = Vec::with_capacity(512);

        while pos < self.head {
            self.read_ring_slice(pos, &mut hdr);
            if hdr[13] != RECORD_MAGIC {
                break;
            }
            let Some((ts, level, src_len, line_len)) = decode_header(&hdr) else {
                break;
            };
            let rec_len = (HEADER_LEN + src_len + line_len) as u64;
            if pos + rec_len > self.head || src_len > MAX_LOG_SOURCE_BYTES {
                break;
            }

            if ts >= start_ts && ts <= end_ts && since.is_none_or(|s| ts >= s) {
                self.read_ring_slice(pos + HEADER_LEN as u64, &mut src_buf[..src_len]);
                let src_str = std::str::from_utf8(&src_buf[..src_len]).unwrap_or("");
                if src_filter.is_none_or(|f| src_str == f) {
                    line_buf.resize(line_len, 0);
                    self.read_ring_slice(pos + (HEADER_LEN + src_len) as u64, &mut line_buf);
                    let q_ok = needle
                        .as_ref()
                        .is_none_or(|finder| finder.find(&line_buf).is_some());
                    if q_ok {
                        if seen.len() < 8192 {
                            seen.insert((
                                ts.timestamp_nanos_opt().unwrap_or(0),
                                src_str.to_owned(),
                                String::from_utf8_lossy(&line_buf).into_owned(),
                            ));
                        }
                        let elapsed = (ts - start_ts).num_seconds().max(0) as u64;
                        let idx = ((elapsed / u64::from(b_secs)) as usize).min(bucket_count - 1);
                        match level {
                            LogLevel::Error => buckets[idx].error_count += 1,
                            LogLevel::Warn => buckets[idx].warn_count += 1,
                            LogLevel::Info => buckets[idx].info_count += 1,
                            LogLevel::Debug => {}
                        }
                    }
                }
            }
            pos += rec_len;
        }

        (buckets, seen)
    }

    fn write_ring_slice(&mut self, offset: u64, src: &[u8]) {
        let start = (offset as usize) & (LOG_RING_SLAB_BYTES - 1);
        let first = (LOG_RING_SLAB_BYTES - start).min(src.len());
        self.buf[start..start + first].copy_from_slice(&src[..first]);
        if first < src.len() {
            self.buf[..src.len() - first].copy_from_slice(&src[first..]);
        }
    }

    fn read_ring_slice(&self, offset: u64, dst: &mut [u8]) {
        let total = dst.len();
        let start = (offset as usize) & (LOG_RING_SLAB_BYTES - 1);
        let first = (LOG_RING_SLAB_BYTES - start).min(total);
        dst[..first].copy_from_slice(&self.buf[start..start + first]);
        if first < total {
            dst[first..].copy_from_slice(&self.buf[..total - first]);
        }
    }
}

/// Extracts an explicit leading RFC-3339 timestamp from a log line, if present.
pub fn parse_explicit_log_timestamp(line: &str) -> Option<DateTime<Utc>> {
    line.split_ascii_whitespace()
        .next()
        .and_then(|tok| DateTime::parse_from_rfc3339(tok).ok())
        .map(|dt| dt.with_timezone(&Utc))
}

/// Extracts optional leading RFC-3339 timestamp and severity level from a scrubbed log line.
pub fn parse_log_line_meta(line: &str, fallback_ts: DateTime<Utc>) -> (DateTime<Utc>, LogLevel) {
    let ts = parse_explicit_log_timestamp(line).unwrap_or(fallback_ts);

    let probe = &line.as_bytes()[..line.len().min(256)];
    let level = if contains_ascii_ci(probe, b"ERROR")
        || contains_ascii_ci(probe, b"FATAL")
        || contains_ascii_ci(probe, b"CRITICAL")
        || contains_ascii_ci(probe, b"PANIC")
    {
        LogLevel::Error
    } else if contains_ascii_ci(probe, b"WARN") {
        LogLevel::Warn
    } else if contains_ascii_ci(probe, b"DEBUG") || contains_ascii_ci(probe, b"TRACE") {
        LogLevel::Debug
    } else {
        LogLevel::Info
    };

    (ts, level)
}

fn contains_ascii_ci(haystack: &[u8], upper_needle: &[u8]) -> bool {
    if haystack.len() < upper_needle.len() {
        return false;
    }
    haystack
        .windows(upper_needle.len())
        .any(|win| win.eq_ignore_ascii_case(upper_needle))
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    let mut end = max_bytes.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn encode_header(
    ts: DateTime<Utc>,
    level: LogLevel,
    src_len: u16,
    line_len: u32,
) -> [u8; HEADER_LEN] {
    let mut hdr = [0u8; HEADER_LEN];
    hdr[0..8].copy_from_slice(&ts.timestamp().to_le_bytes());
    hdr[8..12].copy_from_slice(&ts.timestamp_subsec_nanos().to_le_bytes());
    hdr[12] = match level {
        LogLevel::Error => 0,
        LogLevel::Warn => 1,
        LogLevel::Info => 2,
        LogLevel::Debug => 3,
    };
    hdr[13] = RECORD_MAGIC;
    hdr[14..16].copy_from_slice(&src_len.to_le_bytes());
    hdr[16..20].copy_from_slice(&line_len.to_le_bytes());
    hdr
}

fn decode_header(hdr: &[u8; HEADER_LEN]) -> Option<(DateTime<Utc>, LogLevel, usize, usize)> {
    let secs = i64::from_le_bytes(hdr[0..8].try_into().ok()?);
    let nanos = u32::from_le_bytes(hdr[8..12].try_into().ok()?);
    let ts = DateTime::from_timestamp(secs, nanos)?;
    let level = match hdr[12] {
        0 => LogLevel::Error,
        1 => LogLevel::Warn,
        2 => LogLevel::Info,
        _ => LogLevel::Debug,
    };
    let src_len = usize::from(u16::from_le_bytes([hdr[14], hdr[15]]));
    let line_len = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]) as usize;
    Some((ts, level, src_len, line_len))
}
