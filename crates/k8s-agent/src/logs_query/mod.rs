//! SIMD `8 KB` `memchr` reverse chunk log scanner and `BinaryHeap` k-way merge (`limit <= 100`).

mod scanner;

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{AgentResponse, ErrorCode, LogBatchItem};
use memchr::memmem;

use crate::logs_ring::LogRingSlab;
use crate::logs_watcher::LogSourceSpec;
use scanner::{MergeRecord, ReverseFileScanner};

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
