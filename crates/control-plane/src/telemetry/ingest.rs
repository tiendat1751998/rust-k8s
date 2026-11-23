//! Bounded `mpsc::channel(1024)` ingest buffer and PostgreSQL 16 `UNNEST` bulk writer.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use common::{MetricsBatch, NodeId, NodeMetricsSample, WorkspaceId};
use sqlx::PgPool;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::db::begin_workspace_tx;

pub const INGEST_CHANNEL_CAPACITY: usize = 1024;
pub const INGEST_BATCH_LIMIT: usize = 200;
pub const INGEST_FLUSH_INTERVAL: Duration = Duration::from_secs(1);
const CLOCK_SKEW_MAX_PAST_MINUTES: i64 = 5;
const CLOCK_SKEW_MAX_FUTURE_MINUTES: i64 = 1;
const DB_FLUSH_TIMEOUT: Duration = Duration::from_secs(5);

/// Validated sample queued for bulk PostgreSQL `UNNEST` insertion into `node_metrics_raw`.
#[derive(Debug, Clone, PartialEq)]
pub struct QueuedMetricSample {
    pub workspace_id: WorkspaceId,
    pub sample: NodeMetricsSample,
    pub checked_at: DateTime<Utc>,
}

/// Bounded ingest queue connecting live WebSocket tunnel sessions to the `UNNEST` batch flusher.
#[derive(Clone)]
pub struct TelemetryIngestBuffer {
    tx: mpsc::Sender<QueuedMetricSample>,
    rx: Arc<Mutex<Option<mpsc::Receiver<QueuedMetricSample>>>>,
    dropped_samples_total: Arc<AtomicU64>,
    rejected_samples_total: Arc<AtomicU64>,
    flushed_samples_total: Arc<AtomicU64>,
}

impl TelemetryIngestBuffer {
    pub fn new() -> Self {
        let (tx, rx) = mpsc::channel(INGEST_CHANNEL_CAPACITY);
        Self {
            tx,
            rx: Arc::new(Mutex::new(Some(rx))),
            dropped_samples_total: Arc::new(AtomicU64::new(0)),
            rejected_samples_total: Arc::new(AtomicU64::new(0)),
            flushed_samples_total: Arc::new(AtomicU64::new(0)),
        }
    }

    fn record_rejection(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
        recorded_at: DateTime<Utc>,
        checked_at: DateTime<Utc>,
        reason: &'static str,
    ) {
        let rejected = self.rejected_samples_total.fetch_add(1, Ordering::Relaxed) + 1;
        if rejected == 1 || rejected.is_multiple_of(100) {
            tracing::warn!(
                workspace_id = %workspace_id,
                node_id = %node_id,
                recorded_at = %recorded_at,
                checked_at = %checked_at,
                rejected_total = rejected,
                reason,
                "rejecting metric sample before UNNEST queue"
            );
        }
    }

    /// Validates, binds to authenticated `(workspace_id, node_id)`, and non-blockingly enqueues samples.
    pub fn try_enqueue_batch(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
        batch: MetricsBatch,
    ) {
        let checked_at = Utc::now();
        let min_recorded_at = checked_at - ChronoDuration::minutes(CLOCK_SKEW_MAX_PAST_MINUTES);
        let max_recorded_at = checked_at + ChronoDuration::minutes(CLOCK_SKEW_MAX_FUTURE_MINUTES);

        for mut sample in batch.samples {
            if !sample.cpu_pct.is_finite() || !sample.load_1m.is_finite() {
                self.record_rejection(
                    workspace_id,
                    node_id,
                    sample.recorded_at,
                    checked_at,
                    "non-finite float metric",
                );
                continue;
            }
            if sample.recorded_at < min_recorded_at || sample.recorded_at > max_recorded_at {
                self.record_rejection(
                    workspace_id,
                    node_id,
                    sample.recorded_at,
                    checked_at,
                    "clock skew outside [checked_at - 5m, checked_at + 1m]",
                );
                continue;
            }
            // Enforce authenticated tunnel identity; never trust a client-supplied node_id.
            sample.node_id = node_id;
            sample.cpu_pct = sample.cpu_pct.clamp(0.0, 100.0);
            sample.load_1m = sample.load_1m.max(0.0);
            sample.mem_used_bytes = sample.mem_used_bytes.max(0);
            sample.mem_total_bytes = sample.mem_total_bytes.max(0);
            sample.disk_used_bytes = sample.disk_used_bytes.max(0);
            sample.disk_total_bytes = sample.disk_total_bytes.max(0);
            sample.net_rx_bytes_sec = sample.net_rx_bytes_sec.max(0);
            sample.net_tx_bytes_sec = sample.net_tx_bytes_sec.max(0);

            let item = QueuedMetricSample {
                workspace_id,
                sample,
                checked_at,
            };
            if let Err(err) = self.tx.try_send(item) {
                let dropped = self.dropped_samples_total.fetch_add(1, Ordering::Relaxed) + 1;
                if dropped == 1 || dropped.is_multiple_of(100) {
                    tracing::warn!(
                        workspace_id = %workspace_id,
                        node_id = %node_id,
                        dropped_total = dropped,
                        error = %err,
                        "telemetry ingest buffer saturated; dropping sample"
                    );
                }
            }
        }
    }

    /// Takes ownership of the single bounded receiver when spawning the ingest worker.
    pub fn take_receiver(&self) -> Option<mpsc::Receiver<QueuedMetricSample>> {
        self.rx
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
    }

    pub fn dropped_samples_total(&self) -> u64 {
        self.dropped_samples_total.load(Ordering::Relaxed)
    }

    pub fn rejected_samples_total(&self) -> u64 {
        self.rejected_samples_total.load(Ordering::Relaxed)
    }

    pub fn flushed_samples_total(&self) -> u64 {
        self.flushed_samples_total.load(Ordering::Relaxed)
    }
}

impl Default for TelemetryIngestBuffer {
    fn default() -> Self {
        Self::new()
    }
}

/// Bulk-inserts one workspace's buffered samples into `node_metrics_raw` via PostgreSQL `UNNEST`.
#[tracing::instrument(skip(pool, samples), fields(workspace_id = %workspace_id, count = samples.len()))]
pub async fn flush_workspace_samples(
    pool: &PgPool,
    workspace_id: WorkspaceId,
    samples: &[QueuedMetricSample],
) -> Result<u64, sqlx::Error> {
    if samples.is_empty() {
        return Ok(0);
    }

    let n = samples.len();
    let mut workspace_ids = Vec::with_capacity(n);
    let mut node_ids = Vec::with_capacity(n);
    let mut recorded_ats = Vec::with_capacity(n);
    let mut checked_ats = Vec::with_capacity(n);
    let mut cpu_pcts = Vec::with_capacity(n);
    let mut mem_used = Vec::with_capacity(n);
    let mut mem_total = Vec::with_capacity(n);
    let mut disk_used = Vec::with_capacity(n);
    let mut disk_total = Vec::with_capacity(n);
    let mut net_rx = Vec::with_capacity(n);
    let mut net_tx = Vec::with_capacity(n);
    let mut loads = Vec::with_capacity(n);
    let mut dropped_logs = Vec::with_capacity(n);

    let ws_uuid = workspace_id.as_uuid();
    for item in samples {
        let s = &item.sample;
        workspace_ids.push(ws_uuid);
        node_ids.push(s.node_id.as_uuid());
        recorded_ats.push(s.recorded_at);
        checked_ats.push(item.checked_at);
        cpu_pcts.push(s.cpu_pct);
        mem_used.push(s.mem_used_bytes);
        mem_total.push(s.mem_total_bytes);
        disk_used.push(s.disk_used_bytes);
        disk_total.push(s.disk_total_bytes);
        net_rx.push(s.net_rx_bytes_sec);
        net_tx.push(s.net_tx_bytes_sec);
        loads.push(s.load_1m);
        dropped_logs.push(i64::try_from(s.dropped_logs_total).unwrap_or(i64::MAX));
    }

    let mut tx = begin_workspace_tx(pool, workspace_id).await?;
    let res = sqlx::query(
        "INSERT INTO node_metrics_raw ( \
             workspace_id, node_id, recorded_at, checked_at, cpu_pct, \
             mem_used_bytes, mem_total_bytes, disk_used_bytes, disk_total_bytes, \
             net_rx_bytes_sec, net_tx_bytes_sec, load_1m, dropped_logs_total \
         ) \
         SELECT * FROM UNNEST( \
             $1::uuid[], $2::uuid[], $3::timestamptz[], $4::timestamptz[], $5::real[], \
             $6::int8[], $7::int8[], $8::int8[], $9::int8[], \
             $10::int8[], $11::int8[], $12::real[], $13::int8[] \
         ) \
         ON CONFLICT (workspace_id, node_id, recorded_at) DO NOTHING",
    )
    .bind(&workspace_ids)
    .bind(&node_ids)
    .bind(&recorded_ats)
    .bind(&checked_ats)
    .bind(&cpu_pcts)
    .bind(&mem_used)
    .bind(&mem_total)
    .bind(&disk_used)
    .bind(&disk_total)
    .bind(&net_rx)
    .bind(&net_tx)
    .bind(&loads)
    .bind(&dropped_logs)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    Ok(res.rows_affected())
}

async fn flush_grouped_batch(pool: &PgPool, batch: &mut Vec<QueuedMetricSample>) -> u64 {
    if batch.is_empty() {
        return 0;
    }

    let mut grouped: BTreeMap<WorkspaceId, Vec<QueuedMetricSample>> = BTreeMap::new();
    for item in batch.drain(..) {
        grouped.entry(item.workspace_id).or_default().push(item);
    }

    let mut total_written = 0_u64;
    for (ws_id, items) in grouped {
        let ws_len = items.len();
        match tokio::time::timeout(
            DB_FLUSH_TIMEOUT,
            flush_workspace_samples(pool, ws_id, &items),
        )
        .await
        {
            Ok(Ok(rows)) => {
                total_written = total_written.saturating_add(rows);
            }
            Ok(Err(err)) => {
                tracing::warn!(
                    workspace_id = %ws_id,
                    batch_len = ws_len,
                    error = %err,
                    "failed UNNEST flush into node_metrics_raw"
                );
            }
            Err(_) => {
                tracing::warn!(
                    workspace_id = %ws_id,
                    batch_len = ws_len,
                    "timed out flushing metrics batch into node_metrics_raw"
                );
            }
        }
    }
    total_written
}

fn take_chunk_from_rx(
    rx: &mut mpsc::Receiver<QueuedMetricSample>,
    batch: &mut Vec<QueuedMetricSample>,
    limit: usize,
) -> bool {
    while batch.len() < limit {
        match rx.try_recv() {
            Ok(next) => batch.push(next),
            Err(mpsc::error::TryRecvError::Disconnected) => return true,
            Err(mpsc::error::TryRecvError::Empty) => return false,
        }
    }
    false
}

/// Spawns the `UNNEST` ingest background worker flushing at `200` samples or `1s` intervals.
pub fn spawn_ingest_worker(
    pool: PgPool,
    ingest: TelemetryIngestBuffer,
    shutdown: CancellationToken,
) -> Option<JoinHandle<()>> {
    let mut rx = ingest.take_receiver()?;
    let flushed_counter = Arc::clone(&ingest.flushed_samples_total);

    Some(tokio::spawn(async move {
        let mut batch = Vec::with_capacity(INGEST_BATCH_LIMIT);
        let mut flush_tick = tokio::time::interval(INGEST_FLUSH_INTERVAL);
        flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => {
                    rx.close();
                    loop {
                        let disconnected = take_chunk_from_rx(&mut rx, &mut batch, INGEST_BATCH_LIMIT);
                        if batch.is_empty() {
                            break;
                        }
                        let written = flush_grouped_batch(&pool, &mut batch).await;
                        flushed_counter.fetch_add(written, Ordering::Relaxed);
                        if disconnected {
                            break;
                        }
                    }
                    tracing::info!("telemetry UNNEST ingest worker shut down");
                    break;
                }
                _ = flush_tick.tick() => {
                    if !batch.is_empty() {
                        let written = flush_grouped_batch(&pool, &mut batch).await;
                        flushed_counter.fetch_add(written, Ordering::Relaxed);
                    }
                }
                maybe = rx.recv() => {
                    match maybe {
                        Some(item) => {
                            batch.push(item);
                            let _ = take_chunk_from_rx(&mut rx, &mut batch, INGEST_BATCH_LIMIT);
                            if batch.len() >= INGEST_BATCH_LIMIT {
                                let written = flush_grouped_batch(&pool, &mut batch).await;
                                flushed_counter.fetch_add(written, Ordering::Relaxed);
                            }
                        }
                        None => {
                            if !batch.is_empty() {
                                let written = flush_grouped_batch(&pool, &mut batch).await;
                                flushed_counter.fetch_add(written, Ordering::Relaxed);
                            }
                            break;
                        }
                    }
                }
            }
        }
    }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use uuid::Uuid;

    use super::*;

    fn sample_with_cpu(cpu_pct: f32) -> NodeMetricsSample {
        NodeMetricsSample {
            node_id: NodeId::from_uuid(Uuid::nil()),
            recorded_at: Utc::now(),
            cpu_pct,
            mem_used_bytes: 1024,
            mem_total_bytes: 4096,
            disk_used_bytes: 2048,
            disk_total_bytes: 8192,
            net_rx_bytes_sec: 100,
            net_tx_bytes_sec: 200,
            load_1m: 0.5,
            dropped_logs_total: 0,
        }
    }

    #[test]
    fn bounded_ingest_buffer_drops_overflow_and_overrides_spoofed_node_id() {
        let buf = TelemetryIngestBuffer::new();
        let ws = WorkspaceId::default_workspace();
        let real_node = NodeId::new_v4();
        let spoofed_node = NodeId::new_v4();

        // Non-finite sample is rejected before queueing
        buf.try_enqueue_batch(
            ws,
            real_node,
            MetricsBatch {
                samples: vec![sample_with_cpu(f32::NAN)],
            },
        );
        assert_eq!(buf.rejected_samples_total(), 1);
        // Enqueue 1030 samples into 1024-slot bounded channel -> 6 dropped cleanly
        let mut s = sample_with_cpu(150.0);
        s.node_id = spoofed_node;
        for _ in 0..1030 {
            buf.try_enqueue_batch(
                ws,
                real_node,
                MetricsBatch {
                    samples: vec![s.clone()],
                },
            );
        }
        assert_eq!(buf.dropped_samples_total(), 6);

        let mut rx = buf.take_receiver().unwrap();
        let first = rx.try_recv().unwrap();
        assert_eq!(first.sample.node_id, real_node);
        assert_eq!(first.sample.cpu_pct, 100.0);
    }

    #[test]
    fn skewed_recorded_at_rejected_without_dropping_valid_siblings() {
        let buf = TelemetryIngestBuffer::new();
        let ws = WorkspaceId::default_workspace();
        let node = NodeId::new_v4();
        let now = Utc::now();

        let mut past_2019 = sample_with_cpu(11.0);
        past_2019.recorded_at = now - ChronoDuration::days(365 * 5);
        let mut future_2030 = sample_with_cpu(22.0);
        future_2030.recorded_at = now + ChronoDuration::minutes(5);
        let mut ok_recent = sample_with_cpu(33.0);
        ok_recent.recorded_at = now - ChronoDuration::seconds(30);
        let ok_now = sample_with_cpu(44.0);

        buf.try_enqueue_batch(
            ws,
            node,
            MetricsBatch {
                samples: vec![past_2019, ok_recent, future_2030, ok_now],
            },
        );

        assert_eq!(buf.rejected_samples_total(), 2);
        assert_eq!(buf.dropped_samples_total(), 0);
        let mut rx = buf.take_receiver().unwrap();
        let first = rx.try_recv().unwrap();
        let second = rx.try_recv().unwrap();
        assert_eq!(first.sample.cpu_pct, 33.0);
        assert_eq!(second.sample.cpu_pct, 44.0);
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn shutdown_chunk_drain_empties_channel_in_chunks_of_at_most_200() {
        let buf = TelemetryIngestBuffer::new();
        let ws = WorkspaceId::default_workspace();
        let node = NodeId::new_v4();
        for _ in 0..450 {
            buf.try_enqueue_batch(
                ws,
                node,
                MetricsBatch {
                    samples: vec![sample_with_cpu(50.0)],
                },
            );
        }
        let mut rx = buf.take_receiver().unwrap();
        rx.close();

        let mut chunk_sizes = Vec::new();
        let mut batch = Vec::with_capacity(INGEST_BATCH_LIMIT);
        loop {
            let disconnected = take_chunk_from_rx(&mut rx, &mut batch, INGEST_BATCH_LIMIT);
            if batch.is_empty() {
                break;
            }
            assert!(batch.len() <= INGEST_BATCH_LIMIT);
            chunk_sizes.push(batch.len());
            batch.clear();
            if disconnected {
                break;
            }
        }
        assert_eq!(chunk_sizes, vec![200, 200, 50]);
    }
}
