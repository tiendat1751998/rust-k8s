//! Inbound `FrameKind::BackupProgress = 8` coalesced PG16 persistence & policy lease renewal.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{BackupJobPhase, BackupProgressFrame, InStreamRedactor, NodeId, WorkspaceId};
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::AppState;
use crate::db::begin_workspace_tx;
use crate::error::AppError;

pub const MAX_CONCURRENT_BACKUP_JOBS: usize = 16;
pub const MAX_LOG_TAIL_LINES: usize = 50;
pub const MAX_LOG_TAIL_LINE_CHARS: usize = 512;
pub const MAX_TRACKED_RUNS: usize = 2048;
const PROGRESS_COALESCE_INTERVAL: Duration = Duration::from_secs(1);
const PROGRESS_DB_TIMEOUT: Duration = Duration::from_secs(3);
const STALE_TRACKER_ENTRY_AGE: Duration = Duration::from_secs(3600);

/// Bounded background job semaphore and progress coalescer owned by [`AppState`].
pub struct BackupJobRuntime {
    pub semaphore: Arc<Semaphore>,
    pub coalescer: BackupProgressCoalescer,
}

impl BackupJobRuntime {
    pub fn new() -> Self {
        Self {
            semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_BACKUP_JOBS)),
            coalescer: BackupProgressCoalescer::new(),
        }
    }
}

impl Default for BackupJobRuntime {
    fn default() -> Self {
        Self::new()
    }
}

/// Snapshot emitted when coalescing permits a PG16 flush for an active run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlushedProgressUpdate {
    pub phase: BackupJobPhase,
    pub progress_bytes: i64,
    pub throughput_bps: Option<i64>,
    pub log_tail: Vec<String>,
}

struct CoalescedRunProgress {
    last_flushed_at: Option<Instant>,
    last_flushed_phase: Option<BackupJobPhase>,
    log_tail: VecDeque<String>,
}

impl CoalescedRunProgress {
    fn new() -> Self {
        Self {
            last_flushed_at: None,
            last_flushed_phase: None,
            log_tail: VecDeque::with_capacity(MAX_LOG_TAIL_LINES),
        }
    }

    fn push_log_line(&mut self, raw: &str) {
        let scrubbed = normalize_log_line(raw);
        if scrubbed.is_empty() {
            return;
        }
        if self.log_tail.len() >= MAX_LOG_TAIL_LINES {
            self.log_tail.pop_front();
        }
        self.log_tail.push_back(scrubbed);
    }
}

/// Per-replica coalescer throttling identical-phase PG16 updates to `<= 1/sec` per `(workspace_id, node_id, run_id)`.
#[derive(Default)]
pub struct BackupProgressCoalescer {
    runs: Mutex<HashMap<(WorkspaceId, NodeId, Uuid), CoalescedRunProgress>>,
}

impl BackupProgressCoalescer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Buffers redacted log tail lines and returns a flush snapshot if first seen, phase changed, or `>= 1s` elapsed.
    pub fn record_and_maybe_claim_flush(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
        frame: &BackupProgressFrame,
        now: Instant,
    ) -> Option<FlushedProgressUpdate> {
        let mut guard = self.runs.lock().unwrap_or_else(|e| e.into_inner());
        let key = (workspace_id, node_id, frame.run_id);
        if !guard.contains_key(&key) {
            if guard.len() >= MAX_TRACKED_RUNS {
                guard.retain(|_, st| {
                    st.last_flushed_at
                        .is_some_and(|t| now.saturating_duration_since(t) < STALE_TRACKER_ENTRY_AGE)
                });
            }
            if guard.len() >= MAX_TRACKED_RUNS {
                return None;
            }
        }
        let entry = guard.entry(key).or_insert_with(CoalescedRunProgress::new);
        if let Some(ref raw_line) = frame.log_line {
            entry.push_log_line(raw_line);
        }

        let phase_changed = entry.last_flushed_phase != Some(frame.phase);
        let elapsed_ok = entry
            .last_flushed_at
            .is_some_and(|t| now.saturating_duration_since(t) >= PROGRESS_COALESCE_INTERVAL);
        if !phase_changed && !elapsed_ok {
            return None;
        }

        entry.last_flushed_at = Some(now);
        entry.last_flushed_phase = Some(frame.phase);
        Some(FlushedProgressUpdate {
            phase: frame.phase,
            progress_bytes: i64::try_from(frame.bytes_processed).unwrap_or(i64::MAX),
            throughput_bps: frame
                .throughput_bps
                .map(|v| i64::try_from(v).unwrap_or(i64::MAX)),
            log_tail: entry.log_tail.iter().cloned().collect(),
        })
    }

    /// Evicts a tracked entry without draining logs (used when PG rejects unknown/finished progress frames).
    pub fn remove(&self, workspace_id: WorkspaceId, node_id: NodeId, run_id: Uuid) -> bool {
        let mut guard = self.runs.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(&(workspace_id, node_id, run_id)).is_some()
    }

    /// Current number of actively tracked run entries in this replica's coalescer.
    pub fn tracked_len(&self) -> usize {
        let guard = self.runs.lock().unwrap_or_else(|e| e.into_inner());
        guard.len()
    }

    /// Returns any buffered log lines and drops tracking state once a run completes.
    pub fn finish_run(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
        run_id: Uuid,
    ) -> Vec<String> {
        let mut guard = self.runs.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .remove(&(workspace_id, node_id, run_id))
            .map(|st| st.log_tail.into_iter().collect())
            .unwrap_or_default()
    }
}

/// Scrubs credentials, flattens line breaks, and truncates safely to `<= 512` chars.
pub fn normalize_log_line(raw: &str) -> String {
    let scrubbed = InStreamRedactor::redact_str(raw);
    let single_line: String = scrubbed
        .chars()
        .map(|c| {
            if c == '\r' || c == '\n' || c.is_control() {
                ' '
            } else {
                c
            }
        })
        .collect();
    let trimmed = single_line.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    trimmed.chars().take(MAX_LOG_TAIL_LINE_CHARS).collect()
}

/// Handles inbound `FrameKind::BackupProgress = 8`, renewing `backup_policies.locked_until` on flush.
#[tracing::instrument(
    skip(state, frame),
    fields(workspace_id = %workspace_id, node_id = %node_id, run_id = %frame.run_id, phase = %frame.phase)
)]
pub async fn handle_backup_progress_frame(
    state: &AppState,
    workspace_id: WorkspaceId,
    node_id: NodeId,
    frame: BackupProgressFrame,
) -> Result<bool, AppError> {
    frame.validate()?;
    let Some(flush) = state.backup_runtime.coalescer.record_and_maybe_claim_flush(
        workspace_id,
        node_id,
        &frame,
        Instant::now(),
    ) else {
        return Ok(false);
    };

    let flushed = tokio::time::timeout(
        PROGRESS_DB_TIMEOUT,
        flush_progress_to_pg(&state.pool, workspace_id, node_id, frame.run_id, flush),
    )
    .await
    .map_err(|_| {
        AppError::new(
            common::ErrorCode::UpstreamTimeout,
            "backup progress DB flush timed out",
        )
    })??;
    if !flushed {
        state
            .backup_runtime
            .coalescer
            .remove(workspace_id, node_id, frame.run_id);
    }
    Ok(flushed)
}

async fn flush_progress_to_pg(
    pool: &sqlx::PgPool,
    workspace_id: WorkspaceId,
    node_id: NodeId,
    run_id: Uuid,
    flush: FlushedProgressUpdate,
) -> Result<bool, AppError> {
    let mut tx = begin_workspace_tx(pool, workspace_id).await?;
    let policy_id: Option<Uuid> = sqlx::query_scalar(
        "SELECT policy_id FROM backup_runs \
         WHERE id = $1 AND workspace_id = $2 AND node_id = $3 AND status = 'running'",
    )
    .bind(run_id)
    .bind(workspace_id.as_uuid())
    .bind(node_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;

    let Some(policy_id) = policy_id else {
        tx.rollback().await?;
        return Ok(false);
    };

    // Total lock order: (1) backup_policies -> (2) backup_runs.
    sqlx::query(
        "UPDATE backup_policies \
         SET locked_until = GREATEST(COALESCE(locked_until, now()), now() + make_interval(secs => timeout_secs)) \
         WHERE id = $1 AND workspace_id = $2",
    )
    .bind(policy_id)
    .bind(workspace_id.as_uuid())
    .execute(&mut *tx)
    .await?;

    let log_tail_json: Option<serde_json::Value> = if flush.log_tail.is_empty() {
        None
    } else {
        Some(serde_json::Value::Array(
            flush
                .log_tail
                .into_iter()
                .map(serde_json::Value::String)
                .collect(),
        ))
    };

    let updated = sqlx::query(
        "UPDATE backup_runs \
         SET phase = $4, \
             progress_bytes = GREATEST(progress_bytes, $5), \
             throughput_bps = COALESCE($6, throughput_bps), \
             run_metadata = CASE \
                 WHEN $7::jsonb IS NOT NULL \
                 THEN jsonb_set(COALESCE(run_metadata, '{}'::jsonb), '{log_tail}', $7::jsonb, true) \
                 ELSE COALESCE(run_metadata, '{}'::jsonb) \
             END \
         WHERE id = $1 AND workspace_id = $2 AND node_id = $3 AND status = 'running'",
    )
    .bind(run_id)
    .bind(workspace_id.as_uuid())
    .bind(node_id.as_uuid())
    .bind(flush.phase.as_str())
    .bind(flush.progress_bytes)
    .bind(flush.throughput_bps)
    .bind(log_tail_json)
    .execute(&mut *tx)
    .await?;

    if updated.rows_affected() == 0 {
        tx.rollback().await?;
        return Ok(false);
    }

    tx.commit().await?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use anyhow::Context as _;
    use common::{BackupJobPhase, BackupProgressFrame, NodeId, WorkspaceId};
    use uuid::Uuid;

    use super::{BackupProgressCoalescer, MAX_LOG_TAIL_LINE_CHARS, MAX_LOG_TAIL_LINES};

    #[test]
    fn coalescer_throttles_same_phase_flushes_on_change_and_bounds_redacted_log_tail()
    -> anyhow::Result<()> {
        let coalescer = BackupProgressCoalescer::new();
        let ws = WorkspaceId::new_v4();
        let node = NodeId::new_v4();
        let run_id = Uuid::new_v4();
        let t0 = Instant::now();

        let f1 = BackupProgressFrame::new_redacted(
            run_id,
            BackupJobPhase::Dumping,
            1024,
            Some(512),
            Some("Authorization: Bearer topsecret-tok\n"),
        );
        let first = coalescer
            .record_and_maybe_claim_flush(ws, node, &f1, t0)
            .context("first frame must flush immediately")?;
        assert_eq!(first.phase, BackupJobPhase::Dumping);
        assert_eq!(first.log_tail.len(), 1);
        assert!(!first.log_tail[0].contains("topsecret-tok"));
        assert!(first.log_tail[0].contains("REDACTED"));

        // Burst within <1s on same phase must coalesce while buffering log lines.
        let mut last_idx = 0;
        for i in 0..60 {
            last_idx = i;
            let long_line = format!("line-{i:02}-{}", "x".repeat(700));
            let burst = BackupProgressFrame::new_redacted(
                run_id,
                BackupJobPhase::Dumping,
                2048 + u64::try_from(i).unwrap_or(0),
                Some(1024),
                Some(&long_line),
            );
            assert!(
                coalescer
                    .record_and_maybe_claim_flush(ws, node, &burst, t0 + Duration::from_millis(100))
                    .is_none()
            );
        }

        // >= 1s later OR phase transition flushes bounded <= 50 lines, <= 512 chars/line.
        let f2 = BackupProgressFrame::new_redacted(
            run_id,
            BackupJobPhase::Dumping,
            9999,
            Some(2048),
            None,
        );
        let flushed = coalescer
            .record_and_maybe_claim_flush(ws, node, &f2, t0 + Duration::from_millis(1050))
            .context("frame >=1s later must flush")?;
        assert_eq!(flushed.log_tail.len(), MAX_LOG_TAIL_LINES);
        assert!(
            flushed
                .log_tail
                .iter()
                .all(|l| l.chars().count() <= MAX_LOG_TAIL_LINE_CHARS)
        );
        assert!(
            flushed
                .log_tail
                .last()
                .is_some_and(|l| l.starts_with(&format!("line-{last_idx:02}-")))
        );

        // Immediate phase transition flushes without waiting 1s.
        let f3 = BackupProgressFrame::new_redacted(
            run_id,
            BackupJobPhase::Encrypting,
            9999,
            Some(4096),
            Some("encrypting stream"),
        );
        let phase_flush = coalescer
            .record_and_maybe_claim_flush(ws, node, &f3, t0 + Duration::from_millis(1100))
            .context("phase change must flush immediately")?;
        assert_eq!(phase_flush.phase, BackupJobPhase::Encrypting);
        assert_eq!(phase_flush.log_tail.len(), MAX_LOG_TAIL_LINES);
        Ok(())
    }

    #[test]
    fn coalescer_enforces_hard_cap_and_purges_stale_entries() -> anyhow::Result<()> {
        let coalescer = BackupProgressCoalescer::new();
        let ws = WorkspaceId::new_v4();
        let node = NodeId::new_v4();
        let t0 = Instant::now();

        for idx in 0..super::MAX_TRACKED_RUNS {
            let f = BackupProgressFrame::new_redacted(
                Uuid::new_v4(),
                BackupJobPhase::Dumping,
                u64::try_from(idx).unwrap_or(0),
                None,
                None,
            );
            assert!(
                coalescer
                    .record_and_maybe_claim_flush(ws, node, &f, t0)
                    .is_some()
            );
        }
        assert_eq!(coalescer.tracked_len(), super::MAX_TRACKED_RUNS);

        // Fresh overflow within STALE_TRACKER_ENTRY_AGE MUST be dropped when at hard cap.
        let overflow = BackupProgressFrame::new_redacted(
            Uuid::new_v4(),
            BackupJobPhase::Dumping,
            1,
            None,
            None,
        );
        assert!(
            coalescer
                .record_and_maybe_claim_flush(ws, node, &overflow, t0 + Duration::from_secs(10))
                .is_none()
        );
        assert_eq!(coalescer.tracked_len(), super::MAX_TRACKED_RUNS);

        // Once stale entries age past STALE_TRACKER_ENTRY_AGE, purge reclaims room for new runs.
        let later = t0 + super::STALE_TRACKER_ENTRY_AGE + Duration::from_secs(1);
        let recovered = BackupProgressFrame::new_redacted(
            Uuid::new_v4(),
            BackupJobPhase::Dumping,
            1,
            None,
            None,
        );
        assert!(
            coalescer
                .record_and_maybe_claim_flush(ws, node, &recovered, later)
                .is_some()
        );
        assert_eq!(coalescer.tracked_len(), 1);
        assert!(coalescer.remove(ws, node, recovered.run_id));
        assert_eq!(coalescer.tracked_len(), 0);
        Ok(())
    }
}
