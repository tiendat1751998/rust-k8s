//! Background bounded multi-host script fan-out executor, per-target outcome persistence,
//! aggregate run finalization, and periodic + on-read stale-run reconciliation.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use common::{
    AgentCommand, AgentResponse, ErrorCode, InStreamRedactor, NodeId, RunHostScriptRequest,
    SCRIPT_KILL_GRACE_SECS, SCRIPT_STALE_GRACE_SECS, ScriptRunStatus, ScriptTargetStatus, UserId,
    WorkspaceId,
};
use serde_json::json;
use sqlx::{Postgres, Row, Transaction};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use uuid::Uuid;

use crate::AppState;
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;

const MAX_TARGET_ERROR_LEN: usize = 1_024;

pub(crate) struct SpawnTarget {
    pub(crate) target_row_id: Uuid,
    pub(crate) node_id: NodeId,
    pub(crate) hostname: String,
}

pub(crate) struct FanoutJob {
    pub(crate) state: AppState,
    pub(crate) workspace_id: WorkspaceId,
    pub(crate) actor_user_id: UserId,
    pub(crate) request_id: Option<Uuid>,
    pub(crate) ip_addr: Option<IpAddr>,
    pub(crate) run_id: Uuid,
    pub(crate) wire_req: RunHostScriptRequest,
    pub(crate) targets: Vec<SpawnTarget>,
}

/// Computes deterministic aggregate [`ScriptRunStatus`] from per-target terminal counts.
pub(crate) fn compute_aggregate_run_status(
    current: ScriptRunStatus,
    total: i32,
    succeeded: i32,
    cancelled: i32,
    failed_other: i32,
) -> ScriptRunStatus {
    if current == ScriptRunStatus::Cancelled {
        return ScriptRunStatus::Cancelled;
    }
    if total > 0 && succeeded == total {
        ScriptRunStatus::Succeeded
    } else if succeeded > 0 {
        ScriptRunStatus::PartialFailure
    } else if cancelled > 0 && failed_other == 0 {
        ScriptRunStatus::Cancelled
    } else {
        ScriptRunStatus::Failed
    }
}

fn truncate_redacted_err(raw: &str) -> String {
    let redacted = InStreamRedactor::redact_str(raw);
    if redacted.len() <= MAX_TARGET_ERROR_LEN {
        return redacted;
    }
    let mut end = MAX_TARGET_ERROR_LEN;
    while !redacted.is_char_boundary(end) {
        end -= 1;
    }
    redacted[..end].to_owned()
}

pub(crate) async fn execute_script_run_fanout(
    mut job: FanoutJob,
    _global_permit: OwnedSemaphorePermit,
) {
    let fanout_sem = Arc::new(Semaphore::new(
        job.state.config.script_runner.fanout_max_concurrency,
    ));
    let rpc_timeout = Duration::from_secs(u64::from(job.wire_req.timeout_secs))
        .saturating_add(Duration::from_secs(SCRIPT_KILL_GRACE_SECS))
        .saturating_add(job.state.config.script_runner.rpc_wire_margin);

    let targets = std::mem::take(&mut job.targets);
    let mut join_set = JoinSet::new();
    for target in targets {
        let state_t = job.state.clone();
        let sem_t = Arc::clone(&fanout_sem);
        let req_t = job.wire_req.clone();
        let ws_id = job.workspace_id;
        let run_id = job.run_id;
        join_set.spawn(async move {
            let permit = tokio::select! {
                biased;
                () = state_t.shutdown.cancelled() => return,
                res = sem_t.acquire_owned() => match res { Ok(p) => p, Err(_) => return },
            };
            let _permit = permit;
            run_single_target(&state_t, ws_id, run_id, target, req_t, rpc_timeout).await;
        });
    }
    while let Some(res) = join_set.join_next().await {
        if let Err(err) = res {
            tracing::warn!(run_id = %job.run_id, error = %err, "script target task panicked");
        }
    }
    if job.state.shutdown.is_cancelled() {
        tracing::info!(
            workspace_id = %job.workspace_id,
            run_id = %job.run_id,
            "skipping script run finalization during graceful shutdown; stale reconciler will recover remaining targets"
        );
        return;
    }
    if let Err(err) = finalize_script_run(&job).await {
        tracing::warn!(
            workspace_id = %job.workspace_id,
            run_id = %job.run_id,
            error = ?err,
            "failed finalizing multi-host script run summary"
        );
    }
}

struct TargetPersistOutcome {
    status: ScriptTargetStatus,
    exit_code: Option<i32>,
    stdout_text: String,
    stderr_text: String,
    stdout_truncated: bool,
    stderr_truncated: bool,
    duration_ms: Option<i64>,
    error_message: Option<String>,
}

impl TargetPersistOutcome {
    fn error_only(status: ScriptTargetStatus, raw_message: &str) -> Self {
        Self {
            status,
            exit_code: None,
            stdout_text: String::new(),
            stderr_text: String::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            duration_ms: None,
            error_message: Some(truncate_redacted_err(raw_message)),
        }
    }
}

async fn run_single_target(
    state: &AppState,
    workspace_id: WorkspaceId,
    run_id: Uuid,
    target: SpawnTarget,
    wire_req: RunHostScriptRequest,
    rpc_timeout: Duration,
) {
    let claimed = match claim_pending_target_pg(state, workspace_id, target.target_row_id).await {
        Ok(v) => v,
        Err(err) => {
            tracing::warn!(
                workspace_id = %workspace_id,
                run_id = %run_id,
                node_id = %target.node_id,
                error = ?err,
                "failed claiming script target"
            );
            return;
        }
    };
    if !claimed {
        return;
    }

    let rpc_res = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            workspace_id,
            target.node_id,
            AgentCommand::RunHostScript(wire_req),
            rpc_timeout,
        )
        .await;

    let outcome = match rpc_res {
        Ok(AgentResponse::HostScriptResult(mut res)) => {
            res.redact_in_place();
            TargetPersistOutcome {
                status: res.status,
                exit_code: res.exit_code,
                stdout_text: res.stdout,
                stderr_text: res.stderr,
                stdout_truncated: res.stdout_truncated,
                stderr_truncated: res.stderr_truncated,
                duration_ms: i64::try_from(res.duration_ms).ok(),
                error_message: None,
            }
        }
        Ok(AgentResponse::Error { code, message }) => {
            let st = match code {
                ErrorCode::UpstreamTimeout => ScriptTargetStatus::TimedOut,
                ErrorCode::AgentUnreachable => ScriptTargetStatus::Unreachable,
                _ => ScriptTargetStatus::Failed,
            };
            TargetPersistOutcome::error_only(st, &message)
        }
        Ok(other) => TargetPersistOutcome::error_only(
            ScriptTargetStatus::Failed,
            &format!("unexpected agent response variant: {other:?}"),
        ),
        Err(err) => {
            let st = match err.code() {
                ErrorCode::AgentUnreachable | ErrorCode::NotFound => {
                    ScriptTargetStatus::Unreachable
                }
                ErrorCode::UpstreamTimeout => ScriptTargetStatus::TimedOut,
                _ => ScriptTargetStatus::Failed,
            };
            TargetPersistOutcome::error_only(st, err.message())
        }
    };

    if let Err(err) =
        persist_target_outcome_pg(state, workspace_id, target.target_row_id, outcome).await
    {
        tracing::warn!(
            workspace_id = %workspace_id,
            run_id = %run_id,
            node_id = %target.node_id,
            hostname = %target.hostname,
            error = ?err,
            "failed persisting script target outcome"
        );
    }
}

async fn claim_pending_target_pg(
    state: &AppState,
    workspace_id: WorkspaceId,
    target_row_id: Uuid,
) -> Result<bool, AppError> {
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let claimed: Option<Uuid> = sqlx::query_scalar(
        "UPDATE script_run_targets t SET status = 'running', started_at = now() \
         FROM script_runs r \
         WHERE t.id = $1 AND t.workspace_id = $2 AND t.status = 'pending' \
           AND r.id = t.run_id AND r.workspace_id = $2 AND r.status = 'running' \
         RETURNING t.id",
    )
    .bind(target_row_id)
    .bind(workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(claimed.is_some())
}

async fn persist_target_outcome_pg(
    state: &AppState,
    workspace_id: WorkspaceId,
    target_row_id: Uuid,
    outcome: TargetPersistOutcome,
) -> Result<(), AppError> {
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    sqlx::query(
        "UPDATE script_run_targets \
         SET status = $3, exit_code = $4, stdout_text = $5, stderr_text = $6, \
             stdout_truncated = $7, stderr_truncated = $8, duration_ms = $9, \
             error_message = $10, finished_at = now() \
         WHERE id = $1 AND workspace_id = $2 AND status IN ('pending', 'running')",
    )
    .bind(target_row_id)
    .bind(workspace_id.as_uuid())
    .bind(outcome.status.as_str())
    .bind(outcome.exit_code)
    .bind(&outcome.stdout_text)
    .bind(&outcome.stderr_text)
    .bind(outcome.stdout_truncated)
    .bind(outcome.stderr_truncated)
    .bind(outcome.duration_ms)
    .bind(&outcome.error_message)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

pub(crate) async fn recompute_run_summary_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: WorkspaceId,
    run_id: Uuid,
) -> Result<Option<(ScriptRunStatus, i32, i32)>, AppError> {
    let current_raw: Option<String> = sqlx::query_scalar(
        "SELECT status FROM script_runs WHERE id = $1 AND workspace_id = $2 FOR UPDATE",
    )
    .bind(run_id)
    .bind(workspace_id.as_uuid())
    .fetch_optional(&mut **tx)
    .await?;
    let Some(current_raw) = current_raw else {
        return Ok(None);
    };
    let current: ScriptRunStatus = current_raw.parse()?;
    let counts = sqlx::query(
        "SELECT COUNT(*)::int AS total, \
           COUNT(*) FILTER (WHERE status = 'succeeded')::int AS succeeded, \
           COUNT(*) FILTER (WHERE status = 'cancelled')::int AS cancelled, \
           COUNT(*) FILTER (WHERE status IN ('failed', 'timed_out', 'unreachable'))::int AS failed_other \
         FROM script_run_targets WHERE run_id = $1 AND workspace_id = $2",
    )
    .bind(run_id)
    .bind(workspace_id.as_uuid())
    .fetch_one(&mut **tx)
    .await?;
    let total: i32 = counts.try_get("total")?;
    let succeeded: i32 = counts.try_get("succeeded")?;
    let cancelled: i32 = counts.try_get("cancelled")?;
    let failed_other: i32 = counts.try_get("failed_other")?;
    let failed_total = failed_other.saturating_add(cancelled);
    let final_status =
        compute_aggregate_run_status(current, total, succeeded, cancelled, failed_other);

    sqlx::query(
        "UPDATE script_runs SET status = $3, succeeded_count = $4, failed_count = $5, \
         finished_at = COALESCE(finished_at, now()) WHERE id = $1 AND workspace_id = $2",
    )
    .bind(run_id)
    .bind(workspace_id.as_uuid())
    .bind(final_status.as_str())
    .bind(succeeded)
    .bind(failed_total)
    .execute(&mut **tx)
    .await?;
    Ok(Some((final_status, succeeded, failed_total)))
}

async fn finalize_script_run(job: &FanoutJob) -> Result<(), AppError> {
    let mut tx = begin_workspace_tx(&job.state.pool, job.workspace_id).await?;
    let Some((final_status, succeeded, failed)) =
        recompute_run_summary_in_tx(&mut tx, job.workspace_id, job.run_id).await?
    else {
        tx.commit().await?;
        return Ok(());
    };
    record_audit_event(
        &mut tx,
        job.state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: job.workspace_id,
            actor_user_id: Some(job.actor_user_id),
            request_id: job.request_id,
            step_up: false,
            action: "script.run.completed",
            target_type: "script_run",
            target_id: &job.run_id.to_string(),
            metadata: json!({
                "status": final_status.as_str(),
                "succeeded_count": succeeded,
                "failed_count": failed,
            }),
            ip_addr: job.ip_addr,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Reconciles `'running'` runs and `'cancelled'` runs with orphaned `'pending'`/`'running'` targets
/// whose progress watermark (`GREATEST(run.started_at, MAX(target.{started_at,finished_at}))`) has
/// exceeded `timeout_secs + SCRIPT_STALE_GRACE_SECS` (capped to 100 runs per sweep).
pub async fn reconcile_stale_runs_in_workspace(
    state: &AppState,
    workspace_id: WorkspaceId,
) -> Result<usize, AppError> {
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let stale_rows: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT r.id, r.status FROM script_runs r \
         WHERE r.workspace_id = $1 \
           AND ( \
             r.status = 'running' \
             OR ( \
               r.status = 'cancelled' \
               AND EXISTS ( \
                 SELECT 1 FROM script_run_targets t_act \
                 WHERE t_act.run_id = r.id AND t_act.workspace_id = $1 \
                   AND t_act.status IN ('pending', 'running') \
               ) \
             ) \
           ) \
           AND now() > GREATEST( \
             r.started_at, \
             COALESCE( \
               ( \
                 SELECT MAX(GREATEST( \
                   COALESCE(t.started_at, r.started_at), \
                   COALESCE(t.finished_at, r.started_at) \
                 )) \
                 FROM script_run_targets t \
                 WHERE t.run_id = r.id AND t.workspace_id = $1 \
               ), \
               r.started_at \
             ) \
           ) + ((r.timeout_secs::bigint + $2) * interval '1 second') \
         ORDER BY r.started_at ASC \
         LIMIT 100 \
         FOR UPDATE SKIP LOCKED",
    )
    .bind(workspace_id.as_uuid())
    .bind(SCRIPT_STALE_GRACE_SECS as i64)
    .fetch_all(&mut *tx)
    .await?;

    let mut reconciled = 0_usize;
    for (run_id, raw_status) in stale_rows {
        let run_status: ScriptRunStatus = raw_status.parse()?;
        let (target_status, stale_msg) = match run_status {
            ScriptRunStatus::Cancelled => (
                ScriptTargetStatus::Cancelled,
                "script run cancelled; target reconciled after stale grace deadline",
            ),
            _ => (
                ScriptTargetStatus::TimedOut,
                "script run exceeded stale grace deadline",
            ),
        };
        sqlx::query(
            "UPDATE script_run_targets \
             SET status = $3, \
                 error_message = COALESCE(error_message, $4), \
                 finished_at = now() \
             WHERE run_id = $1 AND workspace_id = $2 AND status IN ('pending', 'running')",
        )
        .bind(run_id)
        .bind(workspace_id.as_uuid())
        .bind(target_status.as_str())
        .bind(stale_msg)
        .execute(&mut *tx)
        .await?;
        recompute_run_summary_in_tx(&mut tx, workspace_id, run_id).await?;
        reconciled += 1;
    }
    tx.commit().await?;
    Ok(reconciled)
}

/// Spawns periodic stale-run reconciler bound to `state.shutdown`.
pub fn spawn_stale_run_reconciler(state: &AppState) -> JoinHandle<()> {
    let state = state.clone();
    let interval = state.config.script_runner.stale_reconcile_interval;
    let shutdown = state.shutdown.child_token();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await;
        loop {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => {
                    tracing::info!("script stale-run reconciler shutting down");
                    break;
                }
                _ = ticker.tick() => {
                    match sqlx::query_scalar::<_, Uuid>("SELECT id FROM workspaces ORDER BY id")
                        .fetch_all(&state.pool)
                        .await
                    {
                        Ok(ws_ids) => {
                            for raw_ws in ws_ids {
                                let ws_id = WorkspaceId::from(raw_ws);
                                if let Err(err) = reconcile_stale_runs_in_workspace(&state, ws_id).await {
                                    tracing::warn!(workspace_id = %ws_id, error = ?err, "script stale-run reconcile failed");
                                }
                            }
                        }
                        Err(err) => tracing::warn!(error = ?err, "script stale-run reconciler failed listing workspaces"),
                    }
                }
            }
        }
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn compute_aggregate_run_status_covers_all_terminal_outcomes() {
        assert_eq!(
            compute_aggregate_run_status(ScriptRunStatus::Running, 3, 3, 0, 0),
            ScriptRunStatus::Succeeded
        );
        assert_eq!(
            compute_aggregate_run_status(ScriptRunStatus::Running, 3, 2, 0, 1),
            ScriptRunStatus::PartialFailure
        );
        assert_eq!(
            compute_aggregate_run_status(ScriptRunStatus::Running, 2, 0, 0, 2),
            ScriptRunStatus::Failed
        );
        assert_eq!(
            compute_aggregate_run_status(ScriptRunStatus::Running, 2, 0, 2, 0),
            ScriptRunStatus::Cancelled
        );
        assert_eq!(
            compute_aggregate_run_status(ScriptRunStatus::Cancelled, 2, 1, 1, 0),
            ScriptRunStatus::Cancelled
        );
    }
}
