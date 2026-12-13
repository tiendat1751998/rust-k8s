//! `FOR UPDATE SKIP LOCKED` backup cron scheduler, stale-lease recovery & WORM-safe GFS pruner.

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use common::{BackupRunId, NodeId, PolicyId, RetentionPolicySpec, WorkspaceId};
use serde_json::json;
use sqlx::{PgPool, Row};
use tokio::sync::Semaphore;
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::AppState;
use crate::alerts::notifiers::NotifierClient;
use crate::backups::backup_alerts::{
    dispatch_prepared_failure_incident, upsert_failure_incident_in_tx,
};
use crate::backups::gfs_retention::{
    apply_gfs_retention_for_policy, apply_gfs_retention_for_policy_with_s3_auditor,
};
use crate::backups::policies::{POLICY_COLUMNS, row_to_policy_dto};
use crate::backups::runs::{
    execute_dispatched_backup_run, policy_rpc_timeout, release_idle_policy_lock_in_tx,
};
use crate::backups::verify::build_s3_auditor_from_config;
use crate::backups::{BackupPolicyDto, BackupRunStatus, BackupTriggerKind, next_cron_after};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;

pub const CLAIM_LEASE_SECS: i64 = 300;
const STALE_RUN_ERROR_MSG: &str =
    "backup run lease expired before completion (recovered after replica interruption)";

/// Claimed policy execution unit produced inside a short `FOR UPDATE SKIP LOCKED` transaction.
#[derive(Debug, Clone)]
pub struct ClaimedPolicyRun {
    pub workspace_id: WorkspaceId,
    pub policy: BackupPolicyDto,
    pub run_id: BackupRunId,
}

/// Spawns the background backup scheduler, stale-lease recovery & GFS retention worker listening to `shutdown`.
pub fn spawn_scheduler_worker(
    state: AppState,
    interval: Duration,
    shutdown: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval.max(Duration::from_secs(5)));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => {
                    tracing::info!("backup scheduler shutting down");
                    break;
                }
                _ = ticker.tick() => {
                    if let Err(err) = scheduler_cycle_once(&state, Utc::now()).await {
                        tracing::warn!(error = ?err, "backup scheduler cycle failed");
                    }
                }
            }
        }
    })
}

/// Recovers orphaned leases, claims due cron policies, dispatches outside TX, and applies GFS retention.
pub async fn scheduler_cycle_once(state: &AppState, now: DateTime<Utc>) -> Result<usize, AppError> {
    let ws_ids: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM workspaces ORDER BY id")
        .fetch_all(&state.pool)
        .await?;

    let mut claimed_all = Vec::new();
    for raw_ws in ws_ids {
        let ws_id = WorkspaceId::from(raw_ws);
        if let Err(err) = recover_stale_backup_runs_for_workspace(state, ws_id, now).await {
            tracing::warn!(workspace_id = %ws_id, error = ?err, "recovering stale backup leases failed");
        }
        match claim_due_policies_for_workspace(
            &state.pool,
            state.audit_chain_key.as_bytes(),
            ws_id,
            now,
            16,
        )
        .await
        {
            Ok(mut batch) => claimed_all.append(&mut batch),
            Err(err) => {
                tracing::warn!(workspace_id = %ws_id, error = ?err, "claiming due backup policies failed");
            }
        }
    }

    let total = claimed_all.len();
    let sem = Arc::new(Semaphore::new(4));
    let mut join_set = JoinSet::new();
    for claimed in claimed_all {
        let state_run = state.clone();
        let sem_run = Arc::clone(&sem);
        join_set.spawn(async move {
            let Ok(_permit) = sem_run.acquire_owned().await else {
                return;
            };
            let rpc_timeout = policy_rpc_timeout(&claimed.policy);
            let dispatch_res = execute_dispatched_backup_run(
                &state_run,
                claimed.workspace_id,
                &claimed.policy,
                claimed.run_id,
                rpc_timeout,
            )
            .await;
            if let Err(err) = dispatch_res {
                tracing::warn!(
                    workspace_id = %claimed.workspace_id,
                    policy_id = %claimed.policy.id,
                    run_id = %claimed.run_id,
                    error = ?err,
                    "scheduled backup dispatch failed"
                );
            }

            if let Err(err) =
                release_policy_lock(&state_run.pool, claimed.workspace_id, claimed.policy.id).await
            {
                tracing::warn!(
                    workspace_id = %claimed.workspace_id,
                    policy_id = %claimed.policy.id,
                    error = ?err,
                    "clearing backup policy lock failed"
                );
            }

            let s3_auditor = match build_s3_auditor_from_config(&state_run) {
                Ok(auditor) => auditor,
                Err(err) => {
                    tracing::warn!(
                        workspace_id = %claimed.workspace_id,
                        policy_id = %claimed.policy.id,
                        error = ?err,
                        "building S3 auditor client failed; skipping S3 retention pruning"
                    );
                    None
                }
            };
            if let Err(err) = apply_gfs_retention_for_policy_with_s3_auditor(
                &state_run.pool,
                claimed.workspace_id,
                claimed.policy.id,
                claimed.policy.retention_count,
                &claimed.policy.retention_policy,
                s3_auditor.as_ref(),
            )
            .await
            {
                tracing::warn!(
                    workspace_id = %claimed.workspace_id,
                    policy_id = %claimed.policy.id,
                    error = ?err,
                    "backup GFS retention pruning failed"
                );
            }
        });
    }
    while let Some(res) = join_set.join_next().await {
        if let Err(err) = res {
            tracing::warn!(error = %err, "scheduled backup worker task panicked");
        }
    }

    Ok(total)
}

/// Recovers orphaned `queued|running` runs whose policy `locked_until` expired and clears stale leases.
pub async fn recover_stale_backup_runs_for_workspace(
    state: &AppState,
    workspace_id: WorkspaceId,
    now: DateTime<Utc>,
) -> Result<u64, AppError> {
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let policy_rows = sqlx::query(
        "SELECT p.id, p.node_id, p.name, p.locked_until, p.timeout_secs \
         FROM backup_policies p \
         WHERE p.workspace_id = $1 \
           AND EXISTS ( \
               SELECT 1 FROM backup_runs r \
               WHERE r.policy_id = p.id \
                 AND r.workspace_id = p.workspace_id \
                 AND r.status IN ('queued', 'running') \
                 AND ( \
                     (p.locked_until IS NOT NULL AND p.locked_until < $2) \
                     OR (p.locked_until IS NULL AND r.started_at < $2 - make_interval(secs => p.timeout_secs)) \
                 ) \
           ) \
         ORDER BY p.id ASC \
         FOR UPDATE OF p SKIP LOCKED",
    )
    .bind(workspace_id.as_uuid())
    .bind(now)
    .fetch_all(&mut *tx)
    .await?;

    let mut recovered_count: u64 = 0;
    let mut pending_alerts = Vec::new();
    for prow in policy_rows {
        let policy_id = PolicyId::from(prow.try_get::<Uuid, _>("id")?);
        let node_id = NodeId::from_uuid(prow.try_get::<Uuid, _>("node_id")?);
        let policy_name: String = prow.try_get("name")?;
        let locked_until: Option<DateTime<Utc>> = prow.try_get("locked_until")?;
        let timeout_secs: i32 = prow.try_get("timeout_secs")?;

        let expired_runs = sqlx::query(
            "UPDATE backup_runs \
             SET status = 'failed', \
                 phase = CASE WHEN phase = 'rolled_back' THEN 'rolled_back' ELSE 'failed' END, \
                 error_message = $4, \
                 finished_at = $2 \
             WHERE policy_id = $1 \
               AND workspace_id = $3 \
               AND status IN ('queued', 'running') \
               AND ($5::boolean OR started_at < $2 - make_interval(secs => $6)) \
             RETURNING id, trigger_kind",
        )
        .bind(policy_id.as_uuid())
        .bind(now)
        .bind(workspace_id.as_uuid())
        .bind(STALE_RUN_ERROR_MSG)
        .bind(locked_until.is_some_and(|l| l < now))
        .bind(timeout_secs)
        .fetch_all(&mut *tx)
        .await?;

        recovered_count =
            recovered_count.saturating_add(u64::try_from(expired_runs.len()).unwrap_or(0));
        release_idle_policy_lock_in_tx(&mut tx, workspace_id, policy_id).await?;

        for rrow in expired_runs {
            let tk_raw: String = rrow.try_get("trigger_kind")?;
            if let Ok(tk) = tk_raw.parse::<BackupTriggerKind>()
                && let Some(prep) = upsert_failure_incident_in_tx(
                    &mut tx,
                    workspace_id,
                    policy_id,
                    node_id,
                    &policy_name,
                    tk,
                    STALE_RUN_ERROR_MSG,
                )
                .await?
            {
                pending_alerts.push(prep);
            }
        }
    }
    tx.commit().await?;

    if !pending_alerts.is_empty() {
        let notifier = NotifierClient::from_config(&state.config);
        for prep in pending_alerts {
            if let Err(err) = dispatch_prepared_failure_incident(state, &notifier, prep).await {
                tracing::warn!(error = ?err, "failed dispatching stale-lease recovery incident");
            }
        }
    }

    Ok(recovered_count)
}

/// Atomically claims due policies for `workspace_id` using `FOR UPDATE SKIP LOCKED` and commits before RPC.
#[tracing::instrument(skip(pool, audit_chain_key), fields(workspace_id = %workspace_id, now = %now, limit))]
pub async fn claim_due_policies_for_workspace(
    pool: &PgPool,
    audit_chain_key: &[u8; 32],
    workspace_id: WorkspaceId,
    now: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<ClaimedPolicyRun>, AppError> {
    let batch_limit = limit.clamp(1, 100);
    let mut tx = begin_workspace_tx(pool, workspace_id).await?;

    let select_sql = format!(
        "SELECT {POLICY_COLUMNS} FROM backup_policies \
         WHERE workspace_id = $1 \
           AND enabled = true \
           AND next_run_at <= $2 \
           AND (locked_until IS NULL OR locked_until <= $2) \
         ORDER BY next_run_at ASC, id ASC \
         FOR UPDATE SKIP LOCKED \
         LIMIT $3"
    );
    let rows = sqlx::query(&select_sql)
        .bind(workspace_id.as_uuid())
        .bind(now)
        .bind(batch_limit)
        .fetch_all(&mut *tx)
        .await?;

    let mut claimed = Vec::with_capacity(rows.len());
    for row in rows {
        let mut policy = row_to_policy_dto(&row)?;
        let next_run_at = next_cron_after(&policy.cron_expr, now)?;
        let lease_secs = i64::from(policy.timeout_secs.max(60));
        let lease_until = now + ChronoDuration::seconds(lease_secs);
        let run_id = BackupRunId::new_v4();

        sqlx::query(
            "UPDATE backup_policies SET next_run_at = $2, locked_until = $3 \
             WHERE id = $1 AND workspace_id = $4",
        )
        .bind(policy.id.as_uuid())
        .bind(next_run_at)
        .bind(lease_until)
        .bind(workspace_id.as_uuid())
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO backup_runs \
             (id, workspace_id, policy_id, node_id, trigger_kind, status, phase) \
             VALUES ($1, $2, $3, $4, $5, $6, 'queued')",
        )
        .bind(run_id.as_uuid())
        .bind(workspace_id.as_uuid())
        .bind(policy.id.as_uuid())
        .bind(policy.node_id.as_uuid())
        .bind(BackupTriggerKind::Cron.as_str())
        .bind(BackupRunStatus::Queued.as_str())
        .execute(&mut *tx)
        .await?;

        record_audit_event(
            &mut tx,
            audit_chain_key,
            AuditEventInsert {
                workspace_id,
                actor_user_id: None,
                request_id: None,
                step_up: false,
                action: "backup_run.scheduled",
                target_type: "backup_run",
                target_id: &run_id.to_string(),
                metadata: json!({
                    "policy_id": policy.id,
                    "node_id": policy.node_id,
                    "next_run_at": next_run_at,
                    "lease_secs": lease_secs,
                }),
                ip_addr: None,
            },
        )
        .await?;

        policy.next_run_at = next_run_at;
        policy.locked_until = Some(lease_until);
        claimed.push(ClaimedPolicyRun {
            workspace_id,
            policy,
            run_id,
        });
    }

    tx.commit().await?;
    Ok(claimed)
}

async fn release_policy_lock(
    pool: &PgPool,
    workspace_id: WorkspaceId,
    policy_id: PolicyId,
) -> Result<(), AppError> {
    let mut tx = begin_workspace_tx(pool, workspace_id).await?;
    release_idle_policy_lock_in_tx(&mut tx, workspace_id, policy_id).await?;
    tx.commit().await?;
    Ok(())
}

/// Applies WORM-safe GFS (or `retention_count` fallback) retention for `policy_id` keeping `>= 1` `succeeded` snapshot.
#[tracing::instrument(skip(pool), fields(workspace_id = %workspace_id, policy_id = %policy_id, retention_count))]
pub async fn prune_policy_retention(
    pool: &PgPool,
    workspace_id: WorkspaceId,
    policy_id: PolicyId,
    retention_count: i32,
) -> Result<u64, AppError> {
    let mut tx = begin_workspace_tx(pool, workspace_id).await?;
    let ret_val: Option<serde_json::Value> = sqlx::query_scalar(
        "SELECT retention_policy FROM backup_policies WHERE id = $1 AND workspace_id = $2",
    )
    .bind(policy_id.as_uuid())
    .bind(workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;

    let spec = ret_val
        .and_then(|v| serde_json::from_value::<RetentionPolicySpec>(v).ok())
        .unwrap_or_default();
    apply_gfs_retention_for_policy(pool, workspace_id, policy_id, retention_count, &spec).await
}

/// Evaluates whether an HTTP S3 retention delete failure is an immutable WORM Object Lock `403` error to ignore cleanly.
pub const fn should_ignore_s3_retention_status(status_code: u16) -> bool {
    status_code == 403
}
