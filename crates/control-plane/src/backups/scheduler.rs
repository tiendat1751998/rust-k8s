//! `FOR UPDATE SKIP LOCKED` backup cron scheduler & safe retention pruner (`>= 1` `succeeded` kept).

use std::path::{Component, Path as FsPath};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use common::{BackupDestKind, BackupRunId, PolicyId, WorkspaceId};
use serde_json::json;
use sqlx::{PgPool, Row};
use tokio::sync::Semaphore;
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::AppState;
use crate::backups::dispatch::{BACKUP_RPC_TIMEOUT, execute_dispatched_backup_run};
use crate::backups::policies::row_to_policy_dto;
use crate::backups::{
    BackupPolicyDto, BackupRunStatus, BackupTriggerKind, next_cron_after, parse_dest_kind,
};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;

pub const CLAIM_LEASE_SECS: i64 = 300;
const POLICY_SELECT_COLUMNS: &str = "id, workspace_id, node_id, name, driver, target_path_or_db, \
    secret_ref, x25519_public_key, dest_kind, dest_uri, cron_expr, retention_count, \
    enabled, next_run_at, locked_until, created_at";

/// Claimed policy execution unit produced inside a short `FOR UPDATE SKIP LOCKED` transaction.
#[derive(Debug, Clone)]
pub struct ClaimedPolicyRun {
    pub workspace_id: WorkspaceId,
    pub policy: BackupPolicyDto,
    pub run_id: BackupRunId,
}

/// Spawns the background backup scheduler & retention worker listening to `shutdown`.
pub fn spawn_scheduler_worker(
    state: AppState,
    interval: Duration,
    shutdown: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume immediate initial tick so startup binds :8080 cleanly before first poll.
        ticker.tick().await;

        loop {
            tokio::select! {
                () = shutdown.cancelled() => {
                    tracing::info!("backup scheduler worker shutting down");
                    break;
                }
                _ = ticker.tick() => {
                    match scheduler_cycle_once(&state, Utc::now()).await {
                        Ok(dispatched) => {
                            if dispatched > 0 {
                                tracing::info!(dispatched, "backup scheduler cycle completed");
                            }
                        }
                        Err(err) => {
                            tracing::warn!(error = ?err, "backup scheduler cycle failed");
                        }
                    }
                }
            }
        }
    })
}

/// Runs one multi-workspace claim -> outside-TX RPC dispatch -> lease-clear + retention cycle.
pub async fn scheduler_cycle_once(state: &AppState, now: DateTime<Utc>) -> Result<usize, AppError> {
    let ws_ids: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM workspaces ORDER BY id")
        .fetch_all(&state.pool)
        .await?;

    let mut claimed_all = Vec::new();
    for raw_ws in ws_ids {
        let ws_id = WorkspaceId::from(raw_ws);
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
            let dispatch_res = execute_dispatched_backup_run(
                &state_run,
                claimed.workspace_id,
                &claimed.policy,
                claimed.run_id,
                BACKUP_RPC_TIMEOUT,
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

            if let Err(err) = prune_policy_retention(
                &state_run.pool,
                claimed.workspace_id,
                claimed.policy.id,
                claimed.policy.retention_count,
            )
            .await
            {
                tracing::warn!(
                    workspace_id = %claimed.workspace_id,
                    policy_id = %claimed.policy.id,
                    error = ?err,
                    "backup retention pruning failed"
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

/// Atomically claims due policies for `workspace_id` using `FOR UPDATE SKIP LOCKED` and commits before RPC.
#[tracing::instrument(skip(pool, audit_chain_key), fields(workspace_id = %workspace_id))]
pub async fn claim_due_policies_for_workspace(
    pool: &PgPool,
    audit_chain_key: &[u8; 32],
    workspace_id: WorkspaceId,
    now: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<ClaimedPolicyRun>, AppError> {
    let batch_limit = limit.clamp(1, 100);
    let lease_until = now + ChronoDuration::seconds(CLAIM_LEASE_SECS);
    let mut tx = begin_workspace_tx(pool, workspace_id).await?;

    let select_sql = format!(
        "SELECT {POLICY_SELECT_COLUMNS} FROM backup_policies \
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
             (id, workspace_id, policy_id, node_id, trigger_kind, status) \
             VALUES ($1, $2, $3, $4, $5, $6)",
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
    sqlx::query(
        "UPDATE backup_policies SET locked_until = NULL WHERE id = $1 AND workspace_id = $2",
    )
    .bind(policy_id.as_uuid())
    .bind(workspace_id.as_uuid())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Prunes older succeeded snapshots beyond `retention_count.max(1)` while ALWAYS keeping `>= 1` `succeeded` snapshot.
#[tracing::instrument(skip(pool), fields(workspace_id = %workspace_id, policy_id = %policy_id, retention_count))]
pub async fn prune_policy_retention(
    pool: &PgPool,
    workspace_id: WorkspaceId,
    policy_id: PolicyId,
    retention_count: i32,
) -> Result<u64, AppError> {
    let keep_count = usize::try_from(retention_count).unwrap_or(1).max(1);
    let mut tx = begin_workspace_tx(pool, workspace_id).await?;

    let policy_meta = sqlx::query(
        "SELECT dest_kind, dest_uri FROM backup_policies WHERE id = $1 AND workspace_id = $2",
    )
    .bind(policy_id.as_uuid())
    .bind(workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    let Some(policy_row) = policy_meta else {
        tx.commit().await?;
        return Ok(0);
    };
    let dest_kind_raw: String = policy_row.try_get("dest_kind")?;
    let dest_kind = parse_dest_kind(&dest_kind_raw)?;
    let dest_uri: String = policy_row.try_get("dest_uri")?;

    let rows = sqlx::query(
        "SELECT id, artifact_uri FROM backup_runs \
         WHERE workspace_id = $1 \
           AND policy_id = $2 \
           AND status = 'succeeded' \
           AND trigger_kind IN ('cron', 'manual') \
         ORDER BY started_at DESC, id DESC",
    )
    .bind(workspace_id.as_uuid())
    .bind(policy_id.as_uuid())
    .fetch_all(&mut *tx)
    .await?;

    if rows.len() <= keep_count {
        tx.commit().await?;
        return Ok(0);
    }

    let mut expired_ids = Vec::with_capacity(rows.len() - keep_count);
    let mut expired_paths = Vec::new();
    for row in rows.into_iter().skip(keep_count) {
        let id: Uuid = row.try_get("id")?;
        let artifact_uri: Option<String> = row.try_get("artifact_uri")?;
        expired_ids.push(id);
        if dest_kind == BackupDestKind::LocalNfs
            && let Some(path) = artifact_uri
        {
            expired_paths.push(path);
        }
    }

    let res = match dest_kind {
        BackupDestKind::S3Worm => {
            sqlx::query(
                "UPDATE backup_runs SET status = 'archived' \
                 WHERE workspace_id = $1 AND id = ANY($2::uuid[]) AND status = 'succeeded'",
            )
            .bind(workspace_id.as_uuid())
            .bind(&expired_ids)
            .execute(&mut *tx)
            .await?
        }
        BackupDestKind::LocalNfs => {
            sqlx::query("DELETE FROM backup_runs WHERE workspace_id = $1 AND id = ANY($2::uuid[])")
                .bind(workspace_id.as_uuid())
                .bind(&expired_ids)
                .execute(&mut *tx)
                .await?
        }
    };
    tx.commit().await?;

    if dest_kind == BackupDestKind::LocalNfs && !expired_paths.is_empty() {
        cleanup_local_nfs_artifacts(dest_uri, expired_paths).await;
    }

    Ok(res.rows_affected())
}

/// Evaluates whether an HTTP S3 retention delete failure is an immutable WORM Object Lock `403` error to ignore cleanly.
pub const fn should_ignore_s3_retention_status(status_code: u16) -> bool {
    status_code == 403
}

async fn cleanup_local_nfs_artifacts(dest_dir: String, paths: Vec<String>) {
    let join_res = tokio::task::spawn_blocking(move || {
        let Ok(base) = std::fs::canonicalize(FsPath::new(&dest_dir)) else {
            return;
        };
        for raw in paths {
            let p = FsPath::new(&raw);
            if p.components().any(|c| matches!(c, Component::ParentDir)) {
                continue;
            }
            if let Ok(canon) = std::fs::canonicalize(p)
                && canon.starts_with(&base)
                && let Err(err) = std::fs::remove_file(&canon)
            {
                tracing::warn!(path = %canon.display(), error = %err, "ignoring local_nfs retention delete error");
            }
        }
    })
    .await;
    if let Err(err) = join_res {
        tracing::warn!(error = %err, "local_nfs cleanup task join error");
    }
}
