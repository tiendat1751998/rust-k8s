//! `advisory_leader`-gated stale deploy release reconciler recovering SIGKILL'd builds.

#![forbid(unsafe_code)]

use std::time::Duration;

use common::WorkspaceId;
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::AppState;
use crate::db::begin_workspace_tx;
use crate::error::AppError;
use crate::ha::advisory_leader::LOCK_PARTITIONS;

/// Marks abandoned `queued|building|deploying` releases older than `stale_after` as `failed`.
pub async fn reconcile_stale_deploy_releases_with_cutoff(
    state: &AppState,
    workspace_id: WorkspaceId,
    stale_after: Duration,
) -> Result<usize, AppError> {
    let cutoff_secs = stale_after.as_secs_f64();
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let stale_rows: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT id, app_id FROM deploy_releases \
         WHERE workspace_id = $1 \
           AND status IN ('queued', 'building', 'deploying') \
           AND started_at < now() - make_interval(secs => $2) \
         ORDER BY started_at ASC \
         LIMIT 100 \
         FOR UPDATE SKIP LOCKED",
    )
    .bind(workspace_id.as_uuid())
    .bind(cutoff_secs)
    .fetch_all(&mut *tx)
    .await?;

    let mut count = 0_usize;
    for (release_id, app_id) in stale_rows {
        sqlx::query(
            "UPDATE deploy_releases \
             SET status = 'failed', \
                 error_message = COALESCE(error_message, 'deployment timed out or replica restarted before completion'), \
                 finished_at = now() \
             WHERE id = $1 AND workspace_id = $2",
        )
        .bind(release_id)
        .bind(workspace_id.as_uuid())
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE deploy_apps \
             SET last_status = 'failed', updated_at = now() \
             WHERE id = $1 AND workspace_id = $2 \
               AND last_status IN ('queued', 'building', 'deploying')",
        )
        .bind(app_id)
        .bind(workspace_id.as_uuid())
        .execute(&mut *tx)
        .await?;
        count += 1;
    }
    tx.commit().await?;
    Ok(count)
}

/// Reconciles stale releases in `workspace_id` older than `deploy_build_rpc_timeout + lease_grace (60s)`.
pub async fn reconcile_stale_deploy_releases_in_workspace(
    state: &AppState,
    workspace_id: WorkspaceId,
) -> Result<usize, AppError> {
    let cutoff = state
        .config
        .deploy
        .build_rpc_timeout
        .saturating_add(state.config.deploy.lease_grace);
    reconcile_stale_deploy_releases_with_cutoff(state, workspace_id, cutoff).await
}

/// Spawns the `advisory_leader`-gated periodic stale-release reconciler bound to `state.shutdown`.
pub fn spawn_stale_release_reconciler(state: &AppState) -> JoinHandle<()> {
    let state = state.clone();
    let interval = state.config.deploy.stale_reconcile_interval;
    let shutdown = state.shutdown.child_token();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await;
        loop {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => {
                    tracing::info!("deploy stale-release reconciler shutting down");
                    break;
                }
                _ = ticker.tick() => {
                    if !state.advisory_leader.is_leader(LOCK_PARTITIONS) {
                        continue;
                    }
                    match sqlx::query_scalar::<_, Uuid>("SELECT id FROM workspaces ORDER BY id")
                        .fetch_all(&state.pool)
                        .await
                    {
                        Ok(ws_ids) => {
                            for raw_ws in ws_ids {
                                let ws_id = WorkspaceId::from_uuid(raw_ws);
                                if let Err(err) =
                                    reconcile_stale_deploy_releases_in_workspace(&state, ws_id).await
                                {
                                    tracing::warn!(
                                        workspace_id = %ws_id,
                                        error = ?err,
                                        "deploy stale-release reconcile failed"
                                    );
                                }
                            }
                        }
                        Err(err) => {
                            tracing::warn!(
                                error = ?err,
                                "deploy stale-release reconciler failed listing workspaces"
                            );
                        }
                    }
                }
            }
        }
    })
}
