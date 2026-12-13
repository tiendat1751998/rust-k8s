//! Live SSE streaming (`GET .../releases/{release_id}/stream`) and HA-aware cancellation
//! (`POST .../releases/{release_id}/cancel`) for Git-to-Deploy releases.

#![forbid(unsafe_code)]

use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use common::{Capability, ErrorCode, StreamFd, StreamOutputChunk, WorkspaceId};
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

use crate::AppState;
use crate::auth::WorkspaceRole;
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::ha::event_bus::publish_cancel_job_stream;
use crate::http::ok_json;
use crate::inventory::StreamPoolKind;
use crate::inventory::stream_bridge::{
    PgTailBroadcaster, ReplaySseContext, bind_sse_revocation, build_replay_then_live_sse,
};
use crate::workloads::rbac_scope::RequestAuditCtx;

use super::spec::load_deploy_app_for_member;
use super::{DeployReleaseState, RELEASE_SUMMARY_COLS, row_to_release_dto};

struct ReleaseStreamSnapshot {
    status: DeployReleaseState,
    build_log: String,
    error_message: Option<String>,
    slot: Option<String>,
    upstream_port: Option<i32>,
    nginx_vhost_filename: Option<String>,
    commit_sha: Option<String>,
    image_tag: Option<String>,
}

async fn load_release_stream_snapshot(
    state: &AppState,
    ws_id: WorkspaceId,
    app_id: Uuid,
    release_id: Uuid,
) -> Result<ReleaseStreamSnapshot, AppError> {
    let mut tx = begin_workspace_tx(&state.pool, ws_id).await?;
    let row = sqlx::query(
        "SELECT status, build_log, error_message, slot, upstream_port, nginx_vhost_filename, \
                commit_sha, image_tag \
         FROM deploy_releases \
         WHERE id = $1 AND app_id = $2 AND workspace_id = $3",
    )
    .bind(release_id)
    .bind(app_id)
    .bind(ws_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| AppError::new(ErrorCode::NotFound, "deploy release not found"))?;
    tx.commit().await?;
    Ok(ReleaseStreamSnapshot {
        status: DeployReleaseState::parse_db(&row.try_get::<String, _>("status")?)?,
        build_log: row.try_get("build_log")?,
        error_message: row.try_get("error_message")?,
        slot: row.try_get("slot")?,
        upstream_port: row.try_get("upstream_port")?,
        nginx_vhost_filename: row.try_get("nginx_vhost_filename")?,
        commit_sha: row.try_get("commit_sha")?,
        image_tag: row.try_get("image_tag")?,
    })
}

fn terminal_chunk_for_release(release_id: Uuid, snap: &ReleaseStreamSnapshot) -> StreamOutputChunk {
    match snap.status {
        DeployReleaseState::Succeeded | DeployReleaseState::RolledBack => StreamOutputChunk::Done {
            seq: 0,
            exit_code: 0,
            summary_json: Some(json!({
                "release_id": release_id,
                "status": snap.status.as_str(),
                "slot": &snap.slot,
                "upstream_port": snap.upstream_port,
                "nginx_vhost_filename": &snap.nginx_vhost_filename,
                "commit_sha": &snap.commit_sha,
                "image_tag": &snap.image_tag,
            })),
        },
        DeployReleaseState::Cancelled => StreamOutputChunk::Error {
            seq: 0,
            code: ErrorCode::Conflict,
            message: snap
                .error_message
                .clone()
                .unwrap_or_else(|| "deployment cancelled".to_owned()),
        },
        DeployReleaseState::Failed
        | DeployReleaseState::Queued
        | DeployReleaseState::Building
        | DeployReleaseState::Deploying => StreamOutputChunk::Error {
            seq: 0,
            code: ErrorCode::InternalError,
            message: snap
                .error_message
                .clone()
                .unwrap_or_else(|| "deployment failed".to_owned()),
        },
    }
}

/// Spawns ONE shared PG16 tail poller for a peer-replica active deploy release.
/// Exits cleanly as soon as the release becomes terminal, server shuts down, or the last SSE viewer drops.
fn spawn_shared_deploy_pg_poller(
    state: AppState,
    ws_id: WorkspaceId,
    app_id: Uuid,
    release_id: Uuid,
    initial_sent_bytes: usize,
    broadcaster: PgTailBroadcaster,
) {
    let poll_interval = state.config.stream_bridge.db_flush_interval;
    let max_duration = state.config.stream_bridge.max_read_duration;
    let shutdown = state.shutdown.child_token();

    tokio::spawn(async move {
        let mut sent_bytes = initial_sent_bytes;
        let hard_deadline = tokio::time::Instant::now() + max_duration;

        loop {
            if broadcaster.finish_if_no_receivers() {
                break;
            }
            tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                () = tokio::time::sleep_until(hard_deadline) => {
                    broadcaster.emit_terminal(StreamOutputChunk::Error {
                        seq: 0,
                        code: ErrorCode::UpstreamTimeout,
                        message: "stream maximum duration exceeded".to_owned(),
                    });
                    break;
                }
                () = tokio::time::sleep(poll_interval) => {}
            }
            if broadcaster.finish_if_no_receivers() {
                break;
            }
            match load_release_stream_snapshot(&state, ws_id, app_id, release_id).await {
                Ok(snap) => {
                    if snap.build_log.len() > sent_bytes
                        && snap.build_log.is_char_boundary(sent_bytes)
                    {
                        let delta = &snap.build_log[sent_bytes..];
                        sent_bytes = snap.build_log.len();
                        broadcaster.emit_log_chunks(StreamFd::Stdout, delta);
                    }
                    if snap.status.is_terminal() {
                        broadcaster.emit_terminal(terminal_chunk_for_release(release_id, &snap));
                        break;
                    }
                }
                Err(err) => {
                    broadcaster.emit_terminal(StreamOutputChunk::Error {
                        seq: 0,
                        code: err.code(),
                        message: err.message().to_owned(),
                    });
                    break;
                }
            }
        }
    });
}

/// `GET /api/v1/deploy/apps/{id}/releases/{release_id}/stream` (`viewer+`, timeout-exempt SSE).
/// Replays persisted `build_log` prefix then streams live chunks (or shared peer-replica PG-tail);
/// disconnecting releases the `ReadSse` quota permit & `ActiveWsGuard` and does NOT kill the deploy.
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, app_id = %id, release_id = %release_id))]
pub async fn stream_deploy_release(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((id, release_id)): Path<(Uuid, Uuid)>,
) -> Result<Response, AppError> {
    ctx.policy
        .require_any_scope(Capability::DeployRead, WorkspaceRole::Viewer)?;
    let (_app, _) = load_deploy_app_for_member(
        &state,
        &ctx,
        id,
        Capability::DeployRead,
        WorkspaceRole::Viewer,
    )
    .await?;
    let quota_permit = state.stream_quota.try_acquire(
        StreamPoolKind::ReadSse,
        ctx.ws.workspace_id,
        Some(ctx.auth.user_id),
    )?;
    let (cancel, ws_guard) = bind_sse_revocation(&state, ctx.ws.workspace_id, &ctx.auth);

    // Subscribe BEFORE reading PG16 so no live chunks can slip between DB snapshot and live stream.
    let local_sub = state
        .active_job_streams
        .subscribe(ctx.ws.workspace_id, release_id);
    let snapshot_seq = local_sub.as_ref().map_or(0, |s| s.flushed_seq());
    let snap = load_release_stream_snapshot(&state, ctx.ws.workspace_id, id, release_id).await?;

    let sse_ctx = ReplaySseContext {
        cancel,
        ws_guard,
        quota_permit,
        heartbeat: state.config.stream_bridge.sse_heartbeat,
        idle_timeout: state.config.stream_bridge.idle_timeout,
        max_duration: state.config.stream_bridge.max_read_duration,
    };

    if snap.status.is_terminal() {
        let terminal = terminal_chunk_for_release(release_id, &snap);
        return Ok(build_replay_then_live_sse(
            vec![(StreamFd::Stdout, snap.build_log)],
            Vec::new(),
            Some(terminal),
            None,
            sse_ctx,
        ));
    }

    if let Some(sub) = local_sub {
        let (buffered, dedup_seq) = sub.buffered_after(snapshot_seq);
        return Ok(build_replay_then_live_sse(
            vec![(StreamFd::Stdout, snap.build_log)],
            buffered,
            None,
            Some((sub.rx, dedup_seq)),
            sse_ctx,
        ));
    }

    let initial_len = snap.build_log.len();
    let ws_id = ctx.ws.workspace_id;
    let st_poll = state.clone();
    let (rx, tail_seq) =
        state
            .shared_pg_tails
            .subscribe_or_spawn(ws_id, release_id, move |broadcaster| {
                spawn_shared_deploy_pg_poller(
                    st_poll,
                    ws_id,
                    id,
                    release_id,
                    initial_len,
                    broadcaster,
                );
            });
    Ok(build_replay_then_live_sse(
        vec![(StreamFd::Stdout, snap.build_log)],
        Vec::new(),
        None,
        Some((rx, tail_seq)),
        sse_ctx,
    ))
}

/// `POST /api/v1/deploy/apps/{id}/releases/{release_id}/cancel` (`operator+`; `admin` if app is privileged).
/// Marks release `cancelled`, cancels local stream (sending `FrameKind::StreamClose`), and broadcasts HA `CancelJobStream`.
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, app_id = %id, release_id = %release_id))]
pub async fn cancel_deploy_release(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((id, release_id)): Path<(Uuid, Uuid)>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::DeployTrigger, WorkspaceRole::Operator)?;
    let (app, eff_cluster) = load_deploy_app_for_member(
        &state,
        &ctx,
        id,
        Capability::DeployTrigger,
        WorkspaceRole::Operator,
    )
    .await?;
    if app.is_privileged_config() {
        ctx.policy.require_deploy_app(
            Capability::DeployTrigger,
            id,
            app.node_id,
            eff_cluster,
            app.k8s_namespace.as_deref(),
            WorkspaceRole::Admin,
        )?;
        ctx.policy.require_workspace_admin()?;
    }

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let current_status_raw: String = sqlx::query_scalar(
        "SELECT status FROM deploy_releases \
         WHERE id = $1 AND app_id = $2 AND workspace_id = $3 FOR UPDATE",
    )
    .bind(release_id)
    .bind(id)
    .bind(ctx.ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| AppError::new(ErrorCode::NotFound, "deploy release not found"))?;
    let current_status = DeployReleaseState::parse_db(&current_status_raw)?;
    if current_status.is_terminal() {
        return Err(AppError::new(
            ErrorCode::Conflict,
            format!(
                "deploy release is already in terminal state '{}'",
                current_status.as_str()
            ),
        ));
    }

    let update_sql = format!(
        "UPDATE deploy_releases \
         SET status = 'cancelled', \
             cancelled_by = $4, \
             cancelled_at = now(), \
             error_message = COALESCE(error_message, 'deployment cancelled'), \
             finished_at = now() \
         WHERE id = $1 AND app_id = $2 AND workspace_id = $3 \
         RETURNING {RELEASE_SUMMARY_COLS}"
    );
    let row = sqlx::query(&update_sql)
        .bind(release_id)
        .bind(id)
        .bind(ctx.ws.workspace_id.as_uuid())
        .bind(ctx.auth.user_id.as_uuid())
        .fetch_one(&mut *tx)
        .await?;

    sqlx::query(
        "UPDATE deploy_apps SET last_status = 'cancelled', updated_at = now() \
         WHERE id = $1 AND workspace_id = $2 \
           AND NOT EXISTS ( \
             SELECT 1 FROM deploy_releases r \
             WHERE r.app_id = deploy_apps.id \
               AND r.workspace_id = deploy_apps.workspace_id \
               AND r.status IN ('queued', 'building', 'deploying') \
           )",
    )
    .bind(id)
    .bind(ctx.ws.workspace_id.as_uuid())
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "UPDATE alert_maintenance_windows \
         SET cancelled_at = COALESCE(cancelled_at, NOW()) \
         WHERE workspace_id = $1 \
           AND scope_kind = 'deploy_app' \
           AND source_kind = 'auto_deploy' \
           AND scope_target_id = $2 \
           AND cancelled_at IS NULL \
           AND NOT EXISTS ( \
             SELECT 1 FROM deploy_releases r \
             WHERE r.app_id = alert_maintenance_windows.scope_target_id \
               AND r.workspace_id = alert_maintenance_windows.workspace_id \
               AND r.status IN ('queued', 'building', 'deploying') \
           )",
    )
    .bind(ctx.ws.workspace_id.as_uuid())
    .bind(id)
    .execute(&mut *tx)
    .await?;

    let dto = row_to_release_dto(&row)?;
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up: false,
            action: "deploy.release.cancel_requested",
            target_type: "deploy_release",
            target_id: &release_id.to_string(),
            metadata: json!({
                "app_id": id,
                "slug": &app.slug,
                "release_number": dto.release_number,
                "previous_status": current_status.as_str(),
            }),
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    // Cancel local stream + broadcast HA CancelJobStream to peer replicas (single call).
    let local_cancelled = publish_cancel_job_stream(&state, ctx.ws.workspace_id, release_id).await;
    tracing::info!(
        workspace_id = %ctx.ws.workspace_id,
        app_id = %id,
        %release_id,
        local_cancelled,
        "deploy release cancellation dispatched"
    );

    Ok(ok_json(&ctx.req_id, dto))
}
