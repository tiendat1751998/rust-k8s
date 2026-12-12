//! Live per-host script SSE streaming (`GET /api/v1/hosts/{id}/scripts/{run_id}/stream`) and
//! HA-aware cancellation (`POST /api/v1/hosts/{id}/scripts/{run_id}/cancel`).

#![forbid(unsafe_code)]

use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use common::{
    AgentCommand, Capability, ErrorCode, NodeId, ScriptTargetStatus, StreamFd, StreamOutputChunk,
    WorkspaceId,
};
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

use super::script_runner::recompute_run_summary_in_tx;

struct TargetStreamSnapshot {
    target_row_id: Uuid,
    status: ScriptTargetStatus,
    exit_code: Option<i32>,
    stdout_text: String,
    stderr_text: String,
    error_message: Option<String>,
}

async fn load_target_stream_snapshot(
    state: &AppState,
    ws_id: WorkspaceId,
    node_id: NodeId,
    run_id: Uuid,
) -> Result<TargetStreamSnapshot, AppError> {
    let mut tx = begin_workspace_tx(&state.pool, ws_id).await?;
    let row = sqlx::query(
        "SELECT id, status, exit_code, stdout_text, stderr_text, error_message \
         FROM script_run_targets \
         WHERE run_id = $1 AND node_id = $2 AND workspace_id = $3",
    )
    .bind(run_id)
    .bind(node_id.as_uuid())
    .bind(ws_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| AppError::new(ErrorCode::NotFound, "script run target not found"))?;
    tx.commit().await?;
    Ok(TargetStreamSnapshot {
        target_row_id: row.try_get("id")?,
        status: row.try_get::<String, _>("status")?.parse()?,
        exit_code: row.try_get("exit_code")?,
        stdout_text: row.try_get("stdout_text")?,
        stderr_text: row.try_get("stderr_text")?,
        error_message: row.try_get("error_message")?,
    })
}

fn terminal_chunk_for_target(run_id: Uuid, snap: &TargetStreamSnapshot) -> StreamOutputChunk {
    match snap.status {
        ScriptTargetStatus::Succeeded => StreamOutputChunk::Done {
            seq: 0,
            exit_code: snap.exit_code.unwrap_or(0),
            summary_json: Some(json!({
                "run_id": run_id,
                "target_id": snap.target_row_id,
                "status": snap.status.as_str(),
                "exit_code": snap.exit_code,
            })),
        },
        ScriptTargetStatus::Cancelled => StreamOutputChunk::Error {
            seq: 0,
            code: ErrorCode::Conflict,
            message: snap
                .error_message
                .clone()
                .unwrap_or_else(|| "script execution cancelled".to_owned()),
        },
        ScriptTargetStatus::TimedOut => StreamOutputChunk::Error {
            seq: 0,
            code: ErrorCode::UpstreamTimeout,
            message: snap
                .error_message
                .clone()
                .unwrap_or_else(|| "script execution timed out".to_owned()),
        },
        ScriptTargetStatus::Unreachable => StreamOutputChunk::Error {
            seq: 0,
            code: ErrorCode::AgentUnreachable,
            message: snap
                .error_message
                .clone()
                .unwrap_or_else(|| "target host unreachable".to_owned()),
        },
        ScriptTargetStatus::Failed | ScriptTargetStatus::Pending | ScriptTargetStatus::Running => {
            StreamOutputChunk::Error {
                seq: 0,
                code: ErrorCode::InternalError,
                message: snap
                    .error_message
                    .clone()
                    .unwrap_or_else(|| format!("script failed (exit_code={:?})", snap.exit_code)),
            }
        }
    }
}

struct ScriptPgTailParams {
    state: AppState,
    ws_id: WorkspaceId,
    node_id: NodeId,
    run_id: Uuid,
    init_stdout_len: usize,
    init_stderr_len: usize,
}

/// Spawns ONE shared PG16 tail poller for a peer-replica active script run target.
/// Exits cleanly on terminal state, server shutdown, max duration, or when the last viewer drops.
fn spawn_shared_script_pg_poller(params: ScriptPgTailParams, broadcaster: PgTailBroadcaster) {
    let poll_interval = params.state.config.stream_bridge.db_flush_interval;
    let max_duration = params.state.config.stream_bridge.max_read_duration;
    let shutdown = params.state.shutdown.child_token();

    tokio::spawn(async move {
        let mut stdout_sent = params.init_stdout_len;
        let mut stderr_sent = params.init_stderr_len;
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
            match load_target_stream_snapshot(
                &params.state,
                params.ws_id,
                params.node_id,
                params.run_id,
            )
            .await
            {
                Ok(snap) => {
                    if snap.stdout_text.len() > stdout_sent
                        && snap.stdout_text.is_char_boundary(stdout_sent)
                    {
                        let delta = &snap.stdout_text[stdout_sent..];
                        stdout_sent = snap.stdout_text.len();
                        broadcaster.emit_log_chunks(StreamFd::Stdout, delta);
                    }
                    if snap.stderr_text.len() > stderr_sent
                        && snap.stderr_text.is_char_boundary(stderr_sent)
                    {
                        let delta = &snap.stderr_text[stderr_sent..];
                        stderr_sent = snap.stderr_text.len();
                        broadcaster.emit_log_chunks(StreamFd::Stderr, delta);
                    }
                    if snap.status.is_terminal() {
                        broadcaster.emit_terminal(terminal_chunk_for_target(params.run_id, &snap));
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

/// `GET /api/v1/hosts/{id}/scripts/{run_id}/stream` (`operator+`, timeout-exempt SSE).
/// Replays persisted stdout/stderr then streams live chunks (or shared peer-replica PG-tail);
/// disconnecting releases the `ReadSse` quota permit & `ActiveWsGuard` and does NOT kill the script.
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id, run_id = %run_id))]
pub async fn stream_host_script_run(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((raw_id, run_id)): Path<(String, Uuid)>,
) -> Result<Response, AppError> {
    let node_id: NodeId = raw_id.parse()?;
    ctx.policy
        .require_node_lookup(
            &state,
            Capability::ScriptsRun,
            node_id,
            WorkspaceRole::Operator,
        )
        .await?;
    let quota_permit = state.stream_quota.try_acquire(
        StreamPoolKind::ReadSse,
        ctx.ws.workspace_id,
        Some(ctx.auth.user_id),
    )?;
    let (cancel, ws_guard) = bind_sse_revocation(&state, ctx.ws.workspace_id, &ctx.auth);

    // Resolve target_row_id first so we can subscribe before taking the replay snapshot.
    let initial = load_target_stream_snapshot(&state, ctx.ws.workspace_id, node_id, run_id).await?;
    let local_sub = state
        .active_job_streams
        .subscribe(ctx.ws.workspace_id, initial.target_row_id);
    let snapshot_seq = local_sub.as_ref().map_or(0, |s| s.flushed_seq());
    let snap = if local_sub.is_some() {
        load_target_stream_snapshot(&state, ctx.ws.workspace_id, node_id, run_id).await?
    } else {
        initial
    };

    let sse_ctx = ReplaySseContext {
        cancel,
        ws_guard,
        quota_permit,
        heartbeat: state.config.stream_bridge.sse_heartbeat,
        idle_timeout: state.config.stream_bridge.idle_timeout,
        max_duration: state.config.stream_bridge.max_read_duration,
    };

    if snap.status.is_terminal() {
        let terminal = terminal_chunk_for_target(run_id, &snap);
        return Ok(build_replay_then_live_sse(
            vec![
                (StreamFd::Stdout, snap.stdout_text),
                (StreamFd::Stderr, snap.stderr_text),
            ],
            Vec::new(),
            Some(terminal),
            None,
            sse_ctx,
        ));
    }

    if let Some(sub) = local_sub {
        let (buffered, dedup_seq) = sub.buffered_after(snapshot_seq);
        return Ok(build_replay_then_live_sse(
            vec![
                (StreamFd::Stdout, snap.stdout_text),
                (StreamFd::Stderr, snap.stderr_text),
            ],
            buffered,
            None,
            Some((sub.rx, dedup_seq)),
            sse_ctx,
        ));
    }

    let ws_id = ctx.ws.workspace_id;
    let init_stdout_len = snap.stdout_text.len();
    let init_stderr_len = snap.stderr_text.len();
    let st_poll = state.clone();
    let (rx, tail_seq) =
        state
            .shared_pg_tails
            .subscribe_or_spawn(ws_id, snap.target_row_id, move |broadcaster| {
                spawn_shared_script_pg_poller(
                    ScriptPgTailParams {
                        state: st_poll,
                        ws_id,
                        node_id,
                        run_id,
                        init_stdout_len,
                        init_stderr_len,
                    },
                    broadcaster,
                );
            });
    Ok(build_replay_then_live_sse(
        vec![
            (StreamFd::Stdout, snap.stdout_text),
            (StreamFd::Stderr, snap.stderr_text),
        ],
        Vec::new(),
        None,
        Some((rx, tail_seq)),
        sse_ctx,
    ))
}

/// `POST /api/v1/hosts/{id}/scripts/{run_id}/cancel` (`admin`, workspace-scoped).
/// Cancels this host target's active stream, broadcasts `HaEvent::CancelJobStream`, and sends best-effort `CancelScriptRun`.
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id, run_id = %run_id))]
pub async fn cancel_host_script_run(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((raw_id, run_id)): Path<(String, Uuid)>,
) -> Result<impl IntoResponse, AppError> {
    let node_id: NodeId = raw_id.parse()?;
    ctx.policy
        .require_node_lookup(
            &state,
            Capability::ScriptsRun,
            node_id,
            WorkspaceRole::Admin,
        )
        .await?;

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let row = sqlx::query(
        "SELECT id, status FROM script_run_targets \
         WHERE run_id = $1 AND node_id = $2 AND workspace_id = $3 FOR UPDATE",
    )
    .bind(run_id)
    .bind(node_id.as_uuid())
    .bind(ctx.ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| AppError::new(ErrorCode::NotFound, "script run target not found"))?;
    let target_row_id: Uuid = row.try_get("id")?;
    let current_status: ScriptTargetStatus = row.try_get::<String, _>("status")?.parse()?;
    if current_status.is_terminal() {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            format!("script target is already terminal ({current_status})"),
        ));
    }

    sqlx::query(
        "UPDATE script_run_targets \
         SET status = 'cancelled', \
             error_message = COALESCE(error_message, 'script execution cancelled'), \
             finished_at = now() \
         WHERE id = $1 AND workspace_id = $2",
    )
    .bind(target_row_id)
    .bind(ctx.ws.workspace_id.as_uuid())
    .execute(&mut *tx)
    .await?;

    let remaining_active: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM script_run_targets \
         WHERE run_id = $1 AND workspace_id = $2 AND status IN ('pending', 'running')",
    )
    .bind(run_id)
    .bind(ctx.ws.workspace_id.as_uuid())
    .fetch_one(&mut *tx)
    .await?;
    if remaining_active == 0 {
        recompute_run_summary_in_tx(&mut tx, ctx.ws.workspace_id, run_id).await?;
    }

    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up: false,
            action: "script.target.cancelled",
            target_type: "script_run",
            target_id: &run_id.to_string(),
            metadata: json!({
                "node_id": node_id,
                "target_id": target_row_id,
                "previous_status": current_status.as_str(),
            }),
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    let local_cancelled =
        publish_cancel_job_stream(&state, ctx.ws.workspace_id, target_row_id).await;

    if let Err(err) = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ctx.ws.workspace_id,
            node_id,
            AgentCommand::CancelScriptRun { run_id },
            state.config.timings.host_ops_rpc_timeout(),
        )
        .await
    {
        tracing::debug!(
            workspace_id = %ctx.ws.workspace_id,
            %run_id,
            %node_id,
            error = ?err,
            "best-effort CancelScriptRun RPC returned non-ok"
        );
    }

    Ok(ok_json(
        &ctx.req_id,
        json!({
            "cancelled": true,
            "run_id": run_id,
            "node_id": node_id,
            "target_id": target_row_id,
            "local_streams_cancelled": local_cancelled,
        }),
    ))
}
