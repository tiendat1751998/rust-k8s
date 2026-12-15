//! WebSocket tunnel upgrade handler (`GET /api/v1/agents/tunnel`) and node lifecycle state machine.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::State;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade, close_code};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use common::{
    ErrorCode, FrameKind, MAX_TUNNEL_FRAME_BYTES, NodeId, TunnelFrame, TunnelHeartbeat, WorkspaceId,
};
use futures_util::{SinkExt, StreamExt};
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::error::AppError;
use crate::inventory::NodeStatus;
use crate::inventory::mtls_auth::{
    AgentMtlsPeer, AuthenticatedTunnelPeer, authenticate_tunnel_connection, is_agent_cert_active_pg,
};
use crate::inventory::node_state::{StreamChunk, TunnelPushEvent, evaluate_heartbeat_staleness};
use crate::inventory::tunnel_fleet::{
    detach_and_release_reserved, emit_system_event, mark_node_online_pg_returning_approval,
    mark_node_status_pg, parse_ping_rtt_ms,
};
use crate::inventory::tunnel_stream::{ActiveSession, ReservedSession};
use crate::{AppState, SystemEvent};

enum WsControlItem {
    Ping(Bytes),
    Pong(Bytes),
    Close(Option<CloseFrame>),
}

async fn persist_online_with_mtls(
    state: &AppState,
    ws: WorkspaceId,
    node_id: NodeId,
    hb: Option<&TunnelHeartbeat>,
    mtls_subject_dn: Option<&str>,
) -> Result<bool, AppError> {
    mark_node_online_pg_returning_approval(&state.pool, ws, node_id, hb, mtls_subject_dn).await
}

async fn persist_online(
    state: &AppState,
    ws: WorkspaceId,
    node_id: NodeId,
    hb: Option<&TunnelHeartbeat>,
) -> Result<bool, AppError> {
    persist_online_with_mtls(state, ws, node_id, hb, None).await
}

async fn persist_degraded(
    state: &AppState,
    ws: WorkspaceId,
    node_id: NodeId,
) -> Result<(), AppError> {
    mark_node_status_pg(&state.pool, ws, node_id, "degraded").await
}

async fn persist_offline(
    state: &AppState,
    ws: WorkspaceId,
    node_id: NodeId,
) -> Result<(), AppError> {
    mark_node_status_pg(&state.pool, ws, node_id, "offline").await
}

async fn check_node_exists_pg(
    pool: &sqlx::PgPool,
    workspace_id: WorkspaceId,
    node_id: NodeId,
) -> Result<bool, AppError> {
    let mut tx = crate::db::begin_workspace_tx(pool, workspace_id).await?;
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM nodes WHERE id = $1 AND workspace_id = $2)",
    )
    .bind(node_id.as_uuid())
    .bind(workspace_id.as_uuid())
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(exists)
}

/// Checks whether a tunnel session authenticated via `prev_agent_token_hash` is still valid
/// (either the digest was promoted to active or the grace window has not expired/been revoked).
pub async fn check_tunnel_token_fencing_pg(
    pool: &sqlx::PgPool,
    workspace_id: WorkspaceId,
    node_id: NodeId,
    token_digest: &str,
) -> Result<bool, AppError> {
    let mut tx = crate::db::begin_workspace_tx(pool, workspace_id).await?;
    let valid: bool = sqlx::query_scalar(
        "SELECT EXISTS( \
            SELECT 1 FROM nodes \
            WHERE id = $1 AND workspace_id = $2 \
              AND (agent_token_hash = $3 OR (prev_agent_token_hash = $3 AND prev_token_expires_at > now())) \
        )",
    )
    .bind(node_id.as_uuid())
    .bind(workspace_id.as_uuid())
    .bind(token_digest)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(valid)
}

/// `GET /api/v1/agents/tunnel` — Constant-time / mTLS+CRL node auth, `409 TUNNEL_ALREADY_ACTIVE` guard, and WS multiplexer.
#[tracing::instrument(skip(state, peer, headers, ws))]
pub async fn agent_tunnel_ws(
    State(state): State<AppState>,
    peer: AgentMtlsPeer,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response, AppError> {
    if state.draining.load(Ordering::Acquire) {
        return Ok((
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::RETRY_AFTER, "2")],
            axum::Json(serde_json::json!({
                "error": { "code": "SERVICE_UNAVAILABLE", "message": "control-plane draining" }
            })),
        )
            .into_response());
    }
    let AuthenticatedTunnelPeer {
        node: auth_node,
        host_shell_approved: mtls_approved,
        cert_serial: mtls_serial,
        mtls_subject_dn,
        bearer_token_digest,
    } = authenticate_tunnel_connection(&state, &peer, &headers).await?;

    let reserved = match state
        .tunnel_hub
        .attach_and_fence_cluster_route(&auth_node)
        .await?
    {
        Some(generation) => state.tunnel_hub.reserve_session_for_cluster(
            auth_node,
            generation,
            state.shutdown.child_token(),
            bearer_token_digest.clone(),
        )?,
        None => state.tunnel_hub.reserve_session(
            auth_node,
            state.shutdown.child_token(),
            bearer_token_digest.clone(),
        )?,
    };
    if let Some(ref serial) = mtls_serial
        && !is_agent_cert_active_pg(
            &state.pool,
            reserved.session.workspace_id,
            reserved.session.node_id,
            serial,
        )
        .await?
    {
        detach_and_release_reserved(
            &state,
            &reserved.session,
            reserved.guard,
            "handshake CRL check",
        )
        .await;
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "agent certificate was revoked or expired during handshake",
        ));
    }
    if let Some(approved) = mtls_approved {
        reserved.session.update_telemetry(|t| {
            t.host_shell_approved = approved;
        });
    }

    let node_id_hdr = reserved.session.node_id.to_string();
    let workspace_id_hdr = reserved.session.workspace_id.to_string();
    let mut resp = ws
        .max_message_size(MAX_TUNNEL_FRAME_BYTES)
        .max_frame_size(MAX_TUNNEL_FRAME_BYTES)
        .on_upgrade(move |socket| {
            run_tunnel_session(
                socket,
                state,
                reserved,
                mtls_serial,
                mtls_subject_dn,
                bearer_token_digest,
            )
        });
    if let Ok(val) = header::HeaderValue::from_str(&node_id_hdr) {
        resp.headers_mut()
            .insert(header::HeaderName::from_static("x-node-id"), val);
    }
    if let Ok(val) = header::HeaderValue::from_str(&workspace_id_hdr) {
        resp.headers_mut()
            .insert(header::HeaderName::from_static("x-workspace-id"), val);
    }
    Ok(resp)
}

async fn run_tunnel_session(
    mut socket: WebSocket,
    state: AppState,
    reserved: ReservedSession,
    mtls_serial: Option<String>,
    mtls_subject_dn: Option<String>,
    bearer_token_digest: Option<String>,
) {
    let ReservedSession {
        session,
        mut outbound_rx,
        guard,
    } = reserved;
    let node_id = session.node_id;
    let workspace_id = session.workspace_id;

    if let Some(ref serial) = mtls_serial
        && !matches!(
            is_agent_cert_active_pg(&state.pool, workspace_id, node_id, serial).await,
            Ok(true)
        )
    {
        if let Err(err) = tokio::time::timeout(
            Duration::from_secs(1),
            socket.send(Message::Close(Some(CloseFrame {
                code: close_code::POLICY,
                reason: "client certificate revoked".into(),
            }))),
        )
        .await
        {
            tracing::debug!(%node_id, error = ?err, "close frame skipped for revoked tunnel");
        }
        detach_and_release_reserved(&state, &session, guard, "post-attach CRL re-check").await;
        return;
    }

    if let Some(ref digest) = bearer_token_digest
        && !matches!(
            check_tunnel_token_fencing_pg(&state.pool, workspace_id, node_id, digest).await,
            Ok(true)
        )
    {
        if let Err(err) = tokio::time::timeout(
            Duration::from_secs(1),
            socket.send(Message::Close(Some(CloseFrame {
                code: close_code::POLICY,
                reason: "agent token rotated or revoked".into(),
            }))),
        )
        .await
        {
            tracing::debug!(%node_id, error = ?err, "close frame skipped for revoked token tunnel");
        }
        detach_and_release_reserved(&state, &session, guard, "post-attach token fencing check")
            .await;
        return;
    }

    if let Err(err) = persist_online_with_mtls(
        &state,
        workspace_id,
        node_id,
        None,
        mtls_subject_dn.as_deref(),
    )
    .await
    {
        tracing::warn!(node_id = %node_id, error = ?err, "failed to persist initial online status");
    }
    emit_system_event(
        &state,
        SystemEvent::NodeOnline {
            workspace_id,
            node_id,
        },
    );

    let (mut ws_write, mut ws_read) = socket.split();
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<WsControlItem>(32);

    let writer_node = node_id;
    let mut writer_handle = tokio::spawn(async move {
        loop {
            let msg = tokio::select! {
                biased;
                ctrl = ctrl_rx.recv() => match ctrl {
                    Some(WsControlItem::Ping(data)) => Message::Ping(data),
                    Some(WsControlItem::Pong(data)) => Message::Pong(data),
                    Some(WsControlItem::Close(frame)) => {
                        if let Err(err) = ws_write.send(Message::Close(frame)).await {
                            tracing::debug!(node_id = %writer_node, error = %err, "ws close send ended");
                        }
                        break;
                    }
                    None => {
                        if let Err(err) = ws_write.send(Message::Close(None)).await {
                            tracing::debug!(node_id = %writer_node, error = %err, "ws close send ended");
                        }
                        break;
                    }
                },
                frame = outbound_rx.recv() => match frame {
                    Some(f) => match f.encode() {
                        Ok(bytes) => Message::Binary(Bytes::from(bytes)),
                        Err(err) => {
                            tracing::warn!(node_id = %writer_node, error = %err, "dropping oversize outbound TunnelFrame");
                            continue;
                        }
                    },
                    None => break,
                }
            };
            if let Err(err) = ws_write.send(msg).await {
                tracing::debug!(node_id = %writer_node, error = %err, "tunnel ws writer disconnected");
                break;
            }
        }
    });

    let timing = state.tunnel_hub.timing();
    let check_every = (timing.ping_interval / 3)
        .max(Duration::from_millis(20))
        .min(Duration::from_secs(5));
    let now_tokio = Instant::now();
    // Defer initial server Ping and watchdog ticks by one period so t=0ms does not race with
    // the agent's initial Heartbeat frame.
    let mut ping_interval =
        tokio::time::interval_at(now_tokio + timing.ping_interval, timing.ping_interval);
    ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut watchdog_interval = tokio::time::interval_at(now_tokio + check_every, check_every);
    watchdog_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut db_fencing_interval =
        tokio::time::interval_at(now_tokio + Duration::from_secs(30), Duration::from_secs(30));
    db_fencing_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let session_epoch = now_tokio;
    let mut last_activity = session_epoch;
    let mut current_status = NodeStatus::Online;
    let mut await_peer_close = false;

    loop {
        tokio::select! {
            biased;
            () = session.close_notify.cancelled() => {
                await_peer_close = true;
                let frame = session.drain_close.load(Ordering::Acquire).then(|| CloseFrame {
                    code: close_code::AWAY,
                    reason: "control-plane replica draining".into(),
                });
                if let Err(err) = ctrl_tx.try_send(WsControlItem::Close(frame)) {
                    tracing::debug!(node_id = %node_id, error = %err, "close ctrl skipped");
                }
                break;
            }
            _ = db_fencing_interval.tick() => {
                let node_exists = match check_node_exists_pg(&state.pool, workspace_id, node_id).await {
                    Ok(exists) => exists,
                    Err(err) => {
                        tracing::warn!(%node_id, error = ?err, "transient DB error checking node existence during tunnel fencing");
                        true
                    }
                };
                if !node_exists {
                    tracing::warn!(%workspace_id, %node_id, "closing tunnel: node no longer exists in workspace");
                    if let Err(err) = ctrl_tx.try_send(WsControlItem::Close(Some(CloseFrame {
                        code: close_code::POLICY,
                        reason: "node removed from workspace".into(),
                    }))) {
                        tracing::debug!(%node_id, error = ?err, "close ctrl skipped on node removal");
                    }
                    break;
                }
                if let Some(ref serial) = mtls_serial
                    && matches!(
                        is_agent_cert_active_pg(&state.pool, workspace_id, node_id, serial).await,
                        Ok(false)
                    )
                {
                    tracing::warn!(%workspace_id, %node_id, "closing tunnel: agent certificate revoked or expired");
                    if let Err(err) = ctrl_tx.try_send(WsControlItem::Close(Some(CloseFrame {
                        code: close_code::POLICY,
                        reason: "client certificate revoked".into(),
                    }))) {
                        tracing::debug!(%node_id, error = ?err, "close ctrl skipped on cert revocation");
                    }
                    break;
                }
                if let Some(ref digest) = bearer_token_digest
                    && matches!(
                        check_tunnel_token_fencing_pg(&state.pool, workspace_id, node_id, digest)
                            .await,
                        Ok(false)
                    )
                {
                    tracing::warn!(%workspace_id, %node_id, "closing tunnel: rotated previous agent token expired or revoked");
                    if let Err(err) = ctrl_tx.try_send(WsControlItem::Close(Some(CloseFrame {
                        code: close_code::POLICY,
                        reason: "rotated previous agent token expired or revoked".into(),
                    }))) {
                        tracing::debug!(%node_id, error = ?err, "close ctrl skipped on token fencing");
                    }
                    break;
                }
            }
            _ = ping_interval.tick() => {
                let elapsed_us = session_epoch.elapsed().as_micros() as u64;
                if let Err(err) = ctrl_tx.try_send(WsControlItem::Ping(Bytes::from(elapsed_us.to_be_bytes().to_vec()))) {
                    tracing::debug!(node_id = %node_id, error = %err, "ws ping channel saturated");
                }
            }
            _ = watchdog_interval.tick() => {
                let silence = last_activity.elapsed();
                let next_status = evaluate_heartbeat_staleness(current_status, silence, timing);
                if next_status == NodeStatus::Offline {
                    tracing::warn!(node_id = %node_id, silence_ms = silence.as_millis(), "agent heartbeat timed out (>45s)");
                    if let Err(err) = ctrl_tx.try_send(WsControlItem::Close(None)) {
                        tracing::debug!(node_id = %node_id, error = %err, "close ctrl skipped on timeout");
                    }
                    break;
                } else if next_status == NodeStatus::Degraded && current_status != NodeStatus::Degraded {
                    current_status = NodeStatus::Degraded;
                    tracing::warn!(node_id = %node_id, silence_ms = silence.as_millis(), "agent heartbeat delayed (>30s -> degraded)");
                    session.update_telemetry(|t| t.status = NodeStatus::Degraded);
                    if let Err(err) = persist_degraded(&state, workspace_id, node_id).await {
                        tracing::warn!(node_id = %node_id, error = ?err, "failed to persist degraded node status");
                    }
                }
            }
            incoming = ws_read.next() => {
                match incoming {
                    Some(Ok(Message::Binary(raw))) => {
                        let was_degraded = current_status == NodeStatus::Degraded;
                        last_activity = Instant::now();
                        current_status = NodeStatus::Online;
                        if raw.len() > MAX_TUNNEL_FRAME_BYTES {
                            tracing::warn!(node_id = %node_id, len = raw.len(), "dropping oversize tunnel frame");
                            continue;
                        }
                        if let Err(err) = handle_agent_binary_frame(&state, &session, &raw, was_degraded).await {
                            tracing::warn!(node_id = %node_id, error = ?err, "malformed TunnelFrame from agent");
                        }
                    }
                    Some(Ok(Message::Pong(payload))) => {
                        last_activity = Instant::now();
                        current_status = NodeStatus::Online;
                        let rtt_ms = parse_ping_rtt_ms(session_epoch, &payload);
                        let now = Utc::now();
                        session.update_telemetry(|t| {
                            t.status = NodeStatus::Online;
                            t.last_heartbeat_at = Some(now);
                            if let Some(rtt) = rtt_ms {
                                t.rtt_ms = Some(rtt);
                            }
                        });
                        if let Err(err) = persist_online(&state, workspace_id, node_id, None).await {
                            tracing::warn!(node_id = %node_id, error = ?err, "failed to refresh heartbeat on pong");
                        }
                        state.tunnel_hub.sync_cluster_heartbeat(&session).await;
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        last_activity = Instant::now();
                        current_status = NodeStatus::Online;
                        if let Err(err) = ctrl_tx.try_send(WsControlItem::Pong(payload)) {
                            tracing::debug!(node_id = %node_id, error = %err, "ws pong queue full");
                        }
                    }
                    Some(Ok(Message::Text(_))) => {
                        last_activity = Instant::now();
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Err(err)) => {
                        tracing::debug!(node_id = %node_id, error = %err, "agent tunnel ws read error");
                        break;
                    }
                }
            }
        }
    }

    drop(ctrl_tx);
    match tokio::time::timeout(Duration::from_secs(2), &mut writer_handle).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            tracing::debug!(node_id = %node_id, error = %err, "tunnel ws writer join error");
        }
        Err(_) => {
            tracing::warn!(node_id = %node_id, "tunnel ws writer teardown timed out; aborting task");
            writer_handle.abort();
        }
    }

    session.fail_all_pending();
    if state
        .tunnel_hub
        .detach_cluster_route_and_should_mark_offline(&session)
        .await
        && !session.drain_close.load(Ordering::Acquire)
    {
        if let Err(err) = persist_offline(&state, workspace_id, node_id).await {
            tracing::warn!(node_id = %node_id, error = ?err, "failed to persist offline node status");
        }
        emit_system_event(
            &state,
            SystemEvent::NodeOffline {
                workspace_id,
                node_id,
            },
        );
    }
    guard.release_now();

    if await_peer_close
        && !state.shutdown.is_cancelled()
        && tokio::time::timeout(Duration::from_millis(150), async {
            while let Some(Ok(msg)) = ws_read.next().await {
                if matches!(msg, Message::Close(_)) {
                    break;
                }
            }
        })
        .await
        .is_err()
    {
        tracing::debug!(node_id = %node_id, "peer ws close handshake drain timed out");
    }
}

async fn handle_agent_binary_frame(
    state: &AppState,
    session: &Arc<ActiveSession>,
    raw: &[u8],
    was_degraded: bool,
) -> Result<(), AppError> {
    let frame = TunnelFrame::decode(raw)?;
    if was_degraded && frame.kind != FrameKind::Heartbeat {
        let now = Utc::now();
        session.update_telemetry(|t| {
            t.status = NodeStatus::Online;
            t.last_heartbeat_at = Some(now);
        });
        persist_online(state, session.workspace_id, session.node_id, None).await?;
    }
    match frame.kind {
        FrameKind::Heartbeat => {
            let hb = frame.decode_heartbeat()?;
            let approved =
                persist_online(state, session.workspace_id, session.node_id, hb.as_ref()).await?;
            let now = Utc::now();
            session.update_telemetry(|t| {
                t.status = NodeStatus::Online;
                t.last_heartbeat_at = Some(now);
                t.host_shell_approved = approved;
                if let Some(ref info) = hb {
                    t.dropped_logs_total = info.dropped_logs_total;
                    t.host_shell_reported = info.host_shell_enabled;
                    t.host_shell_enabled = info.host_shell_enabled && approved;
                    t.docker_available = info.docker_available;
                    t.swarm_active = info.swarm_active;
                    t.agent_version = Some(info.agent_version.clone());
                    t.os_arch = Some(info.os_arch.clone());
                    if info.health_summary.is_some() {
                        t.health_summary = info.health_summary.clone();
                    }
                } else {
                    t.host_shell_enabled = t.host_shell_reported && approved;
                }
            });
            state.tunnel_hub.sync_cluster_heartbeat(session).await;
        }
        FrameKind::RpcResponse => {
            let rpc = frame.decode_rpc_response_or_rpc_error()?;
            if !session.resolve_rpc(rpc.id, rpc.resp) {
                tracing::debug!(node_id = %session.node_id, rpc_id = %rpc.id, "late or unknown RPC response");
            }
        }
        FrameKind::StreamData => {
            session.push_stream_chunk(frame.stream_id, StreamChunk::Data(frame.payload));
        }
        FrameKind::StreamClose => {
            session.push_stream_chunk(frame.stream_id, StreamChunk::Closed);
        }
        FrameKind::MetricsBatch => {
            let batch = frame.decode_metrics_batch()?;
            state
                .telemetry_ingest
                .try_enqueue_batch(session.workspace_id, session.node_id, batch);
            state.tunnel_hub.publish_push_event(TunnelPushEvent {
                workspace_id: session.workspace_id,
                node_id: session.node_id,
                kind: frame.kind,
                payload: frame.payload,
            });
        }
        FrameKind::LogBatch => {
            state.tunnel_hub.publish_push_event(TunnelPushEvent {
                workspace_id: session.workspace_id,
                node_id: session.node_id,
                kind: frame.kind,
                payload: frame.payload,
            });
        }
        FrameKind::RpcRequest => {
            tracing::warn!(node_id = %session.node_id, "unexpected RpcRequest received from edge agent");
        }
        FrameKind::BackupProgress => match frame.decode_backup_progress() {
            Ok(progress) => {
                if let Err(err) = crate::backups::progress::handle_backup_progress_frame(
                    state,
                    session.workspace_id,
                    session.node_id,
                    progress,
                )
                .await
                {
                    tracing::warn!(
                        node_id = %session.node_id,
                        error = ?err,
                        "failed persisting BackupProgress frame"
                    );
                }
            }
            Err(err) => {
                tracing::warn!(
                    node_id = %session.node_id,
                    error = %err,
                    "invalid BackupProgress frame received from edge agent"
                );
            }
        },
        FrameKind::LogArchiveManifest => match frame.decode_log_archive_manifest() {
            Ok(manifest) => {
                if let Err(err) = crate::logs::archive::handle_log_archive_manifest_frame(
                    state,
                    session.workspace_id,
                    session.node_id,
                    manifest,
                )
                .await
                {
                    tracing::warn!(
                        node_id = %session.node_id,
                        error = ?err,
                        "failed persisting LogArchiveManifest frame"
                    );
                }
            }
            Err(err) => {
                tracing::warn!(
                    node_id = %session.node_id,
                    error = %err,
                    "invalid LogArchiveManifest frame received from edge agent"
                );
            }
        },
    }
    Ok(())
}
