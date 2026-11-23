//! WebSocket tunnel upgrade handler (`GET /api/v1/agents/tunnel`) and node lifecycle state machine.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::State;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::http::{HeaderMap, header};
use axum::response::Response;
use chrono::Utc;
use common::{
    ErrorCode, FrameKind, MAX_TUNNEL_FRAME_BYTES, NodeId, TunnelFrame, TunnelHeartbeat, WorkspaceId,
};
use futures_util::{SinkExt, StreamExt};
use sqlx::PgPool;
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::error::AppError;
use crate::inventory::NodeStatus;
use crate::inventory::node_state::{
    InMemoryNodeStore, StreamChunk, TunnelPushEvent, evaluate_heartbeat_staleness,
};
use crate::inventory::tokens::authenticate_agent_token;
use crate::inventory::tunnel_stream::{ActiveSession, ReservedSession};
use crate::{AppState, SystemEvent, db::begin_workspace_tx};

enum WsControlItem {
    Ping(Bytes),
    Pong(Bytes),
    Close,
}

fn extract_agent_bearer(headers: &HeaderMap) -> Result<&str, AppError> {
    let raw = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .ok_or_else(|| AppError::new(ErrorCode::Unauthorized, "missing Authorization header"))?;
    let (scheme, token) = raw.split_once(' ').ok_or_else(|| {
        AppError::new(
            ErrorCode::Unauthorized,
            "invalid Authorization header format",
        )
    })?;
    if !scheme.eq_ignore_ascii_case("Bearer") || token.trim().is_empty() {
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "Authorization header must use Bearer scheme",
        ));
    }
    Ok(token.trim())
}

/// `GET /api/v1/agents/tunnel` — Constant-time node auth, `409 TUNNEL_ALREADY_ACTIVE` guard, and WS multiplexer.
#[tracing::instrument(skip(state, headers, ws))]
pub async fn agent_tunnel_ws(
    State(state): State<AppState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response, AppError> {
    let token = extract_agent_bearer(&headers)?;
    let auth_node =
        authenticate_agent_token(&state.pool, state.tunnel_hub.in_memory_store(), token).await?;

    let reserved = state
        .tunnel_hub
        .reserve_session(auth_node, state.shutdown.child_token())?;

    Ok(ws
        .max_message_size(MAX_TUNNEL_FRAME_BYTES)
        .max_frame_size(MAX_TUNNEL_FRAME_BYTES)
        .on_upgrade(move |socket| run_tunnel_session(socket, state, reserved)))
}

async fn run_tunnel_session(socket: WebSocket, state: AppState, reserved: ReservedSession) {
    let ReservedSession {
        session,
        mut outbound_rx,
        guard,
    } = reserved;
    let node_id = session.node_id;
    let workspace_id = session.workspace_id;
    let in_memory = state.tunnel_hub.in_memory_store();

    if let Err(err) = mark_node_online(&state.pool, in_memory, workspace_id, node_id, None).await {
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
                    Some(WsControlItem::Close) | None => {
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
    let mut ping_interval = tokio::time::interval(timing.ping_interval);
    ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut watchdog_interval = tokio::time::interval(check_every);
    watchdog_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let session_epoch = Instant::now();
    let mut last_activity = session_epoch;
    let mut current_status = NodeStatus::Online;

    loop {
        tokio::select! {
            biased;
            () = session.close_notify.cancelled() => {
                if let Err(err) = ctrl_tx.try_send(WsControlItem::Close) {
                    tracing::debug!(node_id = %node_id, error = %err, "close ctrl skipped");
                }
                break;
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
                    if let Err(err) = ctrl_tx.try_send(WsControlItem::Close) {
                        tracing::debug!(node_id = %node_id, error = %err, "close ctrl skipped on timeout");
                    }
                    break;
                } else if next_status == NodeStatus::Degraded && current_status != NodeStatus::Degraded {
                    current_status = NodeStatus::Degraded;
                    tracing::warn!(node_id = %node_id, silence_ms = silence.as_millis(), "agent heartbeat delayed (>30s -> degraded)");
                    session.update_telemetry(|t| t.status = NodeStatus::Degraded);
                    if let Err(err) = mark_node_degraded(&state.pool, in_memory, workspace_id, node_id).await {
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
                        if let Err(err) = mark_node_online(&state.pool, in_memory, workspace_id, node_id, None).await {
                            tracing::warn!(node_id = %node_id, error = ?err, "failed to refresh heartbeat on pong");
                        }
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
    if let Err(err) = mark_node_offline(&state.pool, in_memory, workspace_id, node_id).await {
        tracing::warn!(node_id = %node_id, error = ?err, "failed to persist offline node status");
    }
    emit_system_event(
        &state,
        SystemEvent::NodeOffline {
            workspace_id,
            node_id,
        },
    );
    guard.release_now();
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
        mark_node_online(
            &state.pool,
            state.tunnel_hub.in_memory_store(),
            session.workspace_id,
            session.node_id,
            None,
        )
        .await?;
    }
    match frame.kind {
        FrameKind::Heartbeat => {
            let hb = frame.decode_heartbeat()?;
            let now = Utc::now();
            session.update_telemetry(|t| {
                t.status = NodeStatus::Online;
                t.last_heartbeat_at = Some(now);
                if let Some(ref info) = hb {
                    t.dropped_logs_total = info.dropped_logs_total;
                    t.host_shell_enabled = info.host_shell_enabled;
                    t.docker_available = info.docker_available;
                    t.swarm_active = info.swarm_active;
                    t.agent_version = Some(info.agent_version.clone());
                    t.os_arch = Some(info.os_arch.clone());
                }
            });
            mark_node_online(
                &state.pool,
                state.tunnel_hub.in_memory_store(),
                session.workspace_id,
                session.node_id,
                hb.as_ref(),
            )
            .await?;
        }
        FrameKind::RpcResponse => {
            let rpc = frame.decode_rpc_response()?;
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
    }
    Ok(())
}

fn parse_ping_rtt_ms(epoch: Instant, payload: &[u8]) -> Option<u32> {
    let bytes: [u8; 8] = payload.try_into().ok()?;
    let sent_us = u64::from_be_bytes(bytes);
    let now_us = epoch.elapsed().as_micros() as u64;
    let rtt_ms = now_us.saturating_sub(sent_us) / 1000;
    Some(u32::try_from(rtt_ms).unwrap_or(u32::MAX))
}

fn emit_system_event(state: &AppState, event: SystemEvent) {
    if state.event_tx.receiver_count() > 0
        && let Err(err) = state.event_tx.send(event)
    {
        tracing::trace!(error = %err, "system event broadcast skipped");
    }
}

/// Marks a node `'online'` with refreshed `last_heartbeat_at = now()` and `checked_at = now()`.
pub async fn mark_node_online(
    pool: &PgPool,
    in_memory: Option<&InMemoryNodeStore>,
    workspace_id: WorkspaceId,
    node_id: NodeId,
    hb: Option<&TunnelHeartbeat>,
) -> Result<(), AppError> {
    if let Some(store) = in_memory {
        store.mark_online(node_id, hb);
        return Ok(());
    }

    let host_shell = hb.map(|h| h.host_shell_enabled);
    let agent_ver = hb.map(|h| h.agent_version.as_str());
    let os_arch = hb.map(|h| h.os_arch.as_str());
    let meta = hb.and_then(|h| {
        if h.docker_available.is_some() || h.swarm_active.is_some() {
            Some(serde_json::json!({
                "docker_available": h.docker_available,
                "swarm_active": h.swarm_active,
            }))
        } else {
            None
        }
    });

    let mut tx = begin_workspace_tx(pool, workspace_id).await?;
    sqlx::query(
        "UPDATE nodes \
         SET status = 'online', \
             last_heartbeat_at = now(), \
             checked_at = now(), \
             host_shell_enabled = COALESCE($2, host_shell_enabled), \
             agent_version = COALESCE($3, agent_version), \
             os_arch = COALESCE($4, os_arch), \
             metadata = CASE WHEN $5::jsonb IS NULL THEN metadata ELSE metadata || $5::jsonb END, \
             updated_at = now() \
         WHERE id = $1",
    )
    .bind(node_id.as_uuid())
    .bind(host_shell)
    .bind(agent_ver)
    .bind(os_arch)
    .bind(meta.map(sqlx::types::Json))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Transitions a node to `'degraded'` and stamps `checked_at = now()`, preserving `last_heartbeat_at`.
pub async fn mark_node_degraded(
    pool: &PgPool,
    in_memory: Option<&InMemoryNodeStore>,
    workspace_id: WorkspaceId,
    node_id: NodeId,
) -> Result<(), AppError> {
    if let Some(store) = in_memory {
        store.mark_degraded(node_id);
        return Ok(());
    }

    let mut tx = begin_workspace_tx(pool, workspace_id).await?;
    sqlx::query(
        "UPDATE nodes \
         SET status = 'degraded', checked_at = now(), updated_at = now() \
         WHERE id = $1",
    )
    .bind(node_id.as_uuid())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Transitions a node to `'offline'` and stamps `checked_at = now()`, preserving `last_heartbeat_at`.
pub async fn mark_node_offline(
    pool: &PgPool,
    in_memory: Option<&InMemoryNodeStore>,
    workspace_id: WorkspaceId,
    node_id: NodeId,
) -> Result<(), AppError> {
    if let Some(store) = in_memory {
        store.mark_offline(node_id);
        return Ok(());
    }

    let mut tx = begin_workspace_tx(pool, workspace_id).await?;
    sqlx::query(
        "UPDATE nodes \
         SET status = 'offline', checked_at = now(), updated_at = now() \
         WHERE id = $1",
    )
    .bind(node_id.as_uuid())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}
