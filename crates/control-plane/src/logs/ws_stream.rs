//! `GET /api/v1/logs/stream` WebSocket (`WsScope::Logs` single-use ticket + `100 ms` / `<= 200`-line batches).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::extract::rejection::QueryRejection;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
use common::{AgentCommand, ErrorCode, LogBatchItem, LogStreamChunk, NodeId, WorkspaceId};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::AppState;
#[cfg(any(test, feature = "test-support"))]
use crate::auth::consume_ws_ticket;
use crate::auth::rbac::parse_optional_workspace_header;
use crate::auth::{WorkspaceRole, WsScope};
use crate::error::AppError;
use crate::http::ws_keepalive::{WsKeepalive, WsKeepaliveAction};
use crate::inventory::{AgentStreamHandle, StreamChunk};
#[cfg(any(test, feature = "test-support"))]
use crate::terminal_relay::OptionalWorkspaceContext;
use crate::terminal_relay::{
    WS_SUBPROTOCOL_V1, authenticate_ws_ticket_and_role_pg, extract_ws_protocol_ticket,
};
use crate::workloads::rbac_scope::check_docker_node_scope;

const SUBSCRIBER_CHANNEL_CAPACITY: usize = 256;
const WS_BATCH_INTERVAL: Duration = Duration::from_millis(100);
const WS_BATCH_MAX_LINES: usize = 200;
const WS_MAX_MESSAGE_BYTES: usize = 128 * 1024;
const WS_MAX_FRAME_BYTES: usize = 64 * 1024;
const WS_SEND_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_TAIL_LINES: u16 = 50;
const MAX_TAIL_LINES: u16 = 1000;

#[derive(Debug, Deserialize)]
pub struct LogsStreamParams {
    #[serde(default)]
    pub ticket: Option<String>,
    #[serde(default)]
    pub workspace_id: Option<String>,
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default, alias = "q")]
    pub filter: Option<String>,
    #[serde(default)]
    pub tail_lines: Option<u16>,
    #[serde(default, alias = "jwt")]
    pub token: Option<String>,
}

#[derive(Serialize)]
struct WsLogBatchFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    seq: u64,
    dropped: u64,
    items: &'a [LogBatchItem],
}

fn resolve_ws_workspace(
    headers: &HeaderMap,
    query_ws: Option<&str>,
) -> Result<WorkspaceId, AppError> {
    let hdr_ws = parse_optional_workspace_header(headers)?;
    let query_parsed = query_ws
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|raw| {
            raw.parse::<WorkspaceId>().map_err(|_| {
                AppError::new(ErrorCode::InvalidInput, "workspace_id must be a valid UUID")
            })
        })
        .transpose()?;

    match (hdr_ws, query_parsed) {
        (Some(h), Some(q)) if h != q => Err(AppError::new(
            ErrorCode::InvalidInput,
            "workspace_id query param conflicts with X-Workspace-Id header",
        )),
        (Some(h), _) => Ok(h),
        (None, Some(q)) => Ok(q),
        (None, None) => Err(AppError::new(
            ErrorCode::InvalidInput,
            "missing X-Workspace-Id header or workspace_id query parameter",
        )),
    }
}

/// `GET /api/v1/logs/stream` — Single-use `WsScope::Logs` ticket auth and `100 ms` / `<= 200`-line WS micro-batching.
pub async fn logs_stream_ws(
    State(state): State<AppState>,
    headers: HeaderMap,
    #[cfg(any(test, feature = "test-support"))]
    OptionalWorkspaceContext(ext_ws): OptionalWorkspaceContext,
    query_res: Result<Query<LogsStreamParams>, QueryRejection>,
    ws: WebSocketUpgrade,
) -> Result<Response, AppError> {
    let Query(params) = query_res
        .map_err(|_| AppError::new(ErrorCode::InvalidInput, "invalid log stream params"))?;

    if params.token.is_some() {
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "JWT tokens are not accepted on WebSocket URLs; use a single-use ws-ticket",
        ));
    }

    let ticket = extract_ws_protocol_ticket(&headers, params.ticket.as_deref())?;

    let workspace_id = resolve_ws_workspace(&headers, params.workspace_id.as_deref())?;
    #[cfg(any(test, feature = "test-support"))]
    let (auth_user, role, ticket_target) = if state.tunnel_hub.in_memory_store().is_some() {
        let (auth_user, _step_up, target_id) =
            consume_ws_ticket(&state, ticket, WsScope::Logs, workspace_id).await?;
        let role = ext_ws
            .filter(|ctx| ctx.workspace_id == workspace_id)
            .map_or(WorkspaceRole::Viewer, |ctx| ctx.role);
        (auth_user, role, target_id)
    } else {
        let (auth_user, role, _step_up, target_id) =
            authenticate_ws_ticket_and_role_pg(&state, Some(ticket), WsScope::Logs, workspace_id)
                .await?;
        (auth_user, role, target_id)
    };
    #[cfg(not(any(test, feature = "test-support")))]
    let (auth_user, role, ticket_target) = {
        let (auth_user, role, _step_up, target_id) =
            authenticate_ws_ticket_and_role_pg(&state, Some(ticket), WsScope::Logs, workspace_id)
                .await?;
        (auth_user, role, target_id)
    };
    if !role.satisfies(WorkspaceRole::Viewer) {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "viewer workspace role is required for log streaming",
        ));
    }

    let node_raw = params
        .node_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::new(ErrorCode::InvalidInput, "node_id is required"))?;
    let node_id: NodeId = node_raw.parse()?;
    if let Some(ref bound_target) = ticket_target
        && bound_target.trim() != node_id.to_string()
    {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "WebSocket logs ticket is bound to a different node",
        ));
    }
    check_docker_node_scope(&state, workspace_id, &auth_user, node_id).await?;

    let tail_lines = params.tail_lines.unwrap_or(DEFAULT_TAIL_LINES);
    if tail_lines > MAX_TAIL_LINES {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "tail_lines must be <= 1000",
        ));
    }

    let cmd = AgentCommand::StreamLogs {
        source: params
            .source
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        filter: params
            .filter
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        tail_lines,
    };
    let stream_handle = state
        .tunnel_hub
        .open_stream_in_workspace(workspace_id, node_id, cmd)
        .await?;

    let session_id = auth_user.ws_session_id();
    let shutdown = state.shutdown.child_token();
    let (_stream_id, ws_guard) = state.active_ws.register_with_session(
        workspace_id,
        auth_user.user_id,
        session_id,
        shutdown.clone(),
    );
    Ok(ws
        .max_message_size(WS_MAX_MESSAGE_BYTES)
        .max_frame_size(WS_MAX_FRAME_BYTES)
        .protocols([WS_SUBPROTOCOL_V1])
        .on_upgrade(move |socket| async move {
            let _guard = ws_guard;
            let fencing = crate::ws_registry::WsFencingTarget {
                pool: state.pool.clone(),
                workspace_id,
                user_id: auth_user.user_id,
                session_id,
                host_pty_node_id: None,
            };
            run_logs_ws(socket, stream_handle, shutdown, Some(fencing)).await;
        }))
}

async fn run_logs_ws(
    socket: WebSocket,
    mut stream_handle: AgentStreamHandle,
    shutdown: CancellationToken,
    fencing: Option<crate::ws_registry::WsFencingTarget>,
) {
    let (mut ws_write, mut ws_read) = socket.split();
    let (sub_tx, mut sub_rx) = mpsc::channel::<LogBatchItem>(SUBSCRIBER_CHANNEL_CAPACITY);
    let dropped_counter = Arc::new(AtomicU64::new(0));
    let pump_cancel = shutdown.child_token();

    let pump_drop = Arc::clone(&dropped_counter);
    let pump_tok = pump_cancel.clone();
    let mut pump_handle = tokio::spawn(async move {
        loop {
            let chunk = tokio::select! {
                biased;
                () = pump_tok.cancelled() => break,
                next = stream_handle.recv() => match next {
                    Some(c) => c,
                    None => break,
                }
            };
            match chunk {
                StreamChunk::Closed => break,
                StreamChunk::Data(bytes) => {
                    if !push_chunk_to_subscriber(&bytes, &sub_tx, &pump_drop) {
                        if let Err(err) = stream_handle.close().await {
                            tracing::trace!(error = ?err, "agent stream close skipped");
                        }
                        return;
                    }
                }
            }
        }
        if let Err(err) = stream_handle.close().await {
            tracing::trace!(error = ?err, "agent stream close skipped on exit");
        }
    });

    let mut batch: Vec<LogBatchItem> = Vec::with_capacity(WS_BATCH_MAX_LINES);
    let mut seq: u64 = 0;
    let mut flush_tick = tokio::time::interval(WS_BATCH_INTERVAL);
    flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut fencing_tick = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_secs(15),
        Duration::from_secs(15),
    );
    fencing_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut keepalive = WsKeepalive::new();

    loop {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            _ = fencing_tick.tick(), if fencing.is_some() => {
                if let Some(ref target) = fencing {
                    match crate::ws_registry::check_ws_session_active(target).await {
                        Ok(true) => {}
                        Ok(false) => {
                            tracing::info!(
                                workspace_id = %target.workspace_id,
                                user_id = %target.user_id,
                                "terminating logs WS: PG16 session or membership revoked"
                            );
                            break;
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "transient DB error checking logs WS fencing");
                        }
                    }
                }
            }
            action = keepalive.next_action() => {
                match action {
                    WsKeepaliveAction::TimedOut => {
                        tracing::debug!("logs WS pong timeout exceeded; dropping dead socket");
                        break;
                    }
                    WsKeepaliveAction::SendPing => {
                        if !matches!(
                            tokio::time::timeout(
                                WS_SEND_TIMEOUT,
                                ws_write.send(WsKeepalive::ping_message()),
                            )
                            .await,
                            Ok(Ok(()))
                        ) {
                            break;
                        }
                    }
                }
            }
            incoming = ws_read.next() => {
                match incoming {
                    Some(Ok(Message::Ping(p))) => {
                        if !matches!(
                            tokio::time::timeout(WS_SEND_TIMEOUT, ws_write.send(Message::Pong(p)))
                                .await,
                            Ok(Ok(()))
                        ) {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {
                        keepalive.record_pong();
                    }
                    Some(Ok(Message::Text(_))) | Some(Ok(Message::Binary(_))) => {}
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                }
            }
            maybe_item = sub_rx.recv() => {
                let Some(item) = maybe_item else {
                    if !batch.is_empty() || dropped_counter.load(Ordering::Relaxed) > 0 {
                        let sent = flush_ws_batch(&mut ws_write, &mut seq, &dropped_counter, &mut batch).await;
                        if !sent {
                            tracing::trace!("final ws log_batch skipped on disconnect");
                        }
                    }
                    break;
                };
                batch.push(item);
                while batch.len() < WS_BATCH_MAX_LINES {
                    match sub_rx.try_recv() {
                        Ok(next_item) => batch.push(next_item),
                        Err(_) => break,
                    }
                }
                if batch.len() >= WS_BATCH_MAX_LINES {
                    if !flush_ws_batch(&mut ws_write, &mut seq, &dropped_counter, &mut batch).await {
                        break;
                    }
                    flush_tick.reset();
                }
            }
            _ = flush_tick.tick() => {
                if (!batch.is_empty() || dropped_counter.load(Ordering::Relaxed) > 0)
                    && !flush_ws_batch(&mut ws_write, &mut seq, &dropped_counter, &mut batch).await
                {
                    break;
                }
            }
        }
    }

    pump_cancel.cancel();
    drop(sub_rx);
    if let Ok(Err(err)) =
        tokio::time::timeout(Duration::from_secs(1), ws_write.send(Message::Close(None))).await
    {
        tracing::trace!(error = %err, "browser logs ws close send skipped");
    }
    match tokio::time::timeout(Duration::from_secs(1), &mut pump_handle).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => tracing::debug!(error = %err, "logs ws pump task join error"),
        Err(_) => pump_handle.abort(),
    }
}

async fn flush_ws_batch<S>(
    ws_write: &mut S,
    seq: &mut u64,
    dropped_counter: &AtomicU64,
    batch: &mut Vec<LogBatchItem>,
) -> bool
where
    S: futures_util::Sink<Message> + Unpin,
{
    *seq = seq.saturating_add(1);
    let dropped = dropped_counter.swap(0, Ordering::AcqRel);
    let frame = WsLogBatchFrame {
        kind: "log_batch",
        seq: *seq,
        dropped,
        items: batch.as_slice(),
    };
    let serialized = serde_json::to_string(&frame);
    batch.clear();
    let Ok(json) = serialized else {
        tracing::error!("failed to serialize WsLogBatchFrame");
        return false;
    };
    matches!(
        tokio::time::timeout(WS_SEND_TIMEOUT, ws_write.send(Message::Text(json.into()))).await,
        Ok(Ok(()))
    )
}

fn push_chunk_to_subscriber(
    bytes: &[u8],
    sub_tx: &mpsc::Sender<LogBatchItem>,
    dropped_counter: &AtomicU64,
) -> bool {
    let parsed = match serde_json::from_slice::<LogStreamChunk>(bytes) {
        Ok(c) => c,
        Err(err) => {
            tracing::warn!(error = %err, "ignoring malformed LogStreamChunk");
            return true;
        }
    };
    if parsed.dropped > 0 {
        dropped_counter.fetch_add(parsed.dropped, Ordering::Relaxed);
    }
    for item in parsed.items {
        match sub_tx.try_send(item) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                dropped_counter.fetch_add(1, Ordering::Relaxed);
            }
            Err(mpsc::error::TrySendError::Closed(_)) => return false,
        }
    }
    true
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use chrono::Utc;
    use common::LogLevel;

    #[test]
    fn subscriber_channel_256_try_send_increments_dropped_without_blocking() {
        let (sub_tx, mut sub_rx) = mpsc::channel::<LogBatchItem>(SUBSCRIBER_CHANNEL_CAPACITY);
        let dropped = AtomicU64::new(0);
        let items: Vec<LogBatchItem> = (0..310)
            .map(|i| LogBatchItem {
                ts: Utc::now(),
                node: "edge-01".into(),
                source: "docker:api".into(),
                level: LogLevel::Info,
                line: format!("line-{i}"),
            })
            .collect();
        let bytes = serde_json::to_vec(&LogStreamChunk { items, dropped: 5 }).unwrap();

        assert!(push_chunk_to_subscriber(&bytes, &sub_tx, &dropped));
        assert_eq!(dropped.load(Ordering::Relaxed), 5 + (310 - 256));

        let mut received = 0usize;
        while sub_rx.try_recv().is_ok() {
            received += 1;
        }
        assert_eq!(received, 256);
    }
}
