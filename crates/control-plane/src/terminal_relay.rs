//! Shared WebSocket <-> `AgentStreamHandle` terminal relay and WS ticket auth helpers.

#[cfg(any(test, feature = "test-support"))]
use std::convert::Infallible;
use std::time::{Duration, Instant};

#[cfg(any(test, feature = "test-support"))]
use axum::extract::FromRequestParts;
use axum::extract::ws::{Message, WebSocket};
#[cfg(any(test, feature = "test-support"))]
use axum::http::request::Parts;
use axum::http::{HeaderMap, header};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::{
    ErrorCode, InStreamRedactor, MAX_TERMINAL_STDIN_B64_LEN, TerminalStreamFrame, WorkspaceId,
};
use futures_util::StreamExt;
use tokio_util::sync::CancellationToken;

pub const WS_SUBPROTOCOL_V1: &str = "k8sagents-v1";
pub const WS_TICKET_PROTO_PREFIX: &str = "k8sagents-ticket.";

/// Extracts single-use ticket strictly from `Sec-WebSocket-Protocol: k8sagents-ticket.<token>` and rejects `?ticket=`.
pub fn extract_ws_protocol_ticket<'a>(
    headers: &'a HeaderMap,
    query_ticket: Option<&str>,
) -> Result<&'a str, AppError> {
    if query_ticket.is_some() {
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "query parameter 'ticket' is forbidden; send 'k8sagents-ticket.<token>' via Sec-WebSocket-Protocol",
        ));
    }
    for hdr in headers.get_all(header::SEC_WEBSOCKET_PROTOCOL) {
        let Ok(raw) = hdr.to_str() else {
            continue;
        };
        for item in raw.split(',') {
            let trimmed = item.trim();
            if let Some(tok) = trimmed.strip_prefix(WS_TICKET_PROTO_PREFIX) {
                let tok = tok.trim();
                if !tok.is_empty() {
                    return Ok(tok);
                }
            }
        }
    }
    Err(AppError::new(
        ErrorCode::Unauthorized,
        "missing Sec-WebSocket-Protocol 'k8sagents-ticket.<token>'",
    ))
}

/// Optional [`WorkspaceContext`] extractor for WebSocket endpoints that also work in PG-less test harnesses.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug)]
pub struct OptionalWorkspaceContext(pub Option<WorkspaceContext>);

#[cfg(any(test, feature = "test-support"))]
impl<S: Send + Sync> FromRequestParts<S> for OptionalWorkspaceContext {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(Self(parts.extensions.get::<WorkspaceContext>().copied()))
    }
}

use crate::AppState;
#[cfg(any(test, feature = "test-support"))]
use crate::auth::WorkspaceContext;
use crate::auth::rbac::parse_workspace_header;
use crate::auth::{AuthUser, WorkspaceRole, WsScope, consume_ws_ticket};
use crate::error::AppError;
use crate::http::ws_keepalive::{
    WS_PING_INTERVAL, WS_PING_SEND_TIMEOUT, WS_PONG_TIMEOUT, WsKeepalive, WsKeepaliveAction,
};
use crate::inventory::pty_recording::PtyRecorder;
use crate::inventory::{AgentStreamHandle, StreamChunk};

#[derive(Debug, Clone, Copy)]
pub enum RelayTimeoutMode {
    HardCap(Duration),
    IdleTimeout(Duration),
    IdleAndHardCap { idle: Duration, hard_cap: Duration },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayOutcome {
    pub duration_secs: u64,
    pub exit_code: i32,
}

/// Resolves workspace ID strictly from `?workspace_id=` or the `X-Workspace-Id` header.
pub fn resolve_ws_workspace_id_strict(
    query_ws: Option<WorkspaceId>,
    headers: &HeaderMap,
) -> Result<WorkspaceId, AppError> {
    if let Some(ws) = query_ws {
        return Ok(ws);
    }
    if headers.contains_key(crate::auth::rbac::X_WORKSPACE_ID_HEADER) {
        return parse_workspace_header(headers);
    }
    Err(AppError::new(
        ErrorCode::InvalidInput,
        "missing workspace_id query parameter or X-Workspace-Id header",
    ))
}

/// Resolves workspace ID from `?workspace_id=`, `X-Workspace-Id` header, or injected test extension.
#[cfg(any(test, feature = "test-support"))]
pub fn resolve_ws_workspace_id(
    query_ws: Option<WorkspaceId>,
    headers: &HeaderMap,
    ext_ws: Option<WorkspaceContext>,
) -> Result<WorkspaceId, AppError> {
    if query_ws.is_some() || headers.contains_key(crate::auth::rbac::X_WORKSPACE_ID_HEADER) {
        return resolve_ws_workspace_id_strict(query_ws, headers);
    }
    if let Some(ctx) = ext_ws {
        return Ok(ctx.workspace_id);
    }
    resolve_ws_workspace_id_strict(query_ws, headers)
}

/// Verifies a consumed WebSocket ticket `target_id` matches one of the allowed exact endpoint targets.
pub fn verify_ws_ticket_target(
    ticket_target: Option<&str>,
    allowed_targets: &[&str],
) -> Result<(), AppError> {
    let Some(actual) = ticket_target.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "WebSocket ticket is missing target_id binding",
        ));
    };
    if allowed_targets
        .iter()
        .any(|allowed| actual == allowed.trim())
    {
        Ok(())
    } else {
        Err(AppError::new(
            ErrorCode::Forbidden,
            "WebSocket ticket is bound to a different target",
        ))
    }
}

/// Consumes a single-use scoped WS ticket and verifies PostgreSQL workspace membership and user status.
pub async fn authenticate_ws_ticket_and_role_pg(
    state: &AppState,
    ticket: Option<&str>,
    scope: WsScope,
    workspace_id: WorkspaceId,
) -> Result<(AuthUser, WorkspaceRole, bool, Option<String>), AppError> {
    let raw_ticket = ticket
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::new(ErrorCode::Unauthorized, "missing WebSocket ticket"))?;

    let (auth_user, step_up_verified, target_id) =
        consume_ws_ticket(state, raw_ticket, scope, workspace_id).await?;

    let role = resolve_member_role_pg(state, &auth_user, workspace_id).await?;
    Ok((auth_user, role, step_up_verified, target_id))
}

/// Consumes a single-use scoped WS ticket and resolves the caller's `WorkspaceRole`.
#[cfg(any(test, feature = "test-support"))]
pub async fn authenticate_ws_ticket_and_role(
    state: &AppState,
    ticket: Option<&str>,
    scope: WsScope,
    workspace_id: WorkspaceId,
    ext_ws: Option<WorkspaceContext>,
) -> Result<(AuthUser, WorkspaceRole, bool, Option<String>), AppError> {
    let raw_ticket = ticket
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::new(ErrorCode::Unauthorized, "missing WebSocket ticket"))?;

    let (auth_user, step_up_verified, target_id) =
        consume_ws_ticket(state, raw_ticket, scope, workspace_id).await?;

    let role = resolve_member_role(state, &auth_user, workspace_id, ext_ws).await?;
    Ok((auth_user, role, step_up_verified, target_id))
}

#[cfg(any(test, feature = "test-support"))]
async fn resolve_member_role(
    state: &AppState,
    auth_user: &AuthUser,
    workspace_id: WorkspaceId,
    ext_ws: Option<WorkspaceContext>,
) -> Result<WorkspaceRole, AppError> {
    if let Some(ctx) = ext_ws
        && ctx.workspace_id == workspace_id
    {
        return Ok(ctx.role);
    }

    if state.tunnel_hub.in_memory_store().is_some() {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "workspace access denied",
        ));
    }

    resolve_member_role_pg(state, auth_user, workspace_id).await
}

async fn resolve_member_role_pg(
    state: &AppState,
    auth_user: &AuthUser,
    workspace_id: WorkspaceId,
) -> Result<WorkspaceRole, AppError> {
    let member_role: Option<String> = sqlx::query_scalar(
        "SELECT wm.role \
         FROM workspace_members wm \
         JOIN users u ON u.id = wm.user_id \
         WHERE wm.workspace_id = $1 AND wm.user_id = $2 AND u.is_active = true",
    )
    .bind(workspace_id.as_uuid())
    .bind(auth_user.user_id.as_uuid())
    .fetch_optional(&state.pool)
    .await?;

    match member_role {
        Some(raw) => Ok(WorkspaceRole::from_db_str(&raw)?),
        None if auth_user.is_superadmin => {
            let active_superadmin_ws: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM users WHERE id = $1 AND is_active = true AND is_superadmin = true) \
                 AND EXISTS(SELECT 1 FROM workspaces WHERE id = $2)",
            )
            .bind(auth_user.user_id.as_uuid())
            .bind(workspace_id.as_uuid())
            .fetch_one(&state.pool)
            .await?;
            if !active_superadmin_ws {
                return Err(AppError::new(
                    ErrorCode::Forbidden,
                    "workspace access denied",
                ));
            }
            Ok(WorkspaceRole::Admin)
        }
        None => Err(AppError::new(
            ErrorCode::Forbidden,
            "user is not a member of the requested workspace",
        )),
    }
}

/// Bridges a browser WebSocket and an [`AgentStreamHandle`] under a strict hard or idle timeout.
pub async fn relay_ws_to_agent_stream(
    ws: WebSocket,
    stream: AgentStreamHandle,
    mode: RelayTimeoutMode,
    shutdown: CancellationToken,
) -> RelayOutcome {
    relay_ws_to_agent_stream_inner(
        ws,
        stream,
        mode,
        shutdown,
        WS_PING_INTERVAL,
        WS_PONG_TIMEOUT,
        None,
        None,
    )
    .await
}

/// Bridges a browser WS and [`AgentStreamHandle`], teeing redacted output into an optional `PtyRecorder`.
pub async fn relay_ws_to_agent_stream_recorded(
    ws: WebSocket,
    stream: AgentStreamHandle,
    mode: RelayTimeoutMode,
    shutdown: CancellationToken,
    recorder: Option<&mut PtyRecorder>,
) -> RelayOutcome {
    relay_ws_to_agent_stream_inner(
        ws,
        stream,
        mode,
        shutdown,
        WS_PING_INTERVAL,
        WS_PONG_TIMEOUT,
        recorder,
        None,
    )
    .await
}

/// Bridges a browser WS and [`AgentStreamHandle`] with recording and periodic 15s PG16 session fencing.
pub(crate) async fn relay_ws_to_agent_stream_recorded_fenced(
    ws: WebSocket,
    stream: AgentStreamHandle,
    mode: RelayTimeoutMode,
    shutdown: CancellationToken,
    recorder: Option<&mut PtyRecorder>,
    fencing: crate::ws_registry::WsFencingTarget,
) -> RelayOutcome {
    relay_ws_to_agent_stream_inner(
        ws,
        stream,
        mode,
        shutdown,
        WS_PING_INTERVAL,
        WS_PONG_TIMEOUT,
        recorder,
        Some(fencing),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn relay_ws_to_agent_stream_inner(
    mut ws: WebSocket,
    mut stream: AgentStreamHandle,
    mode: RelayTimeoutMode,
    shutdown: CancellationToken,
    ping_interval: Duration,
    pong_timeout: Duration,
    mut recorder: Option<&mut PtyRecorder>,
    fencing: Option<crate::ws_registry::WsFencingTarget>,
) -> RelayOutcome {
    let started = Instant::now();
    let mut exit_code = 0_i32;
    let mut redactor_out = InStreamRedactor::new();
    let mut redactor_err = InStreamRedactor::new();
    let far_future = Duration::from_secs(365 * 86_400);
    let (idle_opt, hard_opt) = match mode {
        RelayTimeoutMode::HardCap(d) => (None, Some(d)),
        RelayTimeoutMode::IdleTimeout(d) => (Some(d), None),
        RelayTimeoutMode::IdleAndHardCap { idle, hard_cap } => (Some(idle), Some(hard_cap)),
    };
    let idle_timer = tokio::time::sleep(idle_opt.unwrap_or(far_future));
    let hard_timer = tokio::time::sleep(hard_opt.unwrap_or(far_future));
    tokio::pin!(idle_timer);
    tokio::pin!(hard_timer);
    let mut keepalive = WsKeepalive::with_durations(ping_interval, pong_timeout);
    let mut fencing_tick = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_secs(15),
        Duration::from_secs(15),
    );
    fencing_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            () = &mut hard_timer => break,
            () = &mut idle_timer => break,
            _ = fencing_tick.tick(), if fencing.is_some() => {
                if let Some(ref target) = fencing {
                    match crate::ws_registry::check_ws_session_active(target).await {
                        Ok(true) => {}
                        Ok(false) => {
                            tracing::info!(
                                workspace_id = %target.workspace_id,
                                user_id = %target.user_id,
                                "terminating terminal/exec WS: PG16 session, membership, or shell approval revoked"
                            );
                            break;
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "transient DB error checking terminal WS fencing");
                        }
                    }
                }
            }
            action = keepalive.next_action() => {
                match action {
                    WsKeepaliveAction::TimedOut => {
                        tracing::debug!("terminal/exec WS pong timeout exceeded; dropping dead socket");
                        break;
                    }
                    WsKeepaliveAction::SendPing => {
                        if !matches!(
                            tokio::time::timeout(WS_PING_SEND_TIMEOUT, ws.send(WsKeepalive::ping_message())).await,
                            Ok(Ok(()))
                        ) {
                            break;
                        }
                    }
                }
            }
            chunk = stream.recv() => {
                match chunk {
                    Some(StreamChunk::Data(bytes)) => {
                        if let Some(d) = idle_opt {
                            idle_timer.as_mut().reset(tokio::time::Instant::now() + d);
                        }
                        if let Ok(parsed) = serde_json::from_slice::<TerminalStreamFrame>(&bytes) {
                            let scrubbed_frame = match parsed {
                                TerminalStreamFrame::Stdout { ref data_b64 } => {
                                    let raw = B64.decode(data_b64).unwrap_or_default();
                                    let scrubbed = redactor_out.redact_chunk(&raw);
                                    if let Some(ref mut rec) = recorder {
                                        rec.record_scrubbed_output(&scrubbed);
                                    }
                                    TerminalStreamFrame::Stdout { data_b64: B64.encode(&scrubbed) }
                                }
                                TerminalStreamFrame::Stderr { ref data_b64 } => {
                                    let raw = B64.decode(data_b64).unwrap_or_default();
                                    let scrubbed = redactor_err.redact_chunk(&raw);
                                    if let Some(ref mut rec) = recorder {
                                        rec.record_scrubbed_output(&scrubbed);
                                    }
                                    TerminalStreamFrame::Stderr { data_b64: B64.encode(&scrubbed) }
                                }
                                TerminalStreamFrame::Exit { code } => {
                                    exit_code = code;
                                    TerminalStreamFrame::Exit { code }
                                }
                                other => other,
                            };
                            if let Ok(text) = serde_json::to_string(&scrubbed_frame)
                                && !matches!(
                                    tokio::time::timeout(
                                        WS_PING_SEND_TIMEOUT,
                                        ws.send(Message::Text(text.into())),
                                    )
                                    .await,
                                    Ok(Ok(()))
                                )
                            {
                                break;
                            }
                        }
                    }
                    Some(StreamChunk::Closed) | None => break,
                }
            }
            incoming = ws.next() => {
                match incoming {
                    Some(Ok(Message::Text(txt))) => {
                        let Ok(frame) = serde_json::from_str::<TerminalStreamFrame>(&txt) else {
                            continue;
                        };
                        let normalized = match frame {
                            TerminalStreamFrame::Stdin { data_b64 } => {
                                if data_b64.len() > MAX_TERMINAL_STDIN_B64_LEN {
                                    continue;
                                }
                                TerminalStreamFrame::Stdin { data_b64 }
                            }
                            TerminalStreamFrame::Resize { cols, rows } => {
                                let (c, r) = TerminalStreamFrame::clamped_dims(cols, rows);
                                if let Some(ref mut rec) = recorder {
                                    rec.set_size(c, r);
                                }
                                TerminalStreamFrame::Resize { cols: c, rows: r }
                            }
                            TerminalStreamFrame::Stdout { .. }
                            | TerminalStreamFrame::Stderr { .. }
                            | TerminalStreamFrame::Exit { .. } => continue,
                        };
                        if let Some(d) = idle_opt {
                            idle_timer.as_mut().reset(tokio::time::Instant::now() + d);
                        }
                        if let Ok(bytes) = serde_json::to_vec(&normalized)
                            && !matches!(
                                tokio::time::timeout(WS_PING_SEND_TIMEOUT, stream.send_data(bytes))
                                    .await,
                                Ok(Ok(()))
                            )
                        {
                            break;
                        }
                    }
                    Some(Ok(Message::Ping(p))) => {
                        if !matches!(
                            tokio::time::timeout(WS_PING_SEND_TIMEOUT, ws.send(Message::Pong(p)))
                                .await,
                            Ok(Ok(()))
                        ) {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {
                        keepalive.record_pong();
                    }
                    Some(Ok(Message::Binary(_))) => {}
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                }
            }
        }
    }

    for (is_err, tail) in [
        (false, redactor_out.finish()),
        (true, redactor_err.finish()),
    ] {
        if tail.is_empty() {
            continue;
        }
        if let Some(ref mut rec) = recorder {
            rec.record_scrubbed_output(&tail);
        }
        let data_b64 = B64.encode(&tail);
        let frame = if is_err {
            TerminalStreamFrame::Stderr { data_b64 }
        } else {
            TerminalStreamFrame::Stdout { data_b64 }
        };
        if let Ok(text) = serde_json::to_string(&frame)
            && let Ok(Err(err)) = tokio::time::timeout(
                Duration::from_millis(250),
                ws.send(Message::Text(text.into())),
            )
            .await
        {
            tracing::trace!(error = %err, "trailing redacted PTY tail send skipped");
        }
    }

    if let Ok(Err(err)) =
        tokio::time::timeout(Duration::from_secs(1), ws.send(Message::Close(None))).await
    {
        tracing::trace!(error = %err, "WS close frame send skipped");
    }
    if let Ok(Err(err)) = tokio::time::timeout(Duration::from_secs(1), stream.close()).await {
        tracing::trace!(error = ?err, "agent stream close skipped on tunnel teardown");
    }

    RelayOutcome {
        duration_secs: started.elapsed().as_secs(),
        exit_code,
    }
}
