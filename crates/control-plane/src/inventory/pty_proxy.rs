//! Triple-gated Host PTY WebSocket proxy (`GET /api/v1/hosts/{id}/pty`, `30m` hard cap, audit).

use std::convert::Infallible;
use std::net::IpAddr;
use std::time::Duration;

#[cfg(any(test, feature = "test-support"))]
use axum::extract::State as AxumState;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::ws::{Message, WebSocketUpgrade};
use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::HeaderMap;
use axum::http::request::Parts;
use axum::response::Response;
#[cfg(any(test, feature = "test-support"))]
use axum::{Router, routing::get};
use common::{
    AgentCommand, Capability, ErrorCode, NodeId, TerminalStreamFrame, UserId, WorkspaceId,
};
use serde::Deserialize;
use uuid::Uuid;

use crate::AppState;
use crate::approvals::{
    ACTION_HOST_PTY, canonical_payload_sha256, consume_four_eyes_if_enabled_with_governance,
    merge_ws_approval_header,
};
use crate::auth::policy::PolicyEngine;
use crate::auth::profile::ClientIp;
use crate::auth::{WorkspaceRole, WsScope};
use crate::automation::load_effective_workspace_policy_for_state;
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::inventory::pty_recording::{
    PtyRecorder, attach_recording_metadata, finalize_and_upload_recording,
};
use crate::terminal_relay::{
    AuthenticatedWsTicket, RelayOutcome, RelayTimeoutMode, WS_SUBPROTOCOL_V1,
    authenticate_ws_ticket_detailed_pg, extract_ws_protocol_ticket,
    relay_ws_to_agent_stream_recorded_fenced, require_ws_step_up_or_solo_admin,
    resolve_ws_workspace_id_strict, validate_ws_origin, verify_ws_ticket_target,
};

pub const DEFAULT_PTY_MAX_DURATION: Duration = Duration::from_secs(30 * 60);

#[derive(Debug, Deserialize)]
pub struct PtyWsQuery {
    pub ticket: Option<String>,
    pub workspace_id: Option<WorkspaceId>,
    pub cols: Option<u16>,
    pub rows: Option<u16>,
    #[serde(default)]
    pub approval_request_id: Option<Uuid>,
}

/// Extracted request metadata (`request_id`, `ip_addr`) for PTY audit events.
#[derive(Clone, Copy, Debug)]
pub struct PtyAuditMeta {
    pub request_id: Option<Uuid>,
    pub ip_addr: Option<IpAddr>,
}

impl FromRequestParts<AppState> for PtyAuditMeta {
    type Rejection = Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let request_id = RequestId::from_request_parts(parts, state)
            .await
            .ok()
            .and_then(|r| r.as_uuid());
        let ip_addr = ClientIp::from_request_parts(parts, state)
            .await
            .ok()
            .and_then(|c| c.0);
        Ok(Self {
            request_id,
            ip_addr,
        })
    }
}

struct PtyUpgradeTarget {
    node_id: NodeId,
    query: PtyWsQuery,
    headers: HeaderMap,
    max_duration_override: Option<Duration>,
}

/// Timeout-configurable router builder using production fail-closed PostgreSQL audit logging.
#[cfg(any(test, feature = "test-support"))]
pub fn pty_stream_router_with_timeout(max_duration: Duration) -> Router<AppState> {
    Router::new().route(
        "/api/v1/hosts/{id}/pty",
        get(
            move |state: AxumState<AppState>,
                  meta: PtyAuditMeta,
                  Path(node_id): Path<NodeId>,
                  Query(query): Query<PtyWsQuery>,
                  headers: HeaderMap,
                  ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>| {
                async move {
                    host_pty_ws_with_timeout(
                        state.0,
                        meta,
                        PtyUpgradeTarget {
                            node_id,
                            query,
                            headers,
                            max_duration_override: Some(max_duration),
                        },
                        ws,
                    )
                    .await
                }
            },
        ),
    )
}

/// `GET /api/v1/hosts/{id}/pty` (`admin` + `WsScope::Pty` ticket + `AGENT_ENABLE_HOST_SHELL=true`).
#[tracing::instrument(skip(state, query, headers, ws), fields(node_id = %node_id))]
pub async fn host_pty_ws(
    State(state): State<AppState>,
    meta: PtyAuditMeta,
    Path(node_id): Path<NodeId>,
    Query(query): Query<PtyWsQuery>,
    headers: HeaderMap,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Result<Response, AppError> {
    host_pty_ws_with_timeout(
        state,
        meta,
        PtyUpgradeTarget {
            node_id,
            query,
            headers,
            max_duration_override: None,
        },
        ws,
    )
    .await
}

async fn host_pty_ws_with_timeout(
    state: AppState,
    meta: PtyAuditMeta,
    target: PtyUpgradeTarget,
    ws_res: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Result<Response, AppError> {
    let PtyUpgradeTarget {
        node_id,
        query,
        headers,
        max_duration_override,
    } = target;
    validate_ws_origin(&headers, &state.config)?;
    let ticket = extract_ws_protocol_ticket(&headers, query.ticket.as_deref())?;
    let workspace_id = resolve_ws_workspace_id_strict(query.workspace_id, &headers)?;
    let AuthenticatedWsTicket {
        auth_user,
        role,
        step_up_verified,
        solo_admin_authorized,
        target_id: ticket_target,
        api_key_max_role,
    } = authenticate_ws_ticket_detailed_pg(&state, Some(ticket), WsScope::Pty, workspace_id)
        .await?;
    let expected_target = node_id.to_string();
    verify_ws_ticket_target(ticket_target.as_deref(), &[&expected_target])?;
    let policy = PolicyEngine::load(&state, workspace_id, &auth_user, api_key_max_role).await?;
    policy
        .require_node_lookup(
            &state,
            Capability::HostShellPty,
            node_id,
            WorkspaceRole::Admin,
        )
        .await?;

    // Gate 1: Target host must exist in workspace AND opt in via AGENT_ENABLE_HOST_SHELL=true
    // (plus host_shell_approved in team_four_eyes, or solo_devops 1-click admin mode).
    let host_shell_enabled = lookup_node_host_shell(&state, workspace_id, node_id).await?;
    if !host_shell_enabled {
        return Err(AppError::new(
            ErrorCode::HostShellDisabled,
            "host shell is disabled on target node (AGENT_ENABLE_HOST_SHELL=false)",
        ));
    }

    // Gate 3: Fresh 30s Step-Up TOTP verification (or active SoloDevops Admin authorization).
    let used_totp_step_up = require_ws_step_up_or_solo_admin(
        &state,
        workspace_id,
        &auth_user,
        role,
        step_up_verified,
        solo_admin_authorized,
        "interactive host PTY",
    )
    .await?;

    // Gate 4: 4-Eyes peer approval when enabled on the workspace (bypassed for SoloDevops Admin).
    let effective_headers = merge_ws_approval_header(&headers, query.approval_request_id)?;
    let pty_payload_sha256 = canonical_payload_sha256(&serde_json::json!({ "node_id": node_id }));
    consume_four_eyes_if_enabled_with_governance(
        &state,
        workspace_id,
        auth_user.user_id,
        role,
        auth_user.session_id.is_some(),
        meta.request_id,
        meta.ip_addr,
        &effective_headers,
        ACTION_HOST_PTY,
        &node_id.to_string(),
        &pty_payload_sha256,
        used_totp_step_up,
    )
    .await?;

    let (idle, hard_cap) = match max_duration_override {
        Some(override_max) => (
            state.config.terminal.idle_timeout.min(override_max),
            override_max,
        ),
        None => {
            let policy = load_effective_workspace_policy_for_state(&state, workspace_id).await?;
            let max_dur = Duration::from_secs(policy.terminal_max_duration_secs);
            let idle_dur = Duration::from_secs(policy.terminal_idle_timeout_secs).min(max_dur);
            (idle_dur, max_dur)
        }
    };

    let ws = ws_res
        .map_err(|rej| AppError::new(ErrorCode::InvalidInput, rej.body_text()))?
        .max_message_size(128 * 1024)
        .max_frame_size(64 * 1024)
        .protocols([WS_SUBPROTOCOL_V1]);

    let (cols, rows) =
        TerminalStreamFrame::clamped_dims(query.cols.unwrap_or(80), query.rows.unwrap_or(24));
    let stream = state
        .tunnel_hub
        .open_stream_in_workspace(
            workspace_id,
            node_id,
            AgentCommand::OpenHostPty { cols, rows },
        )
        .await?;

    let user_id = auth_user.user_id;
    let session_id = auth_user.ws_session_id();
    let target_id = node_id.to_string();
    let cancel = state.shutdown.child_token();
    let (session_uuid, ws_guard) = state.active_ws.register_host_pty_scoped(
        workspace_id,
        user_id,
        session_id,
        node_id,
        api_key_max_role,
        cancel.clone(),
    );
    if !lookup_node_host_shell(&state, workspace_id, node_id).await? {
        if let Err(err) = stream.close().await {
            tracing::debug!(error = ?err, %node_id, "closed PTY stream after concurrent revocation");
        }
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "host shell access was revoked before PTY upgrade completed",
        ));
    }

    Ok(ws.on_upgrade(move |mut socket| async move {
        let _ws_guard = ws_guard;
        let mut open_audit = build_pty_open_audit(workspace_id, user_id, meta, node_id, &target_id);
        open_audit.step_up = used_totp_step_up;
        if let Err(err) = record_audit_entry(&state, open_audit).await {
            tracing::error!(error = ?err, node_id = %node_id, "aborting host PTY: host.pty.opened audit persistence failed");
            if let Err(ws_err) = socket.send(Message::Close(None)).await {
                tracing::trace!(error = %ws_err, "failed sending WS close after open audit failure");
            }
            if let Err(stream_err) = stream.close().await {
                tracing::trace!(error = ?stream_err, "failed closing agent stream after open audit failure");
            }
            return;
        }

        let mut recorder = state
            .config
            .terminal
            .recordings_s3_uri
            .as_ref()
            .map(|_| PtyRecorder::new(cols, rows, format!("host-pty:{node_id}")));
        let outcome = relay_ws_to_agent_stream_recorded_fenced(
            socket,
            stream,
            RelayTimeoutMode::IdleAndHardCap { idle, hard_cap },
            cancel,
            recorder.as_mut(),
            crate::ws_registry::WsFencingTarget {
                pool: state.pool.clone(),
                workspace_id,
                user_id,
                session_id,
                host_pty_node_id: Some(node_id),
                policy_check: Some((
                    crate::ws_registry::WsPolicyScope::HostPty { node_id },
                    api_key_max_role,
                )),
            },
        )
        .await;
        let uploaded =
            finalize_and_upload_recording(&state, workspace_id, "host-pty", session_uuid, recorder)
                .await;
        let mut close_audit =
            build_pty_close_audit(workspace_id, user_id, meta, node_id, &target_id, outcome);
        close_audit.step_up = used_totp_step_up;
        attach_recording_metadata(&mut close_audit.metadata, uploaded.as_ref());
        if let Err(err) = record_audit_entry(&state, close_audit).await {
            tracing::error!(error = ?err, node_id = %node_id, "failed to record host.pty.closed audit event");
        }
    }))
}

async fn lookup_node_host_shell(
    state: &AppState,
    workspace_id: WorkspaceId,
    node_id: NodeId,
) -> Result<bool, AppError> {
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let enabled: Option<bool> = sqlx::query_scalar(
        "SELECT (n.host_shell_enabled AND (n.host_shell_approved OR w.governance_mode = 'solo_devops')) \
         FROM nodes n \
         JOIN workspaces w ON w.id = n.workspace_id \
         WHERE n.id = $1 AND n.workspace_id = $2",
    )
    .bind(node_id.as_uuid())
    .bind(workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;

    enabled.ok_or_else(|| AppError::new(ErrorCode::NotFound, "host not found in workspace"))
}

pub fn build_pty_open_audit<'a>(
    workspace_id: WorkspaceId,
    actor_user_id: UserId,
    meta: PtyAuditMeta,
    node_id: NodeId,
    target_id: &'a str,
) -> AuditEventInsert<'a> {
    AuditEventInsert {
        workspace_id,
        actor_user_id: Some(actor_user_id),
        request_id: meta.request_id,
        step_up: true,
        action: "host.pty.opened",
        target_type: "node",
        target_id,
        metadata: serde_json::json!({
            "node_id": node_id,
        }),
        ip_addr: meta.ip_addr,
    }
}

pub fn build_pty_close_audit<'a>(
    workspace_id: WorkspaceId,
    actor_user_id: UserId,
    meta: PtyAuditMeta,
    node_id: NodeId,
    target_id: &'a str,
    outcome: RelayOutcome,
) -> AuditEventInsert<'a> {
    AuditEventInsert {
        workspace_id,
        actor_user_id: Some(actor_user_id),
        request_id: meta.request_id,
        step_up: true,
        action: "host.pty.closed",
        target_type: "node",
        target_id,
        metadata: serde_json::json!({
            "node_id": node_id,
            "duration_secs": outcome.duration_secs,
            "exit_code": outcome.exit_code,
        }),
        ip_addr: meta.ip_addr,
    }
}

async fn record_audit_entry<'a>(
    state: &AppState,
    event: AuditEventInsert<'a>,
) -> Result<(), AppError> {
    let mut tx = begin_workspace_tx(&state.pool, event.workspace_id).await?;
    record_audit_event(&mut tx, state.audit_chain_key.as_bytes(), event).await?;
    tx.commit().await?;
    Ok(())
}
