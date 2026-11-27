//! Triple-gated Host PTY WebSocket proxy (`GET /api/v1/hosts/{id}/pty`, `30m` hard cap, audit).

use std::convert::Infallible;
use std::net::IpAddr;
#[cfg(any(test, feature = "test-support"))]
use std::sync::{Arc, Mutex};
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
use common::{AgentCommand, ErrorCode, NodeId, TerminalStreamFrame, UserId, WorkspaceId};
use serde::Deserialize;
use uuid::Uuid;

use crate::AppState;
use crate::approvals::{ACTION_HOST_PTY, canonical_payload_sha256, consume_four_eyes_if_enabled};
#[cfg(any(test, feature = "test-support"))]
use crate::auth::WorkspaceContext;
use crate::auth::profile::ClientIp;
use crate::auth::{WorkspaceRole, WsScope};
use crate::automation::load_effective_workspace_policy_for_state;
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::inventory::pty_recording::{
    PtyRecorder, attach_recording_metadata, finalize_and_upload_recording,
};
#[cfg(any(test, feature = "test-support"))]
use crate::terminal_relay::{
    OptionalWorkspaceContext, authenticate_ws_ticket_and_role, resolve_ws_workspace_id,
};
use crate::terminal_relay::{
    RelayOutcome, RelayTimeoutMode, WS_SUBPROTOCOL_V1, extract_ws_protocol_ticket,
    relay_ws_to_agent_stream_recorded_fenced, verify_ws_ticket_target,
};
#[cfg(not(any(test, feature = "test-support")))]
use crate::terminal_relay::{authenticate_ws_ticket_and_role_pg, resolve_ws_workspace_id_strict};

pub const DEFAULT_PTY_MAX_DURATION: Duration = Duration::from_secs(30 * 60);

#[derive(Debug, Deserialize)]
pub struct PtyWsQuery {
    pub ticket: Option<String>,
    pub workspace_id: Option<WorkspaceId>,
    pub cols: Option<u16>,
    pub rows: Option<u16>,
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

/// Captured PTY audit event row for deterministic verification in PG-less integration tests.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Clone, PartialEq)]
pub struct RecordedPtyAudit {
    pub workspace_id: WorkspaceId,
    pub actor_user_id: Option<UserId>,
    pub request_id: Option<Uuid>,
    pub step_up: bool,
    pub action: String,
    pub target_type: String,
    pub target_id: String,
    pub metadata: serde_json::Value,
    pub ip_addr: Option<IpAddr>,
}

#[cfg(any(test, feature = "test-support"))]
pub type InMemoryAuditCollector = Arc<Mutex<Vec<RecordedPtyAudit>>>;

/// Audit sink selection: production always uses fail-closed PostgreSQL; tests may inject a collector.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Default)]
pub enum PtyAuditBackend {
    #[default]
    Postgres,
    InMemory(InMemoryAuditCollector),
}

struct PtyUpgradeTarget {
    node_id: NodeId,
    query: PtyWsQuery,
    headers: HeaderMap,
    #[cfg(any(test, feature = "test-support"))]
    ext_ws: Option<WorkspaceContext>,
    max_duration_override: Option<Duration>,
    #[cfg(any(test, feature = "test-support"))]
    audit_backend: PtyAuditBackend,
}

/// Timeout-configurable router builder using production fail-closed PostgreSQL audit logging.
#[cfg(any(test, feature = "test-support"))]
pub fn pty_stream_router_with_timeout(max_duration: Duration) -> Router<AppState> {
    pty_stream_router_with_options(max_duration, PtyAuditBackend::Postgres)
}

/// Test-only router builder accepting an explicit [`PtyAuditBackend`] to verify open/close events.
#[cfg(any(test, feature = "test-support"))]
pub fn pty_stream_router_with_options(
    max_duration: Duration,
    audit_backend: PtyAuditBackend,
) -> Router<AppState> {
    Router::new().route(
        "/api/v1/hosts/{id}/pty",
        get(
            move |state: AxumState<AppState>,
                  meta: PtyAuditMeta,
                  Path(node_id): Path<NodeId>,
                  Query(query): Query<PtyWsQuery>,
                  headers: HeaderMap,
                  OptionalWorkspaceContext(ext_ws): OptionalWorkspaceContext,
                  ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>| {
                let backend = audit_backend.clone();
                async move {
                    host_pty_ws_with_timeout(
                        state.0,
                        meta,
                        PtyUpgradeTarget {
                            node_id,
                            query,
                            headers,
                            ext_ws,
                            max_duration_override: Some(max_duration),
                            audit_backend: backend,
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
#[cfg(any(test, feature = "test-support"))]
#[tracing::instrument(skip(state, query, headers, ws, ext_ws), fields(node_id = %node_id))]
pub async fn host_pty_ws(
    State(state): State<AppState>,
    meta: PtyAuditMeta,
    Path(node_id): Path<NodeId>,
    Query(query): Query<PtyWsQuery>,
    headers: HeaderMap,
    OptionalWorkspaceContext(ext_ws): OptionalWorkspaceContext,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Result<Response, AppError> {
    host_pty_ws_with_timeout(
        state,
        meta,
        PtyUpgradeTarget {
            node_id,
            query,
            headers,
            ext_ws,
            max_duration_override: None,
            audit_backend: PtyAuditBackend::Postgres,
        },
        ws,
    )
    .await
}

/// `GET /api/v1/hosts/{id}/pty` (`admin` + `WsScope::Pty` ticket + `AGENT_ENABLE_HOST_SHELL=true`).
#[cfg(not(any(test, feature = "test-support")))]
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
        #[cfg(any(test, feature = "test-support"))]
        ext_ws,
        max_duration_override,
        #[cfg(any(test, feature = "test-support"))]
        audit_backend,
    } = target;
    let ticket = extract_ws_protocol_ticket(&headers, query.ticket.as_deref())?;
    #[cfg(any(test, feature = "test-support"))]
    let (workspace_id, auth_user, role, step_up_verified, ticket_target) = {
        let workspace_id = resolve_ws_workspace_id(query.workspace_id, &headers, ext_ws)?;
        let (auth_user, role, step_up_verified, ticket_target) = authenticate_ws_ticket_and_role(
            &state,
            Some(ticket),
            WsScope::Pty,
            workspace_id,
            ext_ws,
        )
        .await?;
        (
            workspace_id,
            auth_user,
            role,
            step_up_verified,
            ticket_target,
        )
    };
    #[cfg(not(any(test, feature = "test-support")))]
    let (workspace_id, auth_user, role, step_up_verified, ticket_target) = {
        let workspace_id = resolve_ws_workspace_id_strict(query.workspace_id, &headers)?;
        let (auth_user, role, step_up_verified, ticket_target) =
            authenticate_ws_ticket_and_role_pg(&state, Some(ticket), WsScope::Pty, workspace_id)
                .await?;
        (
            workspace_id,
            auth_user,
            role,
            step_up_verified,
            ticket_target,
        )
    };
    let expected_target = node_id.to_string();
    verify_ws_ticket_target(ticket_target.as_deref(), &[&expected_target])?;

    // Gate 1: Target host must exist in workspace AND opt in via AGENT_ENABLE_HOST_SHELL=true.
    let host_shell_enabled = lookup_node_host_shell(&state, workspace_id, node_id).await?;
    if !host_shell_enabled {
        return Err(AppError::new(
            ErrorCode::HostShellDisabled,
            "host shell is disabled on target node (AGENT_ENABLE_HOST_SHELL=false)",
        ));
    }

    // Gate 2: WorkspaceRole::Admin strictly required (operator/viewer receive 403 FORBIDDEN).
    if role != WorkspaceRole::Admin {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "admin workspace role is required for interactive host PTY",
        ));
    }

    // Gate 3: Fresh 30s Step-Up TOTP verification required.
    if !step_up_verified {
        return Err(AppError::new(
            ErrorCode::StepUpRequired,
            "recent Step-Up MFA verification is required for interactive host PTY",
        ));
    }

    // Gate 4: 4-Eyes peer approval when enabled on the workspace.
    let pty_payload_sha256 = canonical_payload_sha256(&serde_json::json!({ "node_id": node_id }));
    consume_four_eyes_if_enabled(
        &state,
        workspace_id,
        auth_user.user_id,
        meta.request_id,
        meta.ip_addr,
        &headers,
        ACTION_HOST_PTY,
        &node_id.to_string(),
        &pty_payload_sha256,
        true,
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
    let (session_uuid, ws_guard) = state.active_ws.register_host_pty_with_session(
        workspace_id,
        user_id,
        session_id,
        node_id,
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
        if let Err(err) = record_audit_entry(
            &state,
            #[cfg(any(test, feature = "test-support"))]
            &audit_backend,
            build_pty_open_audit(workspace_id, user_id, meta, node_id, &target_id),
        )
        .await
        {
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
        },
    )
    .await;
    let uploaded = finalize_and_upload_recording(&state, workspace_id, "host-pty", session_uuid, recorder).await;
    let mut close_audit = build_pty_close_audit(workspace_id, user_id, meta, node_id, &target_id, outcome);
    attach_recording_metadata(&mut close_audit.metadata, uploaded.as_ref());
    if let Err(err) = record_audit_entry(&state, #[cfg(any(test, feature = "test-support"))] &audit_backend, close_audit).await {
        tracing::error!(error = ?err, node_id = %node_id, "failed to record host.pty.closed audit event");
    }
    }))
}

async fn lookup_node_host_shell(
    state: &AppState,
    workspace_id: WorkspaceId,
    node_id: NodeId,
) -> Result<bool, AppError> {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(mem) = state.tunnel_hub.in_memory_store() {
        let rec = mem
            .get(node_id)
            .filter(|n| n.workspace_id == workspace_id)
            .ok_or_else(|| AppError::new(ErrorCode::NotFound, "host not found in workspace"))?;
        return Ok(rec.host_shell_enabled && rec.host_shell_approved);
    }

    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let enabled: Option<bool> = sqlx::query_scalar(
        "SELECT (host_shell_enabled AND host_shell_approved) \
         FROM nodes WHERE id = $1 AND workspace_id = $2",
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
    #[cfg(any(test, feature = "test-support"))] backend: &PtyAuditBackend,
    event: AuditEventInsert<'a>,
) -> Result<(), AppError> {
    #[cfg(any(test, feature = "test-support"))]
    if let PtyAuditBackend::InMemory(collector) = backend {
        let recorded = RecordedPtyAudit {
            workspace_id: event.workspace_id,
            actor_user_id: event.actor_user_id,
            request_id: event.request_id,
            step_up: event.step_up,
            action: event.action.to_owned(),
            target_type: event.target_type.to_owned(),
            target_id: event.target_id.to_owned(),
            metadata: event.metadata,
            ip_addr: event.ip_addr,
        };
        collector
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(recorded);
        return Ok(());
    }

    let mut tx = begin_workspace_tx(&state.pool, event.workspace_id).await?;
    record_audit_event(&mut tx, state.audit_chain_key.as_bytes(), event).await?;
    tx.commit().await?;
    Ok(())
}
