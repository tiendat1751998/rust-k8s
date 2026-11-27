//! Docker container interactive Exec WebSocket proxy (`15m` idle timeout) & agent error mappers.

use std::time::Duration;

#[cfg(any(test, feature = "test-support"))]
use axum::Router;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::ws::{Message, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
#[cfg(any(test, feature = "test-support"))]
use axum::routing::get;
use common::{AgentCommand, AgentResponse, ErrorCode, NodeId, TerminalStreamFrame, WorkspaceId};
use serde::Deserialize;
use serde_json::json;

use crate::AppState;
#[cfg(any(test, feature = "test-support"))]
use crate::auth::WorkspaceContext;
use crate::auth::{WorkspaceRole, WsScope};
use crate::automation::load_effective_workspace_policy_for_state;
use crate::error::AppError;
use crate::inventory::pty_proxy::PtyAuditMeta;
use crate::inventory::pty_recording::{
    PtyRecorder, attach_recording_metadata, finalize_and_upload_recording,
};
#[cfg(any(test, feature = "test-support"))]
use crate::terminal_relay::{
    OptionalWorkspaceContext, authenticate_ws_ticket_and_role, resolve_ws_workspace_id,
};
use crate::terminal_relay::{
    RelayTimeoutMode, WS_SUBPROTOCOL_V1, extract_ws_protocol_ticket,
    relay_ws_to_agent_stream_recorded_fenced, verify_ws_ticket_target,
};
#[cfg(not(any(test, feature = "test-support")))]
use crate::terminal_relay::{authenticate_ws_ticket_and_role_pg, resolve_ws_workspace_id_strict};

use super::docker::{CommandOutcomeDto, DockerWorkloadsAdapter};
use super::rbac_scope::{ExecWsAudit, check_docker_node_scope, record_exec_ws_audit};

pub const DEFAULT_EXEC_IDLE_TIMEOUT: Duration = Duration::from_secs(10 * 60);

#[derive(Debug, Deserialize)]
pub struct ExecContainerWsQuery {
    pub ticket: Option<String>,
    pub workspace_id: Option<WorkspaceId>,
    pub node_id: Option<NodeId>,
    pub cmd: Option<String>,
    pub cols: Option<u16>,
    pub rows: Option<u16>,
}

/// Configurable Exec WS router used by tests to exercise sub-second `exec_idle_timeout`.
#[cfg(any(test, feature = "test-support"))]
pub fn exec_stream_router_with_timeout(idle_timeout: Duration) -> Router<AppState> {
    Router::new().route(
        "/api/v1/workloads/docker/containers/{id}/exec",
        get(
            move |state: State<AppState>,
                  meta: PtyAuditMeta,
                  Path(container_id): Path<String>,
                  Query(query): Query<ExecContainerWsQuery>,
                  headers: HeaderMap,
                  OptionalWorkspaceContext(ext_ws): OptionalWorkspaceContext,
                  ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>| async move {
                exec_container_ws_with_timeout(
                    state.0,
                    meta,
                    container_id,
                    query,
                    headers,
                    ext_ws,
                    ws,
                    Some(idle_timeout),
                )
                .await
            },
        ),
    )
}

/// `GET /api/v1/workloads/docker/containers/{id}/exec` (`operator+`, `WsScope::Exec`).
pub async fn exec_container_ws(
    State(state): State<AppState>,
    meta: PtyAuditMeta,
    Path(container_id): Path<String>,
    Query(query): Query<ExecContainerWsQuery>,
    headers: HeaderMap,
    #[cfg(any(test, feature = "test-support"))]
    OptionalWorkspaceContext(ext_ws): OptionalWorkspaceContext,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Result<Response, AppError> {
    exec_container_ws_with_timeout(
        state,
        meta,
        container_id,
        query,
        headers,
        #[cfg(any(test, feature = "test-support"))]
        ext_ws,
        ws,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn exec_container_ws_with_timeout(
    state: AppState,
    meta: PtyAuditMeta,
    container_id: String,
    query: ExecContainerWsQuery,
    headers: HeaderMap,
    #[cfg(any(test, feature = "test-support"))] ext_ws: Option<WorkspaceContext>,
    ws_res: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
    idle_override: Option<Duration>,
) -> Result<Response, AppError> {
    let ticket = extract_ws_protocol_ticket(&headers, query.ticket.as_deref())?;
    #[cfg(any(test, feature = "test-support"))]
    let (workspace_id, (auth_user, role, step_up, ticket_target)) = {
        let workspace_id = resolve_ws_workspace_id(query.workspace_id, &headers, ext_ws)?;
        let res = authenticate_ws_ticket_and_role(
            &state,
            Some(ticket),
            WsScope::Exec,
            workspace_id,
            ext_ws,
        )
        .await?;
        (workspace_id, res)
    };
    #[cfg(not(any(test, feature = "test-support")))]
    let (workspace_id, (auth_user, role, step_up, ticket_target)) = {
        let workspace_id = resolve_ws_workspace_id_strict(query.workspace_id, &headers)?;
        let res =
            authenticate_ws_ticket_and_role_pg(&state, Some(ticket), WsScope::Exec, workspace_id)
                .await?;
        (workspace_id, res)
    };
    verify_ws_ticket_target(ticket_target.as_deref(), &[container_id.trim()])?;

    if !role.satisfies(WorkspaceRole::Operator) {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "operator or admin role is required for container exec",
        ));
    }
    if !step_up {
        return Err(AppError::new(
            ErrorCode::StepUpRequired,
            "recent Step-Up MFA verification is required for container exec",
        ));
    }

    let (idle_timeout, hard_cap) = match idle_override {
        Some(override_idle) => (override_idle, state.config.terminal.max_duration),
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

    let adapter = DockerWorkloadsAdapter::new(state.clone());
    let node_id = adapter
        .resolve_single_target(workspace_id, query.node_id)
        .await?;
    check_docker_node_scope(&state, workspace_id, &auth_user, node_id).await?;
    let (cols, rows) =
        TerminalStreamFrame::clamped_dims(query.cols.unwrap_or(80), query.rows.unwrap_or(24));
    let cmd_vec: Vec<String> = match query
        .cmd
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => raw.split_whitespace().map(str::to_owned).collect(),
        None => vec!["/bin/sh".to_owned(), "-i".to_owned()],
    };
    let container_id_audit = container_id.clone();
    let cmd = AgentCommand::ExecContainer {
        container_id,
        cmd: cmd_vec,
        cols,
        rows,
    };
    cmd.validate()?;

    let stream = state
        .tunnel_hub
        .open_stream_in_workspace(workspace_id, node_id, cmd)
        .await?;

    let actor_uid = auth_user.user_id;
    let session_id = auth_user.ws_session_id();
    let target_id = format!("docker:{node_id}:{container_id_audit}");
    let cancel = state.shutdown.child_token();
    let (session_uuid, ws_guard) =
        state
            .active_ws
            .register_with_session(workspace_id, actor_uid, session_id, cancel.clone());

    Ok(ws.on_upgrade(move |mut socket| async move {
        let _ws_guard = ws_guard;
        if let Err(err) = record_exec_ws_audit(
            &state,
            ExecWsAudit {
                workspace_id,
                actor_user_id: actor_uid,
                request_id: meta.request_id,
                ip_addr: meta.ip_addr,
                action: "exec.opened",
                target_id: &target_id,
                metadata: json!({ "runtime": "docker", "node_id": node_id, "container_id": container_id_audit }),
            },
        )
        .await
        {
            tracing::error!(error = ?err, target_id = %target_id, "aborting docker exec: exec.opened audit failed");
            if let Err(ws_err) = socket.send(Message::Close(None)).await {
                tracing::trace!(error = %ws_err, "failed sending WS close after open audit failure");
            }
            if let Err(stream_err) = stream.close().await {
                tracing::trace!(error = ?stream_err, "failed closing agent stream after open audit failure");
            }
            return;
        }
        let mut recorder = state.config.terminal.recordings_s3_uri.as_ref().map(|_| {
            PtyRecorder::new(cols, rows, format!("docker-exec:{node_id}:{container_id_audit}"))
        });
        let outcome = relay_ws_to_agent_stream_recorded_fenced(
            socket,
            stream,
            RelayTimeoutMode::IdleAndHardCap {
                idle: idle_timeout,
                hard_cap,
            },
            cancel,
            recorder.as_mut(),
            crate::ws_registry::WsFencingTarget {
                pool: state.pool.clone(),
                workspace_id,
                user_id: actor_uid,
                session_id,
                host_pty_node_id: None,
            },
        )
        .await;
        let uploaded = finalize_and_upload_recording(
            &state,
            workspace_id,
            "docker-exec",
            session_uuid,
            recorder,
        )
        .await;
        let mut close_meta = json!({
            "runtime": "docker",
            "node_id": node_id,
            "container_id": container_id_audit,
            "duration_secs": outcome.duration_secs,
            "exit_code": outcome.exit_code,
        });
        attach_recording_metadata(&mut close_meta, uploaded.as_ref());
        if let Err(err) = record_exec_ws_audit(
            &state,
            ExecWsAudit {
                workspace_id,
                actor_user_id: actor_uid,
                request_id: meta.request_id,
                ip_addr: meta.ip_addr,
                action: "exec.closed",
                target_id: &target_id,
                metadata: close_meta,
            },
        )
        .await
        {
            tracing::error!(error = ?err, target_id = %target_id, "failed to record docker exec.closed audit");
        }
    }))
}

pub(crate) fn map_command_ok(resp: AgentResponse) -> Result<CommandOutcomeDto, AppError> {
    match resp {
        AgentResponse::CommandOk { message, detail } => Ok(CommandOutcomeDto {
            ok: true,
            message,
            detail,
        }),
        AgentResponse::Error { code, message } => Err(map_agent_err(code, &message)),
        other => Err(unexpected_resp_err(other)),
    }
}

pub fn map_agent_err(code: ErrorCode, msg: &str) -> AppError {
    match code {
        ErrorCode::HostShellDisabled => AppError::new(
            ErrorCode::HostShellDisabled,
            "host shell is disabled on node",
        ),
        ErrorCode::UpstreamTimeout => {
            AppError::new(ErrorCode::UpstreamTimeout, "agent operation timed out")
        }
        ErrorCode::InvalidInput => AppError::new(ErrorCode::InvalidInput, msg),
        ErrorCode::NotFound => AppError::new(ErrorCode::NotFound, msg),
        ErrorCode::Forbidden => AppError::new(ErrorCode::Forbidden, msg),
        ErrorCode::StepUpRequired => AppError::new(ErrorCode::StepUpRequired, msg),
        ErrorCode::Unauthorized => AppError::new(ErrorCode::Unauthorized, msg),
        _ => {
            let safe = if msg.starts_with("RUNTIME_UNAVAILABLE") {
                msg.chars().take(256).collect()
            } else {
                "edge runtime failed to complete operation".to_owned()
            };
            AppError::new(ErrorCode::AgentUnreachable, safe)
        }
    }
}

pub(crate) fn unexpected_resp_err(other: AgentResponse) -> AppError {
    tracing::warn!(?other, "unexpected agent response kind");
    AppError::new(
        ErrorCode::AgentUnreachable,
        "unexpected response payload returned by edge agent",
    )
}
