//! Docker container interactive Exec WebSocket proxy (`15m` idle timeout) & agent error mappers.

use std::time::Duration;

#[cfg(any(test, feature = "test-support"))]
use axum::Router;
use axum::extract::ws::WebSocketUpgrade;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
#[cfg(any(test, feature = "test-support"))]
use axum::routing::get;
use common::{AgentCommand, AgentResponse, ErrorCode, NodeId, TerminalStreamFrame, WorkspaceId};
use serde::Deserialize;

use crate::AppState;
#[cfg(any(test, feature = "test-support"))]
use crate::auth::WorkspaceContext;
use crate::auth::{WorkspaceRole, WsScope};
use crate::error::AppError;
#[cfg(any(test, feature = "test-support"))]
use crate::terminal_relay::{
    OptionalWorkspaceContext, authenticate_ws_ticket_and_role, resolve_ws_workspace_id,
};
use crate::terminal_relay::{RelayTimeoutMode, relay_ws_to_agent_stream};
#[cfg(not(any(test, feature = "test-support")))]
use crate::terminal_relay::{authenticate_ws_ticket_and_role_pg, resolve_ws_workspace_id_strict};

use super::docker::{CommandOutcomeDto, DockerWorkloadsAdapter};

pub const DEFAULT_EXEC_IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);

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
                  Path(container_id): Path<String>,
                  Query(query): Query<ExecContainerWsQuery>,
                  headers: HeaderMap,
                  OptionalWorkspaceContext(ext_ws): OptionalWorkspaceContext,
                  ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>| async move {
                exec_container_ws_with_timeout(
                    state.0,
                    container_id,
                    query,
                    headers,
                    ext_ws,
                    ws,
                    idle_timeout,
                )
                .await
            },
        ),
    )
}

/// `GET /api/v1/workloads/docker/containers/{id}/exec` (`operator+`, `WsScope::Exec`, `15m` idle cap).
pub async fn exec_container_ws(
    State(state): State<AppState>,
    Path(container_id): Path<String>,
    Query(query): Query<ExecContainerWsQuery>,
    headers: HeaderMap,
    #[cfg(any(test, feature = "test-support"))]
    OptionalWorkspaceContext(ext_ws): OptionalWorkspaceContext,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Result<Response, AppError> {
    exec_container_ws_with_timeout(
        state,
        container_id,
        query,
        headers,
        #[cfg(any(test, feature = "test-support"))]
        ext_ws,
        ws,
        DEFAULT_EXEC_IDLE_TIMEOUT,
    )
    .await
}

async fn exec_container_ws_with_timeout(
    state: AppState,
    container_id: String,
    query: ExecContainerWsQuery,
    headers: HeaderMap,
    #[cfg(any(test, feature = "test-support"))] ext_ws: Option<WorkspaceContext>,
    ws_res: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
    idle_timeout: Duration,
) -> Result<Response, AppError> {
    #[cfg(any(test, feature = "test-support"))]
    let (workspace_id, (_auth_user, role, _step_up)) = {
        let workspace_id = resolve_ws_workspace_id(query.workspace_id, &headers, ext_ws)?;
        let res = authenticate_ws_ticket_and_role(
            &state,
            query.ticket.as_deref(),
            WsScope::Exec,
            workspace_id,
            ext_ws,
        )
        .await?;
        (workspace_id, res)
    };
    #[cfg(not(any(test, feature = "test-support")))]
    let (workspace_id, (_auth_user, role, _step_up)) = {
        let workspace_id = resolve_ws_workspace_id_strict(query.workspace_id, &headers)?;
        let res = authenticate_ws_ticket_and_role_pg(
            &state,
            query.ticket.as_deref(),
            WsScope::Exec,
            workspace_id,
        )
        .await?;
        (workspace_id, res)
    };

    if !role.satisfies(WorkspaceRole::Operator) {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "operator or admin role is required for container exec",
        ));
    }

    let ws = ws_res
        .map_err(|rej| AppError::new(ErrorCode::InvalidInput, rej.body_text()))?
        .max_message_size(256 * 1024)
        .max_frame_size(256 * 1024);

    let adapter = DockerWorkloadsAdapter::new(state.clone());
    let node_id = adapter.resolve_single_target(workspace_id, query.node_id)?;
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

    Ok(ws.on_upgrade(move |socket| async move {
        let _outcome = relay_ws_to_agent_stream(
            socket,
            stream,
            RelayTimeoutMode::IdleTimeout(idle_timeout),
            state.shutdown.child_token(),
        )
        .await;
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
