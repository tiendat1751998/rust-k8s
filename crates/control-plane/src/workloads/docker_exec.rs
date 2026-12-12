//! Docker container interactive Exec WebSocket proxy (`15m` idle timeout) & agent error mappers.

use std::net::IpAddr;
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
use common::{
    AgentCommand, AgentResponse, Capability, ContainerShellPreset, ErrorCode, NodeId,
    TerminalStreamFrame, UserId, WorkspaceId, is_valid_container_exec_user,
};
use serde::Deserialize;
use serde_json::json;

use crate::AppState;
use crate::auth::policy::PolicyEngine;
use crate::auth::{WorkspaceRole, WsScope};
use crate::automation::load_effective_workspace_policy_for_state;
use crate::error::AppError;
use crate::inventory::pty_proxy::PtyAuditMeta;
use crate::inventory::pty_recording::{
    PtyRecorder, attach_recording_metadata, finalize_and_upload_recording,
};
use crate::terminal_relay::{
    AuthenticatedWsTicket, RelayTimeoutMode, WS_SUBPROTOCOL_V1, authenticate_ws_ticket_detailed_pg,
    extract_ws_protocol_ticket, relay_ws_to_agent_stream_recorded_fenced,
    require_ws_step_up_or_solo_admin, resolve_ws_workspace_id_strict, validate_ws_origin,
    verify_ws_ticket_target,
};

use super::docker::{CommandOutcomeDto, DockerWorkloadsAdapter};
use super::rbac_scope::{ExecWsAudit, RequestAuditCtx, record_exec_ws_audit};

pub const DEFAULT_EXEC_IDLE_TIMEOUT: Duration = Duration::from_secs(10 * 60);

#[derive(Debug, Deserialize)]
pub struct ExecContainerWsQuery {
    pub ticket: Option<String>,
    pub workspace_id: Option<WorkspaceId>,
    pub node_id: Option<NodeId>,
    pub cmd: Option<String>,
    #[serde(default)]
    pub shell: Option<ContainerShellPreset>,
    #[serde(default)]
    pub user: Option<String>,
    pub cols: Option<u16>,
    pub rows: Option<u16>,
}

pub(crate) fn resolve_exec_shell_cmd(
    cmd: Option<&str>,
    shell: Option<ContainerShellPreset>,
) -> (Vec<String>, bool) {
    if let Some(raw) = cmd.map(str::trim).filter(|s| !s.is_empty()) {
        return (raw.split_whitespace().map(str::to_owned).collect(), false);
    }
    match shell {
        Some(ContainerShellPreset::Auto) => (vec!["/bin/bash".to_owned(), "-i".to_owned()], true),
        Some(ContainerShellPreset::Bash) => (vec!["/bin/bash".to_owned(), "-i".to_owned()], false),
        Some(ContainerShellPreset::Sh) | None => {
            (vec!["/bin/sh".to_owned(), "-i".to_owned()], false)
        }
    }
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
                  ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>| async move {
                exec_container_ws_with_timeout(
                    state.0,
                    meta,
                    container_id,
                    query,
                    headers,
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
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Result<Response, AppError> {
    exec_container_ws_with_timeout(state, meta, container_id, query, headers, ws, None).await
}

async fn exec_container_ws_with_timeout(
    state: AppState,
    meta: PtyAuditMeta,
    container_id: String,
    query: ExecContainerWsQuery,
    headers: HeaderMap,
    ws_res: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
    idle_override: Option<Duration>,
) -> Result<Response, AppError> {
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
    } = authenticate_ws_ticket_detailed_pg(&state, Some(ticket), WsScope::Exec, workspace_id)
        .await?;
    verify_ws_ticket_target(ticket_target.as_deref(), &[container_id.trim()])?;

    let policy = PolicyEngine::load(&state, workspace_id, &auth_user, api_key_max_role).await?;
    let exec_user = match query
        .user
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw_user) => {
            if !is_valid_container_exec_user(raw_user) {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "invalid container exec user specification",
                ));
            }
            Some(raw_user.to_owned())
        }
        None => None,
    };
    let legacy_min_role = if exec_user.is_some() {
        WorkspaceRole::Admin
    } else {
        WorkspaceRole::Operator
    };
    policy.require_any_scope(Capability::DockerExec, legacy_min_role)?;
    if exec_user.is_some() {
        policy.require_workspace_admin()?;
    }
    let used_totp_step_up = require_ws_step_up_or_solo_admin(
        &state,
        workspace_id,
        &auth_user,
        role,
        step_up_verified,
        solo_admin_authorized,
        "container exec",
    )
    .await?;

    let (idle_timeout, hard_cap) = match idle_override {
        Some(override_idle) => (override_idle, state.config.terminal.max_duration),
        None => {
            let ws_policy = load_effective_workspace_policy_for_state(&state, workspace_id).await?;
            let max_dur = Duration::from_secs(ws_policy.terminal_max_duration_secs);
            let idle_dur = Duration::from_secs(ws_policy.terminal_idle_timeout_secs).min(max_dur);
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
    policy
        .require_node_lookup(&state, Capability::DockerExec, node_id, legacy_min_role)
        .await?;
    let (cols, rows) =
        TerminalStreamFrame::clamped_dims(query.cols.unwrap_or(80), query.rows.unwrap_or(24));
    let (cmd_vec, fallback_to_sh) = resolve_exec_shell_cmd(query.cmd.as_deref(), query.shell);
    let container_id_audit = container_id.clone();
    let exec_user_audit = exec_user.clone();
    let cmd = AgentCommand::ExecContainer {
        container_id,
        cmd: cmd_vec,
        cols,
        rows,
        fallback_to_sh,
        user: exec_user,
    };
    cmd.validate()?;

    let stream = state
        .tunnel_hub
        .open_stream_in_workspace(workspace_id, node_id, cmd)
        .await?;

    let actor_uid = auth_user.user_id;
    let session_id = auth_user.ws_session_id();
    let target_id = format!("docker:{node_id}:{container_id_audit}");
    let ws_policy_scope = crate::ws_registry::WsPolicyScope::DockerExec {
        node_id,
        require_admin: exec_user_audit.is_some(),
    };
    let cancel = state.shutdown.child_token();
    let (session_uuid, ws_guard) = state.active_ws.register_scoped(
        workspace_id,
        actor_uid,
        session_id,
        ws_policy_scope.clone(),
        api_key_max_role,
        cancel.clone(),
    );

    Ok(ws.on_upgrade(move |mut socket| async move {
        let _ws_guard = ws_guard;
        if let Err(err) = record_exec_ws_audit(
            &state,
            ExecWsAudit {
                workspace_id,
                actor_user_id: actor_uid,
                request_id: meta.request_id,
                ip_addr: meta.ip_addr,
                step_up: used_totp_step_up,
                action: "exec.opened",
                target_id: &target_id,
                metadata: json!({
                    "runtime": "docker",
                    "node_id": node_id,
                    "container_id": container_id_audit,
                    "exec_user": exec_user_audit,
                }),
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
                policy_check: Some((ws_policy_scope, api_key_max_role)),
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
            "exec_user": exec_user_audit,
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
                step_up: used_totp_step_up,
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

#[derive(Clone, Copy)]
pub(crate) struct OwnedAuditCtx {
    pub workspace_id: WorkspaceId,
    pub actor_user_id: UserId,
    pub request_id: Option<uuid::Uuid>,
    pub ip_addr: Option<IpAddr>,
}

impl From<&RequestAuditCtx> for OwnedAuditCtx {
    fn from(ctx: &RequestAuditCtx) -> Self {
        Self {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: ctx.auth.user_id,
            request_id: ctx.req_id.as_uuid(),
            ip_addr: ctx.ip_addr,
        }
    }
}

pub(crate) async fn release_docker_lease_with_warn(
    pool: &sqlx::PgPool,
    key: &str,
    owner: uuid::Uuid,
) {
    if let Err(err) = crate::ephemeral::release_lease_async(pool, key, owner).await {
        tracing::warn!(error = ?err, %key, %owner, "failed releasing docker ops lease");
    }
}

pub(crate) async fn rollback_with_warn(tx: sqlx::Transaction<'_, sqlx::Postgres>, ctx: &str) {
    if let Err(err) = tx.rollback().await {
        tracing::warn!(error = ?err, ctx, "docker ops transaction rollback failed");
    }
}

pub(crate) fn map_docker_ops_agent_err(code: ErrorCode, raw_message: &str) -> AppError {
    let msg = common::InStreamRedactor::redact_str(raw_message);
    match code {
        ErrorCode::InvalidInput
        | ErrorCode::Forbidden
        | ErrorCode::NotFound
        | ErrorCode::Conflict
        | ErrorCode::UnprocessableEntity
        | ErrorCode::RateLimited
        | ErrorCode::UpstreamTimeout
        | ErrorCode::InternalError => AppError::new(code, msg),
        _ => AppError::new(ErrorCode::AgentUnreachable, msg),
    }
}

pub(crate) fn unexpected_resp_err(other: AgentResponse) -> AppError {
    tracing::warn!(?other, "unexpected agent response kind");
    AppError::new(
        ErrorCode::AgentUnreachable,
        "unexpected response payload returned by edge agent",
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use common::ContainerShellPreset;

    #[test]
    fn resolve_exec_shell_cmd_maps_presets_and_preserves_explicit_cmd() {
        assert_eq!(
            resolve_exec_shell_cmd(None, Some(ContainerShellPreset::Auto)),
            (vec!["/bin/bash".to_owned(), "-i".to_owned()], true)
        );
        assert_eq!(
            resolve_exec_shell_cmd(None, Some(ContainerShellPreset::Bash)),
            (vec!["/bin/bash".to_owned(), "-i".to_owned()], false)
        );
        assert_eq!(
            resolve_exec_shell_cmd(None, Some(ContainerShellPreset::Sh)),
            (vec!["/bin/sh".to_owned(), "-i".to_owned()], false)
        );
        assert_eq!(
            resolve_exec_shell_cmd(None, None),
            (vec!["/bin/sh".to_owned(), "-i".to_owned()], false)
        );
        // Explicit `?cmd=` overrides preset cleanly with `fallback_to_sh = false`.
        assert_eq!(
            resolve_exec_shell_cmd(Some("  /bin/ash -l  "), Some(ContainerShellPreset::Auto)),
            (vec!["/bin/ash".to_owned(), "-l".to_owned()], false)
        );
    }
}
