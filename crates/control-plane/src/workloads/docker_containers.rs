//! Docker Container Lifecycle (`start`, `stop`, guarded `remove`) and Scrubbed Logs REST handlers.

use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use common::{
    AgentCommand, AgentResponse, Capability, DEFAULT_CONTAINER_LOG_TAIL_LINES,
    DEFAULT_CONTAINER_STOP_TIMEOUT_SECS, ErrorCode, InStreamRedactor, NodeId,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::AppState;
use crate::approvals::ACTION_DOCKER_CONTAINER_REMOVE;
use crate::auth::policy::PolicyEngine;
use crate::auth::{AuthUser, WorkspaceContext, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;
use crate::workloads::docker::{DEFAULT_RPC_TIMEOUT, DockerWorkloadsAdapter};
use crate::workloads::docker_exec::{map_agent_err, map_command_ok, unexpected_resp_err};
use crate::workloads::docker_resources::authorize_and_consume_destructive_gates;
use crate::workloads::rbac_scope::{
    RequestAuditCtx, resolve_scoped_single_docker_node_with_policy,
};

const STEP_UP_DOCKER_CONTAINER_REMOVE: &str = "docker.container.remove";

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartContainerQuery {
    #[serde(default)]
    pub node_id: Option<NodeId>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StopContainerQuery {
    #[serde(default)]
    pub node_id: Option<NodeId>,
    #[serde(default)]
    pub timeout_secs: Option<u16>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoveContainerQuery {
    #[serde(default)]
    pub node_id: Option<NodeId>,
    #[serde(default)]
    pub force: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContainerLogsQuery {
    #[serde(default)]
    pub node_id: Option<NodeId>,
    #[serde(default, alias = "tail_lines")]
    pub tail: Option<u16>,
}

const DEFAULT_STREAM_DOCKER_LOGS_TAIL: u32 = 200;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamContainerLogsQuery {
    #[serde(default)]
    pub node_id: Option<NodeId>,
    #[serde(default, alias = "tail_lines")]
    pub tail: Option<u32>,
    #[serde(default)]
    pub timestamps: Option<bool>,
    #[serde(default)]
    pub follow: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DockerContainerLogsDto {
    pub container_id: String,
    pub lines: Vec<String>,
    pub truncated: bool,
}

/// Supports both `?node_id=<uuid>` (existing convention) and `<node_uuid>:<container_id>` path form,
/// rejecting conflicting explicit `query_node_id` vs composite path prefix fail-closed (`400 INVALID_INPUT`).
fn parse_container_and_node(
    raw_id: &str,
    query_node_id: Option<NodeId>,
) -> Result<(Option<NodeId>, String), AppError> {
    if let Some((prefix, rest)) = raw_id.split_once(':')
        && let Ok(path_node) = prefix.parse::<NodeId>()
        && !rest.trim().is_empty()
    {
        if query_node_id.is_some_and(|q| q != path_node) {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "node_id conflicts with composite container id",
            ));
        }
        return Ok((Some(path_node), rest.to_owned()));
    }
    Ok((query_node_id, raw_id.to_owned()))
}

async fn write_container_audit(
    state: &AppState,
    ctx: &RequestAuditCtx,
    step_up: bool,
    action: &str,
    target_id: &str,
    metadata: serde_json::Value,
) -> Result<(), AppError> {
    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up,
            action,
            target_type: "docker_container",
            target_id,
            metadata,
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// `POST /api/v1/workloads/docker/containers/{id}/start` (`operator+`).
#[tracing::instrument(skip(state, ctx, query_res), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, container = %raw_id))]
pub async fn start_docker_container(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    query_res: Result<Query<StartContainerQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::DockerWrite, WorkspaceRole::Operator)?;
    let Query(query) = query_res.map_err(|rej| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid start container query: {}", rej.body_text()),
        )
    })?;
    let (explicit_node, container_id) = parse_container_and_node(&raw_id, query.node_id)?;
    let cmd = AgentCommand::StartContainer {
        container_id: container_id.clone(),
    };
    cmd.validate()?;

    let adapter = DockerWorkloadsAdapter::new(state.clone());
    let node_id = resolve_scoped_single_docker_node_with_policy(
        &adapter,
        &state,
        &ctx.policy,
        Capability::DockerWrite,
        WorkspaceRole::Operator,
        explicit_node,
    )
    .await?;
    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(ctx.ws.workspace_id, node_id, cmd, DEFAULT_RPC_TIMEOUT)
        .await?;
    let outcome = map_command_ok(resp)?;

    let target_id = format!("{node_id}:{container_id}");
    write_container_audit(
        &state,
        &ctx,
        false,
        "docker.container.started",
        &target_id,
        json!({ "node_id": node_id, "container_id": container_id }),
    )
    .await?;

    Ok(ok_json(&ctx.req_id, outcome))
}

/// `POST /api/v1/workloads/docker/containers/{id}/pause?node_id=<uuid>` (`operator+`).
#[tracing::instrument(skip(state, ctx, query_res), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, container = %raw_id))]
pub async fn pause_docker_container(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    query_res: Result<Query<StartContainerQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::DockerWrite, WorkspaceRole::Operator)?;
    let Query(query) = query_res.map_err(|rej| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid pause container query: {}", rej.body_text()),
        )
    })?;
    let (explicit_node, container_id) = parse_container_and_node(&raw_id, query.node_id)?;
    let cmd = AgentCommand::PauseContainer {
        container_id: container_id.clone(),
    };
    cmd.validate()?;

    let adapter = DockerWorkloadsAdapter::new(state.clone());
    let node_id = resolve_scoped_single_docker_node_with_policy(
        &adapter,
        &state,
        &ctx.policy,
        Capability::DockerWrite,
        WorkspaceRole::Operator,
        explicit_node,
    )
    .await?;
    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(ctx.ws.workspace_id, node_id, cmd, DEFAULT_RPC_TIMEOUT)
        .await?;
    let _payload = map_command_ok(resp)?;

    let target_id = format!("{node_id}:{container_id}");
    write_container_audit(
        &state,
        &ctx,
        false,
        "docker.container.paused",
        &target_id,
        json!({ "node_id": node_id, "container_id": container_id }),
    )
    .await?;

    Ok(ok_json(
        &ctx.req_id,
        json!({ "container_id": container_id, "status": "paused" }),
    ))
}

/// `POST /api/v1/workloads/docker/containers/{id}/unpause?node_id=<uuid>` (`operator+`).
#[tracing::instrument(skip(state, ctx, query_res), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, container = %raw_id))]
pub async fn unpause_docker_container(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    query_res: Result<Query<StartContainerQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::DockerWrite, WorkspaceRole::Operator)?;
    let Query(query) = query_res.map_err(|rej| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid unpause container query: {}", rej.body_text()),
        )
    })?;
    let (explicit_node, container_id) = parse_container_and_node(&raw_id, query.node_id)?;
    let cmd = AgentCommand::UnpauseContainer {
        container_id: container_id.clone(),
    };
    cmd.validate()?;

    let adapter = DockerWorkloadsAdapter::new(state.clone());
    let node_id = resolve_scoped_single_docker_node_with_policy(
        &adapter,
        &state,
        &ctx.policy,
        Capability::DockerWrite,
        WorkspaceRole::Operator,
        explicit_node,
    )
    .await?;
    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(ctx.ws.workspace_id, node_id, cmd, DEFAULT_RPC_TIMEOUT)
        .await?;
    let _payload = map_command_ok(resp)?;

    let target_id = format!("{node_id}:{container_id}");
    write_container_audit(
        &state,
        &ctx,
        false,
        "docker.container.unpaused",
        &target_id,
        json!({ "node_id": node_id, "container_id": container_id }),
    )
    .await?;

    Ok(ok_json(
        &ctx.req_id,
        json!({ "container_id": container_id, "status": "running" }),
    ))
}

/// `GET /api/v1/workloads/docker/containers/{id}/stats?node_id=<uuid>` (`viewer+`).
#[tracing::instrument(skip(state, query_res), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, container = %raw_id))]
pub async fn get_docker_container_stats(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Path(raw_id): Path<String>,
    query_res: Result<Query<StartContainerQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::DockerRead, WorkspaceRole::Viewer)?;
    let Query(query) = query_res.map_err(|rej| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid container stats query: {}", rej.body_text()),
        )
    })?;
    let (explicit_node, container_id) = parse_container_and_node(&raw_id, query.node_id)?;
    let cmd = AgentCommand::InspectContainerLiveStats {
        container_id: Some(container_id.clone()),
    };
    cmd.validate()?;

    let adapter = DockerWorkloadsAdapter::new(state.clone());
    let node_id = resolve_scoped_single_docker_node_with_policy(
        &adapter,
        &state,
        &policy,
        Capability::DockerRead,
        WorkspaceRole::Viewer,
        explicit_node,
    )
    .await?;
    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(ws.workspace_id, node_id, cmd, DEFAULT_RPC_TIMEOUT)
        .await?;
    match resp {
        AgentResponse::ContainerLiveStats(snapshot) => {
            let matched = snapshot
                .containers
                .iter()
                .find(|c| {
                    c.container_id == container_id
                        || c.container_id.starts_with(&container_id)
                        || c.name.trim_start_matches('/') == container_id
                })
                .cloned()
                .or_else(|| {
                    if snapshot.containers.len() == 1 {
                        snapshot.containers.into_iter().next()
                    } else {
                        None
                    }
                })
                .ok_or_else(|| {
                    AppError::new(
                        ErrorCode::NotFound,
                        format!("container '{container_id}' live stats not found"),
                    )
                })?;
            Ok(ok_json(&req_id, matched))
        }
        AgentResponse::Error { code, message } => {
            Err(map_agent_err(code, &InStreamRedactor::redact_str(&message)))
        }
        other => Err(unexpected_resp_err(other)),
    }
}

/// `POST /api/v1/workloads/docker/containers/{id}/stop?timeout_secs=10` (`operator+`).
#[tracing::instrument(skip(state, ctx, query_res), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, container = %raw_id))]
pub async fn stop_docker_container(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    query_res: Result<Query<StopContainerQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::DockerWrite, WorkspaceRole::Operator)?;
    let Query(query) = query_res.map_err(|rej| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid stop container query: {}", rej.body_text()),
        )
    })?;
    let (explicit_node, container_id) = parse_container_and_node(&raw_id, query.node_id)?;
    let timeout_secs = query
        .timeout_secs
        .unwrap_or(DEFAULT_CONTAINER_STOP_TIMEOUT_SECS);
    let cmd = AgentCommand::StopContainer {
        container_id: container_id.clone(),
        timeout_secs,
    };
    cmd.validate()?;

    let adapter = DockerWorkloadsAdapter::new(state.clone());
    let node_id = resolve_scoped_single_docker_node_with_policy(
        &adapter,
        &state,
        &ctx.policy,
        Capability::DockerWrite,
        WorkspaceRole::Operator,
        explicit_node,
    )
    .await?;
    let rpc_timeout = DEFAULT_RPC_TIMEOUT.max(std::time::Duration::from_secs(
        u64::from(timeout_secs).saturating_add(10),
    ));
    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(ctx.ws.workspace_id, node_id, cmd, rpc_timeout)
        .await?;
    let outcome = map_command_ok(resp)?;

    let target_id = format!("{node_id}:{container_id}");
    write_container_audit(
        &state,
        &ctx,
        false,
        "docker.container.stopped",
        &target_id,
        json!({
            "node_id": node_id,
            "container_id": container_id,
            "timeout_secs": timeout_secs,
        }),
    )
    .await?;

    Ok(ok_json(&ctx.req_id, outcome))
}

/// `DELETE /api/v1/workloads/docker/containers/{id}?force=false` (`admin` + Step-Up `docker.container.remove` + 4-Eyes).
#[tracing::instrument(skip(state, ctx, query_res), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, container = %raw_id))]
pub async fn remove_docker_container(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    query_res: Result<Query<RemoveContainerQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::DockerWrite, WorkspaceRole::Admin)?;
    ctx.policy.require_workspace_admin()?;
    let Query(query) = query_res.map_err(|rej| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid remove container query: {}", rej.body_text()),
        )
    })?;
    let (explicit_node, container_id) = parse_container_and_node(&raw_id, query.node_id)?;
    let cmd = AgentCommand::RemoveContainer {
        container_id: container_id.clone(),
        force: query.force,
    };
    cmd.validate()?;

    let adapter = DockerWorkloadsAdapter::new(state.clone());
    let node_id = crate::workloads::rbac_scope::resolve_scoped_single_docker_node_with_policy(
        &adapter,
        &state,
        &ctx.policy,
        Capability::DockerWrite,
        WorkspaceRole::Admin,
        explicit_node,
    )
    .await?;
    let target_binding = format!("{node_id}:{container_id}");
    let used_totp = authorize_and_consume_destructive_gates(
        &state,
        &ctx,
        STEP_UP_DOCKER_CONTAINER_REMOVE,
        ACTION_DOCKER_CONTAINER_REMOVE,
        &target_binding,
        &json!({
            "node_id": node_id,
            "container_id": container_id,
            "force": query.force,
        }),
    )
    .await?;

    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(ctx.ws.workspace_id, node_id, cmd, DEFAULT_RPC_TIMEOUT)
        .await?;
    let outcome = map_command_ok(resp)?;

    write_container_audit(
        &state,
        &ctx,
        used_totp,
        "docker.container.removed",
        &target_binding,
        json!({
            "node_id": node_id,
            "container_id": container_id,
            "force": query.force,
        }),
    )
    .await?;

    Ok(ok_json(&ctx.req_id, outcome))
}

/// `GET /api/v1/workloads/docker/containers/{id}/logs?tail=200` (`viewer+`, every line scrubbed via `InStreamRedactor`).
#[tracing::instrument(skip(state, query_res), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, container = %raw_id))]
pub async fn get_docker_container_logs(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Path(raw_id): Path<String>,
    query_res: Result<Query<ContainerLogsQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::DockerRead, WorkspaceRole::Viewer)?;
    let Query(query) = query_res.map_err(|rej| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid container logs query: {}", rej.body_text()),
        )
    })?;
    let (explicit_node, container_id) = parse_container_and_node(&raw_id, query.node_id)?;
    let tail_lines = query.tail.unwrap_or(DEFAULT_CONTAINER_LOG_TAIL_LINES);
    let cmd = AgentCommand::ReadContainerLogs {
        container_id: container_id.clone(),
        tail_lines,
    };
    cmd.validate()?;

    let adapter = DockerWorkloadsAdapter::new(state.clone());
    let node_id = resolve_scoped_single_docker_node_with_policy(
        &adapter,
        &state,
        &policy,
        Capability::DockerRead,
        WorkspaceRole::Viewer,
        explicit_node,
    )
    .await?;
    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(ws.workspace_id, node_id, cmd, DEFAULT_RPC_TIMEOUT)
        .await?;

    let (resp_cid, raw_lines, truncated) = match resp {
        AgentResponse::ContainerLogs {
            container_id: cid,
            lines,
            truncated,
        } => (cid, lines, truncated),
        AgentResponse::Error { code, message } => {
            return Err(map_agent_err(code, &InStreamRedactor::redact_str(&message)));
        }
        other => return Err(unexpected_resp_err(other)),
    };

    let lines = raw_lines
        .into_iter()
        .map(|l| InStreamRedactor::redact_str(&l))
        .collect();

    Ok(ok_json(
        &req_id,
        DockerContainerLogsDto {
            container_id: resp_cid,
            lines,
            truncated,
        },
    ))
}

/// `GET /api/v1/workloads/docker/containers/{id}/logs/stream?node_id=...&tail=200&timestamps=true&follow=true` (`viewer+`, timeout-exempt SSE).
/// Dropping the SSE client immediately sends `FrameKind::StreamClose` so the edge agent drops the Docker log stream.
#[tracing::instrument(skip(state, query_res), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, container = %raw_id))]
pub async fn stream_docker_container_logs(
    State(state): State<AppState>,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Path(raw_id): Path<String>,
    query_res: Result<Query<StreamContainerLogsQuery>, QueryRejection>,
) -> Result<Response, AppError> {
    policy.require_any_scope(Capability::DockerRead, WorkspaceRole::Viewer)?;
    let Query(query) = query_res.map_err(|rej| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid container log stream query: {}", rej.body_text()),
        )
    })?;
    let (explicit_node, container_id) = parse_container_and_node(&raw_id, query.node_id)?;
    let cmd = AgentCommand::StreamDockerLogs {
        container_id,
        tail: query.tail.unwrap_or(DEFAULT_STREAM_DOCKER_LOGS_TAIL),
        timestamps: query.timestamps.unwrap_or(true),
        follow: query.follow.unwrap_or(true),
    };
    cmd.validate()?;

    let adapter = DockerWorkloadsAdapter::new(state.clone());
    let node_id = resolve_scoped_single_docker_node_with_policy(
        &adapter,
        &state,
        &policy,
        Capability::DockerRead,
        WorkspaceRole::Viewer,
        explicit_node,
    )
    .await?;

    crate::inventory::stream_bridge::bridge_ephemeral_command_sse(
        &state,
        crate::inventory::stream_bridge::EphemeralStreamTarget {
            pool: crate::inventory::StreamPoolKind::ReadSse,
            workspace_id: ws.workspace_id,
            auth: &auth,
            node_id,
        },
        cmd,
        Vec::new(),
    )
    .await
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn parse_container_and_node_supports_query_and_composite_path() {
        let nid = NodeId::new_v4();
        let (parsed_n, cid) = parse_container_and_node(&format!("{nid}:abc123def"), None).unwrap();
        assert_eq!(parsed_n, Some(nid));
        assert_eq!(cid, "abc123def");

        let other = NodeId::new_v4();
        let (parsed_n2, cid2) = parse_container_and_node("abc123def", Some(other)).unwrap();
        assert_eq!(parsed_n2, Some(other));
        assert_eq!(cid2, "abc123def");

        // Matching query node_id + composite prefix succeeds idempotently (strips prefix).
        let (parsed_same, cid_same) =
            parse_container_and_node(&format!("{nid}:abc123def"), Some(nid)).unwrap();
        assert_eq!(parsed_same, Some(nid));
        assert_eq!(cid_same, "abc123def");

        // Mismatched query node_id vs composite prefix fails closed with 400 INVALID_INPUT.
        let conflict =
            parse_container_and_node(&format!("{nid}:abc123def"), Some(other)).unwrap_err();
        assert_eq!(conflict.code(), ErrorCode::InvalidInput);
    }
}
