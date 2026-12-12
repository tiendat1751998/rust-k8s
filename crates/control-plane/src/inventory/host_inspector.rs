//! Host Deep Telemetry & Systemd Unit Discovery REST handlers (`/api/v1/hosts/{id}/{telemetry/deep,systemd/units}`).

use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use common::{
    AgentCommand, AgentResponse, Capability, DEFAULT_HOST_TELEMETRY_PROCESS_LIMIT,
    DEFAULT_SYSTEMD_UNITS_LIMIT, ErrorCode, InStreamRedactor, InspectHostDeepTelemetryRequest,
    ListSystemdUnitsRequest, NodeId, WorkspaceId,
};
use serde::Deserialize;
use serde_json::json;

use crate::AppState;
use crate::auth::rbac::WorkspaceRole;
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::ok_json;
use crate::workloads::docker_exec::{map_agent_err, unexpected_resp_err};
use crate::workloads::rbac_scope::RequestAuditCtx;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeepTelemetryQuery {
    #[serde(default)]
    pub process_limit: Option<u16>,
    #[serde(default)]
    pub include_containers: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListSystemdUnitsQuery {
    #[serde(default)]
    pub search: Option<String>,
    #[serde(default)]
    pub limit: Option<u16>,
}

pub(crate) async fn load_workspace_node_hostname(
    state: &AppState,
    workspace_id: WorkspaceId,
    node_id: NodeId,
) -> Result<String, AppError> {
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let hostname: Option<String> =
        sqlx::query_scalar("SELECT hostname FROM nodes WHERE id = $1 AND workspace_id = $2")
            .bind(node_id.as_uuid())
            .bind(workspace_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await?;
    tx.commit().await?;
    hostname.ok_or_else(|| AppError::new(ErrorCode::NotFound, "node not found"))
}

pub(crate) async fn record_host_inspection_audit(
    state: &AppState,
    ctx: &RequestAuditCtx,
    node_id: NodeId,
    action: &str,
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
            step_up: false,
            action,
            target_type: "node",
            target_id: &node_id.to_string(),
            metadata,
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// `GET /api/v1/hosts/{id}/telemetry/deep` (`viewer+`) — Live `/proc`, mounts, NICs, ports, top processes, and container stats.
#[tracing::instrument(skip(state, ctx, query_res), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn get_host_deep_telemetry(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    query_res: Result<Query<DeepTelemetryQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    let node_id: NodeId = raw_id.parse()?;
    ctx.policy
        .require_node_lookup(
            &state,
            Capability::HostsRead,
            node_id,
            WorkspaceRole::Viewer,
        )
        .await?;
    let Query(query) = query_res.map_err(|rej| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid deep telemetry query: {}", rej.body_text()),
        )
    })?;

    let req = InspectHostDeepTelemetryRequest {
        process_limit: query
            .process_limit
            .unwrap_or(DEFAULT_HOST_TELEMETRY_PROCESS_LIMIT),
        include_containers: query.include_containers.unwrap_or(true),
    };
    req.validate()?;

    let hostname = load_workspace_node_hostname(&state, ctx.ws.workspace_id, node_id).await?;
    let cmd = AgentCommand::InspectHostDeepTelemetry(req);
    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ctx.ws.workspace_id,
            node_id,
            cmd,
            state.config.timings.host_ops_rpc_timeout(),
        )
        .await?;

    let mut snapshot = match resp {
        AgentResponse::HostDeepTelemetry(snap) => *snap,
        AgentResponse::Error { code, message } => {
            return Err(map_agent_err(code, &InStreamRedactor::redact_str(&message)));
        }
        other => return Err(unexpected_resp_err(other)),
    };
    snapshot.redact_in_place();
    snapshot.validate()?;

    record_host_inspection_audit(
        &state,
        &ctx,
        node_id,
        "host.telemetry.deep_inspected",
        json!({
            "hostname": hostname,
            "process_limit": req.process_limit,
            "include_containers": req.include_containers,
            "docker_available": snapshot.docker_available,
            "processes_count": snapshot.top_processes.len(),
            "containers_count": snapshot.containers.len(),
        }),
    )
    .await?;

    Ok(ok_json(&ctx.req_id, snapshot))
}

/// `GET /api/v1/hosts/{id}/systemd/units` (`viewer+`) — Live systemd service unit discovery with policy flags.
#[tracing::instrument(skip(state, ctx, query_res), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn list_host_systemd_units(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    query_res: Result<Query<ListSystemdUnitsQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    let node_id: NodeId = raw_id.parse()?;
    ctx.policy
        .require_node_lookup(
            &state,
            Capability::HostsRead,
            node_id,
            WorkspaceRole::Viewer,
        )
        .await?;
    let Query(query) = query_res.map_err(|rej| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid systemd units query: {}", rej.body_text()),
        )
    })?;

    let req = ListSystemdUnitsRequest {
        search: query
            .search
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        limit: query.limit.unwrap_or(DEFAULT_SYSTEMD_UNITS_LIMIT),
    };
    req.validate()?;

    let hostname = load_workspace_node_hostname(&state, ctx.ws.workspace_id, node_id).await?;
    let cmd = AgentCommand::ListSystemdUnits(req.clone());
    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ctx.ws.workspace_id,
            node_id,
            cmd,
            state.config.timings.host_ops_rpc_timeout(),
        )
        .await?;

    let mut snapshot = match resp {
        AgentResponse::SystemdUnitsList(snap) => snap,
        AgentResponse::Error { code, message } => {
            return Err(map_agent_err(code, &InStreamRedactor::redact_str(&message)));
        }
        other => return Err(unexpected_resp_err(other)),
    };
    snapshot.redact_in_place();
    snapshot.validate()?;

    record_host_inspection_audit(
        &state,
        &ctx,
        node_id,
        "host.systemd.units_listed",
        json!({
            "hostname": hostname,
            "search": req.search,
            "total_matched": snapshot.total_matched,
            "returned": snapshot.units.len(),
            "truncated": snapshot.truncated,
        }),
    )
    .await?;

    Ok(ok_json(&ctx.req_id, snapshot))
}
