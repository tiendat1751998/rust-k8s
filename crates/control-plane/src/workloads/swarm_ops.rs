//! Stage 9 Full Docker Swarm Operations REST & SSE handlers (`/api/v1/workloads/swarm/*`).
//!
//! Covers Swarm service task listing, rolling updates/rollbacks (with zero plaintext env/registry
//! leakage in logs or audit rows), timeout-exempt SSE log streaming, and node availability
//! (`active` / `pause` / `drain`) guarded by `v14` 4-Eyes + automatic `auto_drain` maintenance windows.

use core::fmt;
use std::collections::BTreeMap;

use axum::Json;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use common::{
    AgentCommand, AgentResponse, Capability, ClusterId, ContainerEnvSecret,
    DEFAULT_SWARM_SERVICE_LOG_TAIL_LINES, EphemeralRegistryAuth, ErrorCode, InStreamRedactor,
    MAX_SWARM_WARNING_LEN, MAX_SWARM_WARNINGS, NodeId, SwarmNodeAvailability, SwarmTaskSummary,
    UpdateSwarmServiceRequest, UserId, WorkspaceId, validate_swarm_tasks,
};
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::AppState;
use crate::alerts::maintenance_windows::{
    MaintenanceScopeKind, MaintenanceSourceKind, begin_auto_maintenance_window,
    cancel_active_auto_windows_for_target, end_auto_maintenance_window,
};
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{
    ACTION_SWARM_NODE_AVAILABILITY, build_swarm_node_availability_approval_payload,
    canonical_payload_sha256,
};
use crate::auth::policy::{PolicyEngine, PolicyResource};
use crate::auth::{AuthUser, StepUpVerified, WorkspaceContext, WorkspaceRole};
use crate::db::begin_workspace_tx;
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;
use crate::inventory::StreamPoolKind;
use crate::inventory::stream_bridge::{EphemeralStreamTarget, bridge_ephemeral_command_sse};
use crate::workloads::docker::{DEFAULT_RPC_TIMEOUT, DockerWorkloadsAdapter};
use crate::workloads::docker_exec::{map_agent_err, unexpected_resp_err};
use crate::workloads::rbac_scope::{
    RequestAuditCtx, consume_governance_gates_in_tx, record_workload_audit,
    resolve_scoped_single_docker_node_with_policy,
};
use crate::workloads::registries::{
    decrypt_registries_outside_tx, validate_registry_server_address,
};

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmNodeScopeQuery {
    #[serde(default)]
    pub node_id: Option<NodeId>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamSwarmServiceLogsQuery {
    #[serde(default)]
    pub node_id: Option<NodeId>,
    #[serde(default, alias = "tail")]
    pub tail_lines: Option<u32>,
    #[serde(default)]
    pub follow: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateSwarmServiceHttpRequest {
    #[serde(default)]
    pub node_id: Option<NodeId>,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub replicas: Option<u16>,
    #[serde(default)]
    pub force_update: bool,
    #[serde(default)]
    pub rollback: bool,
    #[serde(default)]
    pub env: Option<Vec<ContainerEnvSecret>>,
    #[serde(default)]
    pub labels: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub registry_id: Option<Uuid>,
    #[serde(default)]
    pub registry: Option<EphemeralRegistryAuth>,
}

impl fmt::Debug for UpdateSwarmServiceHttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdateSwarmServiceHttpRequest")
            .field("node_id", &self.node_id)
            .field("image", &self.image)
            .field("replicas", &self.replicas)
            .field("force_update", &self.force_update)
            .field("rollback", &self.rollback)
            .field("env_count", &self.env.as_ref().map(Vec::len))
            .field("labels_count", &self.labels.as_ref().map(BTreeMap::len))
            .field("registry_id", &self.registry_id)
            .field("registry", &self.registry.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetSwarmNodeAvailabilityRequest {
    #[serde(default)]
    pub node_id: Option<NodeId>,
    pub availability: SwarmNodeAvailability,
}

#[derive(Debug, Clone, Serialize)]
pub struct SwarmServiceTasksResponse {
    pub node_id: NodeId,
    pub service_id: String,
    pub tasks: Vec<SwarmTaskSummary>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SwarmServiceUpdatedResponse {
    pub node_id: NodeId,
    pub service_id: String,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SwarmNodeAvailabilityResponse {
    pub node_id: NodeId,
    pub target_node: String,
    pub availability: SwarmNodeAvailability,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub maintenance_window_id: Option<Uuid>,
    pub cancelled_auto_windows: u64,
}

/// Supports both `?node_id=<uuid>` and composite `<node_uuid>:<target_id>` path form, rejecting
/// conflicting explicit `node_id` values fail-closed (`400 INVALID_INPUT`).
fn parse_target_and_node(
    raw_id: &str,
    query_node_id: Option<NodeId>,
    body_node_id: Option<NodeId>,
    label: &str,
) -> Result<(Option<NodeId>, String), AppError> {
    if let (Some(q), Some(b)) = (query_node_id, body_node_id)
        && q != b
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("query node_id conflicts with request body node_id for {label}"),
        ));
    }
    let explicit = body_node_id.or(query_node_id);
    if let Some((prefix, rest)) = raw_id.split_once(':')
        && let Ok(path_node) = prefix.parse::<NodeId>()
        && !rest.trim().is_empty()
    {
        if explicit.is_some_and(|n| n != path_node) {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("node_id conflicts with composite {label}"),
            ));
        }
        return Ok((Some(path_node), rest.trim().to_owned()));
    }
    Ok((explicit, raw_id.trim().to_owned()))
}

fn auto_drain_duration_secs(state: &AppState) -> i32 {
    i32::try_from(state.config.auto_maintenance_drain_duration.as_secs()).unwrap_or(i32::MAX)
}

const MIN_SWARM_SCRUB_LITERAL_LEN: usize = 4;

/// Strictly resolves a Swarm node identifier (UUID or hostname) to a registered `docker_swarm`
/// row in `nodes` sharing the manager's `cluster_id` and authorized under `policy`.
/// Returns `Ok(None)` when the Swarm worker is not enrolled in `nodes` or outside caller policy
/// (NEVER falls back to `manager_node_id`).
async fn lookup_swarm_node_row_id(
    state: &AppState,
    workspace_id: WorkspaceId,
    manager_node_id: NodeId,
    swarm_target_node: &str,
    policy: &PolicyEngine,
    min_role: WorkspaceRole,
) -> Result<Option<NodeId>, AppError> {
    let trimmed = swarm_target_node.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let manager_row =
        sqlx::query("SELECT cluster_id FROM nodes WHERE workspace_id = $1 AND id = $2 LIMIT 1")
            .bind(workspace_id.as_uuid())
            .bind(manager_node_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await?;
    let Some(manager_row) = manager_row else {
        tx.commit().await?;
        return Ok(None);
    };
    let manager_cluster_id: Option<Uuid> = manager_row.try_get("cluster_id")?;

    let matched = if let Ok(parsed_nid) = trimmed.parse::<NodeId>() {
        sqlx::query(
            "SELECT id, cluster_id FROM nodes \
             WHERE workspace_id = $1 \
               AND runtime_kind = 'docker_swarm' \
               AND cluster_id IS NOT DISTINCT FROM $2 \
               AND id = $3 \
             LIMIT 1",
        )
        .bind(workspace_id.as_uuid())
        .bind(manager_cluster_id)
        .bind(parsed_nid.as_uuid())
        .fetch_optional(&mut *tx)
        .await?
    } else {
        sqlx::query(
            "SELECT id, cluster_id FROM nodes \
             WHERE workspace_id = $1 \
               AND runtime_kind = 'docker_swarm' \
               AND cluster_id IS NOT DISTINCT FROM $2 \
               AND lower(hostname) = lower($3) \
             ORDER BY created_at ASC \
             LIMIT 1",
        )
        .bind(workspace_id.as_uuid())
        .bind(manager_cluster_id)
        .bind(trimmed)
        .fetch_optional(&mut *tx)
        .await?
    };
    tx.commit().await?;

    let Some(row) = matched else {
        return Ok(None);
    };
    let matched_id = NodeId::from_uuid(row.try_get::<Uuid, _>("id")?);
    let matched_cluster_id = row
        .try_get::<Option<Uuid>, _>("cluster_id")?
        .map(ClusterId::from_uuid);
    if !policy.allows(
        Capability::DockerWrite,
        PolicyResource::Node {
            node_id: matched_id,
            cluster_id: matched_cluster_id,
        },
        min_role,
    ) {
        return Ok(None);
    }
    Ok(Some(matched_id))
}

fn scrub_swarm_tasks(tasks: Vec<SwarmTaskSummary>) -> Vec<SwarmTaskSummary> {
    tasks
        .into_iter()
        .map(|mut t| {
            t.message = t.message.map(|m| InStreamRedactor::redact_str(&m));
            t.error = t.error.map(|e| InStreamRedactor::redact_str(&e));
            t
        })
        .collect()
}

fn scrub_text_with_literals(raw: &str, literals: &[Zeroizing<String>]) -> String {
    let mut text = InStreamRedactor::redact_str(raw);
    for secret in literals {
        let s = secret.as_str();
        if s.len() >= MIN_SWARM_SCRUB_LITERAL_LEN && text.contains(s) {
            text = text.replace(s, "[REDACTED]");
        }
    }
    text
}

fn scrub_swarm_warnings(warnings: Vec<String>, literals: &[Zeroizing<String>]) -> Vec<String> {
    warnings
        .into_iter()
        .take(MAX_SWARM_WARNINGS)
        .map(|w| {
            scrub_text_with_literals(&w, literals)
                .chars()
                .take(MAX_SWARM_WARNING_LEN)
                .collect()
        })
        .collect()
}

fn validate_inline_swarm_registry(
    state: &AppState,
    mut inline_reg: EphemeralRegistryAuth,
) -> Result<EphemeralRegistryAuth, AppError> {
    let lower_addr = inline_reg.server_address.trim().to_ascii_lowercase();
    if !inline_reg.tls_verify || lower_addr.starts_with("http://") {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "inline registry credentials require HTTPS with tls_verify=true; use an Admin-configured registry_id for insecure registries",
        ));
    }
    inline_reg.server_address =
        validate_registry_server_address(state, &inline_reg.server_address, inline_reg.tls_verify)?;
    Ok(inline_reg)
}

/// `GET /api/v1/workloads/swarm/services/{id}/tasks?node_id=<uuid>` (`docker:read`, `viewer+`).
#[tracing::instrument(skip(state, query_res), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, service = %raw_id))]
pub async fn list_swarm_service_tasks(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Path(raw_id): Path<String>,
    query_res: Result<Query<SwarmNodeScopeQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::DockerRead, WorkspaceRole::Viewer)?;
    let Query(query) = query_res.map_err(|rej| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid swarm tasks query: {}", rej.body_text()),
        )
    })?;
    let (explicit_node, service_id) =
        parse_target_and_node(&raw_id, query.node_id, None, "swarm service id")?;
    let cmd = AgentCommand::ListSwarmTasks {
        service_id: service_id.clone(),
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
    let tasks = match resp {
        AgentResponse::SwarmTasks { tasks } => {
            validate_swarm_tasks(&tasks)?;
            scrub_swarm_tasks(tasks)
        }
        AgentResponse::Error { code, message } => {
            return Err(map_agent_err(code, &InStreamRedactor::redact_str(&message)));
        }
        other => return Err(unexpected_resp_err(other)),
    };

    Ok(ok_json(
        &req_id,
        SwarmServiceTasksResponse {
            node_id,
            service_id,
            tasks,
        },
    ))
}

/// `POST /api/v1/workloads/swarm/services/{id}/update` (`docker:write`, `operator+`, zero secret leakage).
#[tracing::instrument(skip(state, ctx, query_res, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, service = %raw_id))]
pub async fn update_swarm_service(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    query_res: Result<Query<SwarmNodeScopeQuery>, QueryRejection>,
    payload: Result<Json<UpdateSwarmServiceHttpRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::DockerWrite, WorkspaceRole::Operator)?;
    let Query(query) = query_res.map_err(|rej| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid swarm service update query: {}", rej.body_text()),
        )
    })?;
    // Never echo raw JsonRejection text because malformed `env` or `registry` fields may contain secrets.
    let req = payload.map(|Json(v)| v).map_err(|_| {
        AppError::new(
            ErrorCode::InvalidInput,
            "invalid swarm service update JSON payload",
        )
    })?;
    if req.registry_id.is_some() && req.registry.is_some() {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "specify either registry_id or inline registry credentials, not both",
        ));
    }

    let (explicit_node, service_id) =
        parse_target_and_node(&raw_id, query.node_id, req.node_id, "swarm service id")?;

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

    let resolved_registry = if let Some(reg_id) = req.registry_id {
        let mut regs =
            decrypt_registries_outside_tx(&state, ctx.ws.workspace_id, &[reg_id]).await?;
        regs.pop()
    } else if let Some(inline_reg) = req.registry {
        Some(validate_inline_swarm_registry(&state, inline_reg)?)
    } else {
        None
    };

    let mut scrub_literals: Vec<Zeroizing<String>> = Vec::new();
    if let Some(ref env_items) = req.env {
        for item in env_items {
            let v = item.value.expose_secret();
            if v.len() >= MIN_SWARM_SCRUB_LITERAL_LEN {
                scrub_literals.push(Zeroizing::new(v.to_owned()));
            }
        }
    }
    if let Some(ref reg) = resolved_registry
        && reg.secret.len() >= MIN_SWARM_SCRUB_LITERAL_LEN
    {
        scrub_literals.push(reg.secret.clone());
    }

    let mut env_keys: Vec<String> = req
        .env
        .as_ref()
        .map(|items| items.iter().map(|e| e.key.clone()).collect())
        .unwrap_or_default();
    env_keys.sort();
    let label_keys: Vec<String> = req
        .labels
        .as_ref()
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();
    let has_registry = resolved_registry.is_some();
    let audit_image = req.image.clone();
    let audit_replicas = req.replicas;
    let audit_force_update = req.force_update;
    let audit_rollback = req.rollback;

    let wire_req = UpdateSwarmServiceRequest {
        service_id: service_id.clone(),
        image: req.image,
        replicas: req.replicas,
        force_update: req.force_update,
        rollback: req.rollback,
        env: req.env,
        labels: req.labels,
        registry: resolved_registry,
    };
    wire_req.validate()?;
    let cmd = AgentCommand::UpdateSwarmService(wire_req);
    cmd.validate()?;

    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(ctx.ws.workspace_id, node_id, cmd, DEFAULT_RPC_TIMEOUT)
        .await?;
    let (updated_service_id, warnings) = match resp {
        AgentResponse::SwarmServiceUpdated {
            service_id: sid,
            warnings,
        } => (sid, scrub_swarm_warnings(warnings, &scrub_literals)),
        AgentResponse::Error { code, message } => {
            return Err(map_agent_err(
                code,
                &scrub_text_with_literals(&message, &scrub_literals),
            ));
        }
        other => return Err(unexpected_resp_err(other)),
    };

    let target_binding = format!("{node_id}:{updated_service_id}");
    record_workload_audit(
        &state,
        &ctx,
        false,
        "docker.swarm.service.updated",
        "docker_swarm_service",
        &target_binding,
        json!({
            "node_id": node_id,
            "service_id": updated_service_id,
            "image": audit_image,
            "replicas": audit_replicas,
            "force_update": audit_force_update,
            "rollback": audit_rollback,
            "env_keys": env_keys,
            "label_keys": label_keys,
            "has_registry": has_registry,
            "warnings_count": warnings.len(),
        }),
    )
    .await?;

    Ok(ok_json(
        &ctx.req_id,
        SwarmServiceUpdatedResponse {
            node_id,
            service_id: updated_service_id,
            warnings,
        },
    ))
}

/// `GET /api/v1/workloads/swarm/services/{id}/logs/stream?node_id=<uuid>&tail_lines=...&follow=...`
/// (`docker:read`, `viewer+`, timeout-exempt SSE with `ReadSse` quota, session revocation & `InStreamRedactor`).
#[tracing::instrument(skip(state, query_res), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, service = %raw_id))]
pub async fn stream_swarm_service_logs(
    State(state): State<AppState>,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Path(raw_id): Path<String>,
    query_res: Result<Query<StreamSwarmServiceLogsQuery>, QueryRejection>,
) -> Result<Response, AppError> {
    policy.require_any_scope(Capability::DockerRead, WorkspaceRole::Viewer)?;
    let Query(query) = query_res.map_err(|rej| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid swarm log stream query: {}", rej.body_text()),
        )
    })?;
    let (explicit_node, service_id) =
        parse_target_and_node(&raw_id, query.node_id, None, "swarm service id")?;
    let cmd = AgentCommand::StreamSwarmServiceLogs {
        service_id,
        tail_lines: query
            .tail_lines
            .unwrap_or(DEFAULT_SWARM_SERVICE_LOG_TAIL_LINES),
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

    bridge_ephemeral_command_sse(
        &state,
        EphemeralStreamTarget {
            pool: StreamPoolKind::ReadSse,
            workspace_id: ws.workspace_id,
            auth: &auth,
            node_id,
        },
        cmd,
        Vec::new(),
    )
    .await
}

/// `POST /api/v1/workloads/swarm/nodes/{swarm_node_id}/availability`
/// (`drain`/`pause`: `admin` + `StepUpVerified` + `v14` 4-Eyes + `auto_drain` window on `drain`;
/// `active`: `operator+` + cancels active `auto_drain` windows).
#[tracing::instrument(skip(state, ctx, query_res, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, swarm_node = %raw_swarm_node_id))]
pub async fn set_swarm_node_availability(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_swarm_node_id): Path<String>,
    query_res: Result<Query<SwarmNodeScopeQuery>, QueryRejection>,
    payload: Result<Json<SetSwarmNodeAvailabilityRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    let Query(query) = query_res.map_err(|rej| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid swarm availability query: {}", rej.body_text()),
        )
    })?;
    let req = map_json_rejection(payload)?;
    let (explicit_node, target_node) = parse_target_and_node(
        &raw_swarm_node_id,
        query.node_id,
        req.node_id,
        "swarm node id",
    )?;
    let cmd = AgentCommand::SetSwarmNodeAvailability {
        target_node: target_node.clone(),
        availability: req.availability,
    };
    cmd.validate()?;

    let requires_admin_four_eyes = matches!(
        req.availability,
        SwarmNodeAvailability::Drain | SwarmNodeAvailability::Pause
    );
    let min_role = if requires_admin_four_eyes {
        WorkspaceRole::Admin
    } else {
        WorkspaceRole::Operator
    };
    ctx.policy
        .require_any_scope(Capability::DockerWrite, min_role)?;
    if requires_admin_four_eyes {
        ctx.policy.require_workspace_admin()?;
    }

    let adapter = DockerWorkloadsAdapter::new(state.clone());
    let node_id = resolve_scoped_single_docker_node_with_policy(
        &adapter,
        &state,
        &ctx.policy,
        Capability::DockerWrite,
        min_role,
        explicit_node,
    )
    .await?;

    let target_binding = format!("{node_id}:{target_node}");
    let used_totp = if requires_admin_four_eyes {
        let peeked = StepUpVerified::peek_with_governance(
            &state,
            &ctx.headers,
            &ctx.auth,
            ctx.ws,
            Some((ACTION_SWARM_NODE_AVAILABILITY, &target_binding)),
        )
        .await?;
        let approval_payload =
            build_swarm_node_availability_approval_payload(node_id, &target_node, req.availability);
        let approval_sha = canonical_payload_sha256(&approval_payload);
        consume_governance_gates_in_tx(
            &state,
            &ctx,
            ACTION_SWARM_NODE_AVAILABILITY,
            &target_binding,
            Some((ACTION_SWARM_NODE_AVAILABILITY, &approval_sha)),
            peeked.used_totp,
        )
        .await?
    } else {
        false
    };

    let maint_node_id = lookup_swarm_node_row_id(
        &state,
        ctx.ws.workspace_id,
        node_id,
        &target_node,
        &ctx.policy,
        min_role,
    )
    .await?;

    let opened_window_id = if req.availability == SwarmNodeAvailability::Drain {
        if let Some(target_row_id) = maint_node_id {
            let wid = begin_auto_maintenance_window(
                &state.pool,
                ctx.ws.workspace_id,
                MaintenanceScopeKind::Node,
                Some(target_row_id.as_uuid()),
                MaintenanceSourceKind::AutoDrain,
                &format!("Auto-drain Swarm node {target_node}"),
                &format!(
                    "Automatic maintenance window during Swarm node drain (manager={node_id}, swarm_node={target_node})"
                ),
                auto_drain_duration_secs(&state),
                Some(ctx.auth.user_id),
            )
            .await?;
            Some(wid)
        } else {
            None
        }
    } else {
        None
    };

    let rpc_res = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(ctx.ws.workspace_id, node_id, cmd, DEFAULT_RPC_TIMEOUT)
        .await;
    let (updated_target, updated_availability) = match rpc_res {
        Ok(AgentResponse::SwarmNodeAvailabilityUpdated {
            target_node: t,
            availability: a,
        }) => (t, a),
        Ok(AgentResponse::Error { code, message }) => {
            cancel_opened_window_best_effort(&state, ctx.ws.workspace_id, opened_window_id).await;
            return Err(map_agent_err(code, &InStreamRedactor::redact_str(&message)));
        }
        Ok(other) => {
            cancel_opened_window_best_effort(&state, ctx.ws.workspace_id, opened_window_id).await;
            return Err(unexpected_resp_err(other));
        }
        Err(err) => {
            cancel_opened_window_best_effort(&state, ctx.ws.workspace_id, opened_window_id).await;
            return Err(err);
        }
    };

    let mut cancelled_auto_windows = 0u64;
    if updated_availability == SwarmNodeAvailability::Active {
        if let Some(target_row_id) = maint_node_id {
            cancelled_auto_windows = cancelled_auto_windows.saturating_add(
                cancel_active_auto_windows_for_target(
                    &state.pool,
                    ctx.ws.workspace_id,
                    MaintenanceScopeKind::Node,
                    Some(target_row_id.as_uuid()),
                    MaintenanceSourceKind::AutoDrain,
                )
                .await?,
            );
        }
        if updated_target != target_node
            && let Some(alt_node_id) = lookup_swarm_node_row_id(
                &state,
                ctx.ws.workspace_id,
                node_id,
                &updated_target,
                &ctx.policy,
                min_role,
            )
            .await?
            && Some(alt_node_id) != maint_node_id
        {
            cancelled_auto_windows = cancelled_auto_windows.saturating_add(
                cancel_active_auto_windows_for_target(
                    &state.pool,
                    ctx.ws.workspace_id,
                    MaintenanceScopeKind::Node,
                    Some(alt_node_id.as_uuid()),
                    MaintenanceSourceKind::AutoDrain,
                )
                .await?,
            );
        }
    }

    record_workload_audit(
        &state,
        &ctx,
        used_totp,
        "docker.swarm.node.availability_updated",
        "docker_swarm_node",
        &target_binding,
        json!({
            "node_id": node_id,
            "target_node": updated_target,
            "availability": updated_availability,
            "maintenance_node_id": maint_node_id,
            "maintenance_window_id": opened_window_id,
            "cancelled_auto_windows": cancelled_auto_windows,
        }),
    )
    .await?;

    Ok(ok_json(
        &ctx.req_id,
        SwarmNodeAvailabilityResponse {
            node_id,
            target_node: updated_target,
            availability: updated_availability,
            maintenance_window_id: opened_window_id,
            cancelled_auto_windows,
        },
    ))
}

/// Attaches a bounded `auto_drain` maintenance window around legacy `POST /api/v1/hosts/{id}/drain`
/// for `RuntimeKind::DockerSwarm`, cancelling immediately if the drain RPC fails.
pub(crate) async fn drain_swarm_node_with_auto_maintenance(
    state: &AppState,
    workspace_id: WorkspaceId,
    node_id: NodeId,
    hostname: &str,
    actor_id: UserId,
) -> Result<(), AppError> {
    let window_id = begin_auto_maintenance_window(
        &state.pool,
        workspace_id,
        MaintenanceScopeKind::Node,
        Some(node_id.as_uuid()),
        MaintenanceSourceKind::AutoDrain,
        &format!("Auto-drain Swarm host {hostname}"),
        &format!(
            "Automatic maintenance window during legacy Swarm host drain (node_id={node_id}, host={hostname})"
        ),
        auto_drain_duration_secs(state),
        Some(actor_id),
    )
    .await?;
    let res = DockerWorkloadsAdapter::new(state.clone())
        .drain_swarm_node(workspace_id, node_id)
        .await;
    if let Err(err) = res {
        cancel_opened_window_best_effort(state, workspace_id, Some(window_id)).await;
        return Err(err);
    }
    Ok(())
}

async fn cancel_opened_window_best_effort(
    state: &AppState,
    workspace_id: WorkspaceId,
    window_id: Option<Uuid>,
) {
    let Some(wid) = window_id else {
        return;
    };
    if let Err(err) = end_auto_maintenance_window(&state.pool, workspace_id, wid).await {
        tracing::warn!(
            workspace_id = %workspace_id,
            window_id = %wid,
            error = ?err,
            "failed cancelling auto_drain maintenance window after Swarm RPC failure"
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use secrecy::SecretString;
    use zeroize::Zeroizing;

    use super::*;

    #[test]
    fn parse_target_and_node_handles_query_body_composite_and_conflicts() {
        let n1 = NodeId::new_v4();
        let n2 = NodeId::new_v4();

        assert_eq!(
            parse_target_and_node(&format!("{n1}:web_svc"), None, None, "svc").unwrap(),
            (Some(n1), "web_svc".to_owned())
        );
        assert_eq!(
            parse_target_and_node(&format!("{n1}:web_svc"), Some(n1), Some(n1), "svc").unwrap(),
            (Some(n1), "web_svc".to_owned())
        );
        assert_eq!(
            parse_target_and_node("web_svc", Some(n1), None, "svc").unwrap(),
            (Some(n1), "web_svc".to_owned())
        );
        assert_eq!(
            parse_target_and_node("web_svc", None, Some(n2), "svc").unwrap(),
            (Some(n2), "web_svc".to_owned())
        );

        // Conflicting query vs body or composite vs query MUST fail closed with 400.
        assert_eq!(
            parse_target_and_node("web_svc", Some(n1), Some(n2), "svc")
                .unwrap_err()
                .code(),
            ErrorCode::InvalidInput
        );
        assert_eq!(
            parse_target_and_node(&format!("{n1}:web_svc"), Some(n2), None, "svc")
                .unwrap_err()
                .code(),
            ErrorCode::InvalidInput
        );
    }

    #[test]
    fn update_swarm_http_request_debug_redacts_env_and_registry() {
        let env_secret = [concat!("sw_http_", "env_"), "secret99"].concat();
        let reg_secret = [concat!("sw_http_", "reg_"), "secret88"].concat();
        let req = UpdateSwarmServiceHttpRequest {
            node_id: Some(NodeId::new_v4()),
            image: Some("nginx:1.27".to_owned()),
            replicas: Some(3),
            force_update: false,
            rollback: false,
            env: Some(vec![ContainerEnvSecret {
                key: "API_KEY".to_owned(),
                value: SecretString::from(env_secret.clone()),
            }]),
            labels: None,
            registry_id: None,
            registry: Some(EphemeralRegistryAuth {
                server_address: "ghcr.io".to_owned(),
                username: Some("bot".to_owned()),
                secret: Zeroizing::new(reg_secret.clone()),
                tls_verify: true,
            }),
        };
        let dbg = format!("{req:?}");
        assert!(!dbg.contains(&env_secret));
        assert!(!dbg.contains(&reg_secret));
        assert!(dbg.contains("[REDACTED]"));

        // Caller-provided literal env/registry secrets MUST be scrubbed from warnings & errors.
        let lits = vec![
            Zeroizing::new(env_secret.clone()),
            Zeroizing::new(reg_secret.clone()),
        ];
        let scrubbed_err = scrub_text_with_literals(
            &format!("daemon rejected {env_secret} and {reg_secret}"),
            &lits,
        );
        assert!(!scrubbed_err.contains(&env_secret));
        assert!(!scrubbed_err.contains(&reg_secret));
        assert!(scrubbed_err.contains("[REDACTED]"));
    }
}
