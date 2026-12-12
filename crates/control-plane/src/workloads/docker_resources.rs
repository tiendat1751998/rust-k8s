//! Docker Volumes, Networks, and Images REST endpoints (`/api/v1/workloads/docker/{volumes,networks,images}/*`).

use std::collections::BTreeMap;

use axum::Json;
use axum::body::Bytes;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use common::{
    AgentCommand, AgentResponse, Capability, ErrorCode, InStreamRedactor, NodeId,
    is_reserved_network_name, is_valid_docker_name, validate_network_driver,
    validate_volume_driver,
};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use super::docker::{CreateDockerNetworkOpts, DEFAULT_RPC_TIMEOUT, DockerWorkloadsAdapter};
use super::docker_exec::{map_agent_err, unexpected_resp_err};
use super::rbac_scope::{RequestAuditCtx, resolve_scoped_single_docker_node_with_policy};
use super::registries::decrypt_registries_outside_tx;
use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{
    ACTION_DOCKER_IMAGE_PRUNE, ACTION_DOCKER_IMAGE_REMOVE, ACTION_DOCKER_NETWORK_PRUNE,
    ACTION_DOCKER_VOLUME_PRUNE, ACTION_DOCKER_VOLUME_REMOVE, canonical_payload_sha256,
    consume_four_eyes_defer_audit_in_tx_with_governance,
};
use crate::auth::policy::PolicyEngine;
use crate::auth::rbac::{AuthUser, StepUpVerified, WorkspaceContext, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeFilterQuery {
    #[serde(default)]
    pub node_id: Option<NodeId>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoveForceQuery {
    #[serde(default)]
    pub node_id: Option<NodeId>,
    #[serde(default)]
    pub force: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeTargetBody {
    #[serde(default)]
    pub node_id: Option<NodeId>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateVolumeRequest {
    #[serde(default)]
    pub node_id: Option<NodeId>,
    pub name: String,
    #[serde(default)]
    pub driver: Option<String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateNetworkRequest {
    #[serde(default)]
    pub node_id: Option<NodeId>,
    pub name: String,
    #[serde(default)]
    pub driver: Option<String>,
    #[serde(default)]
    pub internal: bool,
    #[serde(default)]
    pub attachable: bool,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PullImageRequest {
    #[serde(default)]
    pub node_id: Option<NodeId>,
    pub image: String,
    #[serde(default)]
    pub registry_id: Option<Uuid>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PruneImagesBody {
    #[serde(default)]
    pub node_id: Option<NodeId>,
    #[serde(default)]
    pub dangling_only: bool,
}

fn parse_optional_json_body<T: serde::de::DeserializeOwned + Default>(
    bytes: &[u8],
) -> Result<T, AppError> {
    if bytes.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(T::default());
    }
    serde_json::from_slice(bytes).map_err(|err| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid JSON request body: {err}"),
        )
    })
}

pub(crate) async fn authorize_and_consume_destructive_gates(
    state: &AppState,
    ctx: &RequestAuditCtx,
    step_up_action: &str,
    four_eyes_action: &str,
    target_binding: &str,
    approval_payload: &serde_json::Value,
) -> Result<bool, AppError> {
    let peeked = StepUpVerified::peek_with_governance(
        state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((step_up_action, target_binding)),
    )
    .await?;

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let approval_sha = canonical_payload_sha256(approval_payload);
    let approval_audit = match consume_four_eyes_defer_audit_in_tx_with_governance(
        &mut tx,
        state,
        ctx.ws.workspace_id,
        ctx.auth.user_id,
        ctx.ws.role,
        ctx.auth.session_id.is_some(),
        ctx.req_id.as_uuid(),
        ctx.ip_addr,
        &ctx.headers,
        four_eyes_action,
        target_binding,
        &approval_sha,
        peeked.used_totp,
    )
    .await
    {
        Ok(audit) => audit,
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(err);
        }
    };

    let step_up = match StepUpVerified::consume_with_governance(
        state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((step_up_action, target_binding)),
    )
    .await
    {
        Ok(s) => s,
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(err);
        }
    };

    if let Some(audit) = approval_audit {
        audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await?;
    }
    tx.commit().await?;
    Ok(step_up.used_totp)
}

async fn write_resource_audit(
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
            target_type: "docker_resource",
            target_id,
            metadata,
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// `GET /api/v1/workloads/docker/volumes` (`viewer+`).
#[tracing::instrument(skip(state, query), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn list_volumes(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Query(query): Query<NodeFilterQuery>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::DockerRead, WorkspaceRole::Viewer)?;
    let adapter = DockerWorkloadsAdapter::new(state.clone());
    let node_id = resolve_scoped_single_docker_node_with_policy(
        &adapter,
        &state,
        &policy,
        Capability::DockerRead,
        WorkspaceRole::Viewer,
        query.node_id,
    )
    .await?;
    let page = adapter.list_volumes(ws.workspace_id, node_id).await?;
    Ok(ok_json(
        &req_id,
        json!({
            "node_id": node_id,
            "items": page.items,
            "truncated": page.truncated,
            "total_count": page.total_count,
        }),
    ))
}

/// `POST /api/v1/workloads/docker/volumes` (`operator+`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn create_volume(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    payload: Result<Json<CreateVolumeRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::DockerWrite, WorkspaceRole::Operator)?;
    let req = map_json_rejection(payload)?;
    let vol_name = req.name.trim().to_owned();
    if !is_valid_docker_name(&vol_name) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "volume name must match ^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$",
        ));
    }
    let driver = req.driver.as_deref().map(|d| d.trim().to_owned());
    validate_volume_driver(driver.as_deref())
        .map_err(|e| AppError::new(ErrorCode::InvalidInput, e))?;

    let adapter = DockerWorkloadsAdapter::new(state.clone());
    let node_id = resolve_scoped_single_docker_node_with_policy(
        &adapter,
        &state,
        &ctx.policy,
        Capability::DockerWrite,
        WorkspaceRole::Operator,
        req.node_id,
    )
    .await?;
    let created = adapter
        .create_volume(
            ctx.ws.workspace_id,
            node_id,
            vol_name.clone(),
            driver,
            req.labels,
        )
        .await?;

    write_resource_audit(
        &state,
        &ctx,
        false,
        "docker.volume.created",
        &format!("{node_id}:{vol_name}"),
        json!({ "node_id": node_id, "name": vol_name }),
    )
    .await?;

    Ok((StatusCode::CREATED, ok_json(&ctx.req_id, created)))
}

/// `DELETE /api/v1/workloads/docker/volumes/{name}?node_id=...&force=...` (`admin` + `30s` Step-Up + 4-Eyes).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, volume = %name))]
pub async fn remove_volume(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(name): Path<String>,
    Query(query): Query<RemoveForceQuery>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::DockerWrite, WorkspaceRole::Admin)?;
    ctx.policy.require_workspace_admin()?;
    let vol_name = name.trim().to_owned();
    if !is_valid_docker_name(&vol_name) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "invalid docker volume name",
        ));
    }

    let adapter = DockerWorkloadsAdapter::new(state.clone());
    let node_id = crate::workloads::rbac_scope::resolve_scoped_single_docker_node_with_policy(
        &adapter,
        &state,
        &ctx.policy,
        Capability::DockerWrite,
        WorkspaceRole::Admin,
        query.node_id,
    )
    .await?;
    let target_binding = format!("{node_id}:{vol_name}");
    let used_totp = authorize_and_consume_destructive_gates(
        &state,
        &ctx,
        "volume.remove",
        ACTION_DOCKER_VOLUME_REMOVE,
        &target_binding,
        &json!({
            "node_id": node_id,
            "name": vol_name,
            "force": query.force,
        }),
    )
    .await?;

    let removed_name = adapter
        .remove_volume(ctx.ws.workspace_id, node_id, vol_name, query.force)
        .await?;

    write_resource_audit(
        &state,
        &ctx,
        used_totp,
        "docker.volume.removed",
        &target_binding,
        json!({ "node_id": node_id, "name": removed_name, "force": query.force }),
    )
    .await?;

    Ok(ok_json(
        &ctx.req_id,
        json!({ "removed": true, "name": removed_name }),
    ))
}

/// `POST /api/v1/workloads/docker/volumes/prune` (`admin` + `30s` Step-Up + 4-Eyes).
#[tracing::instrument(skip(state, ctx, body), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn prune_volumes(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Query(query): Query<NodeFilterQuery>,
    body: Bytes,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::DockerWrite, WorkspaceRole::Admin)?;
    ctx.policy.require_workspace_admin()?;
    let body_req: NodeTargetBody = parse_optional_json_body(&body)?;
    let explicit_node = body_req.node_id.or(query.node_id);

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
    let target_binding = node_id.to_string();
    let used_totp = authorize_and_consume_destructive_gates(
        &state,
        &ctx,
        "volume.prune",
        ACTION_DOCKER_VOLUME_PRUNE,
        &target_binding,
        &json!({ "node_id": node_id }),
    )
    .await?;

    let report = adapter.prune_volumes(ctx.ws.workspace_id, node_id).await?;
    write_resource_audit(
        &state,
        &ctx,
        used_totp,
        "docker.volume.pruned",
        &target_binding,
        json!({ "node_id": node_id, "report": report }),
    )
    .await?;

    Ok(ok_json(&ctx.req_id, report))
}

/// `GET /api/v1/workloads/docker/networks` (`viewer+`).
#[tracing::instrument(skip(state, query), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn list_networks(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Query(query): Query<NodeFilterQuery>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::DockerRead, WorkspaceRole::Viewer)?;
    let adapter = DockerWorkloadsAdapter::new(state.clone());
    let node_id = resolve_scoped_single_docker_node_with_policy(
        &adapter,
        &state,
        &policy,
        Capability::DockerRead,
        WorkspaceRole::Viewer,
        query.node_id,
    )
    .await?;
    let page = adapter.list_networks(ws.workspace_id, node_id).await?;
    Ok(ok_json(
        &req_id,
        json!({
            "node_id": node_id,
            "items": page.items,
            "truncated": page.truncated,
            "total_count": page.total_count,
        }),
    ))
}

/// `POST /api/v1/workloads/docker/networks` (`operator+`, rejects `bridge`/`host`/`none`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn create_network(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    payload: Result<Json<CreateNetworkRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::DockerWrite, WorkspaceRole::Operator)?;
    let req = map_json_rejection(payload)?;
    let net_name = req.name.trim().to_owned();
    if !is_valid_docker_name(&net_name) || is_reserved_network_name(&net_name) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "invalid or reserved docker network name (bridge/host/none are forbidden)",
        ));
    }
    let driver = req.driver.as_deref().map(|d| d.trim().to_owned());
    validate_network_driver(driver.as_deref())
        .map_err(|e| AppError::new(ErrorCode::InvalidInput, e))?;

    let adapter = DockerWorkloadsAdapter::new(state.clone());
    let node_id = resolve_scoped_single_docker_node_with_policy(
        &adapter,
        &state,
        &ctx.policy,
        Capability::DockerWrite,
        WorkspaceRole::Operator,
        req.node_id,
    )
    .await?;
    let created = adapter
        .create_network(
            ctx.ws.workspace_id,
            node_id,
            CreateDockerNetworkOpts {
                name: net_name.clone(),
                driver,
                internal: req.internal,
                attachable: req.attachable,
                labels: req.labels,
            },
        )
        .await?;

    write_resource_audit(
        &state,
        &ctx,
        false,
        "docker.network.created",
        &format!("{node_id}:{net_name}"),
        json!({ "node_id": node_id, "name": net_name }),
    )
    .await?;

    Ok((StatusCode::CREATED, ok_json(&ctx.req_id, created)))
}

/// `DELETE /api/v1/workloads/docker/networks/{id}?node_id=...` (`operator+`, rejects `bridge`/`host`/`none`).
#[tracing::instrument(skip(state, ctx, query), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, network = %id))]
pub async fn remove_network(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<String>,
    Query(query): Query<NodeFilterQuery>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::DockerWrite, WorkspaceRole::Operator)?;
    let trimmed = id.trim().to_owned();
    if trimmed.is_empty() || trimmed.len() > 128 || is_reserved_network_name(&trimmed) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "invalid or reserved docker network id_or_name (bridge/host/none cannot be deleted)",
        ));
    }

    let adapter = DockerWorkloadsAdapter::new(state.clone());
    let node_id = resolve_scoped_single_docker_node_with_policy(
        &adapter,
        &state,
        &ctx.policy,
        Capability::DockerWrite,
        WorkspaceRole::Operator,
        query.node_id,
    )
    .await?;
    let removed = adapter
        .remove_network(ctx.ws.workspace_id, node_id, trimmed)
        .await?;

    write_resource_audit(
        &state,
        &ctx,
        false,
        "docker.network.removed",
        &format!("{node_id}:{removed}"),
        json!({ "node_id": node_id, "id_or_name": removed }),
    )
    .await?;

    Ok(ok_json(
        &ctx.req_id,
        json!({ "removed": true, "id_or_name": removed }),
    ))
}

/// `POST /api/v1/workloads/docker/networks/prune` (`admin` + `30s` Step-Up + 4-Eyes).
#[tracing::instrument(skip(state, ctx, body), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn prune_networks(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Query(query): Query<NodeFilterQuery>,
    body: Bytes,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::DockerWrite, WorkspaceRole::Admin)?;
    ctx.policy.require_workspace_admin()?;
    let body_req: NodeTargetBody = parse_optional_json_body(&body)?;
    let explicit_node = body_req.node_id.or(query.node_id);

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
    let target_binding = node_id.to_string();
    let used_totp = authorize_and_consume_destructive_gates(
        &state,
        &ctx,
        "network.prune",
        ACTION_DOCKER_NETWORK_PRUNE,
        &target_binding,
        &json!({ "node_id": node_id }),
    )
    .await?;

    let report = adapter.prune_networks(ctx.ws.workspace_id, node_id).await?;
    write_resource_audit(
        &state,
        &ctx,
        used_totp,
        "docker.network.pruned",
        &target_binding,
        json!({ "node_id": node_id, "report": report }),
    )
    .await?;

    Ok(ok_json(&ctx.req_id, report))
}

/// `GET /api/v1/workloads/docker/images` (`viewer+`).
#[tracing::instrument(skip(state, query), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn list_images(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Query(query): Query<NodeFilterQuery>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::DockerRead, WorkspaceRole::Viewer)?;
    let adapter = DockerWorkloadsAdapter::new(state.clone());
    let node_id = resolve_scoped_single_docker_node_with_policy(
        &adapter,
        &state,
        &policy,
        Capability::DockerRead,
        WorkspaceRole::Viewer,
        query.node_id,
    )
    .await?;
    let page = adapter.list_images(ws.workspace_id, node_id).await?;
    Ok(ok_json(
        &req_id,
        json!({
            "node_id": node_id,
            "items": page.items,
            "truncated": page.truncated,
            "total_count": page.total_count,
        }),
    ))
}

/// `POST /api/v1/workloads/docker/images/pull` (`operator+`, `300s` `long_ops_router`, optional `registry_id`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn pull_image(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    payload: Result<Json<PullImageRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::DockerWrite, WorkspaceRole::Operator)?;
    let req = map_json_rejection(payload)?;
    let image = req.image.trim().to_owned();
    if image.is_empty() || image.len() > 512 || image.chars().any(char::is_control) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "image reference must be 1..=512 valid characters",
        ));
    }

    let adapter = DockerWorkloadsAdapter::new(state.clone());
    let node_id = resolve_scoped_single_docker_node_with_policy(
        &adapter,
        &state,
        &ctx.policy,
        Capability::DockerWrite,
        WorkspaceRole::Operator,
        req.node_id,
    )
    .await?;

    let registry = match req.registry_id {
        Some(rid) => decrypt_registries_outside_tx(&state, ctx.ws.workspace_id, &[rid])
            .await?
            .into_iter()
            .next(),
        None => None,
    };

    let pulled = adapter
        .pull_image(ctx.ws.workspace_id, node_id, image.clone(), registry)
        .await?;

    write_resource_audit(
        &state,
        &ctx,
        false,
        "docker.image.pulled",
        &format!("{node_id}:{image}"),
        json!({ "node_id": node_id, "image": image, "registry_id": req.registry_id }),
    )
    .await?;

    Ok(ok_json(&ctx.req_id, pulled))
}

/// `POST /api/v1/workloads/docker/images/pull/stream` (`operator+`, timeout-exempt SSE, optional `registry_id`).
/// Decrypts stored registry credentials securely outside DB TX, scrubs secret literals, and streams pull progress live.
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn pull_image_stream(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    payload: Result<Json<PullImageRequest>, JsonRejection>,
) -> Result<axum::response::Response, AppError> {
    ctx.policy
        .require_any_scope(Capability::DockerWrite, WorkspaceRole::Operator)?;
    let req = map_json_rejection(payload)?;
    let image = req.image.trim().to_owned();
    if image.is_empty() || image.len() > 512 || image.chars().any(char::is_control) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "image reference must be 1..=512 valid characters",
        ));
    }

    let adapter = DockerWorkloadsAdapter::new(state.clone());
    let node_id = resolve_scoped_single_docker_node_with_policy(
        &adapter,
        &state,
        &ctx.policy,
        Capability::DockerWrite,
        WorkspaceRole::Operator,
        req.node_id,
    )
    .await?;

    let registry = match req.registry_id {
        Some(rid) => decrypt_registries_outside_tx(&state, ctx.ws.workspace_id, &[rid])
            .await?
            .into_iter()
            .next(),
        None => None,
    };
    let mut scrub_literals = Vec::new();
    if let Some(ref reg) = registry
        && reg.secret.len() >= 4
    {
        scrub_literals.push(zeroize::Zeroizing::new(reg.secret.as_str().to_owned()));
    }

    let cmd = common::AgentCommand::StreamDockerPull(common::PullDockerImageRequest {
        image: image.clone(),
        registry,
    });
    cmd.validate()?;

    let permit = state.stream_quota.try_acquire(
        crate::inventory::StreamPoolKind::Mutation,
        ctx.ws.workspace_id,
        Some(ctx.auth.user_id),
    )?;

    write_resource_audit(
        &state,
        &ctx,
        false,
        "docker.image.pull_stream_started",
        &format!("{node_id}:{image}"),
        json!({ "node_id": node_id, "image": image, "registry_id": req.registry_id }),
    )
    .await?;

    crate::inventory::stream_bridge::bridge_ephemeral_command_sse_with_permit(
        &state,
        crate::inventory::stream_bridge::EphemeralStreamTarget {
            pool: crate::inventory::StreamPoolKind::Mutation,
            workspace_id: ctx.ws.workspace_id,
            auth: &ctx.auth,
            node_id,
        },
        cmd,
        scrub_literals,
        permit,
    )
    .await
}

/// `DELETE /api/v1/workloads/docker/images/{image_id}?node_id=...&force=...` (`admin` + `30s` Step-Up + 4-Eyes).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, image_id = %image_id))]
pub async fn remove_image(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(image_id): Path<String>,
    Query(query): Query<RemoveForceQuery>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::DockerWrite, WorkspaceRole::Admin)?;
    ctx.policy.require_workspace_admin()?;
    let img_id = image_id.trim().to_owned();
    if img_id.is_empty() || img_id.len() > 256 || img_id.chars().any(char::is_control) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "invalid docker image_id",
        ));
    }

    let adapter = DockerWorkloadsAdapter::new(state.clone());
    let node_id = crate::workloads::rbac_scope::resolve_scoped_single_docker_node_with_policy(
        &adapter,
        &state,
        &ctx.policy,
        Capability::DockerWrite,
        WorkspaceRole::Admin,
        query.node_id,
    )
    .await?;
    let target_binding = format!("{node_id}:{img_id}");
    let used_totp = authorize_and_consume_destructive_gates(
        &state,
        &ctx,
        "image.remove",
        ACTION_DOCKER_IMAGE_REMOVE,
        &target_binding,
        &json!({
            "node_id": node_id,
            "image_id": img_id,
            "force": query.force,
        }),
    )
    .await?;

    let removed_id = adapter
        .remove_image(ctx.ws.workspace_id, node_id, img_id, query.force)
        .await?;

    write_resource_audit(
        &state,
        &ctx,
        used_totp,
        "docker.image.removed",
        &target_binding,
        json!({ "node_id": node_id, "image_id": removed_id, "force": query.force }),
    )
    .await?;

    Ok(ok_json(
        &ctx.req_id,
        json!({ "removed": true, "image_id": removed_id }),
    ))
}

/// `POST /api/v1/workloads/docker/images/prune` (`admin` + `30s` Step-Up + 4-Eyes).
#[tracing::instrument(skip(state, ctx, body), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn prune_images(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Query(query): Query<NodeFilterQuery>,
    body: Bytes,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::DockerWrite, WorkspaceRole::Admin)?;
    ctx.policy.require_workspace_admin()?;
    let body_req: PruneImagesBody = parse_optional_json_body(&body)?;
    let explicit_node = body_req.node_id.or(query.node_id);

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
    let target_binding = node_id.to_string();
    let used_totp = authorize_and_consume_destructive_gates(
        &state,
        &ctx,
        "image.prune",
        ACTION_DOCKER_IMAGE_PRUNE,
        &target_binding,
        &json!({
            "node_id": node_id,
            "dangling_only": body_req.dangling_only,
        }),
    )
    .await?;

    let report = adapter
        .prune_images(ctx.ws.workspace_id, node_id, body_req.dangling_only)
        .await?;

    write_resource_audit(
        &state,
        &ctx,
        used_totp,
        "docker.image.pruned",
        &target_binding,
        json!({ "node_id": node_id, "dangling_only": body_req.dangling_only, "report": report }),
    )
    .await?;

    Ok(ok_json(&ctx.req_id, report))
}

/// `GET /api/v1/workloads/docker/volumes/{name}/usage?node_id=<uuid>` (`viewer+`).
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, volume = %name))]
pub async fn get_volume_usage(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Path(name): Path<String>,
    Query(query): Query<NodeFilterQuery>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::DockerRead, WorkspaceRole::Viewer)?;
    let vol_name = name.trim();
    if !is_valid_docker_name(vol_name) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "invalid docker volume name",
        ));
    }

    let adapter = DockerWorkloadsAdapter::new(state.clone());
    let node_id = resolve_scoped_single_docker_node_with_policy(
        &adapter,
        &state,
        &policy,
        Capability::DockerRead,
        WorkspaceRole::Viewer,
        query.node_id,
    )
    .await?;
    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ws.workspace_id,
            node_id,
            AgentCommand::InspectDockerVolumeUsage,
            DEFAULT_RPC_TIMEOUT,
        )
        .await?;
    match resp {
        AgentResponse::DockerVolumeUsage(report) => {
            let item = report
                .volumes
                .into_iter()
                .find(|v| v.name == vol_name)
                .ok_or_else(|| {
                    AppError::new(
                        ErrorCode::NotFound,
                        format!("docker volume '{vol_name}' not found"),
                    )
                })?;
            Ok(ok_json(&req_id, item))
        }
        AgentResponse::Error { code, message } => {
            Err(map_agent_err(code, &InStreamRedactor::redact_str(&message)))
        }
        other => Err(unexpected_resp_err(other)),
    }
}

/// `GET /api/v1/workloads/docker/networks/{id_or_name}/detail?node_id=<uuid>` (`viewer+`).
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, network = %id_or_name))]
pub async fn get_network_detail(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Path(id_or_name): Path<String>,
    Query(query): Query<NodeFilterQuery>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::DockerRead, WorkspaceRole::Viewer)?;
    let trimmed = id_or_name.trim().to_owned();
    let cmd = AgentCommand::InspectDockerNetworkDetail {
        id_or_name: trimmed,
    };
    cmd.validate()?;

    let adapter = DockerWorkloadsAdapter::new(state.clone());
    let node_id = resolve_scoped_single_docker_node_with_policy(
        &adapter,
        &state,
        &policy,
        Capability::DockerRead,
        WorkspaceRole::Viewer,
        query.node_id,
    )
    .await?;
    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(ws.workspace_id, node_id, cmd, DEFAULT_RPC_TIMEOUT)
        .await?;
    match resp {
        AgentResponse::DockerNetworkDetail(detail) => Ok(ok_json(&req_id, detail)),
        AgentResponse::Error { code, message } => {
            Err(map_agent_err(code, &InStreamRedactor::redact_str(&message)))
        }
        other => Err(unexpected_resp_err(other)),
    }
}
