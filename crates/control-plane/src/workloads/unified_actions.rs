//! Mutating unified workload handlers (`scale`, `restart`, `rollback`, `apply`).

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use common::{ClusterId, ErrorCode};
use serde_json::json;

use crate::AppState;
use crate::auth::WorkspaceRole;
use crate::error::AppError;
use crate::http::ok_json;
use crate::workloads::docker::DockerWorkloadsAdapter;
use crate::workloads::k8s::{
    K8sResourceKind, apply_k8s_manifest, parse_k8s_target, restart_k8s_deployment,
    rollback_k8s_deployment, scale_k8s_deployment, validate_k8s_apply_manifest,
};
use crate::workloads::rbac_scope::{
    check_docker_node_scope, check_k8s_cluster_scope, check_kube_system_four_eyes,
    load_member_rbac_scope,
};
use crate::workloads::unified::{
    ApplyManifestRequest, RequestAuditCtx, RollbackWorkloadRequest, ScaleWorkloadRequest,
    WorkloadTargetQuery, audit_if_pg, require_k8s_client,
};
pub use crate::workloads::unified_drain::{drain_host, exec_unified_ws};

#[allow(clippy::too_many_arguments)]
async fn authorize_k8s_mutation(
    state: &AppState,
    ctx: &RequestAuditCtx,
    cluster_id: Option<ClusterId>,
    kind: &str,
    namespace: &str,
    name: &str,
    payload: serde_json::Value,
) -> Result<Option<ClusterId>, AppError> {
    let scope = load_member_rbac_scope(state, ctx.ws.workspace_id, &ctx.auth).await?;
    scope.check_namespace(namespace)?;
    let resolved_cluster_id =
        check_k8s_cluster_scope(state, ctx.ws.workspace_id, &scope, cluster_id).await?;
    check_kube_system_four_eyes(
        state,
        ctx.ws.workspace_id,
        ctx.auth.user_id,
        ctx.req_id.as_uuid(),
        ctx.ip_addr,
        &ctx.headers,
        resolved_cluster_id,
        kind,
        namespace,
        name,
        payload,
        false,
    )
    .await?;
    Ok(resolved_cluster_id)
}

/// `POST /api/v1/workloads/{runtime}/{id}/scale` (`operator+`, `0..=500` replicas).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, runtime = %runtime, workload_id = %id))]
pub async fn scale_unified_workload(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((runtime, id)): Path<(String, String)>,
    Json(body): Json<ScaleWorkloadRequest>,
) -> Result<impl IntoResponse, AppError> {
    ctx.ws.require(WorkspaceRole::Operator)?;
    if !(0..=500).contains(&body.replicas) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "replicas must be between 0 and 500",
        ));
    }
    let outcome = match runtime.trim().to_ascii_lowercase().as_str() {
        "k8s" => {
            let target = parse_k8s_target(
                &id,
                body.namespace.as_deref(),
                Some("deployment"),
                K8sResourceKind::Deployment,
            )?;
            if target.kind != K8sResourceKind::Deployment {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "only Kubernetes Deployments support scaling",
                ));
            }
            let resolved_cluster_id = authorize_k8s_mutation(
                &state,
                &ctx,
                body.cluster_id,
                target.kind.as_str(),
                &target.namespace,
                &target.name,
                json!({ "action": "scale", "replicas": body.replicas }),
            )
            .await?;
            let client = require_k8s_client(
                &state,
                ctx.ws.workspace_id,
                resolved_cluster_id,
                #[cfg(any(test, feature = "test-support"))]
                ctx.k8s_ov.as_ref(),
            )
            .await?;
            scale_k8s_deployment(&client, &target.namespace, &target.name, body.replicas).await?
        }
        "swarm" => {
            let adapter = DockerWorkloadsAdapter::new(state.clone());
            let target_node = adapter
                .resolve_single_target(ctx.ws.workspace_id, body.node_id)
                .await?;
            check_docker_node_scope(&state, ctx.ws.workspace_id, &ctx.auth, target_node).await?;
            let res = adapter
                .scale_swarm_service(ctx.ws.workspace_id, Some(target_node), &id, body.replicas)
                .await?;
            serde_json::to_value(res).unwrap_or_else(|_| json!({ "scaled": true }))
        }
        other => {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("scaling is not supported for runtime '{other}'"),
            ));
        }
    };
    audit_if_pg(
        &state,
        &ctx,
        false,
        "workload.scaled",
        &id,
        json!({ "runtime": runtime, "replicas": body.replicas }),
    )
    .await?;
    Ok(ok_json(&ctx.req_id, outcome))
}

/// `POST /api/v1/workloads/{runtime}/{id}/restart` (`operator+`).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, runtime = %runtime, workload_id = %id))]
pub async fn restart_unified_workload(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((runtime, id)): Path<(String, String)>,
    Query(query): Query<WorkloadTargetQuery>,
) -> Result<impl IntoResponse, AppError> {
    ctx.ws.require(WorkspaceRole::Operator)?;
    let outcome = match runtime.trim().to_ascii_lowercase().as_str() {
        "k8s" => {
            let target = parse_k8s_target(
                &id,
                query.namespace.as_deref(),
                Some("deployment"),
                K8sResourceKind::Deployment,
            )?;
            if target.kind != K8sResourceKind::Deployment {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "only Kubernetes Deployments support rolling restart",
                ));
            }
            let resolved_cluster_id = authorize_k8s_mutation(
                &state,
                &ctx,
                query.cluster_id,
                target.kind.as_str(),
                &target.namespace,
                &target.name,
                json!({ "action": "restart" }),
            )
            .await?;
            let client = require_k8s_client(
                &state,
                ctx.ws.workspace_id,
                resolved_cluster_id,
                #[cfg(any(test, feature = "test-support"))]
                ctx.k8s_ov.as_ref(),
            )
            .await?;
            restart_k8s_deployment(&client, &target.namespace, &target.name).await?
        }
        "docker" => {
            let adapter = DockerWorkloadsAdapter::new(state.clone());
            let target_node = adapter
                .resolve_single_target(ctx.ws.workspace_id, query.node_id)
                .await?;
            check_docker_node_scope(&state, ctx.ws.workspace_id, &ctx.auth, target_node).await?;
            let res = adapter
                .restart_container(ctx.ws.workspace_id, Some(target_node), &id)
                .await?;
            serde_json::to_value(res).unwrap_or_else(|_| json!({ "restarted": true }))
        }
        other => {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("restart is not supported for runtime '{other}'"),
            ));
        }
    };
    audit_if_pg(
        &state,
        &ctx,
        false,
        "workload.restarted",
        &id,
        json!({ "runtime": runtime }),
    )
    .await?;
    Ok(ok_json(&ctx.req_id, outcome))
}

/// `POST /api/v1/workloads/k8s/{id}/rollback` (`operator+`) — Rolls back Deployment to a ReplicaSet revision.
#[tracing::instrument(skip(state, ctx, raw_body), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, workload_id = %id))]
pub async fn rollback_k8s_workload(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<String>,
    raw_body: Bytes,
) -> Result<impl IntoResponse, AppError> {
    ctx.ws.require(WorkspaceRole::Operator)?;
    let req: RollbackWorkloadRequest = if raw_body.is_empty() {
        RollbackWorkloadRequest::default()
    } else {
        serde_json::from_slice(&raw_body)
            .map_err(|_| AppError::new(ErrorCode::InvalidInput, "invalid JSON rollback payload"))?
    };
    let target = parse_k8s_target(
        &id,
        req.namespace.as_deref(),
        Some("deployment"),
        K8sResourceKind::Deployment,
    )?;
    if target.kind != K8sResourceKind::Deployment {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "only Kubernetes Deployments support rollback",
        ));
    }
    let resolved_cluster_id = authorize_k8s_mutation(
        &state,
        &ctx,
        req.cluster_id,
        target.kind.as_str(),
        &target.namespace,
        &target.name,
        json!({ "action": "rollback", "revision": req.revision }),
    )
    .await?;
    let client = require_k8s_client(
        &state,
        ctx.ws.workspace_id,
        resolved_cluster_id,
        #[cfg(any(test, feature = "test-support"))]
        ctx.k8s_ov.as_ref(),
    )
    .await?;
    let outcome =
        rollback_k8s_deployment(&client, &target.namespace, &target.name, req.revision).await?;
    audit_if_pg(
        &state,
        &ctx,
        false,
        "workload.rolled_back",
        &id,
        json!({ "revision": req.revision }),
    )
    .await?;
    Ok(ok_json(&ctx.req_id, outcome))
}

/// `POST /api/v1/workloads/k8s/apply` (`operator+`) — Applies validated allowlisted YAML/JSON manifest.
#[tracing::instrument(skip(state, ctx, body), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn apply_k8s_workload(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Json(body): Json<ApplyManifestRequest>,
) -> Result<impl IntoResponse, AppError> {
    ctx.ws.require(WorkspaceRole::Operator)?;
    let default_ns = body.namespace.as_deref().unwrap_or("default");
    let validated = validate_k8s_apply_manifest(&body.manifest, default_ns)?;
    let resolved_cluster_id = authorize_k8s_mutation(
        &state,
        &ctx,
        body.cluster_id,
        validated.kind.as_str(),
        &validated.namespace,
        &validated.name,
        json!({ "action": "apply", "manifest": &body.manifest }),
    )
    .await?;
    let client = require_k8s_client(
        &state,
        ctx.ws.workspace_id,
        resolved_cluster_id,
        #[cfg(any(test, feature = "test-support"))]
        ctx.k8s_ov.as_ref(),
    )
    .await?;
    let outcome = apply_k8s_manifest(&client, &body.manifest, default_ns).await?;
    audit_if_pg(
        &state,
        &ctx,
        false,
        "workload.applied",
        &format!(
            "{}:{}:{}",
            validated.kind.as_str(),
            validated.namespace,
            validated.name
        ),
        json!({ "kind": validated.kind.as_str(), "namespace": validated.namespace }),
    )
    .await?;
    Ok(ok_json(&ctx.req_id, outcome))
}
