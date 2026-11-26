//! Mutating unified workload handlers (`scale`, `restart`, `rollback`, `apply`), `drain_host`, and `exec_unified_ws`.

use axum::Json;
use axum::body::Bytes;
use axum::extract::ws::WebSocketUpgrade;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use common::{ClusterId, ErrorCode, NodeId};
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

use crate::AppState;
use crate::auth::{StepUpVerified, WorkspaceRole};
use crate::db::begin_workspace_tx;
use crate::error::AppError;
use crate::http::ok_json;
use crate::inventory::RuntimeKind;
#[cfg(any(test, feature = "test-support"))]
use crate::terminal_relay::OptionalWorkspaceContext;
use crate::workloads::docker::{DockerWorkloadsAdapter, ExecContainerWsQuery, exec_container_ws};
#[cfg(any(test, feature = "test-support"))]
use crate::workloads::k8s::OptionalK8sOverride;
use crate::workloads::k8s::{
    DrainOutcomeDto, K8sResourceKind, apply_k8s_manifest, drain_k8s_node, parse_k8s_target,
    restart_k8s_deployment, rollback_k8s_deployment, scale_k8s_deployment,
    validate_k8s_apply_manifest,
};
use crate::workloads::k8s_streams::{K8sExecWsQuery, exec_k8s_ws};
use crate::workloads::unified::{
    ApplyManifestRequest, RequestAuditCtx, RollbackWorkloadRequest, ScaleWorkloadRequest,
    UnifiedExecWsQuery, WorkloadTargetQuery, audit_if_pg, require_k8s_client,
};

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
            let client = require_k8s_client(
                &state,
                ctx.ws.workspace_id,
                body.cluster_id,
                #[cfg(any(test, feature = "test-support"))]
                ctx.k8s_ov.as_ref(),
            )
            .await?;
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
            scale_k8s_deployment(&client, &target.namespace, &target.name, body.replicas).await?
        }
        "swarm" => {
            let res = DockerWorkloadsAdapter::new(state.clone())
                .scale_swarm_service(ctx.ws.workspace_id, body.node_id, &id, body.replicas)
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
            let client = require_k8s_client(
                &state,
                ctx.ws.workspace_id,
                query.cluster_id,
                #[cfg(any(test, feature = "test-support"))]
                ctx.k8s_ov.as_ref(),
            )
            .await?;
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
            restart_k8s_deployment(&client, &target.namespace, &target.name).await?
        }
        "docker" => {
            let res = DockerWorkloadsAdapter::new(state.clone())
                .restart_container(ctx.ws.workspace_id, query.node_id, &id)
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
    let client = require_k8s_client(
        &state,
        ctx.ws.workspace_id,
        req.cluster_id,
        #[cfg(any(test, feature = "test-support"))]
        ctx.k8s_ov.as_ref(),
    )
    .await?;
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
    let client = require_k8s_client(
        &state,
        ctx.ws.workspace_id,
        body.cluster_id,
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

/// `POST /api/v1/hosts/{id}/drain` (`operator+` + `StepUpVerified`) — Unified K8s cordon/evict & Swarm drain.
#[tracing::instrument(skip(state, ctx, headers), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn drain_host(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    headers: HeaderMap,
    Path(raw_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    ctx.ws.require(WorkspaceRole::Operator)?;
    let node_id: NodeId = raw_id.parse()?;
    let _step_up = StepUpVerified::consume_from_headers(
        &state.ephemeral_tokens,
        &headers,
        ctx.auth.user_id,
        ctx.ws.workspace_id,
    )
    .await?;

    #[cfg(any(test, feature = "test-support"))]
    let (runtime_kind, hostname, cluster_id) = if let Some(mem) = state.tunnel_hub.in_memory_store()
    {
        let rec = mem
            .get(node_id)
            .filter(|n| n.workspace_id == ctx.ws.workspace_id)
            .ok_or_else(|| AppError::new(ErrorCode::NotFound, "host not found in workspace"))?;
        (rec.runtime_kind, rec.hostname, rec.cluster_id)
    } else {
        lookup_drain_node_pg(&state, ctx.ws.workspace_id, node_id).await?
    };
    #[cfg(not(any(test, feature = "test-support")))]
    let (runtime_kind, hostname, cluster_id) =
        lookup_drain_node_pg(&state, ctx.ws.workspace_id, node_id).await?;

    let outcome = match runtime_kind {
        RuntimeKind::Kubernetes => {
            let client = require_k8s_client(
                &state,
                ctx.ws.workspace_id,
                cluster_id,
                #[cfg(any(test, feature = "test-support"))]
                ctx.k8s_ov.as_ref(),
            )
            .await?;
            drain_k8s_node(&client, node_id, &hostname).await?
        }
        RuntimeKind::DockerSwarm => {
            DockerWorkloadsAdapter::new(state.clone())
                .drain_swarm_node(ctx.ws.workspace_id, node_id)
                .await?;
            DrainOutcomeDto {
                node_id,
                hostname: hostname.clone(),
                runtime_kind,
                cordoned: true,
                evicted_pods: 0,
                skipped_pods: 0,
            }
        }
        RuntimeKind::Docker | RuntimeKind::BareMetal => {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "host drain is only supported for kubernetes and docker_swarm hosts",
            ));
        }
    };

    audit_if_pg(
        &state,
        &ctx,
        true,
        "host.drained",
        &node_id.to_string(),
        json!({ "runtime_kind": runtime_kind.as_str(), "hostname": hostname }),
    )
    .await?;
    Ok(ok_json(&ctx.req_id, outcome))
}

async fn lookup_drain_node_pg(
    state: &AppState,
    workspace_id: common::WorkspaceId,
    node_id: NodeId,
) -> Result<(RuntimeKind, String, Option<ClusterId>), AppError> {
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let row = sqlx::query(
        "SELECT runtime_kind, hostname, cluster_id FROM nodes WHERE id = $1 AND workspace_id = $2",
    )
    .bind(node_id.as_uuid())
    .bind(workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    let Some(row) = row else {
        return Err(AppError::new(
            ErrorCode::NotFound,
            "host not found in workspace",
        ));
    };
    let rk: RuntimeKind = row.try_get::<String, _>("runtime_kind")?.parse()?;
    let host: String = row.try_get("hostname")?;
    let cid: Option<Uuid> = row.try_get("cluster_id")?;
    Ok((rk, host, cid.map(ClusterId::from_uuid)))
}

/// `GET /api/v1/workloads/{runtime}/{id}/exec` (`operator+`, `WsScope::Exec`) — Unified K8s/Docker Exec WS.
pub async fn exec_unified_ws(
    State(state): State<AppState>,
    Path((runtime, id)): Path<(String, String)>,
    Query(query): Query<UnifiedExecWsQuery>,
    headers: HeaderMap,
    #[cfg(any(test, feature = "test-support"))]
    OptionalWorkspaceContext(ext_ws): OptionalWorkspaceContext,
    #[cfg(any(test, feature = "test-support"))] OptionalK8sOverride(k8s_ov): OptionalK8sOverride,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Result<Response, AppError> {
    match runtime.trim().to_ascii_lowercase().as_str() {
        "k8s" => {
            let kq = K8sExecWsQuery {
                ticket: query.ticket,
                workspace_id: query.workspace_id,
                cluster_id: query.cluster_id,
                namespace: query.namespace,
                container: query.container,
                cmd: query.cmd,
            };
            exec_k8s_ws(
                state,
                id,
                kq,
                headers,
                #[cfg(any(test, feature = "test-support"))]
                ext_ws,
                #[cfg(any(test, feature = "test-support"))]
                k8s_ov,
                ws,
            )
            .await
        }
        "docker" => {
            let dq = ExecContainerWsQuery {
                ticket: query.ticket,
                workspace_id: query.workspace_id,
                node_id: query.node_id,
                cmd: query.cmd,
                cols: query.cols,
                rows: query.rows,
            };
            exec_container_ws(
                State(state),
                Path(id),
                Query(dq),
                headers,
                #[cfg(any(test, feature = "test-support"))]
                OptionalWorkspaceContext(ext_ws),
                ws,
            )
            .await
        }
        other => Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("exec is not supported for runtime '{other}'"),
        )),
    }
}
