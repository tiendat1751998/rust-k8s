//! Unified workload listing, inspection, mutations, host drain, exec WS, and DTOs (`/api/v1/workloads*`).

use axum::Json;
use axum::body::Bytes;
use axum::extract::ws::WebSocketUpgrade;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use common::{ClusterId, DomainError, ErrorCode, NodeId, PageCursor, WorkspaceId, clamp_limit};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use uuid::Uuid;

use crate::AppState;
use crate::approvals::{ACTION_HOST_DRAIN, canonical_payload_sha256, consume_four_eyes_if_enabled};
use crate::auth::{AuthUser, StepUpVerified, WorkspaceContext, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::{ok_json, paginated_json};
use crate::inventory::RuntimeKind;
use crate::inventory::pty_proxy::PtyAuditMeta;
#[cfg(any(test, feature = "test-support"))]
use crate::terminal_relay::OptionalWorkspaceContext;
use crate::workloads::docker::{DockerWorkloadsAdapter, ExecContainerWsQuery, exec_container_ws};
#[cfg(not(any(test, feature = "test-support")))]
use crate::workloads::k8s::resolve_workspace_k8s_client_pg;
use crate::workloads::k8s::{
    DrainOutcomeDto, K8sResourceKind, WorkloadDetail, WorkloadSummary, WorkloadsListResponse,
    apply_k8s_manifest, drain_k8s_node, inspect_k8s_workload, list_k8s_workloads, mask_env_pairs,
    parse_k8s_target, restart_k8s_deployment, rollback_k8s_deployment, scale_k8s_deployment,
    validate_k8s_apply_manifest,
};
#[cfg(any(test, feature = "test-support"))]
use crate::workloads::k8s::{K8sTestOverride, OptionalK8sOverride, resolve_workspace_k8s_client};
use crate::workloads::k8s_client::K8sClient;
use crate::workloads::k8s_streams::{K8sExecWsQuery, exec_k8s_ws};
use crate::workloads::rbac_scope::{
    MemberRbacScope, check_docker_node_scope, check_k8s_cluster_scope, check_kube_system_four_eyes,
    load_member_rbac_scope, resolve_allowed_docker_read_nodes, resolve_scoped_single_docker_node,
};

const K8S_UNIFIED_FETCH_CAP: u16 = 500;

pub use crate::workloads::rbac_scope::RequestAuditCtx;

pub(crate) async fn require_k8s_client(
    state: &AppState,
    workspace_id: WorkspaceId,
    cluster_id: Option<ClusterId>,
    #[cfg(any(test, feature = "test-support"))] k8s_ov: Option<&K8sTestOverride>,
) -> Result<K8sClient, AppError> {
    #[cfg(any(test, feature = "test-support"))]
    let client = resolve_workspace_k8s_client(state, workspace_id, cluster_id, k8s_ov).await?;
    #[cfg(not(any(test, feature = "test-support")))]
    let client = resolve_workspace_k8s_client_pg(state, workspace_id, cluster_id).await?;
    client.ok_or_else(|| {
        AppError::new(
            ErrorCode::NotFound,
            "no Kubernetes cluster configured in workspace",
        )
    })
}

pub(crate) async fn audit_if_pg(
    state: &AppState,
    ctx: &RequestAuditCtx,
    step_up: bool,
    action: &str,
    target_id: &str,
    metadata: Value,
) -> Result<(), AppError> {
    #[cfg(any(test, feature = "test-support"))]
    if state.tunnel_hub.in_memory_store().is_some() {
        return Ok(());
    }
    let target_type = if action == "host.drained" {
        "node"
    } else {
        "workload"
    };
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
            target_type,
            target_id,
            metadata,
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// `GET /api/v1/workloads` (`viewer+`) — Merges K8s `:6443` workloads with Docker/Swarm items.
#[cfg(any(test, feature = "test-support"))]
#[tracing::instrument(skip(state, k8s_ov), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn list_unified_workloads(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    OptionalK8sOverride(k8s_ov): OptionalK8sOverride,
    Query(query): Query<UnifiedWorkloadsQuery>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Viewer)?;
    let (scope, runtime_norm) = prepare_list_scope(&state, ws.workspace_id, &auth, &query).await?;
    let k8s_client = if runtime_norm.0 {
        let resolved_cluster_id =
            check_k8s_cluster_scope(&state, ws.workspace_id, &scope, query.cluster_id).await?;
        resolve_workspace_k8s_client(
            &state,
            ws.workspace_id,
            resolved_cluster_id,
            k8s_ov.as_ref(),
        )
        .await?
    } else {
        None
    };
    list_unified_workloads_with_client(
        state,
        req_id,
        auth,
        ws,
        scope,
        k8s_client,
        query,
        runtime_norm,
    )
    .await
}

/// `GET /api/v1/workloads` (`viewer+`) — Merges K8s `:6443` workloads with Docker/Swarm items.
#[cfg(not(any(test, feature = "test-support")))]
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn list_unified_workloads(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    Query(query): Query<UnifiedWorkloadsQuery>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Viewer)?;
    let (scope, runtime_norm) = prepare_list_scope(&state, ws.workspace_id, &auth, &query).await?;
    let k8s_client = if runtime_norm.0 {
        let resolved_cluster_id =
            check_k8s_cluster_scope(&state, ws.workspace_id, &scope, query.cluster_id).await?;
        resolve_workspace_k8s_client_pg(&state, ws.workspace_id, resolved_cluster_id).await?
    } else {
        None
    };
    list_unified_workloads_with_client(
        state,
        req_id,
        auth,
        ws,
        scope,
        k8s_client,
        query,
        runtime_norm,
    )
    .await
}

async fn prepare_list_scope(
    state: &AppState,
    workspace_id: WorkspaceId,
    auth: &AuthUser,
    query: &UnifiedWorkloadsQuery,
) -> Result<(MemberRbacScope, (bool, bool, bool)), AppError> {
    let scope = load_member_rbac_scope(state, workspace_id, auth).await?;
    if let Some(ns) = query
        .namespace
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        scope.check_namespace(ns)?;
    }
    scope.check_explicit_cluster(query.cluster_id)?;
    Ok((scope, parse_runtime_filter(query.runtime.as_deref())?))
}

#[allow(clippy::too_many_arguments)]
async fn list_unified_workloads_with_client(
    state: AppState,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    scope: MemberRbacScope,
    k8s_client: Option<K8sClient>,
    query: UnifiedWorkloadsQuery,
    (want_k8s, want_docker, want_swarm): (bool, bool, bool),
) -> Result<impl IntoResponse, AppError> {
    let limit = clamp_limit(query.limit)?;
    let k8s_configured = k8s_client.is_some();

    let mut items: Vec<WorkloadSummary> = Vec::new();
    if want_k8s && let Some(ref client) = k8s_client {
        let mut k8s_items = list_k8s_workloads(
            client,
            query.namespace.as_deref(),
            query.kind.as_deref(),
            K8S_UNIFIED_FETCH_CAP,
        )
        .await?;
        if let Some(ref allowed_ns) = scope.allowed_namespaces {
            k8s_items.retain(|w| {
                w.namespace
                    .as_deref()
                    .is_some_and(|ns| allowed_ns.iter().any(|a| a == ns))
            });
        }
        items.append(&mut k8s_items);
    }

    let allowed_nodes = if want_docker || want_swarm {
        resolve_allowed_docker_read_nodes(&state, ws.workspace_id, &auth, query.node_id).await?
    } else {
        None
    };

    let adapter = DockerWorkloadsAdapter::new(state);
    if want_docker {
        let docker_res = adapter
            .list_containers(
                ws.workspace_id,
                query.node_id,
                query.all.unwrap_or(true),
                allowed_nodes.as_ref(),
            )
            .await?;
        for c in docker_res.items {
            let name = c
                .container
                .names
                .first()
                .map(|n| n.trim_start_matches('/').to_owned())
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| c.container.id.chars().take(12).collect());
            items.push(WorkloadSummary {
                id: format!("container:{}:{}", c.node_id, c.container.id),
                runtime: "docker".to_owned(),
                kind: "container".to_owned(),
                name,
                namespace: None,
                node_id: Some(c.node_id),
                node_name: Some(c.hostname),
                image: Some(c.container.image),
                status: c.container.state,
                replicas_desired: None,
                replicas_ready: None,
                created_at: c.container.created_at,
            });
        }
    }

    if want_swarm {
        let swarm_res = adapter
            .list_swarm_services(ws.workspace_id, query.node_id, allowed_nodes.as_ref())
            .await?;
        for s in swarm_res.items {
            let desired = s
                .service
                .replicas_desired
                .and_then(|v| i64::try_from(v).ok());
            let ready = s
                .service
                .replicas_running
                .and_then(|v| i64::try_from(v).ok());
            let status = if ready.unwrap_or(0) >= desired.unwrap_or(0) {
                "ready".to_owned()
            } else {
                "updating".to_owned()
            };
            items.push(WorkloadSummary {
                id: format!("service:{}:{}", s.node_id, s.service.id),
                runtime: "swarm".to_owned(),
                kind: "service".to_owned(),
                name: s.service.name,
                namespace: None,
                node_id: Some(s.node_id),
                node_name: Some(s.hostname),
                image: Some(s.service.image),
                status,
                replicas_desired: desired,
                replicas_ready: ready,
                created_at: None,
            });
        }
    }

    paginate_unified_workloads(
        &req_id,
        k8s_configured,
        items,
        query.cursor.as_deref(),
        limit,
    )
}

/// `GET /api/v1/workloads/{runtime}/{id}` (`viewer+`) — Inspects workload with Secret/env masking.
#[cfg(any(test, feature = "test-support"))]
#[tracing::instrument(skip(state, k8s_ov), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, runtime = %runtime, workload_id = %id))]
pub async fn inspect_unified_workload(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    OptionalK8sOverride(k8s_ov): OptionalK8sOverride,
    Path((runtime, id)): Path<(String, String)>,
    Query(query): Query<WorkloadTargetQuery>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Viewer)?;
    let scope = load_member_rbac_scope(&state, ws.workspace_id, &auth).await?;
    let k8s_client = if runtime.trim().eq_ignore_ascii_case("k8s") {
        let resolved_cluster_id =
            check_k8s_inspect_scope(&state, ws.workspace_id, &scope, &id, &query).await?;
        Some(
            require_k8s_client(
                &state,
                ws.workspace_id,
                resolved_cluster_id,
                k8s_ov.as_ref(),
            )
            .await?,
        )
    } else {
        None
    };
    inspect_unified_workload_inner(state, req_id, auth, ws, k8s_client, runtime, id, query).await
}

/// `GET /api/v1/workloads/{runtime}/{id}` (`viewer+`) — Inspects workload with Secret/env masking.
#[cfg(not(any(test, feature = "test-support")))]
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, runtime = %runtime, workload_id = %id))]
pub async fn inspect_unified_workload(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    Path((runtime, id)): Path<(String, String)>,
    Query(query): Query<WorkloadTargetQuery>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Viewer)?;
    let scope = load_member_rbac_scope(&state, ws.workspace_id, &auth).await?;
    let k8s_client = if runtime.trim().eq_ignore_ascii_case("k8s") {
        let resolved_cluster_id =
            check_k8s_inspect_scope(&state, ws.workspace_id, &scope, &id, &query).await?;
        Some(require_k8s_client(&state, ws.workspace_id, resolved_cluster_id).await?)
    } else {
        None
    };
    inspect_unified_workload_inner(state, req_id, auth, ws, k8s_client, runtime, id, query).await
}

async fn check_k8s_inspect_scope(
    state: &AppState,
    workspace_id: WorkspaceId,
    scope: &MemberRbacScope,
    id: &str,
    query: &WorkloadTargetQuery,
) -> Result<Option<ClusterId>, AppError> {
    let target = parse_k8s_target(
        id,
        query.namespace.as_deref(),
        query.kind.as_deref(),
        K8sResourceKind::Deployment,
    )?;
    scope.check_namespace(&target.namespace)?;
    check_k8s_cluster_scope(state, workspace_id, scope, query.cluster_id).await
}

#[allow(clippy::too_many_arguments)]
async fn inspect_unified_workload_inner(
    state: AppState,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    k8s_client: Option<K8sClient>,
    runtime: String,
    id: String,
    query: WorkloadTargetQuery,
) -> Result<impl IntoResponse, AppError> {
    let detail = match runtime.trim().to_ascii_lowercase().as_str() {
        "k8s" => {
            let client = k8s_client.ok_or_else(|| {
                AppError::new(
                    ErrorCode::NotFound,
                    "no Kubernetes cluster configured in workspace",
                )
            })?;
            let target = parse_k8s_target(
                &id,
                query.namespace.as_deref(),
                query.kind.as_deref(),
                K8sResourceKind::Deployment,
            )?;
            inspect_k8s_workload(&client, &target).await?
        }
        "docker" | "swarm" => {
            let adapter = DockerWorkloadsAdapter::new(state.clone());
            let target_node = resolve_scoped_single_docker_node(
                &adapter,
                &state,
                ws.workspace_id,
                &auth,
                query.node_id,
            )
            .await?;
            inspect_docker_or_swarm_detail(&adapter, ws.workspace_id, target_node, &runtime, &id)
                .await?
        }
        other => {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("unsupported workload runtime '{other}'"),
            ));
        }
    };
    Ok(ok_json(&req_id, detail))
}

async fn inspect_docker_or_swarm_detail(
    adapter: &DockerWorkloadsAdapter,
    workspace_id: WorkspaceId,
    target_node: common::NodeId,
    runtime: &str,
    id: &str,
) -> Result<WorkloadDetail, AppError> {
    let rt = runtime.trim().to_ascii_lowercase();
    let (kind, item_id, name, status, raw_env, mut val) = if rt == "docker" {
        let info = adapter
            .inspect_container(workspace_id, Some(target_node), id)
            .await?;
        let val = serde_json::to_value(&info).unwrap_or_else(|_| json!({}));
        ("container", info.id, info.name, info.state, info.env, val)
    } else {
        let info = adapter
            .inspect_swarm_service(workspace_id, Some(target_node), id)
            .await?;
        let val = serde_json::to_value(&info).unwrap_or_else(|_| json!({}));
        ("service", info.id, info.name, info.mode, info.env, val)
    };
    let masked_env = mask_env_pairs(&raw_env);
    if let Some(obj) = val.as_object_mut() {
        obj.insert("env".to_owned(), json!(masked_env));
    }
    Ok(WorkloadDetail {
        id: item_id,
        runtime: rt,
        kind: kind.to_owned(),
        name,
        namespace: None,
        status,
        env: masked_env,
        events: Vec::new(),
        masked_manifest: val,
    })
}

#[derive(Debug, Deserialize)]
pub struct UnifiedWorkloadsQuery {
    #[serde(default)]
    pub runtime: Option<String>,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub node_id: Option<NodeId>,
    #[serde(default)]
    pub cluster_id: Option<ClusterId>,
    #[serde(default)]
    pub all: Option<bool>,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<u16>,
}

#[derive(Debug, Deserialize, Default)]
pub struct WorkloadTargetQuery {
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub node_id: Option<NodeId>,
    #[serde(default)]
    pub cluster_id: Option<ClusterId>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScaleWorkloadRequest {
    pub replicas: i64,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub node_id: Option<NodeId>,
    #[serde(default)]
    pub cluster_id: Option<ClusterId>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct RollbackWorkloadRequest {
    #[serde(default)]
    pub revision: Option<u64>,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub cluster_id: Option<ClusterId>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplyManifestRequest {
    pub manifest: String,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub cluster_id: Option<ClusterId>,
}

#[derive(Debug, Deserialize)]
pub struct UnifiedExecWsQuery {
    pub ticket: Option<String>,
    pub workspace_id: Option<WorkspaceId>,
    pub cluster_id: Option<ClusterId>,
    pub namespace: Option<String>,
    pub container: Option<String>,
    pub node_id: Option<NodeId>,
    pub cmd: Option<String>,
    pub cols: Option<u16>,
    pub rows: Option<u16>,
}

pub(crate) fn parse_runtime_filter(runtime: Option<&str>) -> Result<(bool, bool, bool), AppError> {
    let norm = runtime
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("all")
        .to_ascii_lowercase();
    match norm.as_str() {
        "all" => Ok((true, true, true)),
        "k8s" => Ok((true, false, false)),
        "docker" => Ok((false, true, false)),
        "swarm" => Ok((false, false, true)),
        other => Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("unsupported runtime '{other}'"),
        )),
    }
}

pub(crate) fn paginate_unified_workloads(
    req_id: &RequestId,
    k8s_configured: bool,
    mut items: Vec<WorkloadSummary>,
    cursor: Option<&str>,
    limit: u16,
) -> Result<Response, AppError> {
    items.sort_by(|a, b| a.id.cmp(&b.id));
    if let Some(raw_cursor) = cursor {
        let cur = PageCursor::decode(raw_cursor)?;
        let sort_key = cur.sort_key.ok_or_else(|| {
            DomainError::InvalidCursor("workloads cursor missing sort_key".to_owned())
        })?;
        items.retain(|w| w.id.as_str() > sort_key.as_str());
    }
    let has_more = items.len() > usize::from(limit);
    items.truncate(usize::from(limit));
    let next_cursor = if has_more {
        items
            .last()
            .map(|w| {
                PageCursor {
                    ts: None,
                    sort_key: Some(w.id.clone()),
                    id: Uuid::nil(),
                }
                .encode()
            })
            .transpose()?
    } else {
        None
    };

    Ok(paginated_json(
        req_id,
        WorkloadsListResponse {
            k8s_configured,
            items,
        },
        next_cursor,
        has_more,
        limit,
    )
    .into_response())
}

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

/// `POST /api/v1/hosts/{id}/drain` (`operator+` + `StepUpVerified` + optional 4-Eyes) — K8s/Swarm drain.
#[tracing::instrument(skip(state, ctx, headers), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn drain_host(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    headers: HeaderMap,
    Path(raw_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    ctx.ws.require(WorkspaceRole::Operator)?;
    let node_id: NodeId = raw_id.parse()?;
    let target_binding = node_id.to_string();
    StepUpVerified::peek_for_action_from_headers(
        &state.ephemeral_tokens,
        &headers,
        ctx.auth.user_id,
        ctx.ws.workspace_id,
        Some((ACTION_HOST_DRAIN, &target_binding)),
    )
    .await?;

    let scope = load_member_rbac_scope(&state, ctx.ws.workspace_id, &ctx.auth).await?;
    if scope.allowed_namespaces.is_some() {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "namespace-scoped members cannot drain cluster nodes",
        ));
    }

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

    check_docker_node_scope(&state, ctx.ws.workspace_id, &ctx.auth, node_id).await?;
    if !matches!(
        runtime_kind,
        RuntimeKind::Kubernetes | RuntimeKind::DockerSwarm
    ) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "host drain is only supported for kubernetes and docker_swarm hosts",
        ));
    }

    let _step_up = StepUpVerified::consume_for_action_from_headers(
        &state.ephemeral_tokens,
        &headers,
        ctx.auth.user_id,
        ctx.ws.workspace_id,
        Some((ACTION_HOST_DRAIN, &target_binding)),
    )
    .await?;
    let drain_payload = canonical_payload_sha256(&json!({ "node_id": node_id }));
    consume_four_eyes_if_enabled(
        &state,
        ctx.ws.workspace_id,
        ctx.auth.user_id,
        ctx.req_id.as_uuid(),
        ctx.ip_addr,
        &headers,
        ACTION_HOST_DRAIN,
        &node_id.to_string(),
        &drain_payload,
        true,
    )
    .await?;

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
#[allow(clippy::too_many_arguments)]
pub async fn exec_unified_ws(
    State(state): State<AppState>,
    meta: PtyAuditMeta,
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
                meta,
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
                meta,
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
