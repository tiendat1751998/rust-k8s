//! Unified workload listing, inspection, and shared PG audit helper (`/api/v1/workloads*`).

use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use common::{ClusterId, DomainError, ErrorCode, PageCursor, WorkspaceId, clamp_limit};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::AppState;
use crate::auth::{AuthUser, WorkspaceContext, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::{ok_json, paginated_json};

use crate::workloads::docker::DockerWorkloadsAdapter;
#[cfg(not(any(test, feature = "test-support")))]
use crate::workloads::k8s::resolve_workspace_k8s_client_pg;
use crate::workloads::k8s::{
    K8sResourceKind, WorkloadDetail, WorkloadSummary, WorkloadsListResponse, inspect_k8s_workload,
    list_k8s_workloads, mask_env_pairs, parse_k8s_target,
};
#[cfg(any(test, feature = "test-support"))]
use crate::workloads::k8s::{K8sTestOverride, OptionalK8sOverride, resolve_workspace_k8s_client};
use crate::workloads::k8s_client::K8sClient;
use crate::workloads::rbac_scope::{
    MemberRbacScope, check_k8s_cluster_scope, load_member_rbac_scope,
    resolve_allowed_docker_read_nodes, resolve_scoped_single_docker_node,
};

const K8S_UNIFIED_FETCH_CAP: u16 = 500;

pub use crate::workloads::rbac_scope::RequestAuditCtx;
pub use crate::workloads::unified_dto::{
    ApplyManifestRequest, RollbackWorkloadRequest, ScaleWorkloadRequest, UnifiedExecWsQuery,
    UnifiedWorkloadsQuery, WorkloadTargetQuery,
};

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
        resolve_workspace_k8s_client(&state, ws.workspace_id, query.cluster_id, k8s_ov.as_ref())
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
        resolve_workspace_k8s_client_pg(&state, ws.workspace_id, query.cluster_id).await?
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
    Ok((scope, parse_runtime_filter(query.runtime.as_deref())?))
}

fn parse_runtime_filter(runtime: Option<&str>) -> Result<(bool, bool, bool), AppError> {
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
    if want_k8s && (query.cluster_id.is_some() || k8s_client.is_some()) {
        check_k8s_cluster_scope(&state, ws.workspace_id, &scope, query.cluster_id).await?;
    }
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

    items.sort_by(|a, b| a.id.cmp(&b.id));
    if let Some(raw_cursor) = query.cursor.as_deref() {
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
        &req_id,
        WorkloadsListResponse {
            k8s_configured,
            items,
        },
        next_cursor,
        has_more,
        limit,
    ))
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
        check_k8s_inspect_scope(&state, ws.workspace_id, &scope, &id, &query).await?;
        Some(require_k8s_client(&state, ws.workspace_id, query.cluster_id, k8s_ov.as_ref()).await?)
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
        check_k8s_inspect_scope(&state, ws.workspace_id, &scope, &id, &query).await?;
        Some(require_k8s_client(&state, ws.workspace_id, query.cluster_id).await?)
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
) -> Result<(), AppError> {
    let target = parse_k8s_target(
        id,
        query.namespace.as_deref(),
        query.kind.as_deref(),
        K8sResourceKind::Deployment,
    )?;
    scope.check_namespace(&target.namespace)?;
    check_k8s_cluster_scope(state, workspace_id, scope, query.cluster_id).await?;
    Ok(())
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
