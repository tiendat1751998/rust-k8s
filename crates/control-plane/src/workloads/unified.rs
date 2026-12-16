//! Unified workload listing, inspection, mutations, host drain, exec WS, and DTOs (`/api/v1/workloads*`).

use axum::Json;
use axum::body::Bytes;
use axum::extract::ws::WebSocketUpgrade;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use common::{
    Capability, ClusterId, ContainerShellPreset, DomainError, ErrorCode, InStreamRedactor, NodeId,
    PageCursor, WorkspaceId, clamp_limit,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use uuid::Uuid;

use crate::AppState;
use crate::approvals::{
    ACTION_HOST_DRAIN, ACTION_K8S_KUBE_SYSTEM_MUTATE, canonical_payload_sha256,
    consume_four_eyes_defer_audit_in_tx_with_governance,
    consume_four_eyes_if_enabled_with_governance,
};
use crate::auth::policy::PolicyResource;
use crate::auth::{AuthUser, PolicyEngine, StepUpVerified, WorkspaceContext, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::{ok_json, paginated_json};
use crate::inventory::RuntimeKind;
use crate::inventory::pty_proxy::PtyAuditMeta;
use crate::workloads::docker::{DockerWorkloadsAdapter, ExecContainerWsQuery, exec_container_ws};
use crate::workloads::k8s::{
    DrainOutcomeDto, K8sResourceKind, WorkloadDetail, WorkloadSummary, WorkloadsListResponse,
    inspect_k8s_workload, list_k8s_workloads, mask_env_pairs, parse_k8s_target,
    resolve_workspace_k8s_client_pg, validate_k8s_ident,
};
use crate::workloads::k8s_client::K8sClient;
use crate::workloads::k8s_drain::{DrainExecutionOpts, execute_k8s_node_drain_leased};
use crate::workloads::k8s_lifecycle::{
    K8sWorkloadKind, restart_k8s_workload_exec, rollback_k8s_workload_exec, scale_k8s_workload_exec,
};
use crate::workloads::k8s_ops::{
    K8sDiffResponse, apply_k8s_manifests, diff_k8s_manifests, escalate_if_live_pod_spec_privileged,
    validate_k8s_multi_manifests,
};
use crate::workloads::k8s_streams::{K8sExecWsQuery, exec_k8s_ws};
use crate::workloads::rbac_scope::{
    check_kube_system_four_eyes, resolve_effective_k8s_cluster_id,
    resolve_scoped_single_docker_node_with_policy,
};

const K8S_UNIFIED_FETCH_CAP: u16 = 500;

pub use crate::workloads::rbac_scope::RequestAuditCtx;

pub(crate) async fn require_k8s_client(
    state: &AppState,
    workspace_id: WorkspaceId,
    cluster_id: Option<ClusterId>,
) -> Result<K8sClient, AppError> {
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

const MAX_WORKLOAD_WARNING_CHARS: usize = 256;

fn is_degradable_runtime_err(err: &AppError) -> bool {
    matches!(
        err.code(),
        ErrorCode::AgentUnreachable
            | ErrorCode::UpstreamTimeout
            | ErrorCode::NotFound
            | ErrorCode::InternalError
    )
}

fn format_degraded_runtime_warning(runtime: &str, err: &AppError) -> (String, String) {
    let redacted = InStreamRedactor::redact_str(err.message());
    let clamped: String = format!("{runtime}: {redacted}")
        .chars()
        .take(MAX_WORKLOAD_WARNING_CHARS)
        .collect();
    (redacted, clamped)
}

fn is_implicit_all_runtime_query(runtime: Option<&str>) -> bool {
    runtime
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_none_or(|r| r.eq_ignore_ascii_case("all"))
}

/// `GET /api/v1/workloads` (`k8s:read` or `docker:read`) — Merges K8s `:6443` workloads with Docker/Swarm items.
#[tracing::instrument(skip(state, policy), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn list_unified_workloads(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Query(query): Query<UnifiedWorkloadsQuery>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_of_scopes(&[
        (Capability::K8sRead, WorkspaceRole::Viewer),
        (Capability::DockerRead, WorkspaceRole::Viewer),
    ])?;
    let runtime_norm = prepare_list_scope(&policy, &query)?;
    let is_implicit_all_runtimes = is_implicit_all_runtime_query(query.runtime.as_deref())
        && runtime_norm.0
        && (runtime_norm.1 || runtime_norm.2);
    let mut warnings: Vec<String> = Vec::new();
    let (k8s_client, resolved_cluster_id) = if runtime_norm.0 {
        let resolved_cluster_id =
            resolve_effective_k8s_cluster_id(&state, ws.workspace_id, query.cluster_id).await?;
        let query_ns = query
            .namespace
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        policy.require_cluster(
            Capability::K8sRead,
            resolved_cluster_id,
            query_ns,
            WorkspaceRole::Viewer,
        )?;
        let client =
            match resolve_workspace_k8s_client_pg(&state, ws.workspace_id, resolved_cluster_id)
                .await
            {
                Ok(client) => client,
                Err(err) if is_implicit_all_runtimes && is_degradable_runtime_err(&err) => {
                    let (redacted, warning) = format_degraded_runtime_warning("kubernetes", &err);
                    tracing::warn!(
                        workspace_id = %ws.workspace_id,
                        cluster_id = ?resolved_cluster_id,
                        error_code = ?err.code(),
                        error = %redacted,
                        "degrading kubernetes client resolution failure in unified workloads view"
                    );
                    warnings.push(warning);
                    None
                }
                Err(err) => return Err(err),
            };
        (client, resolved_cluster_id)
    } else {
        (None, None)
    };
    list_unified_workloads_with_client(
        state,
        req_id,
        auth,
        ws,
        policy,
        k8s_client,
        resolved_cluster_id,
        query,
        runtime_norm,
        is_implicit_all_runtimes,
        warnings,
    )
    .await
}

fn prepare_list_scope(
    policy: &PolicyEngine,
    query: &UnifiedWorkloadsQuery,
) -> Result<(bool, bool, bool), AppError> {
    let (mut want_k8s, mut want_docker, mut want_swarm) =
        parse_runtime_filter(query.runtime.as_deref())?;
    let explicit_runtime = query
        .runtime
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_some_and(|r| !r.eq_ignore_ascii_case("all"));
    let can_k8s = policy.allows_any_scope(Capability::K8sRead, WorkspaceRole::Viewer);
    let can_docker = policy.allows_any_scope(Capability::DockerRead, WorkspaceRole::Viewer);
    if explicit_runtime {
        if want_k8s && !can_k8s {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "missing required IAM capability 'k8s:read'",
            ));
        }
        if (want_docker || want_swarm) && !can_docker {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "missing required IAM capability 'docker:read'",
            ));
        }
    } else {
        want_k8s &= can_k8s;
        want_docker &= can_docker;
        want_swarm &= can_docker;
    }
    Ok((want_k8s, want_docker, want_swarm))
}

#[allow(clippy::too_many_arguments)]
async fn list_unified_workloads_with_client(
    state: AppState,
    req_id: RequestId,
    _auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    k8s_client: Option<K8sClient>,
    resolved_cluster_id: Option<ClusterId>,
    query: UnifiedWorkloadsQuery,
    (want_k8s, want_docker, want_swarm): (bool, bool, bool),
    is_implicit_all_runtimes: bool,
    mut warnings: Vec<String>,
) -> Result<impl IntoResponse, AppError> {
    let limit = clamp_limit(query.limit)?;
    let k8s_configured =
        k8s_client.is_some() || (resolved_cluster_id.is_some() && !warnings.is_empty());

    let mut items: Vec<WorkloadSummary> = Vec::new();
    if want_k8s && let Some(ref client) = k8s_client {
        match list_k8s_workloads(
            client,
            query.namespace.as_deref(),
            query.kind.as_deref(),
            K8S_UNIFIED_FETCH_CAP,
        )
        .await
        {
            Ok(mut k8s_items) => {
                k8s_items.retain(|w| {
                    let target = match w.namespace.as_deref() {
                        Some(ns) => PolicyResource::Cluster {
                            cluster_id: resolved_cluster_id,
                            namespace: Some(ns),
                        },
                        None => PolicyResource::K8sClusterScoped {
                            cluster_id: resolved_cluster_id,
                        },
                    };
                    policy.allows(Capability::K8sRead, target, WorkspaceRole::Viewer)
                });
                items.append(&mut k8s_items);
            }
            Err(err) if is_implicit_all_runtimes && is_degradable_runtime_err(&err) => {
                let (redacted, warning) = format_degraded_runtime_warning("kubernetes", &err);
                tracing::warn!(
                    workspace_id = %ws.workspace_id,
                    cluster_id = ?resolved_cluster_id,
                    error_code = ?err.code(),
                    error = %redacted,
                    "degrading kubernetes workload listing failure in unified workloads view"
                );
                warnings.push(warning);
            }
            Err(err) => return Err(err),
        }
    }

    let allowed_nodes = if want_docker || want_swarm {
        if let Some(nid) = query.node_id {
            policy
                .require_node_lookup(&state, Capability::DockerRead, nid, WorkspaceRole::Viewer)
                .await?;
        }
        policy
            .resolve_allowed_nodes(
                &state,
                Capability::DockerRead,
                WorkspaceRole::Viewer,
                query.node_id,
            )
            .await?
    } else {
        None
    };

    let adapter = DockerWorkloadsAdapter::new(state.clone());
    if want_docker {
        match adapter
            .list_containers(
                ws.workspace_id,
                query.node_id,
                query.all.unwrap_or(true),
                allowed_nodes.as_ref(),
            )
            .await
        {
            Ok(docker_res) => {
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
            Err(err) if is_implicit_all_runtimes && is_degradable_runtime_err(&err) => {
                let (redacted, warning) = format_degraded_runtime_warning("docker", &err);
                tracing::warn!(
                    workspace_id = %ws.workspace_id,
                    node_id = ?query.node_id,
                    error_code = ?err.code(),
                    error = %redacted,
                    "degrading docker container listing failure in unified workloads view"
                );
                warnings.push(warning);
            }
            Err(err) => return Err(err),
        }
    }

    if want_swarm {
        match adapter
            .list_swarm_services(ws.workspace_id, query.node_id, allowed_nodes.as_ref())
            .await
        {
            Ok(swarm_res) => {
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
            Err(err) if is_implicit_all_runtimes && is_degradable_runtime_err(&err) => {
                let (redacted, warning) = format_degraded_runtime_warning("swarm", &err);
                tracing::warn!(
                    workspace_id = %ws.workspace_id,
                    node_id = ?query.node_id,
                    error_code = ?err.code(),
                    error = %redacted,
                    "degrading swarm service listing failure in unified workloads view"
                );
                warnings.push(warning);
            }
            Err(err) => return Err(err),
        }
    }

    paginate_unified_workloads(
        &req_id,
        k8s_configured,
        items,
        warnings,
        query.cursor.as_deref(),
        limit,
    )
}

/// `GET /api/v1/workloads/{runtime}/{id}` (`k8s:read` or `docker:read`) — Inspects workload with Secret/env masking.
#[tracing::instrument(skip(state, policy), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, runtime = %runtime, workload_id = %id))]
pub async fn inspect_unified_workload(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Path((runtime, id)): Path<(String, String)>,
    Query(query): Query<WorkloadTargetQuery>,
) -> Result<impl IntoResponse, AppError> {
    let k8s_client = if runtime.trim().eq_ignore_ascii_case("k8s") {
        let resolved_cluster_id =
            check_k8s_inspect_scope(&state, ws.workspace_id, &policy, &id, &query).await?;
        Some(require_k8s_client(&state, ws.workspace_id, resolved_cluster_id).await?)
    } else if matches!(
        runtime.trim().to_ascii_lowercase().as_str(),
        "docker" | "swarm"
    ) {
        policy.require_any_scope(Capability::DockerRead, WorkspaceRole::Viewer)?;
        None
    } else {
        policy.require_any_of_scopes(&[
            (Capability::K8sRead, WorkspaceRole::Viewer),
            (Capability::DockerRead, WorkspaceRole::Viewer),
        ])?;
        None
    };
    inspect_unified_workload_inner(
        state, req_id, auth, ws, policy, k8s_client, runtime, id, query,
    )
    .await
}

async fn check_k8s_inspect_scope(
    state: &AppState,
    workspace_id: WorkspaceId,
    policy: &PolicyEngine,
    id: &str,
    query: &WorkloadTargetQuery,
) -> Result<Option<ClusterId>, AppError> {
    let target = parse_k8s_target(
        id,
        query.namespace.as_deref(),
        query.kind.as_deref(),
        K8sResourceKind::Deployment,
    )?;
    let resolved_cluster_id =
        resolve_effective_k8s_cluster_id(state, workspace_id, query.cluster_id).await?;
    policy.require_cluster(
        Capability::K8sRead,
        resolved_cluster_id,
        Some(&target.namespace),
        WorkspaceRole::Viewer,
    )?;
    Ok(resolved_cluster_id)
}

#[allow(clippy::too_many_arguments)]
async fn inspect_unified_workload_inner(
    state: AppState,
    req_id: RequestId,
    _auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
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
            let target_node = resolve_scoped_single_docker_node_with_policy(
                &adapter,
                &state,
                &policy,
                Capability::DockerRead,
                WorkspaceRole::Viewer,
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
    #[serde(default)]
    pub shell: Option<ContainerShellPreset>,
    #[serde(default)]
    pub user: Option<String>,
    pub cols: Option<u16>,
    pub rows: Option<u16>,
    #[serde(default)]
    pub approval_request_id: Option<uuid::Uuid>,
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
    warnings: Vec<String>,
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
            warnings,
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
    let resolved_cluster_id =
        resolve_effective_k8s_cluster_id(state, ctx.ws.workspace_id, cluster_id).await?;
    let min_role = if namespace.eq_ignore_ascii_case("kube-system") {
        WorkspaceRole::Admin
    } else {
        WorkspaceRole::Operator
    };
    ctx.policy.require_cluster(
        Capability::K8sWrite,
        resolved_cluster_id,
        Some(namespace),
        min_role,
    )?;
    if namespace.eq_ignore_ascii_case("kube-system") {
        ctx.policy.require_workspace_admin()?;
    }
    check_kube_system_four_eyes(
        state,
        ctx.ws.workspace_id,
        ctx.auth.user_id,
        ctx.ws.role,
        ctx.auth.session_id.is_some(),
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

fn parse_legacy_k8s_lifecycle_target(
    raw_id: &str,
    query_ns: Option<&str>,
) -> Result<(K8sWorkloadKind, String, String), AppError> {
    let parts: Vec<&str> = raw_id.split(':').collect();
    let (kind, ns_raw, name_raw) = match parts.as_slice() {
        [k, ns, name] => (K8sWorkloadKind::parse(k)?, *ns, *name),
        [ns, name] => (K8sWorkloadKind::Deployment, *ns, *name),
        [name] => (
            K8sWorkloadKind::Deployment,
            query_ns.unwrap_or("default"),
            *name,
        ),
        _ => {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "invalid Kubernetes workload identifier format",
            ));
        }
    };
    Ok((
        kind,
        validate_k8s_ident(ns_raw, "namespace")?,
        validate_k8s_ident(name_raw, "name")?,
    ))
}

/// `POST /api/v1/workloads/{runtime}/{id}/scale` (`k8s:write` or `docker:write`, `0..=500` replicas; Deployment + StatefulSet).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, runtime = %runtime, workload_id = %id))]
pub async fn scale_unified_workload(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((runtime, id)): Path<(String, String)>,
    Json(body): Json<ScaleWorkloadRequest>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy.require_any_of_scopes(&[
        (Capability::K8sWrite, WorkspaceRole::Operator),
        (Capability::DockerWrite, WorkspaceRole::Operator),
    ])?;
    if !(0..=500).contains(&body.replicas) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "replicas must be between 0 and 500",
        ));
    }
    let outcome = match runtime.trim().to_ascii_lowercase().as_str() {
        "k8s" => {
            ctx.policy
                .require_any_scope(Capability::K8sWrite, WorkspaceRole::Operator)?;
            let (kind, ns, name) =
                parse_legacy_k8s_lifecycle_target(&id, body.namespace.as_deref())?;
            if !kind.supports_scale() {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "only Kubernetes Deployments and StatefulSets support scaling",
                ));
            }
            let resolved_cluster_id = authorize_k8s_mutation(
                &state,
                &ctx,
                body.cluster_id,
                kind.as_str(),
                &ns,
                &name,
                json!({ "action": "scale", "replicas": body.replicas }),
            )
            .await?;
            let client =
                require_k8s_client(&state, ctx.ws.workspace_id, resolved_cluster_id).await?;
            scale_k8s_workload_exec(&client, kind, &ns, &name, body.replicas).await?
        }
        "swarm" => {
            ctx.policy
                .require_any_scope(Capability::DockerWrite, WorkspaceRole::Operator)?;
            let adapter = DockerWorkloadsAdapter::new(state.clone());
            let target_node = adapter
                .resolve_single_target(ctx.ws.workspace_id, body.node_id)
                .await?;
            ctx.policy
                .require_node_lookup(
                    &state,
                    Capability::DockerWrite,
                    target_node,
                    WorkspaceRole::Operator,
                )
                .await?;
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

/// `POST /api/v1/workloads/{runtime}/{id}/restart` (`k8s:write` or `docker:write`; Deployment, StatefulSet, DaemonSet).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, runtime = %runtime, workload_id = %id))]
pub async fn restart_unified_workload(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((runtime, id)): Path<(String, String)>,
    Query(query): Query<WorkloadTargetQuery>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy.require_any_of_scopes(&[
        (Capability::K8sWrite, WorkspaceRole::Operator),
        (Capability::DockerWrite, WorkspaceRole::Operator),
    ])?;
    let outcome = match runtime.trim().to_ascii_lowercase().as_str() {
        "k8s" => {
            ctx.policy
                .require_any_scope(Capability::K8sWrite, WorkspaceRole::Operator)?;
            let (kind, ns, name) =
                parse_legacy_k8s_lifecycle_target(&id, query.namespace.as_deref())?;
            let resolved_cluster_id = authorize_k8s_mutation(
                &state,
                &ctx,
                query.cluster_id,
                kind.as_str(),
                &ns,
                &name,
                json!({ "action": "restart" }),
            )
            .await?;
            let client =
                require_k8s_client(&state, ctx.ws.workspace_id, resolved_cluster_id).await?;
            restart_k8s_workload_exec(&client, kind, &ns, &name).await?
        }
        "docker" => {
            ctx.policy
                .require_any_scope(Capability::DockerWrite, WorkspaceRole::Operator)?;
            let adapter = DockerWorkloadsAdapter::new(state.clone());
            let target_node = adapter
                .resolve_single_target(ctx.ws.workspace_id, query.node_id)
                .await?;
            ctx.policy
                .require_node_lookup(
                    &state,
                    Capability::DockerWrite,
                    target_node,
                    WorkspaceRole::Operator,
                )
                .await?;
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

/// `POST /api/v1/workloads/k8s/{id}/rollback` (`k8s:write`) — Rolls back Deployment, StatefulSet, or DaemonSet.
#[tracing::instrument(skip(state, ctx, raw_body), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, workload_id = %id))]
pub async fn rollback_k8s_workload(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<String>,
    raw_body: Bytes,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::K8sWrite, WorkspaceRole::Operator)?;
    let req: RollbackWorkloadRequest = if raw_body.is_empty() {
        RollbackWorkloadRequest::default()
    } else {
        serde_json::from_slice(&raw_body)
            .map_err(|_| AppError::new(ErrorCode::InvalidInput, "invalid JSON rollback payload"))?
    };
    let (kind, ns, name) = parse_legacy_k8s_lifecycle_target(&id, req.namespace.as_deref())?;
    let resolved_cluster_id = authorize_k8s_mutation(
        &state,
        &ctx,
        req.cluster_id,
        kind.as_str(),
        &ns,
        &name,
        json!({ "action": "rollback", "revision": req.revision }),
    )
    .await?;
    let client = require_k8s_client(&state, ctx.ws.workspace_id, resolved_cluster_id).await?;
    let outcome = rollback_k8s_workload_exec(&client, kind, &ns, &name, req.revision).await?;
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

/// `POST /api/v1/workloads/k8s/diff` (`k8s:write`) — Dry-runs `1..=16` YAML/JSON documents and masks any `Secret`.
#[tracing::instrument(skip(state, ctx, body), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn diff_k8s_workload(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Json(body): Json<ApplyManifestRequest>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::K8sWrite, WorkspaceRole::Operator)?;
    let default_ns_raw = body.namespace.as_deref().unwrap_or("default");
    let default_ns = validate_k8s_ident(default_ns_raw, "namespace")?;
    let docs = validate_k8s_multi_manifests(&body.manifest, &default_ns, true)?;

    let resolved_cluster_id =
        resolve_effective_k8s_cluster_id(&state, ctx.ws.workspace_id, body.cluster_id).await?;
    for doc in &docs {
        match doc.namespace.as_deref() {
            Some(ns) => ctx.policy.require_cluster(
                Capability::K8sWrite,
                resolved_cluster_id,
                Some(ns),
                WorkspaceRole::Operator,
            )?,
            None => ctx.policy.require_k8s_cluster_scoped(
                Capability::K8sWrite,
                resolved_cluster_id,
                WorkspaceRole::Operator,
            )?,
        }
    }
    let client = require_k8s_client(&state, ctx.ws.workspace_id, resolved_cluster_id).await?;
    let has_privileged = docs.iter().any(|d| d.is_privileged_scope);
    let documents = diff_k8s_manifests(&client, &docs).await?;
    Ok(ok_json(
        &ctx.req_id,
        K8sDiffResponse {
            documents,
            has_privileged_namespace_or_cluster_scope: has_privileged,
        },
    ))
}

/// `POST /api/v1/workloads/k8s/apply` (`long_ops_router()`, `k8s:write`; `admin + StepUp + 4-Eyes` for `kube-system` or cluster-scoped RBAC/CRD/Namespace).
#[tracing::instrument(skip(state, ctx, body), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn apply_k8s_workload(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Json(body): Json<ApplyManifestRequest>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::K8sWrite, WorkspaceRole::Operator)?;
    let explicit_ns = body
        .namespace
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| validate_k8s_ident(s, "namespace"))
        .transpose()?;
    let default_ns = explicit_ns.as_deref().unwrap_or("default");
    let mut docs = validate_k8s_multi_manifests(&body.manifest, default_ns, false)?;

    let resolved_cluster_id =
        resolve_effective_k8s_cluster_id(&state, ctx.ws.workspace_id, body.cluster_id).await?;
    for doc in &docs {
        match doc.namespace.as_deref() {
            Some(ns) => ctx.policy.require_cluster(
                Capability::K8sWrite,
                resolved_cluster_id,
                Some(ns),
                WorkspaceRole::Operator,
            )?,
            None => ctx.policy.require_k8s_cluster_scoped(
                Capability::K8sWrite,
                resolved_cluster_id,
                WorkspaceRole::Operator,
            )?,
        }
    }
    let static_privileged = docs.iter().any(|d| d.is_privileged_scope);
    let target_cid = resolved_cluster_id
        .unwrap_or_else(|| ClusterId::from_uuid(Uuid::nil()))
        .to_string();

    let mut used_totp_step_up = false;
    if static_privileged {
        ctx.policy.require_workspace_admin()?;
        let peek = StepUpVerified::peek_with_governance(
            &state,
            &ctx.headers,
            &ctx.auth,
            ctx.ws,
            Some(("k8s.kube_system_mutate", &target_cid)),
        )
        .await?;
        used_totp_step_up = peek.used_totp;
    }

    let client = require_k8s_client(&state, ctx.ws.workspace_id, resolved_cluster_id)
        .await?
        .with_mutation_timeout();

    for doc in &mut docs {
        escalate_if_live_pod_spec_privileged(&client, doc).await?;
    }
    let has_privileged = docs.iter().any(|d| d.is_privileged_scope);
    if has_privileged && !static_privileged {
        ctx.policy.require_workspace_admin()?;
        let peek = StepUpVerified::peek_with_governance(
            &state,
            &ctx.headers,
            &ctx.auth,
            ctx.ws,
            Some(("k8s.kube_system_mutate", &target_cid)),
        )
        .await?;
        used_totp_step_up = peek.used_totp;
    }

    if has_privileged {
        let mut approval_obj = serde_json::Map::new();
        approval_obj.insert("action".to_owned(), json!("apply"));
        approval_obj.insert("cluster_id".to_owned(), json!(resolved_cluster_id));
        approval_obj.insert("manifest".to_owned(), json!(&body.manifest));
        if let Some(ref ns) = explicit_ns {
            approval_obj.insert("namespace".to_owned(), json!(ns));
        }
        let approval_sha = canonical_payload_sha256(&Value::Object(approval_obj));
        let mut tx1 = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
        let approval_audit = match consume_four_eyes_defer_audit_in_tx_with_governance(
            &mut tx1,
            &state,
            ctx.ws.workspace_id,
            ctx.auth.user_id,
            ctx.ws.role,
            ctx.auth.session_id.is_some(),
            ctx.req_id.as_uuid(),
            ctx.ip_addr,
            &ctx.headers,
            ACTION_K8S_KUBE_SYSTEM_MUTATE,
            &target_cid,
            &approval_sha,
            used_totp_step_up,
        )
        .await
        {
            Ok(a) => a,
            Err(err) => {
                let _ = tx1.rollback().await;
                return Err(err);
            }
        };
        match StepUpVerified::consume_with_governance(
            &state,
            &ctx.headers,
            &ctx.auth,
            ctx.ws,
            Some(("k8s.kube_system_mutate", &target_cid)),
        )
        .await
        {
            Ok(step_up) => {
                used_totp_step_up = step_up.used_totp;
            }
            Err(err) => {
                let _ = tx1.rollback().await;
                return Err(err);
            }
        }
        if let Some(audit) = approval_audit {
            audit
                .record(&mut tx1, state.audit_chain_key.as_bytes())
                .await?;
        }
        tx1.commit().await?;
    }

    if ctx.ws.role != WorkspaceRole::Admin {
        for doc in &mut docs {
            doc.disable_unspecified_automount_sa_token();
        }
    }

    let results = apply_k8s_manifests(&client, &docs).await?;
    let target_summary = if results.len() == 1 {
        let r = &results[0];
        format!(
            "{}:{}:{}",
            r.kind,
            r.namespace.as_deref().unwrap_or("_cluster"),
            r.name
        )
    } else {
        format!("{}:multi:{}", target_cid, results.len())
    };
    audit_if_pg(
        &state,
        &ctx,
        used_totp_step_up,
        "workload.applied",
        &target_summary,
        json!({
            "applied_count": results.len(),
            "has_privileged_namespace_or_cluster_scope": has_privileged,
            "targets": results,
        }),
    )
    .await?;

    Ok(ok_json(
        &ctx.req_id,
        json!({
            "applied": true,
            "applied_count": results.len(),
            "has_privileged_namespace_or_cluster_scope": has_privileged,
            "results": results,
        }),
    ))
}

/// `POST /api/v1/hosts/{id}/drain` (`k8s:write` or `docker:write` + `StepUpVerified` + optional 4-Eyes) — K8s/Swarm drain.
#[tracing::instrument(skip(state, ctx, headers), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn drain_host(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    headers: HeaderMap,
    Path(raw_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy.require_any_of_scopes(&[
        (Capability::K8sWrite, WorkspaceRole::Operator),
        (Capability::DockerWrite, WorkspaceRole::Operator),
    ])?;
    let node_id: NodeId = raw_id.parse()?;
    let target_binding = node_id.to_string();
    StepUpVerified::peek_with_governance(
        &state,
        &headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_HOST_DRAIN, &target_binding)),
    )
    .await?;

    let (runtime_kind, hostname, cluster_id) =
        match lookup_drain_node_pg(&state, ctx.ws.workspace_id, node_id).await {
            Ok(info) => info,
            Err(err) if err.code() == ErrorCode::NotFound => {
                if !ctx.policy.allows(
                    Capability::K8sWrite,
                    PolicyResource::Workspace,
                    WorkspaceRole::Operator,
                ) && !ctx.policy.allows(
                    Capability::DockerWrite,
                    PolicyResource::Workspace,
                    WorkspaceRole::Operator,
                ) {
                    return Err(AppError::new(
                        ErrorCode::Forbidden,
                        "insufficient permissions to drain host",
                    ));
                }
                return Err(err);
            }
            Err(err) => return Err(err),
        };

    let mut resolved_k8s_cid = None;
    match runtime_kind {
        RuntimeKind::Kubernetes => {
            ctx.policy.require_node(
                Capability::K8sWrite,
                node_id,
                cluster_id,
                WorkspaceRole::Operator,
            )?;
            let resolved_cid =
                resolve_effective_k8s_cluster_id(&state, ctx.ws.workspace_id, cluster_id).await?;
            ctx.policy.require_k8s_cluster_scoped(
                Capability::K8sWrite,
                resolved_cid,
                WorkspaceRole::Operator,
            )?;
            resolved_k8s_cid = resolved_cid;
        }
        RuntimeKind::DockerSwarm => {
            ctx.policy.require_node(
                Capability::DockerWrite,
                node_id,
                cluster_id,
                WorkspaceRole::Operator,
            )?;
        }
        RuntimeKind::Docker | RuntimeKind::BareMetal => {
            let target = PolicyResource::Node {
                node_id,
                cluster_id,
            };
            if !ctx
                .policy
                .allows(Capability::K8sWrite, target, WorkspaceRole::Operator)
                && !ctx
                    .policy
                    .allows(Capability::DockerWrite, target, WorkspaceRole::Operator)
            {
                return Err(AppError::new(
                    ErrorCode::Forbidden,
                    "insufficient permissions to drain host",
                ));
            }
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "host drain is only supported for kubernetes and docker_swarm hosts",
            ));
        }
    }

    let step_up = StepUpVerified::consume_with_governance(
        &state,
        &headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_HOST_DRAIN, &target_binding)),
    )
    .await?;
    let drain_payload = canonical_payload_sha256(&json!({ "node_id": node_id }));
    consume_four_eyes_if_enabled_with_governance(
        &state,
        ctx.ws.workspace_id,
        ctx.auth.user_id,
        ctx.ws.role,
        ctx.auth.session_id.is_some(),
        ctx.req_id.as_uuid(),
        ctx.ip_addr,
        &headers,
        ACTION_HOST_DRAIN,
        &node_id.to_string(),
        &drain_payload,
        step_up.used_totp,
    )
    .await?;

    let outcome = match runtime_kind {
        RuntimeKind::Kubernetes => {
            let resolved_cid = resolved_k8s_cid;
            let client = require_k8s_client(&state, ctx.ws.workspace_id, resolved_cid)
                .await?
                .with_mutation_timeout();
            let drain_resp = execute_k8s_node_drain_leased(
                &state,
                ctx.ws.workspace_id,
                resolved_cid,
                client,
                hostname.clone(),
                DrainExecutionOpts {
                    ignore_empty_dir: true,
                    force_delete_standalone: true,
                    grace_period_secs: None,
                    timeout_secs: state
                        .config
                        .timings
                        .k8s_node_drain_default_timeout
                        .as_secs(),
                },
                Some((node_id, Some(ctx.auth.user_id))),
            )
            .await?;
            DrainOutcomeDto {
                node_id,
                hostname: hostname.clone(),
                runtime_kind,
                cordoned: drain_resp.cordoned,
                evicted_pods: drain_resp.evicted_count,
                skipped_pods: drain_resp.skipped_count,
            }
        }
        RuntimeKind::DockerSwarm => {
            crate::workloads::swarm_ops::drain_swarm_node_with_auto_maintenance(
                &state,
                ctx.ws.workspace_id,
                node_id,
                &hostname,
                ctx.auth.user_id,
            )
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
        step_up.used_totp,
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
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Result<Response, AppError> {
    match runtime.trim().to_ascii_lowercase().as_str() {
        "k8s" => {
            let k8s_cmd = query.cmd.filter(|s| !s.trim().is_empty()).or_else(|| {
                query.shell.map(|preset| match preset {
                    ContainerShellPreset::Bash => "/bin/bash -i".to_owned(),
                    ContainerShellPreset::Auto | ContainerShellPreset::Sh => {
                        "/bin/sh -i".to_owned()
                    }
                })
            });
            let kq = K8sExecWsQuery {
                ticket: query.ticket,
                workspace_id: query.workspace_id,
                cluster_id: query.cluster_id,
                namespace: query.namespace,
                container: query.container,
                cmd: k8s_cmd,
                approval_request_id: query.approval_request_id,
            };
            exec_k8s_ws(state, meta, id, kq, headers, ws).await
        }
        "docker" => {
            let dq = ExecContainerWsQuery {
                ticket: query.ticket,
                workspace_id: query.workspace_id,
                node_id: query.node_id,
                cmd: query.cmd,
                shell: query.shell,
                user: query.user,
                cols: query.cols,
                rows: query.rows,
            };
            exec_container_ws(State(state), meta, Path(id), Query(dq), headers, ws).await
        }
        other => Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("exec is not supported for runtime '{other}'"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn degraded_runtime_warning_redacts_and_clamps_to_256_chars() {
        let long_msg = format!(
            "upstream failure Bearer {} {}",
            concat!("tok_", "secret_value_1234567890"),
            "x".repeat(400)
        );
        let err = AppError::new(ErrorCode::AgentUnreachable, long_msg);
        let (_redacted, warning) = format_degraded_runtime_warning("kubernetes", &err);
        assert!(warning.starts_with("kubernetes: "));
        assert!(warning.chars().count() <= MAX_WORKLOAD_WARNING_CHARS);
        assert!(!warning.contains("secret_value_1234567890"));
    }
}
