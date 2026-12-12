//! Full Kubernetes Workload Lifecycle (Scale, Restart, Revision History, Rollback for Deployment/StatefulSet/DaemonSet) and Manual CronJob Trigger.

use axum::Json;
use axum::body::Bytes;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use common::{Capability, ClusterId, ErrorCode, InStreamRedactor};
use http::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::auth::WorkspaceRole;
use crate::error::AppError;
use crate::http::ok_json;
use crate::workloads::k8s::{resolve_workspace_k8s_client_pg, validate_k8s_ident};
use crate::workloads::k8s_client::K8sClient;
use crate::workloads::k8s_explorer::K8sClusterScopeQuery;
use crate::workloads::k8s_ops::map_k8s_http_status;
use crate::workloads::rbac_scope::{
    RequestAuditCtx, check_kube_system_four_eyes, record_workload_audit,
    resolve_effective_k8s_cluster_id,
};

const MAX_REPLICAS: i64 = 500;
const MAX_K8S_JOB_NAME_LEN: usize = 63;

/// Supported Kubernetes controller kinds for full lifecycle operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum K8sWorkloadKind {
    Deployment,
    StatefulSet,
    DaemonSet,
}

impl K8sWorkloadKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Deployment => "deployment",
            Self::StatefulSet => "stateful_set",
            Self::DaemonSet => "daemon_set",
        }
    }

    pub const fn plural(self) -> &'static str {
        match self {
            Self::Deployment => "deployments",
            Self::StatefulSet => "statefulsets",
            Self::DaemonSet => "daemonsets",
        }
    }

    pub const fn owner_kind(self) -> &'static str {
        match self {
            Self::Deployment => "Deployment",
            Self::StatefulSet => "StatefulSet",
            Self::DaemonSet => "DaemonSet",
        }
    }

    pub const fn supports_scale(self) -> bool {
        matches!(self, Self::Deployment | Self::StatefulSet)
    }

    pub fn parse(raw: &str) -> Result<Self, AppError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "deployment" | "deployments" | "deploy" => Ok(Self::Deployment),
            "statefulset" | "stateful_set" | "statefulsets" | "sts" => Ok(Self::StatefulSet),
            "daemonset" | "daemon_set" | "daemonsets" | "ds" => Ok(Self::DaemonSet),
            other => Err(AppError::new(
                ErrorCode::InvalidInput,
                format!(
                    "unsupported Kubernetes workload kind '{other}'; expected deployment, stateful_set, or daemon_set"
                ),
            )),
        }
    }

    pub fn item_path(self, ns: &str, name: &str) -> String {
        format!("/apis/apps/v1/namespaces/{ns}/{}/{name}", self.plural())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScaleK8sWorkloadRequest {
    pub replicas: i64,
    #[serde(default)]
    pub cluster_id: Option<ClusterId>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterTargetBody {
    #[serde(default)]
    pub cluster_id: Option<ClusterId>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RollbackK8sWorkloadRequest {
    #[serde(default)]
    pub revision: Option<u64>,
    #[serde(default)]
    pub cluster_id: Option<ClusterId>,
}

#[derive(Debug, Clone, Serialize)]
pub struct K8sWorkloadRevisionDto {
    pub revision: u64,
    pub resource_name: String,
    pub images: Vec<String>,
    pub change_cause: Option<String>,
    pub created_at: Option<DateTime<Utc>>,
    pub replicas: Option<i64>,
    pub is_current: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct K8sWorkloadRevisionsResponse {
    pub cluster_id: ClusterId,
    pub kind: K8sWorkloadKind,
    pub namespace: String,
    pub name: String,
    pub revisions: Vec<K8sWorkloadRevisionDto>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TriggerCronJobResponse {
    pub job_name: String,
    pub namespace: String,
    pub cronjob_name: String,
    pub uid: Option<String>,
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

fn parse_rfc3339_opt(val: Option<&Value>) -> Option<DateTime<Utc>> {
    val.and_then(Value::as_str)
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc))
}

fn extract_container_images(obj: &Value, ptr: &str) -> Vec<String> {
    obj.pointer(ptr)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|c| c.get("image").and_then(Value::as_str))
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn owner_matches(
    item: &Value,
    owner_kind: &str,
    owner_name: &str,
    owner_uid: Option<&str>,
) -> bool {
    item.pointer("/metadata/ownerReferences")
        .and_then(Value::as_array)
        .is_some_and(|refs| {
            refs.iter().any(|r| {
                if r.get("kind").and_then(Value::as_str) != Some(owner_kind) {
                    return false;
                }
                match owner_uid {
                    Some(uid) if !uid.is_empty() => {
                        r.get("uid").and_then(Value::as_str) == Some(uid)
                    }
                    _ => r.get("name").and_then(Value::as_str) == Some(owner_name),
                }
            })
        })
}

/// Scales a `Deployment` or `StatefulSet` (`0..=500`) using `/scale` (`application/merge-patch+json`) with fallback to root SMP on `404`/`405`.
pub(crate) async fn scale_k8s_workload_exec(
    client: &K8sClient,
    kind: K8sWorkloadKind,
    ns: &str,
    name: &str,
    replicas: i64,
) -> Result<Value, AppError> {
    if !kind.supports_scale() {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("Kubernetes {} does not support scaling", kind.owner_kind()),
        ));
    }
    if !(0..=MAX_REPLICAS).contains(&replicas) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("replicas must be between 0 and {MAX_REPLICAS}"),
        ));
    }
    let body = serde_json::to_vec(&json!({ "spec": { "replicas": replicas } }))
        .map_err(|_| AppError::new(ErrorCode::InternalError, "failed to encode scale patch"))?;

    let item_path = kind.item_path(ns, name);
    let scale_path = format!("{item_path}/scale");
    let (st, val) = client
        .request_json(
            Method::PATCH,
            &scale_path,
            Some("application/merge-patch+json"),
            Some(body.clone()),
        )
        .await?;
    if st.is_success() {
        return Ok(json!({
            "scaled": true,
            "kind": kind.as_str(),
            "namespace": ns,
            "name": name,
            "replicas": replicas,
        }));
    }
    if matches!(st, StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED) {
        let (fb_st, fb_val) = client
            .request_json(
                Method::PATCH,
                &item_path,
                Some("application/strategic-merge-patch+json"),
                Some(body),
            )
            .await?;
        if !fb_st.is_success() {
            return Err(map_k8s_http_status(fb_st, &fb_val, "scale workload"));
        }
        return Ok(json!({
            "scaled": true,
            "kind": kind.as_str(),
            "namespace": ns,
            "name": name,
            "replicas": replicas,
        }));
    }
    Err(map_k8s_http_status(st, &val, "scale workload"))
}

/// Triggers a rolling restart on a `Deployment`, `StatefulSet`, or `DaemonSet` via `kubectl.kubernetes.io/restartedAt`.
pub(crate) async fn restart_k8s_workload_exec(
    client: &K8sClient,
    kind: K8sWorkloadKind,
    ns: &str,
    name: &str,
) -> Result<Value, AppError> {
    let ts = Utc::now().to_rfc3339();
    let item_path = kind.item_path(ns, name);
    let body = serde_json::to_vec(&json!({
        "spec": {
            "template": {
                "metadata": {
                    "annotations": { "kubectl.kubernetes.io/restartedAt": ts }
                }
            }
        }
    }))
    .map_err(|_| AppError::new(ErrorCode::InternalError, "failed to encode restart patch"))?;
    let (st, val) = client
        .request_json(
            Method::PATCH,
            &item_path,
            Some("application/strategic-merge-patch+json"),
            Some(body),
        )
        .await?;
    if !st.is_success() {
        return Err(map_k8s_http_status(st, &val, "restart workload"));
    }
    Ok(json!({
        "restarted": true,
        "kind": kind.as_str(),
        "namespace": ns,
        "name": name,
        "restarted_at": ts,
    }))
}

struct RevisionEntry {
    dto: K8sWorkloadRevisionDto,
    template: Option<Value>,
}

async fn fetch_workload_revisions_internal(
    client: &K8sClient,
    kind: K8sWorkloadKind,
    ns: &str,
    name: &str,
) -> Result<(Option<u64>, Vec<RevisionEntry>), AppError> {
    let item_path = kind.item_path(ns, name);
    let (st, obj) = client
        .request_json(Method::GET, &item_path, None, None)
        .await?;
    if !st.is_success() {
        return Err(map_k8s_http_status(st, &obj, "fetch workload"));
    }
    let owner_uid = obj.pointer("/metadata/uid").and_then(Value::as_str);

    let mut entries = Vec::new();
    let current_rev = match kind {
        K8sWorkloadKind::Deployment => {
            let cur_rev = obj
                .pointer("/metadata/annotations/deployment.kubernetes.io~1revision")
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<u64>().ok());
            let rs_path = format!("/apis/apps/v1/namespaces/{ns}/replicasets?limit=200");
            let (rs_st, rs_list) = client
                .request_json(Method::GET, &rs_path, None, None)
                .await?;
            if !rs_st.is_success() {
                return Err(map_k8s_http_status(rs_st, &rs_list, "list replicasets"));
            }
            if let Some(items) = rs_list.get("items").and_then(Value::as_array) {
                for rs in items {
                    if !owner_matches(rs, kind.owner_kind(), name, owner_uid) {
                        continue;
                    }
                    let Some(rev) = rs
                        .pointer("/metadata/annotations/deployment.kubernetes.io~1revision")
                        .and_then(Value::as_str)
                        .and_then(|s| s.parse::<u64>().ok())
                    else {
                        continue;
                    };
                    let resource_name = rs
                        .pointer("/metadata/name")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown")
                        .to_owned();
                    let images = extract_container_images(rs, "/spec/template/spec/containers");
                    let change_cause = rs
                        .pointer("/metadata/annotations/kubernetes.io~1change-cause")
                        .and_then(Value::as_str)
                        .map(InStreamRedactor::redact_str);
                    let created_at = parse_rfc3339_opt(rs.pointer("/metadata/creationTimestamp"));
                    let replicas = rs
                        .pointer("/spec/replicas")
                        .or_else(|| rs.pointer("/status/replicas"))
                        .and_then(Value::as_i64);
                    let template = rs.pointer("/spec/template").cloned();
                    entries.push(RevisionEntry {
                        dto: K8sWorkloadRevisionDto {
                            revision: rev,
                            resource_name,
                            images,
                            change_cause,
                            created_at,
                            replicas,
                            is_current: cur_rev == Some(rev),
                        },
                        template,
                    });
                }
            }
            cur_rev
        }
        K8sWorkloadKind::StatefulSet | K8sWorkloadKind::DaemonSet => {
            let cur_rev_name = obj
                .pointer("/status/currentRevision")
                .or_else(|| obj.pointer("/status/updateRevision"))
                .and_then(Value::as_str);
            let cr_path = format!("/apis/apps/v1/namespaces/{ns}/controllerrevisions?limit=200");
            let (cr_st, cr_list) = client
                .request_json(Method::GET, &cr_path, None, None)
                .await?;
            if !cr_st.is_success() {
                return Err(map_k8s_http_status(
                    cr_st,
                    &cr_list,
                    "list controllerrevisions",
                ));
            }
            let mut matched_cur_rev: Option<u64> = None;
            if let Some(items) = cr_list.get("items").and_then(Value::as_array) {
                for cr in items {
                    if !owner_matches(cr, kind.owner_kind(), name, owner_uid) {
                        continue;
                    }
                    let Some(rev) = cr.get("revision").and_then(Value::as_u64) else {
                        continue;
                    };
                    let resource_name = cr
                        .pointer("/metadata/name")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown")
                        .to_owned();
                    let is_cur = cur_rev_name.is_some_and(|n| n == resource_name);
                    if is_cur {
                        matched_cur_rev = Some(rev);
                    }
                    let images =
                        extract_container_images(cr, "/data/spec/template/spec/containers");
                    let change_cause = cr
                        .pointer("/metadata/annotations/kubernetes.io~1change-cause")
                        .and_then(Value::as_str)
                        .map(InStreamRedactor::redact_str);
                    let created_at = parse_rfc3339_opt(cr.pointer("/metadata/creationTimestamp"));
                    let template = cr.pointer("/data/spec/template").cloned();
                    entries.push(RevisionEntry {
                        dto: K8sWorkloadRevisionDto {
                            revision: rev,
                            resource_name,
                            images,
                            change_cause,
                            created_at,
                            replicas: None,
                            is_current: is_cur,
                        },
                        template,
                    });
                }
            }
            if matched_cur_rev.is_none()
                && let Some(max_rev) = entries.iter().map(|e| e.dto.revision).max()
            {
                matched_cur_rev = Some(max_rev);
                for entry in &mut entries {
                    entry.dto.is_current = entry.dto.revision == max_rev;
                }
            }
            matched_cur_rev
        }
    };

    entries.sort_by_key(|e| std::cmp::Reverse(e.dto.revision));
    Ok((current_rev, entries))
}

/// Rolls back a `Deployment`, `StatefulSet`, or `DaemonSet` to a target revision (or highest `< current`), stripping `pod-template-hash` for Deployments.
pub(crate) async fn rollback_k8s_workload_exec(
    client: &K8sClient,
    kind: K8sWorkloadKind,
    ns: &str,
    name: &str,
    target_revision: Option<u64>,
) -> Result<Value, AppError> {
    if matches!(target_revision, Some(0)) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "rollback revision must be >= 1",
        ));
    }
    let (cur_rev, entries) = fetch_workload_revisions_internal(client, kind, ns, name).await?;
    let current_num = cur_rev.unwrap_or(u64::MAX);
    let chosen = match target_revision {
        Some(rev) => entries.into_iter().find(|e| e.dto.revision == rev),
        None => entries
            .into_iter()
            .filter(|e| e.dto.revision < current_num)
            .max_by_key(|e| e.dto.revision),
    }
    .ok_or_else(|| {
        AppError::new(
            ErrorCode::NotFound,
            format!(
                "target revision not found for {} '{ns}/{name}'",
                kind.owner_kind()
            ),
        )
    })?;

    let mut template = chosen.template.ok_or_else(|| {
        AppError::new(
            ErrorCode::NotFound,
            format!(
                "revision {} has no pod template payload",
                chosen.dto.revision
            ),
        )
    })?;

    if kind == K8sWorkloadKind::Deployment
        && let Some(labels) = template
            .pointer_mut("/metadata/labels")
            .and_then(Value::as_object_mut)
    {
        labels.remove("pod-template-hash");
    }

    let item_path = kind.item_path(ns, name);
    let patch_body = serde_json::to_vec(&json!({ "spec": { "template": template } }))
        .map_err(|_| AppError::new(ErrorCode::InternalError, "failed to encode rollback patch"))?;
    let (pst, pval) = client
        .request_json(
            Method::PATCH,
            &item_path,
            Some("application/strategic-merge-patch+json"),
            Some(patch_body),
        )
        .await?;
    if !pst.is_success() {
        return Err(map_k8s_http_status(pst, &pval, "rollback workload"));
    }
    Ok(json!({
        "rolled_back": true,
        "kind": kind.as_str(),
        "namespace": ns,
        "name": name,
        "revision": chosen.dto.revision,
    }))
}

#[allow(clippy::too_many_arguments)]
async fn authorize_lifecycle_mutation(
    state: &AppState,
    ctx: &RequestAuditCtx,
    cluster_id: Option<ClusterId>,
    kind_str: &str,
    ns: &str,
    name: &str,
    payload: Value,
) -> Result<(ClusterId, K8sClient), AppError> {
    let min_role = if ns.eq_ignore_ascii_case("kube-system") {
        WorkspaceRole::Admin
    } else {
        WorkspaceRole::Operator
    };
    ctx.policy
        .require_any_scope(Capability::K8sWrite, min_role)?;
    if ns.eq_ignore_ascii_case("kube-system") {
        ctx.policy.require_workspace_admin()?;
    }
    let resolved_cid = crate::workloads::rbac_scope::resolve_effective_k8s_cluster_id(
        state,
        ctx.ws.workspace_id,
        cluster_id,
    )
    .await?
    .ok_or_else(|| {
        AppError::new(
            ErrorCode::NotFound,
            "no Kubernetes cluster configured in workspace",
        )
    })?;
    ctx.policy
        .require_cluster(Capability::K8sWrite, Some(resolved_cid), Some(ns), min_role)?;
    check_kube_system_four_eyes(
        state,
        ctx.ws.workspace_id,
        ctx.auth.user_id,
        ctx.ws.role,
        ctx.auth.session_id.is_some(),
        ctx.req_id.as_uuid(),
        ctx.ip_addr,
        &ctx.headers,
        Some(resolved_cid),
        kind_str,
        ns,
        name,
        payload,
        false,
    )
    .await?;
    let client = resolve_workspace_k8s_client_pg(state, ctx.ws.workspace_id, Some(resolved_cid))
        .await?
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::NotFound,
                "no Kubernetes cluster configured in workspace",
            )
        })?;
    Ok((resolved_cid, client))
}

/// `POST /api/v1/workloads/k8s/workloads/{kind}/{namespace}/{name}/scale` (`operator+`; `admin`+4-Eyes in `kube-system`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, kind = %raw_kind, ns = %raw_ns, name = %raw_name))]
pub async fn scale_k8s_workload_handler(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((raw_kind, raw_ns, raw_name)): Path<(String, String, String)>,
    payload: Result<Json<ScaleK8sWorkloadRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    let kind = K8sWorkloadKind::parse(&raw_kind)?;
    if !kind.supports_scale() {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("Kubernetes {} does not support scaling", kind.owner_kind()),
        ));
    }
    let ns = validate_k8s_ident(&raw_ns, "namespace")?;
    let name = validate_k8s_ident(&raw_name, "name")?;
    let req = map_json_rejection(payload)?;
    if !(0..=MAX_REPLICAS).contains(&req.replicas) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("replicas must be between 0 and {MAX_REPLICAS}"),
        ));
    }
    let (cluster_id, client) = authorize_lifecycle_mutation(
        &state,
        &ctx,
        req.cluster_id,
        kind.as_str(),
        &ns,
        &name,
        json!({ "action": "scale", "replicas": req.replicas }),
    )
    .await?;
    let outcome = scale_k8s_workload_exec(&client, kind, &ns, &name, req.replicas).await?;
    let target_id = format!("{}:{ns}:{name}", kind.as_str());
    record_workload_audit(
        &state,
        &ctx,
        false,
        "workload.scaled",
        "workload",
        &target_id,
        json!({
            "runtime": "k8s",
            "cluster_id": cluster_id,
            "kind": kind.as_str(),
            "namespace": ns,
            "name": name,
            "replicas": req.replicas,
        }),
    )
    .await?;
    Ok(ok_json(&ctx.req_id, outcome))
}

fn map_lifecycle_query_err(rej: QueryRejection) -> AppError {
    AppError::new(
        ErrorCode::InvalidInput,
        format!("invalid query parameters: {}", rej.body_text()),
    )
}

/// `POST /api/v1/workloads/k8s/workloads/{kind}/{namespace}/{name}/restart` (`operator+`; `admin`+4-Eyes in `kube-system`).
#[tracing::instrument(skip(state, ctx, query_res, raw_body), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, kind = %raw_kind, ns = %raw_ns, name = %raw_name))]
pub async fn restart_k8s_workload_handler(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((raw_kind, raw_ns, raw_name)): Path<(String, String, String)>,
    query_res: Result<Query<K8sClusterScopeQuery>, QueryRejection>,
    raw_body: Bytes,
) -> Result<impl IntoResponse, AppError> {
    let kind = K8sWorkloadKind::parse(&raw_kind)?;
    let ns = validate_k8s_ident(&raw_ns, "namespace")?;
    let name = validate_k8s_ident(&raw_name, "name")?;
    let Query(query) = query_res.map_err(map_lifecycle_query_err)?;
    let body: ClusterTargetBody = parse_optional_json_body(&raw_body)?;
    let (cluster_id, client) = authorize_lifecycle_mutation(
        &state,
        &ctx,
        body.cluster_id.or(query.cluster_id),
        kind.as_str(),
        &ns,
        &name,
        json!({ "action": "restart" }),
    )
    .await?;
    let outcome = restart_k8s_workload_exec(&client, kind, &ns, &name).await?;
    let target_id = format!("{}:{ns}:{name}", kind.as_str());
    record_workload_audit(
        &state,
        &ctx,
        false,
        "workload.restarted",
        "workload",
        &target_id,
        json!({ "runtime": "k8s", "cluster_id": cluster_id, "kind": kind.as_str(), "namespace": ns, "name": name }),
    )
    .await?;
    Ok(ok_json(&ctx.req_id, outcome))
}

/// `GET /api/v1/workloads/k8s/workloads/{kind}/{namespace}/{name}/revisions?cluster_id=` (`viewer+`).
#[tracing::instrument(skip(state, ctx, query_res), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, kind = %raw_kind, ns = %raw_ns, name = %raw_name))]
pub async fn list_k8s_workload_revisions_handler(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((raw_kind, raw_ns, raw_name)): Path<(String, String, String)>,
    query_res: Result<Query<K8sClusterScopeQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::K8sRead, WorkspaceRole::Viewer)?;
    let kind = K8sWorkloadKind::parse(&raw_kind)?;
    let ns = validate_k8s_ident(&raw_ns, "namespace")?;
    let name = validate_k8s_ident(&raw_name, "name")?;
    let Query(query) = query_res.map_err(map_lifecycle_query_err)?;
    let cluster_id =
        resolve_effective_k8s_cluster_id(&state, ctx.ws.workspace_id, query.cluster_id)
            .await?
            .ok_or_else(|| {
                AppError::new(
                    ErrorCode::NotFound,
                    "no Kubernetes cluster configured in workspace",
                )
            })?;
    ctx.policy.require_cluster(
        Capability::K8sRead,
        Some(cluster_id),
        Some(&ns),
        WorkspaceRole::Viewer,
    )?;
    let client = resolve_workspace_k8s_client_pg(&state, ctx.ws.workspace_id, Some(cluster_id))
        .await?
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::NotFound,
                "no Kubernetes cluster configured in workspace",
            )
        })?;

    let (_, entries) = fetch_workload_revisions_internal(&client, kind, &ns, &name).await?;
    let revisions = entries.into_iter().map(|e| e.dto).collect();
    Ok(ok_json(
        &ctx.req_id,
        K8sWorkloadRevisionsResponse {
            cluster_id,
            kind,
            namespace: ns,
            name,
            revisions,
        },
    ))
}

/// `POST /api/v1/workloads/k8s/workloads/{kind}/{namespace}/{name}/rollback` (`operator+`; `admin`+4-Eyes in `kube-system`).
#[tracing::instrument(skip(state, ctx, raw_body), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, kind = %raw_kind, ns = %raw_ns, name = %raw_name))]
pub async fn rollback_k8s_workload_handler(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((raw_kind, raw_ns, raw_name)): Path<(String, String, String)>,
    raw_body: Bytes,
) -> Result<impl IntoResponse, AppError> {
    let kind = K8sWorkloadKind::parse(&raw_kind)?;
    let ns = validate_k8s_ident(&raw_ns, "namespace")?;
    let name = validate_k8s_ident(&raw_name, "name")?;
    let req: RollbackK8sWorkloadRequest = parse_optional_json_body(&raw_body)?;
    if matches!(req.revision, Some(0)) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "rollback revision must be >= 1",
        ));
    }
    let (cluster_id, client) = authorize_lifecycle_mutation(
        &state,
        &ctx,
        req.cluster_id,
        kind.as_str(),
        &ns,
        &name,
        json!({ "action": "rollback", "revision": req.revision }),
    )
    .await?;
    let outcome = rollback_k8s_workload_exec(&client, kind, &ns, &name, req.revision).await?;
    let target_id = format!("{}:{ns}:{name}", kind.as_str());
    record_workload_audit(
        &state,
        &ctx,
        false,
        "workload.rolled_back",
        "workload",
        &target_id,
        json!({
            "runtime": "k8s",
            "cluster_id": cluster_id,
            "kind": kind.as_str(),
            "namespace": ns,
            "name": name,
            "revision": outcome.get("revision"),
        }),
    )
    .await?;
    Ok(ok_json(&ctx.req_id, outcome))
}

/// Builds a strictly RFC-1123 compliant `<= 63`-char manual Job name `{prefix}-manual-{ts}`.
pub fn build_manual_cronjob_name(cronjob_name: &str, unix_ts: i64) -> String {
    let ts = unix_ts.unsigned_abs();
    let suffix = format!("-manual-{ts}");
    let max_prefix = MAX_K8S_JOB_NAME_LEN.saturating_sub(suffix.len());
    let sanitized: String = cronjob_name
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .take(max_prefix)
        .collect();
    let trimmed = sanitized.trim_matches('-');
    let prefix = if trimmed.is_empty() { "job" } else { trimmed };
    format!("{prefix}{suffix}")
}

/// `POST /api/v1/workloads/k8s/cronjobs/{namespace}/{name}/trigger` (`operator+`; `admin`+4-Eyes in `kube-system`).
#[tracing::instrument(skip(state, ctx, query_res, raw_body), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, ns = %raw_ns, name = %raw_name))]
pub async fn trigger_k8s_cronjob_handler(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((raw_ns, raw_name)): Path<(String, String)>,
    query_res: Result<Query<K8sClusterScopeQuery>, QueryRejection>,
    raw_body: Bytes,
) -> Result<impl IntoResponse, AppError> {
    let ns = validate_k8s_ident(&raw_ns, "namespace")?;
    let name = validate_k8s_ident(&raw_name, "cronjob name")?;
    let Query(query) = query_res.map_err(map_lifecycle_query_err)?;
    let body: ClusterTargetBody = parse_optional_json_body(&raw_body)?;
    let (cluster_id, client) = authorize_lifecycle_mutation(
        &state,
        &ctx,
        body.cluster_id.or(query.cluster_id),
        "cron_job",
        &ns,
        &name,
        json!({ "action": "trigger_cronjob" }),
    )
    .await?;

    let cj_path = format!("/apis/batch/v1/namespaces/{ns}/cronjobs/{name}");
    let (st, cj) = client
        .request_json(Method::GET, &cj_path, None, None)
        .await?;
    if !st.is_success() {
        return Err(map_k8s_http_status(st, &cj, "fetch cronjob"));
    }

    let cj_uid = cj
        .pointer("/metadata/uid")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let job_template = cj.pointer("/spec/jobTemplate").ok_or_else(|| {
        AppError::new(
            ErrorCode::AgentUnreachable,
            "CronJob object missing spec.jobTemplate",
        )
    })?;
    let job_spec = job_template.get("spec").cloned().ok_or_else(|| {
        AppError::new(
            ErrorCode::AgentUnreachable,
            "CronJob spec.jobTemplate missing spec",
        )
    })?;

    let mut annotations = job_template
        .pointer("/metadata/annotations")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_else(Map::new);
    annotations.insert(
        "cronjob.kubernetes.io/instantiate".to_owned(),
        Value::String("manual".to_owned()),
    );

    let labels = job_template
        .pointer("/metadata/labels")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_else(Map::new);

    let job_name = build_manual_cronjob_name(&name, Utc::now().timestamp());
    let mut job_meta = Map::new();
    job_meta.insert("name".to_owned(), Value::String(job_name.clone()));
    job_meta.insert("namespace".to_owned(), Value::String(ns.clone()));
    if !labels.is_empty() {
        job_meta.insert("labels".to_owned(), Value::Object(labels));
    }
    job_meta.insert("annotations".to_owned(), Value::Object(annotations));
    job_meta.insert(
        "ownerReferences".to_owned(),
        json!([{
            "apiVersion": "batch/v1",
            "kind": "CronJob",
            "name": name,
            "uid": cj_uid,
            "controller": true,
            "blockOwnerDeletion": true,
        }]),
    );

    let job_body = serde_json::to_vec(&json!({
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": Value::Object(job_meta),
        "spec": job_spec,
    }))
    .map_err(|_| AppError::new(ErrorCode::InternalError, "failed to encode manual Job"))?;

    let jobs_path = format!("/apis/batch/v1/namespaces/{ns}/jobs");
    let (cr_st, created) = client
        .request_json(
            Method::POST,
            &jobs_path,
            Some("application/json"),
            Some(job_body),
        )
        .await?;
    if !cr_st.is_success() {
        return Err(map_k8s_http_status(cr_st, &created, "trigger cronjob"));
    }

    let created_name = created
        .pointer("/metadata/name")
        .and_then(Value::as_str)
        .unwrap_or(&job_name)
        .to_owned();
    let created_uid = created
        .pointer("/metadata/uid")
        .and_then(Value::as_str)
        .map(str::to_owned);

    let target_id = format!("{cluster_id}:cron_job:{ns}:{name}");
    record_workload_audit(
        &state,
        &ctx,
        false,
        "k8s.cronjob.triggered",
        "workload",
        &target_id,
        json!({
            "cluster_id": cluster_id,
            "namespace": ns,
            "cronjob_name": name,
            "job_name": created_name,
            "uid": created_uid,
        }),
    )
    .await?;

    Ok((
        StatusCode::CREATED,
        ok_json(
            &ctx.req_id,
            TriggerCronJobResponse {
                job_name: created_name,
                namespace: ns,
                cronjob_name: name,
                uid: created_uid,
            },
        ),
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::workloads::k8s::validate_k8s_dns_label;

    #[test]
    fn manual_cronjob_name_truncates_to_valid_rfc1123_63_chars() {
        let long_name =
            "very-long-nightly-database-analytics-compaction-cronjob-name-exceeding-limit";
        let job = build_manual_cronjob_name(long_name, 1_796_880_000);
        assert!(job.len() <= 63, "len={}", job.len());
        assert!(job.ends_with("-manual-1796880000"));
        assert!(validate_k8s_dns_label(&job, "job name").is_ok());

        let short = build_manual_cronjob_name("nightly", 1_796_880_000);
        assert_eq!(short, "nightly-manual-1796880000");
        assert!(validate_k8s_dns_label(&short, "job name").is_ok());
    }

    #[test]
    fn parses_all_three_workload_kinds_and_checks_scale_support() {
        assert_eq!(
            K8sWorkloadKind::parse("deployment").unwrap(),
            K8sWorkloadKind::Deployment
        );
        assert_eq!(
            K8sWorkloadKind::parse("sts").unwrap(),
            K8sWorkloadKind::StatefulSet
        );
        assert_eq!(
            K8sWorkloadKind::parse("daemon_set").unwrap(),
            K8sWorkloadKind::DaemonSet
        );
        assert!(K8sWorkloadKind::Deployment.supports_scale());
        assert!(K8sWorkloadKind::StatefulSet.supports_scale());
        assert!(!K8sWorkloadKind::DaemonSet.supports_scale());
    }
}
