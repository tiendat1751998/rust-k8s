//! 13-Kind Kubernetes Explorer, Events, Guarded Resource Delete, and Node Cordon/Uncordon REST endpoints.

use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use common::{Capability, ClusterId, ErrorCode, InStreamRedactor};
use http::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::AppState;
use crate::alerts::maintenance_windows::{
    MaintenanceScopeKind, MaintenanceSourceKind, cancel_active_auto_windows_for_target,
};
use crate::approvals::{
    ACTION_HOST_DRAIN, ACTION_K8S_KUBE_SYSTEM_MUTATE, ACTION_K8S_SECRET_MUTATE,
    canonical_payload_sha256,
};
use crate::auth::policy::{PolicyEngine, PolicyResource};
use crate::auth::{AuthUser, StepUpVerified, WorkspaceContext, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;
use crate::workloads::docker_resources::authorize_and_consume_destructive_gates;
use crate::workloads::k8s::{resolve_workspace_k8s_client_pg, validate_k8s_ident};
use crate::workloads::k8s_ops::map_k8s_http_status;
use crate::workloads::k8s_secrets::{
    HELM_RELEASE_SECRET_TYPE, SA_TOKEN_SECRET_TYPE, STEP_UP_K8S_SECRET_MUTATE,
};
use crate::workloads::rbac_scope::{
    RequestAuditCtx, consume_governance_gates_in_tx, resolve_effective_k8s_cluster_id,
};

const DEFAULT_EXPLORER_LIMIT: u16 = 100;
const MAX_EXPLORER_LIMIT: u16 = 200;
const STEP_UP_K8S_RESOURCE_DELETE: &str = "k8s.resource.delete";

/// Canonical 14 Kubernetes resource kinds supported by the Kubernetes Explorer (`Secret` is strictly metadata-only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum K8sExplorerKind {
    Deployment,
    Pod,
    StatefulSet,
    DaemonSet,
    Job,
    CronJob,
    Service,
    Ingress,
    Pvc,
    ConfigMap,
    Secret,
    Namespace,
    Node,
    Event,
}

impl K8sExplorerKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Deployment => "deployment",
            Self::Pod => "pod",
            Self::StatefulSet => "stateful_set",
            Self::DaemonSet => "daemon_set",
            Self::Job => "job",
            Self::CronJob => "cron_job",
            Self::Service => "service",
            Self::Ingress => "ingress",
            Self::Pvc => "pvc",
            Self::ConfigMap => "config_map",
            Self::Secret => "secret",
            Self::Namespace => "namespace",
            Self::Node => "node",
            Self::Event => "event",
        }
    }

    pub const fn is_cluster_scoped(self) -> bool {
        matches!(self, Self::Namespace | Self::Node)
    }

    pub fn parse(raw: &str) -> Result<Self, AppError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "deployment" | "deployments" | "deploy" => Ok(Self::Deployment),
            "pod" | "pods" | "po" => Ok(Self::Pod),
            "statefulset" | "stateful_set" | "statefulsets" | "sts" => Ok(Self::StatefulSet),
            "daemonset" | "daemon_set" | "daemonsets" | "ds" => Ok(Self::DaemonSet),
            "job" | "jobs" => Ok(Self::Job),
            "cronjob" | "cron_job" | "cronjobs" | "cj" => Ok(Self::CronJob),
            "service" | "services" | "svc" => Ok(Self::Service),
            "ingress" | "ingresses" | "ing" => Ok(Self::Ingress),
            "pvc" | "pvcs" | "persistentvolumeclaim" | "persistentvolumeclaims" => Ok(Self::Pvc),
            "configmap" | "config_map" | "configmaps" | "cm" => Ok(Self::ConfigMap),
            "secret" | "secrets" => Ok(Self::Secret),
            "namespace" | "namespaces" | "ns" => Ok(Self::Namespace),
            "node" | "nodes" | "no" => Ok(Self::Node),
            "event" | "events" | "ev" => Ok(Self::Event),
            other => Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("unsupported Kubernetes explorer kind '{other}'"),
            )),
        }
    }

    fn api_prefix_and_plural(self) -> (&'static str, &'static str) {
        match self {
            Self::Deployment => ("/apis/apps/v1", "deployments"),
            Self::Pod => ("/api/v1", "pods"),
            Self::StatefulSet => ("/apis/apps/v1", "statefulsets"),
            Self::DaemonSet => ("/apis/apps/v1", "daemonsets"),
            Self::Job => ("/apis/batch/v1", "jobs"),
            Self::CronJob => ("/apis/batch/v1", "cronjobs"),
            Self::Service => ("/api/v1", "services"),
            Self::Ingress => ("/apis/networking.k8s.io/v1", "ingresses"),
            Self::Pvc => ("/api/v1", "persistentvolumeclaims"),
            Self::ConfigMap => ("/api/v1", "configmaps"),
            Self::Secret => ("/api/v1", "secrets"),
            Self::Namespace => ("/api/v1", "namespaces"),
            Self::Node => ("/api/v1", "nodes"),
            Self::Event => ("/api/v1", "events"),
        }
    }

    pub fn list_path(self, namespace: Option<&str>, limit: u16) -> String {
        let (prefix, plural) = self.api_prefix_and_plural();
        match (self.is_cluster_scoped(), namespace) {
            (false, Some(ns)) => format!("{prefix}/namespaces/{ns}/{plural}?limit={limit}"),
            _ => format!("{prefix}/{plural}?limit={limit}"),
        }
    }

    pub fn item_path(self, namespace: Option<&str>, name: &str) -> Result<String, AppError> {
        let (prefix, plural) = self.api_prefix_and_plural();
        if self.is_cluster_scoped() {
            Ok(format!("{prefix}/{plural}/{name}"))
        } else {
            let ns = namespace.ok_or_else(|| {
                AppError::new(
                    ErrorCode::InvalidInput,
                    "namespace is required for namespaced Kubernetes resources",
                )
            })?;
            Ok(format!("{prefix}/namespaces/{ns}/{plural}/{name}"))
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct K8sExplorerResourcesQuery {
    #[serde(default)]
    pub cluster_id: Option<ClusterId>,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub limit: Option<u16>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct K8sExplorerEventsQuery {
    #[serde(default)]
    pub cluster_id: Option<ClusterId>,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub limit: Option<u16>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct K8sClusterScopeQuery {
    #[serde(default)]
    pub cluster_id: Option<ClusterId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct K8sExplorerItemDto {
    pub cluster_id: ClusterId,
    pub kind: K8sExplorerKind,
    pub namespace: Option<String>,
    pub name: String,
    pub status: String,
    pub summary: String,
    pub created_at: Option<DateTime<Utc>>,
    pub unschedulable: Option<bool>,
    pub containers: Vec<String>,
    pub node_name: Option<String>,
    pub reason: Option<String>,
    pub message: Option<String>,
    pub event_type: Option<String>,
    pub count: Option<u32>,
    pub involved_object: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct K8sExplorerListResponse {
    pub cluster_id: ClusterId,
    pub kind: K8sExplorerKind,
    pub items: Vec<K8sExplorerItemDto>,
}

#[derive(Debug, Clone, Serialize)]
pub struct K8sEventsListResponse {
    pub cluster_id: ClusterId,
    pub items: Vec<K8sExplorerItemDto>,
}

fn validate_explorer_limit(limit: Option<u16>) -> Result<u16, AppError> {
    let resolved = limit.unwrap_or(DEFAULT_EXPLORER_LIMIT);
    if !(1..=MAX_EXPLORER_LIMIT).contains(&resolved) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("limit must be between 1 and {MAX_EXPLORER_LIMIT}"),
        ));
    }
    Ok(resolved)
}

fn parse_rfc3339_opt(val: Option<&Value>) -> Option<DateTime<Utc>> {
    val.and_then(Value::as_str)
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc))
}

fn extract_container_names(item: &Value, pointer: &str) -> Vec<String> {
    item.pointer(pointer)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|c| c.get("name").and_then(Value::as_str))
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Normalizes a raw Kubernetes JSON object into [`K8sExplorerItemDto`] with scrubbed free-form fields.
pub fn normalize_k8s_explorer_item(
    cluster_id: ClusterId,
    kind: K8sExplorerKind,
    item: &Value,
) -> K8sExplorerItemDto {
    let name = item
        .pointer("/metadata/name")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();
    let namespace = if kind.is_cluster_scoped() {
        None
    } else {
        item.pointer("/metadata/namespace")
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    let mut created_at = parse_rfc3339_opt(item.pointer("/metadata/creationTimestamp"));
    let mut unschedulable = None;
    let mut containers = Vec::new();
    let mut node_name = None;
    let mut reason = None;
    let mut message = None;
    let mut event_type = None;
    let mut count = None;
    let mut involved_object = None;

    let (status, summary) = match kind {
        K8sExplorerKind::Deployment => {
            let desired = item
                .pointer("/spec/replicas")
                .and_then(Value::as_i64)
                .unwrap_or(1);
            let ready = item
                .pointer("/status/readyReplicas")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let available = item
                .pointer("/status/availableReplicas")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            containers = extract_container_names(item, "/spec/template/spec/containers");
            let st = if desired == 0 {
                "ScaledToZero"
            } else if ready >= desired {
                "Ready"
            } else {
                "Degraded"
            };
            (
                st.to_owned(),
                format!("{ready}/{desired} ready ({available} available)"),
            )
        }
        K8sExplorerKind::Pod => {
            let phase = item
                .pointer("/status/phase")
                .and_then(Value::as_str)
                .unwrap_or("Unknown")
                .to_owned();
            node_name = item
                .pointer("/spec/nodeName")
                .and_then(Value::as_str)
                .map(str::to_owned);
            containers = extract_container_names(item, "/spec/containers");
            let cs = item
                .pointer("/status/containerStatuses")
                .and_then(Value::as_array);
            let ready_cnt = cs
                .map(|arr| {
                    arr.iter()
                        .filter(|c| c.get("ready").and_then(Value::as_bool) == Some(true))
                        .count()
                })
                .unwrap_or(0);
            let restarts: i64 = cs
                .map(|arr| {
                    arr.iter()
                        .filter_map(|c| c.get("restartCount").and_then(Value::as_i64))
                        .sum()
                })
                .unwrap_or(0);
            let total_c = containers.len();
            (
                phase,
                format!("{ready_cnt}/{total_c} containers ready, {restarts} restarts"),
            )
        }
        K8sExplorerKind::StatefulSet => {
            let desired = item
                .pointer("/spec/replicas")
                .and_then(Value::as_i64)
                .unwrap_or(1);
            let ready = item
                .pointer("/status/readyReplicas")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            containers = extract_container_names(item, "/spec/template/spec/containers");
            let st = if ready >= desired {
                "Ready"
            } else {
                "Degraded"
            };
            (st.to_owned(), format!("{ready}/{desired} ready"))
        }
        K8sExplorerKind::DaemonSet => {
            let desired = item
                .pointer("/status/desiredNumberScheduled")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let ready = item
                .pointer("/status/numberReady")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            containers = extract_container_names(item, "/spec/template/spec/containers");
            let st = if desired > 0 && ready >= desired {
                "Ready"
            } else if desired == 0 {
                "Idle"
            } else {
                "Degraded"
            };
            (st.to_owned(), format!("{ready}/{desired} scheduled ready"))
        }
        K8sExplorerKind::Job => {
            let active = item
                .pointer("/status/active")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let succeeded = item
                .pointer("/status/succeeded")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let failed = item
                .pointer("/status/failed")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            containers = extract_container_names(item, "/spec/template/spec/containers");
            let st = if failed > 0 && active == 0 && succeeded == 0 {
                "Failed"
            } else if succeeded > 0 && active == 0 {
                "Complete"
            } else {
                "Running"
            };
            (
                st.to_owned(),
                format!("succeeded={succeeded}, active={active}, failed={failed}"),
            )
        }
        K8sExplorerKind::CronJob => {
            let schedule = item
                .pointer("/spec/schedule")
                .and_then(Value::as_str)
                .unwrap_or("*");
            let suspend = item
                .pointer("/spec/suspend")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let active = item
                .pointer("/status/active")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            containers =
                extract_container_names(item, "/spec/jobTemplate/spec/template/spec/containers");
            let st = if suspend { "Suspended" } else { "Active" };
            (
                st.to_owned(),
                format!("schedule={schedule}, active={active}"),
            )
        }
        K8sExplorerKind::Service => {
            let svc_type = item
                .pointer("/spec/type")
                .and_then(Value::as_str)
                .unwrap_or("ClusterIP");
            let cluster_ip = item
                .pointer("/spec/clusterIP")
                .and_then(Value::as_str)
                .unwrap_or("None");
            let ports: Vec<String> = item
                .pointer("/spec/ports")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|p| {
                            let port = p.get("port").and_then(Value::as_i64)?;
                            let proto = p.get("protocol").and_then(Value::as_str).unwrap_or("TCP");
                            Some(format!("{port}/{proto}"))
                        })
                        .collect()
                })
                .unwrap_or_default();
            (
                svc_type.to_owned(),
                format!("{cluster_ip} [{}]", ports.join(", ")),
            )
        }
        K8sExplorerKind::Ingress => {
            let class_name = item
                .pointer("/spec/ingressClassName")
                .and_then(Value::as_str)
                .unwrap_or("default");
            let hosts: Vec<&str> = item
                .pointer("/spec/rules")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|r| r.get("host").and_then(Value::as_str))
                        .collect()
                })
                .unwrap_or_default();
            let summary = if hosts.is_empty() {
                format!("class={class_name} (*)")
            } else {
                format!("class={class_name} hosts={}", hosts.join(", "))
            };
            ("Active".to_owned(), summary)
        }
        K8sExplorerKind::Pvc => {
            let phase = item
                .pointer("/status/phase")
                .and_then(Value::as_str)
                .unwrap_or("Pending");
            let cap = item
                .pointer("/status/capacity/storage")
                .or_else(|| item.pointer("/spec/resources/requests/storage"))
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let sc = item
                .pointer("/spec/storageClassName")
                .and_then(Value::as_str)
                .unwrap_or("default");
            (phase.to_owned(), format!("storage={cap}, class={sc}"))
        }
        K8sExplorerKind::ConfigMap => {
            let keys = item
                .get("data")
                .and_then(Value::as_object)
                .map_or(0, serde_json::Map::len);
            let bin_keys = item
                .get("binaryData")
                .and_then(Value::as_object)
                .map_or(0, serde_json::Map::len);
            (
                "Active".to_owned(),
                format!("{} key(s)", keys.saturating_add(bin_keys)),
            )
        }
        K8sExplorerKind::Secret => {
            // Strictly metadata-only summary: NEVER expose Secret data/stringData values in Explorer!
            let sec_type = item.get("type").and_then(Value::as_str).unwrap_or("Opaque");
            let keys = item
                .get("data")
                .and_then(Value::as_object)
                .map_or(0, serde_json::Map::len);
            (
                "Active".to_owned(),
                format!("type={sec_type}, {keys} key(s)"),
            )
        }
        K8sExplorerKind::Namespace => {
            let phase = item
                .pointer("/status/phase")
                .and_then(Value::as_str)
                .unwrap_or("Active");
            (phase.to_owned(), format!("namespace {name}"))
        }
        K8sExplorerKind::Node => {
            let is_unsched = item
                .pointer("/spec/unschedulable")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            unschedulable = Some(is_unsched);
            let ready = item
                .pointer("/status/conditions")
                .and_then(Value::as_array)
                .is_some_and(|conds| {
                    conds.iter().any(|c| {
                        c.get("type")
                            .and_then(Value::as_str)
                            .is_some_and(|t| t.eq_ignore_ascii_case("Ready"))
                            && c.get("status")
                                .and_then(Value::as_str)
                                .is_some_and(|s| s.eq_ignore_ascii_case("True"))
                    })
                });
            let kubelet_ver = item
                .pointer("/status/nodeInfo/kubeletVersion")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let st = match (ready, is_unsched) {
                (true, true) => "Ready,SchedulingDisabled",
                (true, false) => "Ready",
                (false, true) => "NotReady,SchedulingDisabled",
                (false, false) => "NotReady",
            };
            (st.to_owned(), format!("kubelet={kubelet_ver}"))
        }
        K8sExplorerKind::Event => {
            let ev_t = item
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("Normal")
                .to_owned();
            let ev_reason = item
                .get("reason")
                .and_then(Value::as_str)
                .map(InStreamRedactor::redact_str);
            let ev_msg = item
                .get("message")
                .and_then(Value::as_str)
                .map(InStreamRedactor::redact_str);
            let ev_cnt = item
                .get("count")
                .and_then(Value::as_u64)
                .and_then(|n| u32::try_from(n).ok());
            let obj_kind = item
                .pointer("/involvedObject/kind")
                .and_then(Value::as_str)
                .unwrap_or("Object");
            let obj_name = item
                .pointer("/involvedObject/name")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let inv = format!("{obj_kind}/{obj_name}");
            created_at = parse_rfc3339_opt(item.get("lastTimestamp"))
                .or_else(|| parse_rfc3339_opt(item.get("eventTime")))
                .or(created_at);
            let sum = format!(
                "{}: {}",
                ev_reason.as_deref().unwrap_or("Event"),
                ev_msg.as_deref().unwrap_or_default()
            );
            event_type = Some(ev_t.clone());
            reason = ev_reason;
            message = ev_msg;
            count = ev_cnt;
            involved_object = Some(inv);
            (ev_t, sum)
        }
    };

    K8sExplorerItemDto {
        cluster_id,
        kind,
        namespace,
        name,
        status,
        summary: InStreamRedactor::redact_str(&summary),
        created_at,
        unschedulable,
        containers,
        node_name,
        reason,
        message,
        event_type,
        count,
        involved_object,
    }
}

/// `GET /api/v1/workloads/k8s/resources?cluster_id=&namespace=&kind=&limit=` (`viewer+`).
#[tracing::instrument(skip(state, query_res), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn list_k8s_explorer_resources(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    query_res: Result<Query<K8sExplorerResourcesQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::K8sRead, WorkspaceRole::Viewer)?;
    let Query(query) = query_res.map_err(|rej| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid Kubernetes resources query: {}", rej.body_text()),
        )
    })?;
    let limit = validate_explorer_limit(query.limit)?;
    let kind = match query
        .kind
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => K8sExplorerKind::parse(raw)?,
        None => K8sExplorerKind::Pod,
    };
    let ns_filter = match query
        .namespace
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) if !kind.is_cluster_scoped() => Some(validate_k8s_ident(raw, "namespace")?),
        _ => None,
    };

    let resolved_cid =
        resolve_effective_k8s_cluster_id(&state, ws.workspace_id, query.cluster_id).await?;
    let cluster_id = resolved_cid.ok_or_else(|| {
        AppError::new(
            ErrorCode::NotFound,
            "no Kubernetes cluster configured in workspace",
        )
    })?;
    if kind == K8sExplorerKind::Node {
        policy.require_k8s_cluster_scoped(
            Capability::K8sRead,
            Some(cluster_id),
            WorkspaceRole::Viewer,
        )?;
    } else {
        policy.require_cluster(
            Capability::K8sRead,
            Some(cluster_id),
            ns_filter.as_deref(),
            WorkspaceRole::Viewer,
        )?;
    }
    let client = resolve_workspace_k8s_client_pg(&state, ws.workspace_id, Some(cluster_id))
        .await?
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::NotFound,
                "no Kubernetes cluster configured in workspace",
            )
        })?;

    let path = kind.list_path(ns_filter.as_deref(), limit);
    let (st, val) = client.request_json(Method::GET, &path, None, None).await?;
    if !st.is_success() {
        return Err(map_k8s_http_status(st, &val, "list resources"));
    }

    let mut items = Vec::new();
    if let Some(arr) = val.get("items").and_then(Value::as_array) {
        for raw in arr.iter().take(usize::from(limit)) {
            let dto = normalize_k8s_explorer_item(cluster_id, kind, raw);
            let allowed = match kind {
                K8sExplorerKind::Namespace => policy.allows(
                    Capability::K8sRead,
                    PolicyResource::Cluster {
                        cluster_id: Some(cluster_id),
                        namespace: Some(&dto.name),
                    },
                    WorkspaceRole::Viewer,
                ),
                K8sExplorerKind::Node => policy.allows(
                    Capability::K8sRead,
                    PolicyResource::K8sClusterScoped {
                        cluster_id: Some(cluster_id),
                    },
                    WorkspaceRole::Viewer,
                ),
                _ => {
                    let target = match dto.namespace.as_deref() {
                        Some(ns) => PolicyResource::Cluster {
                            cluster_id: Some(cluster_id),
                            namespace: Some(ns),
                        },
                        None => PolicyResource::K8sClusterScoped {
                            cluster_id: Some(cluster_id),
                        },
                    };
                    policy.allows(Capability::K8sRead, target, WorkspaceRole::Viewer)
                }
            };
            if allowed {
                items.push(dto);
            }
        }
    }

    Ok(ok_json(
        &req_id,
        K8sExplorerListResponse {
            cluster_id,
            kind,
            items,
        },
    ))
}

/// `GET /api/v1/workloads/k8s/events?cluster_id=&namespace=&limit=` (`viewer+`), sorted newest-first.
#[tracing::instrument(skip(state, query_res), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn list_k8s_explorer_events(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    query_res: Result<Query<K8sExplorerEventsQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::K8sRead, WorkspaceRole::Viewer)?;
    let Query(query) = query_res.map_err(|rej| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid Kubernetes events query: {}", rej.body_text()),
        )
    })?;
    let limit = validate_explorer_limit(query.limit)?;
    let ns_filter = match query
        .namespace
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(validate_k8s_ident(raw, "namespace")?),
        None => None,
    };

    let resolved_cid =
        resolve_effective_k8s_cluster_id(&state, ws.workspace_id, query.cluster_id).await?;
    let cluster_id = resolved_cid.ok_or_else(|| {
        AppError::new(
            ErrorCode::NotFound,
            "no Kubernetes cluster configured in workspace",
        )
    })?;
    policy.require_cluster(
        Capability::K8sRead,
        Some(cluster_id),
        ns_filter.as_deref(),
        WorkspaceRole::Viewer,
    )?;
    let client = resolve_workspace_k8s_client_pg(&state, ws.workspace_id, Some(cluster_id))
        .await?
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::NotFound,
                "no Kubernetes cluster configured in workspace",
            )
        })?;

    let path = K8sExplorerKind::Event.list_path(ns_filter.as_deref(), limit);
    let (st, val) = client.request_json(Method::GET, &path, None, None).await?;
    if !st.is_success() {
        return Err(map_k8s_http_status(st, &val, "list events"));
    }

    let mut items = Vec::new();
    if let Some(arr) = val.get("items").and_then(Value::as_array) {
        for raw in arr {
            let dto = normalize_k8s_explorer_item(cluster_id, K8sExplorerKind::Event, raw);
            let target = match dto.namespace.as_deref() {
                Some(ns) => PolicyResource::Cluster {
                    cluster_id: Some(cluster_id),
                    namespace: Some(ns),
                },
                None => PolicyResource::K8sClusterScoped {
                    cluster_id: Some(cluster_id),
                },
            };
            if !policy.allows(Capability::K8sRead, target, WorkspaceRole::Viewer) {
                continue;
            }
            items.push(dto);
        }
    }
    items.sort_by_key(|a| std::cmp::Reverse(a.created_at));
    items.truncate(usize::from(limit));

    Ok(ok_json(
        &req_id,
        K8sEventsListResponse { cluster_id, items },
    ))
}

/// `DELETE /api/v1/workloads/k8s/resources/{kind}/{namespace}/{name}?cluster_id=`
/// (`operator+` for non-`kube-system`; `admin` + Step-Up `k8s.resource.delete` + 4-Eyes for `kube-system` or `node`/`namespace`).
#[tracing::instrument(skip(state, ctx, query_res), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, kind = %raw_kind, ns = %raw_ns, name = %raw_name))]
pub async fn delete_k8s_explorer_resource(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((raw_kind, raw_ns, raw_name)): Path<(String, String, String)>,
    query_res: Result<Query<K8sClusterScopeQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    let Query(query) = query_res.map_err(|rej| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid Kubernetes delete query: {}", rej.body_text()),
        )
    })?;
    let kind = K8sExplorerKind::parse(&raw_kind)?;
    if kind == K8sExplorerKind::Event {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "Kubernetes Event resources cannot be deleted",
        ));
    }
    let name = validate_k8s_ident(&raw_name, "name")?;
    if kind == K8sExplorerKind::Secret && name.starts_with("sh.helm.release.v1.") {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "Helm release metadata Secrets must be managed via Helm uninstall, not raw resource delete",
        ));
    }

    let (ns_opt, effective_ns, elevated) = if kind.is_cluster_scoped() {
        if raw_ns.trim() != "_" {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "cluster-scoped Kubernetes resource deletes must use '_' as the namespace segment",
            ));
        }
        (None, "_".to_owned(), true)
    } else {
        if raw_ns.trim() == "_" {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "namespaced Kubernetes resource deletes require a valid namespace",
            ));
        }
        let ns = validate_k8s_ident(&raw_ns, "namespace")?;
        let is_kube_system = ns.eq_ignore_ascii_case("kube-system");
        (Some(ns.clone()), ns, is_kube_system)
    };

    let delete_cap = if kind == K8sExplorerKind::Secret {
        Capability::K8sSecretsManage
    } else {
        Capability::K8sWrite
    };
    let delete_min_role = if elevated {
        WorkspaceRole::Admin
    } else {
        WorkspaceRole::Operator
    };
    ctx.policy.require_any_scope(delete_cap, delete_min_role)?;
    if elevated {
        ctx.policy.require_workspace_admin()?;
    }

    let resolved_cid =
        resolve_effective_k8s_cluster_id(&state, ctx.ws.workspace_id, query.cluster_id).await?;
    let cluster_id = resolved_cid.ok_or_else(|| {
        AppError::new(
            ErrorCode::NotFound,
            "no Kubernetes cluster configured in workspace",
        )
    })?;
    if kind.is_cluster_scoped() {
        ctx.policy
            .require_k8s_cluster_scoped(delete_cap, Some(cluster_id), delete_min_role)?;
    } else {
        ctx.policy.require_cluster(
            delete_cap,
            Some(cluster_id),
            ns_opt.as_deref(),
            delete_min_role,
        )?;
    }
    let client = resolve_workspace_k8s_client_pg(&state, ctx.ws.workspace_id, Some(cluster_id))
        .await?
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::NotFound,
                "no Kubernetes cluster configured in workspace",
            )
        })?
        .with_mutation_timeout();

    let item_path = kind.item_path(ns_opt.as_deref(), &name)?;
    let target_binding = format!("{cluster_id}:{}:{effective_ns}:{name}", kind.as_str());
    let used_totp = if kind == K8sExplorerKind::Secret {
        // Pre-fetch Secret metadata BEFORE burning Step-Up / 4-Eyes or deleting!
        let (get_st, sec_obj) = client
            .request_json(Method::GET, &item_path, None, None)
            .await?;
        if !get_st.is_success() {
            return Err(map_k8s_http_status(
                get_st,
                &sec_obj,
                "preflight secret delete",
            ));
        }
        let secret_type = sec_obj
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("Opaque");
        if secret_type == HELM_RELEASE_SECRET_TYPE || name.starts_with("sh.helm.release.v1.") {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "Helm release metadata Secrets must be managed via Helm uninstall, not raw resource delete",
            ));
        }
        let elevated_secret = elevated || secret_type == SA_TOKEN_SECRET_TYPE;
        if elevated_secret {
            ctx.policy.require_cluster(
                Capability::K8sSecretsManage,
                Some(cluster_id),
                ns_opt.as_deref(),
                WorkspaceRole::Admin,
            )?;
            ctx.policy.require_workspace_admin()?;
        }
        let (step_up_act, four_eyes_act) = if elevated_secret {
            (STEP_UP_K8S_RESOURCE_DELETE, ACTION_K8S_KUBE_SYSTEM_MUTATE)
        } else {
            (STEP_UP_K8S_SECRET_MUTATE, ACTION_K8S_SECRET_MUTATE)
        };
        let peeked = StepUpVerified::peek_with_governance(
            &state,
            &ctx.headers,
            &ctx.auth,
            ctx.ws,
            Some((step_up_act, &target_binding)),
        )
        .await?;
        let approval_sha = canonical_payload_sha256(&json!({
            "action": "delete",
            "cluster_id": cluster_id,
            "kind": kind.as_str(),
            "namespace": effective_ns,
            "name": name,
            "secret_type": secret_type,
        }));
        consume_governance_gates_in_tx(
            &state,
            &ctx,
            step_up_act,
            &target_binding,
            Some((four_eyes_act, &approval_sha)),
            peeked.used_totp,
        )
        .await?
    } else if elevated {
        authorize_and_consume_destructive_gates(
            &state,
            &ctx,
            STEP_UP_K8S_RESOURCE_DELETE,
            ACTION_K8S_KUBE_SYSTEM_MUTATE,
            &target_binding,
            &json!({
                "action": "delete",
                "cluster_id": cluster_id,
                "kind": kind.as_str(),
                "namespace": effective_ns,
                "name": name,
            }),
        )
        .await?
    } else {
        false
    };

    let (st, val) = client
        .request_json(Method::DELETE, &item_path, None, None)
        .await?;
    if !st.is_success() {
        return Err(map_k8s_http_status(st, &val, "delete resource"));
    }

    record_k8s_explorer_audit(
        &state,
        &ctx,
        used_totp,
        "k8s.resource.deleted",
        &target_binding,
        json!({
            "cluster_id": cluster_id,
            "kind": kind.as_str(),
            "namespace": ns_opt,
            "name": name,
        }),
    )
    .await?;

    Ok(ok_json(
        &ctx.req_id,
        json!({
            "deleted": true,
            "cluster_id": cluster_id,
            "kind": kind,
            "namespace": ns_opt,
            "name": name,
        }),
    ))
}

/// `POST /api/v1/workloads/k8s/nodes/{name}/cordon?cluster_id=` (`admin` + Step-Up `host.drain` + 4-Eyes `host.drain`).
#[tracing::instrument(skip(state, ctx, query_res), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node = %raw_name))]
pub async fn cordon_k8s_node(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_name): Path<String>,
    query_res: Result<Query<K8sClusterScopeQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    set_k8s_node_unschedulable(state, ctx, raw_name, query_res, true).await
}

/// `POST /api/v1/workloads/k8s/nodes/{name}/uncordon?cluster_id=` (`admin` + Step-Up `host.drain` + 4-Eyes `host.drain`).
#[tracing::instrument(skip(state, ctx, query_res), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node = %raw_name))]
pub async fn uncordon_k8s_node(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_name): Path<String>,
    query_res: Result<Query<K8sClusterScopeQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    set_k8s_node_unschedulable(state, ctx, raw_name, query_res, false).await
}

async fn set_k8s_node_unschedulable(
    state: AppState,
    ctx: RequestAuditCtx,
    raw_name: String,
    query_res: Result<Query<K8sClusterScopeQuery>, QueryRejection>,
    unschedulable: bool,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::K8sWrite, WorkspaceRole::Admin)?;
    ctx.policy.require_workspace_admin()?;
    let Query(query) = query_res.map_err(|rej| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid node cordon query: {}", rej.body_text()),
        )
    })?;
    let node_name = validate_k8s_ident(&raw_name, "node name")?;

    let resolved_cid =
        resolve_effective_k8s_cluster_id(&state, ctx.ws.workspace_id, query.cluster_id).await?;
    let cluster_id = resolved_cid.ok_or_else(|| {
        AppError::new(
            ErrorCode::NotFound,
            "no Kubernetes cluster configured in workspace",
        )
    })?;
    ctx.policy.require_k8s_cluster_scoped(
        Capability::K8sWrite,
        Some(cluster_id),
        WorkspaceRole::Admin,
    )?;
    let client = resolve_workspace_k8s_client_pg(&state, ctx.ws.workspace_id, Some(cluster_id))
        .await?
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::NotFound,
                "no Kubernetes cluster configured in workspace",
            )
        })?
        .with_mutation_timeout();

    let op_name = if unschedulable { "cordon" } else { "uncordon" };
    let used_totp = authorize_and_consume_destructive_gates(
        &state,
        &ctx,
        ACTION_HOST_DRAIN,
        ACTION_HOST_DRAIN,
        &node_name,
        &json!({
            "action": op_name,
            "cluster_id": cluster_id,
            "node": node_name,
        }),
    )
    .await?;

    let patch_body = serde_json::to_vec(&json!({ "spec": { "unschedulable": unschedulable } }))
        .map_err(|_| {
            AppError::new(
                ErrorCode::InternalError,
                "failed to encode node cordon patch",
            )
        })?;
    let (st, val) = client
        .request_json(
            Method::PATCH,
            &format!("/api/v1/nodes/{node_name}"),
            Some("application/strategic-merge-patch+json"),
            Some(patch_body),
        )
        .await?;
    if !st.is_success() {
        return Err(map_k8s_http_status(st, &val, op_name));
    }

    let cancelled_auto_windows = if !unschedulable {
        if let Some(node_row_id) = crate::workloads::k8s_drain::lookup_k8s_node_row_id(
            &state.pool,
            ctx.ws.workspace_id,
            Some(cluster_id),
            &node_name,
            &ctx.policy,
            Capability::K8sWrite,
            WorkspaceRole::Admin,
        )
        .await?
        {
            cancel_active_auto_windows_for_target(
                &state.pool,
                ctx.ws.workspace_id,
                MaintenanceScopeKind::Node,
                Some(node_row_id.as_uuid()),
                MaintenanceSourceKind::AutoDrain,
            )
            .await?
        } else {
            0
        }
    } else {
        0
    };

    let audit_action = if unschedulable {
        "k8s.node.cordoned"
    } else {
        "k8s.node.uncordoned"
    };
    record_k8s_explorer_audit(
        &state,
        &ctx,
        used_totp,
        audit_action,
        &format!("{cluster_id}:node:{node_name}"),
        json!({
            "cluster_id": cluster_id,
            "node": node_name,
            "unschedulable": unschedulable,
            "cancelled_auto_windows": cancelled_auto_windows,
        }),
    )
    .await?;

    Ok(ok_json(
        &ctx.req_id,
        json!({
            "cluster_id": cluster_id,
            "node": node_name,
            "unschedulable": unschedulable,
            "cancelled_auto_windows": cancelled_auto_windows,
        }),
    ))
}

async fn record_k8s_explorer_audit(
    state: &AppState,
    ctx: &RequestAuditCtx,
    step_up: bool,
    action: &str,
    target_id: &str,
    metadata: Value,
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
            target_type: "k8s_resource",
            target_id,
            metadata,
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_fourteen_explorer_kinds_and_builds_paths() {
        let cases = [
            ("deployment", K8sExplorerKind::Deployment, false),
            ("pod", K8sExplorerKind::Pod, false),
            ("statefulset", K8sExplorerKind::StatefulSet, false),
            ("daemon_set", K8sExplorerKind::DaemonSet, false),
            ("job", K8sExplorerKind::Job, false),
            ("cronjob", K8sExplorerKind::CronJob, false),
            ("service", K8sExplorerKind::Service, false),
            ("ingress", K8sExplorerKind::Ingress, false),
            ("pvc", K8sExplorerKind::Pvc, false),
            ("configmap", K8sExplorerKind::ConfigMap, false),
            ("secret", K8sExplorerKind::Secret, false),
            ("namespace", K8sExplorerKind::Namespace, true),
            ("node", K8sExplorerKind::Node, true),
            ("event", K8sExplorerKind::Event, false),
        ];
        for (raw, expected, cluster_scoped) in cases {
            let parsed = K8sExplorerKind::parse(raw).unwrap();
            assert_eq!(parsed, expected);
            assert_eq!(parsed.is_cluster_scoped(), cluster_scoped);
            let path = parsed.list_path(Some("default"), 50);
            assert!(path.contains("limit=50"));
        }
        assert_eq!(
            K8sExplorerKind::parse("unknown_kind").unwrap_err().code(),
            ErrorCode::InvalidInput
        );
        let secret_item = json!({
            "metadata": { "name": "app-creds", "namespace": "prod" },
            "type": "Opaque",
            "data": { "a": "c2VjcmV0MQ==", "b": "c2VjcmV0Mg==", "c": "c2VjcmV0Mw==" }
        });
        let dto =
            normalize_k8s_explorer_item(ClusterId::new_v4(), K8sExplorerKind::Secret, &secret_item);
        assert_eq!(dto.summary, "type=Opaque, 3 key(s)");
        assert!(!dto.summary.contains("c2VjcmV0"));
    }

    #[test]
    fn normalizes_node_and_redacts_event_message() {
        let cid = ClusterId::new_v4();
        let node = json!({
            "metadata": { "name": "worker-01", "creationTimestamp": "2026-12-08T01:02:03Z" },
            "spec": { "unschedulable": true },
            "status": {
                "conditions": [{ "type": "Ready", "status": "True" }],
                "nodeInfo": { "kubeletVersion": "v1.31.2" }
            }
        });
        let dto = normalize_k8s_explorer_item(cid, K8sExplorerKind::Node, &node);
        assert_eq!(dto.unschedulable, Some(true));
        assert_eq!(dto.status, "Ready,SchedulingDisabled");

        let synthetic_tok = ["ghp_", "0123456789abcdefghijklmnopqrstuvwxyz"].concat();
        let ev = json!({
            "metadata": { "name": "ev-1", "namespace": "default" },
            "type": "Warning",
            "reason": "FailedPull",
            "message": format!("auth token={synthetic_tok}"),
            "count": 3,
            "lastTimestamp": "2026-12-08T02:00:00Z",
            "involvedObject": { "kind": "Pod", "name": "api-1" }
        });
        let ev_dto = normalize_k8s_explorer_item(cid, K8sExplorerKind::Event, &ev);
        assert_eq!(ev_dto.involved_object.as_deref(), Some("Pod/api-1"));
        assert!(!ev_dto.message.unwrap().contains(&synthetic_tok));
    }
}
