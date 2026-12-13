//! Structured 5-Kind Kubernetes Explorer Detail Endpoint (`Job`, `StatefulSet`, `DaemonSet`, `Ingress`, `Pvc`).
//!
//! Mounted on both `GET /api/v1/workloads/k8s/explorer/{kind}/{namespace}/{name}` and
//! `GET /api/v1/workloads/k8s/resources/{kind}/{namespace}/{name}` (`k8s:read`, `viewer+`).

use std::collections::BTreeMap;

use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use common::{Capability, ClusterId, ErrorCode, InStreamRedactor};
use http::Method;
use serde::Serialize;
use serde_json::Value;

use crate::AppState;
use crate::auth::WorkspaceRole;
use crate::error::AppError;
use crate::http::ok_json;
use crate::workloads::k8s::{resolve_workspace_k8s_client_pg, validate_k8s_ident};
use crate::workloads::k8s_explorer::{
    K8sClusterScopeQuery, K8sExplorerItemDto, K8sExplorerKind, normalize_k8s_explorer_item,
};
use crate::workloads::k8s_ops::map_k8s_http_status;
use crate::workloads::rbac_scope::{RequestAuditCtx, resolve_effective_k8s_cluster_id};

const MAX_DETAIL_LABELS: usize = 64;
const MAX_DETAIL_ITEMS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct K8sContainerImageDto {
    pub name: String,
    pub image: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct K8sConditionDto {
    pub condition_type: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_transition_time: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct K8sVolumeClaimTemplateDto {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub storage_class_name: Option<String>,
    pub access_modes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub storage_request: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JobStructuredDetail {
    pub completions: Option<i64>,
    pub parallelism: Option<i64>,
    pub backoff_limit: Option<i64>,
    pub active_deadline_seconds: Option<i64>,
    pub ttl_seconds_after_finished: Option<i64>,
    pub completion_mode: Option<String>,
    pub suspend: bool,
    pub active: i64,
    pub succeeded: i64,
    pub failed: i64,
    pub start_time: Option<DateTime<Utc>>,
    pub completion_time: Option<DateTime<Utc>>,
    pub conditions: Vec<K8sConditionDto>,
    pub containers: Vec<K8sContainerImageDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StatefulSetStructuredDetail {
    pub service_name: Option<String>,
    pub pod_management_policy: Option<String>,
    pub update_strategy: Option<String>,
    pub replicas: i64,
    pub ready_replicas: i64,
    pub current_replicas: i64,
    pub updated_replicas: i64,
    pub available_replicas: i64,
    pub current_revision: Option<String>,
    pub update_revision: Option<String>,
    pub volume_claim_templates: Vec<K8sVolumeClaimTemplateDto>,
    pub containers: Vec<K8sContainerImageDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DaemonSetStructuredDetail {
    pub update_strategy: Option<String>,
    pub desired_number_scheduled: i64,
    pub current_number_scheduled: i64,
    pub number_ready: i64,
    pub updated_number_scheduled: i64,
    pub number_available: i64,
    pub number_misscheduled: i64,
    pub node_selector: BTreeMap<String, String>,
    pub tolerations_count: usize,
    pub containers: Vec<K8sContainerImageDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IngressBackendDto {
    pub service_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_port: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IngressPathDto {
    pub path: String,
    pub path_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend: Option<IngressBackendDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IngressRuleDto {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    pub paths: Vec<IngressPathDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IngressTlsDto {
    pub hosts: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IngressLoadBalancerAddressDto {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IngressStructuredDetail {
    pub ingress_class_name: Option<String>,
    pub rules: Vec<IngressRuleDto>,
    pub tls: Vec<IngressTlsDto>,
    pub load_balancer_addresses: Vec<IngressLoadBalancerAddressDto>,
    pub default_backend: Option<IngressBackendDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PvcStructuredDetail {
    pub phase: String,
    pub volume_name: Option<String>,
    pub storage_class_name: Option<String>,
    pub volume_mode: Option<String>,
    pub access_modes: Vec<String>,
    pub requested_storage: Option<String>,
    pub capacity_storage: Option<String>,
    pub conditions: Vec<K8sConditionDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "detail_kind", rename_all = "snake_case")]
pub enum K8sResourceStructuredDetails {
    Job(JobStructuredDetail),
    StatefulSet(StatefulSetStructuredDetail),
    DaemonSet(DaemonSetStructuredDetail),
    Ingress(IngressStructuredDetail),
    Pvc(PvcStructuredDetail),
}

#[derive(Debug, Clone, Serialize)]
pub struct K8sExplorerDetailResponse {
    pub cluster_id: ClusterId,
    pub item: K8sExplorerItemDto,
    pub resource_version: Option<String>,
    pub uid: Option<String>,
    pub labels: BTreeMap<String, String>,
    pub annotations_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<K8sResourceStructuredDetails>,
}

fn parse_rfc3339_opt(val: Option<&Value>) -> Option<DateTime<Utc>> {
    val.and_then(Value::as_str)
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc))
}

fn extract_containers(obj: &Value, pointer: &str) -> Vec<K8sContainerImageDto> {
    obj.pointer(pointer)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .take(MAX_DETAIL_ITEMS)
                .filter_map(|c| {
                    let name = c.get("name").and_then(Value::as_str)?.to_owned();
                    let image = c
                        .get("image")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown")
                        .to_owned();
                    Some(K8sContainerImageDto { name, image })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn extract_conditions(obj: &Value, pointer: &str) -> Vec<K8sConditionDto> {
    obj.pointer(pointer)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .take(MAX_DETAIL_ITEMS)
                .map(|c| K8sConditionDto {
                    condition_type: c
                        .get("type")
                        .and_then(Value::as_str)
                        .unwrap_or("Unknown")
                        .to_owned(),
                    status: c
                        .get("status")
                        .and_then(Value::as_str)
                        .unwrap_or("Unknown")
                        .to_owned(),
                    reason: c
                        .get("reason")
                        .and_then(Value::as_str)
                        .map(InStreamRedactor::redact_str),
                    message: c
                        .get("message")
                        .and_then(Value::as_str)
                        .map(InStreamRedactor::redact_str),
                    last_transition_time: parse_rfc3339_opt(c.get("lastTransitionTime")),
                })
                .collect()
        })
        .unwrap_or_default()
}

fn extract_string_map(obj: &Value, pointer: &str, max_entries: usize) -> BTreeMap<String, String> {
    obj.pointer(pointer)
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .take(max_entries)
                .filter_map(|(k, v)| Some((k.clone(), InStreamRedactor::redact_str(v.as_str()?))))
                .collect()
        })
        .unwrap_or_default()
}

fn extract_ingress_backend(backend: &Value) -> Option<IngressBackendDto> {
    let svc = backend.get("service")?;
    let service_name = svc.get("name").and_then(Value::as_str)?.to_owned();
    let service_port = svc
        .pointer("/port/number")
        .and_then(Value::as_i64)
        .map(|n| n.to_string())
        .or_else(|| {
            svc.pointer("/port/name")
                .and_then(Value::as_str)
                .map(str::to_owned)
        });
    Some(IngressBackendDto {
        service_name,
        service_port,
    })
}

/// Extracts structured typed details for the 5 Stage-9 deep Kubernetes explorer kinds.
pub fn extract_structured_details(
    kind: K8sExplorerKind,
    obj: &Value,
) -> Option<K8sResourceStructuredDetails> {
    match kind {
        K8sExplorerKind::Job => Some(K8sResourceStructuredDetails::Job(JobStructuredDetail {
            completions: obj.pointer("/spec/completions").and_then(Value::as_i64),
            parallelism: obj.pointer("/spec/parallelism").and_then(Value::as_i64),
            backoff_limit: obj.pointer("/spec/backoffLimit").and_then(Value::as_i64),
            active_deadline_seconds: obj
                .pointer("/spec/activeDeadlineSeconds")
                .and_then(Value::as_i64),
            ttl_seconds_after_finished: obj
                .pointer("/spec/ttlSecondsAfterFinished")
                .and_then(Value::as_i64),
            completion_mode: obj
                .pointer("/spec/completionMode")
                .and_then(Value::as_str)
                .map(str::to_owned),
            suspend: obj
                .pointer("/spec/suspend")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            active: obj
                .pointer("/status/active")
                .and_then(Value::as_i64)
                .unwrap_or(0),
            succeeded: obj
                .pointer("/status/succeeded")
                .and_then(Value::as_i64)
                .unwrap_or(0),
            failed: obj
                .pointer("/status/failed")
                .and_then(Value::as_i64)
                .unwrap_or(0),
            start_time: parse_rfc3339_opt(obj.pointer("/status/startTime")),
            completion_time: parse_rfc3339_opt(obj.pointer("/status/completionTime")),
            conditions: extract_conditions(obj, "/status/conditions"),
            containers: extract_containers(obj, "/spec/template/spec/containers"),
        })),
        K8sExplorerKind::StatefulSet => {
            let vcts = obj
                .pointer("/spec/volumeClaimTemplates")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .take(MAX_DETAIL_ITEMS)
                        .map(|t| K8sVolumeClaimTemplateDto {
                            name: t
                                .pointer("/metadata/name")
                                .and_then(Value::as_str)
                                .unwrap_or("unnamed")
                                .to_owned(),
                            storage_class_name: t
                                .pointer("/spec/storageClassName")
                                .and_then(Value::as_str)
                                .map(str::to_owned),
                            access_modes: t
                                .pointer("/spec/accessModes")
                                .and_then(Value::as_array)
                                .map(|modes| {
                                    modes
                                        .iter()
                                        .filter_map(Value::as_str)
                                        .map(str::to_owned)
                                        .collect()
                                })
                                .unwrap_or_default(),
                            storage_request: t
                                .pointer("/spec/resources/requests/storage")
                                .and_then(Value::as_str)
                                .map(str::to_owned),
                        })
                        .collect()
                })
                .unwrap_or_default();
            Some(K8sResourceStructuredDetails::StatefulSet(
                StatefulSetStructuredDetail {
                    service_name: obj
                        .pointer("/spec/serviceName")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    pod_management_policy: obj
                        .pointer("/spec/podManagementPolicy")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    update_strategy: obj
                        .pointer("/spec/updateStrategy/type")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    replicas: obj
                        .pointer("/spec/replicas")
                        .and_then(Value::as_i64)
                        .unwrap_or(1),
                    ready_replicas: obj
                        .pointer("/status/readyReplicas")
                        .and_then(Value::as_i64)
                        .unwrap_or(0),
                    current_replicas: obj
                        .pointer("/status/currentReplicas")
                        .and_then(Value::as_i64)
                        .unwrap_or(0),
                    updated_replicas: obj
                        .pointer("/status/updatedReplicas")
                        .and_then(Value::as_i64)
                        .unwrap_or(0),
                    available_replicas: obj
                        .pointer("/status/availableReplicas")
                        .and_then(Value::as_i64)
                        .unwrap_or(0),
                    current_revision: obj
                        .pointer("/status/currentRevision")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    update_revision: obj
                        .pointer("/status/updateRevision")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    volume_claim_templates: vcts,
                    containers: extract_containers(obj, "/spec/template/spec/containers"),
                },
            ))
        }
        K8sExplorerKind::DaemonSet => {
            let tolerations_count = obj
                .pointer("/spec/template/spec/tolerations")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            Some(K8sResourceStructuredDetails::DaemonSet(
                DaemonSetStructuredDetail {
                    update_strategy: obj
                        .pointer("/spec/updateStrategy/type")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    desired_number_scheduled: obj
                        .pointer("/status/desiredNumberScheduled")
                        .and_then(Value::as_i64)
                        .unwrap_or(0),
                    current_number_scheduled: obj
                        .pointer("/status/currentNumberScheduled")
                        .and_then(Value::as_i64)
                        .unwrap_or(0),
                    number_ready: obj
                        .pointer("/status/numberReady")
                        .and_then(Value::as_i64)
                        .unwrap_or(0),
                    updated_number_scheduled: obj
                        .pointer("/status/updatedNumberScheduled")
                        .and_then(Value::as_i64)
                        .unwrap_or(0),
                    number_available: obj
                        .pointer("/status/numberAvailable")
                        .and_then(Value::as_i64)
                        .unwrap_or(0),
                    number_misscheduled: obj
                        .pointer("/status/numberMisscheduled")
                        .and_then(Value::as_i64)
                        .unwrap_or(0),
                    node_selector: extract_string_map(
                        obj,
                        "/spec/template/spec/nodeSelector",
                        MAX_DETAIL_LABELS,
                    ),
                    tolerations_count,
                    containers: extract_containers(obj, "/spec/template/spec/containers"),
                },
            ))
        }
        K8sExplorerKind::Ingress => {
            let rules = obj
                .pointer("/spec/rules")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .take(MAX_DETAIL_ITEMS)
                        .map(|r| {
                            let paths = r
                                .pointer("/http/paths")
                                .and_then(Value::as_array)
                                .map(|ps| {
                                    ps.iter()
                                        .take(MAX_DETAIL_ITEMS)
                                        .map(|p| IngressPathDto {
                                            path: p
                                                .get("path")
                                                .and_then(Value::as_str)
                                                .unwrap_or("/")
                                                .to_owned(),
                                            path_type: p
                                                .get("pathType")
                                                .and_then(Value::as_str)
                                                .unwrap_or("ImplementationSpecific")
                                                .to_owned(),
                                            backend: p
                                                .get("backend")
                                                .and_then(extract_ingress_backend),
                                        })
                                        .collect()
                                })
                                .unwrap_or_default();
                            IngressRuleDto {
                                host: r.get("host").and_then(Value::as_str).map(str::to_owned),
                                paths,
                            }
                        })
                        .collect()
                })
                .unwrap_or_default();
            let tls = obj
                .pointer("/spec/tls")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .take(MAX_DETAIL_ITEMS)
                        .map(|t| IngressTlsDto {
                            hosts: t
                                .get("hosts")
                                .and_then(Value::as_array)
                                .map(|hs| {
                                    hs.iter()
                                        .filter_map(Value::as_str)
                                        .map(str::to_owned)
                                        .collect()
                                })
                                .unwrap_or_default(),
                            secret_name: t
                                .get("secretName")
                                .and_then(Value::as_str)
                                .map(str::to_owned),
                        })
                        .collect()
                })
                .unwrap_or_default();
            let load_balancer_addresses = obj
                .pointer("/status/loadBalancer/ingress")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .take(MAX_DETAIL_ITEMS)
                        .map(|lb| IngressLoadBalancerAddressDto {
                            ip: lb.get("ip").and_then(Value::as_str).map(str::to_owned),
                            hostname: lb
                                .get("hostname")
                                .and_then(Value::as_str)
                                .map(str::to_owned),
                        })
                        .collect()
                })
                .unwrap_or_default();
            Some(K8sResourceStructuredDetails::Ingress(
                IngressStructuredDetail {
                    ingress_class_name: obj
                        .pointer("/spec/ingressClassName")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    rules,
                    tls,
                    load_balancer_addresses,
                    default_backend: obj
                        .pointer("/spec/defaultBackend")
                        .and_then(extract_ingress_backend),
                },
            ))
        }
        K8sExplorerKind::Pvc => Some(K8sResourceStructuredDetails::Pvc(PvcStructuredDetail {
            phase: obj
                .pointer("/status/phase")
                .and_then(Value::as_str)
                .unwrap_or("Pending")
                .to_owned(),
            volume_name: obj
                .pointer("/spec/volumeName")
                .and_then(Value::as_str)
                .map(str::to_owned),
            storage_class_name: obj
                .pointer("/spec/storageClassName")
                .and_then(Value::as_str)
                .map(str::to_owned),
            volume_mode: obj
                .pointer("/spec/volumeMode")
                .and_then(Value::as_str)
                .map(str::to_owned),
            access_modes: obj
                .pointer("/status/accessModes")
                .filter(|v| v.as_array().is_some_and(|a| !a.is_empty()))
                .or_else(|| obj.pointer("/spec/accessModes"))
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default(),
            requested_storage: obj
                .pointer("/spec/resources/requests/storage")
                .and_then(Value::as_str)
                .map(str::to_owned),
            capacity_storage: obj
                .pointer("/status/capacity/storage")
                .and_then(Value::as_str)
                .map(str::to_owned),
            conditions: extract_conditions(obj, "/status/conditions"),
        })),
        _ => None,
    }
}

/// `GET /api/v1/workloads/k8s/explorer/{kind}/{namespace}/{name}` and
/// `GET /api/v1/workloads/k8s/resources/{kind}/{namespace}/{name}` (`k8s:read`, `viewer+`).
#[tracing::instrument(skip(state, ctx, query_res), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, kind = %raw_kind, ns = %raw_ns, name = %raw_name))]
pub async fn get_k8s_explorer_detail(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((raw_kind, raw_ns, raw_name)): Path<(String, String, String)>,
    query_res: Result<Query<K8sClusterScopeQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::K8sRead, WorkspaceRole::Viewer)?;
    let Query(query) = query_res.map_err(|rej| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid explorer detail query: {}", rej.body_text()),
        )
    })?;
    let kind = K8sExplorerKind::parse(&raw_kind)?;
    let name = validate_k8s_ident(&raw_name, "resource name")?;
    let ns_opt = if kind.is_cluster_scoped() {
        None
    } else {
        Some(validate_k8s_ident(&raw_ns, "namespace")?)
    };

    let cluster_id =
        resolve_effective_k8s_cluster_id(&state, ctx.ws.workspace_id, query.cluster_id)
            .await?
            .ok_or_else(|| {
                AppError::new(
                    ErrorCode::NotFound,
                    "no Kubernetes cluster configured in workspace",
                )
            })?;
    if kind.is_cluster_scoped() {
        ctx.policy.require_k8s_cluster_scoped(
            Capability::K8sRead,
            Some(cluster_id),
            WorkspaceRole::Viewer,
        )?;
    } else {
        ctx.policy.require_cluster(
            Capability::K8sRead,
            Some(cluster_id),
            ns_opt.as_deref(),
            WorkspaceRole::Viewer,
        )?;
    }

    let client = resolve_workspace_k8s_client_pg(&state, ctx.ws.workspace_id, Some(cluster_id))
        .await?
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::NotFound,
                "no Kubernetes cluster configured in workspace",
            )
        })?;

    let item_path = kind.item_path(ns_opt.as_deref(), &name)?;
    let (st, val) = client
        .request_json(Method::GET, &item_path, None, None)
        .await?;
    if !st.is_success() {
        return Err(map_k8s_http_status(st, &val, "get resource detail"));
    }

    let item = normalize_k8s_explorer_item(cluster_id, kind, &val);
    let resource_version = val
        .pointer("/metadata/resourceVersion")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let uid = val
        .pointer("/metadata/uid")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let labels = extract_string_map(&val, "/metadata/labels", MAX_DETAIL_LABELS);
    let annotations_count = val
        .pointer("/metadata/annotations")
        .and_then(Value::as_object)
        .map_or(0, serde_json::Map::len);
    let details = extract_structured_details(kind, &val);

    Ok(ok_json(
        &ctx.req_id,
        K8sExplorerDetailResponse {
            cluster_id,
            item,
            resource_version,
            uid,
            labels,
            annotations_count,
            details,
        },
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn extracts_structured_details_for_all_five_kinds() {
        let job = json!({
            "spec": {
                "completions": 2,
                "parallelism": 1,
                "backoffLimit": 4,
                "ttlSecondsAfterFinished": 300,
                "template": { "spec": { "containers": [{ "name": "migrate", "image": "app:1.2" }] } }
            },
            "status": {
                "succeeded": 2,
                "active": 0,
                "failed": 0,
                "conditions": [{ "type": "Complete", "status": "True" }]
            }
        });
        match extract_structured_details(K8sExplorerKind::Job, &job).unwrap() {
            K8sResourceStructuredDetails::Job(d) => {
                assert_eq!(d.completions, Some(2));
                assert_eq!(d.succeeded, 2);
                assert_eq!(d.containers[0].name, "migrate");
            }
            other => panic!("expected Job detail, got {other:?}"),
        }

        let sts = json!({
            "spec": {
                "serviceName": "pg-headless",
                "replicas": 3,
                "updateStrategy": { "type": "RollingUpdate" },
                "volumeClaimTemplates": [{
                    "metadata": { "name": "data" },
                    "spec": {
                        "storageClassName": "gp3",
                        "accessModes": ["ReadWriteOnce"],
                        "resources": { "requests": { "storage": "50Gi" } }
                    }
                }],
                "template": { "spec": { "containers": [{ "name": "pg", "image": "postgres:16" }] } }
            },
            "status": { "readyReplicas": 3, "currentReplicas": 3, "updatedReplicas": 3 }
        });
        match extract_structured_details(K8sExplorerKind::StatefulSet, &sts).unwrap() {
            K8sResourceStructuredDetails::StatefulSet(d) => {
                assert_eq!(d.service_name.as_deref(), Some("pg-headless"));
                assert_eq!(d.volume_claim_templates.len(), 1);
                assert_eq!(
                    d.volume_claim_templates[0].storage_request.as_deref(),
                    Some("50Gi")
                );
            }
            other => panic!("expected StatefulSet detail, got {other:?}"),
        }

        let ds = json!({
            "spec": {
                "updateStrategy": { "type": "RollingUpdate" },
                "template": {
                    "spec": {
                        "nodeSelector": { "role": "edge" },
                        "tolerations": [{ "operator": "Exists" }],
                        "containers": [{ "name": "agent", "image": "agent:1.0" }]
                    }
                }
            },
            "status": { "desiredNumberScheduled": 4, "numberReady": 4, "numberAvailable": 4 }
        });
        match extract_structured_details(K8sExplorerKind::DaemonSet, &ds).unwrap() {
            K8sResourceStructuredDetails::DaemonSet(d) => {
                assert_eq!(d.desired_number_scheduled, 4);
                assert_eq!(d.tolerations_count, 1);
                assert_eq!(
                    d.node_selector.get("role").map(String::as_str),
                    Some("edge")
                );
            }
            other => panic!("expected DaemonSet detail, got {other:?}"),
        }

        let ing = json!({
            "spec": {
                "ingressClassName": "nginx",
                "tls": [{ "hosts": ["api.example.test"], "secretName": "edge-tls" }],
                "rules": [{
                    "host": "api.example.test",
                    "http": {
                        "paths": [{
                            "path": "/",
                            "pathType": "Prefix",
                            "backend": { "service": { "name": "api-svc", "port": { "number": 8080 } } }
                        }]
                    }
                }]
            },
            "status": { "loadBalancer": { "ingress": [{ "hostname": "lb.example.test" }] } }
        });
        match extract_structured_details(K8sExplorerKind::Ingress, &ing).unwrap() {
            K8sResourceStructuredDetails::Ingress(d) => {
                assert_eq!(d.ingress_class_name.as_deref(), Some("nginx"));
                assert_eq!(
                    d.rules[0].paths[0].backend.as_ref().unwrap().service_name,
                    "api-svc"
                );
                assert_eq!(d.tls[0].secret_name.as_deref(), Some("edge-tls"));
                assert_eq!(
                    d.load_balancer_addresses[0].hostname.as_deref(),
                    Some("lb.example.test")
                );
            }
            other => panic!("expected Ingress detail, got {other:?}"),
        }

        let pvc = json!({
            "spec": {
                "volumeName": "pv-001",
                "storageClassName": "gp3",
                "volumeMode": "Filesystem",
                "accessModes": ["ReadWriteOnce"],
                "resources": { "requests": { "storage": "20Gi" } }
            },
            "status": {
                "phase": "Bound",
                "capacity": { "storage": "20Gi" }
            }
        });
        match extract_structured_details(K8sExplorerKind::Pvc, &pvc).unwrap() {
            K8sResourceStructuredDetails::Pvc(d) => {
                assert_eq!(d.phase, "Bound");
                assert_eq!(d.volume_name.as_deref(), Some("pv-001"));
                assert_eq!(d.capacity_storage.as_deref(), Some("20Gi"));
            }
            other => panic!("expected Pvc detail, got {other:?}"),
        }

        // Pending PVC with empty `status.accessModes: []` MUST fall back to `spec.accessModes`.
        let pending_pvc = json!({
            "spec": { "accessModes": ["ReadWriteMany"], "resources": { "requests": { "storage": "10Gi" } } },
            "status": { "phase": "Pending", "accessModes": [] }
        });
        match extract_structured_details(K8sExplorerKind::Pvc, &pending_pvc).unwrap() {
            K8sResourceStructuredDetails::Pvc(d) => {
                assert_eq!(d.phase, "Pending");
                assert_eq!(d.access_modes, vec!["ReadWriteMany".to_owned()]);
            }
            other => panic!("expected Pending Pvc detail, got {other:?}"),
        }
    }
}
