//! Kubernetes mutating operations: scale (`0..=500`), restart, rollback, YAML apply policy, and node drain.

use axum::http::StatusCode;
use chrono::Utc;
use common::{ErrorCode, InStreamRedactor, NodeId};
use http::Method;
use serde::Serialize;
use serde_json::{Value, json};

use crate::error::AppError;
use crate::inventory::RuntimeKind;
use crate::workloads::k8s::{K8sResourceKind, validate_k8s_ident};
use crate::workloads::k8s_client::K8sClient;
use crate::workloads::yaml_subset::{MAX_MANIFEST_BYTES, parse_yaml_or_json};

#[derive(Debug, Clone, Serialize)]
pub struct DrainOutcomeDto {
    pub node_id: NodeId,
    pub hostname: String,
    pub runtime_kind: RuntimeKind,
    pub cordoned: bool,
    pub evicted_pods: usize,
    pub skipped_pods: usize,
}

pub struct ValidatedApplyManifest {
    pub kind: K8sResourceKind,
    pub namespace: String,
    pub name: String,
    pub body: Value,
}

pub(crate) fn map_k8s_http_status(status: StatusCode, body: &Value, op: &str) -> AppError {
    let raw_msg = body
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("Kubernetes API returned error");
    let safe_msg = InStreamRedactor::redact_str(raw_msg);
    match status {
        StatusCode::NOT_FOUND => AppError::new(ErrorCode::NotFound, safe_msg),
        StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => {
            AppError::new(ErrorCode::InvalidInput, safe_msg)
        }
        StatusCode::CONFLICT | StatusCode::TOO_MANY_REQUESTS => {
            AppError::new(ErrorCode::Conflict, safe_msg)
        }
        _ => AppError::new(
            ErrorCode::AgentUnreachable,
            format!("Kubernetes {op} failed with HTTP {}", status.as_u16()),
        ),
    }
}

pub async fn scale_k8s_deployment(
    client: &K8sClient,
    ns: &str,
    name: &str,
    replicas: i64,
) -> Result<Value, AppError> {
    if !(0..=500).contains(&replicas) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "replicas must be between 0 and 500",
        ));
    }
    let path = format!("/apis/apps/v1/namespaces/{ns}/deployments/{name}");
    let body = serde_json::to_vec(&json!({ "spec": { "replicas": replicas } }))
        .map_err(|_| AppError::new(ErrorCode::InternalError, "failed to encode scale patch"))?;
    let (st, val) = client
        .request_json(
            Method::PATCH,
            &path,
            Some("application/strategic-merge-patch+json"),
            Some(body),
        )
        .await?;
    if !st.is_success() {
        return Err(map_k8s_http_status(st, &val, "scale deployment"));
    }
    Ok(json!({ "scaled": true, "namespace": ns, "name": name, "replicas": replicas }))
}

pub async fn restart_k8s_deployment(
    client: &K8sClient,
    ns: &str,
    name: &str,
) -> Result<Value, AppError> {
    let ts = Utc::now().to_rfc3339();
    let path = format!("/apis/apps/v1/namespaces/{ns}/deployments/{name}");
    let body = serde_json::to_vec(&json!({
        "spec": { "template": { "metadata": { "annotations": { "kubectl.kubernetes.io/restartedAt": ts } } } }
    }))
    .map_err(|_| AppError::new(ErrorCode::InternalError, "failed to encode restart patch"))?;
    let (st, val) = client
        .request_json(
            Method::PATCH,
            &path,
            Some("application/strategic-merge-patch+json"),
            Some(body),
        )
        .await?;
    if !st.is_success() {
        return Err(map_k8s_http_status(st, &val, "restart deployment"));
    }
    Ok(json!({ "restarted": true, "namespace": ns, "name": name, "restarted_at": ts }))
}

pub async fn rollback_k8s_deployment(
    client: &K8sClient,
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
    let dep_path = format!("/apis/apps/v1/namespaces/{ns}/deployments/{name}");
    let (st, dep) = client
        .request_json(Method::GET, &dep_path, None, None)
        .await?;
    if !st.is_success() {
        return Err(map_k8s_http_status(st, &dep, "fetch deployment"));
    }
    let dep_uid = dep.pointer("/metadata/uid").and_then(Value::as_str);
    let cur_rev = dep
        .pointer("/metadata/annotations/deployment.kubernetes.io~1revision")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(u64::MAX);

    let rs_path = format!("/apis/apps/v1/namespaces/{ns}/replicasets?limit=100");
    let (rs_st, rs_list) = client
        .request_json(Method::GET, &rs_path, None, None)
        .await?;
    if !rs_st.is_success() {
        return Err(map_k8s_http_status(rs_st, &rs_list, "list replicasets"));
    }
    let mut candidates: Vec<(u64, Value)> = Vec::new();
    if let Some(items) = rs_list.get("items").and_then(Value::as_array) {
        for rs in items {
            let owned = rs
                .pointer("/metadata/ownerReferences")
                .and_then(Value::as_array)
                .is_some_and(|refs| {
                    refs.iter().any(|r| {
                        r.get("kind").and_then(Value::as_str) == Some("Deployment")
                            && (r.get("name").and_then(Value::as_str) == Some(name)
                                || (dep_uid.is_some()
                                    && r.get("uid").and_then(Value::as_str) == dep_uid))
                    })
                });
            if !owned {
                continue;
            }
            let rev = rs
                .pointer("/metadata/annotations/deployment.kubernetes.io~1revision")
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<u64>().ok());
            if let (Some(rev_num), Some(tpl)) = (rev, rs.pointer("/spec/template")) {
                candidates.push((rev_num, tpl.clone()));
            }
        }
    }
    let chosen = match target_revision {
        Some(rev) => candidates.into_iter().find(|(r, _)| *r == rev),
        None => candidates
            .into_iter()
            .filter(|(r, _)| *r < cur_rev)
            .max_by_key(|(r, _)| *r),
    }
    .ok_or_else(|| {
        AppError::new(
            ErrorCode::NotFound,
            "target ReplicaSet revision not found for Deployment",
        )
    })?;

    let patch_body = serde_json::to_vec(&json!({ "spec": { "template": chosen.1 } }))
        .map_err(|_| AppError::new(ErrorCode::InternalError, "failed to encode rollback patch"))?;
    let (pst, pval) = client
        .request_json(
            Method::PATCH,
            &dep_path,
            Some("application/strategic-merge-patch+json"),
            Some(patch_body),
        )
        .await?;
    if !pst.is_success() {
        return Err(map_k8s_http_status(pst, &pval, "rollback deployment"));
    }
    Ok(json!({ "rolled_back": true, "namespace": ns, "name": name, "revision": chosen.0 }))
}

/// Validates YAML/JSON manifest strictly against Phase-1 allowlist (`Deployment`, `Service`, `ConfigMap`) & Pod security rules.
pub fn validate_k8s_apply_manifest(
    raw: &str,
    default_ns: &str,
) -> Result<ValidatedApplyManifest, AppError> {
    if raw.len() > MAX_MANIFEST_BYTES {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "YAML manifest exceeds 256 KiB limit",
        ));
    }
    let mut doc = parse_yaml_or_json(raw)?;
    let kind_raw = doc
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| AppError::new(ErrorCode::InvalidInput, "manifest missing 'kind'"))?;
    let kind = match kind_raw {
        "Deployment" => K8sResourceKind::Deployment,
        "Service" => K8sResourceKind::Service,
        "ConfigMap" => K8sResourceKind::ConfigMap,
        other => {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                format!(
                    "manifest kind '{other}' is forbidden; allowed kinds: Deployment, Service, ConfigMap"
                ),
            ));
        }
    };
    let name = doc
        .pointer("/metadata/name")
        .and_then(Value::as_str)
        .ok_or_else(|| AppError::new(ErrorCode::InvalidInput, "manifest missing 'metadata.name'"))
        .and_then(|n| validate_k8s_ident(n, "metadata.name"))?;
    let ns_raw = doc
        .pointer("/metadata/namespace")
        .and_then(Value::as_str)
        .unwrap_or(default_ns);
    let namespace = validate_k8s_ident(ns_raw, "metadata.namespace")?;
    if let Some(meta) = doc.get_mut("metadata").and_then(Value::as_object_mut) {
        meta.insert("namespace".to_owned(), Value::String(namespace.clone()));
    }
    if kind == K8sResourceKind::Deployment
        && let Some(pod_spec) = doc.pointer("/spec/template/spec")
    {
        reject_privileged_pod_spec(pod_spec)?;
    }
    Ok(ValidatedApplyManifest {
        kind,
        namespace,
        name,
        body: doc,
    })
}

fn reject_privileged_pod_spec(pod_spec: &Value) -> Result<(), AppError> {
    for flag in ["hostNetwork", "hostPID", "hostIPC"] {
        if pod_spec.get(flag).and_then(Value::as_bool) == Some(true) {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("Deployment pod template forbids '{flag}: true'"),
            ));
        }
    }
    if let Some(vols) = pod_spec.get("volumes").and_then(Value::as_array)
        && vols.iter().any(|v| v.get("hostPath").is_some())
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "Deployment pod template forbids hostPath volumes",
        ));
    }
    for list_key in ["containers", "initContainers", "ephemeralContainers"] {
        let Some(containers) = pod_spec.get(list_key).and_then(Value::as_array) else {
            continue;
        };
        for c in containers {
            if let Some(sc) = c.get("securityContext") {
                if sc.get("privileged").and_then(Value::as_bool) == Some(true) {
                    return Err(AppError::new(
                        ErrorCode::InvalidInput,
                        "Deployment container forbids 'securityContext.privileged: true'",
                    ));
                }
                if sc.get("allowPrivilegeEscalation").and_then(Value::as_bool) == Some(true) {
                    return Err(AppError::new(
                        ErrorCode::InvalidInput,
                        "Deployment container forbids 'allowPrivilegeEscalation: true'",
                    ));
                }
                if let Some(caps) = sc.pointer("/capabilities/add").and_then(Value::as_array) {
                    for cap in caps.iter().filter_map(Value::as_str) {
                        let upper = cap.trim().to_ascii_uppercase();
                        let stripped = upper.strip_prefix("CAP_").unwrap_or(&upper);
                        if matches!(
                            stripped,
                            "ALL" | "SYS_ADMIN" | "NET_ADMIN" | "SYS_PTRACE" | "SYS_MODULE"
                        ) {
                            return Err(AppError::new(
                                ErrorCode::InvalidInput,
                                format!("Deployment container forbids capability '{cap}'"),
                            ));
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

pub async fn apply_k8s_manifest(
    client: &K8sClient,
    raw: &str,
    default_ns: &str,
) -> Result<Value, AppError> {
    let valid = validate_k8s_apply_manifest(raw, default_ns)?;
    let path = match valid.kind {
        K8sResourceKind::Deployment => format!(
            "/apis/apps/v1/namespaces/{}/deployments/{}?fieldManager=k8sagents&force=true",
            valid.namespace, valid.name
        ),
        K8sResourceKind::Service => format!(
            "/api/v1/namespaces/{}/services/{}?fieldManager=k8sagents&force=true",
            valid.namespace, valid.name
        ),
        K8sResourceKind::ConfigMap => format!(
            "/api/v1/namespaces/{}/configmaps/{}?fieldManager=k8sagents&force=true",
            valid.namespace, valid.name
        ),
        _ => {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "unsupported apply resource kind",
            ));
        }
    };
    let bytes = serde_json::to_vec(&valid.body)
        .map_err(|_| AppError::new(ErrorCode::InternalError, "failed to serialize manifest"))?;
    let (st, val) = client
        .request_json(
            Method::PATCH,
            &path,
            Some("application/apply-patch+yaml"),
            Some(bytes),
        )
        .await?;
    if !st.is_success() {
        return Err(map_k8s_http_status(st, &val, "apply manifest"));
    }
    Ok(json!({
        "applied": true,
        "kind": valid.kind.as_str(),
        "namespace": valid.namespace,
        "name": valid.name,
    }))
}

pub async fn drain_k8s_node(
    client: &K8sClient,
    node_id: NodeId,
    hostname: &str,
) -> Result<DrainOutcomeDto, AppError> {
    let safe_node = validate_k8s_ident(hostname, "node hostname")?;
    let cordon_body = serde_json::to_vec(&json!({ "spec": { "unschedulable": true } }))
        .map_err(|_| AppError::new(ErrorCode::InternalError, "failed to encode cordon patch"))?;
    let (cst, cval) = client
        .request_json(
            Method::PATCH,
            &format!("/api/v1/nodes/{safe_node}"),
            Some("application/strategic-merge-patch+json"),
            Some(cordon_body),
        )
        .await?;
    if !cst.is_success() {
        return Err(map_k8s_http_status(cst, &cval, "cordon node"));
    }

    let pods_path = format!("/api/v1/pods?fieldSelector=spec.nodeName%3D{safe_node}&limit=500");
    let (pst, pval) = client
        .request_json(Method::GET, &pods_path, None, None)
        .await?;
    if !pst.is_success() {
        return Err(map_k8s_http_status(pst, &pval, "list node pods"));
    }
    let (mut evicted, mut skipped) = (0usize, 0usize);
    if let Some(items) = pval.get("items").and_then(Value::as_array) {
        for pod in items {
            if pod.pointer("/spec/nodeName").and_then(Value::as_str) != Some(safe_node.as_str()) {
                continue;
            }
            let is_mirror = pod
                .pointer("/metadata/annotations/kubernetes.io~1config.mirror")
                .is_some();
            let is_daemonset = pod
                .pointer("/metadata/ownerReferences")
                .and_then(Value::as_array)
                .is_some_and(|refs| {
                    refs.iter()
                        .any(|r| r.get("kind").and_then(Value::as_str) == Some("DaemonSet"))
                });
            let phase = pod
                .pointer("/status/phase")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if is_mirror || is_daemonset || matches!(phase, "Succeeded" | "Failed") {
                skipped += 1;
                continue;
            }
            let Some(raw_name) = pod.pointer("/metadata/name").and_then(Value::as_str) else {
                continue;
            };
            let p_name = validate_k8s_ident(raw_name, "pod name")?;
            let raw_ns = pod
                .pointer("/metadata/namespace")
                .and_then(Value::as_str)
                .unwrap_or("default");
            let p_ns = validate_k8s_ident(raw_ns, "pod namespace")?;
            let evict_body = serde_json::to_vec(&json!({
                "apiVersion": "policy/v1",
                "kind": "Eviction",
                "metadata": { "name": p_name, "namespace": p_ns }
            }))
            .map_err(|_| AppError::new(ErrorCode::InternalError, "failed to encode eviction"))?;
            let (est, eval) = client
                .request_json(
                    Method::POST,
                    &format!("/api/v1/namespaces/{p_ns}/pods/{p_name}/eviction"),
                    Some("application/json"),
                    Some(evict_body),
                )
                .await?;
            if est.is_success() {
                evicted += 1;
            } else {
                return Err(map_k8s_http_status(est, &eval, "evict pod"));
            }
        }
    }
    Ok(DrainOutcomeDto {
        node_id,
        hostname: safe_node,
        runtime_kind: RuntimeKind::Kubernetes,
        cordoned: true,
        evicted_pods: evicted,
        skipped_pods: skipped,
    })
}
