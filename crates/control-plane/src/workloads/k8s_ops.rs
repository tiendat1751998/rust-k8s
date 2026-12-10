//! Kubernetes mutating operations: scale (`0..=500`), restart, rollback, YAML apply policy, and node drain.

use axum::http::StatusCode;
use chrono::Utc;
use common::{ErrorCode, InStreamRedactor, NodeId};
use http::Method;
use serde::Serialize;
use serde_json::{Value, json};

use crate::error::AppError;
use crate::inventory::RuntimeKind;
use crate::workloads::k8s::{K8sResourceKind, mask_k8s_resource_secrets, validate_k8s_ident};
use crate::workloads::k8s_client::K8sClient;
use crate::workloads::k8s_pss::{
    harden_pod_spec_automount_false, inspect_pod_spec_privilege,
    live_pod_spec_has_privileged_settings, reject_privileged_pod_spec,
};
use crate::workloads::yaml_subset::{
    MAX_MANIFEST_BYTES, MAX_YAML_MULTI_DOCS, parse_yaml_documents_bounded, parse_yaml_or_json,
};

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
        inspect_pod_spec_privilege(pod_spec)?;
    } else if kind == K8sResourceKind::Pod
        && let Some(pod_spec) = doc.get("spec")
    {
        reject_privileged_pod_spec(pod_spec)?;
        inspect_pod_spec_privilege(pod_spec)?;
    }
    Ok(ValidatedApplyManifest {
        kind,
        namespace,
        name,
        body: doc,
    })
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

#[derive(Debug, Clone)]
pub struct ValidatedMultiManifestDoc {
    pub kind: String,
    pub api_version: String,
    pub namespace: Option<String>,
    pub name: String,
    pub is_cluster_scoped: bool,
    pub is_privileged_scope: bool,
    pub pod_spec_pointer: Option<&'static str>,
    pub resource_path: String,
    pub collection_path: String,
    pub body: Value,
}

impl ValidatedMultiManifestDoc {
    /// Auto-hardens workload PodSpec JSON by injecting `automountServiceAccountToken: false`
    /// when omitted or null (for non-Admin / non-privileged callers).
    pub fn disable_unspecified_automount_sa_token(&mut self) {
        if let Some(ptr) = self.pod_spec_pointer
            && let Some(pod_spec) = self.body.pointer_mut(ptr)
        {
            harden_pod_spec_automount_false(pod_spec);
        }
    }
}

/// Inspects an already-fetched live Kubernetes object and escalates `doc.is_privileged_scope = true`
/// whenever the live workload carries privileged PodSpec attributes (preventing partial SSA hijacks).
pub fn escalate_doc_from_live_k8s_obj(
    doc: &mut ValidatedMultiManifestDoc,
    live_obj: &Value,
) -> Result<(), AppError> {
    let Some(ptr) = doc.pod_spec_pointer else {
        return Ok(());
    };
    let Some(live_pod_spec) = live_obj.pointer(ptr) else {
        return Ok(());
    };
    match live_pod_spec_has_privileged_settings(live_pod_spec) {
        Ok(true) => {
            doc.is_privileged_scope = true;
            Ok(())
        }
        Ok(false) => Ok(()),
        Err(err) => {
            if err.code() == ErrorCode::InvalidInput
                && err.message().contains("sh.helm.release.v1.")
            {
                return Err(err);
            }
            doc.is_privileged_scope = true;
            Ok(())
        }
    }
}

/// Fetches the live cluster workload for a manifest with a `pod_spec_pointer` and escalates
/// `doc.is_privileged_scope = true` if the existing workload is privileged.
/// Treats `404 NotFound` as a brand-new resource and fails closed on other K8s API errors.
pub async fn escalate_if_live_pod_spec_privileged(
    client: &K8sClient,
    doc: &mut ValidatedMultiManifestDoc,
) -> Result<(), AppError> {
    if doc.is_privileged_scope || doc.pod_spec_pointer.is_none() {
        return Ok(());
    }
    let (st, live_obj) = client
        .request_json(Method::GET, &doc.resource_path, None, None)
        .await?;
    if st == StatusCode::NOT_FOUND {
        return Ok(());
    }
    if !st.is_success() {
        return Err(map_k8s_http_status(
            st,
            &live_obj,
            "inspect live workload privilege",
        ));
    }
    escalate_doc_from_live_k8s_obj(doc, &live_obj)
}

#[derive(Debug, Clone, Serialize)]
pub struct K8sManifestDiffDocDto {
    pub kind: String,
    pub api_version: String,
    pub namespace: Option<String>,
    pub name: String,
    pub cluster_scoped: bool,
    pub action: String,
    pub changed: bool,
    pub before: Option<Value>,
    pub after: Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct K8sDiffResponse {
    pub documents: Vec<K8sManifestDiffDocDto>,
    pub has_privileged_namespace_or_cluster_scope: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct K8sAppliedDocDto {
    pub kind: String,
    pub namespace: Option<String>,
    pub name: String,
    pub cluster_scoped: bool,
    pub action: String,
}

/// Validates and maps a Kubernetes manifest JSON object to collection/resource paths + PSS checks.
pub fn resolve_k8s_manifest_doc(
    mut doc: Value,
    default_ns: &str,
    allow_secret: bool,
) -> Result<ValidatedMultiManifestDoc, AppError> {
    let kind_raw = doc
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| AppError::new(ErrorCode::InvalidInput, "manifest missing 'kind'"))?
        .trim()
        .to_owned();
    let api_version = doc
        .get("apiVersion")
        .and_then(Value::as_str)
        .unwrap_or("v1")
        .trim()
        .to_owned();
    let name = doc
        .pointer("/metadata/name")
        .and_then(Value::as_str)
        .ok_or_else(|| AppError::new(ErrorCode::InvalidInput, "manifest missing 'metadata.name'"))
        .and_then(|n| validate_k8s_ident(n, "metadata.name"))?;

    let (base_group_prefix, plural, is_cluster_scoped, pod_spec_ptr): (
        &str,
        &str,
        bool,
        Option<&str>,
    ) = match kind_raw.as_str() {
        "Deployment" => (
            "/apis/apps/v1",
            "deployments",
            false,
            Some("/spec/template/spec"),
        ),
        "DaemonSet" => (
            "/apis/apps/v1",
            "daemonsets",
            false,
            Some("/spec/template/spec"),
        ),
        "StatefulSet" => (
            "/apis/apps/v1",
            "statefulsets",
            false,
            Some("/spec/template/spec"),
        ),
        "Job" => ("/apis/batch/v1", "jobs", false, Some("/spec/template/spec")),
        "CronJob" => (
            "/apis/batch/v1",
            "cronjobs",
            false,
            Some("/spec/jobTemplate/spec/template/spec"),
        ),
        "Pod" => ("/api/v1", "pods", false, Some("/spec")),
        "Service" => ("/api/v1", "services", false, None),
        "ConfigMap" => ("/api/v1", "configmaps", false, None),
        "ServiceAccount" => ("/api/v1", "serviceaccounts", false, None),
        "PersistentVolumeClaim" => ("/api/v1", "persistentvolumeclaims", false, None),
        "Ingress" => ("/apis/networking.k8s.io/v1", "ingresses", false, None),
        "NetworkPolicy" => ("/apis/networking.k8s.io/v1", "networkpolicies", false, None),
        "Role" => ("/apis/rbac.authorization.k8s.io/v1", "roles", false, None),
        "RoleBinding" => (
            "/apis/rbac.authorization.k8s.io/v1",
            "rolebindings",
            false,
            None,
        ),
        "Secret" if allow_secret => ("/api/v1", "secrets", false, None),
        "ClusterRole" => (
            "/apis/rbac.authorization.k8s.io/v1",
            "clusterroles",
            true,
            None,
        ),
        "ClusterRoleBinding" => (
            "/apis/rbac.authorization.k8s.io/v1",
            "clusterrolebindings",
            true,
            None,
        ),
        "Namespace" => ("/api/v1", "namespaces", true, None),
        "Node" => ("/api/v1", "nodes", true, None),
        "CustomResourceDefinition" => (
            "/apis/apiextensions.k8s.io/v1",
            "customresourcedefinitions",
            true,
            None,
        ),
        other => {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("manifest kind '{other}' is forbidden or unsupported"),
            ));
        }
    };

    let mut pod_requires_privileged = false;
    if let Some(ptr) = pod_spec_ptr
        && let Some(pod_spec) = doc.pointer(ptr)
    {
        reject_privileged_pod_spec(pod_spec)?;
        let priv_report = inspect_pod_spec_privilege(pod_spec)?;
        pod_requires_privileged = priv_report.requires_privileged_scope;
    }

    let (namespace, collection_path, resource_path) = if is_cluster_scoped {
        (
            None,
            format!("{base_group_prefix}/{plural}"),
            format!("{base_group_prefix}/{plural}/{name}"),
        )
    } else {
        let ns_raw = doc
            .pointer("/metadata/namespace")
            .and_then(Value::as_str)
            .unwrap_or(default_ns);
        let ns = validate_k8s_ident(ns_raw, "metadata.namespace")?;
        if let Some(meta) = doc.get_mut("metadata").and_then(Value::as_object_mut) {
            meta.insert("namespace".to_owned(), Value::String(ns.clone()));
        }
        let coll = format!("{base_group_prefix}/namespaces/{ns}/{plural}");
        let res = format!("{coll}/{name}");
        (Some(ns), coll, res)
    };

    let is_privileged_kind = matches!(
        kind_raw.as_str(),
        "Role" | "RoleBinding" | "ServiceAccount" | "Secret"
    );
    let is_privileged_scope = is_cluster_scoped
        || is_privileged_kind
        || pod_requires_privileged
        || namespace
            .as_deref()
            .is_some_and(|n| n.eq_ignore_ascii_case("kube-system"));

    Ok(ValidatedMultiManifestDoc {
        kind: kind_raw,
        api_version,
        namespace,
        name,
        is_cluster_scoped,
        is_privileged_scope,
        pod_spec_pointer: pod_spec_ptr,
        resource_path,
        collection_path,
        body: doc,
    })
}

/// Parses and validates `1..=16` multi-doc YAML/JSON manifests through PSS and kind allowlists.
pub fn validate_k8s_multi_manifests(
    raw: &str,
    default_ns: &str,
    allow_secret: bool,
) -> Result<Vec<ValidatedMultiManifestDoc>, AppError> {
    let raw_docs = parse_yaml_documents_bounded(raw, MAX_YAML_MULTI_DOCS)?;
    let mut out = Vec::with_capacity(raw_docs.len());
    for doc in raw_docs {
        out.push(resolve_k8s_manifest_doc(doc, default_ns, allow_secret)?);
    }
    Ok(out)
}

/// Applies or dry-runs one validated resource via SSA `PATCH` (`?fieldManager=k8sagents&force=true`) with clean `PUT`/`POST` fallback.
pub async fn ssa_apply_or_fallback(
    client: &K8sClient,
    doc: &ValidatedMultiManifestDoc,
    dry_run: bool,
) -> Result<(String, Value), AppError> {
    let bytes = serde_json::to_vec(&doc.body)
        .map_err(|_| AppError::new(ErrorCode::InternalError, "failed to serialize manifest"))?;
    let mut patch_url = format!("{}?fieldManager=k8sagents&force=true", doc.resource_path);
    if dry_run {
        patch_url.push_str("&dryRun=All");
    }
    let (st, val) = client
        .request_json(
            Method::PATCH,
            &patch_url,
            Some("application/apply-patch+yaml"),
            Some(bytes.clone()),
        )
        .await?;
    if st.is_success() {
        return Ok(("applied".to_owned(), val));
    }
    if matches!(
        st,
        StatusCode::METHOD_NOT_ALLOWED
            | StatusCode::UNSUPPORTED_MEDIA_TYPE
            | StatusCode::NOT_IMPLEMENTED
    ) {
        let (get_st, _) = client
            .request_json(Method::GET, &doc.resource_path, None, None)
            .await?;
        let (method, url, op_name) = if get_st == StatusCode::NOT_FOUND {
            let mut post_url = doc.collection_path.clone();
            if dry_run {
                post_url.push_str("?dryRun=All");
            }
            (Method::POST, post_url, "created")
        } else {
            let mut put_url = doc.resource_path.clone();
            if dry_run {
                put_url.push_str("?dryRun=All");
            }
            (Method::PUT, put_url, "updated")
        };
        let (fb_st, fb_val) = client
            .request_json(method, &url, Some("application/json"), Some(bytes))
            .await?;
        if !fb_st.is_success() {
            return Err(map_k8s_http_status(
                fb_st,
                &fb_val,
                "apply manifest fallback",
            ));
        }
        return Ok((op_name.to_owned(), fb_val));
    }
    Err(map_k8s_http_status(st, &val, "apply manifest"))
}

/// Runs server-side dry-run + live GET per document, returning masked diff previews.
pub async fn diff_k8s_manifests(
    client: &K8sClient,
    docs: &[ValidatedMultiManifestDoc],
) -> Result<Vec<K8sManifestDiffDocDto>, AppError> {
    let mut out = Vec::with_capacity(docs.len());
    for doc in docs {
        let (get_st, get_val) = client
            .request_json(Method::GET, &doc.resource_path, None, None)
            .await?;
        let mut before = if get_st == StatusCode::NOT_FOUND {
            None
        } else if get_st.is_success() {
            Some(get_val)
        } else {
            return Err(map_k8s_http_status(get_st, &get_val, "diff live get"));
        };
        if let Some(ref mut b) = before {
            mask_k8s_resource_secrets(b);
        }
        let (_, mut after) = ssa_apply_or_fallback(client, doc, true).await?;
        if after.is_null() {
            after = doc.body.clone();
        }
        mask_k8s_resource_secrets(&mut after);
        let changed = match &before {
            None => true,
            Some(prev) => prev != &after,
        };
        let action = if before.is_none() {
            "create"
        } else if changed {
            "update"
        } else {
            "unchanged"
        };
        out.push(K8sManifestDiffDocDto {
            kind: doc.kind.clone(),
            api_version: doc.api_version.clone(),
            namespace: doc.namespace.clone(),
            name: doc.name.clone(),
            cluster_scoped: doc.is_cluster_scoped,
            action: action.to_owned(),
            changed,
            before,
            after,
        });
    }
    Ok(out)
}

/// Applies `1..=16` validated documents via SSA `PATCH` with clean fallback.
pub async fn apply_k8s_manifests(
    client: &K8sClient,
    docs: &[ValidatedMultiManifestDoc],
) -> Result<Vec<K8sAppliedDocDto>, AppError> {
    let mut out = Vec::with_capacity(docs.len());
    for doc in docs {
        let (action, _) = ssa_apply_or_fallback(client, doc, false).await?;
        out.push(K8sAppliedDocDto {
            kind: doc.kind.clone(),
            namespace: doc.namespace.clone(),
            name: doc.name.clone(),
            cluster_scoped: doc.is_cluster_scoped,
            action,
        });
    }
    Ok(out)
}

/// Deletes a single Kubernetes resource ignoring `404 NotFound` (for Helm uninstall cleanup).
pub async fn delete_k8s_manifest_doc_ignore_not_found(
    client: &K8sClient,
    doc: &ValidatedMultiManifestDoc,
) -> Result<bool, AppError> {
    let (st, val) = client
        .request_json(Method::DELETE, &doc.resource_path, None, None)
        .await?;
    if st == StatusCode::NOT_FOUND {
        return Ok(false);
    }
    if !st.is_success() {
        return Err(map_k8s_http_status(st, &val, "delete resource"));
    }
    Ok(true)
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
