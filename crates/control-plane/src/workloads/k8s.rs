//! Kubernetes `:6443` client resolution, workload listing/inspection, and Secret/env redaction.

use chrono::{DateTime, Utc};
use common::{ClusterId, ErrorCode, InStreamRedactor, NodeId, WorkspaceId};
use http::Method;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::Row;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::AppState;
use crate::db::begin_workspace_tx;
use crate::error::AppError;
use crate::inventory::cluster_eks::{
    ClusterAuthMode, ClusterClientParams, ClusterConnectionMode, build_pooled_k8s_client,
};
use crate::inventory::clusters::decrypt_kubeconfig_with_cipher;
use crate::workloads::k8s_client::{K8sClient, K8sEndpointPolicy};
use crate::workloads::k8s_ops::map_k8s_http_status;

pub use crate::workloads::k8s_ops::{
    DrainOutcomeDto, ValidatedApplyManifest, apply_k8s_manifest, drain_k8s_node,
    restart_k8s_deployment, rollback_k8s_deployment, scale_k8s_deployment,
    validate_k8s_apply_manifest,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum K8sResourceKind {
    Deployment,
    Pod,
    Service,
    ConfigMap,
    Secret,
}

impl K8sResourceKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Deployment => "deployment",
            Self::Pod => "pod",
            Self::Service => "service",
            Self::ConfigMap => "configmap",
            Self::Secret => "secret",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, AppError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "deployment" | "deployments" => Ok(Self::Deployment),
            "pod" | "pods" => Ok(Self::Pod),
            "service" | "services" | "svc" => Ok(Self::Service),
            "configmap" | "configmaps" | "cm" => Ok(Self::ConfigMap),
            "secret" | "secrets" => Ok(Self::Secret),
            other => Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("unsupported Kubernetes resource kind '{other}'"),
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct K8sTarget {
    pub kind: K8sResourceKind,
    pub namespace: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WorkloadSummary {
    pub id: String,
    pub runtime: String,
    pub kind: String,
    pub name: String,
    pub namespace: Option<String>,
    pub node_id: Option<NodeId>,
    pub node_name: Option<String>,
    pub image: Option<String>,
    pub status: String,
    pub replicas_desired: Option<i64>,
    pub replicas_ready: Option<i64>,
    pub created_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WorkloadsListResponse {
    pub k8s_configured: bool,
    pub items: Vec<WorkloadSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WorkloadDetail {
    pub id: String,
    pub runtime: String,
    pub kind: String,
    pub name: String,
    pub namespace: Option<String>,
    pub status: String,
    pub env: Vec<String>,
    pub events: Vec<Value>,
    pub masked_manifest: Value,
}

/// Strict Kubernetes RFC 1123 DNS label (`[a-z0-9]([-a-z0-9]*[a-z0-9])?`, `1..=63` bytes).
pub fn validate_k8s_dns_label(raw: &str, label: &str) -> Result<String, AppError> {
    let t = raw.trim();
    let bytes = t.as_bytes();
    let ok = (1..=63).contains(&bytes.len())
        && bytes
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes
            .last()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-');
    ok.then(|| t.to_owned()).ok_or_else(|| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!(
                "invalid Kubernetes {label}: must be a lowercase DNS-1123 label (1..=63 chars)"
            ),
        )
    })
}

pub fn validate_k8s_ident(raw: &str, label: &str) -> Result<String, AppError> {
    let t = raw.trim();
    let ok = (1..=253).contains(&t.len())
        && t != "."
        && !t.starts_with('.')
        && !t.starts_with('-')
        && !t.ends_with('.')
        && !t.ends_with('-')
        && !t.contains("..")
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    ok.then(|| t.to_owned()).ok_or_else(|| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid Kubernetes {label}"),
        )
    })
}

pub fn parse_k8s_target(
    raw_id: &str,
    query_ns: Option<&str>,
    query_kind: Option<&str>,
    default_kind: K8sResourceKind,
) -> Result<K8sTarget, AppError> {
    let parts: Vec<&str> = raw_id.split(':').collect();
    let (kind, ns_raw, name_raw) = match parts.as_slice() {
        [k, ns, name] => (K8sResourceKind::parse(k)?, *ns, *name),
        [ns, name] => {
            let kind = match query_kind {
                Some(k) => K8sResourceKind::parse(k)?,
                None => default_kind,
            };
            (kind, *ns, *name)
        }
        [name] => {
            let kind = match query_kind {
                Some(k) => K8sResourceKind::parse(k)?,
                None => default_kind,
            };
            (kind, query_ns.unwrap_or("default"), *name)
        }
        _ => {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "invalid Kubernetes workload identifier format",
            ));
        }
    };
    Ok(K8sTarget {
        kind,
        namespace: validate_k8s_ident(ns_raw, "namespace")?,
        name: validate_k8s_ident(name_raw, "name")?,
    })
}

/// Resolves workspace `Option<K8sClient>` in a short RLS transaction (closes TX before network I/O).
pub async fn resolve_workspace_k8s_client_pg(
    state: &AppState,
    workspace_id: WorkspaceId,
    cluster_id: Option<ClusterId>,
) -> Result<Option<K8sClient>, AppError> {
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let row = match cluster_id {
        Some(cid) => {
            sqlx::query(
                "SELECT id, api_endpoint, kubeconfig_enc, auth_mode, eks_cluster_name, \
                        aws_region, eks_assume_role_arn, eks_external_id, connection_mode, relay_node_id \
                 FROM clusters \
                 WHERE id = $1 AND workspace_id = $2 AND kind = 'kubernetes'",
            )
            .bind(cid.as_uuid())
            .bind(workspace_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await?
        }
        None => {
            sqlx::query(
                "SELECT id, api_endpoint, kubeconfig_enc, auth_mode, eks_cluster_name, \
                        aws_region, eks_assume_role_arn, eks_external_id, connection_mode, relay_node_id \
                 FROM clusters \
                 WHERE workspace_id = $1 AND kind = 'kubernetes' \
                 ORDER BY (status = 'healthy') DESC, created_at ASC LIMIT 1",
            )
            .bind(workspace_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await?
        }
    };
    tx.commit().await?;

    let Some(row) = row else {
        if cluster_id.is_some() {
            return Err(AppError::new(
                ErrorCode::NotFound,
                "Kubernetes cluster not found in workspace",
            ));
        }
        return Ok(None);
    };

    let cid = ClusterId::from_uuid(row.try_get::<Uuid, _>("id")?);
    let api_endpoint: Option<String> = row.try_get("api_endpoint")?;
    let kubeconfig_enc: Option<Vec<u8>> = row.try_get("kubeconfig_enc")?;
    let auth_mode: ClusterAuthMode = row.try_get::<String, _>("auth_mode")?.parse()?;
    let connection_mode: ClusterConnectionMode =
        row.try_get::<String, _>("connection_mode")?.parse()?;
    let relay_node_id = row
        .try_get::<Option<Uuid>, _>("relay_node_id")?
        .map(NodeId::from_uuid);
    let eks_cluster_name: Option<String> = row.try_get("eks_cluster_name")?;
    let aws_region: Option<String> = row.try_get("aws_region")?;
    let eks_assume_role_arn: Option<String> = row.try_get("eks_assume_role_arn")?;
    let eks_external_id: Option<String> = row.try_get("eks_external_id")?;

    let decrypted: Option<Zeroizing<Vec<u8>>> = match kubeconfig_enc {
        Some(enc) => {
            Some(decrypt_kubeconfig_with_cipher(&state.crypto, workspace_id, cid, &enc).await?)
        }
        None => None,
    };
    let client = build_pooled_k8s_client(
        ClusterClientParams {
            workspace_id,
            cluster_id: cid,
            api_endpoint: api_endpoint.as_deref(),
            auth_mode,
            connection_mode,
            relay_node_id,
            eks_cluster_name: eks_cluster_name.as_deref(),
            aws_region: aws_region.as_deref(),
            eks_assume_role_arn: eks_assume_role_arn.as_deref(),
            eks_external_id: eks_external_id.as_deref(),
            kubeconfig_bytes: decrypted.as_deref().map(Vec::as_slice),
            policy: {
                #[cfg(any(test, feature = "test-support"))]
                {
                    if state.config.allow_loopback_k8s_http_for_tests {
                        K8sEndpointPolicy::TestAllowLoopbackHttp
                    } else {
                        K8sEndpointPolicy::StrictProduction
                    }
                }
                #[cfg(not(any(test, feature = "test-support")))]
                {
                    K8sEndpointPolicy::StrictProduction
                }
            },
            aws_provider: &state.aws_provider,
            tunnel_hub: Some(&state.tunnel_hub),
        },
        &state.config.k8s,
        &state.config.aws,
        &state.k8s_pool,
    )?;
    Ok(Some(client))
}

pub async fn list_k8s_workloads(
    client: &K8sClient,
    namespace: Option<&str>,
    kind_filter: Option<&str>,
    limit: u16,
) -> Result<Vec<WorkloadSummary>, AppError> {
    let ns_prefix = match namespace {
        Some(raw) => format!("/namespaces/{}", validate_k8s_ident(raw, "namespace")?),
        None => String::new(),
    };
    let kinds: Vec<K8sResourceKind> = match kind_filter {
        Some(k) => match K8sResourceKind::parse(k) {
            Ok(parsed) if parsed != K8sResourceKind::Secret => vec![parsed],
            _ => return Ok(Vec::new()),
        },
        None => vec![
            K8sResourceKind::Deployment,
            K8sResourceKind::Pod,
            K8sResourceKind::Service,
            K8sResourceKind::ConfigMap,
        ],
    };

    let fetch_limit = limit.clamp(1, 500);
    let mut out = Vec::new();
    for kind in kinds {
        let path = match kind {
            K8sResourceKind::Deployment => {
                format!("/apis/apps/v1{ns_prefix}/deployments?limit={fetch_limit}")
            }
            K8sResourceKind::Pod => format!("/api/v1{ns_prefix}/pods?limit={fetch_limit}"),
            K8sResourceKind::Service => format!("/api/v1{ns_prefix}/services?limit={fetch_limit}"),
            K8sResourceKind::ConfigMap => {
                format!("/api/v1{ns_prefix}/configmaps?limit={fetch_limit}")
            }
            K8sResourceKind::Secret => continue,
        };
        let (st, val) = client.request_json(Method::GET, &path, None, None).await?;
        if !st.is_success() {
            return Err(map_k8s_http_status(st, &val, "list workloads"));
        }
        if let Some(items) = val.get("items").and_then(Value::as_array) {
            for item in items {
                out.push(map_k8s_summary(kind, item));
            }
        }
    }
    Ok(out)
}

fn map_k8s_summary(kind: K8sResourceKind, item: &Value) -> WorkloadSummary {
    let name = item
        .pointer("/metadata/name")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();
    let namespace = item
        .pointer("/metadata/namespace")
        .and_then(Value::as_str)
        .unwrap_or("default")
        .to_owned();
    let image = item
        .pointer("/spec/template/spec/containers/0/image")
        .or_else(|| item.pointer("/spec/containers/0/image"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let node_name = item
        .pointer("/spec/nodeName")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let (status, replicas_desired, replicas_ready) = match kind {
        K8sResourceKind::Deployment => {
            let des = item.pointer("/spec/replicas").and_then(Value::as_i64);
            let rdy = item
                .pointer("/status/readyReplicas")
                .and_then(Value::as_i64);
            let st = if rdy.unwrap_or(0) >= des.unwrap_or(0) {
                "ready"
            } else {
                "progressing"
            };
            (st.to_owned(), des, rdy)
        }
        K8sResourceKind::Pod => (
            item.pointer("/status/phase")
                .and_then(Value::as_str)
                .unwrap_or("Unknown")
                .to_owned(),
            None,
            None,
        ),
        K8sResourceKind::Service => (
            item.pointer("/spec/type")
                .and_then(Value::as_str)
                .unwrap_or("ClusterIP")
                .to_owned(),
            None,
            None,
        ),
        _ => ("active".to_owned(), None, None),
    };
    WorkloadSummary {
        id: format!("{}:{namespace}:{name}", kind.as_str()),
        runtime: "k8s".to_owned(),
        kind: kind.as_str().to_owned(),
        name,
        namespace: Some(namespace),
        node_id: None,
        node_name,
        image,
        status,
        replicas_desired,
        replicas_ready,
        created_at: None,
    }
}

pub async fn inspect_k8s_workload(
    client: &K8sClient,
    target: &K8sTarget,
) -> Result<WorkloadDetail, AppError> {
    let path = match target.kind {
        K8sResourceKind::Deployment => format!(
            "/apis/apps/v1/namespaces/{}/deployments/{}",
            target.namespace, target.name
        ),
        K8sResourceKind::Pod => {
            format!(
                "/api/v1/namespaces/{}/pods/{}",
                target.namespace, target.name
            )
        }
        K8sResourceKind::Service => {
            format!(
                "/api/v1/namespaces/{}/services/{}",
                target.namespace, target.name
            )
        }
        K8sResourceKind::ConfigMap => format!(
            "/api/v1/namespaces/{}/configmaps/{}",
            target.namespace, target.name
        ),
        K8sResourceKind::Secret => format!(
            "/api/v1/namespaces/{}/secrets/{}",
            target.namespace, target.name
        ),
    };
    let (st, mut obj) = client.request_json(Method::GET, &path, None, None).await?;
    if !st.is_success() {
        return Err(map_k8s_http_status(st, &obj, "inspect workload"));
    }
    mask_k8s_resource_secrets(&mut obj);
    let env = collect_masked_env(&obj);

    let events_path = format!(
        "/api/v1/namespaces/{}/events?fieldSelector=involvedObject.name%3D{}&limit=50",
        target.namespace, target.name
    );
    let events = match client
        .request_json(Method::GET, &events_path, None, None)
        .await
    {
        Ok((est, eval)) if est.is_success() => eval
            .get("items")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default(),
        _ => Vec::new(),
    };
    let status = obj
        .pointer("/status/phase")
        .and_then(Value::as_str)
        .unwrap_or("active")
        .to_owned();
    Ok(WorkloadDetail {
        id: format!(
            "{}:{}:{}",
            target.kind.as_str(),
            target.namespace,
            target.name
        ),
        runtime: "k8s".to_owned(),
        kind: target.kind.as_str().to_owned(),
        name: target.name.clone(),
        namespace: Some(target.namespace.clone()),
        status,
        env,
        events,
        masked_manifest: obj,
    })
}

pub fn is_sensitive_k8s_key(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    [
        "SECRET",
        "TOKEN",
        "PASSWORD",
        "PASSWD",
        "KEY",
        "CREDENTIAL",
        "DSN",
        "JWT",
    ]
    .iter()
    .any(|needle| upper.contains(needle))
}

/// Masks Kubernetes `Secret` `.data`/`.stringData` and `*SECRET*|*TOKEN*|*PASSWORD*|*KEY*` env values as `"***"`.
pub fn mask_k8s_resource_secrets(val: &mut Value) {
    mask_k8s_resource_secrets_depth(val, 0);
}

fn mask_k8s_resource_secrets_depth(val: &mut Value, depth: usize) {
    if depth > 4 {
        return;
    }
    if let Some(anns) = val
        .pointer_mut("/metadata/annotations")
        .and_then(Value::as_object_mut)
    {
        anns.remove("kubectl.kubernetes.io/last-applied-configuration");
    }
    let kind = val
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_ascii_lowercase();

    if kind == "list" {
        if let Some(items) = val.get_mut("items").and_then(Value::as_array_mut) {
            for item in items {
                mask_k8s_resource_secrets_depth(item, depth + 1);
            }
        }
        return;
    }

    if kind == "secret" {
        for field in ["data", "stringData"] {
            if let Some(map) = val.get_mut(field).and_then(Value::as_object_mut) {
                for v in map.values_mut() {
                    *v = Value::String("***".to_owned());
                }
            }
        }
    } else if kind == "configmap" {
        for field in ["data", "binaryData"] {
            if let Some(map) = val.get_mut(field).and_then(Value::as_object_mut) {
                for (k, v) in map.iter_mut() {
                    if is_sensitive_k8s_key(k) {
                        *v = Value::String("***".to_owned());
                    }
                }
            }
        }
    }

    for ptr in [
        "/spec",
        "/spec/template/spec",
        "/spec/jobTemplate/spec/template/spec",
    ] {
        if let Some(pod_spec) = val.pointer_mut(ptr) {
            mask_pod_spec_env(pod_spec);
        }
    }
}

fn mask_pod_spec_env(pod_spec: &mut Value) {
    for list_key in ["containers", "initContainers", "ephemeralContainers"] {
        if let Some(containers) = pod_spec.get_mut(list_key).and_then(Value::as_array_mut) {
            for container in containers {
                if let Some(envs) = container.get_mut("env").and_then(Value::as_array_mut) {
                    for env in envs {
                        let name = env
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned();
                        if let Some(v) = env.get_mut("value")
                            && let Some(raw) = v.as_str()
                        {
                            *v = if is_sensitive_k8s_key(&name) {
                                Value::String("***".to_owned())
                            } else {
                                Value::String(InStreamRedactor::redact_str(raw))
                            };
                        }
                    }
                }
            }
        }
    }
}

pub fn collect_masked_env(val: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for ptr in [
        "/spec",
        "/spec/template/spec",
        "/spec/jobTemplate/spec/template/spec",
    ] {
        let Some(pod_spec) = val.pointer(ptr) else {
            continue;
        };
        for list_key in ["containers", "initContainers", "ephemeralContainers"] {
            let Some(containers) = pod_spec.get(list_key).and_then(Value::as_array) else {
                continue;
            };
            for c in containers {
                let Some(envs) = c.get("env").and_then(Value::as_array) else {
                    continue;
                };
                for e in envs {
                    if let Some(name) = e.get("name").and_then(Value::as_str) {
                        let val_str = e
                            .get("value")
                            .and_then(Value::as_str)
                            .unwrap_or("<valueFrom>");
                        out.push(format!("{name}={val_str}"));
                    }
                }
            }
        }
    }
    out
}

/// Masks Docker/Swarm `KEY=VALUE` env entries using the same sensitive key policy.
pub fn mask_env_pairs(envs: &[String]) -> Vec<String> {
    envs.iter()
        .map(|entry| {
            if let Some((k, v)) = entry.split_once('=') {
                if is_sensitive_k8s_key(k) {
                    format!("{k}=***")
                } else {
                    format!("{k}={}", InStreamRedactor::redact_str(v))
                }
            } else {
                InStreamRedactor::redact_str(entry)
            }
        })
        .collect()
}
