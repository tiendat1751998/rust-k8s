//! Kubernetes Secret Base64 Inspector & Safe Editor (`/api/v1/workloads/k8s/secrets*`).
//!
//! Enforces metadata-only listing, audited `POST /reveal` (`Cache-Control: no-store`, zero plaintext
//! in logs/tracing/audit/4-Eyes), and pre-gate CAS `PUT` updates with `1 MiB` decoded data bounds.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use axum::Json;
use axum::body::Bytes;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{DateTime, Utc};
use common::{Capability, ClusterId, ErrorCode};
use http::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::AppState;
use crate::approvals::{
    ACTION_K8S_KUBE_SYSTEM_MUTATE, ACTION_K8S_SECRET_MUTATE,
    build_k8s_secret_create_approval_payload, canonical_payload_sha256,
    compute_k8s_secret_create_entries_sha256,
};
use crate::auth::policy::PolicyResource;
use crate::auth::{StepUpVerified, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::ok_json;
use crate::workloads::k8s::{
    resolve_workspace_k8s_client_pg, validate_k8s_dns_label, validate_k8s_ident,
};
use crate::workloads::k8s_explorer::K8sClusterScopeQuery;
use crate::workloads::k8s_ops::map_k8s_http_status;
pub use crate::workloads::k8s_secret_validation::CreateK8sSecretType;
use crate::workloads::k8s_secret_validation::{
    validate_k8s_rfc1123_subdomain, validate_secret_entries_for_type, validate_secret_labels,
};
use crate::workloads::rbac_scope::{
    RequestAuditCtx, consume_governance_gates_in_tx, consume_governance_gates_on_tx,
    record_workload_audit, resolve_effective_k8s_cluster_id,
};

pub const MAX_K8S_SECRET_DATA_BYTES: usize = 1024 * 1024;
pub const STEP_UP_K8S_SECRET_REVEAL: &str = "k8s.secret.reveal";
pub const STEP_UP_K8S_SECRET_MUTATE: &str = "k8s.secret.mutate";
const DEFAULT_SECRETS_LIMIT: u16 = 100;
const MAX_SECRETS_LIMIT: u16 = 200;
pub(crate) const HELM_RELEASE_SECRET_TYPE: &str = "helm.sh/release.v1";
pub(crate) const SA_TOKEN_SECRET_TYPE: &str = "kubernetes.io/service-account-token";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateK8sSecretRequest {
    #[serde(default)]
    pub cluster_id: Option<ClusterId>,
    pub namespace: String,
    pub name: String,
    #[serde(default)]
    pub secret_type: CreateK8sSecretType,
    pub entries: Vec<SecretEntryInput>,
    #[serde(default)]
    pub immutable: bool,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

impl fmt::Debug for CreateK8sSecretRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateK8sSecretRequest")
            .field("cluster_id", &self.cluster_id)
            .field("namespace", &self.namespace)
            .field("name", &self.name)
            .field("secret_type", &self.secret_type)
            .field("entries_len", &self.entries.len())
            .field("immutable", &self.immutable)
            .field("labels_len", &self.labels.len())
            .finish()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct K8sSecretCreateResponse {
    pub created: bool,
    pub cluster_id: ClusterId,
    pub name: String,
    pub namespace: String,
    pub secret_type: String,
    pub keys: Vec<String>,
    pub keys_count: usize,
    pub resource_version: Option<String>,
    pub immutable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretValueEncoding {
    Utf8,
    Base64Binary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretWriteEncoding {
    Utf8,
    Base64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretUpdateMode {
    Replace,
    Merge,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct K8sSecretsListQuery {
    #[serde(default)]
    pub cluster_id: Option<ClusterId>,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub limit: Option<u16>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevealK8sSecretBody {
    #[serde(default)]
    pub cluster_id: Option<ClusterId>,
}

fn deserialize_zeroizing_string<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(deserializer).map(Zeroizing::new)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretEntryInput {
    pub key: String,
    pub encoding: SecretWriteEncoding,
    #[serde(deserialize_with = "deserialize_zeroizing_string")]
    pub value: Zeroizing<String>,
}

impl fmt::Debug for SecretEntryInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretEntryInput")
            .field("key", &self.key)
            .field("encoding", &self.encoding)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateK8sSecretRequest {
    #[serde(default)]
    pub cluster_id: Option<ClusterId>,
    pub expected_resource_version: String,
    pub mode: SecretUpdateMode,
    #[serde(default)]
    pub entries: Vec<SecretEntryInput>,
    #[serde(default)]
    pub remove_keys: Vec<String>,
}

impl fmt::Debug for UpdateK8sSecretRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdateK8sSecretRequest")
            .field("cluster_id", &self.cluster_id)
            .field("expected_resource_version", &self.expected_resource_version)
            .field("mode", &self.mode)
            .field("entries_len", &self.entries.len())
            .field("remove_keys", &self.remove_keys)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct K8sSecretMetadataDto {
    pub name: String,
    pub namespace: String,
    pub secret_type: String,
    pub key_names: Vec<String>,
    pub keys_count: usize,
    pub resource_version: Option<String>,
    pub immutable: bool,
    pub managed_by_helm: bool,
    pub created_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct K8sSecretListResponse {
    pub cluster_id: ClusterId,
    pub items: Vec<K8sSecretMetadataDto>,
}

#[derive(Clone, Serialize)]
pub struct K8sSecretRevealedEntryDto {
    pub key: String,
    pub encoding: SecretValueEncoding,
    pub value: String,
    pub size_bytes: usize,
}

impl fmt::Debug for K8sSecretRevealedEntryDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("K8sSecretRevealedEntryDto")
            .field("key", &self.key)
            .field("encoding", &self.encoding)
            .field("size_bytes", &self.size_bytes)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Serialize)]
pub struct K8sSecretRevealResponse {
    pub name: String,
    pub namespace: String,
    pub secret_type: String,
    pub resource_version: Option<String>,
    pub immutable: bool,
    pub entries: Vec<K8sSecretRevealedEntryDto>,
}

#[derive(Debug, Clone, Serialize)]
pub struct K8sSecretUpdateResponse {
    pub updated: bool,
    pub cluster_id: ClusterId,
    pub namespace: String,
    pub name: String,
    pub resource_version: Option<String>,
    pub keys_count: usize,
    pub key_names: Vec<String>,
}

fn validate_secret_key(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    let ok = (1..=253).contains(&trimmed.len())
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if !ok {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!(
                "invalid Kubernetes Secret key '{trimmed}'; must match [A-Za-z0-9._-]{{1,253}}"
            ),
        ));
    }
    Ok(trimmed.to_owned())
}

fn validate_expected_rv(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 || trimmed.chars().any(char::is_control) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "expected_resource_version must be 1..=128 printable characters",
        ));
    }
    Ok(trimmed.to_owned())
}

fn extract_secret_metadata(item: &Value) -> K8sSecretMetadataDto {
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
    let secret_type = item
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("Opaque")
        .to_owned();
    let mut key_names: Vec<String> = item
        .get("data")
        .and_then(Value::as_object)
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();
    key_names.sort();
    let keys_count = key_names.len();
    let resource_version = item
        .pointer("/metadata/resourceVersion")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let immutable = item
        .get("immutable")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let managed_by_helm = secret_type == HELM_RELEASE_SECRET_TYPE
        || item
            .pointer("/metadata/labels/owner")
            .and_then(Value::as_str)
            == Some("helm");
    let created_at = item
        .pointer("/metadata/creationTimestamp")
        .and_then(Value::as_str)
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc));

    K8sSecretMetadataDto {
        name,
        namespace,
        secret_type,
        key_names,
        keys_count,
        resource_version,
        immutable,
        managed_by_helm,
        created_at,
    }
}

fn decode_secret_data_map(item: &Value) -> Result<BTreeMap<String, Zeroizing<Vec<u8>>>, AppError> {
    let mut out = BTreeMap::new();
    let Some(data_map) = item.get("data").and_then(Value::as_object) else {
        return Ok(out);
    };
    for (k, v) in data_map {
        let b64_raw = v.as_str().unwrap_or_default().trim();
        let bytes = if b64_raw.is_empty() {
            Vec::new()
        } else {
            B64.decode(b64_raw).map_err(|_| {
                AppError::new(
                    ErrorCode::AgentUnreachable,
                    format!("Secret key '{k}' contains invalid base64 data"),
                )
            })?
        };
        out.insert(k.clone(), Zeroizing::new(bytes));
    }
    Ok(out)
}

fn decode_input_entries(
    entries: &[SecretEntryInput],
) -> Result<BTreeMap<String, Zeroizing<Vec<u8>>>, AppError> {
    let mut decoded = BTreeMap::new();
    for entry in entries {
        let key = validate_secret_key(&entry.key)?;
        if decoded.contains_key(&key) {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("duplicate Secret key '{key}' in request"),
            ));
        }
        let raw_bytes = match entry.encoding {
            SecretWriteEncoding::Utf8 => entry.value.as_bytes().to_vec(),
            SecretWriteEncoding::Base64 => B64.decode(entry.value.trim()).map_err(|_| {
                AppError::new(
                    ErrorCode::InvalidInput,
                    format!("invalid base64 value for Secret key '{key}'"),
                )
            })?,
        };
        decoded.insert(key, Zeroizing::new(raw_bytes));
    }
    Ok(decoded)
}

pub fn compute_entries_sha256(
    mode: SecretUpdateMode,
    entries: &BTreeMap<String, Zeroizing<Vec<u8>>>,
    remove_keys: &BTreeSet<String>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"k8sagents-k8s-secret-mutate-v1:");
    hasher.update(match mode {
        SecretUpdateMode::Replace => b"replace\0" as &[u8],
        SecretUpdateMode::Merge => b"merge\0" as &[u8],
    });
    for (k, v) in entries {
        hasher.update((k.len() as u64).to_be_bytes());
        hasher.update(k.as_bytes());
        hasher.update((v.len() as u64).to_be_bytes());
        hasher.update(v.as_slice());
    }
    hasher.update(b":remove:");
    for k in remove_keys {
        hasher.update((k.len() as u64).to_be_bytes());
        hasher.update(k.as_bytes());
    }
    hex::encode(hasher.finalize())
}

fn with_no_store_headers(mut resp: Response) -> Response {
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    resp
}

/// `GET /api/v1/workloads/k8s/secrets?cluster_id=&namespace=&limit=` (`viewer+`, metadata-only, zero values).
#[tracing::instrument(skip(state, ctx, query_res), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn list_k8s_secrets(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    query_res: Result<Query<K8sSecretsListQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::K8sRead, WorkspaceRole::Viewer)?;
    let Query(query) = query_res.map_err(|rej| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid Kubernetes secrets query: {}", rej.body_text()),
        )
    })?;
    let limit = query.limit.unwrap_or(DEFAULT_SECRETS_LIMIT);
    if !(1..=MAX_SECRETS_LIMIT).contains(&limit) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("limit must be between 1 and {MAX_SECRETS_LIMIT}"),
        ));
    }
    let ns_filter = match query
        .namespace
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(validate_k8s_ident(raw, "namespace")?),
        None => None,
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
    ctx.policy.require_cluster(
        Capability::K8sRead,
        Some(cluster_id),
        ns_filter.as_deref(),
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

    let path = match ns_filter.as_deref() {
        Some(ns) => format!("/api/v1/namespaces/{ns}/secrets?limit={limit}"),
        None => format!("/api/v1/secrets?limit={limit}"),
    };
    let (st, val) = client.request_json(Method::GET, &path, None, None).await?;
    if !st.is_success() {
        return Err(map_k8s_http_status(st, &val, "list secrets"));
    }

    let mut items = Vec::new();
    if let Some(arr) = val.get("items").and_then(Value::as_array) {
        for raw in arr.iter().take(usize::from(limit)) {
            let meta = extract_secret_metadata(raw);
            if !ctx.policy.allows(
                Capability::K8sRead,
                PolicyResource::Cluster {
                    cluster_id: Some(cluster_id),
                    namespace: Some(&meta.namespace),
                },
                WorkspaceRole::Viewer,
            ) {
                continue;
            }
            items.push(meta);
        }
    }

    Ok(ok_json(
        &ctx.req_id,
        K8sSecretListResponse { cluster_id, items },
    ))
}

/// `POST /api/v1/workloads/k8s/secrets/{namespace}/{name}/reveal` (`admin`; 4-Eyes for `kube-system` or service-account-token).
#[tracing::instrument(skip(state, ctx, query_res, raw_body), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, ns = %raw_ns, name = %raw_name))]
pub async fn reveal_k8s_secret(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((raw_ns, raw_name)): Path<(String, String)>,
    query_res: Result<Query<K8sClusterScopeQuery>, QueryRejection>,
    raw_body: Bytes,
) -> Result<Response, AppError> {
    ctx.policy
        .require_any_scope(Capability::K8sSecretsManage, WorkspaceRole::Admin)?;
    let ns = validate_k8s_ident(&raw_ns, "namespace")?;
    let name = validate_k8s_ident(&raw_name, "secret name")?;
    let is_kube_system = ns.eq_ignore_ascii_case("kube-system");

    let Query(query) = query_res.map_err(|rej| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid reveal query: {}", rej.body_text()),
        )
    })?;
    let body: RevealK8sSecretBody = if raw_body.iter().all(|b| b.is_ascii_whitespace()) {
        RevealK8sSecretBody::default()
    } else {
        serde_json::from_slice(&raw_body).map_err(|err| {
            AppError::new(
                ErrorCode::InvalidInput,
                format!("invalid reveal JSON body: {err}"),
            )
        })?
    };
    let req_cluster_id = body.cluster_id.or(query.cluster_id);

    let cluster_id = resolve_effective_k8s_cluster_id(&state, ctx.ws.workspace_id, req_cluster_id)
        .await?
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::NotFound,
                "no Kubernetes cluster configured in workspace",
            )
        })?;
    ctx.policy.require_cluster(
        Capability::K8sSecretsManage,
        Some(cluster_id),
        Some(&ns),
        WorkspaceRole::Admin,
    )?;
    if is_kube_system {
        ctx.policy.require_workspace_admin()?;
    }
    let client = resolve_workspace_k8s_client_pg(&state, ctx.ws.workspace_id, Some(cluster_id))
        .await?
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::NotFound,
                "no Kubernetes cluster configured in workspace",
            )
        })?;

    let target_binding = format!("{cluster_id}:{ns}:{name}");
    let peeked = StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((STEP_UP_K8S_SECRET_REVEAL, &target_binding)),
    )
    .await?;

    // Fetch live Secret BEFORE consuming single-use gates so invalid types/404 never burn tokens.
    let secret_path = format!("/api/v1/namespaces/{ns}/secrets/{name}");
    let (st, secret_obj) = client
        .request_json(Method::GET, &secret_path, None, None)
        .await?;
    if !st.is_success() {
        return Err(map_k8s_http_status(st, &secret_obj, "reveal secret"));
    }

    let meta = extract_secret_metadata(&secret_obj);
    if meta.secret_type == HELM_RELEASE_SECRET_TYPE || name.starts_with("sh.helm.release.v1.") {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "helm.sh/release.v1 Secrets cannot be revealed via the Secret Editor; use the Helm Inspector",
        ));
    }
    let requires_elevated_four_eyes = is_kube_system || meta.secret_type == SA_TOKEN_SECRET_TYPE;
    if requires_elevated_four_eyes {
        ctx.policy.require_workspace_admin()?;
    }

    let decoded_map = decode_secret_data_map(&secret_obj)?;

    // Consume governance gates + record mandatory `k8s.secret.revealed` audit atomically in a single PG TX.
    let approval_sha = requires_elevated_four_eyes.then(|| {
        canonical_payload_sha256(&json!({
            "action": "reveal_secret",
            "cluster_id": cluster_id,
            "namespace": ns,
            "name": name,
            "secret_type": meta.secret_type,
        }))
    });
    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let (used_totp, approval_audit) = match consume_governance_gates_on_tx(
        &mut tx,
        &state,
        &ctx,
        STEP_UP_K8S_SECRET_REVEAL,
        &target_binding,
        approval_sha
            .as_ref()
            .map(|sha| (ACTION_K8S_KUBE_SYSTEM_MUTATE, sha)),
        peeked.used_totp,
    )
    .await
    {
        Ok(res) => res,
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(err);
        }
    };

    // Audit metadata records ONLY key names & counts — NEVER secret values!
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up: used_totp,
            action: "k8s.secret.revealed",
            target_type: "k8s_secret",
            target_id: &target_binding,
            metadata: json!({
                "cluster_id": cluster_id,
                "namespace": ns,
                "name": name,
                "secret_type": meta.secret_type,
                "key_names": meta.key_names,
                "keys_count": meta.keys_count,
            }),
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    if let Some(audit) = approval_audit {
        audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await?;
    }
    tx.commit().await?;

    let entries = decoded_map
        .into_iter()
        .map(|(key, bytes)| {
            let size_bytes = bytes.len();
            match std::str::from_utf8(bytes.as_slice()) {
                Ok(text) => K8sSecretRevealedEntryDto {
                    key,
                    encoding: SecretValueEncoding::Utf8,
                    value: text.to_owned(),
                    size_bytes,
                },
                Err(_) => K8sSecretRevealedEntryDto {
                    key,
                    encoding: SecretValueEncoding::Base64Binary,
                    value: B64.encode(bytes.as_slice()),
                    size_bytes,
                },
            }
        })
        .collect();

    let resp = ok_json(
        &ctx.req_id,
        K8sSecretRevealResponse {
            name: meta.name,
            namespace: meta.namespace,
            secret_type: meta.secret_type,
            resource_version: meta.resource_version,
            immutable: meta.immutable,
            entries,
        },
    )
    .into_response();
    Ok(with_no_store_headers(resp))
}

/// `PUT /api/v1/workloads/k8s/secrets/{namespace}/{name}` (`operator+`; `admin` for `kube-system`, `1.5 MiB` body cap, pre-gate CAS).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, ns = %raw_ns, name = %raw_name))]
pub async fn update_k8s_secret(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((raw_ns, raw_name)): Path<(String, String)>,
    payload: Result<Json<UpdateK8sSecretRequest>, JsonRejection>,
) -> Result<Response, AppError> {
    let ns = validate_k8s_ident(&raw_ns, "namespace")?;
    let name = validate_k8s_ident(&raw_name, "secret name")?;
    let is_kube_system = ns.eq_ignore_ascii_case("kube-system");

    let init_min_role = if is_kube_system {
        WorkspaceRole::Admin
    } else {
        WorkspaceRole::Operator
    };
    ctx.policy
        .require_any_scope(Capability::K8sSecretsManage, init_min_role)?;

    // Never echo raw JsonRejection text because malformed Secret payloads may contain plaintext values.
    let req = payload.map(|Json(v)| v).map_err(|_| {
        AppError::new(
            ErrorCode::InvalidInput,
            "invalid Kubernetes Secret JSON payload",
        )
    })?;
    let expected_rv = validate_expected_rv(&req.expected_resource_version)?;
    let decoded_inputs = decode_input_entries(&req.entries)?;
    let mut remove_set = BTreeSet::new();
    for raw_k in &req.remove_keys {
        remove_set.insert(validate_secret_key(raw_k)?);
    }

    let cluster_id = resolve_effective_k8s_cluster_id(&state, ctx.ws.workspace_id, req.cluster_id)
        .await?
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::NotFound,
                "no Kubernetes cluster configured in workspace",
            )
        })?;
    ctx.policy.require_cluster(
        Capability::K8sSecretsManage,
        Some(cluster_id),
        Some(&ns),
        init_min_role,
    )?;
    if is_kube_system {
        ctx.policy.require_workspace_admin()?;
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

    let target_binding = format!("{cluster_id}:{ns}:{name}");
    let peeked = StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((STEP_UP_K8S_SECRET_MUTATE, &target_binding)),
    )
    .await?;

    // Pre-Gate CAS & precondition validation (`LES-012`) BEFORE burning Step-Up / 4-Eyes.
    let secret_path = format!("/api/v1/namespaces/{ns}/secrets/{name}");
    let (get_st, mut live_obj) = client
        .request_json(Method::GET, &secret_path, None, None)
        .await?;
    if !get_st.is_success() {
        return Err(map_k8s_http_status(get_st, &live_obj, "secret cas get"));
    }

    let live_meta = extract_secret_metadata(&live_obj);
    if live_meta.secret_type == HELM_RELEASE_SECRET_TYPE || name.starts_with("sh.helm.release.v1.")
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "helm.sh/release.v1 Secrets cannot be modified via the Secret Editor",
        ));
    }
    let requires_elevated_admin = is_kube_system || live_meta.secret_type == SA_TOKEN_SECRET_TYPE;
    if requires_elevated_admin {
        ctx.policy.require_cluster(
            Capability::K8sSecretsManage,
            Some(cluster_id),
            Some(&ns),
            WorkspaceRole::Admin,
        )?;
        ctx.policy.require_workspace_admin()?;
    }
    if live_meta.immutable {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "immutable Kubernetes Secrets cannot be modified",
        ));
    }
    let live_rv = live_meta.resource_version.as_deref().unwrap_or_default();
    if live_rv != expected_rv {
        return Err(AppError::new(
            ErrorCode::Conflict,
            format!(
                "Secret resourceVersion conflict: expected '{expected_rv}', live is '{live_rv}'; reload and retry"
            ),
        ));
    }

    let existing_map = decode_secret_data_map(&live_obj)?;
    let mut final_map: BTreeMap<String, Zeroizing<Vec<u8>>> = match req.mode {
        SecretUpdateMode::Replace => BTreeMap::new(),
        SecretUpdateMode::Merge => existing_map.clone(),
    };
    for rm in &remove_set {
        final_map.remove(rm);
    }
    for (k, v) in &decoded_inputs {
        final_map.insert(k.clone(), v.clone());
    }

    let total_bytes: usize = final_map
        .values()
        .try_fold(0usize, |acc, v| acc.checked_add(v.len()))
        .unwrap_or(usize::MAX);
    if total_bytes > MAX_K8S_SECRET_DATA_BYTES {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("decoded Secret data ({total_bytes} bytes) exceeds 1 MiB safety limit"),
        ));
    }

    let mut added_keys = Vec::new();
    let mut updated_keys = Vec::new();
    let mut removed_keys = Vec::new();
    for k in final_map.keys() {
        if !existing_map.contains_key(k) {
            added_keys.push(k.clone());
        } else if decoded_inputs.contains_key(k) {
            updated_keys.push(k.clone());
        }
    }
    for k in existing_map.keys() {
        if !final_map.contains_key(k) {
            removed_keys.push(k.clone());
        }
    }
    let final_key_names: Vec<String> = final_map.keys().cloned().collect();
    let entries_sha256 = compute_entries_sha256(req.mode, &decoded_inputs, &remove_set);

    let four_eyes_action = if requires_elevated_admin {
        ACTION_K8S_KUBE_SYSTEM_MUTATE
    } else {
        ACTION_K8S_SECRET_MUTATE
    };
    let approval_sha = canonical_payload_sha256(&json!({
        "cluster_id": cluster_id,
        "namespace": ns,
        "name": name,
        "secret_type": live_meta.secret_type,
        "mode": req.mode,
        "expected_resource_version": expected_rv,
        "entries_sha256": entries_sha256,
        "key_names": final_key_names,
        "remove_keys": remove_set.iter().collect::<Vec<_>>(),
    }));

    let used_totp = consume_governance_gates_in_tx(
        &state,
        &ctx,
        STEP_UP_K8S_SECRET_MUTATE,
        &target_binding,
        Some((four_eyes_action, &approval_sha)),
        peeked.used_totp,
    )
    .await?;

    // Construct atomic K8s PUT payload carrying `metadata.resourceVersion` for etcd CAS.
    let mut encoded_data = Map::with_capacity(final_map.len());
    for (k, v) in &final_map {
        encoded_data.insert(k.clone(), Value::String(B64.encode(v.as_slice())));
    }
    if let Some(root) = live_obj.as_object_mut() {
        root.remove("stringData");
        root.insert("data".to_owned(), Value::Object(encoded_data));
    }
    if let Some(meta) = live_obj.get_mut("metadata").and_then(Value::as_object_mut) {
        meta.insert(
            "resourceVersion".to_owned(),
            Value::String(expected_rv.clone()),
        );
    }

    let put_bytes = Zeroizing::new(serde_json::to_vec(&live_obj).map_err(|_| {
        AppError::new(
            ErrorCode::InternalError,
            "failed to serialize Kubernetes Secret",
        )
    })?);
    let (put_st, put_val) = client
        .request_json(
            Method::PUT,
            &secret_path,
            Some("application/json"),
            Some(put_bytes.to_vec()),
        )
        .await?;
    if !put_st.is_success() {
        return Err(map_k8s_http_status(put_st, &put_val, "update secret"));
    }
    let new_rv = put_val
        .pointer("/metadata/resourceVersion")
        .and_then(Value::as_str)
        .map(str::to_owned);

    record_workload_audit(
        &state,
        &ctx,
        used_totp,
        "k8s.secret.updated",
        "k8s_secret",
        &target_binding,
        json!({
            "cluster_id": cluster_id,
            "namespace": ns,
            "name": name,
            "mode": req.mode,
            "added_keys": added_keys,
            "updated_keys": updated_keys,
            "removed_keys": removed_keys,
            "keys_count": final_key_names.len(),
            "resource_version": new_rv,
            "entries_sha256": entries_sha256,
        }),
    )
    .await?;

    let resp = ok_json(
        &ctx.req_id,
        K8sSecretUpdateResponse {
            updated: true,
            cluster_id,
            namespace: ns,
            name,
            resource_version: new_rv,
            keys_count: final_key_names.len(),
            key_names: final_key_names,
        },
    )
    .into_response();
    Ok(with_no_store_headers(resp))
}

/// `POST /api/v1/workloads/k8s/secrets` (`admin` + `K8sSecretsManage` + `StepUpVerified` + `v16` 4-Eyes, `1.5 MiB` body cap).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn create_k8s_secret(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    payload: Result<Json<CreateK8sSecretRequest>, JsonRejection>,
) -> Result<Response, AppError> {
    ctx.policy
        .require_any_scope(Capability::K8sSecretsManage, WorkspaceRole::Admin)?;
    // Never echo raw JsonRejection text because malformed Secret payloads may contain plaintext values.
    let req = payload.map(|Json(v)| v).map_err(|_| {
        AppError::new(
            ErrorCode::InvalidInput,
            "invalid Kubernetes Secret JSON payload",
        )
    })?;
    let ns = validate_k8s_dns_label(&req.namespace, "namespace")?;
    let name = validate_k8s_rfc1123_subdomain(&req.name, "secret name")?;
    if name.starts_with("sh.helm.release.v1.") {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "sh.helm.release.v1.* Secrets are reserved for Helm and cannot be created here",
        ));
    }
    validate_secret_labels(&req.labels)?;
    let decoded_entries = decode_input_entries(&req.entries)?;
    validate_secret_entries_for_type(req.secret_type, &decoded_entries)?;

    let cluster_id = resolve_effective_k8s_cluster_id(&state, ctx.ws.workspace_id, req.cluster_id)
        .await?
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::NotFound,
                "no Kubernetes cluster configured in workspace",
            )
        })?;
    ctx.policy.require_cluster(
        Capability::K8sSecretsManage,
        Some(cluster_id),
        Some(&ns),
        WorkspaceRole::Admin,
    )?;
    if ns.eq_ignore_ascii_case("kube-system") {
        ctx.policy.require_workspace_admin()?;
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

    let target_binding = format!("{cluster_id}:{ns}:{name}");
    let peeked = StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((STEP_UP_K8S_SECRET_MUTATE, &target_binding)),
    )
    .await?;

    let approval_payload = build_k8s_secret_create_approval_payload(
        cluster_id,
        &ns,
        &name,
        req.secret_type.as_str(),
        &decoded_entries,
    );
    let approval_sha = canonical_payload_sha256(&approval_payload);
    let entries_sha256 = compute_k8s_secret_create_entries_sha256(&decoded_entries);

    let used_totp = consume_governance_gates_in_tx(
        &state,
        &ctx,
        STEP_UP_K8S_SECRET_MUTATE,
        &target_binding,
        Some((ACTION_K8S_SECRET_MUTATE, &approval_sha)),
        peeked.used_totp,
    )
    .await?;

    let encoded_data: Map<String, Value> = decoded_entries
        .iter()
        .map(|(k, v)| (k.clone(), Value::String(B64.encode(v.as_slice()))))
        .collect();
    let mut secret_manifest = json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": { "name": name, "namespace": ns },
        "type": req.secret_type.as_str(),
        "data": encoded_data,
    });
    if !req.labels.is_empty()
        && let Some(meta) = secret_manifest
            .get_mut("metadata")
            .and_then(Value::as_object_mut)
    {
        meta.insert("labels".to_owned(), json!(req.labels));
    }
    if req.immutable
        && let Some(root) = secret_manifest.as_object_mut()
    {
        root.insert("immutable".to_owned(), Value::Bool(true));
    }

    let post_bytes = Zeroizing::new(serde_json::to_vec(&secret_manifest).map_err(|_| {
        AppError::new(
            ErrorCode::InternalError,
            "failed to serialize Kubernetes Secret manifest",
        )
    })?);
    let create_path = format!("/api/v1/namespaces/{ns}/secrets");
    let (post_st, post_val) = client
        .request_json(
            Method::POST,
            &create_path,
            Some("application/json"),
            Some(post_bytes.to_vec()),
        )
        .await?;
    if !post_st.is_success() {
        return Err(map_k8s_http_status(post_st, &post_val, "create secret"));
    }

    let created_meta = extract_secret_metadata(&post_val);
    let keys: Vec<String> = if created_meta.key_names.is_empty() {
        decoded_entries.keys().cloned().collect()
    } else {
        created_meta.key_names
    };
    let keys_count = keys.len();

    record_workload_audit(
        &state,
        &ctx,
        used_totp,
        "k8s.secret.created",
        "k8s_secret",
        &target_binding,
        json!({
            "cluster_id": cluster_id,
            "namespace": ns,
            "name": name,
            "secret_type": req.secret_type.as_str(),
            "keys": keys,
            "keys_count": keys_count,
            "immutable": created_meta.immutable || req.immutable,
            "resource_version": created_meta.resource_version,
            "entries_sha256": entries_sha256,
        }),
    )
    .await?;

    let resp = (
        StatusCode::CREATED,
        ok_json(
            &ctx.req_id,
            K8sSecretCreateResponse {
                created: true,
                cluster_id,
                name,
                namespace: ns,
                secret_type: req.secret_type.as_str().to_owned(),
                keys,
                keys_count,
                resource_version: created_meta.resource_version,
                immutable: created_meta.immutable || req.immutable,
            },
        ),
    )
        .into_response();
    Ok(with_no_store_headers(resp))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn secret_input_debug_redacts_value_and_hashes_deterministically() {
        let sentinel = [concat!("sec_", "val_"), "99887766"].concat();
        let inp = SecretEntryInput {
            key: "API_TOKEN".to_owned(),
            encoding: SecretWriteEncoding::Utf8,
            value: Zeroizing::new(sentinel.clone()),
        };
        assert!(!format!("{inp:?}").contains(&sentinel));
        let dec = decode_input_entries(&[inp]).unwrap();
        let h1 = compute_entries_sha256(SecretUpdateMode::Merge, &dec, &BTreeSet::new());
        let h2 = compute_entries_sha256(SecretUpdateMode::Merge, &dec, &BTreeSet::new());
        assert_eq!(h1.len(), 64);
        assert_eq!(h1, h2);
    }

    #[test]
    fn rejects_invalid_secret_keys_and_extracts_metadata_without_values() {
        assert!(validate_secret_key("bad key!").is_err());
        assert!(validate_secret_key("tls.crt").is_ok());

        let secret_val = [concat!("raw_", "secret_"), "xyz123"].concat();
        let obj = json!({
            "type": "Opaque",
            "immutable": true,
            "metadata": { "name": "db-creds", "namespace": "prod", "resourceVersion": "7" },
            "data": { "PASSWORD": B64.encode(secret_val.as_bytes()) }
        });
        let meta = extract_secret_metadata(&obj);
        assert_eq!(meta.key_names, vec!["PASSWORD"]);
        assert_eq!(meta.keys_count, 1);
        assert!(meta.immutable);
        assert!(!meta.managed_by_helm);
        let serialized = serde_json::to_string(&meta).unwrap();
        assert!(!serialized.contains(&secret_val));
        assert!(!serialized.contains(&B64.encode(secret_val.as_bytes())));
    }
}
