//! Pure-Rust Helm v3 Release Inspector & Lifecycle (`/api/v1/workloads/helm/releases*`).
//!
//! Decodes `type: helm.sh/release.v1` Secrets (`outer base64 -> inner base64 -> bounded gzip -> JSON`),
//! enforces strict `.config` secret key redaction + manifest `Secret` masking, and protects
//! `rollback`/`uninstall` behind `Admin` + `MemberRbacScope` + canonical `StepUpVerified` + 4-Eyes.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read as _, Write as _};

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::Utc;
use common::{Capability, ClusterId, ErrorCode, InStreamRedactor, aws_pct_encode};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use http::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{
    ACTION_HELM_ROLLBACK, ACTION_HELM_UNINSTALL, canonical_payload_sha256,
    consume_four_eyes_defer_audit_in_tx_with_governance,
};
use crate::auth::policy::{PolicyEngine, PolicyResource};
use crate::auth::{StepUpVerified, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::ok_json;
use crate::workloads::k8s::{
    is_sensitive_k8s_key, mask_k8s_resource_secrets, resolve_workspace_k8s_client_pg,
    validate_k8s_ident,
};
use crate::workloads::k8s_client::K8sClient;
use crate::workloads::k8s_ops::{
    ValidatedMultiManifestDoc, delete_k8s_manifest_doc_ignore_not_found, map_k8s_http_status,
    resolve_k8s_manifest_doc, ssa_apply_or_fallback,
};
use crate::workloads::rbac_scope::{RequestAuditCtx, resolve_effective_k8s_cluster_id};
use crate::workloads::yaml_subset::{
    MAX_YAML_DEPTH, json_to_yaml as yaml_subset_json_to_yaml, parse_yaml_documents_with_limit,
};

const MAX_HELM_RELEASE_JSON_BYTES: usize = 4 * 1024 * 1024;
const MAX_HELM_RELEASE_B64_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const MAX_HELM_MANIFEST_DOCS: usize = 128;

#[derive(Debug, Clone, Serialize)]
pub struct HelmManifestResourceDto {
    pub kind: String,
    pub api_version: String,
    pub namespace: Option<String>,
    pub name: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct HelmReleaseSummaryDto {
    pub name: String,
    pub namespace: String,
    pub revision: u32,
    pub status: String,
    pub chart: String,
    pub chart_version: String,
    pub app_version: Option<String>,
    pub updated_at: Option<String>,
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HelmRevisionDto {
    pub revision: u32,
    pub status: String,
    pub chart_version: String,
    pub app_version: Option<String>,
    pub updated_at: Option<String>,
    pub description: Option<String>,
}

#[derive(Debug, Clone)]
pub struct HelmReleaseCodec {
    pub secret_name: String,
    pub name: String,
    pub namespace: String,
    pub version: u32,
    pub status: String,
    pub chart_name: String,
    pub chart_version: String,
    pub app_version: Option<String>,
    pub first_deployed: Option<String>,
    pub last_deployed: Option<String>,
    pub description: Option<String>,
    pub notes: Option<String>,
    pub sanitized_config: Value,
    pub sanitized_manifest: String,
    pub resources: Vec<HelmManifestResourceDto>,
    raw_manifest: String,
    raw_release_json: Value,
    raw_secret_obj: Value,
}

#[derive(Debug, Deserialize)]
pub struct HelmListQuery {
    #[serde(default)]
    pub cluster_id: Option<ClusterId>,
    #[serde(default)]
    pub namespace: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct HelmClusterQuery {
    #[serde(default)]
    pub cluster_id: Option<ClusterId>,
}

#[derive(Debug, Deserialize)]
pub struct HelmUninstallQuery {
    #[serde(default)]
    pub cluster_id: Option<ClusterId>,
    #[serde(default)]
    pub keep_history: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelmRevisionTargetRequest {
    #[serde(default)]
    pub cluster_id: Option<ClusterId>,
    #[serde(default)]
    pub revision: Option<u32>,
    #[serde(default)]
    pub target_revision: Option<u32>,
}

/// Encodes a Helm v3 JSON release payload as `outer_b64(inner_b64(gzip(json)))` for K8s Secret `data.release`.
pub fn encode_helm_release_payload(release_json: &Value) -> Result<String, AppError> {
    let raw_bytes = serde_json::to_vec(release_json).map_err(|_| {
        AppError::new(
            ErrorCode::InternalError,
            "failed to serialize Helm release payload",
        )
    })?;
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&raw_bytes).map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("failed to gzip Helm release payload: {err}"),
        )
    })?;
    let compressed = encoder.finish().map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("failed to finalize gzipped Helm release payload: {err}"),
        )
    })?;
    let inner_b64 = B64.encode(compressed);
    Ok(B64.encode(inner_b64.as_bytes()))
}

/// Deterministic, depth-bounded (`<= 16`) pure-Rust JSON-to-YAML serializer for redacted Helm values.
pub fn json_to_yaml(val: &Value) -> String {
    match val {
        Value::Null => String::new(),
        Value::Object(map) if map.is_empty() => String::new(),
        _ => yaml_subset_json_to_yaml(val),
    }
}

fn redact_helm_config_value(val: &mut Value) {
    match val {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if is_sensitive_k8s_key(k) {
                    *v = Value::String("***".to_owned());
                } else {
                    redact_helm_config_value(v);
                }
            }
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                redact_helm_config_value(item);
            }
        }
        Value::String(s) => {
            *s = InStreamRedactor::redact_str(s);
        }
        _ => {}
    }
}

fn collect_helm_resource_summaries(
    doc: &Value,
    default_ns: &str,
    depth: usize,
    out: &mut Vec<HelmManifestResourceDto>,
) {
    if depth > 4 {
        return;
    }
    let kind = doc
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("Unknown")
        .to_owned();
    if kind.eq_ignore_ascii_case("List")
        && let Some(items) = doc.get("items").and_then(Value::as_array)
    {
        for item in items {
            collect_helm_resource_summaries(item, default_ns, depth + 1, out);
        }
        return;
    }
    let api_version = doc
        .get("apiVersion")
        .and_then(Value::as_str)
        .unwrap_or("v1")
        .to_owned();
    let name = doc
        .pointer("/metadata/name")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();
    let ns = doc
        .pointer("/metadata/namespace")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| Some(default_ns.to_owned()));
    out.push(HelmManifestResourceDto {
        kind,
        api_version,
        namespace: ns,
        name,
    });
}

pub(crate) fn sanitize_helm_manifest(
    raw_manifest: &str,
    default_ns: &str,
) -> Result<(String, Vec<HelmManifestResourceDto>), AppError> {
    if raw_manifest.trim().is_empty() {
        return Ok((String::new(), Vec::new()));
    }
    let docs = parse_yaml_documents_with_limit(
        raw_manifest,
        MAX_HELM_MANIFEST_DOCS,
        MAX_HELM_RELEASE_JSON_BYTES,
        MAX_YAML_DEPTH,
    )?;
    let mut rendered_chunks = Vec::with_capacity(docs.len());
    let mut summaries = Vec::with_capacity(docs.len());
    for mut doc in docs {
        mask_k8s_resource_secrets(&mut doc);
        collect_helm_resource_summaries(&doc, default_ns, 0, &mut summaries);
        let serialized = serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".to_owned());
        rendered_chunks.push(serialized);
    }
    Ok((rendered_chunks.join("\n---\n"), summaries))
}

/// Decodes a Kubernetes `helm.sh/release.v1` Secret with bounded `4 MiB` gzip decompression and secret masking.
pub fn decode_helm_release_secret(
    secret: &Value,
    include_manifest: bool,
) -> Result<HelmReleaseCodec, AppError> {
    if secret.get("type").and_then(Value::as_str) != Some("helm.sh/release.v1") {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "Kubernetes Secret is not type helm.sh/release.v1",
        ));
    }
    let secret_name = secret
        .pointer("/metadata/name")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();
    let secret_ns = secret
        .pointer("/metadata/namespace")
        .and_then(Value::as_str)
        .unwrap_or("default")
        .to_owned();

    let outer_b64 = secret
        .pointer("/data/release")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AppError::new(ErrorCode::InvalidInput, "Helm Secret missing data.release")
        })?;
    if outer_b64.len() > MAX_HELM_RELEASE_B64_BYTES {
        return Err(AppError::new(
            ErrorCode::AgentUnreachable,
            "Helm release Secret exceeds maximum encoded size",
        ));
    }

    let outer_bytes = B64.decode(outer_b64).map_err(|_| {
        AppError::new(
            ErrorCode::AgentUnreachable,
            "Helm release Secret has invalid outer base64",
        )
    })?;
    let inner_b64 = std::str::from_utf8(&outer_bytes)
        .map_err(|_| {
            AppError::new(
                ErrorCode::AgentUnreachable,
                "Helm release outer payload is not UTF-8",
            )
        })?
        .trim();
    let gz_bytes = B64.decode(inner_b64).map_err(|_| {
        AppError::new(
            ErrorCode::AgentUnreachable,
            "Helm release payload has invalid inner base64",
        )
    })?;

    let mut decoder =
        GzDecoder::new(Cursor::new(gz_bytes)).take(MAX_HELM_RELEASE_JSON_BYTES as u64 + 1);
    let mut json_bytes = Vec::new();
    decoder.read_to_end(&mut json_bytes).map_err(|err| {
        AppError::new(
            ErrorCode::AgentUnreachable,
            format!("failed to inflate gzipped Helm release: {err}"),
        )
    })?;
    if json_bytes.len() > MAX_HELM_RELEASE_JSON_BYTES {
        return Err(AppError::new(
            ErrorCode::AgentUnreachable,
            "Helm release payload exceeded 4 MiB decompressed limit",
        ));
    }

    let rel: Value = serde_json::from_slice(&json_bytes).map_err(|_| {
        AppError::new(
            ErrorCode::AgentUnreachable,
            "Helm release payload is not valid JSON",
        )
    })?;
    let name = rel
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or(&secret_name)
        .to_owned();
    let namespace = rel
        .get("namespace")
        .and_then(Value::as_str)
        .unwrap_or(&secret_ns)
        .to_owned();
    let version = rel
        .get("version")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(1);
    let status = rel
        .pointer("/info/status")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();
    let chart_name = rel
        .pointer("/chart/metadata/name")
        .and_then(Value::as_str)
        .unwrap_or(&name)
        .to_owned();
    let chart_version = rel
        .pointer("/chart/metadata/version")
        .and_then(Value::as_str)
        .unwrap_or("0.0.0")
        .to_owned();
    let app_version = rel
        .pointer("/chart/metadata/appVersion")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let first_deployed = rel
        .pointer("/info/first_deployed")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let last_deployed = rel
        .pointer("/info/last_deployed")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let description = rel
        .pointer("/info/description")
        .and_then(Value::as_str)
        .map(InStreamRedactor::redact_str);
    let notes = rel
        .pointer("/info/notes")
        .and_then(Value::as_str)
        .map(InStreamRedactor::redact_str);

    let mut sanitized_config = rel.get("config").cloned().unwrap_or_else(|| json!({}));
    redact_helm_config_value(&mut sanitized_config);

    let raw_manifest = rel
        .get("manifest")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let (sanitized_manifest, resources) = if include_manifest {
        sanitize_helm_manifest(&raw_manifest, &namespace)?
    } else {
        (String::new(), Vec::new())
    };

    Ok(HelmReleaseCodec {
        secret_name,
        name,
        namespace,
        version,
        status,
        chart_name,
        chart_version,
        app_version,
        first_deployed,
        last_deployed,
        description,
        notes,
        sanitized_config,
        sanitized_manifest,
        resources,
        raw_manifest,
        raw_release_json: rel,
        raw_secret_obj: secret.clone(),
    })
}

impl HelmReleaseCodec {
    pub(crate) fn is_deployed(&self) -> bool {
        self.status.eq_ignore_ascii_case("deployed")
    }

    pub(crate) fn is_uninstalled(&self) -> bool {
        self.status.eq_ignore_ascii_case("uninstalled")
    }

    fn to_summary(&self) -> HelmReleaseSummaryDto {
        HelmReleaseSummaryDto {
            name: self.name.clone(),
            namespace: self.namespace.clone(),
            revision: self.version,
            status: self.status.clone(),
            chart: self.chart_name.clone(),
            chart_version: self.chart_version.clone(),
            app_version: self.app_version.clone(),
            updated_at: self.last_deployed.clone(),
            description: self.description.clone(),
        }
    }

    fn to_revision_dto(&self) -> HelmRevisionDto {
        HelmRevisionDto {
            revision: self.version,
            status: self.status.clone(),
            chart_version: self.chart_version.clone(),
            app_version: self.app_version.clone(),
            updated_at: self.last_deployed.clone(),
            description: self.description.clone(),
        }
    }
}

fn helm_secret_matches_target(item: &Value, target_name: &str) -> bool {
    if let Some(label_name) = item
        .pointer("/metadata/labels/name")
        .and_then(Value::as_str)
    {
        return label_name == target_name;
    }
    let prefix = format!("sh.helm.release.v1.{target_name}.v");
    item.pointer("/metadata/name")
        .and_then(Value::as_str)
        .and_then(|s| s.strip_prefix(&prefix))
        .is_some_and(|rev| !rev.is_empty() && rev.bytes().all(|b| b.is_ascii_digit()))
}

fn filter_and_decode_helm_secrets(
    items: Vec<Value>,
    filter_release_name: Option<&str>,
    include_manifest: bool,
) -> Result<Vec<HelmReleaseCodec>, AppError> {
    let mut releases = Vec::new();
    for item in items {
        if item.get("type").and_then(Value::as_str) != Some("helm.sh/release.v1") {
            continue;
        }
        if let Some(target_name) = filter_release_name
            && !helm_secret_matches_target(&item, target_name)
        {
            continue;
        }
        let decoded = decode_helm_release_secret(&item, include_manifest)?;
        if let Some(target_name) = filter_release_name
            && decoded.name != target_name
        {
            continue;
        }
        releases.push(decoded);
    }
    releases.sort_by_key(|a| std::cmp::Reverse(a.version));
    Ok(releases)
}

pub(crate) async fn fetch_helm_release_secrets(
    client: &K8sClient,
    namespace: Option<&str>,
    filter_release_name: Option<&str>,
    include_manifest: bool,
) -> Result<Vec<HelmReleaseCodec>, AppError> {
    let selector = match filter_release_name {
        Some(target_name) => format!("owner%3Dhelm%2Cname%3D{}", aws_pct_encode(target_name)),
        None => "owner%3Dhelm".to_owned(),
    };
    let path = match namespace {
        Some(ns) => format!("/api/v1/namespaces/{ns}/secrets?labelSelector={selector}&limit=200"),
        None => format!("/api/v1/secrets?labelSelector={selector}&limit=200"),
    };
    let (st, val) = client.request_json(Method::GET, &path, None, None).await?;
    if !st.is_success() {
        return Err(map_k8s_http_status(st, &val, "list helm release secrets"));
    }
    let items = val
        .get("items")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    filter_and_decode_helm_secrets(items, filter_release_name, include_manifest)
}

/// `GET /api/v1/workloads/helm/releases?cluster_id=...&namespace=...` (`viewer+` + `MemberRbacScope`).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn list_helm_releases(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Query(query): Query<HelmListQuery>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::K8sRead, WorkspaceRole::Viewer)?;
    let safe_ns = match query
        .namespace
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(ns) => Some(validate_k8s_ident(ns, "namespace")?),
        None => None,
    };
    let resolved_cid =
        resolve_effective_k8s_cluster_id(&state, ctx.ws.workspace_id, query.cluster_id).await?;
    ctx.policy.require_cluster(
        Capability::K8sRead,
        resolved_cid,
        safe_ns.as_deref(),
        WorkspaceRole::Viewer,
    )?;
    let Some(client) =
        resolve_workspace_k8s_client_pg(&state, ctx.ws.workspace_id, resolved_cid).await?
    else {
        return Ok(ok_json(&ctx.req_id, json!({ "releases": [] })));
    };

    let decoded = match safe_ns.as_deref() {
        Some(ns) => fetch_helm_release_secrets(&client, Some(ns), None, false).await?,
        None => match ctx
            .policy
            .allowed_namespaces()
            .filter(|_| !ctx.policy.is_custom_policy_only())
        {
            Some(allowed) => {
                let unique: BTreeSet<&str> = allowed.iter().map(String::as_str).collect();
                let mut combined = Vec::new();
                for ns in unique {
                    let valid_ns = validate_k8s_ident(ns, "namespace")?;
                    combined.extend(
                        fetch_helm_release_secrets(&client, Some(&valid_ns), None, false).await?,
                    );
                }
                combined
            }
            None => fetch_helm_release_secrets(&client, None, None, false).await?,
        },
    };
    let mut latest_by_rel: BTreeMap<(String, String), HelmReleaseCodec> = BTreeMap::new();
    for rel in decoded {
        if !ctx.policy.allows(
            Capability::K8sRead,
            PolicyResource::Cluster {
                cluster_id: resolved_cid,
                namespace: Some(&rel.namespace),
            },
            WorkspaceRole::Viewer,
        ) {
            continue;
        }
        let key = (rel.namespace.clone(), rel.name.clone());
        latest_by_rel
            .entry(key)
            .and_modify(|existing| {
                let replace = rel.version > existing.version
                    || (rel.version == existing.version && rel.status == "deployed");
                if replace {
                    *existing = rel.clone();
                }
            })
            .or_insert(rel);
    }

    let summaries: Vec<HelmReleaseSummaryDto> = latest_by_rel
        .values()
        .map(HelmReleaseCodec::to_summary)
        .collect();
    Ok(ok_json(&ctx.req_id, json!({ "releases": summaries })))
}

/// `GET /api/v1/workloads/helm/releases/{namespace}/{name}?cluster_id=...` (`viewer+` + `MemberRbacScope`).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, ns = %raw_ns, name = %raw_name))]
pub async fn inspect_helm_release(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((raw_ns, raw_name)): Path<(String, String)>,
    Query(query): Query<HelmClusterQuery>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::K8sRead, WorkspaceRole::Viewer)?;
    let safe_ns = validate_k8s_ident(&raw_ns, "namespace")?;
    let safe_name = validate_k8s_ident(&raw_name, "release name")?;
    let resolved_cid =
        resolve_effective_k8s_cluster_id(&state, ctx.ws.workspace_id, query.cluster_id).await?;
    ctx.policy.require_cluster(
        Capability::K8sRead,
        resolved_cid,
        Some(&safe_ns),
        WorkspaceRole::Viewer,
    )?;
    let client = resolve_workspace_k8s_client_pg(&state, ctx.ws.workspace_id, resolved_cid)
        .await?
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::NotFound,
                "no Kubernetes cluster configured in workspace",
            )
        })?;

    let revisions =
        fetch_helm_release_secrets(&client, Some(&safe_ns), Some(&safe_name), true).await?;
    let current = revisions.first().ok_or_else(|| {
        AppError::new(
            ErrorCode::NotFound,
            format!("Helm release '{safe_ns}/{safe_name}' not found"),
        )
    })?;
    let history: Vec<HelmRevisionDto> = revisions
        .iter()
        .map(HelmReleaseCodec::to_revision_dto)
        .collect();

    let values_yaml = json_to_yaml(&current.sanitized_config);
    Ok(ok_json(
        &ctx.req_id,
        json!({
            "release": current.to_summary(),
            "notes": current.notes,
            "values": current.sanitized_config,
            "values_yaml": values_yaml,
            "resources": current.resources,
            "manifest": current.sanitized_manifest,
            "history": history,
        }),
    ))
}

/// `POST /api/v1/workloads/helm/releases/{namespace}/{name}/diff` (`operator+` + `MemberRbacScope`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, ns = %raw_ns, name = %raw_name))]
pub async fn diff_helm_release(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((raw_ns, raw_name)): Path<(String, String)>,
    payload: Result<Json<HelmRevisionTargetRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::K8sWrite, WorkspaceRole::Operator)?;
    let req = map_json_rejection(payload)?;
    let target_rev = req
        .revision
        .or(req.target_revision)
        .filter(|&r| r >= 1)
        .ok_or_else(|| {
            AppError::new(ErrorCode::InvalidInput, "target revision >= 1 is required")
        })?;
    let safe_ns = validate_k8s_ident(&raw_ns, "namespace")?;
    let safe_name = validate_k8s_ident(&raw_name, "release name")?;
    let resolved_cid =
        resolve_effective_k8s_cluster_id(&state, ctx.ws.workspace_id, req.cluster_id).await?;
    ctx.policy.require_cluster(
        Capability::K8sWrite,
        resolved_cid,
        Some(&safe_ns),
        WorkspaceRole::Operator,
    )?;
    let client = resolve_workspace_k8s_client_pg(&state, ctx.ws.workspace_id, resolved_cid)
        .await?
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::NotFound,
                "no Kubernetes cluster configured in workspace",
            )
        })?;

    let revisions =
        fetch_helm_release_secrets(&client, Some(&safe_ns), Some(&safe_name), true).await?;
    let current = revisions.first().ok_or_else(|| {
        AppError::new(
            ErrorCode::NotFound,
            format!("Helm release '{safe_ns}/{safe_name}' not found"),
        )
    })?;
    let target = revisions
        .iter()
        .find(|r| r.version == target_rev)
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::NotFound,
                format!("Helm release revision {target_rev} not found"),
            )
        })?;

    let changed = current.sanitized_manifest != target.sanitized_manifest
        || current.sanitized_config != target.sanitized_config;
    Ok(ok_json(
        &ctx.req_id,
        json!({
            "namespace": safe_ns,
            "name": safe_name,
            "current_revision": current.version,
            "target_revision": target.version,
            "changed": changed,
            "current_manifest": current.sanitized_manifest,
            "target_manifest": target.sanitized_manifest,
            "current_values": current.sanitized_config,
            "target_values": target.sanitized_config,
        }),
    ))
}

pub(crate) fn check_helm_docs_policy(
    policy: &PolicyEngine,
    resolved_cid: Option<ClusterId>,
    docs: &[ValidatedMultiManifestDoc],
) -> Result<(), AppError> {
    for doc in docs {
        match doc.namespace.as_deref() {
            Some(ns) => {
                policy.require_cluster(
                    Capability::K8sWrite,
                    resolved_cid,
                    Some(ns),
                    WorkspaceRole::Operator,
                )?;
                if ns.eq_ignore_ascii_case("kube-system") || doc.is_privileged_scope {
                    policy.require_workspace_admin()?;
                }
            }
            None => {
                policy.require_k8s_cluster_scoped(
                    Capability::K8sWrite,
                    resolved_cid,
                    WorkspaceRole::Admin,
                )?;
                policy.require_workspace_admin()?;
            }
        }
    }
    Ok(())
}

fn validate_helm_manifest_docs(
    raw_manifest: &str,
    default_ns: &str,
) -> Result<Vec<ValidatedMultiManifestDoc>, AppError> {
    if raw_manifest.trim().is_empty() {
        return Ok(Vec::new());
    }
    let docs = parse_yaml_documents_with_limit(
        raw_manifest,
        MAX_HELM_MANIFEST_DOCS,
        MAX_HELM_RELEASE_JSON_BYTES,
        MAX_YAML_DEPTH,
    )?;
    let mut validated = Vec::with_capacity(docs.len());
    for doc in docs {
        validated.push(resolve_k8s_manifest_doc(doc, default_ns, true)?);
    }
    Ok(validated)
}

/// `POST /api/v1/workloads/helm/releases/{namespace}/{name}/rollback` (`long_ops_router()`, `admin` + `StepUpVerified` + 4-Eyes).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, ns = %raw_ns, name = %raw_name))]
pub async fn rollback_helm_release(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((raw_ns, raw_name)): Path<(String, String)>,
    payload: Result<Json<HelmRevisionTargetRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::K8sWrite, WorkspaceRole::Admin)?;
    let req = map_json_rejection(payload)?;
    let target_rev = req
        .revision
        .or(req.target_revision)
        .filter(|&r| r >= 1)
        .ok_or_else(|| {
            AppError::new(ErrorCode::InvalidInput, "target_revision >= 1 is required")
        })?;
    let safe_ns = validate_k8s_ident(&raw_ns, "namespace")?;
    let safe_name = validate_k8s_ident(&raw_name, "release name")?;

    let resolved_cid =
        resolve_effective_k8s_cluster_id(&state, ctx.ws.workspace_id, req.cluster_id).await?;
    ctx.policy.require_cluster(
        Capability::K8sWrite,
        resolved_cid,
        Some(&safe_ns),
        WorkspaceRole::Admin,
    )?;
    if safe_ns.eq_ignore_ascii_case("kube-system") {
        ctx.policy.require_workspace_admin()?;
    }
    let cid_for_bind = resolved_cid.unwrap_or_else(|| ClusterId::from_uuid(Uuid::nil()));
    let helm_target = format!("{cid_for_bind}:{safe_ns}:{safe_name}");

    let peeked = StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some(("helm.rollback", &helm_target)),
    )
    .await?;

    let client = resolve_workspace_k8s_client_pg(&state, ctx.ws.workspace_id, resolved_cid)
        .await?
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::NotFound,
                "no Kubernetes cluster configured in workspace",
            )
        })?
        .with_mutation_timeout();

    let revisions =
        fetch_helm_release_secrets(&client, Some(&safe_ns), Some(&safe_name), true).await?;
    let max_rev = revisions.first().map(|r| r.version).ok_or_else(|| {
        AppError::new(
            ErrorCode::NotFound,
            format!("Helm release '{safe_ns}/{safe_name}' not found"),
        )
    })?;
    let target = revisions
        .iter()
        .find(|r| r.version == target_rev)
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::NotFound,
                format!("Helm release revision {target_rev} not found"),
            )
        })?;

    let docs = validate_helm_manifest_docs(&target.raw_manifest, &safe_ns)?;
    check_helm_docs_policy(&ctx.policy, resolved_cid, &docs)?;

    let approval_sha = canonical_payload_sha256(&json!({
        "cluster_id": resolved_cid,
        "namespace": safe_ns,
        "name": safe_name,
        "target_revision": target_rev,
    }));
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
        ACTION_HELM_ROLLBACK,
        &helm_target,
        &approval_sha,
        peeked.used_totp,
    )
    .await
    {
        Ok(a) => a,
        Err(err) => {
            let _ = tx1.rollback().await;
            return Err(err);
        }
    };
    let step_up = match StepUpVerified::consume_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some(("helm.rollback", &helm_target)),
    )
    .await
    {
        Ok(s) => s,
        Err(err) => {
            let _ = tx1.rollback().await;
            return Err(err);
        }
    };
    if let Some(audit) = approval_audit {
        audit
            .record(&mut tx1, state.audit_chain_key.as_bytes())
            .await?;
    }
    tx1.commit().await?;

    // Apply all manifest resources outside any open DB TX.
    for doc in &docs {
        ssa_apply_or_fallback(&client, doc, false).await?;
    }

    let new_rev = max_rev.saturating_add(1);
    let now_rfc3339 = Utc::now().to_rfc3339();
    let mut new_rel = target.raw_release_json.clone();
    if let Some(obj) = new_rel.as_object_mut() {
        obj.insert("version".to_owned(), json!(new_rev));
        let first_dep = target
            .first_deployed
            .clone()
            .unwrap_or_else(|| now_rfc3339.clone());
        let mut info = obj
            .get("info")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        info.insert("status".to_owned(), json!("deployed"));
        info.insert("first_deployed".to_owned(), json!(first_dep));
        info.insert("last_deployed".to_owned(), json!(now_rfc3339));
        info.insert(
            "description".to_owned(),
            json!(format!("Rollback to {target_rev}")),
        );
        obj.insert("info".to_owned(), Value::Object(info));
    }
    let new_encoded = encode_helm_release_payload(&new_rel)?;
    let new_secret_name = format!("sh.helm.release.v1.{safe_name}.v{new_rev}");
    let new_secret = json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "type": "helm.sh/release.v1",
        "metadata": {
            "name": new_secret_name,
            "namespace": safe_ns,
            "labels": {
                "owner": "helm",
                "name": safe_name,
                "status": "deployed",
                "version": new_rev.to_string(),
            }
        },
        "data": { "release": new_encoded },
    });
    let new_secret_body = serde_json::to_vec(&new_secret)
        .map_err(|_| AppError::new(ErrorCode::InternalError, "failed to encode Helm Secret"))?;
    let (cr_st, cr_val) = client
        .request_json(
            Method::POST,
            &format!("/api/v1/namespaces/{safe_ns}/secrets"),
            Some("application/json"),
            Some(new_secret_body),
        )
        .await?;
    if !cr_st.is_success() {
        return Err(map_k8s_http_status(
            cr_st,
            &cr_val,
            "create rolled back helm secret",
        ));
    }

    // Crash-safe ordering: supersede previous revision(s) ONLY AFTER persisting vN.
    supersede_helm_release_revisions(&client, &safe_ns, &revisions).await?;

    let mut tx2 = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    record_audit_event(
        &mut tx2,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up: step_up.used_totp,
            action: "helm.release.rolled_back",
            target_type: "helm_release",
            target_id: &helm_target,
            metadata: json!({
                "namespace": safe_ns,
                "name": safe_name,
                "target_revision": target_rev,
                "new_revision": new_rev,
                "applied_resources": docs.len(),
            }),
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    tx2.commit().await?;

    Ok(ok_json(
        &ctx.req_id,
        json!({
            "rolled_back": true,
            "namespace": safe_ns,
            "name": safe_name,
            "target_revision": target_rev,
            "new_revision": new_rev,
            "applied_resources": docs.len(),
        }),
    ))
}

pub(crate) async fn supersede_helm_release_revisions(
    client: &K8sClient,
    safe_ns: &str,
    revisions: &[HelmReleaseCodec],
) -> Result<(), AppError> {
    for prev in revisions {
        if prev.is_deployed() {
            let mut prev_rel = prev.raw_release_json.clone();
            if let Some(info) = prev_rel.get_mut("info").and_then(Value::as_object_mut) {
                info.insert("status".to_owned(), json!("superseded"));
            }
            let encoded = encode_helm_release_payload(&prev_rel)?;
            let mut sec_obj = prev.raw_secret_obj.clone();
            if let Some(labels) = sec_obj
                .pointer_mut("/metadata/labels")
                .and_then(Value::as_object_mut)
            {
                labels.insert("status".to_owned(), json!("superseded"));
            }
            if let Some(data) = sec_obj.get_mut("data").and_then(Value::as_object_mut) {
                data.insert("release".to_owned(), json!(encoded));
            }
            let body = serde_json::to_vec(&sec_obj).map_err(|_| {
                AppError::new(
                    ErrorCode::InternalError,
                    "failed to encode superseded Secret",
                )
            })?;
            let path = format!("/api/v1/namespaces/{safe_ns}/secrets/{}", prev.secret_name);
            let (st, val) = client
                .request_json(Method::PUT, &path, Some("application/json"), Some(body))
                .await?;
            if !st.is_success() {
                return Err(map_k8s_http_status(st, &val, "supersede helm secret"));
            }
        }
    }
    Ok(())
}

/// `DELETE /api/v1/workloads/helm/releases/{namespace}/{name}?cluster_id=...&keep_history=...` (`long_ops_router()`, `admin` + `StepUpVerified` + 4-Eyes).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, ns = %raw_ns, name = %raw_name))]
pub async fn uninstall_helm_release(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((raw_ns, raw_name)): Path<(String, String)>,
    Query(query): Query<HelmUninstallQuery>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::K8sWrite, WorkspaceRole::Admin)?;
    let safe_ns = validate_k8s_ident(&raw_ns, "namespace")?;
    let safe_name = validate_k8s_ident(&raw_name, "release name")?;
    let keep_history = query.keep_history.unwrap_or(false);

    let resolved_cid =
        resolve_effective_k8s_cluster_id(&state, ctx.ws.workspace_id, query.cluster_id).await?;
    ctx.policy.require_cluster(
        Capability::K8sWrite,
        resolved_cid,
        Some(&safe_ns),
        WorkspaceRole::Admin,
    )?;
    if safe_ns.eq_ignore_ascii_case("kube-system") {
        ctx.policy.require_workspace_admin()?;
    }
    let cid_for_bind = resolved_cid.unwrap_or_else(|| ClusterId::from_uuid(Uuid::nil()));
    let helm_target = format!("{cid_for_bind}:{safe_ns}:{safe_name}");

    let peeked = StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some(("helm.uninstall", &helm_target)),
    )
    .await?;

    let client = resolve_workspace_k8s_client_pg(&state, ctx.ws.workspace_id, resolved_cid)
        .await?
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::NotFound,
                "no Kubernetes cluster configured in workspace",
            )
        })?
        .with_mutation_timeout();

    let revisions =
        fetch_helm_release_secrets(&client, Some(&safe_ns), Some(&safe_name), true).await?;
    let latest = revisions.first().ok_or_else(|| {
        AppError::new(
            ErrorCode::NotFound,
            format!("Helm release '{safe_ns}/{safe_name}' not found"),
        )
    })?;
    let docs = validate_helm_manifest_docs(&latest.raw_manifest, &safe_ns)?;
    check_helm_docs_policy(&ctx.policy, resolved_cid, &docs)?;

    let approval_sha = canonical_payload_sha256(&json!({
        "cluster_id": resolved_cid,
        "namespace": safe_ns,
        "name": safe_name,
        "keep_history": keep_history,
    }));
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
        ACTION_HELM_UNINSTALL,
        &helm_target,
        &approval_sha,
        peeked.used_totp,
    )
    .await
    {
        Ok(a) => a,
        Err(err) => {
            let _ = tx1.rollback().await;
            return Err(err);
        }
    };
    let step_up = match StepUpVerified::consume_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some(("helm.uninstall", &helm_target)),
    )
    .await
    {
        Ok(s) => s,
        Err(err) => {
            let _ = tx1.rollback().await;
            return Err(err);
        }
    };
    if let Some(audit) = approval_audit {
        audit
            .record(&mut tx1, state.audit_chain_key.as_bytes())
            .await?;
    }
    tx1.commit().await?;

    let mut deleted_resources = 0usize;
    for doc in docs.iter().rev() {
        if delete_k8s_manifest_doc_ignore_not_found(&client, doc).await? {
            deleted_resources += 1;
        }
    }

    if keep_history {
        let mut rel = latest.raw_release_json.clone();
        if let Some(info) = rel.get_mut("info").and_then(Value::as_object_mut) {
            info.insert("status".to_owned(), json!("uninstalled"));
            info.insert("deleted".to_owned(), json!(Utc::now().to_rfc3339()));
        }
        let encoded = encode_helm_release_payload(&rel)?;
        let mut sec_obj = latest.raw_secret_obj.clone();
        if let Some(labels) = sec_obj
            .pointer_mut("/metadata/labels")
            .and_then(Value::as_object_mut)
        {
            labels.insert("status".to_owned(), json!("uninstalled"));
        }
        if let Some(data) = sec_obj.get_mut("data").and_then(Value::as_object_mut) {
            data.insert("release".to_owned(), json!(encoded));
        }
        let body = serde_json::to_vec(&sec_obj)
            .map_err(|_| AppError::new(ErrorCode::InternalError, "failed to encode Helm Secret"))?;
        let path = format!(
            "/api/v1/namespaces/{safe_ns}/secrets/{}",
            latest.secret_name
        );
        let (st, val) = client
            .request_json(Method::PUT, &path, Some("application/json"), Some(body))
            .await?;
        if !st.is_success() {
            return Err(map_k8s_http_status(
                st,
                &val,
                "mark helm release uninstalled",
            ));
        }
    } else {
        for rev in &revisions {
            let path = format!("/api/v1/namespaces/{safe_ns}/secrets/{}", rev.secret_name);
            let (st, val) = client
                .request_json(Method::DELETE, &path, None, None)
                .await?;
            if st != StatusCode::NOT_FOUND && !st.is_success() {
                return Err(map_k8s_http_status(st, &val, "delete helm release secret"));
            }
        }
    }

    let mut tx2 = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    record_audit_event(
        &mut tx2,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up: step_up.used_totp,
            action: "helm.release.uninstalled",
            target_type: "helm_release",
            target_id: &helm_target,
            metadata: json!({
                "namespace": safe_ns,
                "name": safe_name,
                "keep_history": keep_history,
                "deleted_resources": deleted_resources,
                "revisions_affected": revisions.len(),
            }),
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    tx2.commit().await?;

    Ok(ok_json(
        &ctx.req_id,
        json!({
            "uninstalled": true,
            "namespace": safe_ns,
            "name": safe_name,
            "keep_history": keep_history,
            "deleted_resources": deleted_resources,
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helm_secret_prefilter_skips_corrupt_unrelated_secrets() -> Result<(), AppError> {
        let valid_rel = json!({
            "name": "target-app",
            "namespace": "apps",
            "version": 1,
            "info": { "status": "deployed" },
            "chart": { "metadata": { "name": "target-app", "version": "1.0.0" } },
            "config": {},
            "manifest": ""
        });
        let items = vec![
            json!({
                "type": "helm.sh/release.v1",
                "metadata": {
                    "name": "sh.helm.release.v1.corrupt-other.v1",
                    "namespace": "apps",
                    "labels": { "owner": "helm", "name": "corrupt-other" }
                },
                "data": { "release": "corrupt-base64!!!" }
            }),
            json!({
                "type": "helm.sh/release.v1",
                "metadata": {
                    "name": "sh.helm.release.v1.unlabeled-other.v1",
                    "namespace": "apps"
                },
                "data": { "release": "corrupt-base64!!!" }
            }),
            json!({
                "type": "helm.sh/release.v1",
                "metadata": {
                    "name": "sh.helm.release.v1.target-app.v1",
                    "namespace": "apps",
                    "labels": { "owner": "helm", "name": "target-app" }
                },
                "data": { "release": encode_helm_release_payload(&valid_rel)? }
            }),
        ];
        let decoded = filter_and_decode_helm_secrets(items, Some("target-app"), false)?;
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].name, "target-app");
        Ok(())
    }

    #[test]
    fn json_to_yaml_handles_scalars_quoting_nested_collections_and_depth_bound() {
        assert_eq!(json_to_yaml(&json!({})), "");
        assert_eq!(json_to_yaml(&Value::Null), "");

        let rendered = json_to_yaml(&json!({
            "replicaCount": 3,
            "image": { "repository": "nginx", "tag": "1.27" },
            "ports": [80, 443],
            "env": [{ "name": "PORT", "value": "8080" }],
            "dbPassword": "***",
            "flagText": "true",
            "colonVal": "a: b",
            "emptyMap": {},
            "emptyList": []
        }));
        let expected = "\
colonVal: \"a: b\"
dbPassword: \"***\"
emptyList: []
emptyMap: {}
env:
  - name: PORT
    value: \"8080\"
flagText: \"true\"
image:
  repository: nginx
  tag: \"1.27\"
ports:
  - 80
  - 443
replicaCount: 3
";
        assert_eq!(rendered, expected);

        // Deeply nested value > 16 levels must terminate safely with compact JSON leaf fallback.
        let mut deep = json!("leaf");
        for i in 0..24 {
            deep = json!({ format!("k{i}"): deep });
        }
        let deep_yaml = json_to_yaml(&deep);
        assert!(deep_yaml.contains("k23:"));
        assert!(deep_yaml.contains("\"leaf\""));
    }
}
