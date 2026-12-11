//! Kubernetes ConfigMaps Browser & Safe Editor (`GET/PUT /api/v1/workloads/k8s/clusters/{cluster_id}/namespaces/{ns}/configmaps*`).
//!
//! Strictly operates on Kubernetes `ConfigMap` objects ONLY — NEVER accesses or mutates `Secret` objects.
//! Enforces workspace RBAC (`Viewer+` list, `Operator + Step-Up` update, `Admin + Step-Up + 4-Eyes` in `kube-system`),
//! `MemberRbacScope` cluster/namespace scoping, optimistic concurrency (`resourceVersion`), and hash-chained `audit_events`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use common::{ClusterId, ErrorCode};
use http::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{ACTION_K8S_KUBE_SYSTEM_MUTATE, canonical_payload_sha256};
use crate::auth::{AuthUser, StepUpVerified, WorkspaceContext, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;
use crate::workloads::k8s::{resolve_workspace_k8s_client_pg, validate_k8s_ident};
use crate::workloads::k8s_ops::map_k8s_http_status;
use crate::workloads::rbac_scope::{
    RequestAuditCtx, check_k8s_cluster_scope, consume_governance_gates_on_tx,
    load_member_rbac_scope,
};

pub const MAX_K8S_CONFIGMAP_DATA_BYTES: usize = 1024 * 1024;
pub const STEP_UP_K8S_CONFIGMAP_UPDATE: &str = "k8s.configmap.update";
const DEFAULT_CONFIGMAPS_LIMIT: u16 = 100;
const MAX_CONFIGMAPS_LIMIT: u16 = 200;
const MAX_CONFIGMAP_KEY_LEN: usize = 253;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigMapUpdateMode {
    #[default]
    Replace,
    Merge,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct K8sConfigMapsListQuery {
    #[serde(default)]
    pub limit: Option<u16>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateK8sConfigMapRequest {
    #[serde(default)]
    pub data: BTreeMap<String, String>,
    #[serde(default)]
    pub expected_resource_version: Option<String>,
    #[serde(default)]
    pub mode: ConfigMapUpdateMode,
    #[serde(default)]
    pub remove_keys: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct K8sConfigMapDto {
    pub name: String,
    pub namespace: String,
    pub data: BTreeMap<String, String>,
    pub binary_data_keys: Vec<String>,
    pub keys_count: usize,
    pub resource_version: Option<String>,
    pub immutable: bool,
    pub created_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct K8sConfigMapListResponse {
    pub cluster_id: ClusterId,
    pub namespace: String,
    pub items: Vec<K8sConfigMapDto>,
}

fn validate_configmap_key(raw: &str) -> Result<String, AppError> {
    if raw.is_empty()
        || raw.len() > MAX_CONFIGMAP_KEY_LEN
        || raw == "."
        || raw == ".."
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid ConfigMap key '{raw}': expected [-._a-zA-Z0-9]+ (1..=253 chars)"),
        ));
    }
    Ok(raw.to_owned())
}

fn extract_configmap_dto(item: &Value) -> K8sConfigMapDto {
    let name = item
        .pointer("/metadata/name")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let namespace = item
        .pointer("/metadata/namespace")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let mut data = BTreeMap::new();
    if let Some(obj) = item.get("data").and_then(Value::as_object) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                data.insert(k.clone(), s.to_owned());
            }
        }
    }
    let mut binary_data_keys: Vec<String> = item
        .get("binaryData")
        .and_then(Value::as_object)
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();
    binary_data_keys.sort();
    let keys_count = data.len() + binary_data_keys.len();
    let resource_version = item
        .pointer("/metadata/resourceVersion")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let immutable = item
        .get("immutable")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let created_at = item
        .pointer("/metadata/creationTimestamp")
        .and_then(Value::as_str)
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc));

    K8sConfigMapDto {
        name,
        namespace,
        data,
        binary_data_keys,
        keys_count,
        resource_version,
        immutable,
        created_at,
    }
}

/// `GET /api/v1/workloads/k8s/clusters/{cluster_id}/namespaces/{ns}/configmaps` (`viewer+`).
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, cluster_id = %raw_cluster_id, ns = %raw_ns))]
pub async fn list_k8s_configmaps(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    Path((raw_cluster_id, raw_ns)): Path<(String, String)>,
    Query(query): Query<K8sConfigMapsListQuery>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Viewer)?;
    let cluster_id: ClusterId = raw_cluster_id.parse()?;
    let ns = validate_k8s_ident(&raw_ns, "namespace")?;
    let limit = query
        .limit
        .unwrap_or(DEFAULT_CONFIGMAPS_LIMIT)
        .clamp(1, MAX_CONFIGMAPS_LIMIT);

    let scope = load_member_rbac_scope(&state, ws.workspace_id, &auth).await?;
    scope.check_namespace(&ns)?;
    let resolved_cid =
        check_k8s_cluster_scope(&state, ws.workspace_id, &scope, Some(cluster_id)).await?;
    let client = resolve_workspace_k8s_client_pg(&state, ws.workspace_id, resolved_cid)
        .await?
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::NotFound,
                "Kubernetes cluster not found in workspace",
            )
        })?;

    let path = format!("/api/v1/namespaces/{ns}/configmaps?limit={limit}");
    let (st, body) = client.request_json(Method::GET, &path, None, None).await?;
    if !st.is_success() {
        return Err(map_k8s_http_status(st, &body, "list configmaps"));
    }

    let items: Vec<K8sConfigMapDto> = body
        .get("items")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter(|item| item.get("kind").and_then(Value::as_str) != Some("Secret"))
                .map(extract_configmap_dto)
                .collect()
        })
        .unwrap_or_default();

    Ok(ok_json(
        &req_id,
        K8sConfigMapListResponse {
            cluster_id,
            namespace: ns,
            items,
        },
    ))
}

/// `PUT /api/v1/workloads/k8s/clusters/{cluster_id}/namespaces/{ns}/configmaps/{name}` (`operator + Step-Up`; `admin + 4-Eyes` in `kube-system`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, cluster_id = %raw_cluster_id, ns = %raw_ns, name = %raw_name))]
pub async fn update_k8s_configmap(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((raw_cluster_id, raw_ns, raw_name)): Path<(String, String, String)>,
    payload: Result<Json<UpdateK8sConfigMapRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    let cluster_id: ClusterId = raw_cluster_id.parse()?;
    let ns = validate_k8s_ident(&raw_ns, "namespace")?;
    let name = validate_k8s_ident(&raw_name, "configmap name")?;
    let is_kube_system = ns.eq_ignore_ascii_case("kube-system");
    ctx.ws.require(if is_kube_system {
        WorkspaceRole::Admin
    } else {
        WorkspaceRole::Operator
    })?;

    let req = map_json_rejection(payload)?;
    let mut validated_data = BTreeMap::new();
    for (k, v) in req.data {
        let key = validate_configmap_key(&k)?;
        validated_data.insert(key, v);
    }
    let mut validated_remove = Vec::with_capacity(req.remove_keys.len());
    for k in req.remove_keys {
        validated_remove.push(validate_configmap_key(&k)?);
    }

    let scope = load_member_rbac_scope(&state, ctx.ws.workspace_id, &ctx.auth).await?;
    scope.check_namespace(&ns)?;
    let resolved_cid =
        check_k8s_cluster_scope(&state, ctx.ws.workspace_id, &scope, Some(cluster_id)).await?;
    let client = resolve_workspace_k8s_client_pg(&state, ctx.ws.workspace_id, resolved_cid)
        .await?
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::NotFound,
                "Kubernetes cluster not found in workspace",
            )
        })?
        .with_mutation_timeout();

    let target_binding = format!("{cluster_id}:{ns}:{name}");
    let peeked = StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((STEP_UP_K8S_CONFIGMAP_UPDATE, &target_binding)),
    )
    .await?;

    // Fetch live ConfigMap BEFORE consuming single-use governance tokens.
    let cm_path = format!("/api/v1/namespaces/{ns}/configmaps/{name}");
    let (get_st, mut live_obj) = client
        .request_json(Method::GET, &cm_path, None, None)
        .await?;
    if !get_st.is_success() {
        return Err(map_k8s_http_status(get_st, &live_obj, "read configmap"));
    }
    if live_obj.get("kind").and_then(Value::as_str) == Some("Secret") {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "ConfigMap editor refuses to operate on Kubernetes Secret objects",
        ));
    }
    let live_dto = extract_configmap_dto(&live_obj);
    if live_dto.immutable {
        return Err(AppError::new(
            ErrorCode::Conflict,
            "ConfigMap is immutable and cannot be modified",
        ));
    }
    if let Some(ref expected_rv) = req.expected_resource_version {
        let trimmed_rv = expected_rv.trim();
        if !trimmed_rv.is_empty() && live_dto.resource_version.as_deref() != Some(trimmed_rv) {
            return Err(AppError::new(
                ErrorCode::Conflict,
                "ConfigMap was concurrently modified (resourceVersion mismatch)",
            ));
        }
    }

    let mut next_data = match req.mode {
        ConfigMapUpdateMode::Replace => validated_data,
        ConfigMapUpdateMode::Merge => {
            let mut merged = live_dto.data;
            for rk in &validated_remove {
                merged.remove(rk);
            }
            for (k, v) in validated_data {
                merged.insert(k, v);
            }
            merged
        }
    };
    if req.mode == ConfigMapUpdateMode::Replace {
        for rk in &validated_remove {
            next_data.remove(rk);
        }
    }

    let total_bytes: usize = next_data
        .iter()
        .map(|(k, v)| k.len().saturating_add(v.len()))
        .sum();
    if total_bytes > MAX_K8S_CONFIGMAP_DATA_BYTES {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!(
                "ConfigMap data payload {total_bytes} bytes exceeds maximum {MAX_K8S_CONFIGMAP_DATA_BYTES} bytes"
            ),
        ));
    }

    let key_names: Vec<String> = next_data.keys().cloned().collect();
    let mut sorted_remove_keys = validated_remove.clone();
    sorted_remove_keys.sort();
    sorted_remove_keys.dedup();
    let mut canonical_pairs =
        String::with_capacity(total_bytes.saturating_add(next_data.len() * 16));
    for (k, v) in &next_data {
        canonical_pairs.push_str(&k.len().to_string());
        canonical_pairs.push(':');
        canonical_pairs.push_str(k);
        canonical_pairs.push('=');
        canonical_pairs.push_str(&v.len().to_string());
        canonical_pairs.push(':');
        canonical_pairs.push_str(v);
        canonical_pairs.push('\n');
    }
    let data_sha256 = common::sha256_hex(canonical_pairs.as_bytes());
    let mode_str = match req.mode {
        ConfigMapUpdateMode::Merge => "merge",
        ConfigMapUpdateMode::Replace => "replace",
    };
    let approval_sha = is_kube_system.then(|| {
        canonical_payload_sha256(&json!({
            "action": "update_configmap",
            "cluster_id": cluster_id,
            "namespace": ns,
            "name": name,
            "mode": mode_str,
            "keys": &key_names,
            "remove_keys": &sorted_remove_keys,
            "data_sha256": &data_sha256,
        }))
    });

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let (used_totp, approval_audit) = match consume_governance_gates_on_tx(
        &mut tx,
        &state,
        &ctx,
        STEP_UP_K8S_CONFIGMAP_UPDATE,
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
            tx.rollback().await?;
            return Err(err);
        }
    };
    if let Some(audit) = approval_audit {
        audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await?;
    }
    tx.commit().await?;

    let mut data_map = Map::with_capacity(next_data.len());
    for (k, v) in next_data {
        data_map.insert(k, Value::String(v));
    }
    if let Some(root) = live_obj.as_object_mut() {
        root.insert("apiVersion".to_owned(), Value::String("v1".to_owned()));
        root.insert("kind".to_owned(), Value::String("ConfigMap".to_owned()));
        root.insert("data".to_owned(), Value::Object(data_map));
    }
    let body_bytes = serde_json::to_vec(&live_obj).map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("failed serializing ConfigMap payload: {err}"),
        )
    })?;
    let (put_st, updated_obj) = client
        .request_json(
            Method::PUT,
            &cm_path,
            Some("application/json"),
            Some(body_bytes),
        )
        .await?;
    if !put_st.is_success() {
        return Err(map_k8s_http_status(
            put_st,
            &updated_obj,
            "update configmap",
        ));
    }

    let updated_dto = extract_configmap_dto(&updated_obj);
    let mut tx2 = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    record_audit_event(
        &mut tx2,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up: used_totp,
            action: "k8s.configmap.updated",
            target_type: "k8s_configmap",
            target_id: &target_binding,
            metadata: json!({
                "cluster_id": cluster_id,
                "namespace": ns,
                "name": name,
                "mode": req.mode,
                "keys": key_names,
                "keys_count": updated_dto.keys_count,
                "resource_version": updated_dto.resource_version,
            }),
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    tx2.commit().await?;

    Ok(ok_json(&ctx.req_id, updated_dto))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn configmap_key_validation_rejects_traversal_and_invalid_chars() {
        assert!(validate_configmap_key("app.yaml").is_ok());
        assert!(validate_configmap_key("LOG_LEVEL").is_ok());
        assert!(validate_configmap_key("").is_err());
        assert!(validate_configmap_key("..").is_err());
        assert!(validate_configmap_key("dir/file").is_err());
        assert!(validate_configmap_key("bad key").is_err());
    }
}
