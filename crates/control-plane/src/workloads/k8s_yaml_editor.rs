//! Live Kubernetes YAML Editor, SSA Dry-Run Unified Diff, and CAS Apply (`/api/v1/workloads/k8s/resources/{kind}/{ns}/{name}/{yaml,dry-run-diff,apply}`).

use axum::Json;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use common::{Capability, ClusterId, ErrorCode, sha256_hex};
use http::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{ACTION_K8S_KUBE_SYSTEM_MUTATE, canonical_payload_sha256};
use crate::auth::policy::PolicyEngine;
use crate::auth::{StepUpVerified, WorkspaceRole};
use crate::error::AppError;
use crate::http::ok_json;
use crate::workloads::k8s::{
    mask_k8s_resource_secrets, resolve_workspace_k8s_client_pg, validate_k8s_ident,
};
use crate::workloads::k8s_explorer::{K8sClusterScopeQuery, K8sExplorerKind};
use crate::workloads::k8s_ops::{
    ValidatedMultiManifestDoc, escalate_doc_from_live_k8s_obj, map_k8s_http_status,
    resolve_k8s_manifest_doc, ssa_apply_or_fallback,
};
use crate::workloads::rbac_scope::{
    RequestAuditCtx, consume_governance_gates_in_tx, record_workload_audit,
    resolve_effective_k8s_cluster_id,
};
use crate::workloads::yaml_subset::{json_to_yaml, parse_yaml_or_json};

pub const STEP_UP_K8S_RESOURCE_APPLY: &str = "k8s.resource.apply";
const MAX_RESOURCE_VERSION_LEN: usize = 128;
const DIFF_CONTEXT_LINES: usize = 3;
const MAX_DP_CELLS: usize = 4_000_000;

#[derive(Debug, Clone, Serialize)]
pub struct K8sResourceYamlResponse {
    pub yaml: String,
    pub resource_version: Option<String>,
    pub uid: Option<String>,
    pub masked: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct K8sYamlDryRunDiffRequest {
    pub yaml: String,
    #[serde(default)]
    pub expected_resource_version: Option<String>,
    #[serde(default)]
    pub cluster_id: Option<ClusterId>,
}

#[derive(Debug, Clone, Serialize)]
pub struct K8sYamlDryRunDiffResponse {
    pub before_yaml: String,
    pub after_yaml: String,
    pub unified_diff: String,
    pub changed: bool,
    pub live_resource_version: Option<String>,
    pub stale: bool,
    pub has_privileged_scope: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct K8sYamlApplyRequest {
    pub yaml: String,
    pub expected_resource_version: String,
    #[serde(default)]
    pub cluster_id: Option<ClusterId>,
}

#[derive(Debug, Clone, Serialize)]
pub struct K8sYamlApplyResponse {
    pub applied: bool,
    pub cluster_id: ClusterId,
    pub kind: K8sExplorerKind,
    pub namespace: Option<String>,
    pub name: String,
    pub resource_version: Option<String>,
    pub action: String,
}

fn validate_path_target(
    raw_kind: &str,
    raw_ns: &str,
    raw_name: &str,
    allow_read_only_kinds: bool,
) -> Result<(K8sExplorerKind, Option<String>, String), AppError> {
    let kind = K8sExplorerKind::parse(raw_kind)?;
    if !allow_read_only_kinds {
        if kind == K8sExplorerKind::Secret {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "Kubernetes Secrets cannot be edited via Live YAML; use the dedicated Secret Editor (/api/v1/workloads/k8s/secrets)",
            ));
        }
        if kind == K8sExplorerKind::Event {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "Kubernetes Event resources are read-only and cannot be applied",
            ));
        }
    }
    let name = validate_k8s_ident(raw_name, "name")?;
    let ns_opt = if kind.is_cluster_scoped() {
        if raw_ns.trim() != "_" {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "cluster-scoped Kubernetes resource routes must use '_' as the namespace segment",
            ));
        }
        None
    } else {
        if raw_ns.trim() == "_" {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "namespaced Kubernetes resource routes require a valid namespace",
            ));
        }
        Some(validate_k8s_ident(raw_ns, "namespace")?)
    };
    Ok((kind, ns_opt, name))
}

struct K8sTargetPolicyCheck<'a> {
    cluster_id: ClusterId,
    kind: K8sExplorerKind,
    ns_opt: Option<&'a str>,
    name: &'a str,
    cap: Capability,
    min_role: WorkspaceRole,
    for_mutation: bool,
}

fn enforce_target_policy(
    policy: &PolicyEngine,
    check: K8sTargetPolicyCheck<'_>,
) -> Result<(), AppError> {
    if check.kind.is_cluster_scoped() {
        if !check.for_mutation && check.kind == K8sExplorerKind::Namespace {
            policy.require_cluster(
                check.cap,
                Some(check.cluster_id),
                Some(check.name),
                check.min_role,
            )
        } else {
            policy.require_k8s_cluster_scoped(check.cap, Some(check.cluster_id), check.min_role)
        }
    } else {
        policy.require_cluster(
            check.cap,
            Some(check.cluster_id),
            check.ns_opt,
            check.min_role,
        )
    }
}

/// Strips volatile cluster-managed fields (`managedFields`, `uid`, `resourceVersion`, `generation`, `creationTimestamp`, `last-applied-configuration`, `status`).
pub fn clean_live_k8s_object_for_yaml(obj: &mut Value) {
    if let Some(root) = obj.as_object_mut() {
        root.remove("status");
    }
    if let Some(meta) = obj.get_mut("metadata").and_then(Value::as_object_mut) {
        meta.remove("managedFields");
        meta.remove("uid");
        meta.remove("creationTimestamp");
        meta.remove("generation");
        meta.remove("resourceVersion");
        meta.remove("selfLink");
        if let Some(anns) = meta.get_mut("annotations").and_then(Value::as_object_mut) {
            anns.remove("kubectl.kubernetes.io/last-applied-configuration");
            if anns.is_empty() {
                meta.remove("annotations");
            }
        }
    }
}

fn parse_and_verify_single_target_doc(
    raw_yaml: &str,
    path_kind: K8sExplorerKind,
    path_ns: Option<&str>,
    path_name: &str,
) -> Result<ValidatedMultiManifestDoc, AppError> {
    let mut parsed = parse_yaml_or_json(raw_yaml)?;
    let explicit_ns = parsed
        .pointer("/metadata/namespace")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    if path_kind.is_cluster_scoped() {
        if explicit_ns.is_some() {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "cluster-scoped manifest must not specify metadata.namespace",
            ));
        }
    } else if let (Some(doc_ns), Some(expected_ns)) = (explicit_ns.as_deref(), path_ns)
        && doc_ns != expected_ns
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!(
                "manifest metadata.namespace '{doc_ns}' does not match URL namespace '{expected_ns}'"
            ),
        ));
    }

    // Strip volatile noise before validation/SSA so client-edited YAML stays clean.
    if let Some(root) = parsed.as_object_mut() {
        root.remove("status");
    }
    if let Some(meta) = parsed.get_mut("metadata").and_then(Value::as_object_mut) {
        meta.remove("managedFields");
    }

    let doc = resolve_k8s_manifest_doc(parsed, path_ns.unwrap_or("default"), false)?;
    let doc_kind = K8sExplorerKind::parse(&doc.kind)?;
    if doc_kind != path_kind {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!(
                "manifest kind '{}' does not match URL kind '{}'",
                doc.kind,
                path_kind.as_str()
            ),
        ));
    }
    if doc.name != path_name {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!(
                "manifest metadata.name '{}' does not match URL name '{path_name}'",
                doc.name
            ),
        ));
    }
    if doc.is_cluster_scoped != path_kind.is_cluster_scoped() || doc.namespace.as_deref() != path_ns
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "manifest scope or namespace does not match target URL",
        ));
    }
    Ok(doc)
}

fn validate_expected_rv(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_RESOURCE_VERSION_LEN
        || trimmed.chars().any(char::is_control)
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "expected_resource_version must be 1..=128 printable characters",
        ));
    }
    Ok(trimmed.to_owned())
}

/// `GET /api/v1/workloads/k8s/resources/{kind}/{namespace}/{name}/yaml?cluster_id=` (`viewer+`).
#[tracing::instrument(skip(state, ctx, query_res), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, kind = %raw_kind, ns = %raw_ns, name = %raw_name))]
pub async fn get_k8s_resource_yaml(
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
            format!("invalid resource YAML query: {}", rej.body_text()),
        )
    })?;
    let (kind, ns_opt, name) = validate_path_target(&raw_kind, &raw_ns, &raw_name, true)?;
    let cluster_id =
        resolve_effective_k8s_cluster_id(&state, ctx.ws.workspace_id, query.cluster_id)
            .await?
            .ok_or_else(|| {
                AppError::new(
                    ErrorCode::NotFound,
                    "no Kubernetes cluster configured in workspace",
                )
            })?;
    enforce_target_policy(
        &ctx.policy,
        K8sTargetPolicyCheck {
            cluster_id,
            kind,
            ns_opt: ns_opt.as_deref(),
            name: &name,
            cap: Capability::K8sRead,
            min_role: WorkspaceRole::Viewer,
            for_mutation: false,
        },
    )?;
    let client = resolve_workspace_k8s_client_pg(&state, ctx.ws.workspace_id, Some(cluster_id))
        .await?
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::NotFound,
                "no Kubernetes cluster configured in workspace",
            )
        })?;

    let item_path = kind.item_path(ns_opt.as_deref(), &name)?;
    let (st, mut obj) = client
        .request_json(Method::GET, &item_path, None, None)
        .await?;
    if !st.is_success() {
        return Err(map_k8s_http_status(st, &obj, "get resource yaml"));
    }

    let resource_version = obj
        .pointer("/metadata/resourceVersion")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let uid = obj
        .pointer("/metadata/uid")
        .and_then(Value::as_str)
        .map(str::to_owned);
    clean_live_k8s_object_for_yaml(&mut obj);

    let is_secret = kind == K8sExplorerKind::Secret
        || obj
            .get("kind")
            .and_then(Value::as_str)
            .is_some_and(|k| k.eq_ignore_ascii_case("secret"));
    if is_secret {
        if let Some(root) = obj.as_object_mut() {
            root.insert("kind".to_owned(), Value::String("Secret".to_owned()));
        }
        mask_k8s_resource_secrets(&mut obj);
    }

    let yaml = json_to_yaml(&obj);
    Ok(ok_json(
        &ctx.req_id,
        K8sResourceYamlResponse {
            yaml,
            resource_version,
            uid,
            masked: is_secret,
        },
    ))
}

/// `POST /api/v1/workloads/k8s/resources/{kind}/{namespace}/{name}/dry-run-diff` (`operator+`, `384 KiB`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, kind = %raw_kind, ns = %raw_ns, name = %raw_name))]
pub async fn dry_run_diff_k8s_resource_yaml(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((raw_kind, raw_ns, raw_name)): Path<(String, String, String)>,
    payload: Result<Json<K8sYamlDryRunDiffRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::K8sWrite, WorkspaceRole::Operator)?;
    let req = map_json_rejection(payload)?;
    let (kind, ns_opt, name) = validate_path_target(&raw_kind, &raw_ns, &raw_name, false)?;
    let doc = parse_and_verify_single_target_doc(&req.yaml, kind, ns_opt.as_deref(), &name)?;

    let cluster_id = resolve_effective_k8s_cluster_id(&state, ctx.ws.workspace_id, req.cluster_id)
        .await?
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::NotFound,
                "no Kubernetes cluster configured in workspace",
            )
        })?;
    enforce_target_policy(
        &ctx.policy,
        K8sTargetPolicyCheck {
            cluster_id,
            kind,
            ns_opt: ns_opt.as_deref(),
            name: &name,
            cap: Capability::K8sWrite,
            min_role: WorkspaceRole::Operator,
            for_mutation: true,
        },
    )?;
    let client = resolve_workspace_k8s_client_pg(&state, ctx.ws.workspace_id, Some(cluster_id))
        .await?
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::NotFound,
                "no Kubernetes cluster configured in workspace",
            )
        })?;

    let (get_st, mut live_obj) = client
        .request_json(Method::GET, &doc.resource_path, None, None)
        .await?;
    let (before_yaml, live_resource_version) = if get_st == StatusCode::NOT_FOUND {
        (String::new(), None)
    } else if get_st.is_success() {
        let rv = live_obj
            .pointer("/metadata/resourceVersion")
            .and_then(Value::as_str)
            .map(str::to_owned);
        clean_live_k8s_object_for_yaml(&mut live_obj);
        (json_to_yaml(&live_obj), rv)
    } else {
        return Err(map_k8s_http_status(get_st, &live_obj, "dry-run live get"));
    };

    let (_, mut after_obj) = ssa_apply_or_fallback(&client, &doc, true).await?;
    if after_obj.is_null() {
        after_obj = doc.body.clone();
    }
    clean_live_k8s_object_for_yaml(&mut after_obj);
    let after_yaml = json_to_yaml(&after_obj);

    let changed = before_yaml != after_yaml;
    let label = format!(
        "{}/{}/{}",
        kind.as_str(),
        ns_opt.as_deref().unwrap_or("_"),
        name
    );
    let unified_diff = compute_unified_diff(&before_yaml, &after_yaml, &label);
    let stale = req
        .expected_resource_version
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .zip(live_resource_version.as_deref())
        .is_some_and(|(exp, live)| exp != live);

    Ok(ok_json(
        &ctx.req_id,
        K8sYamlDryRunDiffResponse {
            before_yaml,
            after_yaml,
            unified_diff,
            changed,
            live_resource_version,
            stale,
            has_privileged_scope: doc.is_privileged_scope,
        },
    ))
}

/// `POST /api/v1/workloads/k8s/resources/{kind}/{namespace}/{name}/apply` (`long_ops_router`, `384 KiB`, pre-gate CAS).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, kind = %raw_kind, ns = %raw_ns, name = %raw_name))]
pub async fn apply_k8s_resource_yaml(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((raw_kind, raw_ns, raw_name)): Path<(String, String, String)>,
    payload: Result<Json<K8sYamlApplyRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::K8sWrite, WorkspaceRole::Operator)?;
    let req = map_json_rejection(payload)?;
    let expected_rv = validate_expected_rv(&req.expected_resource_version)?;
    let (kind, ns_opt, name) = validate_path_target(&raw_kind, &raw_ns, &raw_name, false)?;
    let mut doc = parse_and_verify_single_target_doc(&req.yaml, kind, ns_opt.as_deref(), &name)?;

    let apply_min_role = if doc.is_privileged_scope {
        WorkspaceRole::Admin
    } else {
        WorkspaceRole::Operator
    };
    ctx.policy
        .require_any_scope(Capability::K8sWrite, apply_min_role)?;
    if doc.is_privileged_scope {
        ctx.policy.require_workspace_admin()?;
    }

    let cluster_id = resolve_effective_k8s_cluster_id(&state, ctx.ws.workspace_id, req.cluster_id)
        .await?
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::NotFound,
                "no Kubernetes cluster configured in workspace",
            )
        })?;
    enforce_target_policy(
        &ctx.policy,
        K8sTargetPolicyCheck {
            cluster_id,
            kind,
            ns_opt: ns_opt.as_deref(),
            name: &name,
            cap: Capability::K8sWrite,
            min_role: apply_min_role,
            for_mutation: true,
        },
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

    let effective_ns = ns_opt.as_deref().unwrap_or("_");
    let target_binding = format!("{cluster_id}:{}:{effective_ns}:{name}", kind.as_str());
    let yaml_sha256 = sha256_hex(req.yaml.as_bytes());

    let mut used_totp = false;
    if doc.is_privileged_scope {
        let peeked = StepUpVerified::peek_with_governance(
            &state,
            &ctx.headers,
            &ctx.auth,
            ctx.ws,
            Some((STEP_UP_K8S_RESOURCE_APPLY, &target_binding)),
        )
        .await?;
        used_totp = peeked.used_totp;
    }

    // Pre-Gate CAS (`LES-012`): check live resourceVersion BEFORE consuming single-use Step-Up / 4-Eyes!
    let (get_st, live_obj) = client
        .request_json(Method::GET, &doc.resource_path, None, None)
        .await?;
    if get_st == StatusCode::NOT_FOUND {
        return Err(AppError::new(
            ErrorCode::Conflict,
            format!(
                "resource '{}/{name}' no longer exists (stale expected_resource_version '{expected_rv}')",
                kind.as_str()
            ),
        ));
    }
    if !get_st.is_success() {
        return Err(map_k8s_http_status(get_st, &live_obj, "apply cas get"));
    }
    let was_privileged = doc.is_privileged_scope;
    escalate_doc_from_live_k8s_obj(&mut doc, &live_obj)?;
    if doc.is_privileged_scope && !was_privileged {
        enforce_target_policy(
            &ctx.policy,
            K8sTargetPolicyCheck {
                cluster_id,
                kind,
                ns_opt: ns_opt.as_deref(),
                name: &name,
                cap: Capability::K8sWrite,
                min_role: WorkspaceRole::Admin,
                for_mutation: true,
            },
        )?;
        ctx.policy.require_workspace_admin()?;
    }

    let live_rv = live_obj
        .pointer("/metadata/resourceVersion")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if live_rv != expected_rv {
        return Err(AppError::new(
            ErrorCode::Conflict,
            format!(
                "resourceVersion conflict: expected '{expected_rv}', live is '{live_rv}'; reload YAML and retry"
            ),
        ));
    }

    if doc.is_privileged_scope && !was_privileged {
        let peeked = StepUpVerified::peek_with_governance(
            &state,
            &ctx.headers,
            &ctx.auth,
            ctx.ws,
            Some((STEP_UP_K8S_RESOURCE_APPLY, &target_binding)),
        )
        .await?;
        used_totp = peeked.used_totp;
    }

    if doc.is_privileged_scope {
        let approval_sha = canonical_payload_sha256(&json!({
            "action": "apply_yaml",
            "cluster_id": cluster_id,
            "kind": kind.as_str(),
            "namespace": effective_ns,
            "name": name,
            "expected_resource_version": expected_rv,
            "yaml_sha256": yaml_sha256,
        }));
        used_totp = consume_governance_gates_in_tx(
            &state,
            &ctx,
            STEP_UP_K8S_RESOURCE_APPLY,
            &target_binding,
            Some((ACTION_K8S_KUBE_SYSTEM_MUTATE, &approval_sha)),
            used_totp,
        )
        .await?;
    }

    // Inject `metadata.resourceVersion` so etcd performs atomic CAS on the SSA PATCH.
    if let Some(meta) = doc.body.get_mut("metadata").and_then(Value::as_object_mut) {
        meta.insert(
            "resourceVersion".to_owned(),
            Value::String(expected_rv.clone()),
        );
    }

    if ctx.ws.role != WorkspaceRole::Admin {
        doc.disable_unspecified_automount_sa_token();
    }

    let (action, applied_obj) = ssa_apply_or_fallback(&client, &doc, false).await?;
    let new_rv = applied_obj
        .pointer("/metadata/resourceVersion")
        .and_then(Value::as_str)
        .map(str::to_owned);

    record_workload_audit(
        &state,
        &ctx,
        used_totp,
        "k8s.resource.applied",
        "k8s_resource",
        &target_binding,
        json!({
            "cluster_id": cluster_id,
            "kind": kind.as_str(),
            "namespace": ns_opt,
            "name": name,
            "yaml_sha256": yaml_sha256,
            "previous_resource_version": expected_rv,
            "resource_version": new_rv,
            "privileged_scope": doc.is_privileged_scope,
        }),
    )
    .await?;

    Ok(ok_json(
        &ctx.req_id,
        K8sYamlApplyResponse {
            applied: true,
            cluster_id,
            kind,
            namespace: ns_opt,
            name,
            resource_version: new_rv,
            action,
        },
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiffOp<'a> {
    Equal(&'a str),
    Delete(&'a str),
    Insert(&'a str),
}

/// Pure-Rust unified line diff generator with common-prefix/suffix trimming and bounded DP table.
pub fn compute_unified_diff(before: &str, after: &str, label: &str) -> String {
    if before == after {
        return String::new();
    }
    let a: Vec<&str> = before.lines().collect();
    let b: Vec<&str> = after.lines().collect();

    let mut prefix = 0usize;
    while prefix < a.len() && prefix < b.len() && a[prefix] == b[prefix] {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while suffix + prefix < a.len()
        && suffix + prefix < b.len()
        && a[a.len() - 1 - suffix] == b[b.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let mid_a = &a[prefix..a.len() - suffix];
    let mid_b = &b[prefix..b.len() - suffix];

    let mut ops: Vec<DiffOp<'_>> = Vec::with_capacity(a.len() + b.len());
    for line in &a[..prefix] {
        ops.push(DiffOp::Equal(line));
    }
    compute_middle_diff(mid_a, mid_b, &mut ops);
    for line in &a[a.len() - suffix..] {
        ops.push(DiffOp::Equal(line));
    }

    format_unified_hunks(&ops, label)
}

fn compute_middle_diff<'a>(mid_a: &[&'a str], mid_b: &[&'a str], out: &mut Vec<DiffOp<'a>>) {
    let m = mid_a.len();
    let n = mid_b.len();
    if m == 0 {
        for line in mid_b {
            out.push(DiffOp::Insert(line));
        }
        return;
    }
    if n == 0 {
        for line in mid_a {
            out.push(DiffOp::Delete(line));
        }
        return;
    }
    if (m + 1).saturating_mul(n + 1) > MAX_DP_CELLS {
        for line in mid_a {
            out.push(DiffOp::Delete(line));
        }
        for line in mid_b {
            out.push(DiffOp::Insert(line));
        }
        return;
    }

    let stride = n + 1;
    let mut dp = vec![0_u32; (m + 1) * stride];
    for i in (0..m).rev() {
        for j in (0..n).rev() {
            dp[i * stride + j] = if mid_a[i] == mid_b[j] {
                dp[(i + 1) * stride + (j + 1)] + 1
            } else {
                dp[(i + 1) * stride + j].max(dp[i * stride + (j + 1)])
            };
        }
    }

    let (mut i, mut j) = (0usize, 0usize);
    while i < m && j < n {
        if mid_a[i] == mid_b[j] {
            out.push(DiffOp::Equal(mid_a[i]));
            i += 1;
            j += 1;
        } else if dp[(i + 1) * stride + j] >= dp[i * stride + (j + 1)] {
            out.push(DiffOp::Delete(mid_a[i]));
            i += 1;
        } else {
            out.push(DiffOp::Insert(mid_b[j]));
            j += 1;
        }
    }
    while i < m {
        out.push(DiffOp::Delete(mid_a[i]));
        i += 1;
    }
    while j < n {
        out.push(DiffOp::Insert(mid_b[j]));
        j += 1;
    }
}

fn format_unified_hunks(ops: &[DiffOp<'_>], label: &str) -> String {
    let mut changed_ranges: Vec<(usize, usize)> = Vec::new();
    let mut idx = 0usize;
    while idx < ops.len() {
        if !matches!(ops[idx], DiffOp::Equal(_)) {
            let start = idx.saturating_sub(DIFF_CONTEXT_LINES);
            let mut end = idx + 1;
            while end < ops.len() {
                if !matches!(ops[end], DiffOp::Equal(_)) {
                    end += 1;
                } else {
                    let lookahead = (end + 1)..(end + DIFF_CONTEXT_LINES * 2 + 1).min(ops.len());
                    if lookahead
                        .into_iter()
                        .any(|k| !matches!(ops[k], DiffOp::Equal(_)))
                    {
                        end += 1;
                    } else {
                        break;
                    }
                }
            }
            let hunk_end = (end + DIFF_CONTEXT_LINES).min(ops.len());
            if let Some(prev) = changed_ranges.last_mut()
                && start <= prev.1
            {
                prev.1 = prev.1.max(hunk_end);
            } else {
                changed_ranges.push((start, hunk_end));
            }
            idx = hunk_end;
        } else {
            idx += 1;
        }
    }

    if changed_ranges.is_empty() {
        return String::new();
    }

    let mut out = format!("--- a/{label}\n+++ b/{label}\n");
    for (start, end) in changed_ranges {
        let mut old_line = 1usize;
        let mut new_line = 1usize;
        for op in &ops[..start] {
            match op {
                DiffOp::Equal(_) => {
                    old_line += 1;
                    new_line += 1;
                }
                DiffOp::Delete(_) => old_line += 1,
                DiffOp::Insert(_) => new_line += 1,
            }
        }
        let mut old_count = 0usize;
        let mut new_count = 0usize;
        for op in &ops[start..end] {
            match op {
                DiffOp::Equal(_) => {
                    old_count += 1;
                    new_count += 1;
                }
                DiffOp::Delete(_) => old_count += 1,
                DiffOp::Insert(_) => new_count += 1,
            }
        }
        let old_hdr = if old_count == 0 {
            old_line.saturating_sub(1)
        } else {
            old_line
        };
        let new_hdr = if new_count == 0 {
            new_line.saturating_sub(1)
        } else {
            new_line
        };
        out.push_str(&format!(
            "@@ -{old_hdr},{old_count} +{new_hdr},{new_count} @@\n"
        ));
        for op in &ops[start..end] {
            match op {
                DiffOp::Equal(line) => {
                    out.push(' ');
                    out.push_str(line);
                    out.push('\n');
                }
                DiffOp::Delete(line) => {
                    out.push('-');
                    out.push_str(line);
                    out.push('\n');
                }
                DiffOp::Insert(line) => {
                    out.push('+');
                    out.push_str(line);
                    out.push('\n');
                }
            }
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn clean_live_object_strips_managed_fields_and_status() {
        let mut obj = json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": "app-cfg",
                "namespace": "default",
                "uid": "u-1",
                "resourceVersion": "42",
                "generation": 3,
                "creationTimestamp": "2026-12-09T00:00:00Z",
                "managedFields": [{ "manager": "kubectl" }],
                "annotations": {
                    "kubectl.kubernetes.io/last-applied-configuration": "{}",
                    "team": "platform"
                }
            },
            "data": { "k": "v" },
            "status": { "phase": "Active" }
        });
        clean_live_k8s_object_for_yaml(&mut obj);
        assert!(obj.get("status").is_none());
        let meta = obj["metadata"].as_object().unwrap();
        assert!(!meta.contains_key("managedFields"));
        assert!(!meta.contains_key("uid"));
        assert!(!meta.contains_key("resourceVersion"));
        assert!(!meta.contains_key("generation"));
        assert!(!meta.contains_key("creationTimestamp"));
        assert_eq!(meta["annotations"]["team"], "platform");
        assert!(
            meta["annotations"]
                .get("kubectl.kubernetes.io/last-applied-configuration")
                .is_none()
        );
    }

    #[test]
    fn unified_diff_reports_exact_hunks_and_empty_when_unchanged() {
        let before = "apiVersion: v1\nkind: ConfigMap\ndata:\n  a: one\n  b: two\n";
        let after = "apiVersion: v1\nkind: ConfigMap\ndata:\n  a: one\n  b: three\n  c: four\n";
        assert_eq!(compute_unified_diff(before, before, "cm"), "");
        let diff = compute_unified_diff(before, after, "config_map/default/app-cfg");
        assert!(diff.contains("--- a/config_map/default/app-cfg"));
        assert!(diff.contains("+++ b/config_map/default/app-cfg"));
        assert!(diff.contains("-  b: two"));
        assert!(diff.contains("+  b: three"));
        assert!(diff.contains("+  c: four"));
    }

    #[test]
    fn confused_deputy_guard_rejects_mismatched_kind_ns_or_name() {
        let cm_yaml = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: app-cfg\n  namespace: prod\ndata:\n  a: b\n";
        assert!(
            parse_and_verify_single_target_doc(
                cm_yaml,
                K8sExplorerKind::ConfigMap,
                Some("prod"),
                "app-cfg"
            )
            .is_ok()
        );
        assert!(
            parse_and_verify_single_target_doc(
                cm_yaml,
                K8sExplorerKind::ConfigMap,
                Some("staging"),
                "app-cfg"
            )
            .is_err()
        );
        assert!(
            parse_and_verify_single_target_doc(
                cm_yaml,
                K8sExplorerKind::ConfigMap,
                Some("prod"),
                "other-cfg"
            )
            .is_err()
        );
        assert!(
            parse_and_verify_single_target_doc(
                cm_yaml,
                K8sExplorerKind::Deployment,
                Some("prod"),
                "app-cfg"
            )
            .is_err()
        );
    }
}
