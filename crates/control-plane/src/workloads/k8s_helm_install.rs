//! Pure-Rust Helm v3 Release Install & Upgrade with Dual Rendering (offline `HELM_BIN_PATH` `helm template` + `rendered_manifest`).

use std::fs::{DirBuilder, OpenOptions};
use std::io::Write as _;
use std::path::{Path as FsPath, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::response::IntoResponse;
use chrono::Utc;
use common::{Capability, ClusterId, ErrorCode, InStreamRedactor, sha256_hex};
use http::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::AsyncReadExt as _;
use uuid::Uuid;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{
    ACTION_HELM_INSTALL, ACTION_HELM_UPGRADE, ACTION_K8S_KUBE_SYSTEM_MUTATE,
    canonical_payload_sha256,
};
use crate::auth::{StepUpVerified, WorkspaceRole};
use crate::error::AppError;
use crate::http::ok_json;
use crate::workloads::k8s::{resolve_workspace_k8s_client_pg, validate_k8s_ident};
use crate::workloads::k8s_client::K8sClient;
use crate::workloads::k8s_helm::{
    HelmReleaseCodec, MAX_HELM_MANIFEST_DOCS, check_helm_docs_policy, encode_helm_release_payload,
    fetch_helm_release_secrets, sanitize_helm_manifest, supersede_helm_release_revisions,
};
use crate::workloads::k8s_helm_archive::{
    download_verified_chart_tgz, fetch_and_parse_helm_index, validate_chart_tgz_archive,
};
use crate::workloads::k8s_helm_repos::load_decrypted_helm_repo;
use crate::workloads::k8s_ops::{
    diff_k8s_manifests, map_k8s_http_status, resolve_k8s_manifest_doc, ssa_apply_or_fallback,
};
use crate::workloads::rbac_scope::{
    RequestAuditCtx, consume_governance_gates_in_tx, record_workload_audit,
    resolve_effective_k8s_cluster_id,
};
use crate::workloads::yaml_subset::{
    MAX_YAML_DEPTH, parse_yaml_documents_with_limit, parse_yaml_with_limit,
};

pub const STEP_UP_HELM_INSTALL: &str = "helm.install";
pub const STEP_UP_HELM_UPGRADE: &str = "helm.upgrade";
const HELM_TEMPLATE_TIMEOUT_SECS: u64 = 30;
const MAX_HELM_RENDERED_BYTES: usize = 4 * 1024 * 1024;
const MAX_HELM_STDERR_BYTES: usize = 64 * 1024;
const MAX_HELM_VALUES_BYTES: usize = 256 * 1024;
const MAX_HELM_DESCRIPTION_LEN: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HelmRendererKind {
    HelmBinTemplate,
    RenderedManifest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HelmReleaseOp {
    Install,
    Upgrade,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HelmPersistStatus {
    Deployed,
    Failed,
}

impl HelmPersistStatus {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Deployed => "deployed",
            Self::Failed => "failed",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelmReleaseInstallRequest {
    pub name: String,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub cluster_id: Option<ClusterId>,
    #[serde(default)]
    pub repo_id: Option<Uuid>,
    #[serde(default)]
    pub chart: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub values_yaml: Option<String>,
    #[serde(default)]
    pub rendered_manifest: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelmReleaseUpgradeRequest {
    #[serde(default)]
    pub cluster_id: Option<ClusterId>,
    #[serde(default)]
    pub repo_id: Option<Uuid>,
    #[serde(default)]
    pub chart: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub values_yaml: Option<String>,
    #[serde(default)]
    pub rendered_manifest: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub dry_run: bool,
}

struct HelmMutateInput {
    op: HelmReleaseOp,
    name: String,
    namespace: String,
    cluster_id: Option<ClusterId>,
    repo_id: Option<Uuid>,
    chart: Option<String>,
    version: Option<String>,
    values_yaml: Option<String>,
    rendered_manifest: Option<String>,
    description: Option<String>,
    dry_run: bool,
}

struct RenderedChartOutput {
    raw_manifest: String,
    chart_name: String,
    chart_version: String,
    app_version: Option<String>,
    renderer: HelmRendererKind,
}

struct EphemeralTempDir(PathBuf);

impl Drop for EphemeralTempDir {
    fn drop(&mut self) {
        if let Err(err) = std::fs::remove_dir_all(&self.0)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(dir = %self.0.display(), error = %err, "failed to remove ephemeral Helm render dir");
        }
    }
}

fn write_private_file(path: &FsPath, bytes: &[u8], label: &str) -> Result<(), AppError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut file = opts.open(path).map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("failed creating private Helm {label} file: {err}"),
        )
    })?;
    file.write_all(bytes).map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("failed writing Helm {label} file: {err}"),
        )
    })
}

fn create_private_temp_dir(
    tgz_bytes: &[u8],
    values_yaml: Option<&str>,
) -> Result<(EphemeralTempDir, PathBuf, Option<PathBuf>), AppError> {
    // Validate `.tgz` archive (entry types, path safety, <=32 MiB inflated, <=512 entries) BEFORE touching disk or invoking `helm`!
    let _ = validate_chart_tgz_archive(tgz_bytes)?;

    let dir_path = std::env::temp_dir().join(format!("k8sagents-helm-{}", Uuid::new_v4()));
    #[cfg(unix)]
    let db = {
        use std::os::unix::fs::DirBuilderExt as _;
        let mut b = DirBuilder::new();
        b.mode(0o700);
        b
    };
    #[cfg(not(unix))]
    let db = DirBuilder::new();
    db.create(&dir_path).map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("failed creating atomic ephemeral Helm render directory: {err}"),
        )
    })?;
    let guard = EphemeralTempDir(dir_path.clone());
    let chart_path = dir_path.join("chart.tgz");
    write_private_file(&chart_path, tgz_bytes, "chart archive")?;
    let values_path = match values_yaml {
        Some(v) if !v.trim().is_empty() => {
            let vp = dir_path.join("values.yaml");
            write_private_file(&vp, v.as_bytes(), "values")?;
            Some(vp)
        }
        _ => None,
    };
    Ok((guard, chart_path, values_path))
}

async fn read_bounded_pipe<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    max_bytes: usize,
    drain_after_cap: bool,
) -> Result<(Vec<u8>, bool), AppError> {
    let mut out = Vec::new();
    let mut overflow = false;
    let mut chunk = [0u8; 8192];
    loop {
        let n = reader.read(&mut chunk).await.map_err(|err| {
            AppError::new(
                ErrorCode::InternalError,
                format!("failed reading helm process output: {err}"),
            )
        })?;
        if n == 0 {
            return Ok((out, overflow));
        }
        if overflow {
            continue;
        }
        if out.len().saturating_add(n) > max_bytes {
            let remain = max_bytes.saturating_sub(out.len());
            out.extend_from_slice(&chunk[..remain]);
            overflow = true;
            if !drain_after_cap {
                return Ok((out, true));
            }
            continue;
        }
        out.extend_from_slice(&chunk[..n]);
    }
}

async fn reap_helm_child(child: &mut tokio::process::Child) {
    if let Err(err) = child.start_kill() {
        tracing::warn!(error = %err, "failed killing helm template child process");
    }
    if let Err(err) = child.wait().await {
        tracing::warn!(error = %err, "failed reaping helm template child process");
    }
}

async fn render_chart_via_helm_bin(
    helm_bin: &FsPath,
    release_name: &str,
    namespace: &str,
    tgz_bytes: Vec<u8>,
    values_yaml: Option<String>,
) -> Result<String, AppError> {
    let (guard, chart_path, values_path) = tokio::task::spawn_blocking(move || {
        create_private_temp_dir(&tgz_bytes, values_yaml.as_deref())
    })
    .await
    .map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("ephemeral Helm dir worker panicked: {err}"),
        )
    })??;

    let mut cmd = tokio::process::Command::new(helm_bin);
    cmd.env_clear()
        .current_dir(&guard.0)
        .arg("template")
        .arg("--namespace")
        .arg(namespace);
    if let Some(ref vp) = values_path {
        cmd.arg("--values").arg(vp);
    }
    cmd.arg("--")
        .arg(release_name)
        .arg(&chart_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd.spawn().map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("failed spawning configured HELM_BIN_PATH: {err}"),
        )
    })?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| AppError::new(ErrorCode::InternalError, "helm stdout pipe unavailable"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| AppError::new(ErrorCode::InternalError, "helm stderr pipe unavailable"))?;

    let timeout_dur = Duration::from_secs(HELM_TEMPLATE_TIMEOUT_SECS);
    let timed = tokio::time::timeout(timeout_dur, async {
        let (out_res, err_res, wait_res) = tokio::join!(
            read_bounded_pipe(stdout, MAX_HELM_RENDERED_BYTES, false),
            read_bounded_pipe(stderr, MAX_HELM_STDERR_BYTES, true),
            child.wait()
        );
        Ok::<_, AppError>((out_res?, err_res?, wait_res))
    })
    .await;

    let outcome = match timed {
        Ok(Ok(o)) => o,
        Ok(Err(err)) => {
            reap_helm_child(&mut child).await;
            drop(guard);
            return Err(err);
        }
        Err(_) => {
            reap_helm_child(&mut child).await;
            drop(guard);
            return Err(AppError::new(
                ErrorCode::UpstreamTimeout,
                "offline helm template rendering exceeded 30s timeout",
            ));
        }
    };
    drop(guard);

    let ((stdout_bytes, stdout_overflow), (stderr_bytes, _), wait_res) = outcome;
    let status = wait_res.map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("failed waiting on helm template process: {err}"),
        )
    })?;
    if stdout_overflow {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "rendered Helm manifest exceeds maximum 4 MiB limit",
        ));
    }
    if !status.success() {
        let safe_err = InStreamRedactor::redact_str(&String::from_utf8_lossy(&stderr_bytes));
        let clipped: String = safe_err.trim().chars().take(512).collect();
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("offline helm template failed: {clipped}"),
        ));
    }
    String::from_utf8(stdout_bytes).map_err(|_| {
        AppError::new(
            ErrorCode::InvalidInput,
            "offline helm template produced non-UTF-8 output",
        )
    })
}

async fn resolve_and_render_helm_manifest(
    state: &AppState,
    ctx: &RequestAuditCtx,
    input: &HelmMutateInput,
    safe_ns: &str,
    safe_name: &str,
) -> Result<RenderedChartOutput, AppError> {
    if let Some(raw) = input
        .rendered_manifest
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if raw.len() > MAX_HELM_RENDERED_BYTES {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "rendered_manifest exceeds maximum 4 MiB limit",
            ));
        }
        return Ok(RenderedChartOutput {
            raw_manifest: raw.to_owned(),
            chart_name: input
                .chart
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(safe_name)
                .to_owned(),
            chart_version: input
                .version
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("0.0.0")
                .to_owned(),
            app_version: None,
            renderer: HelmRendererKind::RenderedManifest,
        });
    }

    let Some(ref helm_bin) = state.config.helm_bin_path else {
        return Err(AppError::new(
            ErrorCode::UnprocessableEntity,
            "HELM_RENDERER_UNAVAILABLE: configure HELM_BIN_PATH or supply rendered_manifest",
        ));
    };

    let repo_id = input.repo_id.ok_or_else(|| {
        AppError::new(
            ErrorCode::InvalidInput,
            "repo_id, chart, and version are required when rendered_manifest is omitted",
        )
    })?;
    let chart_name = input
        .chart
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::new(ErrorCode::InvalidInput, "chart name is required"))?
        .to_owned();
    let chart_version = input
        .version
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::new(ErrorCode::InvalidInput, "chart version is required"))?
        .to_owned();

    let repo = load_decrypted_helm_repo(state, ctx.ws.workspace_id, repo_id).await?;
    let index =
        fetch_and_parse_helm_index(state, &repo.url, &repo.auth, repo.ca_cert_pem.as_deref())
            .await?;
    let chart = index
        .charts
        .iter()
        .find(|c| c.name == chart_name)
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::NotFound,
                format!("Helm chart '{chart_name}' not found in repository"),
            )
        })?;
    let entry = chart
        .versions
        .iter()
        .find(|v| v.version == chart_version)
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::NotFound,
                format!("Helm chart '{chart_name}' version '{chart_version}' not found"),
            )
        })?;
    let (tgz_bytes, _) = download_verified_chart_tgz(
        state,
        &repo.url,
        entry,
        &repo.auth,
        repo.ca_cert_pem.as_deref(),
    )
    .await?;

    let rendered = render_chart_via_helm_bin(
        helm_bin,
        safe_name,
        safe_ns,
        tgz_bytes,
        input.values_yaml.clone(),
    )
    .await?;
    Ok(RenderedChartOutput {
        raw_manifest: rendered,
        chart_name,
        chart_version,
        app_version: entry.app_version.clone(),
        renderer: HelmRendererKind::HelmBinTemplate,
    })
}

#[allow(clippy::too_many_arguments)]
async fn persist_helm_release_secret(
    client: &K8sClient,
    safe_ns: &str,
    safe_name: &str,
    version: u32,
    status: HelmPersistStatus,
    first_deployed: &str,
    now_rfc3339: &str,
    description: &str,
    rendered: &RenderedChartOutput,
    config_json: &Value,
) -> Result<(), AppError> {
    let mut chart_meta = json!({
        "name": rendered.chart_name,
        "version": rendered.chart_version,
    });
    if let Some(ref av) = rendered.app_version
        && let Some(m) = chart_meta.as_object_mut()
    {
        m.insert("appVersion".to_owned(), json!(av));
    }
    let rel_json = json!({
        "name": safe_name,
        "info": {
            "first_deployed": first_deployed,
            "last_deployed": now_rfc3339,
            "deleted": "",
            "description": description,
            "status": status.as_str(),
        },
        "chart": { "metadata": chart_meta },
        "config": config_json,
        "manifest": rendered.raw_manifest,
        "version": version,
        "namespace": safe_ns,
    });
    let encoded = encode_helm_release_payload(&rel_json)?;
    let secret_name = format!("sh.helm.release.v1.{safe_name}.v{version}");
    let secret = json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "type": "helm.sh/release.v1",
        "metadata": {
            "name": secret_name,
            "namespace": safe_ns,
            "labels": {
                "owner": "helm",
                "name": safe_name,
                "status": status.as_str(),
                "version": version.to_string(),
            }
        },
        "data": { "release": encoded },
    });
    let body = serde_json::to_vec(&secret)
        .map_err(|_| AppError::new(ErrorCode::InternalError, "failed encoding Helm Secret"))?;
    let (st, val) = client
        .request_json(
            Method::POST,
            &format!("/api/v1/namespaces/{safe_ns}/secrets"),
            Some("application/json"),
            Some(body),
        )
        .await?;
    if !st.is_success() {
        return Err(map_k8s_http_status(st, &val, "persist helm release secret"));
    }
    Ok(())
}

/// `POST /api/v1/workloads/helm/releases/install` (`long_ops_router()`, `admin`, `512 KiB` cap).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn install_helm_release(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    payload: Result<Json<HelmReleaseInstallRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    let req = map_json_rejection(payload)?;
    let input = HelmMutateInput {
        op: HelmReleaseOp::Install,
        name: req.name,
        namespace: req.namespace.unwrap_or_else(|| "default".to_owned()),
        cluster_id: req.cluster_id,
        repo_id: req.repo_id,
        chart: req.chart,
        version: req.version,
        values_yaml: req.values_yaml,
        rendered_manifest: req.rendered_manifest,
        description: req.description,
        dry_run: req.dry_run,
    };
    let (status, body) = execute_helm_install_or_upgrade(&state, &ctx, input).await?;
    Ok((status, ok_json(&ctx.req_id, body)))
}

/// `POST /api/v1/workloads/helm/releases/{namespace}/{name}/upgrade` (`long_ops_router()`, `admin`, `512 KiB` cap).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, ns = %raw_ns, name = %raw_name))]
pub async fn upgrade_helm_release(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((raw_ns, raw_name)): Path<(String, String)>,
    payload: Result<Json<HelmReleaseUpgradeRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    let req = map_json_rejection(payload)?;
    let input = HelmMutateInput {
        op: HelmReleaseOp::Upgrade,
        name: raw_name,
        namespace: raw_ns,
        cluster_id: req.cluster_id,
        repo_id: req.repo_id,
        chart: req.chart,
        version: req.version,
        values_yaml: req.values_yaml,
        rendered_manifest: req.rendered_manifest,
        description: req.description,
        dry_run: req.dry_run,
    };
    let (status, body) = execute_helm_install_or_upgrade(&state, &ctx, input).await?;
    Ok((status, ok_json(&ctx.req_id, body)))
}

async fn execute_helm_install_or_upgrade(
    state: &AppState,
    ctx: &RequestAuditCtx,
    input: HelmMutateInput,
) -> Result<(StatusCode, Value), AppError> {
    ctx.policy
        .require_any_scope(Capability::K8sWrite, WorkspaceRole::Admin)?;
    let safe_ns = validate_k8s_ident(&input.namespace, "namespace")?;
    let safe_name = validate_k8s_ident(&input.name, "release name")?;
    if let Some(ref v) = input.values_yaml
        && v.len() > MAX_HELM_VALUES_BYTES
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "values_yaml exceeds maximum 256 KiB limit",
        ));
    }
    let config_json = match input
        .values_yaml
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(v) => parse_yaml_with_limit(v, MAX_HELM_VALUES_BYTES, MAX_YAML_DEPTH)?,
        None => json!({}),
    };

    let resolved_cid =
        resolve_effective_k8s_cluster_id(state, ctx.ws.workspace_id, input.cluster_id).await?;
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

    let step_up_action = match input.op {
        HelmReleaseOp::Install => STEP_UP_HELM_INSTALL,
        HelmReleaseOp::Upgrade => STEP_UP_HELM_UPGRADE,
    };
    let peeked_totp = if input.dry_run {
        false
    } else {
        StepUpVerified::peek_with_governance(
            state,
            &ctx.headers,
            &ctx.auth,
            ctx.ws,
            Some((step_up_action, &helm_target)),
        )
        .await?
        .used_totp
    };

    let rendered =
        resolve_and_render_helm_manifest(state, ctx, &input, &safe_ns, &safe_name).await?;
    let raw_docs = parse_yaml_documents_with_limit(
        &rendered.raw_manifest,
        MAX_HELM_MANIFEST_DOCS,
        MAX_HELM_RENDERED_BYTES,
        MAX_YAML_DEPTH,
    )?;
    let mut validated_docs = Vec::with_capacity(raw_docs.len());
    for doc in raw_docs {
        let resolved = resolve_k8s_manifest_doc(doc, &safe_ns, true)?;
        if resolved.kind.eq_ignore_ascii_case("Secret")
            && (resolved.name.starts_with("sh.helm.release.v1.")
                || resolved
                    .body
                    .get("type")
                    .and_then(Value::as_str)
                    .is_some_and(|t| t == "helm.sh/release.v1"))
        {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "chart manifests must not define helm.sh/release.v1 release metadata Secrets",
            ));
        }
        validated_docs.push(resolved);
    }
    check_helm_docs_policy(&ctx.policy, resolved_cid, &validated_docs)?;
    let has_privileged = safe_ns.eq_ignore_ascii_case("kube-system")
        || validated_docs.iter().any(|d| d.is_privileged_scope);

    let client = resolve_workspace_k8s_client_pg(state, ctx.ws.workspace_id, resolved_cid)
        .await?
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::NotFound,
                "no Kubernetes cluster configured in workspace",
            )
        })?
        .with_mutation_timeout();

    let existing_revs: Vec<HelmReleaseCodec> =
        fetch_helm_release_secrets(&client, Some(&safe_ns), Some(&safe_name), false).await?;
    let next_version = match input.op {
        HelmReleaseOp::Install => {
            if let Some(latest) = existing_revs.first()
                && !latest.is_uninstalled()
            {
                return Err(AppError::new(
                    ErrorCode::Conflict,
                    format!(
                        "Helm release '{safe_ns}/{safe_name}' is already deployed at revision {}",
                        latest.version
                    ),
                ));
            }
            existing_revs
                .first()
                .map_or(1, |r| r.version.saturating_add(1))
        }
        HelmReleaseOp::Upgrade => {
            let latest = existing_revs.first().ok_or_else(|| {
                AppError::new(
                    ErrorCode::NotFound,
                    format!("Helm release '{safe_ns}/{safe_name}' not found"),
                )
            })?;
            latest.version.saturating_add(1)
        }
    };

    if input.dry_run {
        let diff = diff_k8s_manifests(&client, &validated_docs).await?;
        let (sanitized_manifest, resources) =
            sanitize_helm_manifest(&rendered.raw_manifest, &safe_ns)?;
        return Ok((
            StatusCode::OK,
            json!({
                "dry_run": true,
                "name": safe_name,
                "namespace": safe_ns,
                "next_revision": next_version,
                "chart": rendered.chart_name,
                "chart_version": rendered.chart_version,
                "renderer": rendered.renderer,
                "has_privileged_scope": has_privileged,
                "resources": resources,
                "rendered_manifest": sanitized_manifest,
                "diff": diff,
            }),
        ));
    }

    let manifest_sha256 = sha256_hex(rendered.raw_manifest.as_bytes());
    let values_sha256 = input
        .values_yaml
        .as_deref()
        .map(|v| sha256_hex(v.as_bytes()));
    let action_label = match input.op {
        HelmReleaseOp::Install => "install",
        HelmReleaseOp::Upgrade => "upgrade",
    };
    let four_eyes_action = if has_privileged {
        ACTION_K8S_KUBE_SYSTEM_MUTATE
    } else {
        match input.op {
            HelmReleaseOp::Install => ACTION_HELM_INSTALL,
            HelmReleaseOp::Upgrade => ACTION_HELM_UPGRADE,
        }
    };
    let approval_sha = canonical_payload_sha256(&json!({
        "cluster_id": resolved_cid,
        "namespace": safe_ns,
        "name": safe_name,
        "op": action_label,
        "chart": rendered.chart_name,
        "version": rendered.chart_version,
        "manifest_sha256": manifest_sha256,
        "values_sha256": values_sha256,
    }));

    let used_totp = consume_governance_gates_in_tx(
        state,
        ctx,
        step_up_action,
        &helm_target,
        Some((four_eyes_action, &approval_sha)),
        peeked_totp,
    )
    .await?;

    let now_rfc3339 = Utc::now().to_rfc3339();
    let first_deployed = existing_revs
        .last()
        .and_then(|r| r.first_deployed.clone())
        .unwrap_or_else(|| now_rfc3339.clone());
    let description: String = input
        .description
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(MAX_HELM_DESCRIPTION_LEN).collect())
        .unwrap_or_else(|| match input.op {
            HelmReleaseOp::Install => "Install complete".to_owned(),
            HelmReleaseOp::Upgrade => "Upgrade complete".to_owned(),
        });

    for doc in &validated_docs {
        if let Err(apply_err) = ssa_apply_or_fallback(&client, doc, false).await {
            let fail_desc = format!(
                "Apply failed: {}",
                InStreamRedactor::redact_str(apply_err.message())
            )
            .chars()
            .take(MAX_HELM_DESCRIPTION_LEN)
            .collect::<String>();
            if let Err(sec_err) = persist_helm_release_secret(
                &client,
                &safe_ns,
                &safe_name,
                next_version,
                HelmPersistStatus::Failed,
                &first_deployed,
                &now_rfc3339,
                &fail_desc,
                &rendered,
                &config_json,
            )
            .await
            {
                tracing::warn!(
                    namespace = %safe_ns,
                    release = %safe_name,
                    error = ?sec_err,
                    "failed persisting failed Helm release revision secret"
                );
            }
            return Err(apply_err);
        }
    }

    // Crash-safe ordering: persist new revision vN BEFORE superseding v(N-1).
    persist_helm_release_secret(
        &client,
        &safe_ns,
        &safe_name,
        next_version,
        HelmPersistStatus::Deployed,
        &first_deployed,
        &now_rfc3339,
        &description,
        &rendered,
        &config_json,
    )
    .await?;
    supersede_helm_release_revisions(&client, &safe_ns, &existing_revs).await?;

    let audit_action = match input.op {
        HelmReleaseOp::Install => "helm.release.installed",
        HelmReleaseOp::Upgrade => "helm.release.upgraded",
    };
    record_workload_audit(
        state,
        ctx,
        used_totp,
        audit_action,
        "helm_release",
        &helm_target,
        json!({
            "namespace": safe_ns,
            "name": safe_name,
            "revision": next_version,
            "chart": rendered.chart_name,
            "chart_version": rendered.chart_version,
            "renderer": rendered.renderer,
            "applied_resources": validated_docs.len(),
            "manifest_sha256": manifest_sha256,
            "values_sha256": values_sha256,
        }),
    )
    .await?;

    let http_status = match input.op {
        HelmReleaseOp::Install => StatusCode::CREATED,
        HelmReleaseOp::Upgrade => StatusCode::OK,
    };
    Ok((
        http_status,
        json!({
            "installed": input.op == HelmReleaseOp::Install,
            "upgraded": input.op == HelmReleaseOp::Upgrade,
            "name": safe_name,
            "namespace": safe_ns,
            "revision": next_version,
            "status": HelmPersistStatus::Deployed.as_str(),
            "chart": rendered.chart_name,
            "chart_version": rendered.chart_version,
            "renderer": rendered.renderer,
            "applied_resources": validated_docs.len(),
        }),
    ))
}
