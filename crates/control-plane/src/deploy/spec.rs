//! Domain spec validation, SSRF URL checks, RBAC scope enforcement, and DB row mapping for `deploy_apps`.

#![forbid(unsafe_code)]

use chrono::{DateTime, Utc};
use common::ssrf::validate_https_url_with_allowed_private;
use common::{
    Capability, ClusterId, DEFAULT_DEPLOY_HEALTHCHECK_PATH,
    DEFAULT_DEPLOY_HEALTHCHECK_TIMEOUT_SECS, DeployBuildKind, DeploySlot, DeployVolumeBinding,
    ErrorCode, HealthcheckKind, MAX_DEPLOY_CPU_MILLICORES, MAX_DEPLOY_HEALTHCHECK_TIMEOUT_SECS,
    MAX_DEPLOY_MEMORY_MB, MAX_DEPLOY_VOLUME_BINDINGS, MIN_DEPLOY_CPU_MILLICORES,
    MIN_DEPLOY_HEALTHCHECK_TIMEOUT_SECS, MIN_DEPLOY_MEMORY_MB, NodeId, UserId, WorkspaceId,
    is_valid_docker_name, validate_deploy_slug, validate_git_branch, validate_healthcheck_path,
    validate_nginx_server_name, validate_relative_repo_path, validate_repo_full_name,
};
use rand::RngCore;
use rand::rngs::OsRng;
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Value, json};
use sqlx::{Postgres, Row, Transaction};
use subtle::ConstantTimeEq as _;
use uuid::Uuid;

use crate::AppState;
use crate::approvals::{
    ACTION_DEPLOY_APP_TRIGGER, ApprovalActionStatus, GovernanceApprovalAudit,
    X_APPROVAL_REQUEST_ID_HEADER, canonical_payload_sha256,
    consume_mandatory_four_eyes_defer_audit_in_tx_with_governance, load_workspace_governance_mode,
    solo_admin_bypasses_four_eyes,
};
use crate::auth::policy::{PolicyEngine, PolicyResource};
use crate::auth::{AuthUser, StepUpVerified, WorkspaceRole};
use crate::db::begin_workspace_tx;
use crate::error::AppError;
use crate::workloads::k8s::validate_k8s_dns_label;
use crate::workloads::rbac_scope::RequestAuditCtx;

use super::{DeployAppDto, DeployAppLastStatus, build_kind_as_str, parse_build_kind_db};

pub(crate) const DEPLOY_APP_COLS: &str = "id, workspace_id, name, slug, build_kind, node_id, \
    cluster_id, k8s_namespace, git_provider_id, repo_full_name, repo_url, branch, \
    watch_paths, tag_pattern, git_username, dockerfile_path, compose_path, \
    manifest_path, build_context_dir, target_port, host_port, public_domain, healthcheck_kind, \
    healthcheck_path, healthcheck_timeout_secs, nginx_auto_proxy, active_slot, \
    active_upstream_port, memory_mb, cpu_millicores, docker_network, volume_bindings_json, \
    allow_existing_volumes, allow_bind_mounts, auto_deploy, require_approval, \
    (deploy_token_enc IS NOT NULL) AS has_deploy_token, deploy_token_key_version, \
    webhook_secret_key_version, active_release_id, last_status, last_commit_sha, \
    last_deployed_at, last_webhook_at, created_by, created_at, updated_at";

pub(crate) const MAX_DEPLOY_WATCH_PATHS: usize = 16;
pub(crate) const MAX_DEPLOY_WATCH_PATH_LEN: usize = 128;
pub(crate) const MAX_DEPLOY_TAG_PATTERN_LEN: usize = 128;

pub(crate) const DEFAULT_BRANCH: &str = "main";
pub(crate) const DEFAULT_CONTEXT_DIR: &str = ".";
const DEFAULT_DOCKERFILE_PATH: &str = "Dockerfile";
const DEFAULT_COMPOSE_PATH: &str = "docker-compose.yml";
const MAX_DEPLOY_TOKEN_BYTES: usize = 16_384;

pub(crate) struct RawAppSpec<'a> {
    pub name: &'a str,
    pub slug: &'a str,
    pub build_kind: DeployBuildKind,
    pub node_id: Option<NodeId>,
    pub cluster_id: Option<ClusterId>,
    pub k8s_namespace: Option<&'a str>,
    pub git_provider_id: Option<Uuid>,
    pub repo_full_name: Option<&'a str>,
    pub repo_url: &'a str,
    pub branch: &'a str,
    pub watch_paths: &'a [String],
    pub tag_pattern: Option<&'a str>,
    pub git_username: Option<&'a str>,
    pub dockerfile_path: Option<&'a str>,
    pub compose_path: Option<&'a str>,
    pub manifest_path: Option<&'a str>,
    pub build_context_dir: &'a str,
    pub target_port: Option<u16>,
    pub host_port: Option<u16>,
    pub public_domain: Option<&'a str>,
    pub healthcheck_kind: HealthcheckKind,
    pub healthcheck_path: &'a str,
    pub healthcheck_timeout_secs: u16,
    pub nginx_auto_proxy: bool,
    pub memory_mb: Option<u32>,
    pub cpu_millicores: Option<u32>,
    pub docker_network: Option<&'a str>,
    pub volume_bindings: &'a [DeployVolumeBinding],
    pub allow_existing_volumes: bool,
    pub allow_bind_mounts: bool,
    pub auto_deploy: bool,
    pub require_approval: bool,
}

#[derive(Clone)]
pub(crate) struct NormalizedAppSpec {
    pub name: String,
    pub slug: String,
    pub build_kind: DeployBuildKind,
    pub node_id: Option<NodeId>,
    pub cluster_id: Option<ClusterId>,
    pub k8s_namespace: Option<String>,
    pub git_provider_id: Option<Uuid>,
    pub repo_full_name: Option<String>,
    pub repo_url: String,
    pub branch: String,
    pub watch_paths: Vec<String>,
    pub tag_pattern: Option<String>,
    pub git_username: Option<String>,
    pub dockerfile_path: Option<String>,
    pub compose_path: Option<String>,
    pub manifest_path: Option<String>,
    pub build_context_dir: String,
    pub target_port: Option<u16>,
    pub host_port: Option<u16>,
    pub public_domain: Option<String>,
    pub healthcheck_kind: HealthcheckKind,
    pub healthcheck_path: String,
    pub healthcheck_timeout_secs: u16,
    pub nginx_auto_proxy: bool,
    pub memory_mb: Option<u32>,
    pub cpu_millicores: Option<u32>,
    pub docker_network: Option<String>,
    pub volume_bindings: Vec<DeployVolumeBinding>,
    pub allow_existing_volumes: bool,
    pub allow_bind_mounts: bool,
    pub auto_deploy: bool,
    pub require_approval: bool,
}

impl NormalizedAppSpec {
    pub(crate) fn is_privileged(&self) -> bool {
        self.allow_bind_mounts
            || self.allow_existing_volumes
            || self.nginx_auto_proxy
            || self.host_port.is_some_and(|p| p < 1024)
            || self
                .k8s_namespace
                .as_deref()
                .is_some_and(|ns| ns.eq_ignore_ascii_case("kube-system"))
    }
}

pub(crate) fn bad_in(msg: impl Into<String>) -> AppError {
    AppError::new(ErrorCode::InvalidInput, msg)
}

pub(crate) fn not_found() -> AppError {
    AppError::new(ErrorCode::NotFound, "deploy application not found")
}

pub(crate) fn map_unique_err(err: sqlx::Error) -> AppError {
    if let sqlx::Error::Database(ref db_err) = err
        && db_err.code().as_deref() == Some("23505")
    {
        return AppError::new(
            ErrorCode::Conflict,
            "a deploy application with this name or slug already exists in workspace",
        );
    }
    err.into()
}

pub(crate) fn generate_webhook_secret_hex() -> String {
    let mut raw = [0_u8; 32];
    OsRng.fill_bytes(&mut raw);
    hex::encode(raw)
}

/// Validates a Git repository URL via `common::ssrf` + `ALLOW_PRIVATE_GIT_CIDRS` (fail-closed).
pub fn validate_repo_url(state: &AppState, raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 2048
        || trimmed.starts_with('-')
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(bad_in("invalid repo_url"));
    }
    #[cfg(any(test, feature = "test-support"))]
    let res = if state.config.allow_loopback_git_http_for_tests {
        common::ssrf::validate_url_allowing_http_loopback_for_test(
            trimmed,
            None,
            &state.config.deploy.allow_private_git_cidrs,
        )
    } else {
        validate_https_url_with_allowed_private(
            trimmed,
            None,
            &state.config.deploy.allow_private_git_cidrs,
        )
    };
    #[cfg(not(any(test, feature = "test-support")))]
    let res = validate_https_url_with_allowed_private(
        trimmed,
        None,
        &state.config.deploy.allow_private_git_cidrs,
    );
    res.map_err(|err| bad_in(format!("SSRF guard rejected repo_url: {err}")))?;
    Ok(trimmed.to_owned())
}

pub(crate) fn validate_optional_deploy_token(
    tok: Option<&SecretString>,
) -> Result<Option<&str>, AppError> {
    let Some(secret) = tok else { return Ok(None) };
    let raw = secret.expose_secret();
    if raw.trim().is_empty()
        || raw.len() > MAX_DEPLOY_TOKEN_BYTES
        || raw.chars().any(char::is_control)
    {
        return Err(bad_in(
            "deploy_token must be 1..=16384 non-blank printable characters",
        ));
    }
    Ok(Some(raw))
}

fn validate_watch_paths(raw: &[String]) -> Result<Vec<String>, AppError> {
    if raw.len() > MAX_DEPLOY_WATCH_PATHS {
        return Err(bad_in(format!(
            "watch_paths exceeds maximum of {MAX_DEPLOY_WATCH_PATHS} patterns"
        )));
    }
    let mut out = Vec::with_capacity(raw.len());
    for entry in raw {
        if entry.contains('\0') || entry.chars().any(char::is_control) || entry.contains('\\') {
            return Err(bad_in(
                "watch_paths entries must not contain control characters, NUL, or '\\'",
            ));
        }
        let mut pat = entry.trim();
        while let Some(stripped) = pat.strip_prefix("./") {
            pat = stripped;
        }
        if pat.is_empty()
            || pat.len() > MAX_DEPLOY_WATCH_PATH_LEN
            || pat.starts_with('/')
            || pat.starts_with('~')
            || pat.contains("..")
            || pat.contains("//")
            || pat
                .trim_end_matches('/')
                .split('/')
                .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        {
            return Err(bad_in(format!(
                "invalid watch_paths pattern '{entry}' (must be 1..={MAX_DEPLOY_WATCH_PATH_LEN} relative chars without '..')"
            )));
        }
        let owned = pat.to_owned();
        if !out.contains(&owned) {
            out.push(owned);
        }
    }
    Ok(out)
}

fn validate_tag_pattern(raw: Option<&str>) -> Result<Option<String>, AppError> {
    let Some(pat) = raw else {
        return Ok(None);
    };
    if pat.is_empty()
        || pat.len() > MAX_DEPLOY_TAG_PATTERN_LEN
        || pat.contains('\0')
        || pat.contains("..")
        || pat.contains('\\')
        || pat.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(bad_in(format!(
            "tag_pattern must be 1..={MAX_DEPLOY_TAG_PATTERN_LEN} printable non-whitespace characters without '..'"
        )));
    }
    Ok(Some(pat.to_owned()))
}

fn validate_file_path(raw: &str, field: &str) -> Result<String, AppError> {
    let t = raw.trim();
    validate_relative_repo_path(t).map_err(|err| bad_in(format!("{field}: {err}")))?;
    if t == "." {
        return Err(bad_in(format!("{field} must be a file path, not '.'")));
    }
    Ok(t.to_owned())
}

pub(crate) fn normalize_app_spec(
    state: &AppState,
    raw: &RawAppSpec<'_>,
) -> Result<NormalizedAppSpec, AppError> {
    let name = raw.name.trim();
    if name.is_empty() || name.chars().count() > 128 || name.chars().any(char::is_control) {
        return Err(bad_in("app name must be 1..=128 printable characters"));
    }
    let slug = raw.slug.trim().to_owned();
    validate_deploy_slug(&slug)?;
    let repo_url = validate_repo_url(state, raw.repo_url)?;
    let repo_full_name = match raw.repo_full_name.map(str::trim).filter(|s| !s.is_empty()) {
        None => None,
        Some(full) => Some(validate_repo_full_name(full)?),
    };
    let branch = raw.branch.trim().to_owned();
    validate_git_branch(&branch)?;
    let watch_paths = validate_watch_paths(raw.watch_paths)?;
    let tag_pattern = validate_tag_pattern(raw.tag_pattern)?;
    let git_username = match raw.git_username.map(str::trim).filter(|s| !s.is_empty()) {
        None => None,
        Some(u) if u.len() <= 256 && !u.contains(':') && !u.chars().any(char::is_control) => {
            Some(u.to_owned())
        }
        Some(_) => {
            return Err(bad_in(
                "git_username must be 1..=256 printable characters without ':'",
            ));
        }
    };
    let build_context_dir = raw.build_context_dir.trim().to_owned();
    validate_relative_repo_path(&build_context_dir)?;
    let public_domain = match raw.public_domain.map(str::trim).filter(|s| !s.is_empty()) {
        None => None,
        Some(d) => {
            let lower = d.to_ascii_lowercase();
            validate_nginx_server_name(&lower)
                .map_err(|_| bad_in("invalid public_domain hostname"))?;
            Some(lower)
        }
    };
    let healthcheck_path = raw.healthcheck_path.trim().to_owned();
    let healthcheck_path = if healthcheck_path.is_empty() {
        DEFAULT_DEPLOY_HEALTHCHECK_PATH.to_owned()
    } else {
        validate_healthcheck_path(&healthcheck_path)?;
        healthcheck_path
    };
    if !(MIN_DEPLOY_HEALTHCHECK_TIMEOUT_SECS..=MAX_DEPLOY_HEALTHCHECK_TIMEOUT_SECS)
        .contains(&raw.healthcheck_timeout_secs)
    {
        return Err(bad_in(format!(
            "healthcheck_timeout_secs must be within {MIN_DEPLOY_HEALTHCHECK_TIMEOUT_SECS}..={MAX_DEPLOY_HEALTHCHECK_TIMEOUT_SECS}"
        )));
    }
    if let Some(mem) = raw.memory_mb
        && !(MIN_DEPLOY_MEMORY_MB..=MAX_DEPLOY_MEMORY_MB).contains(&mem)
    {
        return Err(bad_in(format!(
            "memory_mb must be within {MIN_DEPLOY_MEMORY_MB}..={MAX_DEPLOY_MEMORY_MB}"
        )));
    }
    if let Some(cpu) = raw.cpu_millicores
        && !(MIN_DEPLOY_CPU_MILLICORES..=MAX_DEPLOY_CPU_MILLICORES).contains(&cpu)
    {
        return Err(bad_in(format!(
            "cpu_millicores must be within {MIN_DEPLOY_CPU_MILLICORES}..={MAX_DEPLOY_CPU_MILLICORES}"
        )));
    }
    let docker_network = match raw.docker_network.map(str::trim).filter(|s| !s.is_empty()) {
        None => None,
        Some(net) => {
            if net.len() > 128 || net.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return Err(bad_in(format!("invalid docker_network '{net}'")));
            }
            let lower = net.to_ascii_lowercase();
            if lower == "host"
                || lower.starts_with("host:")
                || lower.starts_with("container:")
                || lower.starts_with("ns:")
                || lower.starts_with("service:")
            {
                return Err(bad_in(format!("docker_network '{net}' is forbidden")));
            }
            if !matches!(lower.as_str(), "bridge" | "none") && !is_valid_docker_name(net) {
                return Err(bad_in(format!("invalid docker_network '{net}'")));
            }
            Some(net.to_owned())
        }
    };
    if raw.volume_bindings.len() > MAX_DEPLOY_VOLUME_BINDINGS {
        return Err(bad_in(format!(
            "volume_bindings exceeds maximum {MAX_DEPLOY_VOLUME_BINDINGS}"
        )));
    }
    for binding in raw.volume_bindings {
        binding.validate()?;
        if binding.is_bind_mount() && !raw.allow_bind_mounts {
            return Err(bad_in(
                "volume_bindings bind mount requires explicit allow_bind_mounts=true",
            ));
        }
    }
    if raw.target_port == Some(0) || raw.host_port == Some(0) {
        return Err(bad_in("target_port and host_port must be 1..=65535"));
    }
    if raw.host_port.is_some() && raw.target_port.is_none() {
        return Err(bad_in("host_port requires target_port"));
    }
    if raw.nginx_auto_proxy {
        if public_domain.is_none() {
            return Err(bad_in("nginx_auto_proxy=true requires public_domain"));
        }
        if raw.build_kind == DeployBuildKind::Dockerfile && raw.target_port.is_none() {
            return Err(bad_in(
                "nginx_auto_proxy=true on dockerfile app requires target_port",
            ));
        }
    }

    let (node_id, cluster_id, k8s_namespace, dockerfile_path, compose_path, manifest_path) =
        match raw.build_kind {
            DeployBuildKind::Dockerfile => {
                let nid = raw
                    .node_id
                    .ok_or_else(|| bad_in("dockerfile app requires node_id"))?;
                if raw.cluster_id.is_some()
                    || raw.k8s_namespace.is_some()
                    || raw.compose_path.is_some()
                    || raw.manifest_path.is_some()
                {
                    return Err(bad_in(
                        "dockerfile app forbids cluster_id, k8s_namespace, compose_path, manifest_path",
                    ));
                }
                let df = validate_file_path(
                    raw.dockerfile_path.unwrap_or(DEFAULT_DOCKERFILE_PATH),
                    "dockerfile_path",
                )?;
                (Some(nid), None, None, Some(df), None, None)
            }
            DeployBuildKind::Compose => {
                let nid = raw
                    .node_id
                    .ok_or_else(|| bad_in("compose app requires node_id"))?;
                if raw.cluster_id.is_some()
                    || raw.k8s_namespace.is_some()
                    || raw.dockerfile_path.is_some()
                    || raw.manifest_path.is_some()
                {
                    return Err(bad_in(
                        "compose app forbids cluster_id, k8s_namespace, dockerfile_path, manifest_path",
                    ));
                }
                let cmp = validate_file_path(
                    raw.compose_path.unwrap_or(DEFAULT_COMPOSE_PATH),
                    "compose_path",
                )?;
                (Some(nid), None, None, None, Some(cmp), None)
            }
            DeployBuildKind::K8sManifest => {
                let cid = raw
                    .cluster_id
                    .ok_or_else(|| bad_in("k8s_manifest app requires cluster_id"))?;
                let ns = validate_k8s_dns_label(
                    raw.k8s_namespace
                        .ok_or_else(|| bad_in("k8s_manifest app requires k8s_namespace"))?,
                    "namespace",
                )?;
                let man = validate_file_path(
                    raw.manifest_path
                        .ok_or_else(|| bad_in("k8s_manifest app requires manifest_path"))?,
                    "manifest_path",
                )?;
                if raw.dockerfile_path.is_some()
                    || raw.compose_path.is_some()
                    || raw.target_port.is_some()
                    || raw.host_port.is_some()
                    || raw.allow_bind_mounts
                    || raw.allow_existing_volumes
                    || raw.nginx_auto_proxy
                    || raw.memory_mb.is_some()
                    || raw.cpu_millicores.is_some()
                    || docker_network.is_some()
                    || !raw.volume_bindings.is_empty()
                {
                    return Err(bad_in(
                        "k8s_manifest app forbids dockerfile/compose container runtime options",
                    ));
                }
                (raw.node_id, Some(cid), Some(ns), None, None, Some(man))
            }
        };

    Ok(NormalizedAppSpec {
        name: name.to_owned(),
        slug,
        build_kind: raw.build_kind,
        node_id,
        cluster_id,
        k8s_namespace,
        git_provider_id: raw.git_provider_id,
        repo_full_name,
        repo_url,
        branch,
        watch_paths,
        tag_pattern,
        git_username,
        dockerfile_path,
        compose_path,
        manifest_path,
        build_context_dir,
        target_port: raw.target_port,
        host_port: raw.host_port,
        public_domain,
        healthcheck_kind: raw.healthcheck_kind,
        healthcheck_path,
        healthcheck_timeout_secs: raw.healthcheck_timeout_secs,
        nginx_auto_proxy: raw.nginx_auto_proxy,
        memory_mb: raw.memory_mb,
        cpu_millicores: raw.cpu_millicores,
        docker_network,
        volume_bindings: raw.volume_bindings.to_vec(),
        allow_existing_volumes: raw.allow_existing_volumes,
        allow_bind_mounts: raw.allow_bind_mounts,
        auto_deploy: raw.auto_deploy,
        require_approval: raw.require_approval,
    })
}

pub(crate) fn row_to_app_dto(
    row: &sqlx::postgres::PgRow,
    webhook_secret: Option<String>,
) -> Result<DeployAppDto, AppError> {
    let id: Uuid = row.try_get("id")?;
    let ws = WorkspaceId::from_uuid(row.try_get("workspace_id")?);
    let hc_kind_raw: String = row.try_get("healthcheck_kind")?;
    let healthcheck_kind = hc_kind_raw.parse::<HealthcheckKind>().map_err(|_| {
        AppError::new(
            ErrorCode::InternalError,
            format!("corrupt deploy_apps.healthcheck_kind '{hc_kind_raw}'"),
        )
    })?;
    let hc_timeout_raw: i32 = row.try_get("healthcheck_timeout_secs")?;
    let healthcheck_timeout_secs = u16::try_from(hc_timeout_raw).map_err(|_| {
        AppError::new(
            ErrorCode::InternalError,
            format!("corrupt deploy_apps.healthcheck_timeout_secs '{hc_timeout_raw}'"),
        )
    })?;
    let active_slot = row
        .try_get::<Option<String>, _>("active_slot")?
        .map(|raw| {
            raw.parse::<DeploySlot>().map_err(|_| {
                AppError::new(
                    ErrorCode::InternalError,
                    format!("corrupt deploy_apps.active_slot '{raw}'"),
                )
            })
        })
        .transpose()?;
    let active_upstream_port = row
        .try_get::<Option<i32>, _>("active_upstream_port")?
        .and_then(|p| u16::try_from(p).ok());
    let memory_mb = row
        .try_get::<Option<i32>, _>("memory_mb")?
        .and_then(|m| u32::try_from(m).ok());
    let cpu_millicores = row
        .try_get::<Option<i32>, _>("cpu_millicores")?
        .and_then(|c| u32::try_from(c).ok());
    let volume_bindings_val: Value = row.try_get("volume_bindings_json")?;
    let volume_bindings: Vec<DeployVolumeBinding> = serde_json::from_value(volume_bindings_val)
        .map_err(|err| {
            AppError::new(
                ErrorCode::InternalError,
                format!("corrupt deploy_apps.volume_bindings_json: {err}"),
            )
        })?;
    Ok(DeployAppDto {
        id,
        workspace_id: ws,
        name: row.try_get("name")?,
        slug: row.try_get("slug")?,
        build_kind: parse_build_kind_db(&row.try_get::<String, _>("build_kind")?)?,
        node_id: row
            .try_get::<Option<Uuid>, _>("node_id")?
            .map(NodeId::from_uuid),
        cluster_id: row
            .try_get::<Option<Uuid>, _>("cluster_id")?
            .map(ClusterId::from_uuid),
        k8s_namespace: row.try_get("k8s_namespace")?,
        git_provider_id: row.try_get("git_provider_id")?,
        repo_full_name: row.try_get("repo_full_name")?,
        repo_url: row.try_get("repo_url")?,
        branch: row.try_get("branch")?,
        watch_paths: row.try_get("watch_paths")?,
        tag_pattern: row.try_get("tag_pattern")?,
        git_username: row.try_get("git_username")?,
        dockerfile_path: row.try_get("dockerfile_path")?,
        compose_path: row.try_get("compose_path")?,
        manifest_path: row.try_get("manifest_path")?,
        build_context_dir: row.try_get("build_context_dir")?,
        target_port: row
            .try_get::<Option<i32>, _>("target_port")?
            .and_then(|p| u16::try_from(p).ok()),
        host_port: row
            .try_get::<Option<i32>, _>("host_port")?
            .and_then(|p| u16::try_from(p).ok()),
        public_domain: row.try_get("public_domain")?,
        healthcheck_kind,
        healthcheck_path: row.try_get("healthcheck_path")?,
        healthcheck_timeout_secs,
        nginx_auto_proxy: row.try_get("nginx_auto_proxy")?,
        active_slot,
        active_upstream_port,
        memory_mb,
        cpu_millicores,
        docker_network: row.try_get("docker_network")?,
        volume_bindings,
        allow_existing_volumes: row.try_get("allow_existing_volumes")?,
        allow_bind_mounts: row.try_get("allow_bind_mounts")?,
        auto_deploy: row.try_get("auto_deploy")?,
        require_approval: row.try_get("require_approval")?,
        has_deploy_token: row.try_get("has_deploy_token")?,
        deploy_token_key_version: row.try_get("deploy_token_key_version")?,
        webhook_secret_key_version: row.try_get("webhook_secret_key_version")?,
        webhook_url_path: format!("/api/v1/deploy/webhooks/{ws}/{id}"),
        active_release_id: row.try_get("active_release_id")?,
        last_status: DeployAppLastStatus::parse_db(&row.try_get::<String, _>("last_status")?)?,
        last_commit_sha: row.try_get("last_commit_sha")?,
        last_deployed_at: row.try_get("last_deployed_at")?,
        last_webhook_at: row.try_get("last_webhook_at")?,
        created_by: row
            .try_get::<Option<Uuid>, _>("created_by")?
            .map(UserId::from_uuid),
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
        webhook_secret,
    })
}

pub(crate) async fn verify_targets_exist_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    ws_id: WorkspaceId,
    node_id: Option<NodeId>,
    cluster_id: Option<ClusterId>,
    git_provider_id: Option<Uuid>,
) -> Result<(), AppError> {
    if let Some(nid) = node_id {
        let ok: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM nodes WHERE id = $1 AND workspace_id = $2)",
        )
        .bind(nid.as_uuid())
        .bind(ws_id.as_uuid())
        .fetch_one(&mut **tx)
        .await?;
        if !ok {
            return Err(bad_in("target node_id does not exist in active workspace"));
        }
    }
    if let Some(cid) = cluster_id {
        let ok: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM clusters WHERE id = $1 AND workspace_id = $2 AND kind = 'kubernetes')",
        )
        .bind(cid.as_uuid())
        .bind(ws_id.as_uuid())
        .fetch_one(&mut **tx)
        .await?;
        if !ok {
            return Err(bad_in(
                "target cluster_id does not exist as a Kubernetes cluster in active workspace",
            ));
        }
    }
    if let Some(gid) = git_provider_id {
        let ok: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM git_providers WHERE id = $1 AND workspace_id = $2)",
        )
        .bind(gid)
        .bind(ws_id.as_uuid())
        .fetch_one(&mut **tx)
        .await?;
        if !ok {
            return Err(bad_in(
                "target git_provider_id does not exist in active workspace",
            ));
        }
    }
    Ok(())
}

pub(crate) async fn load_deploy_app_for_member(
    state: &AppState,
    ctx: &RequestAuditCtx,
    app_id: Uuid,
    cap: Capability,
    legacy_min_role: WorkspaceRole,
) -> Result<(DeployAppDto, Option<ClusterId>), AppError> {
    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let sql = format!(
        "SELECT {DEPLOY_APP_COLS}, \
                (SELECT n.cluster_id FROM nodes n WHERE n.id = deploy_apps.node_id AND n.workspace_id = deploy_apps.workspace_id) AS node_cluster_id \
         FROM deploy_apps WHERE id = $1 AND workspace_id = $2"
    );
    let row = sqlx::query(&sql)
        .bind(app_id)
        .bind(ctx.ws.workspace_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?;
    tx.commit().await?;
    let Some(row) = row else {
        if !ctx
            .policy
            .allows(cap, PolicyResource::Workspace, legacy_min_role)
        {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "insufficient permissions for deploy app",
            ));
        }
        return Err(not_found());
    };
    let dto = row_to_app_dto(&row, None)?;
    let node_cluster = row
        .try_get::<Option<Uuid>, _>("node_cluster_id")?
        .map(ClusterId::from_uuid);
    let effective_cluster = dto.cluster_id.or(node_cluster);
    ctx.policy.require_deploy_app(
        cap,
        app_id,
        dto.node_id,
        effective_cluster,
        dto.k8s_namespace.as_deref(),
        legacy_min_role,
    )?;
    Ok((dto, effective_cluster))
}

pub(crate) async fn load_deploy_app_for_update_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    ws_id: WorkspaceId,
    app_id: Uuid,
) -> Result<(DeployAppDto, Option<ClusterId>), AppError> {
    let sql = format!(
        "SELECT {DEPLOY_APP_COLS}, \
                (SELECT n.cluster_id FROM nodes n WHERE n.id = deploy_apps.node_id AND n.workspace_id = deploy_apps.workspace_id) AS node_cluster_id \
         FROM deploy_apps WHERE id = $1 AND workspace_id = $2 FOR UPDATE"
    );
    let row = sqlx::query(&sql)
        .bind(app_id)
        .bind(ws_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await?
        .ok_or_else(not_found)?;
    let dto = row_to_app_dto(&row, None)?;
    let node_cluster = row
        .try_get::<Option<Uuid>, _>("node_cluster_id")?
        .map(ClusterId::from_uuid);
    let effective_cluster = dto.cluster_id.or(node_cluster);
    Ok((dto, effective_cluster))
}

/// Verifies live `users.is_active` and `PolicyEngine` `deploy:trigger` permission inside an active write TX.
pub(crate) async fn verify_active_deploy_creator_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    ws_id: WorkspaceId,
    app: &DeployAppDto,
    effective_cluster: Option<ClusterId>,
) -> Result<(AuthUser, PolicyEngine), AppError> {
    let Some(uid) = app.created_by else {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "deploy app has no active creator for webhook execution",
        ));
    };
    let row = sqlx::query("SELECT is_active, is_superadmin FROM users WHERE id = $1")
        .bind(uid.as_uuid())
        .fetch_optional(&mut **tx)
        .await?;
    let Some(row) = row else {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "deploy app creator is no longer an active workspace member",
        ));
    };
    let is_active: bool = row.try_get("is_active")?;
    let is_superadmin: bool = row.try_get("is_superadmin")?;
    if !is_active {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "deploy app creator is inactive",
        ));
    }
    let Some(policy) = PolicyEngine::load_in_tx(tx, ws_id, uid, is_superadmin, None).await? else {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "deploy app creator is no longer an active workspace member",
        ));
    };
    let min_role = if app.is_privileged_config() {
        WorkspaceRole::Admin
    } else {
        WorkspaceRole::Operator
    };
    if !policy.allows(
        Capability::DeployTrigger,
        PolicyResource::DeployApp {
            app_id: app.id,
            node_id: app.node_id,
            cluster_id: effective_cluster,
            namespace: app.k8s_namespace.as_deref(),
        },
        min_role,
    ) || (app.is_privileged_config() && !policy.is_workspace_admin())
    {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "deploy app creator lacks active permission for webhook auto-deploy",
        ));
    }
    Ok((
        AuthUser {
            user_id: uid,
            is_superadmin,
            session_id: None,
            token_session_id: None,
        },
        policy,
    ))
}

/// Mandatory governance gate: consumes Step-Up first (atomically inside `tx`) and passes the
/// authoritative `step_up.used_totp` into 4-Eyes so `approval.consumed` always records accurate `step_up`.
pub(crate) async fn consume_deploy_mandatory_gov_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    state: &AppState,
    ctx: &RequestAuditCtx,
    action: &str,
    target_binding: &str,
    payload_sha: &[u8; 32],
) -> Result<(bool, GovernanceApprovalAudit), AppError> {
    let step_up = StepUpVerified::consume_with_governance_in_tx(
        tx,
        state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((action, target_binding)),
    )
    .await?;
    let audit = consume_mandatory_four_eyes_defer_audit_in_tx_with_governance(
        tx,
        ctx.ws.workspace_id,
        ctx.auth.user_id,
        ctx.ws.role,
        ctx.auth.session_id.is_some(),
        ctx.req_id.as_uuid(),
        ctx.ip_addr,
        &ctx.headers,
        action,
        target_binding,
        payload_sha,
        step_up.used_totp,
    )
    .await?;
    Ok((step_up.used_totp, audit))
}

/// Non-destructive pre-flight verification of mandatory Step-Up & 4-Eyes governance for gated
/// (`require_approval || is_privileged_config`) deploy targets BEFORE a multi-app replay spawns
/// any sibling app deploy. Mirrors `consume_deploy_mandatory_gov_in_tx` fail-closed rules.
pub(crate) async fn peek_deploy_trigger_mandatory_gov(
    state: &AppState,
    ctx: &RequestAuditCtx,
    gated_apps: &[&DeployAppDto],
    branch: &str,
    commit_sha: Option<&str>,
) -> Result<(), AppError> {
    let Some(first_app) = gated_apps.first() else {
        return Ok(());
    };
    let ws_id = ctx.ws.workspace_id;
    let gov_mode = load_workspace_governance_mode(&state.pool, ws_id).await?;
    let has_approval_hdr = ctx.headers.contains_key(&X_APPROVAL_REQUEST_ID_HEADER);
    let solo_bypass =
        solo_admin_bypasses_four_eyes(gov_mode, ctx.ws.role, ctx.auth.session_id.is_some())
            && !has_approval_hdr;

    let first_target = first_app.id.to_string();
    let step_up = StepUpVerified::peek_with_governance(
        state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_DEPLOY_APP_TRIGGER, first_target.as_str())),
    )
    .await?;

    if gated_apps.len() > 1 && (step_up.used_totp || !solo_bypass) {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "webhook replay matched multiple approval-gated or privileged deploy apps; trigger each gated app individually with dedicated approval",
        ));
    }
    if solo_bypass {
        return Ok(());
    }

    let raw_id = ctx
        .headers
        .get(&X_APPROVAL_REQUEST_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::Forbidden,
                "action requires 4-eyes approval; missing X-Approval-Request-Id header",
            )
        })?;
    let approval_id = Uuid::parse_str(raw_id).map_err(|_| {
        AppError::new(
            ErrorCode::InvalidInput,
            "X-Approval-Request-Id must be a valid UUID",
        )
    })?;

    let expected_sha = deploy_trigger_payload_sha(first_app, branch, commit_sha, &[]);
    let mut tx = begin_workspace_tx(&state.pool, ws_id).await?;
    let row = sqlx::query(
        "SELECT action_kind, target_id, payload_sha256, requested_by, approved_by, status, expires_at \
         FROM change_requests WHERE id = $1 AND workspace_id = $2",
    )
    .bind(approval_id)
    .bind(ws_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;

    let Some(row) = row else {
        return Err(AppError::new(
            ErrorCode::NotFound,
            "approval request not found in workspace",
        ));
    };
    let action_kind: String = row.try_get("action_kind")?;
    let target_id: String = row.try_get("target_id")?;
    let payload_sha256: Vec<u8> = row.try_get("payload_sha256")?;
    let requested_by: Uuid = row.try_get("requested_by")?;
    let approved_by: Option<Uuid> = row.try_get("approved_by")?;
    let status: ApprovalActionStatus = row.try_get::<String, _>("status")?.parse()?;
    let expires_at: DateTime<Utc> = row.try_get("expires_at")?;

    if action_kind != ACTION_DEPLOY_APP_TRIGGER || target_id != first_target {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "approval request does not match requested action or target",
        ));
    }
    if !bool::from(payload_sha256.as_slice().ct_eq(&expected_sha)) {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "approval request payload_sha256 does not match execution payload",
        ));
    }
    match status {
        ApprovalActionStatus::Consumed => {
            return Err(AppError::new(
                ErrorCode::Conflict,
                "approval request has already been consumed",
            ));
        }
        ApprovalActionStatus::Pending => {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "approval request is still pending admin approval",
            ));
        }
        ApprovalActionStatus::Rejected | ApprovalActionStatus::Expired => {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                format!("approval request is {}", status.as_str()),
            ));
        }
        ApprovalActionStatus::Approved => {}
    }
    if expires_at <= Utc::now() {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "approval request has expired",
        ));
    }
    let Some(approver) = approved_by else {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "approval request is missing approver",
        ));
    };
    if approver == requested_by {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "4-eyes approval cannot be self-approved",
        ));
    }
    Ok(())
}

/// Update-only clear flags bound into 4-Eyes approval payloads when explicitly set to `true`.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct DeployAppUpdateClearFlags {
    pub clear_memory_mb: bool,
    pub clear_cpu_millicores: bool,
    pub clear_docker_network: bool,
    pub clear_git_provider: bool,
    pub clear_tag_pattern: bool,
}

fn insert_stage6_spec_approval_fields(
    obj: &mut serde_json::Map<String, Value>,
    spec: &NormalizedAppSpec,
) {
    if spec.allow_existing_volumes {
        obj.insert("allow_existing_volumes".to_owned(), json!(true));
    }
    if spec.nginx_auto_proxy {
        obj.insert("nginx_auto_proxy".to_owned(), json!(true));
    }
    if let Some(ref domain) = spec.public_domain {
        obj.insert("public_domain".to_owned(), json!(domain));
    }
    if !spec.volume_bindings.is_empty() {
        obj.insert("volume_bindings".to_owned(), json!(&spec.volume_bindings));
    }
    if let Some(ref net) = spec.docker_network {
        obj.insert("docker_network".to_owned(), json!(net));
    }
    if let Some(mem) = spec.memory_mb {
        obj.insert("memory_mb".to_owned(), json!(mem));
    }
    if let Some(cpu) = spec.cpu_millicores {
        obj.insert("cpu_millicores".to_owned(), json!(cpu));
    }
    if spec.healthcheck_kind != HealthcheckKind::Tcp {
        obj.insert("healthcheck_kind".to_owned(), json!(spec.healthcheck_kind));
    }
    if spec.healthcheck_path != DEFAULT_DEPLOY_HEALTHCHECK_PATH {
        obj.insert("healthcheck_path".to_owned(), json!(&spec.healthcheck_path));
    }
    if spec.healthcheck_timeout_secs != DEFAULT_DEPLOY_HEALTHCHECK_TIMEOUT_SECS {
        obj.insert(
            "healthcheck_timeout_secs".to_owned(),
            json!(spec.healthcheck_timeout_secs),
        );
    }
    if let Some(gid) = spec.git_provider_id {
        obj.insert("git_provider_id".to_owned(), json!(gid));
    }
    if let Some(ref rfn) = spec.repo_full_name {
        obj.insert("repo_full_name".to_owned(), json!(rfn));
    }
    if !spec.watch_paths.is_empty() {
        obj.insert("watch_paths".to_owned(), json!(&spec.watch_paths));
    }
    if let Some(ref tp) = spec.tag_pattern {
        obj.insert("tag_pattern".to_owned(), json!(tp));
    }
}

fn insert_stage6_app_approval_fields(obj: &mut serde_json::Map<String, Value>, app: &DeployAppDto) {
    if app.allow_existing_volumes {
        obj.insert("allow_existing_volumes".to_owned(), json!(true));
    }
    if app.nginx_auto_proxy {
        obj.insert("nginx_auto_proxy".to_owned(), json!(true));
    }
    if let Some(ref domain) = app.public_domain {
        obj.insert("public_domain".to_owned(), json!(domain));
    }
    if !app.volume_bindings.is_empty() {
        obj.insert("volume_bindings".to_owned(), json!(&app.volume_bindings));
    }
    if let Some(ref net) = app.docker_network {
        obj.insert("docker_network".to_owned(), json!(net));
    }
    if let Some(mem) = app.memory_mb {
        obj.insert("memory_mb".to_owned(), json!(mem));
    }
    if let Some(cpu) = app.cpu_millicores {
        obj.insert("cpu_millicores".to_owned(), json!(cpu));
    }
    if app.healthcheck_kind != HealthcheckKind::Tcp {
        obj.insert("healthcheck_kind".to_owned(), json!(app.healthcheck_kind));
    }
    if app.healthcheck_path != DEFAULT_DEPLOY_HEALTHCHECK_PATH {
        obj.insert("healthcheck_path".to_owned(), json!(&app.healthcheck_path));
    }
    if app.healthcheck_timeout_secs != DEFAULT_DEPLOY_HEALTHCHECK_TIMEOUT_SECS {
        obj.insert(
            "healthcheck_timeout_secs".to_owned(),
            json!(app.healthcheck_timeout_secs),
        );
    }
}

pub(crate) fn deploy_app_create_payload_sha(spec: &NormalizedAppSpec) -> [u8; 32] {
    let mut payload = json!({
        "slug": &spec.slug,
        "build_kind": build_kind_as_str(spec.build_kind),
        "node_id": spec.node_id,
        "cluster_id": spec.cluster_id,
        "k8s_namespace": &spec.k8s_namespace,
        "repo_url": &spec.repo_url,
        "branch": &spec.branch,
        "dockerfile_path": &spec.dockerfile_path,
        "compose_path": &spec.compose_path,
        "manifest_path": &spec.manifest_path,
        "build_context_dir": &spec.build_context_dir,
        "allow_bind_mounts": spec.allow_bind_mounts,
        "auto_deploy": spec.auto_deploy,
        "require_approval": spec.require_approval,
        "target_port": spec.target_port,
        "host_port": spec.host_port,
    });
    if let Some(obj) = payload.as_object_mut() {
        insert_stage6_spec_approval_fields(obj, spec);
    }
    canonical_payload_sha256(&payload)
}

pub(crate) fn deploy_app_update_payload_sha(
    app_id: Uuid,
    spec: &NormalizedAppSpec,
    clear: DeployAppUpdateClearFlags,
) -> [u8; 32] {
    let mut payload = json!({
        "app_id": app_id,
        "slug": &spec.slug,
        "build_kind": build_kind_as_str(spec.build_kind),
        "node_id": spec.node_id,
        "cluster_id": spec.cluster_id,
        "k8s_namespace": &spec.k8s_namespace,
        "repo_url": &spec.repo_url,
        "branch": &spec.branch,
        "dockerfile_path": &spec.dockerfile_path,
        "compose_path": &spec.compose_path,
        "manifest_path": &spec.manifest_path,
        "build_context_dir": &spec.build_context_dir,
        "allow_bind_mounts": spec.allow_bind_mounts,
        "auto_deploy": spec.auto_deploy,
        "require_approval": spec.require_approval,
        "target_port": spec.target_port,
        "host_port": spec.host_port,
    });
    if let Some(obj) = payload.as_object_mut() {
        insert_stage6_spec_approval_fields(obj, spec);
        if clear.clear_memory_mb {
            obj.insert("clear_memory_mb".to_owned(), json!(true));
        }
        if clear.clear_cpu_millicores {
            obj.insert("clear_cpu_millicores".to_owned(), json!(true));
        }
        if clear.clear_docker_network {
            obj.insert("clear_docker_network".to_owned(), json!(true));
        }
        if clear.clear_git_provider {
            obj.insert("clear_git_provider".to_owned(), json!(true));
        }
        if clear.clear_tag_pattern {
            obj.insert("clear_tag_pattern".to_owned(), json!(true));
        }
    }
    canonical_payload_sha256(&payload)
}

pub(crate) fn deploy_app_delete_payload_sha(
    app_id: Uuid,
    teardown_runtime: bool,
    remove_nginx_vhost: bool,
) -> [u8; 32] {
    let mut payload = json!({ "app_id": app_id });
    if (teardown_runtime || remove_nginx_vhost)
        && let Some(obj) = payload.as_object_mut()
    {
        obj.insert("teardown_runtime".to_owned(), json!(teardown_runtime));
        obj.insert("remove_nginx_vhost".to_owned(), json!(remove_nginx_vhost));
    }
    canonical_payload_sha256(&payload)
}

pub(crate) fn deploy_env_mutate_payload_sha(
    app_id: Uuid,
    sorted_keys: &[String],
    op: &str,
) -> [u8; 32] {
    canonical_payload_sha256(&json!({
        "app_id": app_id,
        "op": op,
        "keys": sorted_keys,
    }))
}

/// Shared canonical payload digest used by BOTH `POST /deploy` and webhook-queued `change_requests`.
pub(crate) fn deploy_trigger_payload_sha(
    app: &DeployAppDto,
    branch: &str,
    commit_sha: Option<&str>,
    registry_ids: &[Uuid],
) -> [u8; 32] {
    let mut sorted_registries = registry_ids.to_vec();
    sorted_registries.sort();
    let mut payload = json!({
        "app_id": app.id,
        "repo_url": &app.repo_url,
        "branch": branch,
        "commit_sha": commit_sha,
        "build_kind": build_kind_as_str(app.build_kind),
        "node_id": app.node_id,
        "cluster_id": app.cluster_id,
        "k8s_namespace": &app.k8s_namespace,
        "dockerfile_path": &app.dockerfile_path,
        "compose_path": &app.compose_path,
        "manifest_path": &app.manifest_path,
        "build_context_dir": &app.build_context_dir,
        "allow_bind_mounts": app.allow_bind_mounts,
        "target_port": app.target_port,
        "host_port": app.host_port,
        "registry_ids": sorted_registries,
    });
    if let Some(obj) = payload.as_object_mut() {
        insert_stage6_app_approval_fields(obj, app);
    }
    canonical_payload_sha256(&payload)
}

pub(crate) fn deploy_rollback_payload_sha(
    app: &DeployAppDto,
    release_id: Uuid,
    commit_sha: Option<&str>,
    image_tag: Option<&str>,
) -> [u8; 32] {
    let mut payload = json!({
        "app_id": app.id,
        "release_id": release_id,
        "commit_sha": commit_sha,
        "image_tag": image_tag,
        "repo_url": &app.repo_url,
        "build_kind": build_kind_as_str(app.build_kind),
        "node_id": app.node_id,
        "cluster_id": app.cluster_id,
        "k8s_namespace": &app.k8s_namespace,
        "dockerfile_path": &app.dockerfile_path,
        "compose_path": &app.compose_path,
        "manifest_path": &app.manifest_path,
        "build_context_dir": &app.build_context_dir,
        "allow_bind_mounts": app.allow_bind_mounts,
        "target_port": app.target_port,
        "host_port": app.host_port,
    });
    if let Some(obj) = payload.as_object_mut() {
        insert_stage6_app_approval_fields(obj, app);
    }
    canonical_payload_sha256(&payload)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn sample_spec() -> NormalizedAppSpec {
        NormalizedAppSpec {
            name: "API".to_owned(),
            slug: "api".to_owned(),
            build_kind: DeployBuildKind::Dockerfile,
            node_id: Some(NodeId::new_v4()),
            cluster_id: None,
            k8s_namespace: None,
            git_provider_id: None,
            repo_full_name: None,
            repo_url: "https://git.example.com/acme/api.git".to_owned(),
            branch: "main".to_owned(),
            watch_paths: Vec::new(),
            tag_pattern: None,
            git_username: None,
            dockerfile_path: Some("Dockerfile".to_owned()),
            compose_path: None,
            manifest_path: None,
            build_context_dir: ".".to_owned(),
            target_port: Some(8080),
            host_port: None,
            public_domain: None,
            healthcheck_kind: HealthcheckKind::Tcp,
            healthcheck_path: DEFAULT_DEPLOY_HEALTHCHECK_PATH.to_owned(),
            healthcheck_timeout_secs: DEFAULT_DEPLOY_HEALTHCHECK_TIMEOUT_SECS,
            nginx_auto_proxy: false,
            memory_mb: None,
            cpu_millicores: None,
            docker_network: None,
            volume_bindings: Vec::new(),
            allow_existing_volumes: false,
            allow_bind_mounts: false,
            auto_deploy: false,
            require_approval: false,
        }
    }

    #[test]
    fn stage6_approval_payload_hashes_bind_resources_network_healthcheck_and_clear_flags() {
        let app_id = Uuid::new_v4();
        let base = sample_spec();
        let base_sha =
            deploy_app_update_payload_sha(app_id, &base, DeployAppUpdateClearFlags::default());

        let mut with_net = base.clone();
        with_net.docker_network = Some("app_net".to_owned());
        assert_ne!(
            base_sha,
            deploy_app_update_payload_sha(app_id, &with_net, DeployAppUpdateClearFlags::default())
        );

        let mut with_mem = base.clone();
        with_mem.memory_mb = Some(512);
        assert_ne!(
            base_sha,
            deploy_app_update_payload_sha(app_id, &with_mem, DeployAppUpdateClearFlags::default())
        );

        let mut with_cpu = base.clone();
        with_cpu.cpu_millicores = Some(1000);
        assert_ne!(
            base_sha,
            deploy_app_update_payload_sha(app_id, &with_cpu, DeployAppUpdateClearFlags::default())
        );

        let mut with_hc = base.clone();
        with_hc.healthcheck_kind = HealthcheckKind::Http;
        with_hc.healthcheck_path = "/readyz".to_owned();
        with_hc.healthcheck_timeout_secs = 30;
        assert_ne!(
            base_sha,
            deploy_app_update_payload_sha(app_id, &with_hc, DeployAppUpdateClearFlags::default())
        );

        // Update clear_* flags MUST alter approval digest
        for clear in [
            DeployAppUpdateClearFlags {
                clear_memory_mb: true,
                ..Default::default()
            },
            DeployAppUpdateClearFlags {
                clear_cpu_millicores: true,
                ..Default::default()
            },
            DeployAppUpdateClearFlags {
                clear_docker_network: true,
                ..Default::default()
            },
        ] {
            assert_ne!(
                base_sha,
                deploy_app_update_payload_sha(app_id, &base, clear)
            );
        }
    }
}
