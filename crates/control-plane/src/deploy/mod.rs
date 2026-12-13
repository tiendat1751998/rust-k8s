//! Stage 5 M5 Pillar A — Coolify-style Git-to-Deploy CI/CD (`deploy_apps`, encrypted env vault,
//! async release runner, 1-click rollback, HMAC webhooks, and leader-gated stale reconciler).

#![forbid(unsafe_code)]

pub mod apps;
pub mod env_vars;
pub mod executor;
pub mod reconciler;
pub mod release_diff;
pub mod releases;
pub mod runner;
pub mod runtime;
pub mod spec;
pub mod stream;
pub mod webhooks;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::{delete, get, post};
use chrono::{DateTime, Utc};
use common::{
    ClusterId, DeployBuildKind, DeployReleaseStatus, DeploySlot, DeployTriggerKind,
    DeployVolumeBinding, ErrorCode, HealthcheckKind, InStreamRedactor, NodeId, UserId, WorkspaceId,
};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::AppState;
use crate::error::AppError;

pub use env_vars::{
    DeployEnvVarDto, DeployEnvVarEntryInput, UpsertDeployEnvVarsRequest, validate_deploy_env_entry,
};
pub use reconciler::{
    reconcile_stale_deploy_releases_in_workspace, reconcile_stale_deploy_releases_with_cutoff,
    spawn_stale_release_reconciler,
};
pub use spec::validate_repo_url;

const MAX_DEPLOY_WEBHOOK_BODY_BYTES: usize = 64 * 1024;
const MIN_SCRUB_LITERAL_LEN: usize = 4;

pub(crate) const RELEASE_SUMMARY_COLS: &str = "id, workspace_id, app_id, release_number, \
    trigger_kind, status, branch, commit_sha, image_tag, rollback_from_release_id, \
    slot, upstream_port, nginx_vhost_filename, cancelled_at, \
    (octet_length(build_log) > 0) AS has_log, log_truncated, error_message, duration_ms, \
    triggered_by, started_at, finished_at";

/// Persisted `deploy_apps.last_status` enum matching migrations `0019` + `0020` CHECK constraint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeployAppLastStatus {
    #[default]
    Idle,
    Queued,
    Building,
    Deploying,
    Succeeded,
    Failed,
    RolledBack,
    Cancelled,
}

impl DeployAppLastStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Queued => "queued",
            Self::Building => "building",
            Self::Deploying => "deploying",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::RolledBack => "rolled_back",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn parse_db(raw: &str) -> Result<Self, AppError> {
        match raw {
            "idle" => Ok(Self::Idle),
            "queued" => Ok(Self::Queued),
            "building" => Ok(Self::Building),
            "deploying" => Ok(Self::Deploying),
            "succeeded" => Ok(Self::Succeeded),
            "failed" => Ok(Self::Failed),
            "rolled_back" => Ok(Self::RolledBack),
            "cancelled" => Ok(Self::Cancelled),
            other => Err(AppError::new(
                ErrorCode::InternalError,
                format!("corrupt deploy_apps.last_status '{other}'"),
            )),
        }
    }
}

/// Persisted `deploy_releases.status` enum matching migrations `0019` + `0020` (adds `cancelled`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeployReleaseState {
    Queued,
    Building,
    Deploying,
    Succeeded,
    Failed,
    RolledBack,
    Cancelled,
}

impl DeployReleaseState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Building => "building",
            Self::Deploying => "deploying",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::RolledBack => "rolled_back",
            Self::Cancelled => "cancelled",
        }
    }

    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Succeeded | Self::Failed | Self::RolledBack | Self::Cancelled
        )
    }

    pub fn parse_db(raw: &str) -> Result<Self, AppError> {
        match raw {
            "queued" => Ok(Self::Queued),
            "building" => Ok(Self::Building),
            "deploying" => Ok(Self::Deploying),
            "succeeded" => Ok(Self::Succeeded),
            "failed" => Ok(Self::Failed),
            "rolled_back" => Ok(Self::RolledBack),
            "cancelled" => Ok(Self::Cancelled),
            other => Err(AppError::new(
                ErrorCode::InternalError,
                format!("corrupt deploy_releases.status '{other}'"),
            )),
        }
    }
}

impl From<DeployReleaseStatus> for DeployReleaseState {
    fn from(status: DeployReleaseStatus) -> Self {
        match status {
            DeployReleaseStatus::Queued => Self::Queued,
            DeployReleaseStatus::Building => Self::Building,
            DeployReleaseStatus::Deploying => Self::Deploying,
            DeployReleaseStatus::Succeeded => Self::Succeeded,
            DeployReleaseStatus::Failed => Self::Failed,
            DeployReleaseStatus::RolledBack => Self::RolledBack,
        }
    }
}

impl From<DeployReleaseState> for DeployAppLastStatus {
    fn from(status: DeployReleaseState) -> Self {
        match status {
            DeployReleaseState::Queued => Self::Queued,
            DeployReleaseState::Building => Self::Building,
            DeployReleaseState::Deploying => Self::Deploying,
            DeployReleaseState::Succeeded => Self::Succeeded,
            DeployReleaseState::Failed => Self::Failed,
            DeployReleaseState::RolledBack => Self::RolledBack,
            DeployReleaseState::Cancelled => Self::Cancelled,
        }
    }
}

impl From<DeployReleaseStatus> for DeployAppLastStatus {
    fn from(status: DeployReleaseStatus) -> Self {
        Self::from(DeployReleaseState::from(status))
    }
}

/// Sanitized public DTO for `deploy_apps` (never exposes `deploy_token_enc` or `webhook_secret_enc`).
#[derive(Debug, Clone, Serialize)]
pub struct DeployAppDto {
    pub id: Uuid,
    pub workspace_id: WorkspaceId,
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
    pub active_slot: Option<DeploySlot>,
    pub active_upstream_port: Option<u16>,
    pub memory_mb: Option<u32>,
    pub cpu_millicores: Option<u32>,
    pub docker_network: Option<String>,
    pub volume_bindings: Vec<DeployVolumeBinding>,
    pub allow_existing_volumes: bool,
    pub allow_bind_mounts: bool,
    pub auto_deploy: bool,
    pub require_approval: bool,
    pub has_deploy_token: bool,
    pub deploy_token_key_version: i16,
    pub webhook_secret_key_version: i16,
    pub webhook_url_path: String,
    pub active_release_id: Option<Uuid>,
    pub last_status: DeployAppLastStatus,
    pub last_commit_sha: Option<String>,
    pub last_deployed_at: Option<DateTime<Utc>>,
    pub last_webhook_at: Option<DateTime<Utc>>,
    pub created_by: Option<UserId>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub webhook_secret: Option<String>,
}

impl DeployAppDto {
    pub(crate) fn is_kube_system(&self) -> bool {
        self.k8s_namespace
            .as_deref()
            .is_some_and(|ns| ns.eq_ignore_ascii_case("kube-system"))
    }

    pub(crate) fn has_privileged_host_port(&self) -> bool {
        self.host_port.is_some_and(|p| p < 1024)
    }

    pub(crate) fn is_privileged_config(&self) -> bool {
        self.allow_bind_mounts
            || self.allow_existing_volumes
            || self.nginx_auto_proxy
            || self.has_privileged_host_port()
            || self.is_kube_system()
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListDeployAppsQuery {
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<u16>,
    #[serde(default)]
    pub build_kind: Option<DeployBuildKind>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateDeployAppRequest {
    pub name: String,
    pub slug: String,
    pub build_kind: DeployBuildKind,
    #[serde(default)]
    pub node_id: Option<NodeId>,
    #[serde(default)]
    pub cluster_id: Option<ClusterId>,
    #[serde(default)]
    pub k8s_namespace: Option<String>,
    #[serde(default)]
    pub git_provider_id: Option<Uuid>,
    #[serde(default)]
    pub repo_full_name: Option<String>,
    pub repo_url: String,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub watch_paths: Vec<String>,
    #[serde(default)]
    pub tag_pattern: Option<String>,
    #[serde(default)]
    pub git_username: Option<String>,
    #[serde(default)]
    pub deploy_token: Option<SecretString>,
    #[serde(default)]
    pub dockerfile_path: Option<String>,
    #[serde(default)]
    pub compose_path: Option<String>,
    #[serde(default)]
    pub manifest_path: Option<String>,
    #[serde(default)]
    pub build_context_dir: Option<String>,
    #[serde(default)]
    pub target_port: Option<u16>,
    #[serde(default)]
    pub host_port: Option<u16>,
    #[serde(default)]
    pub public_domain: Option<String>,
    #[serde(default)]
    pub healthcheck_kind: Option<HealthcheckKind>,
    #[serde(default)]
    pub healthcheck_path: Option<String>,
    #[serde(default)]
    pub healthcheck_timeout_secs: Option<u16>,
    #[serde(default)]
    pub nginx_auto_proxy: bool,
    #[serde(default)]
    pub memory_mb: Option<u32>,
    #[serde(default)]
    pub cpu_millicores: Option<u32>,
    #[serde(default)]
    pub docker_network: Option<String>,
    #[serde(default)]
    pub volume_bindings: Vec<DeployVolumeBinding>,
    #[serde(default)]
    pub allow_existing_volumes: bool,
    #[serde(default)]
    pub allow_bind_mounts: bool,
    #[serde(default)]
    pub auto_deploy: bool,
    #[serde(default)]
    pub require_approval: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateDeployAppRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub node_id: Option<NodeId>,
    #[serde(default)]
    pub cluster_id: Option<ClusterId>,
    #[serde(default)]
    pub k8s_namespace: Option<String>,
    #[serde(default)]
    pub git_provider_id: Option<Uuid>,
    #[serde(default)]
    pub repo_full_name: Option<String>,
    #[serde(default)]
    pub clear_git_provider: bool,
    #[serde(default)]
    pub repo_url: Option<String>,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub watch_paths: Option<Vec<String>>,
    #[serde(default)]
    pub tag_pattern: Option<String>,
    #[serde(default)]
    pub clear_tag_pattern: bool,
    #[serde(default)]
    pub git_username: Option<String>,
    #[serde(default)]
    pub clear_git_username: bool,
    #[serde(default)]
    pub deploy_token: Option<SecretString>,
    #[serde(default)]
    pub clear_deploy_token: bool,
    #[serde(default)]
    pub dockerfile_path: Option<String>,
    #[serde(default)]
    pub compose_path: Option<String>,
    #[serde(default)]
    pub manifest_path: Option<String>,
    #[serde(default)]
    pub build_context_dir: Option<String>,
    #[serde(default)]
    pub target_port: Option<u16>,
    #[serde(default)]
    pub clear_ports: bool,
    #[serde(default)]
    pub host_port: Option<u16>,
    #[serde(default)]
    pub public_domain: Option<String>,
    #[serde(default)]
    pub clear_public_domain: bool,
    #[serde(default)]
    pub healthcheck_kind: Option<HealthcheckKind>,
    #[serde(default)]
    pub healthcheck_path: Option<String>,
    #[serde(default)]
    pub healthcheck_timeout_secs: Option<u16>,
    #[serde(default)]
    pub nginx_auto_proxy: Option<bool>,
    #[serde(default)]
    pub memory_mb: Option<u32>,
    #[serde(default)]
    pub clear_memory_mb: bool,
    #[serde(default)]
    pub cpu_millicores: Option<u32>,
    #[serde(default)]
    pub clear_cpu_millicores: bool,
    #[serde(default)]
    pub docker_network: Option<String>,
    #[serde(default)]
    pub clear_docker_network: bool,
    #[serde(default)]
    pub volume_bindings: Option<Vec<DeployVolumeBinding>>,
    #[serde(default)]
    pub allow_existing_volumes: Option<bool>,
    #[serde(default)]
    pub allow_bind_mounts: Option<bool>,
    #[serde(default)]
    pub auto_deploy: Option<bool>,
    #[serde(default)]
    pub require_approval: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteDeployAppQuery {
    #[serde(default)]
    pub teardown_runtime: bool,
    #[serde(default)]
    pub remove_nginx_vhost: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RollbackDeployBody {
    pub release_id: Uuid,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeployReleaseDto {
    pub id: Uuid,
    pub workspace_id: WorkspaceId,
    pub app_id: Uuid,
    pub release_number: i32,
    pub trigger_kind: DeployTriggerKind,
    pub status: DeployReleaseState,
    pub branch: String,
    pub commit_sha: Option<String>,
    pub image_tag: Option<String>,
    pub rollback_from_release_id: Option<Uuid>,
    pub slot: Option<DeploySlot>,
    pub upstream_port: Option<u16>,
    pub nginx_vhost_filename: Option<String>,
    pub cancelled_at: Option<DateTime<Utc>>,
    pub has_log: bool,
    pub log_truncated: bool,
    pub error_message: Option<String>,
    pub duration_ms: Option<i64>,
    pub triggered_by: Option<UserId>,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeployReleaseLogDto {
    pub release_id: Uuid,
    pub app_id: Uuid,
    pub release_number: i32,
    pub status: DeployReleaseState,
    pub build_log: String,
    pub log_truncated: bool,
    pub error_message: Option<String>,
    pub duration_ms: Option<i64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TriggerDeployRequest {
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub commit_sha: Option<String>,
    #[serde(default)]
    pub registry_ids: Vec<Uuid>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListDeployReleasesQuery {
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<u16>,
}

pub(crate) fn row_to_release_dto(
    row: &sqlx::postgres::PgRow,
) -> Result<DeployReleaseDto, AppError> {
    let slot = row
        .try_get::<Option<String>, _>("slot")?
        .map(|raw| {
            raw.parse::<DeploySlot>().map_err(|_| {
                AppError::new(
                    ErrorCode::InternalError,
                    format!("corrupt deploy_releases.slot '{raw}'"),
                )
            })
        })
        .transpose()?;
    let upstream_port = row
        .try_get::<Option<i32>, _>("upstream_port")?
        .and_then(|p| u16::try_from(p).ok());
    Ok(DeployReleaseDto {
        id: row.try_get("id")?,
        workspace_id: WorkspaceId::from_uuid(row.try_get("workspace_id")?),
        app_id: row.try_get("app_id")?,
        release_number: row.try_get("release_number")?,
        trigger_kind: parse_trigger_kind_db(&row.try_get::<String, _>("trigger_kind")?)?,
        status: DeployReleaseState::parse_db(&row.try_get::<String, _>("status")?)?,
        branch: row.try_get("branch")?,
        commit_sha: row.try_get("commit_sha")?,
        image_tag: row.try_get("image_tag")?,
        rollback_from_release_id: row.try_get("rollback_from_release_id")?,
        slot,
        upstream_port,
        nginx_vhost_filename: row.try_get("nginx_vhost_filename")?,
        cancelled_at: row.try_get("cancelled_at")?,
        has_log: row.try_get("has_log")?,
        log_truncated: row.try_get("log_truncated")?,
        error_message: row.try_get("error_message")?,
        duration_ms: row.try_get("duration_ms")?,
        triggered_by: row
            .try_get::<Option<Uuid>, _>("triggered_by")?
            .map(UserId::from_uuid),
        started_at: row.try_get("started_at")?,
        finished_at: row.try_get("finished_at")?,
    })
}

pub(crate) const fn build_kind_as_str(kind: DeployBuildKind) -> &'static str {
    match kind {
        DeployBuildKind::Dockerfile => "dockerfile",
        DeployBuildKind::Compose => "compose",
        DeployBuildKind::K8sManifest => "k8s_manifest",
    }
}

pub(crate) fn parse_build_kind_db(raw: &str) -> Result<DeployBuildKind, AppError> {
    match raw {
        "dockerfile" => Ok(DeployBuildKind::Dockerfile),
        "compose" => Ok(DeployBuildKind::Compose),
        "k8s_manifest" => Ok(DeployBuildKind::K8sManifest),
        other => Err(AppError::new(
            ErrorCode::InternalError,
            format!("corrupt deploy_apps.build_kind '{other}'"),
        )),
    }
}

pub(crate) const fn release_status_as_str(status: DeployReleaseState) -> &'static str {
    status.as_str()
}

pub(crate) fn parse_release_status_db(raw: &str) -> Result<DeployReleaseState, AppError> {
    DeployReleaseState::parse_db(raw)
}

pub(crate) const fn trigger_kind_as_str(kind: DeployTriggerKind) -> &'static str {
    match kind {
        DeployTriggerKind::Manual => "manual",
        DeployTriggerKind::Webhook => "webhook",
        DeployTriggerKind::Rollback => "rollback",
    }
}

pub(crate) fn parse_trigger_kind_db(raw: &str) -> Result<DeployTriggerKind, AppError> {
    match raw {
        "manual" => Ok(DeployTriggerKind::Manual),
        "webhook" => Ok(DeployTriggerKind::Webhook),
        "rollback" => Ok(DeployTriggerKind::Rollback),
        other => Err(AppError::new(
            ErrorCode::InternalError,
            format!("corrupt deploy_releases.trigger_kind '{other}'"),
        )),
    }
}

pub(crate) fn deploy_token_aad(app_id: Uuid) -> String {
    format!("deploy_app:{app_id}:deploy_token")
}

pub(crate) fn webhook_secret_aad(app_id: Uuid) -> String {
    format!("deploy_app:{app_id}:webhook_secret")
}

pub(crate) fn env_var_aad(app_id: Uuid, env_key: &str) -> String {
    format!("deploy_app:{app_id}:env:{env_key}")
}

pub(crate) fn deploy_app_lease_key(ws: WorkspaceId, app_id: Uuid) -> String {
    format!("deploy_app_lease:{ws}:{app_id}")
}

pub(crate) fn deploy_webhook_delivery_key(
    ws: WorkspaceId,
    app_id: Uuid,
    delivery_id: &str,
) -> String {
    format!("deploy_webhook_delivery:{ws}:{app_id}:{delivery_id}")
}

pub(crate) fn deploy_webhook_sig_key(ws: WorkspaceId, app_id: Uuid, sig_digest: &str) -> String {
    format!("deploy_webhook_sig:{ws}:{app_id}:{sig_digest}")
}

/// Redacts standard secret patterns and exact literal secrets, then UTF-8-safely caps to `max_bytes`.
pub(crate) fn scrub_deploy_text(
    raw: &str,
    literals: &[Zeroizing<String>],
    max_bytes: usize,
) -> (String, bool) {
    let mut text = InStreamRedactor::redact_str(raw).replace('\0', "");
    for secret in literals {
        let s = secret.as_str();
        if s.len() >= MIN_SCRUB_LITERAL_LEN && text.contains(s) {
            text = text.replace(s, "[REDACTED]");
        }
    }
    if text.len() <= max_bytes {
        return (text, false);
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    (text[..end].to_owned(), true)
}

/// Authenticated Git-to-Deploy REST routes (`/api/v1/deploy/apps*`).
pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/deploy/apps",
            get(apps::list_apps).post(apps::create_app),
        )
        .route(
            "/api/v1/deploy/apps/{id}",
            get(apps::get_app)
                .put(apps::update_app)
                .patch(apps::update_app),
        )
        .route(
            "/api/v1/deploy/apps/{id}/rotate-webhook-secret",
            post(apps::rotate_webhook_secret),
        )
        .route(
            "/api/v1/deploy/apps/{id}/env",
            get(env_vars::list_env_vars).put(env_vars::upsert_env_vars),
        )
        .route(
            "/api/v1/deploy/apps/{id}/env/{key}",
            delete(env_vars::delete_env_var),
        )
        .route(
            "/api/v1/deploy/apps/{id}/deploy",
            post(releases::trigger_deploy),
        )
        .route(
            "/api/v1/deploy/apps/{id}/trigger",
            post(releases::trigger_deploy),
        )
        .route(
            "/api/v1/deploy/apps/{id}/rollback",
            post(releases::rollback_release_by_body),
        )
        .route(
            "/api/v1/deploy/apps/{id}/rollback/{release_id}",
            post(releases::rollback_release),
        )
        .route(
            "/api/v1/deploy/apps/{id}/runtime",
            get(runtime::inspect_deploy_app_runtime),
        )
        .route(
            "/api/v1/deploy/apps/{id}/releases",
            get(releases::list_releases),
        )
        .route(
            "/api/v1/deploy/apps/{id}/releases/{rid}/log",
            get(releases::get_release_log),
        )
        .route(
            "/api/v1/deploy/apps/{id}/releases/{release_id}/diff",
            get(release_diff::get_release_diff),
        )
        .route(
            "/api/v1/deploy/apps/{id}/releases/{release_id}/cancel",
            post(stream::cancel_deploy_release),
        )
}

/// Long-running (`300s`-timeout) Git-to-Deploy routes (runtime teardown + Nginx vhost cleanup on app delete).
pub fn long_ops_router() -> Router<AppState> {
    Router::new().route("/api/v1/deploy/apps/{id}", delete(apps::delete_app))
}

/// Timeout-exempt SSE routes for live Git-to-Deploy build streaming (`/api/v1/deploy/apps/{id}/releases/{release_id}/stream`).
pub fn stream_router() -> Router<AppState> {
    Router::new().route(
        "/api/v1/deploy/apps/{id}/releases/{release_id}/stream",
        get(stream::stream_deploy_release),
    )
}

/// Unauthenticated HMAC-SHA256 / GitLab-Token auto-deploy webhook receiver (`64 KiB` body cap).
pub fn webhook_router() -> Router<AppState> {
    Router::new().route(
        "/api/v1/deploy/webhooks/{workspace_id}/{app_id}",
        post(webhooks::ingest_deploy_webhook)
            .layer(DefaultBodyLimit::max(MAX_DEPLOY_WEBHOOK_BODY_BYTES)),
    )
}
