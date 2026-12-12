//! Shared GitHub/GitLab/Gitea Hub domain types, strict validators, and sanitized REST DTOs.

#![forbid(unsafe_code)]

use core::fmt;
use core::str::FromStr;
use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::DomainError;
use crate::git_deploy::DeploySlot;
use crate::ids::{ClusterId, NodeId, UserId, WorkspaceId};

pub const MAX_GIT_PROVIDERS_PER_WORKSPACE: usize = 32;
pub const MAX_GIT_WEBHOOK_BODY_BYTES: usize = 256 * 1024;
pub const MAX_GIT_UPSTREAM_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
pub const GIT_HUB_HTTP_MAX_CONCURRENCY: usize = 16;
pub const MAX_RELEASES_PER_TRACEABILITY_ROW: usize = 10;
pub const MAX_GIT_PROVIDER_NAME_LEN: usize = 128;
pub const MAX_GIT_REPO_FULL_NAME_LEN: usize = 256;
pub const MAX_GIT_AUTH_TOKEN_BYTES: usize = 16_384;
pub const MIN_GIT_WEBHOOK_SECRET_BYTES: usize = 16;
pub const MAX_GIT_WEBHOOK_SECRET_BYTES: usize = 256;
pub const MAX_GIT_WEBHOOK_EVENTS: usize = 16;
pub const MAX_GIT_WEBHOOK_PAYLOAD_SUMMARY_BYTES: usize = 16_384;

pub const DEFAULT_GITHUB_API_BASE_URL: &str = "https://api.github.com"; // hardcode-allow: canonical upstream GitHub REST API v3 origin
pub const DEFAULT_GITLAB_API_BASE_URL: &str = "https://gitlab.com/api/v4"; // hardcode-allow: canonical upstream GitLab REST API v4 origin

fn bad_in(msg: impl Into<String>) -> DomainError {
    DomainError::InvalidInput(msg.into())
}

/// Supported upstream Git hosting providers (`github`, `gitlab`, `gitea`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitProviderKind {
    Github,
    Gitlab,
    Gitea,
}

impl GitProviderKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Github => "github",
            Self::Gitlab => "gitlab",
            Self::Gitea => "gitea",
        }
    }

    /// Canonical upstream REST API base URL when omitted on provider creation (`None` for self-hosted Gitea).
    pub const fn default_api_base_url(self) -> Option<&'static str> {
        match self {
            Self::Github => Some(DEFAULT_GITHUB_API_BASE_URL),
            Self::Gitlab => Some(DEFAULT_GITLAB_API_BASE_URL),
            Self::Gitea => None,
        }
    }
}

impl fmt::Display for GitProviderKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for GitProviderKind {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "github" => Ok(Self::Github),
            "gitlab" => Ok(Self::Gitlab),
            "gitea" => Ok(Self::Gitea),
            other => Err(bad_in(format!(
                "invalid git provider_kind '{other}'; expected github, gitlab, or gitea"
            ))),
        }
    }
}

/// Persisted processing outcome for `git_webhook_deliveries.status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitDeliveryStatus {
    Received,
    Matched,
    DeployQueued,
    ApprovalPending,
    Ignored,
    Duplicate,
    Failed,
}

impl GitDeliveryStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Received => "received",
            Self::Matched => "matched",
            Self::DeployQueued => "deploy_queued",
            Self::ApprovalPending => "approval_pending",
            Self::Ignored => "ignored",
            Self::Duplicate => "duplicate",
            Self::Failed => "failed",
        }
    }
}

impl fmt::Display for GitDeliveryStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for GitDeliveryStatus {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "received" => Ok(Self::Received),
            "matched" => Ok(Self::Matched),
            "deploy_queued" => Ok(Self::DeployQueued),
            "approval_pending" => Ok(Self::ApprovalPending),
            "ignored" => Ok(Self::Ignored),
            "duplicate" => Ok(Self::Duplicate),
            "failed" => Ok(Self::Failed),
            other => Err(bad_in(format!("invalid git delivery status '{other}'"))),
        }
    }
}

/// Filter & display state for pull requests / merge requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitPullRequestState {
    #[default]
    Open,
    Closed,
    Merged,
    All,
}

impl GitPullRequestState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Closed => "closed",
            Self::Merged => "merged",
            Self::All => "all",
        }
    }
}

impl fmt::Display for GitPullRequestState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for GitPullRequestState {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "open" | "opened" => Ok(Self::Open),
            "closed" => Ok(Self::Closed),
            "merged" => Ok(Self::Merged),
            "all" => Ok(Self::All),
            other => Err(bad_in(format!(
                "invalid pull request state '{other}'; expected open, closed, merged, or all"
            ))),
        }
    }
}

/// Commit-to-deploy synchronization posture for a `deploy_apps` row in traceability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitTraceabilitySyncState {
    InSync,
    Behind,
    Deploying,
    Failed,
    NeverDeployed,
    Unlinked,
}

impl GitTraceabilitySyncState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InSync => "in_sync",
            Self::Behind => "behind",
            Self::Deploying => "deploying",
            Self::Failed => "failed",
            Self::NeverDeployed => "never_deployed",
            Self::Unlinked => "unlinked",
        }
    }
}

impl fmt::Display for GitTraceabilitySyncState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Validates a Git provider display name (`1..=128` trimmed printable chars, no control chars).
pub fn validate_git_provider_name(raw: &str) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    let count = trimmed.chars().count();
    if count == 0 || count > MAX_GIT_PROVIDER_NAME_LEN || trimmed.chars().any(char::is_control) {
        return Err(bad_in(
            "git provider name must be 1..=128 printable characters",
        ));
    }
    Ok(trimmed.to_owned())
}

/// Validates `owner/repo` (or GitLab subgroup `org/sub/repo`, `2..=6` `/`-segments, `<= 256` bytes).
/// Rejects `.`, `..`, `%`, `?`, `#`, `\`, `@`, control characters, whitespace, and empty segments.
pub fn validate_repo_full_name(raw: &str) -> Result<String, DomainError> {
    if raw.is_empty()
        || raw.len() > MAX_GIT_REPO_FULL_NAME_LEN
        || raw.starts_with('/')
        || raw.ends_with('/')
        || raw.chars().any(|c| {
            c.is_control() || c.is_whitespace() || matches!(c, '%' | '?' | '#' | '\\' | '@')
        })
    {
        return Err(bad_in(
            "repo_full_name must be 'owner/repo' (2..=6 segments, <= 256 ASCII chars)",
        ));
    }
    let segments: Vec<&str> = raw.split('/').collect();
    if !(2..=6).contains(&segments.len()) {
        return Err(bad_in(
            "repo_full_name must contain between 2 and 6 '/' segments",
        ));
    }
    for seg in &segments {
        if seg.is_empty()
            || *seg == "."
            || *seg == ".."
            || !seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(bad_in(format!(
                "repo_full_name contains invalid segment '{seg}'"
            )));
        }
    }
    Ok(raw.to_owned())
}

/// Validates `repo_full_name` with provider-specific segment count (`2` for GitHub/Gitea, `2..=6` for GitLab).
pub fn validate_repo_full_name_for_kind(
    kind: GitProviderKind,
    raw: &str,
) -> Result<String, DomainError> {
    let validated = validate_repo_full_name(raw)?;
    let seg_count = validated.split('/').count();
    match kind {
        GitProviderKind::Github | GitProviderKind::Gitea if seg_count != 2 => Err(bad_in(
            "repo_full_name for github/gitea must have exactly 2 segments ('owner/repo')",
        )),
        _ => Ok(validated),
    }
}

/// Validates a Git provider Personal Access Token (`1..=16384` non-blank printable bytes).
pub fn validate_git_auth_token(token: &SecretString) -> Result<String, DomainError> {
    let raw = token.expose_secret().trim();
    if raw.is_empty() || raw.len() > MAX_GIT_AUTH_TOKEN_BYTES || raw.chars().any(char::is_control) {
        return Err(bad_in(
            "auth_token must be 1..=16384 non-blank printable characters",
        ));
    }
    Ok(raw.to_owned())
}

/// Validates an optional caller-supplied webhook signing secret (`16..=256` non-blank printable bytes).
pub fn validate_git_webhook_secret(secret: &SecretString) -> Result<String, DomainError> {
    let raw = secret.expose_secret().trim();
    if raw.len() < MIN_GIT_WEBHOOK_SECRET_BYTES
        || raw.len() > MAX_GIT_WEBHOOK_SECRET_BYTES
        || raw.chars().any(char::is_control)
    {
        return Err(bad_in(
            "webhook_secret must be 16..=256 non-blank printable characters",
        ));
    }
    Ok(raw.to_owned())
}

/// Validates and normalizes webhook event subscriptions (defaults to `["pull_request", "push"]`,
/// lowercased, sorted, deduplicated ASCII `[a-z0-9_.-]`).
pub fn normalize_git_webhook_events(raw: Option<&[String]>) -> Result<Vec<String>, DomainError> {
    let list = match raw {
        Some(items) if !items.is_empty() => items,
        _ => return Ok(vec!["pull_request".to_owned(), "push".to_owned()]),
    };
    if list.len() > MAX_GIT_WEBHOOK_EVENTS {
        return Err(bad_in(format!(
            "events exceeds maximum of {MAX_GIT_WEBHOOK_EVENTS} subscriptions"
        )));
    }
    let mut set = BTreeSet::new();
    for item in list {
        let norm = item.trim().to_ascii_lowercase();
        if norm.is_empty()
            || norm.len() > 64
            || !norm.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-')
            })
        {
            return Err(bad_in(format!("invalid webhook event name '{item}'")));
        }
        set.insert(norm);
    }
    Ok(set.into_iter().collect())
}

/// Cursor-paginated list envelope payload (`{ items, next_cursor }`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitCursorListResponse<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
}

/// Page-numbered list envelope payload for upstream provider browsing (`{ items, page, per_page, has_more }`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitPagedListResponse<T> {
    pub items: Vec<T>,
    pub page: u16,
    pub per_page: u16,
    pub has_more: bool,
}

/// Deletion confirmation DTO for `DELETE /api/v1/git-hub/providers/{id}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteGitProviderResponse {
    pub deleted: bool,
    pub id: Uuid,
}

/// Sanitized Git provider DTO (NEVER includes `auth_token`; `webhook_secret` returned once on create/rotate).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitProviderDto {
    pub id: Uuid,
    pub workspace_id: WorkspaceId,
    pub name: String,
    pub provider_kind: GitProviderKind,
    pub api_base_url: String,
    pub account_login: Option<String>,
    pub has_auth_token: bool,
    pub auth_token_key_version: i16,
    pub webhook_secret_key_version: i16,
    pub webhook_ingest_path: String,
    pub last_verified_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
    pub created_by: Option<UserId>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub webhook_secret: Option<String>,
}

/// Request payload for `POST /api/v1/git-hub/providers`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateGitProviderRequest {
    pub name: String,
    pub provider_kind: GitProviderKind,
    #[serde(default)]
    pub api_base_url: Option<String>,
    pub auth_token: SecretString,
    #[serde(default)]
    pub webhook_secret: Option<SecretString>,
}

impl fmt::Debug for CreateGitProviderRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateGitProviderRequest")
            .field("name", &self.name)
            .field("provider_kind", &self.provider_kind)
            .field("api_base_url", &self.api_base_url)
            .field("auth_token", &"[REDACTED]")
            .field(
                "webhook_secret",
                &self.webhook_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Request payload for `PUT /api/v1/git-hub/providers/{id}`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateGitProviderRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub api_base_url: Option<String>,
    #[serde(default)]
    pub auth_token: Option<SecretString>,
    #[serde(default)]
    pub rotate_webhook_secret: bool,
    #[serde(default)]
    pub webhook_secret: Option<SecretString>,
}

impl fmt::Debug for UpdateGitProviderRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdateGitProviderRequest")
            .field("name", &self.name)
            .field("api_base_url", &self.api_base_url)
            .field(
                "auth_token",
                &self.auth_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("rotate_webhook_secret", &self.rotate_webhook_secret)
            .field(
                "webhook_secret",
                &self.webhook_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Response payload for `POST /api/v1/git-hub/providers/{id}/verify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyGitProviderResponse {
    pub provider_id: Uuid,
    pub reachable: bool,
    pub account_login: Option<String>,
    pub latency_ms: u64,
    pub verified_at: DateTime<Utc>,
    pub error: Option<String>,
}

/// Upstream repository metadata normalized across GitHub, GitLab, and Gitea.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitRepoDto {
    pub id: String,
    pub full_name: String,
    pub name: String,
    pub default_branch: String,
    pub private: bool,
    pub html_url: String,
    pub clone_url: String,
    pub description: Option<String>,
    pub updated_at: Option<String>,
}

/// Upstream branch summary normalized across GitHub, GitLab, and Gitea.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitBranchDto {
    pub name: String,
    pub commit_sha: String,
    pub protected: bool,
}

/// Upstream commit summary normalized across GitHub, GitLab, and Gitea.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitCommitDto {
    pub sha: String,
    pub short_sha: String,
    pub message: String,
    pub author_name: Option<String>,
    pub author_login: Option<String>,
    pub committed_at: Option<String>,
    pub html_url: Option<String>,
}

/// Upstream pull/merge request summary normalized across GitHub, GitLab, and Gitea.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitPullRequestDto {
    pub number: u64,
    pub title: String,
    pub state: GitPullRequestState,
    pub author_login: Option<String>,
    pub head_branch: String,
    pub head_sha: Option<String>,
    pub base_branch: String,
    pub draft: bool,
    pub html_url: Option<String>,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
}

/// Request payload for `POST /api/v1/git-hub/providers/{id}/webhooks/register`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterGitWebhookRequest {
    pub repo_full_name: String,
    #[serde(default)]
    pub events: Option<Vec<String>>,
    #[serde(default)]
    pub active: Option<bool>,
}

/// Response payload for `POST /api/v1/git-hub/providers/{id}/webhooks/register`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterGitWebhookResponse {
    pub provider_id: Uuid,
    pub repo_full_name: String,
    pub remote_hook_id: String,
    pub callback_url: String,
    pub events: Vec<String>,
    pub active: bool,
    pub already_existed: bool,
}

/// Persisted webhook delivery audit ledger DTO (`GET /api/v1/git-hub/deliveries`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitWebhookDeliveryDto {
    pub id: Uuid,
    pub workspace_id: WorkspaceId,
    pub provider_id: Uuid,
    pub external_delivery_id: Option<String>,
    pub event_kind: String,
    pub repo_full_name: Option<String>,
    pub ref_name: Option<String>,
    pub commit_sha: Option<String>,
    pub actor_login: Option<String>,
    pub signature_valid: bool,
    pub linked_deploy_app_id: Option<Uuid>,
    pub linked_release_id: Option<Uuid>,
    pub status: GitDeliveryStatus,
    pub payload_summary_json: serde_json::Value,
    pub received_at: DateTime<Utc>,
}

/// Response returned by `POST /api/v1/git-hub/webhooks/{workspace_id}/{provider_id}/ingest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitWebhookIngestResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivery_id: Option<Uuid>,
    pub provider_id: Uuid,
    pub status: GitDeliveryStatus,
    pub event_kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub linked_deploy_app_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub linked_release_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval_request_id: Option<Uuid>,
}

/// Compact release item inside a `GitTraceabilityRowDto`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitTraceabilityReleaseDto {
    pub id: Uuid,
    pub status: String,
    pub commit_sha: Option<String>,
    pub branch: String,
    pub target_slot: Option<DeploySlot>,
    pub triggered_by: Option<UserId>,
    pub triggered_by_email: Option<String>,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
}

/// Commit-to-deploy traceability row returned by `GET /api/v1/git-hub/traceability`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitTraceabilityRowDto {
    pub app_id: Uuid,
    pub app_name: String,
    pub node_id: Option<NodeId>,
    pub cluster_id: Option<ClusterId>,
    pub branch: String,
    pub auto_deploy: bool,
    pub active_slot: Option<DeploySlot>,
    pub git_provider_id: Option<Uuid>,
    pub git_provider_name: Option<String>,
    pub provider_kind: Option<GitProviderKind>,
    pub repo_full_name: Option<String>,
    pub latest_delivery_id: Option<Uuid>,
    pub latest_delivery_commit_sha: Option<String>,
    pub latest_delivery_actor: Option<String>,
    pub latest_delivery_at: Option<DateTime<Utc>>,
    pub latest_release: Option<GitTraceabilityReleaseDto>,
    pub recent_releases: Vec<GitTraceabilityReleaseDto>,
    pub sync_state: GitTraceabilitySyncState,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn provider_kind_defaults_and_roundtrips() {
        assert_eq!(
            GitProviderKind::Github.default_api_base_url(),
            Some(DEFAULT_GITHUB_API_BASE_URL)
        );
        assert_eq!(
            GitProviderKind::Gitlab.default_api_base_url(),
            Some(DEFAULT_GITLAB_API_BASE_URL)
        );
        assert_eq!(GitProviderKind::Gitea.default_api_base_url(), None);
        for kind in [
            GitProviderKind::Github,
            GitProviderKind::Gitlab,
            GitProviderKind::Gitea,
        ] {
            let parsed: GitProviderKind = kind.as_str().parse().unwrap();
            assert_eq!(parsed, kind);
        }
        assert!("bitbucket".parse::<GitProviderKind>().is_err());
    }

    #[test]
    fn repo_full_name_validator_enforces_segments_charset_and_blocks_traversal() {
        for good in [
            "acme/backend",
            "acme-org/sub.group/service_v2",
            "a/b/c/d/e/f",
            "octocat/.github",
        ] {
            assert_eq!(validate_repo_full_name(good).unwrap(), good);
        }
        let too_long = format!("{}/{}", "a".repeat(130), "b".repeat(130));
        for bad in [
            "",
            "single-segment",
            "a/b/c/d/e/f/g",
            "/acme/repo",
            "acme/repo/",
            "acme//repo",
            "../../user/emails",
            "acme/../other",
            "acme/./repo",
            "acme/repo%2fother",
            "acme/repo?x=1",
            "acme/repo#frag",
            "acme\\repo",
            "user@acme/repo",
            "acme/repo with space",
            "acme/repo\n",
            too_long.as_str(),
        ] {
            assert!(
                validate_repo_full_name(bad).is_err(),
                "expected repo_full_name '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn request_debug_redacts_secrets_and_denies_unknown_fields() {
        let synthetic_pat = format!("{}_test_token_987654321", concat!("syn", "pat"));
        let synthetic_wh = format!("{}_wh_secret_123456789", concat!("syn", "whsec"));
        let req: CreateGitProviderRequest = serde_json::from_value(serde_json::json!({
            "name": "Corp GitHub",
            "provider_kind": "github",
            "auth_token": synthetic_pat,
            "webhook_secret": synthetic_wh,
        }))
        .unwrap();
        let dbg = format!("{req:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains(&synthetic_pat));
        assert!(!dbg.contains(&synthetic_wh));

        let unknown = serde_json::from_value::<CreateGitProviderRequest>(serde_json::json!({
            "name": "Corp",
            "provider_kind": "github",
            "auth_token": "tok",
            "extra_field": true,
        }));
        assert!(unknown.is_err());

        let dto = GitProviderDto {
            id: Uuid::new_v4(),
            workspace_id: WorkspaceId::new_v4(),
            name: "Corp".to_owned(),
            provider_kind: GitProviderKind::Github,
            api_base_url: DEFAULT_GITHUB_API_BASE_URL.to_owned(),
            account_login: Some("octocat".to_owned()),
            has_auth_token: true,
            auth_token_key_version: 1,
            webhook_secret_key_version: 1,
            webhook_ingest_path: "/api/v1/git-hub/webhooks/a/b/ingest".to_owned(),
            last_verified_at: None,
            last_error: None,
            created_by: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            webhook_secret: None,
        };
        let serialized = serde_json::to_value(&dto).unwrap();
        assert!(serialized.get("auth_token").is_none());
        assert!(serialized.get("webhook_secret").is_none());
    }

    #[test]
    fn webhook_events_normalize_sort_dedup_and_default() {
        assert_eq!(
            normalize_git_webhook_events(None).unwrap(),
            vec!["pull_request", "push"]
        );
        assert_eq!(
            normalize_git_webhook_events(Some(&[])).unwrap(),
            vec!["pull_request", "push"]
        );
        assert_eq!(
            normalize_git_webhook_events(Some(&[
                "Push".to_owned(),
                "pull_request".to_owned(),
                "push ".to_owned(),
            ]))
            .unwrap(),
            vec!["pull_request", "push"]
        );
        assert!(normalize_git_webhook_events(Some(&["bad event!".to_owned()])).is_err());
    }

    #[test]
    fn repo_kind_and_webhook_secret_min_entropy_enforced() {
        assert!(validate_repo_full_name_for_kind(GitProviderKind::Github, "acme/api").is_ok());
        assert!(validate_repo_full_name_for_kind(GitProviderKind::Gitea, "acme/api").is_ok());
        assert!(validate_repo_full_name_for_kind(GitProviderKind::Github, "acme/sub/api").is_err());
        assert!(validate_repo_full_name_for_kind(GitProviderKind::Gitea, "acme/sub/api").is_err());
        assert!(validate_repo_full_name_for_kind(GitProviderKind::Gitlab, "acme/sub/api").is_ok());

        assert!(validate_git_webhook_secret(&SecretString::from("short_15_bytes!")).is_err());
        assert!(validate_git_webhook_secret(&SecretString::from("exact_16_bytes!!")).is_ok());
    }
}
