//! Per-provider signed webhook ingest (`POST /api/v1/git-hub/webhooks/{workspace_id}/{provider_id}/ingest`)
//! and cursor-paginated delivery ledger (`GET /api/v1/git-hub/deliveries`).
//!
//! Security invariants:
//! - Rate-limited BEFORE DB via `state.gitops_rl.check(ip, provider_id)`.
//! - Strict per-`provider_kind` constant-time verification with ZERO cross-scheme fallback.
//! - Unknown provider or invalid signature returns uniform `401 Unauthorized` with **0 DB rows written**.
//! - Dual atomic dedup (`ephemeral_tokens` HMAC + delivery-ID CAS leases AND `ON CONFLICT DO NOTHING`
//!   partial unique index) returning `200 OK` `status: duplicate`.
//! - Push auto-deploy bridge reuses `verify_active_deploy_creator_in_tx`, `queue_webhook_approval_in_tx`,
//!   and `enqueue_and_spawn_deploy`.

#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr};

use axum::body::Bytes;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use common::{
    Capability, DeployTriggerKind, DomainError, ErrorCode, GitCursorListResponse,
    GitDeliveryStatus, GitProviderKind, GitWebhookDeliveryDto, GitWebhookIngestResponse,
    InStreamRedactor, MAX_GIT_WEBHOOK_BODY_BYTES, MAX_GIT_WEBHOOK_PAYLOAD_SUMMARY_BYTES,
    PageCursor, WorkspaceId, clamp_limit, sha256_hex, validate_commit_sha, validate_repo_full_name,
};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, QueryBuilder, Row, Transaction};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::AppState;
use crate::alerts::notifiers::dispatch_telegram_approval_prompt;
use crate::approvals::ACTION_DEPLOY_APP_TRIGGER;
use crate::auth::WorkspaceRole;
use crate::auth::profile::ClientIp;
use crate::db::begin_workspace_tx;
use crate::deploy::DeployAppDto;
use crate::deploy::runner::{
    DeployExecMode, DeployGovContext, EnqueueDeployParams, enqueue_and_spawn_deploy,
};
use crate::deploy::spec::verify_active_deploy_creator_in_tx;
use crate::deploy::webhooks::queue_webhook_approval_in_tx;
use crate::ephemeral::{release_lease_async, try_acquire_lease_async};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;
use crate::http::probes::GitHubWebhookOutcome;
use crate::workloads::rbac_scope::RequestAuditCtx;

use super::replay_and_match::{
    ExtractedChangedPaths, MAX_PERSISTED_CHANGED_PATHS, app_matches_push_target,
    extract_push_changed_paths, load_candidate_deploy_apps_in_tx, parse_push_ref_target,
};
use super::{
    bad_in, escape_like_pattern, resolve_allowed_git_provider_ids_in_tx,
    webhook_delivery_dedup_key, webhook_secret_aad, webhook_sig_dedup_key,
};

type HmacSha256 = Hmac<Sha256>;

const HEADER_X_HUB_SIGNATURE_256: &str = "x-hub-signature-256";
const HEADER_X_GITEA_SIGNATURE: &str = "x-gitea-signature";
const HEADER_X_GITLAB_TOKEN: &str = "x-gitlab-token";
const HEADER_X_GITHUB_EVENT: &str = "x-github-event";
const HEADER_X_GITEA_EVENT: &str = "x-gitea-event";
const HEADER_X_GITLAB_EVENT: &str = "x-gitlab-event";
const HEADER_X_GITHUB_DELIVERY: &str = "x-github-delivery";
const HEADER_X_GITEA_DELIVERY: &str = "x-gitea-delivery";
const HEADER_X_GITLAB_EVENT_UUID: &str = "x-gitlab-event-uuid";
const HEADER_X_GITLAB_WEBHOOK_UUID: &str = "x-gitlab-webhook-uuid";

const MAX_EXTERNAL_DELIVERY_ID_LEN: usize = 128;
const MAX_EVENT_KIND_LEN: usize = 64;
const MAX_REF_NAME_LEN: usize = 256;
const MAX_ACTOR_LOGIN_LEN: usize = 128;
const MAX_COMMIT_MSG_SUMMARY_LEN: usize = 512;
const MAX_PR_TITLE_SUMMARY_LEN: usize = 256;

const DELIVERY_COLS: &str = "id, workspace_id, provider_id, external_delivery_id, event_kind, \
    repo_full_name, ref_name, commit_sha, actor_login, signature_valid, \
    linked_deploy_app_id, linked_release_id, status, payload_summary_json, received_at";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WebhookEventCategory {
    Push,
    PullRequest,
    Ping,
    Other,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListGitDeliveriesQuery {
    #[serde(default)]
    pub provider_id: Option<Uuid>,
    #[serde(default)]
    pub repo: Option<String>,
    #[serde(default)]
    pub status: Option<GitDeliveryStatus>,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<u16>,
}

fn uniform_unauth() -> AppError {
    AppError::new(
        ErrorCode::Unauthorized,
        "invalid git hub webhook credentials",
    )
}

fn compute_hmac_sha256(secret: &[u8], body: &[u8]) -> Option<[u8; 32]> {
    let mut mac = HmacSha256::new_from_slice(secret).ok()?;
    mac.update(body);
    let out = mac.finalize().into_bytes();
    let mut arr = [0_u8; 32];
    arr.copy_from_slice(&out);
    Some(arr)
}

fn verify_hmac_hex(expected_mac: &[u8; 32], hex_sig: &str) -> bool {
    if hex_sig.len() != 64 {
        return false;
    }
    let Ok(provided) = hex::decode(hex_sig) else {
        return false;
    };
    expected_mac.as_slice().ct_eq(provided.as_slice()).into()
}

/// Strictly authenticates inbound webhooks per `GitProviderKind` (ZERO cross-scheme fallback).
/// Returns the canonical `HMAC-SHA256(secret, body)` bytes for replay deduplication on success.
pub(crate) fn verify_provider_webhook_auth(
    kind: GitProviderKind,
    headers: &HeaderMap,
    secret: &[u8],
    body: &[u8],
) -> Option<[u8; 32]> {
    if secret.is_empty() {
        return None;
    }
    let expected_mac = compute_hmac_sha256(secret, body)?;
    match kind {
        GitProviderKind::Github => {
            let sig = headers
                .get(HEADER_X_HUB_SIGNATURE_256)
                .and_then(|v| v.to_str().ok())?;
            let hex_part = sig.trim().strip_prefix("sha256=")?;
            verify_hmac_hex(&expected_mac, hex_part).then_some(expected_mac)
        }
        GitProviderKind::Gitea => {
            if let Some(sig) = headers
                .get(HEADER_X_HUB_SIGNATURE_256)
                .and_then(|v| v.to_str().ok())
            {
                let hex_part = sig.trim().strip_prefix("sha256=")?;
                return verify_hmac_hex(&expected_mac, hex_part).then_some(expected_mac);
            }
            let sig = headers
                .get(HEADER_X_GITEA_SIGNATURE)
                .and_then(|v| v.to_str().ok())?;
            let trimmed = sig.trim();
            let hex_part = trimmed.strip_prefix("sha256=").unwrap_or(trimmed);
            verify_hmac_hex(&expected_mac, hex_part).then_some(expected_mac)
        }
        GitProviderKind::Gitlab => {
            let token = headers
                .get(HEADER_X_GITLAB_TOKEN)
                .and_then(|v| v.to_str().ok())?;
            let provided = token.trim().as_bytes();
            if provided.is_empty() {
                return None;
            }
            let h_provided = Sha256::digest(provided);
            let h_expected = Sha256::digest(secret);
            bool::from(h_provided.as_slice().ct_eq(h_expected.as_slice())).then_some(expected_mac)
        }
    }
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn extract_external_delivery_id(
    kind: GitProviderKind,
    headers: &HeaderMap,
) -> Result<Option<String>, AppError> {
    let raw = match kind {
        GitProviderKind::Github => header_str(headers, HEADER_X_GITHUB_DELIVERY),
        GitProviderKind::Gitea => header_str(headers, HEADER_X_GITEA_DELIVERY)
            .or_else(|| header_str(headers, HEADER_X_GITHUB_DELIVERY)),
        GitProviderKind::Gitlab => header_str(headers, HEADER_X_GITLAB_EVENT_UUID)
            .or_else(|| header_str(headers, HEADER_X_GITLAB_WEBHOOK_UUID)),
    };
    let Some(val) = raw else {
        return Ok(None);
    };
    if val.len() > MAX_EXTERNAL_DELIVERY_ID_LEN || val.chars().any(char::is_control) {
        return Err(bad_in("invalid webhook delivery ID header"));
    }
    Ok(Some(val.to_owned()))
}

fn normalize_event_kind(
    kind: GitProviderKind,
    headers: &HeaderMap,
    payload: &Value,
) -> (String, WebhookEventCategory) {
    let raw = match kind {
        GitProviderKind::Github => header_str(headers, HEADER_X_GITHUB_EVENT),
        GitProviderKind::Gitea => header_str(headers, HEADER_X_GITEA_EVENT)
            .or_else(|| header_str(headers, HEADER_X_GITHUB_EVENT)),
        GitProviderKind::Gitlab => header_str(headers, HEADER_X_GITLAB_EVENT).or_else(|| {
            payload
                .get("object_kind")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        }),
    }
    .unwrap_or("unknown");

    let lower = raw.to_ascii_lowercase();
    match lower.as_str() {
        "push" | "push hook" => ("push".to_owned(), WebhookEventCategory::Push),
        "tag push hook" | "tag_push" => ("tag_push".to_owned(), WebhookEventCategory::Push),
        "pull_request" | "merge_request" | "merge request hook" => (
            if kind == GitProviderKind::Gitlab {
                "merge_request".to_owned()
            } else {
                "pull_request".to_owned()
            },
            WebhookEventCategory::PullRequest,
        ),
        "ping" => ("ping".to_owned(), WebhookEventCategory::Ping),
        other => {
            let mut clean = String::with_capacity(other.len().min(MAX_EVENT_KIND_LEN));
            for ch in other.chars() {
                if clean.len() >= MAX_EVENT_KIND_LEN {
                    break;
                }
                if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.') {
                    clean.push(ch);
                } else if ch == ' ' {
                    clean.push('_');
                }
            }
            let event_name = if clean.is_empty() {
                "unknown".to_owned()
            } else {
                clean
            };
            (event_name, WebhookEventCategory::Other)
        }
    }
}

fn truncate_redacted(raw: &str, max_bytes: usize) -> String {
    let clean = InStreamRedactor::redact_str(raw).replace('\0', "");
    if clean.len() <= max_bytes {
        return clean;
    }
    let mut end = max_bytes;
    while end > 0 && !clean.is_char_boundary(end) {
        end -= 1;
    }
    clean[..end].to_owned()
}

struct ParsedWebhookMetadata {
    event_kind: String,
    category: WebhookEventCategory,
    repo_full_name: Option<String>,
    ref_name: Option<String>,
    commit_sha: Option<String>,
    actor_login: Option<String>,
    ref_deleted: bool,
    changed_paths: ExtractedChangedPaths,
    payload_summary: Value,
}

struct SummaryFields<'a> {
    event_kind: &'a str,
    category: WebhookEventCategory,
    repo_full_name: Option<&'a str>,
    ref_name: Option<&'a str>,
    commit_sha: Option<&'a str>,
    actor_login: Option<&'a str>,
    ref_deleted: bool,
    changed_paths: &'a ExtractedChangedPaths,
}

fn parse_webhook_metadata(
    kind: GitProviderKind,
    headers: &HeaderMap,
    payload: &Value,
) -> ParsedWebhookMetadata {
    let (event_kind, category) = normalize_event_kind(kind, headers, payload);

    let repo_raw = payload
        .get("repository")
        .and_then(|r| r.get("full_name"))
        .and_then(Value::as_str)
        .or_else(|| {
            payload
                .get("project")
                .and_then(|p| p.get("path_with_namespace"))
                .and_then(Value::as_str)
        });
    let repo_full_name = repo_raw.and_then(|r| validate_repo_full_name(r.trim()).ok());

    let ref_name = payload
        .get("ref")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))
        .map(|s| truncate_redacted(s, MAX_REF_NAME_LEN));

    let commit_sha = payload
        .get("after")
        .and_then(Value::as_str)
        .or_else(|| payload.get("checkout_sha").and_then(Value::as_str))
        .or_else(|| {
            payload
                .get("head_commit")
                .and_then(|c| c.get("id"))
                .and_then(Value::as_str)
        })
        .or_else(|| {
            payload
                .get("pull_request")
                .and_then(|p| p.get("head"))
                .and_then(|h| h.get("sha"))
                .and_then(Value::as_str)
        })
        .or_else(|| {
            payload
                .get("object_attributes")
                .and_then(|o| o.get("last_commit"))
                .and_then(|c| c.get("id"))
                .and_then(Value::as_str)
        })
        .map(str::trim)
        .filter(|sha| validate_commit_sha(sha).is_ok() && !sha.bytes().all(|b| b == b'0'))
        .map(str::to_owned);

    let actor_login = payload
        .get("sender")
        .and_then(|s| s.get("login").or_else(|| s.get("username")))
        .and_then(Value::as_str)
        .or_else(|| payload.get("user_username").and_then(Value::as_str))
        .or_else(|| {
            payload
                .get("user")
                .and_then(|u| u.get("username").or_else(|| u.get("login")))
                .and_then(Value::as_str)
        })
        .or_else(|| {
            payload
                .get("pusher")
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
        })
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))
        .map(|s| truncate_redacted(s, MAX_ACTOR_LOGIN_LEN));

    let after_is_all_zero = payload
        .get("after")
        .and_then(Value::as_str)
        .map(str::trim)
        .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b == b'0'));
    let deleted_flag = payload.get("deleted").and_then(Value::as_bool) == Some(true);
    let ref_deleted = category == WebhookEventCategory::Push
        && (deleted_flag || (after_is_all_zero && commit_sha.is_none()));

    let changed_paths = if category == WebhookEventCategory::Push && !ref_deleted {
        extract_push_changed_paths(payload)
    } else {
        ExtractedChangedPaths::default()
    };

    let payload_summary = build_sanitized_summary(
        SummaryFields {
            event_kind: &event_kind,
            category,
            repo_full_name: repo_full_name.as_deref(),
            ref_name: ref_name.as_deref(),
            commit_sha: commit_sha.as_deref(),
            actor_login: actor_login.as_deref(),
            ref_deleted,
            changed_paths: &changed_paths,
        },
        payload,
    );

    ParsedWebhookMetadata {
        event_kind,
        category,
        repo_full_name,
        ref_name,
        commit_sha,
        actor_login,
        ref_deleted,
        changed_paths,
        payload_summary,
    }
}

fn build_sanitized_summary(fields: SummaryFields<'_>, payload: &Value) -> Value {
    let mut map = Map::new();
    map.insert(
        "event".to_owned(),
        Value::String(fields.event_kind.to_owned()),
    );
    if let Some(action) = payload.get("action").and_then(Value::as_str) {
        map.insert(
            "action".to_owned(),
            Value::String(truncate_redacted(action, 64)),
        );
    }
    if let Some(repo) = fields.repo_full_name {
        map.insert("repository".to_owned(), Value::String(repo.to_owned()));
    }
    if let Some(r) = fields.ref_name {
        map.insert("ref".to_owned(), Value::String(r.to_owned()));
    }
    if let Some(sha) = fields.commit_sha {
        map.insert("commit_sha".to_owned(), Value::String(sha.to_owned()));
    }
    if let Some(actor) = fields.actor_login {
        map.insert("actor".to_owned(), Value::String(actor.to_owned()));
    }
    if let Some(msg) = payload
        .get("head_commit")
        .and_then(|c| c.get("message"))
        .and_then(Value::as_str)
        .or_else(|| {
            payload
                .get("commits")
                .and_then(Value::as_array)
                .and_then(|arr| arr.last())
                .and_then(|c| c.get("message"))
                .and_then(Value::as_str)
        })
    {
        map.insert(
            "head_commit_message".to_owned(),
            Value::String(truncate_redacted(msg, MAX_COMMIT_MSG_SUMMARY_LEN)),
        );
    }
    if let Some(commits) = payload.get("commits").and_then(Value::as_array) {
        map.insert(
            "commits_count".to_owned(),
            Value::from(commits.len() as u64),
        );
    }
    if let Some(pr) = payload
        .get("pull_request")
        .or_else(|| payload.get("object_attributes"))
    {
        if let Some(num) = pr
            .get("number")
            .or_else(|| pr.get("iid"))
            .and_then(Value::as_u64)
        {
            map.insert("pr_number".to_owned(), Value::from(num));
        }
        if let Some(title) = pr.get("title").and_then(Value::as_str) {
            map.insert(
                "pr_title".to_owned(),
                Value::String(truncate_redacted(title, MAX_PR_TITLE_SUMMARY_LEN)),
            );
        }
        if let Some(st) = pr.get("state").and_then(Value::as_str) {
            map.insert(
                "pr_state".to_owned(),
                Value::String(truncate_redacted(st, 32)),
            );
        }
    }

    if fields.category == WebhookEventCategory::Push {
        if fields.ref_deleted {
            map.insert("ref_deleted".to_owned(), Value::Bool(true));
        } else {
            let capped: Vec<Value> = fields
                .changed_paths
                .paths
                .iter()
                .take(MAX_PERSISTED_CHANGED_PATHS)
                .map(|p| Value::String(p.clone()))
                .collect();
            let persisted_trunc = fields.changed_paths.truncated
                || fields.changed_paths.paths.len() > MAX_PERSISTED_CHANGED_PATHS;
            map.insert("changed_paths".to_owned(), Value::Array(capped));
            map.insert("paths_truncated".to_owned(), Value::Bool(persisted_trunc));
        }
    }

    let mut summary = Value::Object(map);
    if serde_json::to_vec(&summary)
        .map(|b| b.len() <= MAX_GIT_WEBHOOK_PAYLOAD_SUMMARY_BYTES)
        .unwrap_or(false)
    {
        return summary;
    }
    if let Value::Object(ref mut obj) = summary {
        obj.insert("changed_paths".to_owned(), Value::Array(Vec::new()));
        obj.insert("paths_truncated".to_owned(), Value::Bool(true));
        if serde_json::to_vec(&summary)
            .map(|b| b.len() <= MAX_GIT_WEBHOOK_PAYLOAD_SUMMARY_BYTES)
            .unwrap_or(false)
        {
            return summary;
        }
    }
    let mut fallback = json!({
        "event": fields.event_kind,
        "repository": fields.repo_full_name,
        "ref": fields.ref_name,
        "commit_sha": fields.commit_sha,
        "paths_truncated": true,
        "truncated": true,
    });
    if fields.ref_deleted
        && let Value::Object(ref mut obj) = fallback
    {
        obj.insert("ref_deleted".to_owned(), Value::Bool(true));
    }
    fallback
}

async fn release_dedup_leases(pool: &PgPool, leases: &[(String, Uuid)]) {
    for (key, owner) in leases {
        if let Err(err) = release_lease_async(pool, key, *owner).await {
            tracing::warn!(error = ?err, dedup_key = %key, "failed releasing git_hub webhook dedup lease");
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn insert_delivery_row_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    ws_id: WorkspaceId,
    provider_id: Uuid,
    external_delivery_id: Option<&str>,
    meta: &ParsedWebhookMetadata,
    linked_deploy_app_id: Option<Uuid>,
    linked_release_id: Option<Uuid>,
    status: GitDeliveryStatus,
    payload_summary: &Value,
) -> Result<Option<Uuid>, AppError> {
    let row: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO git_webhook_deliveries \
         (workspace_id, provider_id, external_delivery_id, event_kind, repo_full_name, \
          ref_name, commit_sha, actor_login, signature_valid, linked_deploy_app_id, \
          linked_release_id, status, payload_summary_json) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, true, $9, $10, $11, $12) \
         ON CONFLICT (workspace_id, provider_id, external_delivery_id) \
         WHERE external_delivery_id IS NOT NULL DO NOTHING \
         RETURNING id",
    )
    .bind(ws_id.as_uuid())
    .bind(provider_id)
    .bind(external_delivery_id)
    .bind(&meta.event_kind)
    .bind(&meta.repo_full_name)
    .bind(&meta.ref_name)
    .bind(&meta.commit_sha)
    .bind(&meta.actor_login)
    .bind(linked_deploy_app_id)
    .bind(linked_release_id)
    .bind(status.as_str())
    .bind(sqlx::types::Json(payload_summary))
    .fetch_optional(&mut **tx)
    .await?;
    Ok(row)
}

fn outcome_for_status(status: GitDeliveryStatus) -> GitHubWebhookOutcome {
    match status {
        GitDeliveryStatus::Received => GitHubWebhookOutcome::Received,
        GitDeliveryStatus::Matched => GitHubWebhookOutcome::Matched,
        GitDeliveryStatus::DeployQueued => GitHubWebhookOutcome::DeployQueued,
        GitDeliveryStatus::ApprovalPending => GitHubWebhookOutcome::ApprovalPending,
        GitDeliveryStatus::Ignored => GitHubWebhookOutcome::Ignored,
        GitDeliveryStatus::Duplicate => GitHubWebhookOutcome::Duplicate,
        GitDeliveryStatus::Failed => GitHubWebhookOutcome::Failed,
    }
}

/// Unauthenticated per-provider signed webhook ingest (`POST /api/v1/git-hub/webhooks/{workspace_id}/{provider_id}/ingest`).
#[tracing::instrument(skip(state, headers, body), fields(workspace_id = %workspace_id, provider_id = %provider_id))]
pub async fn ingest_provider_webhook(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    Path((workspace_id, provider_id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, AppError> {
    let client_ip = ip_addr.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    if let Err(err) = state.gitops_rl.check(client_ip, provider_id) {
        state
            .http_metrics
            .record_git_hub_webhook(GitHubWebhookOutcome::Rejected);
        return Err(err);
    }
    if body.len() > MAX_GIT_WEBHOOK_BODY_BYTES {
        state
            .http_metrics
            .record_git_hub_webhook(GitHubWebhookOutcome::Rejected);
        return Err(bad_in(format!(
            "webhook body exceeds {MAX_GIT_WEBHOOK_BODY_BYTES} byte limit"
        )));
    }

    let ws_id = WorkspaceId::from_uuid(workspace_id);

    // Phase 1: Short read TX fetches provider kind and encrypted webhook secret.
    // Missing provider returns uniform 401 with ZERO DB writes.
    let (provider_kind, secret_ct) = {
        let mut tx = begin_workspace_tx(&state.pool, ws_id).await?;
        let row = sqlx::query(
            "SELECT provider_kind, webhook_secret_ciphertext \
             FROM git_providers WHERE workspace_id = $1 AND id = $2",
        )
        .bind(workspace_id)
        .bind(provider_id)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        let Some(row) = row else {
            state
                .http_metrics
                .record_git_hub_webhook(GitHubWebhookOutcome::Rejected);
            return Err(uniform_unauth());
        };
        let kind_raw: String = row.try_get("provider_kind")?;
        let kind = kind_raw.parse::<GitProviderKind>().map_err(|_| {
            AppError::new(
                ErrorCode::InternalError,
                format!("corrupt git_providers.provider_kind '{kind_raw}'"),
            )
        })?;
        (
            kind,
            row.try_get::<Vec<u8>, _>("webhook_secret_ciphertext")?,
        )
    };

    // Phase 2: Decrypt secret and authenticate strictly per `provider_kind` outside any DB TX.
    let secret_plain = state
        .crypto
        .decrypt(ws_id, &webhook_secret_aad(provider_id), &secret_ct)
        .await
        .map_err(|_| {
            state
                .http_metrics
                .record_git_hub_webhook(GitHubWebhookOutcome::Rejected);
            uniform_unauth()
        })?;
    let Some(verified_mac) =
        verify_provider_webhook_auth(provider_kind, &headers, &secret_plain, &body)
    else {
        state
            .http_metrics
            .record_git_hub_webhook(GitHubWebhookOutcome::Rejected);
        return Err(uniform_unauth());
    };

    let payload: Value = serde_json::from_slice(&body).map_err(|err| {
        state
            .http_metrics
            .record_git_hub_webhook(GitHubWebhookOutcome::Rejected);
        bad_in(format!("webhook body must be valid JSON: {err}"))
    })?;
    let external_delivery_id =
        extract_external_delivery_id(provider_kind, &headers).inspect_err(|_| {
            state
                .http_metrics
                .record_git_hub_webhook(GitHubWebhookOutcome::Rejected);
        })?;
    let meta = parse_webhook_metadata(provider_kind, &headers, &payload);

    // Phase 3a: Dual atomic replay dedup (HMAC body digest + optional external delivery ID).
    let dedup_ttl = state.config.deploy.webhook_dedup_ttl;
    let sig_digest = sha256_hex(&verified_mac);
    let sig_key = webhook_sig_dedup_key(ws_id, provider_id, &sig_digest);
    let sig_owner = Uuid::new_v4();

    let mut acquired_dedups: Vec<(String, Uuid)> = Vec::with_capacity(2);
    if !try_acquire_lease_async(&state.pool, &sig_key, sig_owner, dedup_ttl).await? {
        state
            .http_metrics
            .record_git_hub_webhook(GitHubWebhookOutcome::Duplicate);
        return Ok((
            StatusCode::OK,
            ok_json(
                &req_id,
                GitWebhookIngestResponse {
                    delivery_id: None,
                    provider_id,
                    status: GitDeliveryStatus::Duplicate,
                    event_kind: meta.event_kind,
                    linked_deploy_app_id: None,
                    linked_release_id: None,
                    approval_request_id: None,
                },
            ),
        ));
    }
    acquired_dedups.push((sig_key, sig_owner));

    if let Some(ref ext_id) = external_delivery_id {
        let ext_key = webhook_delivery_dedup_key(ws_id, provider_id, ext_id);
        let ext_owner = Uuid::new_v4();
        if !try_acquire_lease_async(&state.pool, &ext_key, ext_owner, dedup_ttl).await? {
            release_dedup_leases(&state.pool, &acquired_dedups).await;
            state
                .http_metrics
                .record_git_hub_webhook(GitHubWebhookOutcome::Duplicate);
            return Ok((
                StatusCode::OK,
                ok_json(
                    &req_id,
                    GitWebhookIngestResponse {
                        delivery_id: None,
                        provider_id,
                        status: GitDeliveryStatus::Duplicate,
                        event_kind: meta.event_kind,
                        linked_deploy_app_id: None,
                        linked_release_id: None,
                        approval_request_id: None,
                    },
                ),
            ));
        }
        acquired_dedups.push((ext_key, ext_owner));
    }

    // Phase 3b: Strict lock order (`git_providers FOR KEY SHARE -> deploy_apps -> git_webhook_deliveries -> change_requests -> audit_chain_state`).
    struct ReadyAppDeploy {
        app: DeployAppDto,
        creator_auth: crate::auth::AuthUser,
        creator_policy: crate::auth::PolicyEngine,
    }
    struct QueuedApproval {
        app: DeployAppDto,
        approval_id: Uuid,
        reason: String,
    }
    enum IngestDecision {
        Duplicate,
        Recorded {
            delivery_id: Uuid,
            status: GitDeliveryStatus,
            linked_app_id: Option<Uuid>,
        },
        FanOut {
            delivery_id: Uuid,
            ref_value: String,
            matched_app_ids: Vec<Uuid>,
            matched_only_count: usize,
            approvals: Vec<QueuedApproval>,
            ready_to_deploy: Vec<ReadyAppDeploy>,
            summary: Value,
            primary_app_id: Option<Uuid>,
        },
    }

    let decision_res: Result<IngestDecision, AppError> = async {
        let mut tx = begin_workspace_tx(&state.pool, ws_id).await?;
        let prov_alive: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM git_providers WHERE workspace_id = $1 AND id = $2 FOR KEY SHARE",
        )
        .bind(workspace_id)
        .bind(provider_id)
        .fetch_optional(&mut *tx)
        .await?;
        if prov_alive.is_none() {
            tx.rollback().await?;
            state
                .http_metrics
                .record_git_hub_webhook(GitHubWebhookOutcome::Rejected);
            return Err(uniform_unauth());
        }
        if meta.category != WebhookEventCategory::Push {
            let inserted = insert_delivery_row_in_tx(
                &mut tx,
                ws_id,
                provider_id,
                external_delivery_id.as_deref(),
                &meta,
                None,
                None,
                GitDeliveryStatus::Received,
                &meta.payload_summary,
            )
            .await?;
            tx.commit().await?;
            return Ok(match inserted {
                Some(delivery_id) => IngestDecision::Recorded {
                    delivery_id,
                    status: GitDeliveryStatus::Received,
                    linked_app_id: None,
                },
                None => IngestDecision::Duplicate,
            });
        }

        let parsed_target = (!meta.ref_deleted)
            .then(|| {
                meta.repo_full_name
                    .as_deref()
                    .zip(parse_push_ref_target(meta.ref_name.as_deref()))
            })
            .flatten();
        let Some((repo, target)) = parsed_target else {
            let inserted = insert_delivery_row_in_tx(
                &mut tx,
                ws_id,
                provider_id,
                external_delivery_id.as_deref(),
                &meta,
                None,
                None,
                GitDeliveryStatus::Ignored,
                &meta.payload_summary,
            )
            .await?;
            tx.commit().await?;
            return Ok(match inserted {
                Some(delivery_id) => IngestDecision::Recorded {
                    delivery_id,
                    status: GitDeliveryStatus::Ignored,
                    linked_app_id: None,
                },
                None => IngestDecision::Duplicate,
            });
        };

        let candidates =
            load_candidate_deploy_apps_in_tx(&mut tx, ws_id, provider_id, repo, target, true)
                .await?;
        let matched: Vec<_> = candidates
            .into_iter()
            .filter(|(app, _)| app_matches_push_target(app, target, &meta.changed_paths))
            .collect();
        if matched.is_empty() {
            let inserted = insert_delivery_row_in_tx(
                &mut tx,
                ws_id,
                provider_id,
                external_delivery_id.as_deref(),
                &meta,
                None,
                None,
                GitDeliveryStatus::Ignored,
                &meta.payload_summary,
            )
            .await?;
            tx.commit().await?;
            return Ok(match inserted {
                Some(delivery_id) => IngestDecision::Recorded {
                    delivery_id,
                    status: GitDeliveryStatus::Ignored,
                    linked_app_id: None,
                },
                None => IngestDecision::Duplicate,
            });
        }

        let ref_value = target.ref_value().to_owned();
        let matched_app_ids: Vec<Uuid> = matched.iter().map(|(a, _)| a.id).collect();
        let mut matched_only_ids: Vec<Uuid> = Vec::new();
        let mut needs_approval: Vec<(DeployAppDto, common::UserId)> = Vec::new();
        let mut ready_to_deploy: Vec<ReadyAppDeploy> = Vec::new();
        let mut bridge_errors: Vec<String> = Vec::new();

        for (app, eff_cluster) in matched {
            if !app.auto_deploy {
                matched_only_ids.push(app.id);
                continue;
            }
            match verify_active_deploy_creator_in_tx(&mut tx, ws_id, &app, eff_cluster).await {
                Ok((creator_auth, creator_policy)) => {
                    if app.require_approval || app.is_privileged_config() {
                        needs_approval.push((app, creator_auth.user_id));
                    } else {
                        ready_to_deploy.push(ReadyAppDeploy {
                            app,
                            creator_auth,
                            creator_policy,
                        });
                    }
                }
                Err(err) => {
                    bridge_errors.push(truncate_redacted(err.message(), 160));
                }
            }
        }

        let primary_app_id = ready_to_deploy
            .first()
            .map(|r| r.app.id)
            .or_else(|| needs_approval.first().map(|(a, _)| a.id))
            .or_else(|| matched_only_ids.first().copied())
            .or_else(|| matched_app_ids.first().copied());
        let initial_status = if !ready_to_deploy.is_empty() || !matched_only_ids.is_empty() {
            GitDeliveryStatus::Matched
        } else if !needs_approval.is_empty() {
            GitDeliveryStatus::ApprovalPending
        } else {
            GitDeliveryStatus::Failed
        };
        let mut summary = meta.payload_summary.clone();
        if let Some(first_err) = bridge_errors.first()
            && let Value::Object(ref mut obj) = summary
        {
            obj.insert("bridge_error".to_owned(), Value::String(first_err.clone()));
        }

        let inserted = insert_delivery_row_in_tx(
            &mut tx,
            ws_id,
            provider_id,
            external_delivery_id.as_deref(),
            &meta,
            primary_app_id,
            None,
            initial_status,
            &summary,
        )
        .await?;
        let Some(delivery_id) = inserted else {
            tx.commit().await?;
            return Ok(IngestDecision::Duplicate);
        };

        if !matched_only_ids.is_empty() {
            sqlx::query(
                "UPDATE deploy_apps SET last_webhook_at = now(), updated_at = now() \
                 WHERE workspace_id = $1 AND id = ANY($2)",
            )
            .bind(workspace_id)
            .bind(&matched_only_ids)
            .execute(&mut *tx)
            .await?;
        }
        let mut approvals = Vec::with_capacity(needs_approval.len());
        for (app, creator_id) in needs_approval {
            let (approval_id, reason) = queue_webhook_approval_in_tx(
                &mut tx,
                &state,
                &req_id,
                ip_addr,
                &app,
                creator_id,
                &ref_value,
                meta.commit_sha.as_deref(),
            )
            .await?;
            approvals.push(QueuedApproval {
                app,
                approval_id,
                reason,
            });
        }
        tx.commit().await?;
        Ok(IngestDecision::FanOut {
            delivery_id,
            ref_value,
            matched_app_ids,
            matched_only_count: matched_only_ids.len(),
            approvals,
            ready_to_deploy,
            summary,
            primary_app_id,
        })
    }
    .await;

    let decision = match decision_res {
        Ok(d) => d,
        Err(err) => {
            release_dedup_leases(&state.pool, &acquired_dedups).await;
            return Err(err);
        }
    };

    match decision {
        IngestDecision::Duplicate => {
            state
                .http_metrics
                .record_git_hub_webhook(GitHubWebhookOutcome::Duplicate);
            Ok((
                StatusCode::OK,
                ok_json(
                    &req_id,
                    GitWebhookIngestResponse {
                        delivery_id: None,
                        provider_id,
                        status: GitDeliveryStatus::Duplicate,
                        event_kind: meta.event_kind,
                        linked_deploy_app_id: None,
                        linked_release_id: None,
                        approval_request_id: None,
                    },
                ),
            ))
        }
        IngestDecision::Recorded {
            delivery_id,
            status,
            linked_app_id,
        } => {
            state
                .http_metrics
                .record_git_hub_webhook(outcome_for_status(status));
            Ok((
                StatusCode::OK,
                ok_json(
                    &req_id,
                    GitWebhookIngestResponse {
                        delivery_id: Some(delivery_id),
                        provider_id,
                        status,
                        event_kind: meta.event_kind,
                        linked_deploy_app_id: linked_app_id,
                        linked_release_id: None,
                        approval_request_id: None,
                    },
                ),
            ))
        }
        IngestDecision::FanOut {
            delivery_id,
            ref_value,
            matched_app_ids,
            matched_only_count,
            approvals,
            ready_to_deploy,
            mut summary,
            primary_app_id,
        } => {
            for qa in &approvals {
                dispatch_telegram_approval_prompt(
                    &state,
                    qa.app.workspace_id,
                    qa.approval_id,
                    ACTION_DEPLOY_APP_TRIGGER,
                    &qa.app.id.to_string(),
                    Some(&qa.reason),
                )
                .await;
            }
            let mut triggered: Vec<(Uuid, Uuid)> = Vec::with_capacity(ready_to_deploy.len());
            for item in ready_to_deploy {
                let app_id = item.app.id;
                match enqueue_and_spawn_deploy(
                    &state,
                    EnqueueDeployParams {
                        app: item.app,
                        policy: item.creator_policy,
                        actor_user_id: item.creator_auth.user_id,
                        request_id: req_id.as_uuid(),
                        ip_addr,
                        trigger_kind: DeployTriggerKind::Webhook,
                        branch: ref_value.clone(),
                        mode: DeployExecMode::Build {
                            pinned_commit_sha: meta.commit_sha.clone(),
                        },
                        rollback_from_release_id: None,
                        registry_ids: Vec::new(),
                        update_last_webhook_at: true,
                        audit_action: "git_hub.webhook.deploy_triggered",
                        gov: DeployGovContext::WebhookUnauthenticated,
                    },
                )
                .await
                {
                    Ok(release) => triggered.push((app_id, release.id)),
                    Err(err) => {
                        tracing::warn!(
                            error = %err.message(),
                            %delivery_id,
                            %app_id,
                            "git_hub webhook matched deploy app but enqueue failed"
                        );
                    }
                }
            }

            let (final_status, http_status) = if !triggered.is_empty() {
                (GitDeliveryStatus::DeployQueued, StatusCode::ACCEPTED)
            } else if !approvals.is_empty() {
                (GitDeliveryStatus::ApprovalPending, StatusCode::ACCEPTED)
            } else if matched_only_count > 0 {
                (GitDeliveryStatus::Matched, StatusCode::OK)
            } else {
                (GitDeliveryStatus::Failed, StatusCode::OK)
            };
            let linked_app_id = triggered
                .first()
                .map(|(aid, _)| *aid)
                .or_else(|| approvals.first().map(|qa| qa.app.id))
                .or(primary_app_id);
            let linked_rel_id = triggered.first().map(|(_, rid)| *rid);
            let approval_req_id = approvals.first().map(|qa| qa.approval_id);

            let rel_ids: Vec<Uuid> = triggered.iter().map(|(_, rid)| *rid).collect();
            let app_ids_for_meta = matched_app_ids;
            let appr_ids: Vec<Uuid> = approvals.iter().map(|qa| qa.approval_id).collect();
            let mut enriched = summary.clone();
            if let Value::Object(ref mut obj) = enriched {
                obj.insert("matched_app_ids".to_owned(), json!(&app_ids_for_meta));
                obj.insert("matched_count".to_owned(), json!(app_ids_for_meta.len()));
                obj.insert("triggered_release_ids".to_owned(), json!(&rel_ids));
                obj.insert("triggered_count".to_owned(), json!(rel_ids.len()));
                if !appr_ids.is_empty() {
                    obj.insert("approval_request_ids".to_owned(), json!(&appr_ids));
                }
            }
            if serde_json::to_vec(&enriched)
                .map(|b| b.len() <= MAX_GIT_WEBHOOK_PAYLOAD_SUMMARY_BYTES)
                .unwrap_or(false)
            {
                summary = enriched;
            }

            let mut tx = begin_workspace_tx(&state.pool, ws_id).await?;
            sqlx::query(
                "UPDATE git_webhook_deliveries \
                 SET status = $3, linked_deploy_app_id = $4, linked_release_id = $5, \
                     payload_summary_json = $6 \
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(workspace_id)
            .bind(delivery_id)
            .bind(final_status.as_str())
            .bind(linked_app_id)
            .bind(linked_rel_id)
            .bind(sqlx::types::Json(&summary))
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;

            state
                .http_metrics
                .record_git_hub_webhook(outcome_for_status(final_status));
            Ok((
                http_status,
                ok_json(
                    &req_id,
                    GitWebhookIngestResponse {
                        delivery_id: Some(delivery_id),
                        provider_id,
                        status: final_status,
                        event_kind: meta.event_kind,
                        linked_deploy_app_id: linked_app_id,
                        linked_release_id: linked_rel_id,
                        approval_request_id: approval_req_id,
                    },
                ),
            ))
        }
    }
}

fn row_to_delivery_dto(row: &sqlx::postgres::PgRow) -> Result<GitWebhookDeliveryDto, AppError> {
    let status_raw: String = row.try_get("status")?;
    let status = status_raw.parse::<GitDeliveryStatus>().map_err(|_| {
        AppError::new(
            ErrorCode::InternalError,
            format!("corrupt git_webhook_deliveries.status '{status_raw}'"),
        )
    })?;
    Ok(GitWebhookDeliveryDto {
        id: row.try_get("id")?,
        workspace_id: WorkspaceId::from_uuid(row.try_get("workspace_id")?),
        provider_id: row.try_get("provider_id")?,
        external_delivery_id: row.try_get("external_delivery_id")?,
        event_kind: row.try_get("event_kind")?,
        repo_full_name: row.try_get("repo_full_name")?,
        ref_name: row.try_get("ref_name")?,
        commit_sha: row.try_get("commit_sha")?,
        actor_login: row.try_get("actor_login")?,
        signature_valid: row.try_get("signature_valid")?,
        linked_deploy_app_id: row.try_get("linked_deploy_app_id")?,
        linked_release_id: row.try_get("linked_release_id")?,
        status,
        payload_summary_json: row.try_get("payload_summary_json")?,
        received_at: row.try_get("received_at")?,
    })
}

/// `GET /api/v1/git-hub/deliveries` (`github:manage`, keyset paginated, per-provider scoped).
#[tracing::instrument(skip(state, ctx, query), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn list_deliveries(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    query: Result<Query<ListGitDeliveriesQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    let Query(q) = query.map_err(|e| bad_in(format!("invalid query parameters: {e}")))?;
    if let Some(pid) = q.provider_id {
        ctx.policy
            .require_git_provider(Capability::GithubManage, pid, WorkspaceRole::Operator)?;
    } else {
        ctx.policy
            .require_any_scope(Capability::GithubManage, WorkspaceRole::Operator)?;
    }
    let limit = clamp_limit(q.limit)?;
    let cursor = match q.cursor.as_deref() {
        Some(raw) => {
            let decoded = PageCursor::decode(raw)?;
            let ts = decoded.ts.ok_or_else(|| {
                DomainError::InvalidCursor("cursor missing received_at timestamp".to_owned())
            })?;
            Some((ts, decoded.id))
        }
        None => None,
    };
    let repo_filter = match q.repo.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(r) => {
            if r.len() > 256 || r.chars().any(char::is_control) {
                return Err(bad_in("repo filter must be <= 256 printable characters"));
            }
            Some(escape_like_pattern(&r.to_ascii_lowercase()))
        }
        None => None,
    };

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let allowed_provider_ids = if let Some(pid) = q.provider_id {
        vec![pid]
    } else {
        let ids = resolve_allowed_git_provider_ids_in_tx(&mut tx, &ctx.policy).await?;
        if ids.is_empty() {
            tx.commit().await?;
            return Ok(ok_json(
                &ctx.req_id,
                GitCursorListResponse::<GitWebhookDeliveryDto> {
                    items: Vec::new(),
                    next_cursor: None,
                },
            ));
        }
        ids
    };

    let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(format!(
        "SELECT {DELIVERY_COLS} FROM git_webhook_deliveries WHERE workspace_id = "
    ));
    qb.push_bind(ctx.ws.workspace_id.as_uuid());
    qb.push(" AND provider_id = ANY(");
    qb.push_bind(&allowed_provider_ids);
    qb.push(")");
    if let Some(status) = q.status {
        qb.push(" AND status = ");
        qb.push_bind(status.as_str());
    }
    if let Some(ref pat) = repo_filter {
        qb.push(" AND lower(COALESCE(repo_full_name, '')) LIKE ");
        qb.push_bind(pat);
        qb.push(" ESCAPE '\\'");
    }
    if let Some((cur_ts, cur_id)) = cursor {
        qb.push(" AND (received_at, id) < (");
        qb.push_bind(cur_ts);
        qb.push(", ");
        qb.push_bind(cur_id);
        qb.push(")");
    }
    qb.push(" ORDER BY received_at DESC, id DESC LIMIT ");
    qb.push_bind(i64::from(limit) + 1);

    let rows = qb.build().fetch_all(&mut *tx).await?;
    tx.commit().await?;

    let has_more = rows.len() > usize::from(limit);
    let mut items = Vec::with_capacity(rows.len().min(usize::from(limit)));
    for row in rows.into_iter().take(usize::from(limit)) {
        items.push(row_to_delivery_dto(&row)?);
    }
    let next_cursor = if has_more {
        items
            .last()
            .map(|dto| {
                PageCursor {
                    ts: Some(dto.received_at),
                    sort_key: None,
                    id: dto.id,
                }
                .encode()
            })
            .transpose()?
    } else {
        None
    };

    Ok(ok_json(
        &ctx.req_id,
        GitCursorListResponse { items, next_cursor },
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn sign_sha256_hex(secret: &[u8], body: &[u8]) -> String {
        let mac = compute_hmac_sha256(secret, body).unwrap();
        hex::encode(mac)
    }

    #[test]
    fn provider_webhook_auth_is_strictly_per_kind_with_zero_cross_scheme_fallback() {
        let secret = format!("{}_unit_wh_key", concat!("syn", "sec"));
        let body =
            br#"{"ref":"refs/heads/main","after":"0123456789abcdef0123456789abcdef01234567"}"#;
        let hex_sig = sign_sha256_hex(secret.as_bytes(), body);

        // GitHub accepts ONLY X-Hub-Signature-256: sha256=<hex>.
        let mut gh_ok = HeaderMap::new();
        gh_ok.insert(
            HEADER_X_HUB_SIGNATURE_256,
            HeaderValue::from_str(&format!("sha256={hex_sig}")).unwrap(),
        );
        assert!(
            verify_provider_webhook_auth(GitProviderKind::Github, &gh_ok, secret.as_bytes(), body)
                .is_some()
        );
        // Cross-scheme: GitLab provider MUST reject GitHub HMAC header.
        assert!(
            verify_provider_webhook_auth(GitProviderKind::Gitlab, &gh_ok, secret.as_bytes(), body)
                .is_none()
        );

        // GitLab accepts ONLY X-Gitlab-Token.
        let mut gl_ok = HeaderMap::new();
        gl_ok.insert(
            HEADER_X_GITLAB_TOKEN,
            HeaderValue::from_str(&secret).unwrap(),
        );
        assert!(
            verify_provider_webhook_auth(GitProviderKind::Gitlab, &gl_ok, secret.as_bytes(), body)
                .is_some()
        );
        // Cross-scheme: GitHub & Gitea providers MUST reject X-Gitlab-Token!
        assert!(
            verify_provider_webhook_auth(GitProviderKind::Github, &gl_ok, secret.as_bytes(), body)
                .is_none()
        );
        assert!(
            verify_provider_webhook_auth(GitProviderKind::Gitea, &gl_ok, secret.as_bytes(), body)
                .is_none()
        );

        // Gitea accepts X-Gitea-Signature (raw hex) OR X-Hub-Signature-256.
        let mut gitea_ok = HeaderMap::new();
        gitea_ok.insert(
            HEADER_X_GITEA_SIGNATURE,
            HeaderValue::from_str(&hex_sig).unwrap(),
        );
        assert!(
            verify_provider_webhook_auth(
                GitProviderKind::Gitea,
                &gitea_ok,
                secret.as_bytes(),
                body
            )
            .is_some()
        );
        // Cross-scheme: GitHub MUST reject X-Gitea-Signature.
        assert!(
            verify_provider_webhook_auth(
                GitProviderKind::Github,
                &gitea_ok,
                secret.as_bytes(),
                body
            )
            .is_none()
        );
    }

    #[test]
    fn webhook_metadata_extracts_branch_rejects_all_zero_sha_and_caps_summary() {
        let mut headers = HeaderMap::new();
        headers.insert(HEADER_X_GITHUB_EVENT, HeaderValue::from_static("push"));
        let payload = json!({
            "ref": "refs/heads/main",
            "after": "0000000000000000000000000000000000000000",
            "repository": { "full_name": "acme/api" },
            "sender": { "login": "octocat" },
            "head_commit": { "message": "a".repeat(2048) }
        });
        let meta = parse_webhook_metadata(GitProviderKind::Github, &headers, &payload);
        assert_eq!(meta.event_kind, "push");
        assert_eq!(meta.category, WebhookEventCategory::Push);
        assert_eq!(meta.repo_full_name.as_deref(), Some("acme/api"));
        assert_eq!(
            parse_push_ref_target(meta.ref_name.as_deref()),
            Some(super::super::path_glob::PushRefTarget::Branch("main"))
        );
        assert_eq!(meta.commit_sha, None);
        assert!(meta.ref_deleted);
        assert_eq!(meta.payload_summary["ref_deleted"], true);
        assert!(
            serde_json::to_vec(&meta.payload_summary).unwrap().len()
                <= MAX_GIT_WEBHOOK_PAYLOAD_SUMMARY_BYTES
        );
        let del_flag_meta = parse_webhook_metadata(
            GitProviderKind::Github,
            &headers,
            &json!({
                "ref": "refs/tags/v1.0.0",
                "deleted": true,
                "after": "1111111111111111111111111111111111111111",
                "repository": { "full_name": "acme/api" }
            }),
        );
        assert!(del_flag_meta.ref_deleted);
        assert_eq!(del_flag_meta.payload_summary["ref_deleted"], true);
    }
}
