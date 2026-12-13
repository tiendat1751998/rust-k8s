//! Stage 8 Milestone 8.2 — Dedicated GitHub / GitLab / Gitea Hub & Commit-to-Deploy Traceability.
//!
//! Enforces strict lock ordering (`workspaces -> git_providers -> deploy_apps -> deploy_releases
//! -> git_webhook_deliveries -> change_requests -> audit_chain_state`), `FORCE`-RLS tenancy,
//! zero DB transactions across outbound HTTP/KMS, SSRF DNS-pinning with `Policy::none()`, and
//! constant-time per-provider webhook authentication with dual atomic deduplication.

#![forbid(unsafe_code)]

pub mod browse;
pub mod client;
pub mod path_glob;
pub mod providers;
pub mod replay_and_match;
pub mod traceability;
pub mod webhooks;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::{get, post};
use common::{Capability, ErrorCode, GitProviderKind, MAX_GIT_WEBHOOK_BODY_BYTES, WorkspaceId};
use rand::RngCore;
use rand::rngs::OsRng;
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::AppState;
use crate::approvals::canonical_payload_sha256;
use crate::auth::{PolicyEngine, PolicyResource, WorkspaceRole};
use crate::error::AppError;

pub(crate) fn bad_in(msg: impl Into<String>) -> AppError {
    AppError::new(ErrorCode::InvalidInput, msg)
}

pub(crate) fn provider_not_found() -> AppError {
    AppError::new(ErrorCode::NotFound, "git provider not found")
}

pub(crate) fn auth_token_aad(provider_id: Uuid) -> String {
    format!("git_provider:{provider_id}:auth_token")
}

pub(crate) fn webhook_secret_aad(provider_id: Uuid) -> String {
    format!("git_provider:{provider_id}:webhook_secret")
}

pub(crate) fn webhook_ingest_path(workspace_id: WorkspaceId, provider_id: Uuid) -> String {
    format!("/api/v1/git-hub/webhooks/{workspace_id}/{provider_id}/ingest")
}

pub(crate) fn webhook_register_lease_key(
    workspace_id: WorkspaceId,
    provider_id: Uuid,
    repo_full_name: &str,
) -> String {
    format!(
        "git_hub_webhook_register_lease:{workspace_id}:{provider_id}:{}",
        repo_full_name.to_ascii_lowercase()
    )
}

pub(crate) fn webhook_sig_dedup_key(
    workspace_id: WorkspaceId,
    provider_id: Uuid,
    hmac_digest: &str,
) -> String {
    format!("git_hub_webhook_sig:{workspace_id}:{provider_id}:{hmac_digest}")
}

pub(crate) fn webhook_delivery_dedup_key(
    workspace_id: WorkspaceId,
    provider_id: Uuid,
    external_delivery_id: &str,
) -> String {
    format!("git_hub_webhook_delivery:{workspace_id}:{provider_id}:{external_delivery_id}")
}

pub(crate) fn webhook_replay_lease_key(workspace_id: WorkspaceId, delivery_id: Uuid) -> String {
    format!("git_hub_delivery_replay_lease:{workspace_id}:{delivery_id}")
}

pub(crate) fn generate_webhook_secret_hex() -> String {
    let mut raw = [0_u8; 32];
    OsRng.fill_bytes(&mut raw);
    hex::encode(raw)
}

pub(crate) fn escape_like_pattern(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('%');
    for ch in raw.chars() {
        if matches!(ch, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('%');
    out
}

/// Pre-resolves the caller's authorized `git_providers.id`s (`<= 32` rows/workspace) inside an open
/// RLS transaction so SQL `WHERE ... AND id = ANY($allowed)` runs BEFORE `LIKE`, `LIMIT`, and
/// `PageCursor` generation (preventing unauthorized UUID cursor leaks and blind substring oracles).
pub(crate) async fn resolve_allowed_git_provider_ids_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    policy: &PolicyEngine,
) -> Result<Vec<Uuid>, AppError> {
    let all_ids: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM git_providers WHERE workspace_id = $1")
            .bind(policy.workspace_id().as_uuid())
            .fetch_all(&mut **tx)
            .await?;
    Ok(all_ids
        .into_iter()
        .filter(|&provider_id| {
            policy.allows(
                Capability::GithubManage,
                PolicyResource::GitProvider { provider_id },
                WorkspaceRole::Operator,
            )
        })
        .collect())
}

/// Canonical 4-Eyes payload JSON for `POST /api/v1/git-hub/providers`.
pub(crate) fn create_provider_approval_payload(
    name: &str,
    provider_kind: GitProviderKind,
    api_base_url: &str,
    auth_token_sha256: &str,
    webhook_secret_sha256: Option<&str>,
) -> Value {
    json!({
        "api_base_url": api_base_url,
        "auth_token_sha256": auth_token_sha256,
        "name": name,
        "op": "create",
        "provider_kind": provider_kind.as_str(),
        "webhook_secret_sha256": webhook_secret_sha256,
    })
}

pub(crate) fn create_provider_payload_sha(
    name: &str,
    provider_kind: GitProviderKind,
    api_base_url: &str,
    auth_token_sha256: &str,
    webhook_secret_sha256: Option<&str>,
) -> [u8; 32] {
    canonical_payload_sha256(&create_provider_approval_payload(
        name,
        provider_kind,
        api_base_url,
        auth_token_sha256,
        webhook_secret_sha256,
    ))
}

/// Canonical 4-Eyes payload JSON for `PUT /api/v1/git-hub/providers/{id}`.
pub(crate) fn update_provider_approval_payload(
    provider_id: Uuid,
    name: &str,
    api_base_url: &str,
    auth_token_sha256: Option<&str>,
    webhook_secret_rotated: bool,
    webhook_secret_sha256: Option<&str>,
) -> Value {
    json!({
        "api_base_url": api_base_url,
        "auth_token_sha256": auth_token_sha256,
        "name": name,
        "op": "update",
        "provider_id": provider_id,
        "webhook_secret_rotated": webhook_secret_rotated,
        "webhook_secret_sha256": webhook_secret_sha256,
    })
}

pub(crate) fn update_provider_payload_sha(
    provider_id: Uuid,
    name: &str,
    api_base_url: &str,
    auth_token_sha256: Option<&str>,
    webhook_secret_rotated: bool,
    webhook_secret_sha256: Option<&str>,
) -> [u8; 32] {
    canonical_payload_sha256(&update_provider_approval_payload(
        provider_id,
        name,
        api_base_url,
        auth_token_sha256,
        webhook_secret_rotated,
        webhook_secret_sha256,
    ))
}

/// Canonical 4-Eyes payload JSON for `DELETE /api/v1/git-hub/providers/{id}`.
pub(crate) fn delete_provider_approval_payload(provider_id: Uuid, name: &str) -> Value {
    json!({
        "name": name,
        "op": "delete",
        "provider_id": provider_id,
    })
}

pub(crate) fn delete_provider_payload_sha(provider_id: Uuid, name: &str) -> [u8; 32] {
    canonical_payload_sha256(&delete_provider_approval_payload(provider_id, name))
}

/// Canonical 4-Eyes payload JSON for `POST /api/v1/git-hub/providers/{id}/webhooks/register`.
pub(crate) fn register_webhook_approval_payload(
    provider_id: Uuid,
    repo_full_name: &str,
    events: &[String],
    active: bool,
) -> Value {
    json!({
        "active": active,
        "events": events,
        "op": "register_webhook",
        "provider_id": provider_id,
        "repo_full_name": repo_full_name,
    })
}

pub(crate) fn register_webhook_payload_sha(
    provider_id: Uuid,
    repo_full_name: &str,
    events: &[String],
    active: bool,
) -> [u8; 32] {
    canonical_payload_sha256(&register_webhook_approval_payload(
        provider_id,
        repo_full_name,
        events,
        active,
    ))
}

/// Standard timeout-protected Git Hub REST routes (`/api/v1/git-hub/*`).
pub fn rest_router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/git-hub/providers",
            get(providers::list_providers).post(providers::create_provider),
        )
        .route(
            "/api/v1/git-hub/providers/{id}",
            get(providers::get_provider)
                .put(providers::update_provider)
                .delete(providers::delete_provider),
        )
        .route("/api/v1/git-hub/deliveries", get(webhooks::list_deliveries))
        .route(
            "/api/v1/git-hub/deliveries/{id}/replay",
            post(replay_and_match::replay_delivery),
        )
        .route(
            "/api/v1/git-hub/traceability",
            get(traceability::list_traceability),
        )
}

/// Long-ops timeout-protected Git Hub routes calling upstream Git REST APIs.
pub fn long_ops_router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/git-hub/providers/{id}/verify",
            post(providers::verify_provider),
        )
        .route(
            "/api/v1/git-hub/providers/{id}/repos",
            get(browse::list_repos),
        )
        .route(
            "/api/v1/git-hub/providers/{id}/branches",
            get(browse::list_branches),
        )
        .route(
            "/api/v1/git-hub/providers/{id}/commits",
            get(browse::list_commits),
        )
        .route(
            "/api/v1/git-hub/providers/{id}/pulls",
            get(browse::list_pulls),
        )
        .route(
            "/api/v1/git-hub/providers/{id}/webhooks/register",
            post(browse::register_webhook),
        )
}

/// Unauthenticated per-provider signed webhook ingest route (`256 KiB` body limit).
pub fn webhook_router() -> Router<AppState> {
    Router::new().route(
        "/api/v1/git-hub/webhooks/{workspace_id}/{provider_id}/ingest",
        post(webhooks::ingest_provider_webhook)
            .layer(DefaultBodyLimit::max(MAX_GIT_WEBHOOK_BODY_BYTES)),
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn canonical_four_eyes_payloads_match_alphabetical_wire_contract() {
        let pid = Uuid::nil();
        let sha_hex = "a".repeat(64);
        let wh_hex = "b".repeat(64);
        let create_null_str = serde_json::to_string(&create_provider_approval_payload(
            "Corp GH",
            GitProviderKind::Github,
            "https://api.github.com",
            &sha_hex,
            None,
        ))
        .unwrap();
        assert_eq!(
            create_null_str,
            format!(
                r#"{{"api_base_url":"https://api.github.com","auth_token_sha256":"{sha_hex}","name":"Corp GH","op":"create","provider_kind":"github","webhook_secret_sha256":null}}"#
            )
        );

        let create_wh_str = serde_json::to_string(&create_provider_approval_payload(
            "Corp GH",
            GitProviderKind::Github,
            "https://api.github.com",
            &sha_hex,
            Some(&wh_hex),
        ))
        .unwrap();
        assert_eq!(
            create_wh_str,
            format!(
                r#"{{"api_base_url":"https://api.github.com","auth_token_sha256":"{sha_hex}","name":"Corp GH","op":"create","provider_kind":"github","webhook_secret_sha256":"{wh_hex}"}}"#
            )
        );

        let update_null_str = serde_json::to_string(&update_provider_approval_payload(
            pid,
            "Corp GH",
            "https://api.github.com",
            None,
            true,
            Some(&wh_hex),
        ))
        .unwrap();
        assert_eq!(
            update_null_str,
            format!(
                r#"{{"api_base_url":"https://api.github.com","auth_token_sha256":null,"name":"Corp GH","op":"update","provider_id":"{pid}","webhook_secret_rotated":true,"webhook_secret_sha256":"{wh_hex}"}}"#
            )
        );

        let del_str =
            serde_json::to_string(&delete_provider_approval_payload(pid, "Corp GH")).unwrap();
        assert_eq!(
            del_str,
            format!(r#"{{"name":"Corp GH","op":"delete","provider_id":"{pid}"}}"#)
        );

        let reg_str = serde_json::to_string(&register_webhook_approval_payload(
            pid,
            "acme/api",
            &["pull_request".to_owned(), "push".to_owned()],
            true,
        ))
        .unwrap();
        assert_eq!(
            reg_str,
            format!(
                r#"{{"active":true,"events":["pull_request","push"],"op":"register_webhook","provider_id":"{pid}","repo_full_name":"acme/api"}}"#
            )
        );
    }
}
