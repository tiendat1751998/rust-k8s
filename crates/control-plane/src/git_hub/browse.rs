//! Upstream Git repository browsing & atomic remote webhook registration handlers.
//!
//! Enforces pre-DB `PolicyEngine::require_git_provider` uniform `403`, bounded pagination,
//! strict `repo_full_name` & `branch` validation, fail-closed `PUBLIC_CONTROL_PLANE_URL`,
//! PG CAS lease + RAII drop guard, and zero DB transactions across outbound HTTP/KMS.

#![forbid(unsafe_code)]

use axum::Json;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use common::{
    Capability, ErrorCode, GitProviderKind, GitPullRequestState, InStreamRedactor,
    RegisterGitWebhookRequest, RegisterGitWebhookResponse, normalize_git_webhook_events,
    validate_git_branch, validate_repo_full_name, validate_repo_full_name_for_kind,
};
use serde::Deserialize;
use serde_json::json;
use sqlx::{PgPool, Row};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::ACTION_GIT_PROVIDER_MUTATE;
use crate::auth::{StepUpVerified, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::ephemeral::{release_lease_async, try_acquire_lease_async};
use crate::error::AppError;
use crate::http::ok_json;
use crate::workloads::rbac_scope::{RequestAuditCtx, consume_governance_gates_on_tx};

use super::client;
use super::providers::load_provider_with_secrets;
use super::{
    auth_token_aad, bad_in, provider_not_found, register_webhook_payload_sha, webhook_ingest_path,
    webhook_register_lease_key, webhook_secret_aad,
};

const DEFAULT_GIT_PAGE: u16 = 1;
const MAX_GIT_PAGE: u16 = 100;
const DEFAULT_GIT_PER_PAGE: u16 = 30;
const MAX_GIT_PER_PAGE: u16 = 100;
const MAX_SEARCH_QUERY_LEN: usize = 128;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListReposQuery {
    #[serde(default)]
    pub search: Option<String>,
    #[serde(default)]
    pub page: Option<u16>,
    #[serde(default)]
    pub per_page: Option<u16>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListBranchesQuery {
    pub repo: String,
    #[serde(default)]
    pub page: Option<u16>,
    #[serde(default)]
    pub per_page: Option<u16>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListCommitsQuery {
    pub repo: String,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub page: Option<u16>,
    #[serde(default)]
    pub per_page: Option<u16>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListPullsQuery {
    pub repo: String,
    #[serde(default)]
    pub state: Option<GitPullRequestState>,
    #[serde(default)]
    pub page: Option<u16>,
    #[serde(default)]
    pub per_page: Option<u16>,
}

fn validate_page_params(page: Option<u16>, per_page: Option<u16>) -> Result<(u16, u16), AppError> {
    let p = page.unwrap_or(DEFAULT_GIT_PAGE);
    if !(1..=MAX_GIT_PAGE).contains(&p) {
        return Err(bad_in(format!("page must be between 1 and {MAX_GIT_PAGE}")));
    }
    let pp = per_page.unwrap_or(DEFAULT_GIT_PER_PAGE);
    if !(1..=MAX_GIT_PER_PAGE).contains(&pp) {
        return Err(bad_in(format!(
            "per_page must be between 1 and {MAX_GIT_PER_PAGE}"
        )));
    }
    Ok((p, pp))
}

fn validate_optional_search(raw: Option<&str>) -> Result<Option<String>, AppError> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if s.chars().count() > MAX_SEARCH_QUERY_LEN || s.chars().any(char::is_control) {
        return Err(bad_in(format!(
            "search query must be <= {MAX_SEARCH_QUERY_LEN} printable characters"
        )));
    }
    Ok(Some(s.to_owned()))
}

/// RAII Drop guard releasing the webhook registration lease if the HTTP future cancels or panics.
struct WebhookRegisterLeaseGuard {
    pool: PgPool,
    lease_key: String,
    lease_owner: Uuid,
    armed: bool,
}

impl Drop for WebhookRegisterLeaseGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let (pool, key, owner) = (self.pool.clone(), self.lease_key.clone(), self.lease_owner);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                if let Err(err) = release_lease_async(&pool, &key, owner).await {
                    tracing::warn!(
                        error = ?err,
                        lease_key = %key,
                        "failed releasing git_hub webhook register lease on drop"
                    );
                }
            });
        }
    }
}

/// `GET /api/v1/git-hub/providers/{id}/repos` (`github:manage` on `{id}`).
#[tracing::instrument(skip(state, ctx, query), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, provider_id = %id))]
pub async fn list_repos(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
    query: Result<Query<ListReposQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_git_provider(Capability::GithubManage, id, WorkspaceRole::Operator)?;
    let Query(q) = query.map_err(|e| bad_in(format!("invalid query parameters: {e}")))?;
    let (page, per_page) = validate_page_params(q.page, q.per_page)?;
    let search = validate_optional_search(q.search.as_deref())?;

    let secrets = load_provider_with_secrets(&state, ctx.ws.workspace_id, id).await?;
    let paged = client::list_repos(
        &state,
        secrets.kind,
        &secrets.api_base_url,
        &secrets.auth_token,
        search.as_deref(),
        page,
        per_page,
    )
    .await?;
    Ok(ok_json(&ctx.req_id, paged))
}

/// `GET /api/v1/git-hub/providers/{id}/branches?repo=` (`github:manage` on `{id}`).
#[tracing::instrument(skip(state, ctx, query), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, provider_id = %id))]
pub async fn list_branches(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
    query: Result<Query<ListBranchesQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_git_provider(Capability::GithubManage, id, WorkspaceRole::Operator)?;
    let Query(q) = query.map_err(|e| bad_in(format!("invalid query parameters: {e}")))?;
    let repo = validate_repo_full_name(&q.repo)?;
    let (page, per_page) = validate_page_params(q.page, q.per_page)?;

    let secrets = load_provider_with_secrets(&state, ctx.ws.workspace_id, id).await?;
    let paged = client::list_branches(
        &state,
        secrets.kind,
        &secrets.api_base_url,
        &secrets.auth_token,
        &repo,
        page,
        per_page,
    )
    .await?;
    Ok(ok_json(&ctx.req_id, paged))
}

/// `GET /api/v1/git-hub/providers/{id}/commits?repo=&branch=` (`github:manage` on `{id}`).
#[tracing::instrument(skip(state, ctx, query), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, provider_id = %id))]
pub async fn list_commits(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
    query: Result<Query<ListCommitsQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_git_provider(Capability::GithubManage, id, WorkspaceRole::Operator)?;
    let Query(q) = query.map_err(|e| bad_in(format!("invalid query parameters: {e}")))?;
    let repo = validate_repo_full_name(&q.repo)?;
    let branch = match q.branch.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(br) => {
            validate_git_branch(br)?;
            Some(br.to_owned())
        }
        None => None,
    };
    let (page, per_page) = validate_page_params(q.page, q.per_page)?;

    let secrets = load_provider_with_secrets(&state, ctx.ws.workspace_id, id).await?;
    let paged = client::list_commits(
        &state,
        secrets.kind,
        &secrets.api_base_url,
        &secrets.auth_token,
        &repo,
        branch.as_deref(),
        page,
        per_page,
    )
    .await?;
    Ok(ok_json(&ctx.req_id, paged))
}

/// `GET /api/v1/git-hub/providers/{id}/pulls?repo=&state=` (`github:manage` on `{id}`).
#[tracing::instrument(skip(state, ctx, query), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, provider_id = %id))]
pub async fn list_pulls(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
    query: Result<Query<ListPullsQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_git_provider(Capability::GithubManage, id, WorkspaceRole::Operator)?;
    let Query(q) = query.map_err(|e| bad_in(format!("invalid query parameters: {e}")))?;
    let repo = validate_repo_full_name(&q.repo)?;
    let pr_state = q.state.unwrap_or(GitPullRequestState::Open);
    let (page, per_page) = validate_page_params(q.page, q.per_page)?;

    let secrets = load_provider_with_secrets(&state, ctx.ws.workspace_id, id).await?;
    let paged = client::list_pulls(
        &state,
        secrets.kind,
        &secrets.api_base_url,
        &secrets.auth_token,
        &repo,
        pr_state,
        page,
        per_page,
    )
    .await?;
    Ok(ok_json(&ctx.req_id, paged))
}

/// `POST /api/v1/git-hub/providers/{id}/webhooks/register`
///
/// Atomic flow: pre-DB IAM -> fail-closed `PUBLIC_CONTROL_PLANE_URL` -> PG CAS lease + RAII guard
/// -> TX1 (`git_providers FOR UPDATE` + Step-Up/4-Eyes + start audit) -> outside-TX KMS decrypt &
/// upstream POST -> TX2 (outcome audit) -> release lease.
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, provider_id = %id))]
pub async fn register_webhook(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
    payload: Result<Json<RegisterGitWebhookRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_git_provider(Capability::GithubManage, id, WorkspaceRole::Operator)?;
    let req = map_json_rejection(payload)?;

    let repo_full_name = validate_repo_full_name(&req.repo_full_name)?;
    let events = normalize_git_webhook_events(req.events.as_deref())?;
    let active = req.active.unwrap_or(true);

    let public_base = state
        .config
        .public_control_plane_url
        .as_deref()
        .map(str::trim)
        .map(|s| s.trim_end_matches('/'))
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            bad_in(
                "PUBLIC_CONTROL_PLANE_URL must be configured before registering remote Git webhooks",
            )
        })?;
    let callback_url = format!(
        "{public_base}{}",
        webhook_ingest_path(ctx.ws.workspace_id, id)
    );
    client::validate_webhook_callback_url(&state, &callback_url)?;

    let target_id = format!("{id}:{repo_full_name}");
    let peeked = StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_GIT_PROVIDER_MUTATE, &target_id)),
    )
    .await?;

    // Acquire per-(workspace, provider, repo) PG CAS lease before TX1 so concurrent duplicates
    // return 409 Conflict without creating duplicate upstream webhooks or consuming governance tokens.
    let lease_key = webhook_register_lease_key(ctx.ws.workspace_id, id, &repo_full_name);
    let lease_owner = Uuid::new_v4();
    let lease_ttl = state.config.timings.git_hub_webhook_register_lease_ttl;
    if !try_acquire_lease_async(&state.pool, &lease_key, lease_owner, lease_ttl).await? {
        return Err(AppError::new(
            ErrorCode::Conflict,
            "webhook registration is already in progress for this provider and repository",
        ));
    }
    let mut lease_guard = WebhookRegisterLeaseGuard {
        pool: state.pool.clone(),
        lease_key: lease_key.clone(),
        lease_owner,
        armed: true,
    };

    // TX1: Lock provider row, consume Step-Up + workspace 4-Eyes, and log registration start.
    let payload_sha = register_webhook_payload_sha(id, &repo_full_name, &events, active);
    let (kind, api_base_url, auth_ct, wh_ct, used_totp) = {
        let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
        let row = sqlx::query(
            "SELECT provider_kind, api_base_url, auth_token_ciphertext, webhook_secret_ciphertext \
             FROM git_providers WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(ctx.ws.workspace_id.as_uuid())
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            return Err(provider_not_found());
        };
        let kind_raw: String = row.try_get("provider_kind")?;
        let kind = kind_raw.parse::<GitProviderKind>().map_err(|_| {
            AppError::new(
                ErrorCode::InternalError,
                format!("corrupt git_providers.provider_kind '{kind_raw}'"),
            )
        })?;
        validate_repo_full_name_for_kind(kind, &repo_full_name)?;
        let api_base_url: String = row.try_get("api_base_url")?;
        let auth_ct: Vec<u8> = row.try_get("auth_token_ciphertext")?;
        let wh_ct: Vec<u8> = row.try_get("webhook_secret_ciphertext")?;

        let (used_totp, approval_audit) = consume_governance_gates_on_tx(
            &mut tx,
            &state,
            &ctx,
            ACTION_GIT_PROVIDER_MUTATE,
            &target_id,
            Some((ACTION_GIT_PROVIDER_MUTATE, &payload_sha)),
            peeked.used_totp,
        )
        .await?;
        if let Some(audit) = approval_audit {
            audit
                .record(&mut tx, state.audit_chain_key.as_bytes())
                .await?;
        }
        record_audit_event(
            &mut tx,
            state.audit_chain_key.as_bytes(),
            AuditEventInsert {
                workspace_id: ctx.ws.workspace_id,
                actor_user_id: Some(ctx.auth.user_id),
                request_id: ctx.req_id.as_uuid(),
                step_up: used_totp,
                action: "git_provider.webhook.register_started",
                target_type: "git_provider",
                target_id: &target_id,
                metadata: json!({
                    "provider_id": id,
                    "repo_full_name": &repo_full_name,
                    "callback_url": &callback_url,
                    "events": &events,
                    "active": active,
                }),
                ip_addr: ctx.ip_addr,
            },
        )
        .await?;
        tx.commit().await?;
        (kind, api_base_url, auth_ct, wh_ct, used_totp)
    };

    // Decrypt secrets and invoke upstream API strictly outside DB transactions.
    let auth_plain = state
        .crypto
        .decrypt(ctx.ws.workspace_id, &auth_token_aad(id), &auth_ct)
        .await?;
    let auth_token = Zeroizing::new(String::from_utf8(auth_plain.to_vec()).map_err(|_| {
        AppError::new(
            ErrorCode::InternalError,
            "decrypted git provider auth token is not valid UTF-8",
        )
    })?);
    let wh_plain = state
        .crypto
        .decrypt(ctx.ws.workspace_id, &webhook_secret_aad(id), &wh_ct)
        .await?;
    let webhook_secret = Zeroizing::new(String::from_utf8(wh_plain.to_vec()).map_err(|_| {
        AppError::new(
            ErrorCode::InternalError,
            "decrypted git provider webhook secret is not valid UTF-8",
        )
    })?);

    let remote_res = client::register_repo_webhook(
        &state,
        kind,
        &api_base_url,
        &auth_token,
        &webhook_secret,
        &repo_full_name,
        &callback_url,
        &events,
        active,
    )
    .await;

    // TX2: Record terminal outcome in tamper-evident audit chain.
    match remote_res {
        Ok(remote) => {
            let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
            record_audit_event(
                &mut tx,
                state.audit_chain_key.as_bytes(),
                AuditEventInsert {
                    workspace_id: ctx.ws.workspace_id,
                    actor_user_id: Some(ctx.auth.user_id),
                    request_id: ctx.req_id.as_uuid(),
                    step_up: used_totp,
                    action: "git_provider.webhook.registered",
                    target_type: "git_provider",
                    target_id: &target_id,
                    metadata: json!({
                        "provider_id": id,
                        "repo_full_name": &repo_full_name,
                        "remote_hook_id": &remote.remote_hook_id,
                        "callback_url": &callback_url,
                        "events": &events,
                        "active": active,
                        "already_existed": remote.already_existed,
                    }),
                    ip_addr: ctx.ip_addr,
                },
            )
            .await?;
            tx.commit().await?;

            if let Err(err) = release_lease_async(&state.pool, &lease_key, lease_owner).await {
                tracing::warn!(error = ?err, lease_key = %lease_key, "failed releasing git_hub webhook register lease");
            }
            lease_guard.armed = false;
            Ok(ok_json(
                &ctx.req_id,
                RegisterGitWebhookResponse {
                    provider_id: id,
                    repo_full_name,
                    remote_hook_id: remote.remote_hook_id,
                    callback_url,
                    events,
                    active,
                    already_existed: remote.already_existed,
                },
            ))
        }
        Err(err) => {
            let safe_err = InStreamRedactor::redact_str(err.message());
            if let Ok(mut tx) = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await {
                let audit_res = record_audit_event(
                    &mut tx,
                    state.audit_chain_key.as_bytes(),
                    AuditEventInsert {
                        workspace_id: ctx.ws.workspace_id,
                        actor_user_id: Some(ctx.auth.user_id),
                        request_id: ctx.req_id.as_uuid(),
                        step_up: used_totp,
                        action: "git_provider.webhook.register_failed",
                        target_type: "git_provider",
                        target_id: &target_id,
                        metadata: json!({
                            "provider_id": id,
                            "repo_full_name": &repo_full_name,
                            "error": safe_err,
                        }),
                        ip_addr: ctx.ip_addr,
                    },
                )
                .await;
                if audit_res.is_ok()
                    && let Err(commit_err) = tx.commit().await
                {
                    tracing::warn!(error = ?commit_err, "failed committing git_hub webhook register_failed audit");
                }
            }
            if let Err(rel_err) = release_lease_async(&state.pool, &lease_key, lease_owner).await {
                tracing::warn!(error = ?rel_err, lease_key = %lease_key, "failed releasing git_hub webhook register lease after error");
            }
            lease_guard.armed = false;
            Err(err)
        }
    }
}
