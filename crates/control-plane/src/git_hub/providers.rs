//! CRUD & verification REST handlers for `/api/v1/git-hub/providers*`.
//!
//! Enforces pre-DB `PolicyEngine::require_git_provider` uniform `403`, `workspaces FOR UPDATE`
//! provider quota (`MAX_GIT_PROVIDERS_PER_WORKSPACE = 32`), `git_providers FOR UPDATE` origin-swap
//! credential exfiltration guard, Step-Up + workspace 4-Eyes, and zero plaintext PAT disclosure.

#![forbid(unsafe_code)]

use axum::Json;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use chrono::Utc;
use common::{
    Capability, CreateGitProviderRequest, DeleteGitProviderResponse, DomainError, ErrorCode,
    GitCursorListResponse, GitProviderDto, GitProviderKind, MAX_GIT_PROVIDERS_PER_WORKSPACE,
    PageCursor, UpdateGitProviderRequest, UserId, VerifyGitProviderResponse, WorkspaceId,
    clamp_limit, sha256_hex, validate_git_auth_token, validate_git_provider_name,
    validate_git_webhook_secret,
};
use serde::Deserialize;
use serde_json::json;
use sqlx::{Postgres, QueryBuilder, Row, Transaction};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{ACTION_GIT_PROVIDER_DELETE, ACTION_GIT_PROVIDER_MUTATE};
use crate::auth::{StepUpVerified, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::ok_json;
use crate::workloads::rbac_scope::{RequestAuditCtx, consume_governance_gates_on_tx};

use super::client::{validate_git_provider_api_url, verify_provider_token};
use super::{
    auth_token_aad, bad_in, create_provider_payload_sha, delete_provider_payload_sha,
    generate_webhook_secret_hex, provider_not_found, resolve_allowed_git_provider_ids_in_tx,
    update_provider_payload_sha, webhook_ingest_path, webhook_secret_aad,
};

pub(crate) const GIT_PROVIDER_COLS: &str = "id, workspace_id, name, provider_kind, api_base_url, \
    (octet_length(auth_token_ciphertext) > 0) AS has_auth_token, \
    auth_token_key_version, webhook_secret_key_version, account_login, \
    last_verified_at, last_error, created_by, created_at, updated_at";

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListGitProvidersQuery {
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<u16>,
}

pub(crate) fn row_to_provider_dto(
    row: &sqlx::postgres::PgRow,
    webhook_secret: Option<String>,
) -> Result<GitProviderDto, AppError> {
    let id: Uuid = row.try_get("id")?;
    let ws = WorkspaceId::from_uuid(row.try_get("workspace_id")?);
    let kind_raw: String = row.try_get("provider_kind")?;
    let provider_kind = kind_raw.parse::<GitProviderKind>().map_err(|_| {
        AppError::new(
            ErrorCode::InternalError,
            format!("corrupt git_providers.provider_kind '{kind_raw}'"),
        )
    })?;
    Ok(GitProviderDto {
        id,
        workspace_id: ws,
        name: row.try_get("name")?,
        provider_kind,
        api_base_url: row.try_get("api_base_url")?,
        account_login: row.try_get("account_login")?,
        has_auth_token: row.try_get("has_auth_token")?,
        auth_token_key_version: row.try_get("auth_token_key_version")?,
        webhook_secret_key_version: row.try_get("webhook_secret_key_version")?,
        webhook_ingest_path: webhook_ingest_path(ws, id),
        last_verified_at: row.try_get("last_verified_at")?,
        last_error: row.try_get("last_error")?,
        created_by: row
            .try_get::<Option<Uuid>, _>("created_by")?
            .map(UserId::from_uuid),
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
        webhook_secret,
    })
}

fn map_provider_unique_err(err: sqlx::Error) -> AppError {
    if let sqlx::Error::Database(ref db_err) = err
        && db_err.code().as_deref() == Some("23505")
    {
        return AppError::new(
            ErrorCode::Conflict,
            "a git provider with this name already exists in workspace",
        );
    }
    err.into()
}

async fn lock_workspace_row(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: WorkspaceId,
) -> Result<(), AppError> {
    let exists: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM workspaces WHERE id = $1 FOR UPDATE")
            .bind(workspace_id.as_uuid())
            .fetch_optional(&mut **tx)
            .await?;
    if exists.is_none() {
        return Err(AppError::new(ErrorCode::NotFound, "workspace not found"));
    }
    Ok(())
}

/// Decrypted provider PAT loaded in a short read TX and decrypted outside any DB TX.
pub(crate) struct LoadedProviderSecrets {
    pub kind: GitProviderKind,
    pub api_base_url: String,
    pub auth_token: Zeroizing<String>,
}

/// Loads and decrypts provider PAT strictly outside DB transactions.
pub(crate) async fn load_provider_with_secrets(
    state: &AppState,
    workspace_id: WorkspaceId,
    provider_id: Uuid,
) -> Result<LoadedProviderSecrets, AppError> {
    let (kind_raw, api_base_url, auth_ct) = {
        let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
        let row = sqlx::query(
            "SELECT provider_kind, api_base_url, auth_token_ciphertext \
             FROM git_providers WHERE workspace_id = $1 AND id = $2",
        )
        .bind(workspace_id.as_uuid())
        .bind(provider_id)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        let Some(row) = row else {
            return Err(provider_not_found());
        };
        (
            row.try_get::<String, _>("provider_kind")?,
            row.try_get::<String, _>("api_base_url")?,
            row.try_get::<Vec<u8>, _>("auth_token_ciphertext")?,
        )
    };
    let kind = kind_raw.parse::<GitProviderKind>().map_err(|_| {
        AppError::new(
            ErrorCode::InternalError,
            format!("corrupt git_providers.provider_kind '{kind_raw}'"),
        )
    })?;
    let auth_plain = state
        .crypto
        .decrypt(workspace_id, &auth_token_aad(provider_id), &auth_ct)
        .await?;
    let auth_str = String::from_utf8(auth_plain.to_vec()).map_err(|_| {
        AppError::new(
            ErrorCode::InternalError,
            "decrypted git provider auth token is not valid UTF-8",
        )
    })?;
    Ok(LoadedProviderSecrets {
        kind,
        api_base_url,
        auth_token: Zeroizing::new(auth_str),
    })
}

/// `GET /api/v1/git-hub/providers` (`github:manage` / `operator+`, keyset paginated, per-row scoped).
#[tracing::instrument(skip(state, ctx, query), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn list_providers(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    query: Result<Query<ListGitProvidersQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::GithubManage, WorkspaceRole::Operator)?;
    let Query(q) = query.map_err(|e| bad_in(format!("invalid query parameters: {e}")))?;
    let limit = clamp_limit(q.limit)?;
    let cursor = match q.cursor.as_deref() {
        Some(raw) => {
            let decoded = PageCursor::decode(raw)?;
            let ts = decoded.ts.ok_or_else(|| {
                DomainError::InvalidCursor("cursor missing created_at timestamp".to_owned())
            })?;
            Some((ts, decoded.id))
        }
        None => None,
    };

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let allowed_ids = resolve_allowed_git_provider_ids_in_tx(&mut tx, &ctx.policy).await?;
    if allowed_ids.is_empty() {
        tx.commit().await?;
        return Ok(ok_json(
            &ctx.req_id,
            GitCursorListResponse::<GitProviderDto> {
                items: Vec::new(),
                next_cursor: None,
            },
        ));
    }

    let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(format!(
        "SELECT {GIT_PROVIDER_COLS} FROM git_providers WHERE workspace_id = "
    ));
    qb.push_bind(ctx.ws.workspace_id.as_uuid());
    qb.push(" AND id = ANY(");
    qb.push_bind(&allowed_ids);
    qb.push(")");
    if let Some((cur_ts, cur_id)) = cursor {
        qb.push(" AND (created_at, id) < (");
        qb.push_bind(cur_ts);
        qb.push(", ");
        qb.push_bind(cur_id);
        qb.push(")");
    }
    qb.push(" ORDER BY created_at DESC, id DESC LIMIT ");
    qb.push_bind(i64::from(limit) + 1);

    let rows = qb.build().fetch_all(&mut *tx).await?;
    tx.commit().await?;

    let has_more = rows.len() > usize::from(limit);
    let mut items = Vec::with_capacity(rows.len().min(usize::from(limit)));
    for row in rows.into_iter().take(usize::from(limit)) {
        items.push(row_to_provider_dto(&row, None)?);
    }
    let next_cursor = if has_more {
        items
            .last()
            .map(|dto| {
                PageCursor {
                    ts: Some(dto.created_at),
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

/// `GET /api/v1/git-hub/providers/{id}` (`github:manage` on `{id}` -> pre-DB uniform `403`).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, provider_id = %id))]
pub async fn get_provider(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_git_provider(Capability::GithubManage, id, WorkspaceRole::Operator)?;

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let sql = format!(
        "SELECT {GIT_PROVIDER_COLS} FROM git_providers WHERE workspace_id = $1 AND id = $2"
    );
    let row = sqlx::query(&sql)
        .bind(ctx.ws.workspace_id.as_uuid())
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
    tx.commit().await?;
    let row = row.ok_or_else(provider_not_found)?;
    Ok(ok_json(&ctx.req_id, row_to_provider_dto(&row, None)?))
}

/// `POST /api/v1/git-hub/providers` (`github:manage` + Step-Up + workspace 4-Eyes).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn create_provider(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    payload: Result<Json<CreateGitProviderRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy.require_git_provider(
        Capability::GithubManage,
        Uuid::nil(),
        WorkspaceRole::Operator,
    )?;
    let req = map_json_rejection(payload)?;

    let name = validate_git_provider_name(&req.name)?;
    let raw_api_base = match req
        .api_base_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(url) => url,
        None => req
            .provider_kind
            .default_api_base_url()
            .ok_or_else(|| bad_in("api_base_url is required for self-hosted gitea providers"))?,
    };
    let api_base_url = validate_git_provider_api_url(&state, raw_api_base)?;
    let auth_token = Zeroizing::new(validate_git_auth_token(&req.auth_token)?);
    let auth_token_sha256 = sha256_hex(auth_token.as_bytes());
    let (webhook_secret, caller_webhook_secret_sha) = match req.webhook_secret.as_ref() {
        Some(sec) => {
            let validated = Zeroizing::new(validate_git_webhook_secret(sec)?);
            let sha = sha256_hex(validated.as_bytes());
            (validated, Some(sha))
        }
        None => (Zeroizing::new(generate_webhook_secret_hex()), None),
    };

    let peeked = StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_GIT_PROVIDER_MUTATE, &name)),
    )
    .await?;

    let payload_sha256 = create_provider_payload_sha(
        &name,
        req.provider_kind,
        &api_base_url,
        &auth_token_sha256,
        caller_webhook_secret_sha.as_deref(),
    );

    // Envelope-encrypt both secrets strictly outside any DB transaction.
    let provider_id = Uuid::new_v4();
    let sealed_auth = state
        .crypto
        .encrypt(
            ctx.ws.workspace_id,
            &auth_token_aad(provider_id),
            auth_token.as_bytes(),
        )
        .await?;
    let sealed_wh = state
        .crypto
        .encrypt(
            ctx.ws.workspace_id,
            &webhook_secret_aad(provider_id),
            webhook_secret.as_bytes(),
        )
        .await?;

    // Lock order: workspaces -> git_providers -> change_requests -> audit_chain_state.
    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    lock_workspace_row(&mut tx, ctx.ws.workspace_id).await?;

    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM git_providers WHERE workspace_id = $1")
            .bind(ctx.ws.workspace_id.as_uuid())
            .fetch_one(&mut *tx)
            .await?;
    if usize::try_from(count).unwrap_or(usize::MAX) >= MAX_GIT_PROVIDERS_PER_WORKSPACE {
        tx.rollback().await?;
        return Err(bad_in(format!(
            "workspace cannot exceed {MAX_GIT_PROVIDERS_PER_WORKSPACE} git providers"
        )));
    }

    let insert_sql = format!(
        "INSERT INTO git_providers \
         (id, workspace_id, name, provider_kind, api_base_url, \
          auth_token_ciphertext, auth_token_key_version, \
          webhook_secret_ciphertext, webhook_secret_key_version, created_by) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
         RETURNING {GIT_PROVIDER_COLS}"
    );
    let row = sqlx::query(&insert_sql)
        .bind(provider_id)
        .bind(ctx.ws.workspace_id.as_uuid())
        .bind(&name)
        .bind(req.provider_kind.as_str())
        .bind(&api_base_url)
        .bind(&sealed_auth.ciphertext)
        .bind(sealed_auth.key_version)
        .bind(&sealed_wh.ciphertext)
        .bind(sealed_wh.key_version)
        .bind(ctx.auth.user_id.as_uuid())
        .fetch_one(&mut *tx)
        .await
        .map_err(map_provider_unique_err)?;

    let (used_totp, approval_audit) = consume_governance_gates_on_tx(
        &mut tx,
        &state,
        &ctx,
        ACTION_GIT_PROVIDER_MUTATE,
        &name,
        Some((ACTION_GIT_PROVIDER_MUTATE, &payload_sha256)),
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
            action: "git_provider.created",
            target_type: "git_provider",
            target_id: &provider_id.to_string(),
            metadata: json!({
                "name": &name,
                "provider_kind": req.provider_kind.as_str(),
                "api_base_url": &api_base_url,
            }),
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    let dto = row_to_provider_dto(&row, Some(webhook_secret.to_string()))?;
    Ok((StatusCode::CREATED, ok_json(&ctx.req_id, dto)))
}

/// `PUT /api/v1/git-hub/providers/{id}` (`github:manage` on `{id}` + Step-Up + workspace 4-Eyes).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, provider_id = %id))]
pub async fn update_provider(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
    payload: Result<Json<UpdateGitProviderRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_git_provider(Capability::GithubManage, id, WorkspaceRole::Operator)?;
    let req = map_json_rejection(payload)?;

    let new_name = req
        .name
        .as_deref()
        .map(validate_git_provider_name)
        .transpose()?;
    let new_api_base_url = req
        .api_base_url
        .as_deref()
        .map(|u| validate_git_provider_api_url(&state, u))
        .transpose()?;
    let new_auth_token = req
        .auth_token
        .as_ref()
        .map(|t| validate_git_auth_token(t).map(Zeroizing::new))
        .transpose()?;
    let new_auth_sha = new_auth_token.as_ref().map(|t| sha256_hex(t.as_bytes()));
    let explicit_wh_secret = req
        .webhook_secret
        .as_ref()
        .map(|s| validate_git_webhook_secret(s).map(Zeroizing::new))
        .transpose()?;
    let explicit_wh_sha = explicit_wh_secret
        .as_ref()
        .map(|s| sha256_hex(s.as_bytes()));
    let webhook_secret_rotated = req.rotate_webhook_secret || explicit_wh_secret.is_some();

    // Short read-only pre-check (early 404 / origin-swap check before Step-Up / KMS encryption).
    {
        let mut rtx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
        let pre_url: Option<String> = sqlx::query_scalar(
            "SELECT api_base_url FROM git_providers WHERE workspace_id = $1 AND id = $2",
        )
        .bind(ctx.ws.workspace_id.as_uuid())
        .bind(id)
        .fetch_optional(&mut *rtx)
        .await?;
        rtx.commit().await?;
        let Some(existing_url) = pre_url else {
            return Err(provider_not_found());
        };
        if let Some(ref candidate_url) = new_api_base_url
            && !common::origins_match(&existing_url, candidate_url)
            && new_auth_token.is_none()
        {
            return Err(bad_in(
                "changing api_base_url origin requires supplying a new auth_token",
            ));
        }
    }

    let target_str = id.to_string();
    let peeked = StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_GIT_PROVIDER_MUTATE, &target_str)),
    )
    .await?;

    // Encrypt replacement secrets strictly outside DB transaction.
    let sealed_auth = match new_auth_token.as_ref() {
        Some(tok) => Some(
            state
                .crypto
                .encrypt(ctx.ws.workspace_id, &auth_token_aad(id), tok.as_bytes())
                .await?,
        ),
        None => None,
    };
    let (new_wh_plain, sealed_wh) = if let Some(sec) = explicit_wh_secret {
        let sealed = state
            .crypto
            .encrypt(ctx.ws.workspace_id, &webhook_secret_aad(id), sec.as_bytes())
            .await?;
        (Some(sec), Some(sealed))
    } else if req.rotate_webhook_secret {
        let generated = Zeroizing::new(generate_webhook_secret_hex());
        let sealed = state
            .crypto
            .encrypt(
                ctx.ws.workspace_id,
                &webhook_secret_aad(id),
                generated.as_bytes(),
            )
            .await?;
        (Some(generated), Some(sealed))
    } else {
        (None, None)
    };

    // Write TX with `FOR UPDATE` row lock to prevent TOCTOU origin-swap races.
    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let locked = sqlx::query(
        "SELECT name, api_base_url FROM git_providers \
         WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(ctx.ws.workspace_id.as_uuid())
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(locked) = locked else {
        tx.rollback().await?;
        return Err(provider_not_found());
    };
    let locked_name: String = locked.try_get("name")?;
    let locked_url: String = locked.try_get("api_base_url")?;

    let eff_name = new_name.unwrap_or(locked_name);
    let eff_url =
        new_api_base_url.unwrap_or_else(|| locked_url.trim().trim_end_matches('/').to_owned());

    if !common::origins_match(&locked_url, &eff_url) && sealed_auth.is_none() {
        tx.rollback().await?;
        return Err(bad_in(
            "changing api_base_url origin requires supplying a new auth_token",
        ));
    }

    let payload_sha256 = update_provider_payload_sha(
        id,
        &eff_name,
        &eff_url,
        new_auth_sha.as_deref(),
        webhook_secret_rotated,
        explicit_wh_sha.as_deref(),
    );

    let update_sql = format!(
        "UPDATE git_providers SET \
           name = $3, \
           api_base_url = $4, \
           auth_token_ciphertext = COALESCE($5, auth_token_ciphertext), \
           auth_token_key_version = COALESCE($6, auth_token_key_version), \
           webhook_secret_ciphertext = COALESCE($7, webhook_secret_ciphertext), \
           webhook_secret_key_version = COALESCE($8, webhook_secret_key_version), \
           updated_at = now() \
         WHERE workspace_id = $1 AND id = $2 \
         RETURNING {GIT_PROVIDER_COLS}"
    );
    let row = sqlx::query(&update_sql)
        .bind(ctx.ws.workspace_id.as_uuid())
        .bind(id)
        .bind(&eff_name)
        .bind(&eff_url)
        .bind(sealed_auth.as_ref().map(|s| s.ciphertext.as_slice()))
        .bind(sealed_auth.as_ref().map(|s| s.key_version))
        .bind(sealed_wh.as_ref().map(|s| s.ciphertext.as_slice()))
        .bind(sealed_wh.as_ref().map(|s| s.key_version))
        .fetch_one(&mut *tx)
        .await
        .map_err(map_provider_unique_err)?;

    let (used_totp, approval_audit) = consume_governance_gates_on_tx(
        &mut tx,
        &state,
        &ctx,
        ACTION_GIT_PROVIDER_MUTATE,
        &target_str,
        Some((ACTION_GIT_PROVIDER_MUTATE, &payload_sha256)),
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
            action: "git_provider.updated",
            target_type: "git_provider",
            target_id: &target_str,
            metadata: json!({
                "name": &eff_name,
                "api_base_url": &eff_url,
                "auth_token_rotated": sealed_auth.is_some(),
                "webhook_secret_rotated": webhook_secret_rotated,
            }),
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    let dto = row_to_provider_dto(&row, new_wh_plain.map(|s| s.to_string()))?;
    Ok(ok_json(&ctx.req_id, dto))
}

/// `DELETE /api/v1/git-hub/providers/{id}` (`github:manage` on `{id}` + Step-Up + workspace 4-Eyes).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, provider_id = %id))]
pub async fn delete_provider(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_git_provider(Capability::GithubManage, id, WorkspaceRole::Operator)?;
    let target_str = id.to_string();

    let peeked = StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_GIT_PROVIDER_DELETE, &target_str)),
    )
    .await?;

    // Lock order: git_providers -> deploy_apps (SET NULL) -> git_webhook_deliveries (CASCADE) -> change_requests -> audit_chain_state.
    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let locked_name: Option<String> = sqlx::query_scalar(
        "SELECT name FROM git_providers WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(ctx.ws.workspace_id.as_uuid())
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(existing_name) = locked_name else {
        tx.rollback().await?;
        return Err(provider_not_found());
    };

    let payload_sha256 = delete_provider_payload_sha(id, &existing_name);

    sqlx::query("DELETE FROM git_providers WHERE workspace_id = $1 AND id = $2")
        .bind(ctx.ws.workspace_id.as_uuid())
        .bind(id)
        .execute(&mut *tx)
        .await?;

    let (used_totp, approval_audit) = consume_governance_gates_on_tx(
        &mut tx,
        &state,
        &ctx,
        ACTION_GIT_PROVIDER_DELETE,
        &target_str,
        Some((ACTION_GIT_PROVIDER_DELETE, &payload_sha256)),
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
            action: "git_provider.deleted",
            target_type: "git_provider",
            target_id: &target_str,
            metadata: json!({ "name": &existing_name }),
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok(ok_json(
        &ctx.req_id,
        DeleteGitProviderResponse { deleted: true, id },
    ))
}

/// `POST /api/v1/git-hub/providers/{id}/verify` (`github:manage` on `{id}`, long-ops timeout).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, provider_id = %id))]
pub async fn verify_provider(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_git_provider(Capability::GithubManage, id, WorkspaceRole::Operator)?;

    let loaded = load_provider_with_secrets(&state, ctx.ws.workspace_id, id).await?;
    let outcome = verify_provider_token(
        &state,
        loaded.kind,
        &loaded.api_base_url,
        &loaded.auth_token,
    )
    .await?;
    let verified_at = Utc::now();

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let upd_res = sqlx::query(
        "UPDATE git_providers \
         SET account_login = COALESCE($3, account_login), \
             last_verified_at = $4, \
             last_error = $5, \
             updated_at = now() \
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(ctx.ws.workspace_id.as_uuid())
    .bind(id)
    .bind(&outcome.account_login)
    .bind(verified_at)
    .bind(&outcome.error)
    .execute(&mut *tx)
    .await?;
    if upd_res.rows_affected() == 0 {
        tx.rollback().await?;
        return Err(provider_not_found());
    }

    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up: false,
            action: "git_provider.verified",
            target_type: "git_provider",
            target_id: &id.to_string(),
            metadata: json!({
                "provider_kind": loaded.kind.as_str(),
                "reachable": outcome.reachable,
                "account_login": &outcome.account_login,
                "latency_ms": outcome.latency_ms,
            }),
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok(ok_json(
        &ctx.req_id,
        VerifyGitProviderResponse {
            provider_id: id,
            reachable: outcome.reachable,
            account_login: outcome.account_login,
            latency_ms: outcome.latency_ms,
            verified_at,
            error: outcome.error,
        },
    ))
}
