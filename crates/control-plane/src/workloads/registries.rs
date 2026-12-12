//! Encrypted Private Container Registry Manager (`/api/v1/workloads/registries/*`, `EnvelopeCipher` v2).

use std::collections::BTreeSet;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use common::ssrf::{
    validate_http_or_https_url_with_allowed_private, validate_https_url_with_allowed_private,
};
use common::{
    Capability, DomainError, EphemeralRegistryAuth, ErrorCode, PageCursor, WorkspaceId, clamp_limit,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::Row;
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::rbac_scope::RequestAuditCtx;
use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{
    ACTION_REGISTRY_DELETE, ACTION_REGISTRY_MUTATE, canonical_payload_sha256,
    consume_four_eyes_defer_audit_in_tx_with_governance,
};
use crate::auth::policy::PolicyEngine;
use crate::auth::rbac::{AuthUser, StepUpVerified, WorkspaceContext, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::{ok_json, paginated_json};

const REGISTRY_COLS: &str = "id, workspace_id, name, server_address, username, \
                             (credentials_enc IS NOT NULL) AS has_credentials, \
                             credentials_key_version, tls_verify, created_at, updated_at";

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize)]
pub struct ContainerRegistryDto {
    pub id: Uuid,
    pub workspace_id: WorkspaceId,
    pub name: String,
    pub server_address: String,
    pub username: Option<String>,
    pub has_credentials: bool,
    pub credentials_key_version: i16,
    pub tls_verify: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListRegistriesQuery {
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<u16>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateRegistryRequest {
    pub name: String,
    pub server_address: String,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default = "default_true")]
    pub tls_verify: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateRegistryRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub server_address: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default)]
    pub clear_credentials: bool,
    #[serde(default)]
    pub tls_verify: Option<bool>,
}

fn row_to_registry_dto(row: &sqlx::postgres::PgRow) -> Result<ContainerRegistryDto, AppError> {
    Ok(ContainerRegistryDto {
        id: row.try_get("id")?,
        workspace_id: WorkspaceId::from_uuid(row.try_get("workspace_id")?),
        name: row.try_get("name")?,
        server_address: row.try_get("server_address")?,
        username: row.try_get("username")?,
        has_credentials: row.try_get("has_credentials")?,
        credentials_key_version: row.try_get("credentials_key_version")?,
        tls_verify: row.try_get("tls_verify")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

fn validate_registry_name(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 || trimmed.chars().any(char::is_control) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "registry name must be 1..=128 printable characters",
        ));
    }
    Ok(trimmed.to_owned())
}

fn validate_optional_username(raw: Option<&str>) -> Result<Option<String>, AppError> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(u) => {
            if u.len() > 255 || u.chars().any(char::is_control) {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "registry username must be 1..=255 printable characters",
                ));
            }
            Ok(Some(u.to_owned()))
        }
    }
}

fn validate_registry_secret(raw: &str) -> Result<&str, AppError> {
    if raw.trim().is_empty() || raw.len() > 16_384 {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "registry secret must be 1..=16384 non-empty bytes",
        ));
    }
    Ok(raw)
}

/// Validates registry `server_address` via `common::ssrf` and TLS policy (`https://` or `host[:port]`).
pub(crate) fn validate_registry_server_address(
    state: &AppState,
    raw: &str,
    tls_verify: bool,
) -> Result<String, AppError> {
    #[cfg(any(test, feature = "test-support"))]
    let allow_test_loopback =
        state.config.allow_insecure_s3_for_tests || state.config.allow_loopback_k8s_http_for_tests;
    #[cfg(not(any(test, feature = "test-support")))]
    let allow_test_loopback = {
        let _ = state;
        false
    };
    validate_registry_server_address_inner(allow_test_loopback, raw, tls_verify)
}

pub(crate) fn validate_registry_server_address_inner(
    allow_test_loopback: bool,
    raw: &str,
    tls_verify: bool,
) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 255
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "server_address must be 1..=255 valid characters",
        ));
    }
    let normalized_url = if trimmed.contains("://") {
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("http://") {
            if tls_verify {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "http:// registry server_address requires tls_verify=false",
                ));
            }
            trimmed.to_owned()
        } else if lower.starts_with("https://") {
            trimmed.to_owned()
        } else {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "registry server_address scheme must be https:// (or http:// when tls_verify=false)",
            ));
        }
    } else {
        if trimmed.contains('@')
            || trimmed.contains('/')
            || trimmed.contains('?')
            || trimmed.contains('#')
        {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "bare registry server_address must be host or host:port without path/userinfo",
            ));
        }
        format!("https://{trimmed}")
    };

    let parsed = Url::parse(&normalized_url).map_err(|err| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid registry server_address: {err}"),
        )
    })?;
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || (parsed.path() != "/" && !parsed.path().is_empty())
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "registry server_address must not contain userinfo, path, query, or fragment",
        ));
    }

    #[cfg(any(test, feature = "test-support"))]
    if allow_test_loopback {
        common::validate_url_allowing_http_loopback_for_test(&normalized_url, None, &[]).map_err(
            |err| {
                AppError::new(
                    ErrorCode::InvalidInput,
                    format!("SSRF guard rejected registry server_address: {err}"),
                )
            },
        )?;
        return Ok(trimmed.to_owned());
    }
    #[cfg(not(any(test, feature = "test-support")))]
    let _ = allow_test_loopback;

    let check = if parsed.scheme().eq_ignore_ascii_case("http") {
        validate_http_or_https_url_with_allowed_private(&normalized_url, None, &[], !tls_verify)
    } else {
        validate_https_url_with_allowed_private(&normalized_url, None, &[])
    };
    check.map_err(|err| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("SSRF guard rejected registry server_address: {err}"),
        )
    })?;
    Ok(trimmed.to_owned())
}

fn registry_aad_purpose(registry_id: Uuid) -> String {
    format!("registry:{registry_id}:creds")
}

/// Fetches and decrypts requested registries in `workspace_id`, keeping decryption strictly outside open SQL TXs.
pub(crate) async fn decrypt_registries_outside_tx(
    state: &AppState,
    workspace_id: WorkspaceId,
    registry_ids: &[Uuid],
) -> Result<Vec<EphemeralRegistryAuth>, AppError> {
    if registry_ids.is_empty() {
        return Ok(Vec::new());
    }
    let unique: Vec<Uuid> = registry_ids
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if unique.len() > 32 {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "at most 32 registry_ids may be referenced per operation",
        ));
    }

    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let rows = sqlx::query(
        "SELECT id, server_address, username, credentials_enc, tls_verify \
         FROM container_registries \
         WHERE workspace_id = $1 AND id = ANY($2)",
    )
    .bind(workspace_id.as_uuid())
    .bind(unique.as_slice())
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    if rows.len() != unique.len() {
        return Err(AppError::new(
            ErrorCode::NotFound,
            "one or more referenced container registries were not found in workspace",
        ));
    }

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let id: Uuid = row.try_get("id")?;
        let server_address: String = row.try_get("server_address")?;
        let username: Option<String> = row.try_get("username")?;
        let enc: Option<Vec<u8>> = row.try_get("credentials_enc")?;
        let tls_verify: bool = row.try_get("tls_verify")?;
        let secret = match enc {
            Some(blob) => {
                let raw = state
                    .crypto
                    .decrypt(workspace_id, &registry_aad_purpose(id), &blob)
                    .await?;
                let mut text_bytes = raw.to_vec();
                let s = String::from_utf8(std::mem::take(&mut text_bytes)).map_err(|_| {
                    AppError::new(
                        ErrorCode::InternalError,
                        "decrypted registry secret is not valid UTF-8",
                    )
                })?;
                Zeroizing::new(s)
            }
            None => Zeroizing::new(String::new()),
        };
        out.push(EphemeralRegistryAuth {
            server_address,
            username,
            secret,
            tls_verify,
        });
    }
    Ok(out)
}

/// `GET /api/v1/workloads/registries` (`viewer+`).
#[tracing::instrument(skip(state, query), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn list_registries(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Query(query): Query<ListRegistriesQuery>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::DockerRead, WorkspaceRole::Viewer)?;
    let limit = clamp_limit(query.limit)?;
    let cursor = match query.cursor.as_deref() {
        Some(raw) => {
            let decoded = PageCursor::decode(raw)?;
            let ts = decoded.ts.ok_or_else(|| {
                DomainError::InvalidCursor("cursor missing created_at timestamp".to_owned())
            })?;
            Some((ts, decoded.id))
        }
        None => None,
    };

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let rows = match cursor {
        Some((ts, id)) => {
            let q = format!(
                "SELECT {REGISTRY_COLS} FROM container_registries \
                 WHERE workspace_id = $1 AND (created_at, id) < ($2, $3) \
                 ORDER BY created_at DESC, id DESC LIMIT $4"
            );
            sqlx::query(&q)
                .bind(ws.workspace_id.as_uuid())
                .bind(ts)
                .bind(id)
                .bind(i64::from(limit) + 1)
                .fetch_all(&mut *tx)
                .await?
        }
        None => {
            let q = format!(
                "SELECT {REGISTRY_COLS} FROM container_registries \
                 WHERE workspace_id = $1 \
                 ORDER BY created_at DESC, id DESC LIMIT $2"
            );
            sqlx::query(&q)
                .bind(ws.workspace_id.as_uuid())
                .bind(i64::from(limit) + 1)
                .fetch_all(&mut *tx)
                .await?
        }
    };
    tx.commit().await?;

    let has_more = rows.len() > usize::from(limit);
    let mut items = Vec::with_capacity(rows.len().min(usize::from(limit)));
    for row in rows.into_iter().take(usize::from(limit)) {
        items.push(row_to_registry_dto(&row)?);
    }
    let next_cursor = if has_more {
        items
            .last()
            .map(|r| {
                PageCursor {
                    ts: Some(r.created_at),
                    sort_key: None,
                    id: r.id,
                }
                .encode()
            })
            .transpose()?
    } else {
        None
    };

    Ok(paginated_json(&req_id, items, next_cursor, has_more, limit))
}

/// `POST /api/v1/workloads/registries` (`admin`; `tls_verify=false` requires Step-Up + 4-Eyes).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn create_registry(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    payload: Result<Json<CreateRegistryRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_workspace(Capability::DockerWrite, WorkspaceRole::Admin)?;
    let req = map_json_rejection(payload)?;

    let name = validate_registry_name(&req.name)?;
    let server_address =
        validate_registry_server_address(&state, &req.server_address, req.tls_verify)?;
    let username = validate_optional_username(req.username.as_deref())?;
    let secret = req
        .secret
        .as_deref()
        .map(validate_registry_secret)
        .transpose()?;

    let peek_totp = if !req.tls_verify {
        StepUpVerified::peek_with_governance(
            &state,
            &ctx.headers,
            &ctx.auth,
            ctx.ws,
            Some(("registry.create_insecure", &name)),
        )
        .await?
        .used_totp
    } else {
        false
    };

    let id = Uuid::new_v4();
    let sealed = match secret {
        Some(sec) => Some(
            state
                .crypto
                .encrypt(
                    ctx.ws.workspace_id,
                    &registry_aad_purpose(id),
                    sec.as_bytes(),
                )
                .await?,
        ),
        None => None,
    };

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let key_version = sealed.as_ref().map_or(1_i16, |s| s.key_version);
    let enc_bytes = sealed.as_ref().map(|s| s.ciphertext.as_slice());

    let insert_sql = format!(
        "INSERT INTO container_registries \
         (id, workspace_id, name, server_address, username, credentials_enc, credentials_key_version, tls_verify) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
         RETURNING {REGISTRY_COLS}"
    );
    let row = match sqlx::query(&insert_sql)
        .bind(id)
        .bind(ctx.ws.workspace_id.as_uuid())
        .bind(&name)
        .bind(&server_address)
        .bind(&username)
        .bind(enc_bytes)
        .bind(key_version)
        .bind(req.tls_verify)
        .fetch_one(&mut *tx)
        .await
    {
        Ok(row) => row,
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(err.into());
        }
    };
    let dto = row_to_registry_dto(&row)?;

    let (step_up_used, approval_audit) = if !req.tls_verify {
        let approval_sha = canonical_payload_sha256(&json!({
            "name": name,
            "server_address": server_address,
            "username": username,
            "tls_verify": false,
        }));
        let audit = match consume_four_eyes_defer_audit_in_tx_with_governance(
            &mut tx,
            &state,
            ctx.ws.workspace_id,
            ctx.auth.user_id,
            ctx.ws.role,
            ctx.auth.session_id.is_some(),
            ctx.req_id.as_uuid(),
            ctx.ip_addr,
            &ctx.headers,
            ACTION_REGISTRY_MUTATE,
            &name,
            &approval_sha,
            peek_totp,
        )
        .await
        {
            Ok(audit) => audit,
            Err(err) => {
                let _ = tx.rollback().await;
                return Err(err);
            }
        };
        let used_totp = match StepUpVerified::consume_with_governance(
            &state,
            &ctx.headers,
            &ctx.auth,
            ctx.ws,
            Some(("registry.create_insecure", &name)),
        )
        .await
        {
            Ok(s) => s.used_totp,
            Err(err) => {
                let _ = tx.rollback().await;
                return Err(err);
            }
        };
        (used_totp, audit)
    } else {
        (false, None)
    };

    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up: step_up_used,
            action: "registry.created",
            target_type: "container_registry",
            target_id: &id.to_string(),
            metadata: json!({
                "name": dto.name,
                "server_address": dto.server_address,
                "has_credentials": dto.has_credentials,
                "tls_verify": dto.tls_verify,
            }),
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    if let Some(audit) = approval_audit {
        audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await?;
    }
    tx.commit().await?;

    Ok((StatusCode::CREATED, ok_json(&ctx.req_id, dto)))
}

/// `PUT /api/v1/workloads/registries/{id}` (`admin`; secret rotation/clear or `tls_verify=false` requires Step-Up + 4-Eyes).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, registry_id = %id))]
pub async fn update_registry(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
    payload: Result<Json<UpdateRegistryRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_workspace(Capability::DockerWrite, WorkspaceRole::Admin)?;
    let req = map_json_rejection(payload)?;

    if req.secret.is_some() && req.clear_credentials {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "cannot supply 'secret' and 'clear_credentials=true' together",
        ));
    }
    let new_secret = req
        .secret
        .as_deref()
        .map(validate_registry_secret)
        .transpose()?;

    let mut read_tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let existing = sqlx::query(
        "SELECT name, server_address, username, credentials_enc, credentials_key_version, tls_verify \
         FROM container_registries WHERE id = $1 AND workspace_id = $2",
    )
    .bind(id)
    .bind(ctx.ws.workspace_id.as_uuid())
    .fetch_optional(&mut *read_tx)
    .await?
    .ok_or_else(|| AppError::new(ErrorCode::NotFound, "container registry not found"))?;
    read_tx.commit().await?;

    let cur_name: String = existing.try_get("name")?;
    let cur_addr: String = existing.try_get("server_address")?;
    let cur_user: Option<String> = existing.try_get("username")?;
    let cur_enc: Option<Vec<u8>> = existing.try_get("credentials_enc")?;
    let cur_ver: i16 = existing.try_get("credentials_key_version")?;
    let cur_tls: bool = existing.try_get("tls_verify")?;

    let final_name = match req.name.as_deref() {
        Some(raw) => validate_registry_name(raw)?,
        None => cur_name,
    };
    let final_tls = req.tls_verify.unwrap_or(cur_tls);
    let final_addr = match req.server_address.as_deref() {
        Some(raw) => validate_registry_server_address(&state, raw, final_tls)?,
        None => validate_registry_server_address(&state, &cur_addr, final_tls)?,
    };
    let final_user = match req.username {
        Some(ref raw) => validate_optional_username(Some(raw))?,
        None => cur_user.clone(),
    };

    if !cur_addr.eq_ignore_ascii_case(&final_addr)
        && cur_enc.is_some()
        && req.secret.is_none()
        && !req.clear_credentials
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "changing container registry server_address while preserving existing credentials is forbidden; supply a new secret or set clear_credentials=true",
        ));
    }

    let requires_privileged_gate = !final_tls
        || final_addr != cur_addr
        || final_user != cur_user
        || req.secret.is_some()
        || req.clear_credentials;
    let target_binding = id.to_string();

    let peek_totp = if requires_privileged_gate {
        StepUpVerified::peek_with_governance(
            &state,
            &ctx.headers,
            &ctx.auth,
            ctx.ws,
            Some(("registry.rotate", &target_binding)),
        )
        .await?
        .used_totp
    } else {
        false
    };

    let (final_enc, final_ver) = if let Some(sec) = new_secret {
        let sealed = state
            .crypto
            .encrypt(
                ctx.ws.workspace_id,
                &registry_aad_purpose(id),
                sec.as_bytes(),
            )
            .await?;
        (Some(sealed.ciphertext), sealed.key_version)
    } else if req.clear_credentials {
        (None, 1)
    } else {
        (cur_enc, cur_ver)
    };

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let locked = sqlx::query(
        "SELECT server_address, (credentials_enc IS NOT NULL) AS has_creds \
         FROM container_registries WHERE id = $1 AND workspace_id = $2 FOR UPDATE",
    )
    .bind(id)
    .bind(ctx.ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    let Some(locked_row) = locked else {
        if let Err(rb_err) = tx.rollback().await {
            tracing::warn!(error = ?rb_err, "registry update not-found rollback failed");
        }
        return Err(AppError::new(
            ErrorCode::NotFound,
            "container registry not found",
        ));
    };
    let locked_addr: String = locked_row.try_get("server_address")?;
    let locked_has_creds: bool = locked_row.try_get("has_creds")?;
    if !locked_addr.eq_ignore_ascii_case(&final_addr)
        && locked_has_creds
        && req.secret.is_none()
        && !req.clear_credentials
    {
        if let Err(rb_err) = tx.rollback().await {
            tracing::warn!(error = ?rb_err, "registry update origin-guard rollback failed");
        }
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "changing container registry server_address while preserving existing credentials is forbidden; supply a new secret or set clear_credentials=true",
        ));
    }
    let update_sql = format!(
        "UPDATE container_registries \
         SET name = $3, server_address = $4, username = $5, credentials_enc = $6, \
             credentials_key_version = $7, tls_verify = $8, updated_at = now() \
         WHERE id = $1 AND workspace_id = $2 \
         RETURNING {REGISTRY_COLS}"
    );
    let row = match sqlx::query(&update_sql)
        .bind(id)
        .bind(ctx.ws.workspace_id.as_uuid())
        .bind(&final_name)
        .bind(&final_addr)
        .bind(&final_user)
        .bind(final_enc.as_deref())
        .bind(final_ver)
        .bind(final_tls)
        .fetch_optional(&mut *tx)
        .await
    {
        Ok(Some(row)) => row,
        Ok(None) => {
            tx.rollback().await?;
            return Err(AppError::new(
                ErrorCode::NotFound,
                "container registry not found",
            ));
        }
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(err.into());
        }
    };
    let dto = row_to_registry_dto(&row)?;

    let (step_up_used, approval_audit) = if requires_privileged_gate {
        let approval_sha = canonical_payload_sha256(&json!({
            "registry_id": id,
            "server_address": final_addr,
            "username": final_user,
            "tls_verify": final_tls,
            "rotated_secret": req.secret.is_some(),
            "cleared_credentials": req.clear_credentials,
        }));
        let audit = match consume_four_eyes_defer_audit_in_tx_with_governance(
            &mut tx,
            &state,
            ctx.ws.workspace_id,
            ctx.auth.user_id,
            ctx.ws.role,
            ctx.auth.session_id.is_some(),
            ctx.req_id.as_uuid(),
            ctx.ip_addr,
            &ctx.headers,
            ACTION_REGISTRY_MUTATE,
            &target_binding,
            &approval_sha,
            peek_totp,
        )
        .await
        {
            Ok(audit) => audit,
            Err(err) => {
                let _ = tx.rollback().await;
                return Err(err);
            }
        };
        let used_totp = match StepUpVerified::consume_with_governance(
            &state,
            &ctx.headers,
            &ctx.auth,
            ctx.ws,
            Some(("registry.rotate", &target_binding)),
        )
        .await
        {
            Ok(s) => s.used_totp,
            Err(err) => {
                let _ = tx.rollback().await;
                return Err(err);
            }
        };
        (used_totp, audit)
    } else {
        (false, None)
    };

    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up: step_up_used,
            action: "registry.updated",
            target_type: "container_registry",
            target_id: &target_binding,
            metadata: json!({
                "name": dto.name,
                "server_address": dto.server_address,
                "has_credentials": dto.has_credentials,
                "tls_verify": dto.tls_verify,
            }),
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    if let Some(audit) = approval_audit {
        audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await?;
    }
    tx.commit().await?;

    Ok(ok_json(&ctx.req_id, dto))
}

/// `DELETE /api/v1/workloads/registries/{id}` (`admin` + `30s` Step-Up + 4-Eyes).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, registry_id = %id))]
pub async fn delete_registry(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_workspace(Capability::DockerWrite, WorkspaceRole::Admin)?;
    let target_binding = id.to_string();

    let peek_totp = StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some(("registry.delete", &target_binding)),
    )
    .await?
    .used_totp;

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let name: Option<String> = sqlx::query_scalar(
        "DELETE FROM container_registries WHERE id = $1 AND workspace_id = $2 RETURNING name",
    )
    .bind(id)
    .bind(ctx.ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    let Some(name) = name else {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::NotFound,
            "container registry not found",
        ));
    };

    let approval_sha = canonical_payload_sha256(&json!({ "registry_id": id }));
    let approval_audit = match consume_four_eyes_defer_audit_in_tx_with_governance(
        &mut tx,
        &state,
        ctx.ws.workspace_id,
        ctx.auth.user_id,
        ctx.ws.role,
        ctx.auth.session_id.is_some(),
        ctx.req_id.as_uuid(),
        ctx.ip_addr,
        &ctx.headers,
        ACTION_REGISTRY_DELETE,
        &target_binding,
        &approval_sha,
        peek_totp,
    )
    .await
    {
        Ok(audit) => audit,
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(err);
        }
    };
    let used_totp = match StepUpVerified::consume_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some(("registry.delete", &target_binding)),
    )
    .await
    {
        Ok(s) => s.used_totp,
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(err);
        }
    };

    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up: used_totp,
            action: "registry.deleted",
            target_type: "container_registry",
            target_id: &target_binding,
            metadata: json!({ "name": name }),
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    if let Some(audit) = approval_audit {
        audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await?;
    }
    tx.commit().await?;

    Ok(ok_json(&ctx.req_id, json!({ "deleted": true, "id": id })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_server_address_enforces_https_and_ssrf_blocks() {
        assert_eq!(
            validate_registry_server_address_inner(false, "ghcr.io", true)
                .ok()
                .as_deref(),
            Some("ghcr.io")
        );
        assert_eq!(
            validate_registry_server_address_inner(false, "registry.example.com:5000", true)
                .ok()
                .as_deref(),
            Some("registry.example.com:5000")
        );
        assert!(validate_registry_server_address_inner(false, "https://quay.io", true).is_ok());
        assert!(
            validate_registry_server_address_inner(false, "http://registry.example.com", false)
                .is_ok()
        );

        for bad in [
            "http://ghcr.io",
            "https://127.0.0.1:5000",
            "http://169.254.169.254",
            "https://10.0.0.5:5000",
            "https://192.168.1.10",
            "https://localhost:5000",
            "ftp://ghcr.io",
            "user:pass@ghcr.io",
            "ghcr.io/org/repo",
        ] {
            let tls_flag = bad != "http://169.254.169.254";
            assert!(
                validate_registry_server_address_inner(false, bad, tls_flag).is_err(),
                "server_address '{bad}' must be rejected"
            );
        }
    }
}
