//! Core `/api/v1/auth` handlers (`login`, `login/mfa`, `logout`, `me`) and session creation.

use core::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use axum::Json;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, header};
use axum::response::{IntoResponse, Response};
use chrono::{Duration as ChronoDuration, Utc};
use common::{ErrorCode, UserId, WorkspaceId};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

use crate::AppState;
use crate::auth::AuthRuntime;
use crate::auth::jwt::{
    sign_access_token_with_config, sign_mfa_challenge_token_with_issuer,
    verify_mfa_challenge_token_with_issuer,
};
use crate::auth::password::{MAX_PASSWORD_BYTES, verify_password_or_dummy};
use crate::auth::profile::{AuthUserProfile, ClientIp, load_user_profile, resolve_user_workspace};
use crate::auth::rbac::{
    AuthUser, OptionalApiKeyWorkspaceScope, WorkspaceRole, generate_opaque_token,
    parse_optional_workspace_header, sha256_hex,
};
use crate::auth::refresh::{
    REMEMBER_SESSION_LABEL, build_refresh_cookie, clear_refresh_cookie, extract_refresh_cookie,
};
use crate::auth::totp::{
    HashedRecoveryCode, consume_recovery_code, consume_totp_step_atomic, decrypt_totp_secret,
    verify_totp_code_with_step,
};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;

const MAX_EMAIL_BYTES: usize = 254;

#[derive(Deserialize)]
pub struct LoginRequest {
    pub email: String,
    pub password: SecretString,
    #[serde(default)]
    pub remember_session: bool,
}

impl fmt::Debug for LoginRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginRequest")
            .field("email", &self.email)
            .field("password", &"[REDACTED]")
            .field("remember_session", &self.remember_session)
            .finish()
    }
}

#[derive(Deserialize)]
pub struct LoginMfaRequest {
    pub mfa_challenge_token: SecretString,
    pub code: SecretString,
}

impl fmt::Debug for LoginMfaRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginMfaRequest")
            .field("mfa_challenge_token", &"[REDACTED]")
            .field("code", &"[REDACTED]")
            .finish()
    }
}

#[derive(Serialize)]
struct LoginSuccessPayload {
    mfa_required: bool,
    access_token: String,
    user: AuthUserProfile,
}

async fn create_refresh_session(
    state: &AppState,
    req_id: &RequestId,
    user_id: UserId,
    is_superadmin: bool,
    workspace_id: WorkspaceId,
    active_role: WorkspaceRole,
    remember_session: bool,
) -> Result<Response, AppError> {
    let ttl_secs = if remember_session {
        state.config.jwt_and_totp.refresh_remember_ttl_secs
    } else {
        state.config.jwt_and_totp.refresh_ttl_secs
    };
    let raw_refresh = generate_opaque_token("k8sr_");
    let token_hash = sha256_hex(&raw_refresh);
    let session_id = Uuid::new_v4();
    let expires_at = Utc::now() + ChronoDuration::seconds(ttl_secs);
    let label = remember_session.then_some(REMEMBER_SESSION_LABEL);

    sqlx::query(
        "INSERT INTO auth_sessions \
         (id, user_id, workspace_id, token_kind, token_hash, label, expires_at) \
         VALUES ($1, $2, $3, 'refresh', $4, $5, $6)",
    )
    .bind(session_id)
    .bind(user_id.as_uuid())
    .bind(workspace_id.as_uuid())
    .bind(&token_hash)
    .bind(label)
    .bind(expires_at)
    .execute(&state.pool)
    .await?;

    let access_token = sign_access_token_with_config(
        state.config.jwt_secret(),
        &state.config.jwt_and_totp,
        user_id,
        is_superadmin,
        Some(session_id),
    )?;
    let profile = load_user_profile(&state.pool, user_id, workspace_id, active_role).await?;
    let cookie = build_refresh_cookie(&raw_refresh, ttl_secs, state.config.security.cookie_secure)?;

    let mut resp = ok_json(
        req_id,
        LoginSuccessPayload {
            mfa_required: false,
            access_token,
            user: profile,
        },
    )
    .into_response();
    resp.headers_mut().insert(header::SET_COOKIE, cookie);
    Ok(resp)
}

/// `POST /api/v1/auth/login` — Rate-limited Argon2id login with constant-path dummy hash & MFA challenge.
#[tracing::instrument(skip(state, runtime, headers, payload))]
pub async fn login(
    State(state): State<AppState>,
    Extension(runtime): Extension<Arc<AuthRuntime>>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    headers: HeaderMap,
    Json(payload): Json<LoginRequest>,
) -> Result<Response, AppError> {
    let ip_key = ip_addr.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    runtime.rate_limiter.check_login_ip(ip_key)?;

    let email_trimmed = payload.email.trim();
    let pw = payload.password.expose_secret();
    if email_trimmed.is_empty() || pw.is_empty() {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "email and password are required",
        ));
    }
    if email_trimmed.len() > MAX_EMAIL_BYTES || pw.len() > MAX_PASSWORD_BYTES {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "email must be <= 254 bytes and password <= 1024 bytes",
        ));
    }
    let normalized_email = email_trimmed.to_ascii_lowercase();
    runtime.rate_limiter.check_login_email(&normalized_email)?;

    let row = sqlx::query(
        "SELECT id, password_hash, totp_enabled, is_superadmin, is_active \
         FROM users WHERE lower(email) = $1",
    )
    .bind(&normalized_email)
    .fetch_optional(&state.pool)
    .await?;

    let candidate_hash: Option<String> = row.as_ref().and_then(|r| {
        let active: bool = r.try_get("is_active").ok()?;
        active.then(|| r.try_get::<String, _>("password_hash").ok())?
    });

    let verified =
        verify_password_or_dummy(payload.password.expose_secret(), candidate_hash.as_deref())
            .await?;

    let Some(user_row) = row else {
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "invalid email or password",
        ));
    };
    let is_active: bool = user_row.try_get("is_active")?;
    if !verified || !is_active {
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "invalid email or password",
        ));
    }

    let user_id = UserId::from_uuid(user_row.try_get("id")?);
    let is_superadmin: bool = user_row.try_get("is_superadmin")?;
    let totp_enabled: bool = user_row.try_get("totp_enabled")?;
    let explicit_ws = parse_optional_workspace_header(&headers)?;
    let (workspace_id, role) =
        resolve_user_workspace(&state.pool, user_id, is_superadmin, explicit_ws).await?;

    if totp_enabled {
        let challenge = sign_mfa_challenge_token_with_issuer(
            state.config.jwt_secret(),
            &state.config.jwt_and_totp.jwt_issuer,
            user_id,
            payload.remember_session,
        )?;
        return Err(
            AppError::new(ErrorCode::MfaRequired, "TOTP verification required")
                .with_details(serde_json::json!({ "mfa_challenge_token": challenge })),
        );
    }

    create_refresh_session(
        &state,
        &req_id,
        user_id,
        is_superadmin,
        workspace_id,
        role,
        payload.remember_session,
    )
    .await
}

/// `POST /api/v1/auth/login/mfa` — Completes MFA challenge via 6-digit TOTP or single-use recovery code.
#[tracing::instrument(skip(state, runtime, headers, payload))]
pub async fn login_mfa(
    State(state): State<AppState>,
    Extension(runtime): Extension<Arc<AuthRuntime>>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    headers: HeaderMap,
    Json(payload): Json<LoginMfaRequest>,
) -> Result<Response, AppError> {
    let ip_key = ip_addr.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let claims = verify_mfa_challenge_token_with_issuer(
        state.config.jwt_secret(),
        &state.config.jwt_and_totp.jwt_issuer,
        payload.mfa_challenge_token.expose_secret(),
    )?;
    runtime.rate_limiter.check_mfa(ip_key, claims.sub)?;

    let superadmin_flag: Option<bool> =
        sqlx::query_scalar("SELECT is_superadmin FROM users WHERE id = $1")
            .bind(claims.sub.as_uuid())
            .fetch_optional(&state.pool)
            .await?;
    let is_superadmin_pre = superadmin_flag
        .ok_or_else(|| AppError::new(ErrorCode::Unauthorized, "user account not found"))?;
    let explicit_ws = parse_optional_workspace_header(&headers)?;
    let (workspace_id, role) =
        resolve_user_workspace(&state.pool, claims.sub, is_superadmin_pre, explicit_ws).await?;

    let mut tx: Transaction<'_, Postgres> = begin_workspace_tx(&state.pool, workspace_id).await?;
    let user_row = sqlx::query(
        "SELECT totp_secret_enc, totp_enabled, totp_last_step, recovery_codes_hash, \
                is_superadmin, is_active \
         FROM users WHERE id = $1 FOR UPDATE",
    )
    .bind(claims.sub.as_uuid())
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| AppError::new(ErrorCode::Unauthorized, "user account not found"))?;

    let is_active: bool = user_row.try_get("is_active")?;
    let totp_enabled: bool = user_row.try_get("totp_enabled")?;
    let is_superadmin: bool = user_row.try_get("is_superadmin")?;
    let last_step: Option<i64> = user_row.try_get("totp_last_step")?;
    let secret_enc: Option<Vec<u8>> = user_row.try_get("totp_secret_enc")?;
    let recovery_json: sqlx::types::Json<Vec<HashedRecoveryCode>> =
        user_row.try_get("recovery_codes_hash")?;

    if !is_active || !totp_enabled {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "multi-factor authentication is not active",
        ));
    }

    let raw_code = payload.code.expose_secret().trim();
    if raw_code.len() == 6 && raw_code.bytes().all(|b| b.is_ascii_digit()) {
        let encrypted = secret_enc.ok_or_else(|| {
            AppError::new(ErrorCode::InternalError, "TOTP secret missing for user")
        })?;
        let secret =
            decrypt_totp_secret(state.config.master_encryption_key(), claims.sub, &encrypted)?;
        let matched_step =
            verify_totp_code_with_step(&secret, raw_code, Utc::now().timestamp(), last_step)?;
        if !consume_totp_step_atomic(&mut *tx, claims.sub, matched_step).await? {
            tx.rollback().await?;
            return Err(AppError::new(
                ErrorCode::Unauthorized,
                "TOTP code already used in this time window",
            ));
        }
    } else {
        let mut codes = recovery_json.0;
        if !consume_recovery_code(&mut codes, raw_code)? {
            tx.rollback().await?;
            return Err(AppError::new(
                ErrorCode::Unauthorized,
                "invalid authenticator or recovery code",
            ));
        }
        sqlx::query("UPDATE users SET recovery_codes_hash = $1, updated_at = now() WHERE id = $2")
            .bind(sqlx::types::Json(&codes))
            .bind(claims.sub.as_uuid())
            .execute(&mut *tx)
            .await?;

        record_audit_event(
            &mut tx,
            AuditEventInsert {
                workspace_id,
                actor_user_id: Some(claims.sub),
                request_id: req_id.as_uuid(),
                step_up: true,
                action: "auth.recovery_code.used",
                target_type: "user",
                target_id: &claims.sub.to_string(),
                metadata: serde_json::json!({ "remaining_codes": codes.len() }),
                ip_addr,
            },
        )
        .await?;
    }
    tx.commit().await?;

    create_refresh_session(
        &state,
        &req_id,
        claims.sub,
        is_superadmin,
        workspace_id,
        role,
        claims.remember.unwrap_or(false),
    )
    .await
}

/// `POST /api/v1/auth/logout` — Revokes active session/cookie and clears `HttpOnly` refresh cookie.
#[tracing::instrument(skip(state, headers), fields(user_id = %auth.user_id))]
pub async fn logout(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    if let Some(sid) = auth.session_id {
        sqlx::query(
            "UPDATE auth_sessions SET revoked_at = now() \
             WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL",
        )
        .bind(sid)
        .bind(auth.user_id.as_uuid())
        .execute(&state.pool)
        .await?;
    }

    if let Some(cookie_tok) = extract_refresh_cookie(&headers) {
        let hash = sha256_hex(&cookie_tok);
        sqlx::query(
            "UPDATE auth_sessions SET revoked_at = now() \
             WHERE token_hash = $1 AND user_id = $2 AND revoked_at IS NULL",
        )
        .bind(hash)
        .bind(auth.user_id.as_uuid())
        .execute(&state.pool)
        .await?;
    }

    let mut resp = ok_json(&req_id, serde_json::json!({ "logged_out": true })).into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        clear_refresh_cookie(state.config.security.cookie_secure),
    );
    Ok(resp)
}

/// `GET /api/v1/auth/me` — Returns current profile, active `workspace_id`, `role`, and workspaces.
#[tracing::instrument(skip(state, headers, scoped_ws), fields(user_id = %auth.user_id))]
pub async fn me(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    headers: HeaderMap,
    OptionalApiKeyWorkspaceScope(scoped_ws): OptionalApiKeyWorkspaceScope,
) -> Result<impl IntoResponse, AppError> {
    let explicit_ws = parse_optional_workspace_header(&headers)?;
    let target_ws = match scoped_ws {
        Some(key_ws) => {
            if let Some(req_ws) = explicit_ws
                && req_ws != key_ws
            {
                return Err(AppError::new(
                    ErrorCode::Forbidden,
                    "API key is not authorized for this workspace",
                ));
            }
            Some(key_ws)
        }
        None => explicit_ws,
    };
    let (workspace_id, role) =
        resolve_user_workspace(&state.pool, auth.user_id, auth.is_superadmin, target_ws).await?;
    let mut profile = load_user_profile(&state.pool, auth.user_id, workspace_id, role).await?;
    if let Some(key_ws) = scoped_ws {
        profile.workspaces.retain(|w| w.id == key_ws);
    }
    Ok(ok_json(&req_id, profile))
}
