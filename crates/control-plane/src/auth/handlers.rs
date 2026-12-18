//! Core `/api/v1/auth` handlers (`login`, `login/mfa`, `logout`, `me`) and session creation.

use core::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use axum::Json;
use axum::extract::{Extension, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use common::{ErrorCode, UserId};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use sqlx::Row;

use crate::AppState;
use crate::auth::AuthRuntime;
use crate::auth::jwt::{
    sign_mfa_challenge_token_with_ttl, sign_mfa_enroll_token_with_ttl,
    verify_mfa_challenge_token_with_issuer,
};
use crate::auth::lockout::{
    record_failed_auth_audit, reserve_login_attempt, reset_failed_login_attempts,
};
use crate::auth::password::{MAX_PASSWORD_BYTES, verify_password_or_dummy};
use crate::auth::profile::{ClientIp, resolve_user_workspace};
use crate::auth::rbac::parse_optional_workspace_header;
use crate::auth::session_handlers::create_refresh_session;
use crate::auth::totp::{
    HashedRecoveryCode, consume_recovery_code, consume_totp_step_atomic, decrypt_totp_with_cipher,
    verify_totp_code_with_step,
};
use crate::automation::load_effective_workspace_policy;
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
    runtime.rate_limiter.check_login_ip(ip_key).await?;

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

    let row = sqlx::query(
        "SELECT id, is_superadmin, is_active, failed_login_count, locked_until \
         FROM users WHERE lower(email) = $1",
    )
    .bind(&normalized_email)
    .fetch_optional(&state.pool)
    .await?;

    let Some(user_row) = row else {
        runtime
            .rate_limiter
            .check_login_email(&normalized_email)
            .await?;
        let _dummy_ok: bool = verify_password_or_dummy(pw, None).await?;
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "invalid email or password",
        ));
    };

    let user_id = UserId::from_uuid(user_row.try_get("id")?);
    let is_superadmin: bool = user_row.try_get("is_superadmin")?;
    let is_active: bool = user_row.try_get("is_active")?;
    let failed_login_count: i32 = user_row.try_get("failed_login_count")?;
    let locked_until: Option<DateTime<Utc>> = user_row.try_get("locked_until")?;

    runtime.rate_limiter.check_login_email_user(user_id).await?;

    let now = Utc::now();
    if locked_until.is_some_and(|until| until > now) {
        let _dummy_ok: bool = verify_password_or_dummy(pw, None).await?;
        record_failed_auth_audit(
            &state.pool,
            state.audit_chain_key.as_bytes(),
            user_id,
            is_superadmin,
            None,
            req_id.as_uuid(),
            ip_addr,
            "auth.login.failed",
            serde_json::json!({
                "reason": "account_locked",
                "failed_count": failed_login_count,
            }),
        )
        .await?;
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "invalid email or password",
        ));
    }

    if !is_active {
        let _dummy_ok: bool = verify_password_or_dummy(pw, None).await?;
        record_failed_auth_audit(
            &state.pool,
            state.audit_chain_key.as_bytes(),
            user_id,
            is_superadmin,
            None,
            req_id.as_uuid(),
            ip_addr,
            "auth.login.failed",
            serde_json::json!({ "reason": "account_inactive" }),
        )
        .await?;
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "invalid email or password",
        ));
    }

    let Some(slot) = reserve_login_attempt(
        &state.pool,
        user_id,
        state.config.auth.lockout_threshold,
        state.config.auth.lockout_duration_secs,
    )
    .await?
    else {
        let cur = sqlx::query(
            "SELECT is_active, is_superadmin, failed_login_count \
             FROM users WHERE id = $1",
        )
        .bind(user_id.as_uuid())
        .fetch_optional(&state.pool)
        .await?;
        if let Some(cur_row) = cur {
            let cur_active: bool = cur_row.try_get("is_active")?;
            let cur_superadmin: bool = cur_row.try_get("is_superadmin")?;
            let cur_count: i32 = cur_row.try_get("failed_login_count")?;
            let _dummy_ok: bool = verify_password_or_dummy(pw, None).await?;
            if !cur_active {
                return Err(AppError::new(
                    ErrorCode::Unauthorized,
                    "invalid email or password",
                ));
            }
            record_failed_auth_audit(
                &state.pool,
                state.audit_chain_key.as_bytes(),
                user_id,
                cur_superadmin,
                None,
                req_id.as_uuid(),
                ip_addr,
                "auth.login.failed",
                serde_json::json!({
                    "reason": "account_locked",
                    "failed_count": cur_count,
                }),
            )
            .await?;
            return Err(AppError::new(
                ErrorCode::Unauthorized,
                "invalid email or password",
            ));
        }
        let _dummy_ok: bool = verify_password_or_dummy(pw, None).await?;
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "invalid email or password",
        ));
    };

    let is_superadmin = slot.is_superadmin;
    let totp_enabled = slot.totp_enabled;
    let verified = verify_password_or_dummy(pw, Some(&slot.password_hash)).await?;

    if !verified {
        let locked_now = slot.locked_until.is_some_and(|u| u > Utc::now());
        record_failed_auth_audit(
            &state.pool,
            state.audit_chain_key.as_bytes(),
            user_id,
            is_superadmin,
            None,
            req_id.as_uuid(),
            ip_addr,
            "auth.login.failed",
            serde_json::json!({
                "reason": "invalid_password",
                "failed_count": slot.failed_login_count,
                "locked": locked_now,
            }),
        )
        .await?;
        if locked_now {
            let ip_text = ip_addr
                .map(|ip| ip.to_string())
                .unwrap_or_else(|| "unknown".to_owned());
            crate::alerts::security_incidents::emit_security_incident_for_user(
                &state,
                user_id,
                is_superadmin,
                None,
                crate::alerts::security_incidents::SecurityIncidentKind::AuthLoginLockedOut,
                format!("security:auth-lockout:{user_id}"),
                format!("Account lockout triggered for user {user_id}"),
                format!(
                    "Account reached {} failed password login attempts from IP {ip_text} and was locked.",
                    slot.failed_login_count
                ),
            )
            .await;
        }
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "invalid email or password",
        ));
    }

    reset_failed_login_attempts(&state.pool, user_id).await?;
    let explicit_ws = parse_optional_workspace_header(&headers)?;
    let (workspace_id, role) =
        resolve_user_workspace(&state.pool, user_id, is_superadmin, explicit_ws).await?;
    let policy = load_effective_workspace_policy(&state.pool, &state.config, workspace_id).await?;

    if totp_enabled {
        let challenge = sign_mfa_challenge_token_with_ttl(
            &state.jwt_keys,
            &state.config.jwt_and_totp.jwt_issuer,
            user_id,
            payload.remember_session,
            policy.mfa_challenge_ttl_secs,
        )?;
        return Err(
            AppError::new(ErrorCode::MfaRequired, "TOTP verification required")
                .with_details(serde_json::json!({ "mfa_challenge_token": challenge })),
        );
    }

    if policy.require_mfa {
        let mfa_token = sign_mfa_enroll_token_with_ttl(
            &state.jwt_keys,
            &state.config.jwt_and_totp.jwt_issuer,
            user_id,
            policy.mfa_enroll_ttl_secs,
        )?;
        return Ok(ok_json(
            &req_id,
            serde_json::json!({
                "mfa_enrollment_required": true,
                "mfa_token": mfa_token,
            }),
        )
        .into_response());
    }

    create_refresh_session(
        &state,
        &req_id,
        user_id,
        is_superadmin,
        workspace_id,
        role,
        payload.remember_session,
        ip_addr,
        &headers,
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
        &state.jwt_keys,
        &state.config.jwt_and_totp.jwt_issuer,
        payload.mfa_challenge_token.expose_secret(),
    )?;
    runtime.rate_limiter.check_mfa(ip_key, claims.sub).await?;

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

    let jti_hash: [u8; 32] =
        Sha256::digest(format!("mfa_challenge_jti:{}", claims.jti).as_bytes()).into();
    let jti_expires_at = DateTime::<Utc>::from_timestamp(claims.exp, 0)
        .unwrap_or_else(|| Utc::now() + chrono::Duration::minutes(5));
    let raw_code = payload.code.expose_secret().trim();

    // SEC-P2-1: Single atomic TX locks `users FOR UPDATE`, verifies TOTP/recovery code, and consumes
    // challenge `jti` strictly AFTER valid verification so concurrent recovery-code / challenge replays fail closed.
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let user_row = sqlx::query(
        "SELECT totp_secret_enc, totp_enabled, totp_last_step, recovery_codes_hash, \
                is_superadmin, is_active \
         FROM users WHERE id = $1 FOR UPDATE",
    )
    .bind(claims.sub.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;

    let Some(user_row) = user_row else {
        if let Err(rb_err) = tx.rollback().await {
            tracing::warn!(error = ?rb_err, "login_mfa missing user rollback failed");
        }
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "user account not found",
        ));
    };

    let is_active: bool = user_row.try_get("is_active")?;
    let totp_enabled: bool = user_row.try_get("totp_enabled")?;
    let is_superadmin: bool = user_row.try_get("is_superadmin")?;
    let last_step: Option<i64> = user_row.try_get("totp_last_step")?;
    let secret_enc: Option<Vec<u8>> = user_row.try_get("totp_secret_enc")?;
    let recovery_json: sqlx::types::Json<Vec<HashedRecoveryCode>> =
        user_row.try_get("recovery_codes_hash")?;

    if !is_active || !totp_enabled {
        if let Err(rb_err) = tx.rollback().await {
            tracing::warn!(error = ?rb_err, "login_mfa inactive mfa rollback failed");
        }
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "multi-factor authentication is not active",
        ));
    }

    if raw_code.len() == 6 && raw_code.bytes().all(|b| b.is_ascii_digit()) {
        let Some(encrypted) = secret_enc else {
            if let Err(rb_err) = tx.rollback().await {
                tracing::warn!(error = ?rb_err, "login_mfa missing totp secret rollback failed");
            }
            return Err(AppError::new(
                ErrorCode::InternalError,
                "TOTP secret missing for user",
            ));
        };
        let secret = match decrypt_totp_with_cipher(&state.crypto, claims.sub, &encrypted).await {
            Ok(s) => s,
            Err(err) => {
                if let Err(rb_err) = tx.rollback().await {
                    tracing::warn!(error = ?rb_err, "login_mfa decrypt rollback failed");
                }
                return Err(err);
            }
        };
        let matched_step = match verify_totp_code_with_step(
            &secret,
            raw_code,
            Utc::now().timestamp(),
            last_step,
        ) {
            Ok(step) => step,
            Err(err) => {
                if let Err(rb_err) = tx.rollback().await {
                    tracing::warn!(error = ?rb_err, "login_mfa invalid totp rollback failed");
                }
                record_failed_auth_audit(
                    &state.pool,
                    state.audit_chain_key.as_bytes(),
                    claims.sub,
                    is_superadmin,
                    Some(workspace_id),
                    req_id.as_uuid(),
                    ip_addr,
                    "auth.mfa.failed",
                    serde_json::json!({ "kind": "login_mfa", "method": "totp" }),
                )
                .await?;
                return Err(err);
            }
        };

        if !consume_totp_step_atomic(&mut *tx, claims.sub, matched_step).await? {
            if let Err(rb_err) = tx.rollback().await {
                tracing::warn!(error = ?rb_err, "login_mfa totp replay rollback failed");
            }
            record_failed_auth_audit(
                &state.pool,
                state.audit_chain_key.as_bytes(),
                claims.sub,
                is_superadmin,
                Some(workspace_id),
                req_id.as_uuid(),
                ip_addr,
                "auth.mfa.failed",
                serde_json::json!({ "kind": "login_mfa", "reason": "totp_replay" }),
            )
            .await?;
            return Err(AppError::new(
                ErrorCode::Unauthorized,
                "TOTP code already used in this time window",
            ));
        }
    } else {
        let mut codes = recovery_json.0;
        let matched = match consume_recovery_code(&mut codes, raw_code) {
            Ok(ok) => ok,
            Err(err) => {
                if let Err(rb_err) = tx.rollback().await {
                    tracing::warn!(error = ?rb_err, "login_mfa recovery verify error rollback failed");
                }
                return Err(err);
            }
        };
        if !matched {
            if let Err(rb_err) = tx.rollback().await {
                tracing::warn!(error = ?rb_err, "login_mfa invalid recovery rollback failed");
            }
            record_failed_auth_audit(
                &state.pool,
                state.audit_chain_key.as_bytes(),
                claims.sub,
                is_superadmin,
                Some(workspace_id),
                req_id.as_uuid(),
                ip_addr,
                "auth.mfa.failed",
                serde_json::json!({ "kind": "login_mfa", "method": "recovery_code" }),
            )
            .await?;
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
            state.audit_chain_key.as_bytes(),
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

    // Consume MFA challenge `jti` strictly AFTER valid TOTP/recovery verification inside the same TX.
    let consumed_jti: Option<Vec<u8>> = sqlx::query_scalar(
        "INSERT INTO ephemeral_tokens (token_hash, kind, payload, expires_at) \
         VALUES ($1, 'mfa_challenge_jti', '{}'::jsonb, $2) \
         ON CONFLICT (token_hash) DO NOTHING \
         RETURNING token_hash",
    )
    .bind(jti_hash.as_slice())
    .bind(jti_expires_at)
    .fetch_optional(&mut *tx)
    .await?;
    if consumed_jti.is_none() {
        if let Err(rb_err) = tx.rollback().await {
            tracing::warn!(error = ?rb_err, "login_mfa jti replay rollback failed");
        }
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "MFA challenge already consumed",
        ));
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
        ip_addr,
        &headers,
    )
    .await
}
