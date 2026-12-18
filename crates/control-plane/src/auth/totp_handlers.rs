//! TOTP enrollment and verification handlers (`/api/v1/auth/totp/{enroll,verify}`).

use core::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use chrono::Utc;
use common::ErrorCode;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use sqlx::Row;

use crate::AppState;
use crate::auth::AuthRuntime;
use crate::auth::lockout::record_failed_auth_audit;
use crate::auth::password::{MAX_PASSWORD_BYTES, verify_password};
use crate::auth::profile::{ClientIp, resolve_user_workspace};
use crate::auth::rbac::{TotpSetupUser, parse_optional_workspace_header};
use crate::auth::totp::{
    consume_totp_step_atomic, decrypt_totp_with_cipher, generate_recovery_codes,
    generate_totp_enrollment_with_cipher, verify_totp_code_with_step,
};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;

#[derive(Default, Deserialize)]
pub struct TotpEnrollRequest {
    #[serde(default)]
    pub password: Option<SecretString>,
}

impl fmt::Debug for TotpEnrollRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpEnrollRequest")
            .field("has_password", &self.password.is_some())
            .finish()
    }
}

#[derive(Deserialize)]
pub struct TotpVerifyRequest {
    #[serde(alias = "totp_code")]
    pub code: SecretString,
    #[serde(default)]
    pub disable: Option<bool>,
    #[serde(default)]
    pub password: Option<SecretString>,
}

/// `POST /api/v1/auth/totp/enroll` — Generates pending `AES-256-GCM` TOTP secret & 8 recovery codes.
/// Regular sessions with a local password MUST verify current password; emits `"auth.totp.enroll_started"` audit.
#[tracing::instrument(skip(state, runtime, headers, raw_body), fields(user_id = %auth.user_id))]
pub async fn totp_enroll(
    State(state): State<AppState>,
    Extension(runtime): Extension<Arc<AuthRuntime>>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    auth: TotpSetupUser,
    headers: HeaderMap,
    raw_body: Bytes,
) -> Result<impl IntoResponse, AppError> {
    let ip_key = ip_addr.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    runtime
        .rate_limiter
        .check_step_up(ip_key, auth.user_id)
        .await?;

    let payload: TotpEnrollRequest = if raw_body.iter().all(u8::is_ascii_whitespace) {
        TotpEnrollRequest::default()
    } else {
        serde_json::from_slice(&raw_body).map_err(|_| {
            AppError::new(
                ErrorCode::InvalidInput,
                "invalid JSON payload for TOTP enrollment",
            )
        })?
    };

    let explicit_ws = parse_optional_workspace_header(&headers)?;
    let (audit_ws, _) =
        resolve_user_workspace(&state.pool, auth.user_id, auth.is_superadmin, explicit_ws).await?;

    let row = sqlx::query("SELECT email, password_hash, totp_enabled FROM users WHERE id = $1")
        .bind(auth.user_id.as_uuid())
        .fetch_one(&state.pool)
        .await?;

    let email: String = row.try_get("email")?;
    let password_hash: String = row.try_get("password_hash")?;
    let totp_enabled: bool = row.try_get("totp_enabled")?;
    if totp_enabled {
        return Err(AppError::new(
            ErrorCode::Conflict,
            "TOTP is already enabled; disable existing TOTP before re-enrolling",
        ));
    }

    if !auth.is_enrollment_token && !password_hash.trim().is_empty() {
        let pw = payload.password.as_ref().ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidInput,
                "current password is required to start TOTP enrollment",
            )
        })?;
        let pw_str = pw.expose_secret();
        if pw_str.is_empty() || pw_str.len() > MAX_PASSWORD_BYTES {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "password length must be between 1 and 1024 bytes",
            ));
        }
        if !verify_password(pw_str, &password_hash).await? {
            record_failed_auth_audit(
                &state.pool,
                state.audit_chain_key.as_bytes(),
                auth.user_id,
                auth.is_superadmin,
                Some(audit_ws),
                req_id.as_uuid(),
                ip_addr,
                "auth.mfa.failed",
                serde_json::json!({ "kind": "totp_enroll_password" }),
            )
            .await?;
            return Err(AppError::new(ErrorCode::Unauthorized, "invalid password"));
        }
    }

    let (enrolled, key_version) = generate_totp_enrollment_with_cipher(
        &state.crypto,
        &state.config.jwt_and_totp.totp_issuer,
        auth.user_id,
        &email,
    )
    .await?;
    let (plain_recovery, hashed_recovery) = generate_recovery_codes()?;

    let mut tx = begin_workspace_tx(&state.pool, audit_ws).await?;
    let cur_enabled: bool =
        sqlx::query_scalar("SELECT totp_enabled FROM users WHERE id = $1 FOR UPDATE")
            .bind(auth.user_id.as_uuid())
            .fetch_one(&mut *tx)
            .await?;
    if cur_enabled {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            "TOTP is already enabled; disable existing TOTP before re-enrolling",
        ));
    }
    sqlx::query(
        "UPDATE users \
         SET totp_secret_enc = $1, totp_key_version = $2, recovery_codes_hash = $3, updated_at = now() \
         WHERE id = $4",
    )
    .bind(&enrolled.secret_enc)
    .bind(key_version)
    .bind(sqlx::types::Json(&hashed_recovery))
    .bind(auth.user_id.as_uuid())
    .execute(&mut *tx)
    .await?;
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: audit_ws,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "auth.totp.enroll_started",
            target_type: "user",
            target_id: &auth.user_id.to_string(),
            metadata: serde_json::json!({
                "via_enrollment_token": auth.is_enrollment_token,
            }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok(ok_json(
        &req_id,
        serde_json::json!({
            "secret_base32": enrolled.secret_base32,
            "otpauth_uri": enrolled.otpauth_uri,
            "recovery_codes": plain_recovery,
        }),
    ))
}

/// `POST /api/v1/auth/totp/verify` — Confirms enrollment or disables TOTP (`password + code`).
#[tracing::instrument(skip(state, runtime, headers, payload), fields(user_id = %auth.user_id))]
pub async fn totp_verify(
    State(state): State<AppState>,
    Extension(runtime): Extension<Arc<AuthRuntime>>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    auth: TotpSetupUser,
    headers: HeaderMap,
    Json(payload): Json<TotpVerifyRequest>,
) -> Result<impl IntoResponse, AppError> {
    let ip_key = ip_addr.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    runtime
        .rate_limiter
        .check_step_up(ip_key, auth.user_id)
        .await?;

    let disable = payload.disable.unwrap_or(false);
    if disable && auth.is_enrollment_token {
        return Err(AppError::from(common::DomainError::Forbidden(
            "enrollment token cannot disable TOTP".to_owned(),
        )));
    }
    if disable
        && payload.password.as_ref().is_some_and(|pw| {
            pw.expose_secret().is_empty() || pw.expose_secret().len() > MAX_PASSWORD_BYTES
        })
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "password length must be between 1 and 1024 bytes",
        ));
    }

    let explicit_ws = parse_optional_workspace_header(&headers)?;
    let (audit_ws, _) =
        resolve_user_workspace(&state.pool, auth.user_id, auth.is_superadmin, explicit_ws).await?;

    let row = sqlx::query(
        "SELECT password_hash, totp_secret_enc, totp_enabled, totp_last_step \
         FROM users WHERE id = $1",
    )
    .bind(auth.user_id.as_uuid())
    .fetch_one(&state.pool)
    .await?;

    let password_hash: String = row.try_get("password_hash")?;
    let secret_enc: Option<Vec<u8>> = row.try_get("totp_secret_enc")?;
    let totp_enabled: bool = row.try_get("totp_enabled")?;
    let last_step: Option<i64> = row.try_get("totp_last_step")?;

    if disable {
        if !totp_enabled {
            return Err(AppError::new(ErrorCode::Conflict, "TOTP is not enabled"));
        }
        let pw = payload.password.as_ref().ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidInput,
                "current password is required to disable TOTP",
            )
        })?;
        if !verify_password(pw.expose_secret(), &password_hash).await? {
            return Err(AppError::new(ErrorCode::Unauthorized, "invalid password"));
        }
        let encrypted = secret_enc.ok_or_else(|| {
            AppError::new(ErrorCode::InternalError, "TOTP secret missing for user")
        })?;
        let secret = decrypt_totp_with_cipher(&state.crypto, auth.user_id, &encrypted).await?;
        let step = match verify_totp_code_with_step(
            &secret,
            payload.code.expose_secret(),
            Utc::now().timestamp(),
            last_step,
        ) {
            Ok(s) => s,
            Err(err) => {
                record_failed_auth_audit(
                    &state.pool,
                    state.audit_chain_key.as_bytes(),
                    auth.user_id,
                    auth.is_superadmin,
                    Some(audit_ws),
                    req_id.as_uuid(),
                    ip_addr,
                    "auth.mfa.failed",
                    serde_json::json!({ "kind": "totp_disable" }),
                )
                .await?;
                return Err(err);
            }
        };
        let mut tx = begin_workspace_tx(&state.pool, audit_ws).await?;
        if !consume_totp_step_atomic(&mut *tx, auth.user_id, step).await? {
            tx.rollback().await?;
            return Err(AppError::new(
                ErrorCode::Unauthorized,
                "TOTP code already used in this time window",
            ));
        }
        sqlx::query(
            "UPDATE users \
             SET totp_enabled = false, totp_secret_enc = NULL, totp_key_version = 1, \
                 recovery_codes_hash = '[]'::jsonb, updated_at = now() \
             WHERE id = $1",
        )
        .bind(auth.user_id.as_uuid())
        .execute(&mut *tx)
        .await?;

        let revoked_siblings: Vec<uuid::Uuid> = sqlx::query_scalar(
            "UPDATE auth_sessions \
             SET revoked_at = now() \
             WHERE user_id = $1 \
               AND token_kind = 'refresh' \
               AND revoked_at IS NULL \
               AND ($2::uuid IS NULL OR id <> $2) \
             RETURNING id",
        )
        .bind(auth.user_id.as_uuid())
        .bind(auth.session_id)
        .fetch_all(&mut *tx)
        .await?;

        record_audit_event(
            &mut tx,
            state.audit_chain_key.as_bytes(),
            AuditEventInsert {
                workspace_id: audit_ws,
                actor_user_id: Some(auth.user_id),
                request_id: req_id.as_uuid(),
                step_up: true,
                action: "auth.totp.disabled",
                target_type: "user",
                target_id: &auth.user_id.to_string(),
                metadata: serde_json::json!({
                    "revoked_sibling_sessions": revoked_siblings.len(),
                }),
                ip_addr,
            },
        )
        .await?;
        tx.commit().await?;
        if !revoked_siblings.is_empty() {
            crate::auth::sessions_device::cancel_and_publish_revoked_sessions(
                &state,
                auth.user_id,
                &revoked_siblings,
            )
            .await;
        }
        return Ok(ok_json(
            &req_id,
            serde_json::json!({ "totp_enabled": false }),
        ));
    }

    if totp_enabled {
        return Err(AppError::new(
            ErrorCode::Conflict,
            "TOTP is already enabled",
        ));
    }

    let encrypted = secret_enc.ok_or_else(|| {
        AppError::new(
            ErrorCode::InvalidInput,
            "call /api/v1/auth/totp/enroll before verifying",
        )
    })?;
    let secret = decrypt_totp_with_cipher(&state.crypto, auth.user_id, &encrypted).await?;
    let step = match verify_totp_code_with_step(
        &secret,
        payload.code.expose_secret(),
        Utc::now().timestamp(),
        last_step,
    ) {
        Ok(s) => s,
        Err(err) => {
            record_failed_auth_audit(
                &state.pool,
                state.audit_chain_key.as_bytes(),
                auth.user_id,
                auth.is_superadmin,
                Some(audit_ws),
                req_id.as_uuid(),
                ip_addr,
                "auth.mfa.failed",
                serde_json::json!({ "kind": "totp_enable" }),
            )
            .await?;
            return Err(err);
        }
    };

    let mut tx = begin_workspace_tx(&state.pool, audit_ws).await?;
    if !consume_totp_step_atomic(&mut *tx, auth.user_id, step).await? {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "TOTP code already used in this time window",
        ));
    }

    sqlx::query("UPDATE users SET totp_enabled = true, updated_at = now() WHERE id = $1")
        .bind(auth.user_id.as_uuid())
        .execute(&mut *tx)
        .await?;

    let revoked_siblings: Vec<uuid::Uuid> = sqlx::query_scalar(
        "UPDATE auth_sessions \
         SET revoked_at = now() \
         WHERE user_id = $1 \
           AND token_kind = 'refresh' \
           AND revoked_at IS NULL \
           AND ($2::uuid IS NULL OR id <> $2) \
         RETURNING id",
    )
    .bind(auth.user_id.as_uuid())
    .bind(auth.session_id)
    .fetch_all(&mut *tx)
    .await?;

    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: audit_ws,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: true,
            action: "auth.totp.enabled",
            target_type: "user",
            target_id: &auth.user_id.to_string(),
            metadata: serde_json::json!({
                "revoked_sibling_sessions": revoked_siblings.len(),
            }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    if !revoked_siblings.is_empty() {
        crate::auth::sessions_device::cancel_and_publish_revoked_sessions(
            &state,
            auth.user_id,
            &revoked_siblings,
        )
        .await;
    }

    Ok(ok_json(
        &req_id,
        serde_json::json!({ "totp_enabled": true }),
    ))
}
