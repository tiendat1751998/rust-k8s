//! TOTP enrollment/verification, `30s` step-up verification, and single-use `ws-ticket` handlers.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use common::ErrorCode;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use sqlx::Row;
use uuid::Uuid;

use crate::auth::AuthRuntime;
use crate::auth::jwt::{STEP_UP_TTL_SECS, WS_TICKET_TTL_SECS, WsScope, issue_ws_ticket};
use crate::auth::password::{MAX_PASSWORD_BYTES, verify_password};
use crate::auth::profile::{ClientIp, resolve_user_workspace};
use crate::auth::rbac::{
    AuthUser, StepUpVerified, WorkspaceContext, WorkspaceRole, X_STEP_UP_TOKEN_HEADER,
    generate_opaque_token, parse_optional_workspace_header,
};
use crate::auth::totp::{
    consume_totp_step_atomic, decrypt_totp_secret, generate_recovery_codes,
    generate_totp_enrollment_with_issuer, verify_totp_code_with_step,
};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;
use crate::{AppState, EphemeralTokenPayload};

#[derive(Deserialize)]
pub struct TotpVerifyRequest {
    #[serde(alias = "totp_code")]
    pub code: SecretString,
    #[serde(default)]
    pub disable: Option<bool>,
    #[serde(default)]
    pub password: Option<SecretString>,
}

#[derive(Deserialize)]
pub struct StepUpRequest {
    #[serde(alias = "code")]
    pub totp_code: SecretString,
}

#[derive(Debug, Deserialize)]
pub struct WsTicketRequest {
    pub scope: WsScope,
}

/// `POST /api/v1/auth/totp/enroll` — Generates pending `AES-256-GCM` TOTP secret & 8 recovery codes.
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id))]
pub async fn totp_enroll(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
) -> Result<impl IntoResponse, AppError> {
    if auth.session_id.is_none() {
        return Err(AppError::from(common::DomainError::Forbidden(
            "interactive user session required for TOTP configuration".to_owned(),
        )));
    }
    let mut tx = state.pool.begin().await?;
    let row = sqlx::query("SELECT email, totp_enabled FROM users WHERE id = $1 FOR UPDATE")
        .bind(auth.user_id.as_uuid())
        .fetch_one(&mut *tx)
        .await?;

    let email: String = row.try_get("email")?;
    let totp_enabled: bool = row.try_get("totp_enabled")?;
    if totp_enabled {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            "TOTP is already enabled; disable existing TOTP before re-enrolling",
        ));
    }

    let enrolled = generate_totp_enrollment_with_issuer(
        state.config.master_encryption_key(),
        &state.config.jwt_and_totp.totp_issuer,
        auth.user_id,
        &email,
    )?;
    let (plain_recovery, hashed_recovery) = generate_recovery_codes()?;

    sqlx::query(
        "UPDATE users \
         SET totp_secret_enc = $1, recovery_codes_hash = $2, updated_at = now() \
         WHERE id = $3",
    )
    .bind(&enrolled.secret_enc)
    .bind(sqlx::types::Json(&hashed_recovery))
    .bind(auth.user_id.as_uuid())
    .execute(&mut *tx)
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
    auth: AuthUser,
    headers: HeaderMap,
    Json(payload): Json<TotpVerifyRequest>,
) -> Result<impl IntoResponse, AppError> {
    if auth.session_id.is_none() {
        return Err(AppError::from(common::DomainError::Forbidden(
            "interactive user session required for TOTP configuration".to_owned(),
        )));
    }
    let ip_key = ip_addr.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    runtime.rate_limiter.check_step_up(ip_key, auth.user_id)?;

    let disable = payload.disable.unwrap_or(false);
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

    let mut tx = begin_workspace_tx(&state.pool, audit_ws).await?;
    let row = sqlx::query(
        "SELECT password_hash, totp_secret_enc, totp_enabled, totp_last_step \
         FROM users WHERE id = $1 FOR UPDATE",
    )
    .bind(auth.user_id.as_uuid())
    .fetch_one(&mut *tx)
    .await?;

    let password_hash: String = row.try_get("password_hash")?;
    let secret_enc: Option<Vec<u8>> = row.try_get("totp_secret_enc")?;
    let totp_enabled: bool = row.try_get("totp_enabled")?;
    let last_step: Option<i64> = row.try_get("totp_last_step")?;

    if disable {
        if !totp_enabled {
            tx.rollback().await?;
            return Err(AppError::new(ErrorCode::Conflict, "TOTP is not enabled"));
        }
        let pw = payload.password.as_ref().ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidInput,
                "current password is required to disable TOTP",
            )
        })?;
        if !verify_password(pw.expose_secret(), &password_hash).await? {
            tx.rollback().await?;
            return Err(AppError::new(ErrorCode::Unauthorized, "invalid password"));
        }
        let encrypted = secret_enc.ok_or_else(|| {
            AppError::new(ErrorCode::InternalError, "TOTP secret missing for user")
        })?;
        let secret = decrypt_totp_secret(
            state.config.master_encryption_key(),
            auth.user_id,
            &encrypted,
        )?;
        let step = verify_totp_code_with_step(
            &secret,
            payload.code.expose_secret(),
            Utc::now().timestamp(),
            last_step,
        )?;
        if !consume_totp_step_atomic(&mut *tx, auth.user_id, step).await? {
            tx.rollback().await?;
            return Err(AppError::new(
                ErrorCode::Unauthorized,
                "TOTP code already used in this time window",
            ));
        }
        sqlx::query(
            "UPDATE users \
             SET totp_enabled = false, totp_secret_enc = NULL, recovery_codes_hash = '[]'::jsonb, updated_at = now() \
             WHERE id = $1",
        )
        .bind(auth.user_id.as_uuid())
        .execute(&mut *tx)
        .await?;

        record_audit_event(
            &mut tx,
            AuditEventInsert {
                workspace_id: audit_ws,
                actor_user_id: Some(auth.user_id),
                request_id: req_id.as_uuid(),
                step_up: true,
                action: "auth.totp.disabled",
                target_type: "user",
                target_id: &auth.user_id.to_string(),
                metadata: serde_json::json!({}),
                ip_addr,
            },
        )
        .await?;
        tx.commit().await?;
        return Ok(ok_json(
            &req_id,
            serde_json::json!({ "totp_enabled": false }),
        ));
    }

    if totp_enabled {
        tx.rollback().await?;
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
    let secret = decrypt_totp_secret(
        state.config.master_encryption_key(),
        auth.user_id,
        &encrypted,
    )?;
    let step = verify_totp_code_with_step(
        &secret,
        payload.code.expose_secret(),
        Utc::now().timestamp(),
        last_step,
    )?;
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

    record_audit_event(
        &mut tx,
        AuditEventInsert {
            workspace_id: audit_ws,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: true,
            action: "auth.totp.enabled",
            target_type: "user",
            target_id: &auth.user_id.to_string(),
            metadata: serde_json::json!({}),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok(ok_json(
        &req_id,
        serde_json::json!({ "totp_enabled": true }),
    ))
}

/// `POST /api/v1/auth/step-up` — Verifies fresh TOTP (`totp_last_step`), stamps session, and issues single-use `30s` token.
#[tracing::instrument(skip(state, runtime, payload), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn step_up(
    State(state): State<AppState>,
    Extension(runtime): Extension<Arc<AuthRuntime>>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    auth: AuthUser,
    ws: WorkspaceContext,
    Json(payload): Json<StepUpRequest>,
) -> Result<Response, AppError> {
    let ip_key = ip_addr.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    runtime.rate_limiter.check_step_up(ip_key, auth.user_id)?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let row = sqlx::query(
        "SELECT totp_secret_enc, totp_enabled, totp_last_step FROM users WHERE id = $1 FOR UPDATE",
    )
    .bind(auth.user_id.as_uuid())
    .fetch_one(&mut *tx)
    .await?;

    let totp_enabled: bool = row.try_get("totp_enabled")?;
    let last_step: Option<i64> = row.try_get("totp_last_step")?;
    let secret_enc: Option<Vec<u8>> = row.try_get("totp_secret_enc")?;
    if !totp_enabled {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "TOTP 2FA must be enrolled before step-up verification",
        ));
    }
    let encrypted = secret_enc
        .ok_or_else(|| AppError::new(ErrorCode::InternalError, "TOTP secret missing for user"))?;
    let secret = decrypt_totp_secret(
        state.config.master_encryption_key(),
        auth.user_id,
        &encrypted,
    )?;
    let step = verify_totp_code_with_step(
        &secret,
        payload.totp_code.expose_secret(),
        Utc::now().timestamp(),
        last_step,
    )?;

    if !consume_totp_step_atomic(&mut *tx, auth.user_id, step).await? {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "TOTP code already used in this time window",
        ));
    }

    if let Some(sid) = auth.session_id {
        sqlx::query(
            "UPDATE auth_sessions SET totp_verified_at = now() \
             WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL",
        )
        .bind(sid)
        .bind(auth.user_id.as_uuid())
        .execute(&mut *tx)
        .await?;
    }

    record_audit_event(
        &mut tx,
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: true,
            action: "auth.step_up.verified",
            target_type: "user",
            target_id: &auth.user_id.to_string(),
            metadata: serde_json::json!({ "ttl_secs": STEP_UP_TTL_SECS }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    let token = generate_opaque_token("sup_");
    let token_hdr = HeaderValue::from_str(&token).map_err(|_| {
        AppError::new(
            ErrorCode::InternalError,
            "failed to format step-up header value",
        )
    })?;
    state.ephemeral_tokens.insert(
        &token,
        EphemeralTokenPayload::step_up(
            auth.user_id,
            ws.workspace_id,
            auth.session_id.unwrap_or_else(Uuid::nil),
        ),
        Duration::from_secs(STEP_UP_TTL_SECS),
    )?;

    let mut resp = ok_json(
        &req_id,
        serde_json::json!({
            "step_up_token": token,
            "expires_in_secs": STEP_UP_TTL_SECS,
        }),
    )
    .into_response();
    resp.headers_mut().insert(X_STEP_UP_TOKEN_HEADER, token_hdr);
    Ok(resp)
}

/// `POST /api/v1/auth/ws-ticket` — Issues a single-use `30s` scoped WebSocket ticket (`logs|exec|pty`).
#[tracing::instrument(skip(state, headers), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, scope = ?payload.scope))]
pub async fn ws_ticket(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    headers: HeaderMap,
    Json(payload): Json<WsTicketRequest>,
) -> Result<impl IntoResponse, AppError> {
    let step_up_verified = match payload.scope {
        WsScope::Logs => {
            ws.require(WorkspaceRole::Viewer)?;
            false
        }
        WsScope::Exec => {
            ws.require(WorkspaceRole::Operator)?;
            false
        }
        WsScope::Pty => {
            ws.require(WorkspaceRole::Admin)?;
            let _verified = StepUpVerified::consume_from_headers(
                &state.ephemeral_tokens,
                &headers,
                auth.user_id,
                ws.workspace_id,
            )?;
            true
        }
    };

    let ticket = issue_ws_ticket(
        &state,
        auth.user_id,
        auth.is_superadmin,
        ws.workspace_id,
        auth.session_id,
        payload.scope,
        step_up_verified,
    )?;

    Ok((
        StatusCode::OK,
        ok_json(
            &req_id,
            serde_json::json!({
                "ticket": ticket,
                "scope": payload.scope,
                "expires_in_secs": WS_TICKET_TTL_SECS,
            }),
        ),
    ))
}
