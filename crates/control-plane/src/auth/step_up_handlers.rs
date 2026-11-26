//! Interactive `30s` step-up verification and single-use `ws-ticket` HTTP handlers.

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

use crate::auth::AuthRuntime;
use crate::auth::jwt::{STEP_UP_TTL_SECS, WS_TICKET_TTL_SECS, WsScope, issue_ws_ticket};
use crate::auth::lockout::record_failed_auth_audit;
use crate::auth::profile::ClientIp;
use crate::auth::rbac::{
    AuthUser, StepUpVerified, WorkspaceContext, WorkspaceRole, X_STEP_UP_TOKEN_HEADER,
    generate_opaque_token,
};
use crate::auth::totp::{
    consume_totp_step_atomic, decrypt_totp_with_cipher, verify_totp_code_with_step,
};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;
use crate::{AppState, EphemeralTokenPayload};

#[derive(Deserialize)]
pub struct StepUpRequest {
    #[serde(alias = "code")]
    pub totp_code: SecretString,
}

#[derive(Debug, Deserialize)]
pub struct WsTicketRequest {
    pub scope: WsScope,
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
    let sid = auth.session_id.ok_or_else(|| {
        AppError::from(common::DomainError::Forbidden(
            "interactive user session required for step-up verification".to_owned(),
        ))
    })?;
    let ip_key = ip_addr.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    runtime
        .rate_limiter
        .check_step_up(ip_key, auth.user_id)
        .await?;

    let row = sqlx::query(
        "SELECT totp_secret_enc, totp_enabled, totp_last_step FROM users WHERE id = $1",
    )
    .bind(auth.user_id.as_uuid())
    .fetch_one(&state.pool)
    .await?;

    let totp_enabled: bool = row.try_get("totp_enabled")?;
    let last_step: Option<i64> = row.try_get("totp_last_step")?;
    let secret_enc: Option<Vec<u8>> = row.try_get("totp_secret_enc")?;
    if !totp_enabled {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "TOTP 2FA must be enrolled before step-up verification",
        ));
    }
    let encrypted = secret_enc
        .ok_or_else(|| AppError::new(ErrorCode::InternalError, "TOTP secret missing for user"))?;
    let secret = decrypt_totp_with_cipher(&state.crypto, auth.user_id, &encrypted).await?;
    let step = match verify_totp_code_with_step(
        &secret,
        payload.totp_code.expose_secret(),
        Utc::now().timestamp(),
        last_step,
    ) {
        Ok(s) => s,
        Err(err) => {
            record_failed_auth_audit(
                &state.pool,
                auth.user_id,
                auth.is_superadmin,
                Some(ws.workspace_id),
                req_id.as_uuid(),
                ip_addr,
                "auth.mfa.failed",
                serde_json::json!({ "kind": "step_up" }),
            )
            .await?;
            return Err(err);
        }
    };

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    if !consume_totp_step_atomic(&mut *tx, auth.user_id, step).await? {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "TOTP code already used in this time window",
        ));
    }

    sqlx::query(
        "UPDATE auth_sessions SET totp_verified_at = now() \
         WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL",
    )
    .bind(sid)
    .bind(auth.user_id.as_uuid())
    .execute(&mut *tx)
    .await?;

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
    state
        .ephemeral_tokens
        .insert_async(
            &token,
            EphemeralTokenPayload::step_up(auth.user_id, ws.workspace_id, sid),
            Duration::from_secs(STEP_UP_TTL_SECS),
        )
        .await?;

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
            )
            .await?;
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
    )
    .await?;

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
