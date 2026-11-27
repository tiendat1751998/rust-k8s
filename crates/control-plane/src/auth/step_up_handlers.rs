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
use sha2::{Digest, Sha256};
use sqlx::Row;
use subtle::ConstantTimeEq;

use crate::auth::AuthRuntime;
use crate::auth::jwt::{WsScope, issue_ws_ticket_with_ttl};
use crate::auth::lockout::record_failed_auth_audit;
use crate::auth::profile::ClientIp;
use crate::auth::rbac::{
    AuthUser, StepUpVerified, WorkspaceContext, WorkspaceRole, X_STEP_UP_TOKEN_HEADER,
    generate_opaque_token,
};
use crate::auth::totp::{
    consume_totp_step_atomic, decrypt_totp_with_cipher, verify_totp_code_with_step,
};
use crate::automation::{
    load_effective_workspace_policy_for_state, load_effective_workspace_policy_in_tx,
};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;
use crate::{AppState, EphemeralTokenKind, EphemeralTokenPayload, EphemeralTokenStore};

#[derive(Deserialize)]
pub struct StepUpRequest {
    #[serde(alias = "code")]
    pub totp_code: SecretString,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub target_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct WsTicketRequest {
    pub scope: WsScope,
    #[serde(default)]
    pub target_id: Option<String>,
}

/// Computes canonical SHA-256 hex digest binding a single-use step-up token to `(action, target_id)`.
pub fn step_up_binding_sha256(action: &str, target_id: &str) -> String {
    let a = action.trim().as_bytes();
    let t = target_id.trim().as_bytes();
    let mut hasher = Sha256::new();
    hasher.update(b"k8sagents-step-up-bind-v1");
    hasher.update((u32::try_from(a.len()).unwrap_or(u32::MAX)).to_be_bytes());
    hasher.update(a);
    hasher.update((u32::try_from(t.len()).unwrap_or(u32::MAX)).to_be_bytes());
    hasher.update(t);
    hex::encode(hasher.finalize())
}

fn extract_step_up_token(headers: &HeaderMap) -> Result<&str, AppError> {
    headers
        .get(&X_STEP_UP_TOKEN_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::StepUpRequired,
                "fresh 30s TOTP verification required for this operation",
            )
        })
}

fn verify_step_up_payload(
    payload: &EphemeralTokenPayload,
    user_id: common::UserId,
    workspace_id: common::WorkspaceId,
    expected_binding: Option<(&str, &str)>,
) -> Result<StepUpVerified, AppError> {
    if payload.user_id != user_id || payload.workspace_id != workspace_id {
        return Err(AppError::new(
            ErrorCode::StepUpRequired,
            "step-up token does not match current user or workspace",
        ));
    }

    let bound_hex = payload
        .metadata
        .get("binding_sha256")
        .filter(|v| !v.is_null())
        .and_then(|v| v.as_str());

    match (expected_binding, bound_hex) {
        (Some((action, target_id)), Some(actual_hex)) => {
            let expected_hex = step_up_binding_sha256(action, target_id);
            if !bool::from(actual_hex.as_bytes().ct_eq(expected_hex.as_bytes())) {
                return Err(AppError::new(
                    ErrorCode::StepUpRequired,
                    "step-up token is bound to a different action or target",
                ));
            }
        }
        (Some(_), None) => {
            // Fail closed: action-bound endpoints refuse unbound step-up proofs.
            return Err(AppError::new(
                ErrorCode::StepUpRequired,
                "action-bound step-up verification required for this operation",
            ));
        }
        (None, Some(_)) => {
            return Err(AppError::new(
                ErrorCode::StepUpRequired,
                "action-bound step-up token cannot be used on an unbound operation",
            ));
        }
        (None, None) => {}
    }

    Ok(StepUpVerified {
        user_id,
        workspace_id,
    })
}

impl StepUpVerified {
    /// Non-destructively validates `X-Step-Up-Token` before DB precondition/uniqueness checks.
    pub async fn peek_for_action_from_headers(
        store: &EphemeralTokenStore,
        headers: &HeaderMap,
        user_id: common::UserId,
        workspace_id: common::WorkspaceId,
        expected_binding: Option<(&str, &str)>,
    ) -> Result<Self, AppError> {
        let raw_token = extract_step_up_token(headers)?;
        let payload = store
            .peek_async(raw_token, EphemeralTokenKind::StepUp)
            .await
            .ok_or_else(|| {
                AppError::new(
                    ErrorCode::StepUpRequired,
                    "step-up token missing, expired, or already used",
                )
            })?;
        verify_step_up_payload(&payload, user_id, workspace_id, expected_binding)
    }

    /// Atomically consumes `X-Step-Up-Token` and enforces exact SHA-256 `(action, target_id)` match when bound.
    pub async fn consume_for_action_from_headers(
        store: &EphemeralTokenStore,
        headers: &HeaderMap,
        user_id: common::UserId,
        workspace_id: common::WorkspaceId,
        expected_binding: Option<(&str, &str)>,
    ) -> Result<Self, AppError> {
        let raw_token = extract_step_up_token(headers)?;
        let payload = store
            .consume_async(raw_token, EphemeralTokenKind::StepUp)
            .await
            .ok_or_else(|| {
                AppError::new(
                    ErrorCode::StepUpRequired,
                    "step-up token missing, expired, or already used",
                )
            })?;
        verify_step_up_payload(&payload, user_id, workspace_id, expected_binding)
    }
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
    let binding_sha256 = match (
        payload
            .action
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
        payload
            .target_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
    ) {
        (None, None) => None,
        (Some(act), Some(tid)) => {
            if act.len() > 128
                || act.chars().any(char::is_control)
                || tid.len() > 256
                || tid.chars().any(char::is_control)
            {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "step-up action or target_id exceeds bounds or contains invalid characters",
                ));
            }
            Some(step_up_binding_sha256(act, tid))
        }
        _ => {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "action and target_id must both be provided when binding step-up verification",
            ));
        }
    };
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
                state.audit_chain_key.as_bytes(),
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

    let policy =
        load_effective_workspace_policy_in_tx(&mut tx, &state.config, ws.workspace_id).await?;
    let step_up_ttl_secs = policy.step_up_ttl_secs;

    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: true,
            action: "auth.step_up.verified",
            target_type: "user",
            target_id: &auth.user_id.to_string(),
            metadata: serde_json::json!({
                "ttl_secs": step_up_ttl_secs,
                "action_bound": binding_sha256.is_some(),
            }),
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
            EphemeralTokenPayload::step_up_with_binding(
                auth.user_id,
                ws.workspace_id,
                sid,
                binding_sha256,
            ),
            Duration::from_secs(step_up_ttl_secs),
        )
        .await?;

    let mut resp = ok_json(
        &req_id,
        serde_json::json!({
            "step_up_token": token,
            "expires_in_secs": step_up_ttl_secs,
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
    let (step_up_verified, target_id) = match payload.scope {
        WsScope::Logs => {
            ws.require(WorkspaceRole::Viewer)?;
            let target_id = payload
                .target_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            (false, target_id)
        }
        WsScope::Exec => {
            ws.require(WorkspaceRole::Operator)?;
            let tid = payload
                .target_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    AppError::new(
                        ErrorCode::InvalidInput,
                        "target_id is required for exec WebSocket tickets",
                    )
                })?
                .to_owned();
            let _verified = StepUpVerified::consume_for_action_from_headers(
                &state.ephemeral_tokens,
                &headers,
                auth.user_id,
                ws.workspace_id,
                Some(("workload.exec", &tid)),
            )
            .await?;
            (true, Some(tid))
        }
        WsScope::Pty => {
            ws.require(WorkspaceRole::Admin)?;
            let tid = payload
                .target_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    AppError::new(
                        ErrorCode::InvalidInput,
                        "target_id is required for pty WebSocket tickets",
                    )
                })?
                .to_owned();
            let _verified = StepUpVerified::consume_for_action_from_headers(
                &state.ephemeral_tokens,
                &headers,
                auth.user_id,
                ws.workspace_id,
                Some(("host.pty", &tid)),
            )
            .await?;
            (true, Some(tid))
        }
    };

    let policy = load_effective_workspace_policy_for_state(&state, ws.workspace_id).await?;
    let ws_ticket_ttl_secs = policy.ws_ticket_ttl_secs;
    let ticket = issue_ws_ticket_with_ttl(
        &state,
        auth.user_id,
        auth.is_superadmin,
        ws.workspace_id,
        auth.ws_session_id(),
        payload.scope,
        step_up_verified,
        target_id.as_deref(),
        ws_ticket_ttl_secs,
    )
    .await?;

    Ok((
        StatusCode::OK,
        ok_json(
            &req_id,
            serde_json::json!({
                "ticket": ticket,
                "scope": payload.scope,
                "expires_in_secs": ws_ticket_ttl_secs,
            }),
        ),
    ))
}
