//! Session creation helper, `POST /api/v1/auth/logout`, and `GET /api/v1/auth/me` handlers.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, header};
use axum::response::{IntoResponse, Response};
use chrono::{Duration as ChronoDuration, Utc};
use common::{ErrorCode, UserId, WorkspaceId};
use serde::Serialize;
use serde_json::json;
use uuid::Uuid;

use crate::AppState;
use crate::auth::jwt::sign_access_token_with_config;
use crate::auth::profile::{AuthUserProfile, ClientIp, load_user_profile, resolve_user_workspace};
use crate::auth::rbac::{
    AuthUser, OptionalApiKeyWorkspaceScope, WorkspaceContext, WorkspaceRole, generate_opaque_token,
    parse_optional_workspace_header, sha256_hex,
};
use crate::auth::refresh::{
    REMEMBER_SESSION_LABEL, build_refresh_cookie, clear_refresh_cookie, extract_refresh_cookie,
};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;

#[derive(Serialize)]
struct LoginSuccessPayload {
    mfa_required: bool,
    access_token: String,
    user: AuthUserProfile,
}

pub(crate) async fn create_refresh_session(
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
        &state.jwt_keys,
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

    let terminated_streams = state.active_ws.cancel_user_all(auth.user_id);

    let mut resp = ok_json(
        &req_id,
        serde_json::json!({
            "logged_out": true,
            "terminated_streams": terminated_streams,
        }),
    )
    .into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        clear_refresh_cookie(state.config.security.cookie_secure),
    );
    Ok(resp)
}

/// `DELETE /api/v1/sessions/terminals/{stream_id}` (`admin`) — Immediately kills a live Logs/PTY/Exec stream.
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, stream_id = %stream_id))]
pub async fn terminate_ws_stream(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    auth: AuthUser,
    ws: WorkspaceContext,
    Path(stream_id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Admin)?;
    let Some(target_user_id) = state.active_ws.cancel_stream(ws.workspace_id, stream_id) else {
        return Err(AppError::new(
            ErrorCode::NotFound,
            "active WebSocket terminal stream not found in workspace",
        ));
    };

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "ws_stream.terminated",
            target_type: "ws_stream",
            target_id: &stream_id.to_string(),
            metadata: json!({
                "target_user_id": target_user_id,
                "terminated_by": auth.user_id,
            }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok(ok_json(
        &req_id,
        json!({
            "terminated": true,
            "stream_id": stream_id,
            "user_id": target_user_id,
        }),
    ))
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
        Some(key_scope) => {
            if let Some(req_ws) = explicit_ws
                && req_ws != key_scope.workspace_id
            {
                return Err(AppError::new(
                    ErrorCode::Forbidden,
                    "API key is not authorized for this workspace",
                ));
            }
            Some(key_scope.workspace_id)
        }
        None => explicit_ws,
    };
    let (workspace_id, mut role) =
        resolve_user_workspace(&state.pool, auth.user_id, auth.is_superadmin, target_ws).await?;
    if let Some(key_scope) = scoped_ws
        && let Some(max_role) = key_scope.max_role
    {
        role = role.min(max_role);
    }
    let mut profile = load_user_profile(&state.pool, auth.user_id, workspace_id, role).await?;
    profile.is_superadmin = auth.is_superadmin;
    if let Some(key_scope) = scoped_ws {
        profile
            .workspaces
            .retain(|w| w.id == key_scope.workspace_id);
        if let Some(max_role) = key_scope.max_role {
            for w in &mut profile.workspaces {
                w.role = w.role.min(max_role);
            }
        }
    }
    Ok(ok_json(&req_id, profile))
}
