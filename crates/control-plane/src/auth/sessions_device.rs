//! Stage 11 User-Agent normalization, per-user active refresh session cap (`<= 16`),
//! and Active Device / Session Management REST endpoints (`/api/v1/auth/sessions*`).

#![forbid(unsafe_code)]

use axum::extract::{Path, State};
use axum::http::{HeaderMap, header};
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use common::{ErrorCode, InStreamRedactor, UserId, WorkspaceId};
use serde::Serialize;
use serde_json::json;
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

use crate::auth::profile::ClientIp;
use crate::auth::rbac::{AuthUser, sha256_hex};
use crate::auth::refresh::require_csrf_protection_header;
use crate::db::{AuditEventInsert, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;
use crate::{AppState, SystemEvent};

const MAX_USER_AGENT_HINT_CHARS: usize = 128;
const MAX_ACTIVE_SESSIONS_LIST: i64 = 64;

/// Sanitized active interactive refresh session DTO (NEVER exposes `token_hash` or `user_agent_hash`).
#[derive(Debug, Clone, Serialize)]
pub struct ActiveSessionDto {
    pub id: Uuid,
    pub label: Option<String>,
    pub user_agent_hint: Option<String>,
    pub created_ip: Option<String>,
    pub last_ip: Option<String>,
    pub totp_verified: bool,
    pub is_current: bool,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub expires_at: DateTime<Utc>,
}

/// Normalizes the HTTP `User-Agent` header into `(sha256_hex, sanitized_hint_<=_128_chars)`.
/// Missing, non-UTF8, or whitespace-only headers return `(None, None)` cleanly.
pub fn normalize_user_agent(headers: &HeaderMap) -> (Option<String>, Option<String>) {
    let Some(raw) = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return (None, None);
    };

    let hash = sha256_hex(raw);
    let cleaned_ws: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let redacted = InStreamRedactor::redact_str(&cleaned_ws);
    let hint: String = redacted.chars().take(MAX_USER_AGENT_HINT_CHARS).collect();
    let hint_opt = (!hint.is_empty()).then_some(hint);
    (Some(hash), hint_opt)
}

/// Enforces `<= max_active` active refresh sessions for `user_id`, evicting oldest overflow rows.
///
/// Caller MUST already hold `SELECT id FROM users WHERE id = $1 FOR UPDATE` inside `tx` so
/// concurrent logins for the same user serialize without overshooting the session cap.
pub(crate) async fn enforce_max_active_refresh_sessions_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    user_id: UserId,
    max_active: i64,
) -> Result<Vec<Uuid>, AppError> {
    let cap = max_active.max(1);
    let evicted: Vec<Uuid> = sqlx::query_scalar(
        "UPDATE auth_sessions \
         SET revoked_at = now() \
         WHERE id IN ( \
             SELECT id FROM auth_sessions \
             WHERE user_id = $1 \
               AND token_kind = 'refresh' \
               AND revoked_at IS NULL \
               AND expires_at > now() \
             ORDER BY COALESCE(last_used_at, created_at) DESC, created_at DESC, id DESC \
             OFFSET $2 \
         ) \
         RETURNING id",
    )
    .bind(user_id.as_uuid())
    .bind(cap)
    .fetch_all(&mut **tx)
    .await?;
    Ok(evicted)
}

/// Cancels local WebSocket streams and broadcasts `SystemEvent::AuthSessionRevoked` across HA peers.
pub(crate) async fn cancel_and_publish_revoked_sessions(
    state: &AppState,
    user_id: UserId,
    session_ids: &[Uuid],
) -> usize {
    let mut terminated = 0usize;
    let mesh_secret = state.config.ha.internal_mesh_secret();
    let cluster_mode = state.config.ha.is_cluster();
    for &sid in session_ids {
        terminated += state.active_ws.cancel_session(user_id, Some(sid));
        crate::ha::event_bus::publish_system_event(
            &state.pool,
            &state.event_tx,
            state.replica_id,
            mesh_secret,
            cluster_mode,
            SystemEvent::AuthSessionRevoked {
                user_id,
                session_id: Some(sid),
            },
        )
        .await;
    }
    terminated
}

fn require_interactive_session_id(auth: &AuthUser) -> Result<Uuid, AppError> {
    auth.session_id.ok_or_else(|| {
        AppError::new(
            ErrorCode::Forbidden,
            "interactive user session required to manage active sessions",
        )
    })
}

/// `GET /api/v1/auth/sessions` — Lists the caller's active refresh sessions (interactive JWT only).
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id))]
pub async fn list_active_sessions(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
) -> Result<impl IntoResponse, AppError> {
    let current_sid = require_interactive_session_id(&auth)?;
    let rows = sqlx::query(
        "SELECT id, label, user_agent_hint, host(created_ip) AS created_ip, \
                host(last_ip) AS last_ip, totp_verified_at, created_at, last_used_at, expires_at \
         FROM auth_sessions \
         WHERE user_id = $1 \
           AND token_kind = 'refresh' \
           AND revoked_at IS NULL \
           AND expires_at > now() \
         ORDER BY COALESCE(last_used_at, created_at) DESC, created_at DESC, id DESC \
         LIMIT $2",
    )
    .bind(auth.user_id.as_uuid())
    .bind(MAX_ACTIVE_SESSIONS_LIST)
    .fetch_all(&state.pool)
    .await?;

    let mut sessions = Vec::with_capacity(rows.len());
    for row in rows {
        let id: Uuid = row.try_get("id")?;
        let totp_verified_at: Option<DateTime<Utc>> = row.try_get("totp_verified_at")?;
        sessions.push(ActiveSessionDto {
            id,
            label: row.try_get("label")?,
            user_agent_hint: row.try_get("user_agent_hint")?,
            created_ip: row.try_get("created_ip")?,
            last_ip: row.try_get("last_ip")?,
            totp_verified: totp_verified_at.is_some(),
            is_current: id == current_sid,
            created_at: row.try_get("created_at")?,
            last_used_at: row.try_get("last_used_at")?,
            expires_at: row.try_get("expires_at")?,
        });
    }

    Ok(ok_json(&req_id, json!({ "sessions": sessions })))
}

/// `DELETE /api/v1/auth/sessions/{id}` — Revokes one owned non-current active refresh session.
#[tracing::instrument(skip(state, headers), fields(user_id = %auth.user_id, target_session_id = %id))]
pub async fn revoke_active_session(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    auth: AuthUser,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    require_csrf_protection_header(&headers)?;
    let current_sid = require_interactive_session_id(&auth)?;
    if id == current_sid {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "cannot revoke the current session here; use POST /api/v1/auth/logout instead",
        ));
    }

    let mut tx = state.pool.begin().await?;
    let revoked_ws: Option<Uuid> = sqlx::query_scalar(
        "UPDATE auth_sessions \
         SET revoked_at = now() \
         WHERE id = $1 \
           AND user_id = $2 \
           AND token_kind = 'refresh' \
           AND revoked_at IS NULL \
           AND expires_at > now() \
         RETURNING workspace_id",
    )
    .bind(id)
    .bind(auth.user_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;

    let Some(ws_uuid) = revoked_ws else {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::NotFound,
            "active session not found",
        ));
    };
    let workspace_id = WorkspaceId::from_uuid(ws_uuid);

    sqlx::query("SELECT set_config('app.workspace_id', $1, true)")
        .bind(workspace_id.to_string())
        .execute(&mut *tx)
        .await?;
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "auth.session.revoked",
            target_type: "auth_session",
            target_id: &id.to_string(),
            metadata: json!({
                "revoked_session_id": id,
                "actor_session_id": current_sid,
            }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    let terminated_streams = cancel_and_publish_revoked_sessions(&state, auth.user_id, &[id]).await;
    Ok(ok_json(
        &req_id,
        json!({
            "id": id,
            "revoked": true,
            "terminated_streams": terminated_streams,
        }),
    ))
}

/// `POST /api/v1/auth/sessions/revoke-others` — Revokes every active refresh session except the caller's.
#[tracing::instrument(skip(state, headers), fields(user_id = %auth.user_id))]
pub async fn revoke_other_sessions(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    auth: AuthUser,
    headers: HeaderMap,
) -> Result<impl IntoResponse, AppError> {
    require_csrf_protection_header(&headers)?;
    let current_sid = require_interactive_session_id(&auth)?;

    let mut tx = state.pool.begin().await?;
    let rows = sqlx::query(
        "UPDATE auth_sessions \
         SET revoked_at = now() \
         WHERE user_id = $1 \
           AND token_kind = 'refresh' \
           AND revoked_at IS NULL \
           AND expires_at > now() \
           AND id <> $2 \
         RETURNING id, workspace_id",
    )
    .bind(auth.user_id.as_uuid())
    .bind(current_sid)
    .fetch_all(&mut *tx)
    .await?;

    let mut revoked_ids = Vec::with_capacity(rows.len());
    let mut audit_ws: Option<WorkspaceId> = None;
    for row in rows {
        let sid: Uuid = row.try_get("id")?;
        let ws_uuid: Uuid = row.try_get("workspace_id")?;
        if audit_ws.is_none() {
            audit_ws = Some(WorkspaceId::from_uuid(ws_uuid));
        }
        revoked_ids.push(sid);
    }

    if audit_ws.is_none() {
        let cur_ws: Option<Uuid> =
            sqlx::query_scalar("SELECT workspace_id FROM auth_sessions WHERE id = $1")
                .bind(current_sid)
                .fetch_optional(&mut *tx)
                .await?;
        audit_ws = cur_ws.map(WorkspaceId::from_uuid);
    }

    if let Some(workspace_id) = audit_ws {
        sqlx::query("SELECT set_config('app.workspace_id', $1, true)")
            .bind(workspace_id.to_string())
            .execute(&mut *tx)
            .await?;
        record_audit_event(
            &mut tx,
            state.audit_chain_key.as_bytes(),
            AuditEventInsert {
                workspace_id,
                actor_user_id: Some(auth.user_id),
                request_id: req_id.as_uuid(),
                step_up: false,
                action: "auth.session.revoked_others",
                target_type: "user",
                target_id: &auth.user_id.to_string(),
                metadata: json!({
                    "revoked_count": revoked_ids.len(),
                    "kept_session_id": current_sid,
                }),
                ip_addr,
            },
        )
        .await?;
    }
    tx.commit().await?;

    let terminated_streams =
        cancel_and_publish_revoked_sessions(&state, auth.user_id, &revoked_ids).await;
    Ok(ok_json(
        &req_id,
        json!({
            "revoked_count": revoked_ids.len(),
            "terminated_streams": terminated_streams,
        }),
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn normalize_user_agent_handles_empty_control_chars_and_truncation() {
        let empty = HeaderMap::new();
        assert_eq!(normalize_user_agent(&empty), (None, None));

        let mut ws_only = HeaderMap::new();
        ws_only.insert(header::USER_AGENT, HeaderValue::from_static("   \t  "));
        assert_eq!(normalize_user_agent(&ws_only), (None, None));

        let long_ua = format!("Mozilla/5.0 {}", "A".repeat(200));
        let mut h = HeaderMap::new();
        h.insert(header::USER_AGENT, HeaderValue::from_str(&long_ua).unwrap());
        let (hash, hint) = normalize_user_agent(&h);
        assert_eq!(hash.as_deref().map(str::len), Some(64));
        assert_eq!(
            hint.as_deref().map(|s| s.chars().count()),
            Some(MAX_USER_AGENT_HINT_CHARS)
        );
    }
}
