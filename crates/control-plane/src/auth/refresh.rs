//! Rotating `SHA-256` refresh token handler (`POST /api/v1/auth/refresh`) with reuse family revocation.

use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use common::{ErrorCode, UserId, WorkspaceId};
use sqlx::Row;
use url::Url;
use uuid::Uuid;

use crate::AppState;
use crate::auth::jwt::sign_access_token_with_config;
use crate::auth::profile::ClientIp;
use crate::auth::rbac::{generate_opaque_token, sha256_hex};
use crate::db::{AuditEventInsert, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;

pub(crate) const REFRESH_COOKIE_NAME: &str = "k8sagents_refresh";
pub(crate) const REMEMBER_SESSION_LABEL: &str = "remember";

pub(crate) fn build_refresh_cookie(
    token: &str,
    max_age_secs: i64,
    cookie_secure: bool,
) -> Result<HeaderValue, AppError> {
    let secure_attr = if cookie_secure { "; Secure" } else { "" };
    let raw = format!(
        "{REFRESH_COOKIE_NAME}={token}; HttpOnly{secure_attr}; SameSite=Strict; Path=/api/v1/auth; Max-Age={max_age_secs}"
    );
    HeaderValue::from_str(&raw).map_err(|_| {
        AppError::new(
            ErrorCode::InternalError,
            "failed to build session cookie header",
        )
    })
}

pub(crate) fn clear_refresh_cookie(cookie_secure: bool) -> HeaderValue {
    if cookie_secure {
        HeaderValue::from_static(
            "k8sagents_refresh=; HttpOnly; Secure; SameSite=Strict; Path=/api/v1/auth; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
        )
    } else {
        HeaderValue::from_static(
            "k8sagents_refresh=; HttpOnly; SameSite=Strict; Path=/api/v1/auth; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
        )
    }
}

pub(crate) fn extract_refresh_cookie(headers: &HeaderMap) -> Option<String> {
    for hdr in headers.get_all(header::COOKIE) {
        let Ok(raw) = hdr.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let Some((name, val)) = pair.trim().split_once('=') else {
                continue;
            };
            if name.trim() == REFRESH_COOKIE_NAME {
                let token = val.trim();
                if !token.is_empty() {
                    return Some(token.to_owned());
                }
            }
        }
    }
    None
}

fn cleared_error(code: ErrorCode, msg: &str, cookie_secure: bool) -> Response {
    let mut resp = AppError::new(code, msg).into_response();
    resp.headers_mut()
        .insert(header::SET_COOKIE, clear_refresh_cookie(cookie_secure));
    resp
}

fn origin_parts(raw: &str) -> Option<(String, String, Option<u16>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
        return None;
    }
    let url = Url::parse(trimmed).ok()?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    let host = url.host_str()?.to_ascii_lowercase();
    Some((
        url.scheme().to_ascii_lowercase(),
        host,
        url.port_or_known_default(),
    ))
}

fn validate_refresh_csrf(state: &AppState, headers: &HeaderMap) -> Result<(), AppError> {
    if let Some(sfs_hdr) = headers.get("sec-fetch-site") {
        let val = sfs_hdr
            .to_str()
            .ok()
            .map(str::trim)
            .map(str::to_ascii_lowercase);
        if !matches!(val.as_deref(), Some("same-origin" | "none")) {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "cross-site refresh request rejected",
            ));
        }
    }

    if let Some(origin_hdr) = headers.get(header::ORIGIN) {
        let req_origin = origin_hdr
            .to_str()
            .ok()
            .and_then(origin_parts)
            .ok_or_else(|| {
                AppError::new(ErrorCode::Forbidden, "invalid Origin header on refresh")
            })?;

        let mut allowed = Vec::new();
        if let Some(ref pub_url) = state.config.public_control_plane_url
            && let Some(parts) = origin_parts(pub_url)
        {
            allowed.push(parts);
        }
        for cors_hdr in state.config.cors_origins() {
            if let Ok(s) = cors_hdr.to_str()
                && let Some(parts) = origin_parts(s)
            {
                allowed.push(parts);
            }
        }

        if allowed.is_empty() {
            let host_hdr = headers
                .get(header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    AppError::new(
                        ErrorCode::Forbidden,
                        "Origin validation failed: missing Host allowlist match",
                    )
                })?;
            let expected_scheme = if state.config.security.hsts_enabled {
                "https"
            } else {
                req_origin.0.as_str()
            };
            let host_origin = format!("{expected_scheme}://{host_hdr}");
            let Some(host_parts) = origin_parts(&host_origin) else {
                return Err(AppError::new(
                    ErrorCode::Forbidden,
                    "cross-origin refresh request rejected",
                ));
            };
            if host_parts != req_origin {
                return Err(AppError::new(
                    ErrorCode::Forbidden,
                    "cross-origin refresh request rejected",
                ));
            }
        } else if !allowed.contains(&req_origin) {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "cross-origin refresh request rejected",
            ));
        }
    }

    Ok(())
}

/// `POST /api/v1/auth/refresh` — Atomic `FOR UPDATE` refresh rotation with family reuse revocation.
#[tracing::instrument(skip(state, headers))]
pub async fn refresh(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    validate_refresh_csrf(&state, &headers)?;
    let cookie_secure = state.config.security.cookie_secure;
    let Some(raw_refresh) = extract_refresh_cookie(&headers) else {
        return Ok(cleared_error(
            ErrorCode::Unauthorized,
            "missing refresh token",
            cookie_secure,
        ));
    };

    let old_hash = sha256_hex(&raw_refresh);
    let mut tx = state.pool.begin().await?;
    let session_row = sqlx::query(
        "SELECT id, user_id, workspace_id, label, totp_verified_at, expires_at, revoked_at \
         FROM auth_sessions \
         WHERE token_hash = $1 AND token_kind = 'refresh' \
         FOR UPDATE",
    )
    .bind(&old_hash)
    .fetch_optional(&mut *tx)
    .await?;

    let Some(row) = session_row else {
        tx.rollback().await?;
        return Ok(cleared_error(
            ErrorCode::Unauthorized,
            "invalid refresh session",
            cookie_secure,
        ));
    };

    let session_id: Uuid = row.try_get("id")?;
    let user_id = UserId::from_uuid(row.try_get("user_id")?);
    let workspace_id = WorkspaceId::from_uuid(row.try_get("workspace_id")?);
    let label: Option<String> = row.try_get("label")?;
    let totp_verified_at: Option<DateTime<Utc>> = row.try_get("totp_verified_at")?;
    let expires_at: DateTime<Utc> = row.try_get("expires_at")?;
    let revoked_at: Option<DateTime<Utc>> = row.try_get("revoked_at")?;

    if revoked_at.is_some() {
        let mut revoked_ids: Vec<Uuid> = sqlx::query_scalar(
            "UPDATE auth_sessions SET revoked_at = now() \
             WHERE user_id = $1 AND token_kind = 'refresh' AND revoked_at IS NULL \
             RETURNING id",
        )
        .bind(user_id.as_uuid())
        .fetch_all(&mut *tx)
        .await?;
        if !revoked_ids.contains(&session_id) {
            revoked_ids.push(session_id);
        }

        sqlx::query("SELECT set_config('app.workspace_id', $1, true)")
            .bind(workspace_id.to_string())
            .execute(&mut *tx)
            .await?;

        record_audit_event(
            &mut tx,
            state.audit_chain_key.as_bytes(),
            AuditEventInsert {
                workspace_id,
                actor_user_id: Some(user_id),
                request_id: req_id.as_uuid(),
                step_up: false,
                action: "auth.refresh.reuse_detected",
                target_type: "auth_session",
                target_id: &session_id.to_string(),
                metadata: serde_json::json!({ "reused_session_id": session_id }),
                ip_addr,
            },
        )
        .await?;
        tx.commit().await?;

        let mesh_secret = state.config.ha.internal_mesh_secret();
        let cluster_mode = state.config.ha.is_cluster();
        for sid in revoked_ids {
            state.active_ws.cancel_session(user_id, Some(sid));
            crate::ha::event_bus::publish_system_event(
                &state.pool,
                &state.event_tx,
                state.replica_id,
                mesh_secret,
                cluster_mode,
                crate::SystemEvent::AuthSessionRevoked {
                    user_id,
                    session_id: Some(sid),
                },
            )
            .await;
        }

        return Ok(cleared_error(
            ErrorCode::Unauthorized,
            "refresh token reuse detected",
            cookie_secure,
        ));
    }

    if expires_at <= Utc::now() {
        sqlx::query("UPDATE auth_sessions SET revoked_at = now() WHERE id = $1")
            .bind(session_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        return Ok(cleared_error(
            ErrorCode::TokenExpired,
            "refresh session expired",
            cookie_secure,
        ));
    }

    let user_row = sqlx::query("SELECT is_superadmin, is_active FROM users WHERE id = $1")
        .bind(user_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?;
    let Some(u) = user_row else {
        tx.rollback().await?;
        return Ok(cleared_error(
            ErrorCode::Unauthorized,
            "user account not found",
            cookie_secure,
        ));
    };
    let is_active: bool = u.try_get("is_active")?;
    let is_superadmin: bool = u.try_get("is_superadmin")?;
    if !is_active {
        sqlx::query(
            "UPDATE auth_sessions SET revoked_at = now() \
             WHERE user_id = $1 AND revoked_at IS NULL",
        )
        .bind(user_id.as_uuid())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        return Ok(cleared_error(
            ErrorCode::Unauthorized,
            "user account inactive",
            cookie_secure,
        ));
    }

    sqlx::query("UPDATE auth_sessions SET revoked_at = now() WHERE id = $1")
        .bind(session_id)
        .execute(&mut *tx)
        .await?;

    let new_refresh = generate_opaque_token("k8sr_");
    let new_hash = sha256_hex(&new_refresh);
    let new_session_id = Uuid::new_v4();
    let ttl_secs = if label.as_deref() == Some(REMEMBER_SESSION_LABEL) {
        state.config.jwt_and_totp.refresh_remember_ttl_secs
    } else {
        state.config.jwt_and_totp.refresh_ttl_secs
    };
    let new_expires_at = Utc::now() + ChronoDuration::seconds(ttl_secs);

    sqlx::query(
        "INSERT INTO auth_sessions \
         (id, user_id, workspace_id, token_kind, token_hash, label, totp_verified_at, expires_at) \
         VALUES ($1, $2, $3, 'refresh', $4, $5, $6, $7)",
    )
    .bind(new_session_id)
    .bind(user_id.as_uuid())
    .bind(workspace_id.as_uuid())
    .bind(&new_hash)
    .bind(label.as_deref())
    .bind(totp_verified_at)
    .bind(new_expires_at)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    let access_token = sign_access_token_with_config(
        &state.jwt_keys,
        &state.config.jwt_and_totp,
        user_id,
        is_superadmin,
        Some(new_session_id),
    )?;
    let cookie = build_refresh_cookie(&new_refresh, ttl_secs, cookie_secure)?;
    let mut resp =
        ok_json(&req_id, serde_json::json!({ "access_token": access_token })).into_response();
    resp.headers_mut().insert(header::SET_COOKIE, cookie);
    Ok(resp)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    use tokio::sync::watch;
    use tokio_util::sync::CancellationToken;

    use super::*;
    use crate::config::AppConfig;
    use crate::http::probes::ReadinessSnapshot;

    #[tokio::test]
    async fn validate_refresh_csrf_requires_https_when_hsts_enabled() {
        let mut cfg = AppConfig::from_vars([
            (
                "DATABASE_URL",
                "postgres://app_user:secret@127.0.0.1:5432/k8sagents",
            ),
            ("CONTROL_PLANE_ADDR", "127.0.0.1:8080"),
            ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
            (
                "MASTER_ENCRYPTION_KEY",
                "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            ),
            ("APP_CORS_ORIGINS", "https://console.example.com"),
        ])
        .unwrap();
        cfg.security.cors_origins.clear();
        cfg.security.hsts_enabled = true;
        cfg.public_control_plane_url = None;
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://app_user:secret@127.0.0.1:1/k8sagents")
            .unwrap();
        let state = AppState::try_new(
            pool,
            Arc::new(cfg),
            watch::channel(ReadinessSnapshot::initial()).1,
            Arc::new(AtomicBool::new(true)),
            CancellationToken::new(),
        )
        .unwrap();

        let mut http_hdrs = HeaderMap::new();
        http_hdrs.insert(
            header::HOST,
            HeaderValue::from_static("console.example.com"),
        );
        http_hdrs.insert(
            header::ORIGIN,
            HeaderValue::from_static("http://console.example.com"),
        );
        assert!(validate_refresh_csrf(&state, &http_hdrs).is_err());

        let mut https_hdrs = HeaderMap::new();
        https_hdrs.insert(
            header::HOST,
            HeaderValue::from_static("console.example.com"),
        );
        https_hdrs.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://console.example.com"),
        );
        assert!(validate_refresh_csrf(&state, &https_hdrs).is_ok());
    }
}
