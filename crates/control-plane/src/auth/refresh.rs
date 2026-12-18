//! Rotating `SHA-256` refresh token handler (`POST /api/v1/auth/refresh`) with reuse family revocation.

use std::net::IpAddr;

use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use common::{ErrorCode, UserId, WorkspaceId};
use sqlx::Row;
use subtle::ConstantTimeEq;
use url::Url;
use uuid::Uuid;

use crate::AppState;
use crate::alerts::security_incidents::{SecurityIncidentKind, emit_security_incident_for_user};
use crate::auth::jwt::sign_access_token_with_config;
use crate::auth::profile::ClientIp;
use crate::auth::rbac::{generate_opaque_token, sha256_hex};
use crate::auth::sessions_device::{cancel_and_publish_revoked_sessions, normalize_user_agent};
use crate::db::{AuditEventInsert, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;

pub(crate) const REFRESH_COOKIE_NAME: &str = "k8sagents_refresh";
pub(crate) const REMEMBER_SESSION_LABEL: &str = "remember";
pub(crate) const X_CSRF_PROTECTION_HEADER: &str = "x-csrf-protection";

pub(crate) fn require_csrf_protection_header(headers: &HeaderMap) -> Result<(), AppError> {
    let valid = headers
        .get(X_CSRF_PROTECTION_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        == Some("1");
    if !valid {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "missing or invalid X-CSRF-Protection header",
        ));
    }
    Ok(())
}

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

pub(crate) fn validate_refresh_csrf_with_config(
    cfg: &crate::config::AppConfig,
    headers: &HeaderMap,
) -> Result<(), AppError> {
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
        if let Some(ref pub_url) = cfg.public_control_plane_url
            && let Some(parts) = origin_parts(pub_url)
        {
            allowed.push(parts);
        }
        for cors_hdr in cfg.cors_origins() {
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
            let expected_scheme = if cfg.security.hsts_enabled {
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
    state.ingress_rl.check_auth_refresh(ip_addr)?;
    validate_refresh_csrf_with_config(&state.config, &headers)?;
    let cookie_secure = state.config.security.cookie_secure;
    let Some(raw_refresh) = extract_refresh_cookie(&headers) else {
        return Ok(cleared_error(
            ErrorCode::Unauthorized,
            "missing refresh token",
            cookie_secure,
        ));
    };
    require_csrf_protection_header(&headers)?;

    let (req_ua_hash, req_ua_hint) = normalize_user_agent(&headers);
    let old_hash = sha256_hex(&raw_refresh);
    let mut tx = state.pool.begin().await?;
    let session_row = sqlx::query(
        "SELECT id, user_id, workspace_id, label, totp_verified_at, expires_at, revoked_at, \
                user_agent_hash, user_agent_hint, host(created_ip) AS created_ip \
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
    let stored_ua_hash: Option<String> = row.try_get("user_agent_hash")?;
    let stored_ua_hint: Option<String> = row.try_get("user_agent_hint")?;
    let stored_created_ip: Option<IpAddr> = row
        .try_get::<Option<String>, _>("created_ip")?
        .and_then(|s| s.parse::<IpAddr>().ok());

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

        cancel_and_publish_revoked_sessions(&state, user_id, &revoked_ids).await;
        let ip_text = ip_addr
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "unknown".to_owned());
        emit_security_incident_for_user(
            &state,
            user_id,
            false,
            Some(workspace_id),
            SecurityIncidentKind::AuthRefreshReuseDetected,
            format!("security:auth-refresh-reuse:{user_id}"),
            format!("Refresh token reuse detected for user {user_id}"),
            format!(
                "Revoked refresh session {session_id} was replayed from IP {ip_text}; all active refresh sessions for this user were terminated."
            ),
        )
        .await;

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

    if let Some(ref expected_ua_hash) = stored_ua_hash {
        let ua_matches = req_ua_hash
            .as_deref()
            .is_some_and(|actual| bool::from(expected_ua_hash.as_bytes().ct_eq(actual.as_bytes())));
        if !ua_matches {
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
                    action: "auth.refresh.ua_mismatch",
                    target_type: "auth_session",
                    target_id: &session_id.to_string(),
                    metadata: serde_json::json!({
                        "session_id": session_id,
                        "expected_ua_hint": stored_ua_hint,
                        "observed_ua_hint": req_ua_hint,
                    }),
                    ip_addr,
                },
            )
            .await?;
            tx.commit().await?;

            cancel_and_publish_revoked_sessions(&state, user_id, &revoked_ids).await;
            let ip_text = ip_addr
                .map(|ip| ip.to_string())
                .unwrap_or_else(|| "unknown".to_owned());
            emit_security_incident_for_user(
                &state,
                user_id,
                false,
                Some(workspace_id),
                SecurityIncidentKind::AuthRefreshUaMismatch,
                format!("security:auth-refresh-ua-mismatch:{user_id}"),
                format!("Refresh session User-Agent mismatch for user {user_id}"),
                format!(
                    "Refresh session {session_id} presented a mismatched User-Agent from IP {ip_text}; all active refresh sessions for this user were terminated."
                ),
            )
            .await;

            return Ok(cleared_error(
                ErrorCode::Unauthorized,
                "refresh session user-agent mismatch",
                cookie_secure,
            ));
        }
    }

    let (next_ua_hash, next_ua_hint) = match stored_ua_hash {
        Some(h) => (Some(h), stored_ua_hint),
        None => (req_ua_hash, req_ua_hint),
    };
    let next_created_ip = stored_created_ip.or(ip_addr);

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
         (id, user_id, workspace_id, token_kind, token_hash, label, totp_verified_at, \
          user_agent_hash, user_agent_hint, created_ip, last_ip, last_used_at, expires_at) \
         VALUES ($1, $2, $3, 'refresh', $4, $5, $6, $7, $8, $9, $10, now(), $11)",
    )
    .bind(new_session_id)
    .bind(user_id.as_uuid())
    .bind(workspace_id.as_uuid())
    .bind(&new_hash)
    .bind(label.as_deref())
    .bind(totp_verified_at)
    .bind(next_ua_hash.as_deref())
    .bind(next_ua_hint.as_deref())
    .bind(next_created_ip)
    .bind(ip_addr)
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
    use super::*;
    use crate::config::AppConfig;

    #[test]
    fn validate_refresh_csrf_requires_https_when_hsts_enabled() {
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

        let mut http_hdrs = HeaderMap::new();
        http_hdrs.insert(
            header::HOST,
            HeaderValue::from_static("console.example.com"),
        );
        http_hdrs.insert(
            header::ORIGIN,
            HeaderValue::from_static("http://console.example.com"),
        );
        assert!(validate_refresh_csrf_with_config(&cfg, &http_hdrs).is_err());

        let mut https_hdrs = HeaderMap::new();
        https_hdrs.insert(
            header::HOST,
            HeaderValue::from_static("console.example.com"),
        );
        https_hdrs.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://console.example.com"),
        );
        assert!(validate_refresh_csrf_with_config(&cfg, &https_hdrs).is_ok());
    }
}
