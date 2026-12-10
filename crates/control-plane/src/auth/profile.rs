//! Workspace resolution, user profile loading, and client IP extraction helpers for `auth`.

use std::net::{IpAddr, SocketAddr};

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::HeaderMap;
use axum::http::request::Parts;
use common::{ErrorCode, GovernanceMode, IpCidr, UserId, WorkspaceId};
use serde::Serialize;
use sqlx::{PgPool, Row};

use crate::AppState;
use crate::auth::rbac::WorkspaceRole;
use crate::error::AppError;

/// Resolves real client IP honoring `X-Forwarded-For` right-to-left (or single `X-Real-IP`
/// fallback when `X-Forwarded-For` is absent/empty) ONLY when `peer_ip` matches `trusted_proxies`.
pub fn resolve_client_ip_with_real_ip(
    peer_ip: Option<IpAddr>,
    xff_headers: &[&str],
    x_real_ip: Option<&str>,
    trusted_proxies: &[IpCidr],
) -> Option<IpAddr> {
    let peer = peer_ip?;
    if trusted_proxies.is_empty() || !trusted_proxies.iter().any(|c| c.contains(peer)) {
        return Some(peer);
    }

    let mut hops = Vec::new();
    for hdr in xff_headers {
        for raw_part in hdr.split(',') {
            let trimmed = raw_part.trim();
            if trimmed.is_empty() {
                continue;
            }
            hops.push(trimmed);
        }
    }
    if hops.is_empty() {
        if let Some(raw_real) = x_real_ip.map(str::trim).filter(|s| !s.is_empty())
            && let Ok(ip) = raw_real.parse::<IpAddr>()
        {
            return Some(ip);
        }
        return Some(peer);
    }

    let mut leftmost_valid: Option<IpAddr> = None;
    for raw_hop in hops.into_iter().rev() {
        let Ok(ip) = raw_hop.parse::<IpAddr>() else {
            return Some(peer);
        };
        leftmost_valid = Some(ip);
        if !trusted_proxies.iter().any(|c| c.contains(ip)) {
            return Some(ip);
        }
    }
    leftmost_valid.or(Some(peer))
}

/// Resolves real client IP honoring `X-Forwarded-For` right-to-left ONLY when `peer_ip` matches `trusted_proxies`.
pub fn resolve_client_ip(
    peer_ip: Option<IpAddr>,
    xff_headers: &[&str],
    trusted_proxies: &[IpCidr],
) -> Option<IpAddr> {
    resolve_client_ip_with_real_ip(peer_ip, xff_headers, None, trusted_proxies)
}

/// Extracts forwarded IP headers fail-closed from [`HeaderMap`]: any non-ASCII `X-Forwarded-For`
/// or `X-Real-IP` header, or duplicate `X-Real-IP` headers, immediately return `peer_ip`.
pub fn resolve_client_ip_from_headers(
    peer_ip: Option<IpAddr>,
    headers: &HeaderMap,
    trusted_proxies: &[IpCidr],
) -> Option<IpAddr> {
    let mut xff_vals = Vec::new();
    for val in headers.get_all("x-forwarded-for") {
        let Ok(s) = val.to_str() else {
            return peer_ip;
        };
        xff_vals.push(s);
    }
    let mut x_real_ip: Option<&str> = None;
    for val in headers.get_all("x-real-ip") {
        let Ok(s) = val.to_str() else {
            return peer_ip;
        };
        if x_real_ip.is_some() {
            return peer_ip;
        }
        x_real_ip = Some(s);
    }
    resolve_client_ip_with_real_ip(peer_ip, &xff_vals, x_real_ip, trusted_proxies)
}

/// Optional remote client IP extractor supporting trusted proxies (`TRUSTED_PROXY_CIDRS`) and `oneshot` tests.
#[derive(Clone, Copy, Debug)]
pub struct ClientIp(pub Option<IpAddr>);

impl FromRequestParts<AppState> for ClientIp {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let peer_ip = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0.ip());
        Ok(Self(resolve_client_ip_from_headers(
            peer_ip,
            &parts.headers,
            &state.config.trusted_proxy_cidrs,
        )))
    }
}

#[derive(Debug, Serialize)]
pub struct WorkspaceSummary {
    pub id: WorkspaceId,
    pub slug: String,
    pub name: String,
    pub role: WorkspaceRole,
    pub governance_mode: GovernanceMode,
    pub active_admin_count: i64,
    pub require_mfa: bool,
}

#[derive(Debug, Serialize)]
pub struct AuthUserProfile {
    pub id: UserId,
    pub email: String,
    pub display_name: String,
    pub role: WorkspaceRole,
    pub workspace_id: WorkspaceId,
    pub totp_enabled: bool,
    pub is_superadmin: bool,
    pub governance_mode: GovernanceMode,
    pub active_admin_count: i64,
    pub require_mfa: bool,
    pub workspaces: Vec<WorkspaceSummary>,
}

pub(crate) async fn resolve_user_workspace(
    pool: &PgPool,
    user_id: UserId,
    is_superadmin: bool,
    explicit_ws: Option<WorkspaceId>,
) -> Result<(WorkspaceId, WorkspaceRole), AppError> {
    if let Some(ws_id) = explicit_ws {
        let role_opt: Option<String> = sqlx::query_scalar(
            "SELECT role FROM workspace_members WHERE workspace_id = $1 AND user_id = $2",
        )
        .bind(ws_id.as_uuid())
        .bind(user_id.as_uuid())
        .fetch_optional(pool)
        .await?;

        if let Some(raw_role) = role_opt {
            return Ok((ws_id, WorkspaceRole::from_db_str(&raw_role)?));
        }
        if is_superadmin {
            let exists: bool =
                sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM workspaces WHERE id = $1)")
                    .bind(ws_id.as_uuid())
                    .fetch_one(pool)
                    .await?;
            if exists {
                return Ok((ws_id, WorkspaceRole::Admin));
            }
        }
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "user is not a member of the requested workspace",
        ));
    }

    if let Some(row) = sqlx::query(
        "SELECT workspace_id, role FROM workspace_members \
         WHERE user_id = $1 ORDER BY created_at ASC, workspace_id ASC LIMIT 1",
    )
    .bind(user_id.as_uuid())
    .fetch_optional(pool)
    .await?
    {
        let ws_id = WorkspaceId::from_uuid(row.try_get("workspace_id")?);
        let role = WorkspaceRole::from_db_str(&row.try_get::<String, _>("role")?)?;
        return Ok((ws_id, role));
    }

    Err(AppError::new(
        ErrorCode::Forbidden,
        "user has no workspace memberships",
    ))
}

pub(crate) async fn load_user_profile(
    pool: &PgPool,
    user_id: UserId,
    active_workspace: WorkspaceId,
    active_role: WorkspaceRole,
) -> Result<AuthUserProfile, AppError> {
    let user_row = sqlx::query(
        "SELECT id, email, display_name, totp_enabled, is_superadmin FROM users WHERE id = $1",
    )
    .bind(user_id.as_uuid())
    .fetch_one(pool)
    .await?;

    let is_superadmin: bool = user_row.try_get("is_superadmin")?;
    let ws_rows = if is_superadmin {
        sqlx::query(
            "SELECT w.id, w.slug, w.name, COALESCE(wm.role, 'admin') AS role, \
                    w.governance_mode, \
                    COALESCE((w.settings->>'require_mfa')::boolean, false) AS require_mfa, \
                    ( \
                        SELECT COUNT(*) \
                        FROM users au \
                        LEFT JOIN workspace_members adm \
                          ON adm.user_id = au.id AND adm.workspace_id = w.id \
                        WHERE au.is_active = true \
                          AND (adm.role = 'admin' OR (au.is_superadmin = true AND adm.user_id IS NULL)) \
                    ) AS active_admin_count \
             FROM workspaces w \
             LEFT JOIN workspace_members wm ON wm.workspace_id = w.id AND wm.user_id = $1 \
             ORDER BY w.created_at ASC, w.id ASC",
        )
        .bind(user_id.as_uuid())
        .fetch_all(pool)
        .await?
    } else {
        sqlx::query(
            "SELECT w.id, w.slug, w.name, wm.role, \
                    w.governance_mode, \
                    COALESCE((w.settings->>'require_mfa')::boolean, false) AS require_mfa, \
                    ( \
                        SELECT COUNT(*) \
                        FROM users au \
                        LEFT JOIN workspace_members adm \
                          ON adm.user_id = au.id AND adm.workspace_id = w.id \
                        WHERE au.is_active = true \
                          AND (adm.role = 'admin' OR (au.is_superadmin = true AND adm.user_id IS NULL)) \
                    ) AS active_admin_count \
             FROM workspace_members wm \
             JOIN workspaces w ON w.id = wm.workspace_id \
             WHERE wm.user_id = $1 \
             ORDER BY w.created_at ASC, w.id ASC",
        )
        .bind(user_id.as_uuid())
        .fetch_all(pool)
        .await?
    };

    let mut workspaces = Vec::with_capacity(ws_rows.len());
    for r in ws_rows {
        let governance_mode: GovernanceMode = r.try_get::<String, _>("governance_mode")?.parse()?;
        workspaces.push(WorkspaceSummary {
            id: WorkspaceId::from_uuid(r.try_get("id")?),
            slug: r.try_get("slug")?,
            name: r.try_get("name")?,
            role: WorkspaceRole::from_db_str(&r.try_get::<String, _>("role")?)?,
            governance_mode,
            active_admin_count: r.try_get("active_admin_count")?,
            require_mfa: r.try_get("require_mfa")?,
        });
    }

    let (governance_mode, active_admin_count, require_mfa) = workspaces
        .iter()
        .find(|w| w.id == active_workspace)
        .map(|w| (w.governance_mode, w.active_admin_count, w.require_mfa))
        .unwrap_or((GovernanceMode::TeamFourEyes, 0, false));

    Ok(AuthUserProfile {
        id: UserId::from_uuid(user_row.try_get("id")?),
        email: user_row.try_get("email")?,
        display_name: user_row.try_get("display_name")?,
        role: active_role,
        workspace_id: active_workspace,
        totp_enabled: user_row.try_get("totp_enabled")?,
        is_superadmin,
        governance_mode,
        active_admin_count,
        require_mfa,
        workspaces,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    #[test]
    fn resolve_client_ip_with_real_ip_enforces_trusted_cidrs_and_fallback_precedence() {
        let trusted = vec![
            IpCidr::parse("127.0.0.1/32").unwrap(),
            IpCidr::parse("::1/128").unwrap(),
        ];
        let peer_ok = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let peer_bad = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)));

        // Trusted peer + absent/blank XFF -> valid X-Real-IP (v4 and v6).
        assert_eq!(
            resolve_client_ip_with_real_ip(peer_ok, &[], Some("203.0.113.11"), &trusted),
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 11)))
        );
        assert_eq!(
            resolve_client_ip_with_real_ip(peer_ok, &[" , "], Some(" 2001:db8::7 "), &trusted),
            Some(IpAddr::V6("2001:db8::7".parse::<Ipv6Addr>().unwrap()))
        );

        // XFF wins over X-Real-IP when present.
        assert_eq!(
            resolve_client_ip_with_real_ip(
                peer_ok,
                &["198.51.100.44"],
                Some("203.0.113.11"),
                &trusted
            ),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44)))
        );

        // Malformed X-Real-IP or malformed XFF fails closed to peer_ip.
        assert_eq!(
            resolve_client_ip_with_real_ip(peer_ok, &[], Some("1.2.3.4, 5.6.7.8"), &trusted),
            peer_ok
        );
        assert_eq!(
            resolve_client_ip_with_real_ip(peer_ok, &["bogus"], Some("203.0.113.11"), &trusted),
            peer_ok
        );

        // Untrusted peer or empty CIDR list ignores both XFF and X-Real-IP.
        assert_eq!(
            resolve_client_ip_with_real_ip(
                peer_bad,
                &["203.0.113.11"],
                Some("203.0.113.12"),
                &trusted
            ),
            peer_bad
        );
        assert_eq!(
            resolve_client_ip_with_real_ip(peer_ok, &[], Some("203.0.113.11"), &[]),
            peer_ok
        );
        assert_eq!(
            resolve_client_ip_with_real_ip(None, &[], Some("203.0.113.11"), &trusted),
            None
        );
    }

    #[test]
    fn resolve_client_ip_from_headers_fails_closed_on_non_ascii_or_duplicate_headers() {
        use axum::http::HeaderValue;

        let trusted = vec![IpCidr::parse("127.0.0.1/32").unwrap()];
        let peer_ok = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));

        // Non-ASCII obs-text XFF MUST fail closed to peer_ip and NEVER fall back to X-Real-IP.
        let mut h_non_ascii_xff = HeaderMap::new();
        h_non_ascii_xff.insert(
            "x-forwarded-for",
            HeaderValue::from_bytes(b"\x80, 198.51.100.99").unwrap(),
        );
        h_non_ascii_xff.insert("x-real-ip", HeaderValue::from_static("203.0.113.5"));
        assert_eq!(
            resolve_client_ip_from_headers(peer_ok, &h_non_ascii_xff, &trusted),
            peer_ok
        );

        // Non-ASCII X-Real-IP fails closed to peer_ip even when valid XFF is present.
        let mut h_non_ascii_real = HeaderMap::new();
        h_non_ascii_real.insert("x-forwarded-for", HeaderValue::from_static("198.51.100.44"));
        h_non_ascii_real.insert("x-real-ip", HeaderValue::from_bytes(b"\x80").unwrap());
        assert_eq!(
            resolve_client_ip_from_headers(peer_ok, &h_non_ascii_real, &trusted),
            peer_ok
        );

        // Duplicate X-Real-IP headers fail closed to peer_ip.
        let mut h_dup_real = HeaderMap::new();
        h_dup_real.append("x-real-ip", HeaderValue::from_static("203.0.113.5"));
        h_dup_real.append("x-real-ip", HeaderValue::from_static("203.0.113.6"));
        assert_eq!(
            resolve_client_ip_from_headers(peer_ok, &h_dup_real, &trusted),
            peer_ok
        );

        // Valid single X-Real-IP without XFF resolves cleanly.
        let mut h_valid_real = HeaderMap::new();
        h_valid_real.insert("x-real-ip", HeaderValue::from_static("203.0.113.5"));
        assert_eq!(
            resolve_client_ip_from_headers(peer_ok, &h_valid_real, &trusted),
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)))
        );
    }
}
