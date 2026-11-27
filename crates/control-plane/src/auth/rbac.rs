//! Axum RBAC extractors (`AuthUser`, `WorkspaceContext`, `StepUpVerified`) and session revocation helpers.

use core::fmt;
use core::str::FromStr;

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderName, header};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use common::{DomainError, ErrorCode, UserId, WorkspaceId};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::types::ipnet::IpNet;
use sqlx::{Executor, Postgres, Row};
use uuid::Uuid;

use crate::auth::jwt::{
    TokenPurpose, verify_access_or_enroll_token_with_issuer, verify_access_token_with_issuer,
};
use crate::auth::profile::ClientIp;
use crate::error::AppError;
use crate::{AppState, EphemeralTokenStore};

pub const X_WORKSPACE_ID_HEADER: HeaderName = HeaderName::from_static("x-workspace-id");
pub const X_STEP_UP_TOKEN_HEADER: HeaderName = HeaderName::from_static("x-step-up-token");

/// Ordered workspace RBAC roles (`Viewer < Operator < Admin`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WorkspaceRole {
    Viewer = 1,
    Operator = 2,
    Admin = 3,
}

impl WorkspaceRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Operator => "operator",
            Self::Admin => "admin",
        }
    }

    pub const fn satisfies(self, min_role: Self) -> bool {
        (self as u8) >= (min_role as u8)
    }

    pub fn from_db_str(raw: &str) -> Result<Self, DomainError> {
        raw.parse()
    }
}

impl fmt::Display for WorkspaceRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for WorkspaceRole {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "admin" => Ok(Self::Admin),
            "operator" => Ok(Self::Operator),
            "viewer" => Ok(Self::Viewer),
            other => Err(DomainError::InvalidInput(format!(
                "invalid workspace role '{other}'"
            ))),
        }
    }
}

/// Lowercase SHA-256 hex digest used for `auth_sessions.token_hash` persistence and lookup.
pub fn sha256_hex(raw: &str) -> String {
    hex::encode(Sha256::digest(raw.as_bytes()))
}

/// Generates a 256-bit CSPRNG opaque token prefixed with `prefix`.
pub fn generate_opaque_token(prefix: &str) -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    format!("{prefix}{}", URL_SAFE_NO_PAD.encode(bytes))
}

/// Internal per-request marker locking an `api_key` bearer principal to its bound workspace & max role.
#[derive(Clone, Copy)]
pub(crate) struct ApiKeyWorkspaceScope {
    pub(crate) workspace_id: WorkspaceId,
    pub(crate) max_role: Option<WorkspaceRole>,
}

/// Optional extractor returning the API-key workspace/role binding populated by [`AuthUser`], if any.
#[derive(Clone, Copy)]
pub struct OptionalApiKeyWorkspaceScope(pub(crate) Option<ApiKeyWorkspaceScope>);

impl<S: Send + Sync> FromRequestParts<S> for OptionalApiKeyWorkspaceScope {
    type Rejection = core::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(Self(
            parts.extensions.get::<ApiKeyWorkspaceScope>().copied(),
        ))
    }
}

/// Authenticated principal extracted from a Bearer `15m` access JWT or scoped `api_key`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthUser {
    pub user_id: UserId,
    pub is_superadmin: bool,
    /// Interactive login session ID (`Some` ONLY for JWT sessions; `None` for API keys so TOTP/step-up remain gated).
    pub session_id: Option<Uuid>,
    /// Underlying `auth_sessions.id` for both JWT sessions and API keys (`ws-ticket`, `ActiveWsRegistry`, and DB fencing).
    pub token_session_id: Option<Uuid>,
}

impl AuthUser {
    /// Returns the underlying `auth_sessions.id` bound to WebSocket tickets/streams for both JWT and API-key principals.
    pub fn ws_session_id(&self) -> Option<Uuid> {
        self.token_session_id.or(self.session_id)
    }
}

/// Verified workspace scope and RBAC role extracted after membership/superadmin validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkspaceContext {
    pub workspace_id: WorkspaceId,
    pub role: WorkspaceRole,
}

impl WorkspaceContext {
    /// Rejects requests whose workspace role is lower than `min_role` with `403 FORBIDDEN`.
    pub fn require(self, min_role: WorkspaceRole) -> Result<(), AppError> {
        if self.role.satisfies(min_role) {
            Ok(())
        } else {
            Err(AppError::new(
                ErrorCode::Forbidden,
                format!("requires workspace role '{}' or higher", min_role.as_str()),
            ))
        }
    }
}

/// Single-use `30s` TOTP step-up authorization proof consumed from `X-Step-Up-Token`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StepUpVerified {
    pub user_id: UserId,
    pub workspace_id: WorkspaceId,
}

impl StepUpVerified {
    /// Atomically validates and consumes unbound `X-Step-Up-Token` bound to `(user_id, workspace_id)`.
    #[tracing::instrument(skip(store, headers), fields(user_id = %user_id, workspace_id = %workspace_id))]
    pub async fn consume_from_headers(
        store: &EphemeralTokenStore,
        headers: &HeaderMap,
        user_id: UserId,
        workspace_id: WorkspaceId,
    ) -> Result<Self, AppError> {
        Self::consume_for_action_from_headers(store, headers, user_id, workspace_id, None).await
    }
}

pub(crate) fn extract_bearer_token(headers: &HeaderMap) -> Result<&str, AppError> {
    let raw = headers
        .get(header::AUTHORIZATION)
        .and_then(|val| val.to_str().ok())
        .map(str::trim)
        .ok_or_else(|| AppError::new(ErrorCode::Unauthorized, "missing Authorization header"))?;

    let (scheme, token) = raw.split_once(' ').ok_or_else(|| {
        AppError::new(
            ErrorCode::Unauthorized,
            "invalid Authorization header format",
        )
    })?;
    if !scheme.eq_ignore_ascii_case("Bearer") || token.trim().is_empty() {
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "Authorization header must use Bearer scheme",
        ));
    }
    Ok(token.trim())
}

pub(crate) fn parse_optional_workspace_header(
    headers: &HeaderMap,
) -> Result<Option<WorkspaceId>, AppError> {
    let Some(raw_hdr) = headers.get(&X_WORKSPACE_ID_HEADER) else {
        return Ok(None);
    };
    let raw_str = raw_hdr
        .to_str()
        .map_err(|_| AppError::new(ErrorCode::InvalidInput, "invalid X-Workspace-Id header"))?
        .trim();
    if raw_str.is_empty() {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "X-Workspace-Id header cannot be empty",
        ));
    }
    let parsed = raw_str.parse::<WorkspaceId>().map_err(|_| {
        AppError::new(
            ErrorCode::InvalidInput,
            "X-Workspace-Id must be a valid UUID",
        )
    })?;
    Ok(Some(parsed))
}

pub(crate) fn parse_workspace_header(headers: &HeaderMap) -> Result<WorkspaceId, AppError> {
    parse_optional_workspace_header(headers)?.ok_or_else(|| {
        AppError::new(
            ErrorCode::InvalidInput,
            "missing required X-Workspace-Id header",
        )
    })
}

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        if let Some(cached) = parts.extensions.get::<AuthUser>() {
            return Ok(cached.clone());
        }

        let token = extract_bearer_token(&parts.headers)?;
        let (auth_user, api_key_scope) = if !token.starts_with("k8s_")
            && token.matches('.').count() == 2
        {
            let claims = verify_access_token_with_issuer(
                &state.jwt_keys,
                &state.config.jwt_and_totp.jwt_issuer,
                token,
            )?;
            let sid = claims.sid.ok_or_else(|| {
                AppError::new(ErrorCode::Unauthorized, "access token missing session id")
            })?;
            let row = sqlx::query(
                    "SELECT u.is_active, u.is_superadmin, s.revoked_at, s.expires_at \
                 FROM users u \
                 LEFT JOIN auth_sessions s ON s.id = $2 AND s.user_id = u.id AND s.token_kind = 'refresh' \
                 WHERE u.id = $1",
                )
                .bind(claims.sub.as_uuid())
                .bind(sid)
                .fetch_optional(&state.pool)
                .await?
                .ok_or_else(|| AppError::new(ErrorCode::Unauthorized, "user account not found"))?;

            let is_active: bool = row.try_get("is_active")?;
            let is_superadmin: bool = row.try_get("is_superadmin")?;
            let revoked_at: Option<DateTime<Utc>> = row.try_get("revoked_at")?;
            let expires_at: Option<DateTime<Utc>> = row.try_get("expires_at")?;
            let session_valid = expires_at.is_some_and(|exp| exp > Utc::now());
            if !is_active || revoked_at.is_some() || !session_valid {
                return Err(AppError::new(
                    ErrorCode::Unauthorized,
                    "session revoked or expired",
                ));
            }
            (
                AuthUser {
                    user_id: claims.sub,
                    is_superadmin,
                    session_id: Some(sid),
                    token_session_id: Some(sid),
                },
                None,
            )
        } else {
            let token_hash = sha256_hex(token);
            let row = sqlx::query(
                "SELECT s.id, s.user_id, s.workspace_id, s.expires_at, s.revoked_at, \
                        s.max_role, s.allowed_cidrs, u.is_active \
                 FROM auth_sessions s \
                 JOIN users u ON u.id = s.user_id \
                 WHERE s.token_hash = $1 AND s.token_kind = 'api_key'",
            )
            .bind(token_hash)
            .fetch_optional(&state.pool)
            .await?
            .ok_or_else(|| AppError::new(ErrorCode::Unauthorized, "invalid API key"))?;

            let is_active: bool = row.try_get("is_active")?;
            let revoked_at: Option<DateTime<Utc>> = row.try_get("revoked_at")?;
            let expires_at: DateTime<Utc> = row.try_get("expires_at")?;
            if !is_active || revoked_at.is_some() {
                return Err(AppError::new(
                    ErrorCode::Unauthorized,
                    "API key revoked or account inactive",
                ));
            }
            if expires_at <= Utc::now() {
                return Err(AppError::new(ErrorCode::TokenExpired, "API key expired"));
            }

            let allowed_cidrs: Option<Vec<IpNet>> = row.try_get("allowed_cidrs")?;
            if let Some(ref cidrs) = allowed_cidrs
                && !cidrs.is_empty()
            {
                let ClientIp(ip_opt) = ClientIp::from_request_parts(parts, state).await?;
                let ip = ip_opt.ok_or_else(|| {
                    AppError::new(
                        ErrorCode::Forbidden,
                        "client IP required for CIDR-restricted API key",
                    )
                })?;
                if !cidrs.iter().any(|net| net.contains(&ip)) {
                    return Err(AppError::new(
                        ErrorCode::Forbidden,
                        "client IP address is not in API key allowed_cidrs",
                    ));
                }
            }

            let key_id: Uuid = row.try_get("id")?;
            let user_id = UserId::from_uuid(row.try_get("user_id")?);
            let workspace_id = WorkspaceId::from_uuid(row.try_get("workspace_id")?);
            let max_role = row
                .try_get::<Option<String>, _>("max_role")?
                .map(|r| WorkspaceRole::from_db_str(&r))
                .transpose()?;
            sqlx::query("UPDATE auth_sessions SET last_used_at = now() WHERE id = $1")
                .bind(key_id)
                .execute(&state.pool)
                .await?;

            (
                AuthUser {
                    user_id,
                    is_superadmin: false,
                    session_id: None,
                    token_session_id: Some(key_id),
                },
                Some(ApiKeyWorkspaceScope {
                    workspace_id,
                    max_role,
                }),
            )
        };

        if let Some(scope) = api_key_scope {
            parts.extensions.insert(scope);
        }
        parts.extensions.insert(auth_user.clone());
        Ok(auth_user)
    }
}

impl FromRequestParts<AppState> for WorkspaceContext {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        if let Some(cached) = parts.extensions.get::<WorkspaceContext>() {
            return Ok(*cached);
        }

        let auth_user = AuthUser::from_request_parts(parts, state).await?;
        let workspace_id = parse_workspace_header(&parts.headers)?;

        if let Some(scoped) = parts.extensions.get::<ApiKeyWorkspaceScope>()
            && scoped.workspace_id != workspace_id
        {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "API key is not authorized for this workspace",
            ));
        }

        let member_role: Option<String> = sqlx::query_scalar(
            "SELECT role FROM workspace_members WHERE workspace_id = $1 AND user_id = $2",
        )
        .bind(workspace_id.as_uuid())
        .bind(auth_user.user_id.as_uuid())
        .fetch_optional(&state.pool)
        .await?;

        let mut role = match member_role {
            Some(raw) => WorkspaceRole::from_db_str(&raw)?,
            None if auth_user.is_superadmin => {
                let ws_exists: bool =
                    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM workspaces WHERE id = $1)")
                        .bind(workspace_id.as_uuid())
                        .fetch_one(&state.pool)
                        .await?;
                if !ws_exists {
                    return Err(AppError::new(
                        ErrorCode::Forbidden,
                        "workspace access denied",
                    ));
                }
                WorkspaceRole::Admin
            }
            None => {
                return Err(AppError::new(
                    ErrorCode::Forbidden,
                    "user is not a member of the requested workspace",
                ));
            }
        };

        if let Some(scoped) = parts.extensions.get::<ApiKeyWorkspaceScope>()
            && let Some(max_role) = scoped.max_role
        {
            role = role.min(max_role);
        }

        let ctx = WorkspaceContext { workspace_id, role };
        parts.extensions.insert(ctx);
        Ok(ctx)
    }
}

impl FromRequestParts<AppState> for StepUpVerified {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let auth_user = AuthUser::from_request_parts(parts, state).await?;
        let workspace = WorkspaceContext::from_request_parts(parts, state).await?;
        Self::consume_from_headers(
            &state.ephemeral_tokens,
            &parts.headers,
            auth_user.user_id,
            workspace.workspace_id,
        )
        .await
    }
}

/// Revokes all active sessions and API keys for `(workspace_id, user_id)` (consumed by `T012`).
#[tracing::instrument(skip(executor), fields(workspace_id = %workspace_id, user_id = %user_id))]
pub async fn revoke_workspace_user_sessions<'e, E>(
    executor: E,
    workspace_id: WorkspaceId,
    user_id: UserId,
) -> Result<u64, sqlx::Error>
where
    E: Executor<'e, Database = Postgres>,
{
    let res = sqlx::query(
        "UPDATE auth_sessions \
         SET revoked_at = now() \
         WHERE workspace_id = $1 AND user_id = $2 AND revoked_at IS NULL",
    )
    .bind(workspace_id.as_uuid())
    .bind(user_id.as_uuid())
    .execute(executor)
    .await?;
    Ok(res.rows_affected())
}

/// Extractor accepting active interactive `Access` sessions OR `MfaEnroll` tokens strictly on `/totp/{enroll,verify}`.
#[derive(Debug, Clone)]
pub struct TotpSetupUser {
    pub user_id: UserId,
    pub is_superadmin: bool,
    pub is_enrollment_token: bool,
}

impl FromRequestParts<AppState> for TotpSetupUser {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        if let Some(cached) = parts.extensions.get::<AuthUser>() {
            if cached.session_id.is_none() {
                return Err(AppError::from(DomainError::Forbidden(
                    "interactive user session required for TOTP configuration".to_owned(),
                )));
            }
            return Ok(Self {
                user_id: cached.user_id,
                is_superadmin: cached.is_superadmin,
                is_enrollment_token: false,
            });
        }
        let token = extract_bearer_token(&parts.headers)?;
        if token.starts_with("k8s_") || token.matches('.').count() != 2 {
            return Err(AppError::from(DomainError::Forbidden(
                "interactive user session required for TOTP configuration".to_owned(),
            )));
        }
        let claims = verify_access_or_enroll_token_with_issuer(
            &state.jwt_keys,
            &state.config.jwt_and_totp.jwt_issuer,
            token,
        )?;
        if claims.purpose == TokenPurpose::Access {
            let auth = AuthUser::from_request_parts(parts, state).await?;
            return Ok(Self {
                user_id: auth.user_id,
                is_superadmin: auth.is_superadmin,
                is_enrollment_token: false,
            });
        }
        let row = sqlx::query("SELECT is_active, is_superadmin FROM users WHERE id = $1")
            .bind(claims.sub.as_uuid())
            .fetch_optional(&state.pool)
            .await?
            .ok_or_else(|| AppError::new(ErrorCode::Unauthorized, "user account not found"))?;
        let is_active: bool = row.try_get("is_active")?;
        if !is_active {
            return Err(AppError::new(
                ErrorCode::Unauthorized,
                "user account is inactive",
            ));
        }
        Ok(Self {
            user_id: claims.sub,
            is_superadmin: row.try_get("is_superadmin")?,
            is_enrollment_token: true,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use axum::http::Request;
    use tokio::sync::watch;

    fn test_state_lazy() -> Result<AppState, String> {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(200))
            .connect_lazy("postgres://app_user:secret@127.0.0.1:1/k8sagents")
            .map_err(|e| format!("connect_lazy: {e}"))?;
        let cfg = Arc::new(
            crate::config::AppConfig::from_vars([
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
            .map_err(|e| format!("from_vars: {e}"))?,
        );
        let (_rtx, readiness) = watch::channel(crate::http::probes::ReadinessSnapshot::initial());
        AppState::try_new(
            pool,
            cfg,
            readiness,
            Arc::new(std::sync::atomic::AtomicBool::new(true)),
            tokio_util::sync::CancellationToken::new(),
        )
        .map_err(|e| format!("AppState::try_new: {e:?}"))
    }

    #[tokio::test]
    async fn api_key_tracks_token_session_id_while_preserving_totp_forbidden() -> Result<(), String>
    {
        let state = test_state_lazy()?;
        let user_id = UserId::new_v4();
        let key_id = Uuid::new_v4();
        let sid = Uuid::new_v4();

        let api_user = AuthUser {
            user_id,
            is_superadmin: false,
            session_id: None,
            token_session_id: Some(key_id),
        };
        assert_eq!(api_user.ws_session_id(), Some(key_id));

        let mut api_req = Request::builder()
            .uri("/api/v1/auth/totp/enroll")
            .body(())
            .map_err(|e| format!("request build: {e}"))?;
        api_req.extensions_mut().insert(api_user);
        let (mut parts_api, _) = api_req.into_parts();
        let Err(err) = TotpSetupUser::from_request_parts(&mut parts_api, &state).await else {
            return Err("API key must stay 403 on TOTP endpoints".to_owned());
        };
        assert_eq!(err.code(), ErrorCode::Forbidden);

        let jwt_user = AuthUser {
            user_id,
            is_superadmin: false,
            session_id: Some(sid),
            token_session_id: Some(sid),
        };
        assert_eq!(jwt_user.ws_session_id(), Some(sid));

        let mut jwt_req = Request::builder()
            .uri("/api/v1/auth/totp/enroll")
            .body(())
            .map_err(|e| format!("request build: {e}"))?;
        jwt_req.extensions_mut().insert(jwt_user);
        let (mut parts_jwt, _) = jwt_req.into_parts();
        let ok = TotpSetupUser::from_request_parts(&mut parts_jwt, &state)
            .await
            .map_err(|e| format!("interactive session should pass TotpSetupUser: {e:?}"))?;
        assert_eq!(ok.user_id, user_id);
        assert!(!ok.is_enrollment_token);
        Ok(())
    }
}
