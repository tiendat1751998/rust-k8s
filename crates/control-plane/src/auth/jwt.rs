//! Pure-Rust HS256 JWT signing/verification (`15m` access + `5m` MFA) and `30s` WS ticket helpers.

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use common::{ErrorCode, UserId, WorkspaceId};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use uuid::Uuid;

use crate::auth::rbac::{AuthUser, generate_opaque_token};
use crate::config::JwtAndTotpConfig;
use crate::error::AppError;
use crate::{AppState, EphemeralTokenKind, EphemeralTokenPayload};

type HmacSha256 = Hmac<Sha256>;

#[cfg(any(test, feature = "test-support"))]
pub const JWT_ISSUER: &str = "k8sagents-control-plane";
#[cfg(any(test, feature = "test-support"))]
pub const ACCESS_TOKEN_TTL_SECS: i64 = 15 * 60;
pub const MFA_CHALLENGE_TTL_SECS: i64 = 5 * 60;
pub const WS_TICKET_TTL_SECS: u64 = 30;
pub const STEP_UP_TTL_SECS: u64 = 30;
const MAX_JWT_LEN: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenPurpose {
    Access,
    MfaChallenge,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwtClaims {
    pub iss: String,
    pub sub: UserId,
    pub iat: i64,
    pub nbf: i64,
    pub exp: i64,
    pub jti: Uuid,
    pub purpose: TokenPurpose,
    #[serde(default)]
    pub superadmin: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remember: Option<bool>,
}

#[derive(Debug, Serialize, Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    typ: Option<String>,
    #[serde(default)]
    crit: Option<Vec<String>>,
}

/// Scopes enforced on single-use `30s` WebSocket upgrade tickets (`T007`, `T008`, `T009`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WsScope {
    Logs,
    Exec,
    Pty,
}

#[derive(Debug, Deserialize, Serialize)]
struct WsTicketMetadata {
    scope: WsScope,
    step_up_verified: bool,
    is_superadmin: bool,
}

fn sign_jwt(secret: &str, claims: &JwtClaims) -> Result<String, AppError> {
    let header_json = serde_json::to_vec(&JwtHeader {
        alg: "HS256".to_owned(),
        typ: Some("JWT".to_owned()),
        crit: None,
    })
    .map_err(|err| {
        tracing::error!(error = %err, "failed to serialize JWT header");
        AppError::new(ErrorCode::InternalError, "token signing failed")
    })?;
    let claims_json = serde_json::to_vec(claims).map_err(|err| {
        tracing::error!(error = %err, "failed to serialize JWT claims");
        AppError::new(ErrorCode::InternalError, "token signing failed")
    })?;

    let header_b64 = URL_SAFE_NO_PAD.encode(header_json);
    let claims_b64 = URL_SAFE_NO_PAD.encode(claims_json);
    let signing_input = format!("{header_b64}.{claims_b64}");

    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).map_err(|err| {
        tracing::error!(error = %err, "invalid JWT HMAC key");
        AppError::new(ErrorCode::InternalError, "token signing failed")
    })?;
    mac.update(signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    Ok(format!("{signing_input}.{sig_b64}"))
}

fn verify_jwt_at(
    secret: &str,
    expected_issuer: &str,
    token: &str,
    expected_purpose: TokenPurpose,
    now_unix: i64,
) -> Result<JwtClaims, AppError> {
    if token.is_empty() || token.len() > MAX_JWT_LEN {
        return Err(AppError::new(ErrorCode::Unauthorized, "invalid token"));
    }

    let mut parts = token.split('.');
    let (Some(header_b64), Some(claims_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(AppError::new(ErrorCode::Unauthorized, "malformed token"));
    };

    if header_b64.is_empty() || claims_b64.is_empty() || sig_b64.is_empty() {
        return Err(AppError::new(ErrorCode::Unauthorized, "malformed token"));
    }

    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|_| AppError::new(ErrorCode::Unauthorized, "malformed token header"))?;
    let header: JwtHeader = serde_json::from_slice(&header_bytes)
        .map_err(|_| AppError::new(ErrorCode::Unauthorized, "malformed token header"))?;

    // Strict explicit algorithm allowlist: rejects `alg=none`, RS256, HS384, etc.
    if header.alg != "HS256" || header.crit.is_some() {
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "unsupported token algorithm",
        ));
    }
    if let Some(typ) = &header.typ
        && !typ.eq_ignore_ascii_case("JWT")
    {
        return Err(AppError::new(ErrorCode::Unauthorized, "invalid token type"));
    }

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| AppError::new(ErrorCode::Unauthorized, "malformed token signature"))?;
    let signing_input = format!("{header_b64}.{claims_b64}");
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).map_err(|err| {
        tracing::error!(error = %err, "invalid JWT HMAC key");
        AppError::new(ErrorCode::InternalError, "token verification failed")
    })?;
    mac.update(signing_input.as_bytes());
    mac.verify_slice(&sig_bytes)
        .map_err(|_| AppError::new(ErrorCode::Unauthorized, "invalid token signature"))?;

    let claims_bytes = URL_SAFE_NO_PAD
        .decode(claims_b64)
        .map_err(|_| AppError::new(ErrorCode::Unauthorized, "malformed token claims"))?;
    let claims: JwtClaims = serde_json::from_slice(&claims_bytes)
        .map_err(|_| AppError::new(ErrorCode::Unauthorized, "malformed token claims"))?;

    if claims.iss != expected_issuer || claims.purpose != expected_purpose {
        return Err(AppError::new(ErrorCode::Unauthorized, "invalid token"));
    }
    if now_unix < claims.nbf {
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "token is not valid yet",
        ));
    }
    if now_unix >= claims.exp {
        return Err(AppError::new(ErrorCode::TokenExpired, "token expired"));
    }

    Ok(claims)
}

/// Signs a short-lived HS256 Bearer access JWT using configured issuer and TTL.
#[tracing::instrument(skip(secret, cfg), fields(user_id = %user_id, is_superadmin))]
pub fn sign_access_token_with_config(
    secret: &str,
    cfg: &JwtAndTotpConfig,
    user_id: UserId,
    is_superadmin: bool,
    session_id: Option<Uuid>,
) -> Result<String, AppError> {
    let now = Utc::now().timestamp();
    sign_jwt(
        secret,
        &JwtClaims {
            iss: cfg.jwt_issuer.clone(),
            sub: user_id,
            iat: now,
            nbf: now,
            exp: now + cfg.access_ttl_secs,
            jti: Uuid::new_v4(),
            purpose: TokenPurpose::Access,
            superadmin: is_superadmin,
            sid: session_id,
            remember: None,
        },
    )
}

/// Test-only helper signing a Bearer access JWT with default issuer and `15m` TTL.
#[cfg(any(test, feature = "test-support"))]
#[tracing::instrument(skip(secret), fields(user_id = %user_id, is_superadmin))]
pub fn sign_access_token(
    secret: &str,
    user_id: UserId,
    is_superadmin: bool,
    session_id: Option<Uuid>,
) -> Result<String, AppError> {
    let now = Utc::now().timestamp();
    sign_jwt(
        secret,
        &JwtClaims {
            iss: JWT_ISSUER.to_owned(),
            sub: user_id,
            iat: now,
            nbf: now,
            exp: now + ACCESS_TOKEN_TTL_SECS,
            jti: Uuid::new_v4(),
            purpose: TokenPurpose::Access,
            superadmin: is_superadmin,
            sid: session_id,
            remember: None,
        },
    )
}

/// Signs a short-lived `5m` single-purpose MFA challenge token with explicit issuer.
#[tracing::instrument(skip(secret, issuer), fields(user_id = %user_id))]
pub fn sign_mfa_challenge_token_with_issuer(
    secret: &str,
    issuer: &str,
    user_id: UserId,
    remember_session: bool,
) -> Result<String, AppError> {
    let now = Utc::now().timestamp();
    sign_jwt(
        secret,
        &JwtClaims {
            iss: issuer.to_owned(),
            sub: user_id,
            iat: now,
            nbf: now,
            exp: now + MFA_CHALLENGE_TTL_SECS,
            jti: Uuid::new_v4(),
            purpose: TokenPurpose::MfaChallenge,
            superadmin: false,
            sid: None,
            remember: Some(remember_session),
        },
    )
}

#[cfg(any(test, feature = "test-support"))]
#[tracing::instrument(skip(secret), fields(user_id = %user_id))]
pub fn sign_mfa_challenge_token(
    secret: &str,
    user_id: UserId,
    remember_session: bool,
) -> Result<String, AppError> {
    sign_mfa_challenge_token_with_issuer(secret, JWT_ISSUER, user_id, remember_session)
}

/// Verifies a Bearer access JWT against the current UTC timestamp and configured issuer.
#[tracing::instrument(skip(secret, expected_issuer, token))]
pub fn verify_access_token_with_issuer(
    secret: &str,
    expected_issuer: &str,
    token: &str,
) -> Result<JwtClaims, AppError> {
    verify_jwt_at(
        secret,
        expected_issuer,
        token,
        TokenPurpose::Access,
        Utc::now().timestamp(),
    )
}

/// Verifies a Bearer access JWT against the default test issuer at the current UTC timestamp.
#[cfg(any(test, feature = "test-support"))]
#[tracing::instrument(skip(secret, token))]
pub fn verify_access_token(secret: &str, token: &str) -> Result<JwtClaims, AppError> {
    verify_access_token_at(secret, token, Utc::now().timestamp())
}

/// Verifies a Bearer access JWT at an explicit Unix timestamp (seconds).
#[cfg(any(test, feature = "test-support"))]
#[tracing::instrument(skip(secret, token))]
pub fn verify_access_token_at(
    secret: &str,
    token: &str,
    now_unix: i64,
) -> Result<JwtClaims, AppError> {
    verify_jwt_at(secret, JWT_ISSUER, token, TokenPurpose::Access, now_unix)
}

/// Verifies an MFA challenge token against an explicit issuer and the current UTC timestamp.
#[tracing::instrument(skip(secret, expected_issuer, token))]
pub fn verify_mfa_challenge_token_with_issuer(
    secret: &str,
    expected_issuer: &str,
    token: &str,
) -> Result<JwtClaims, AppError> {
    verify_jwt_at(
        secret,
        expected_issuer,
        token,
        TokenPurpose::MfaChallenge,
        Utc::now().timestamp(),
    )
}

#[cfg(any(test, feature = "test-support"))]
#[tracing::instrument(skip(secret, token))]
pub fn verify_mfa_challenge_token(secret: &str, token: &str) -> Result<JwtClaims, AppError> {
    verify_mfa_challenge_token_with_issuer(secret, JWT_ISSUER, token)
}

/// Issues a single-use `30s` WebSocket ticket bound to `(user_id, workspace_id, scope, step_up)`.
#[tracing::instrument(skip(state), fields(user_id = %user_id, workspace_id = %workspace_id, ?scope, step_up_verified))]
pub fn issue_ws_ticket(
    state: &AppState,
    user_id: UserId,
    is_superadmin: bool,
    workspace_id: WorkspaceId,
    session_id: Option<Uuid>,
    scope: WsScope,
    step_up_verified: bool,
) -> Result<String, AppError> {
    let ticket = generate_opaque_token("wst_");
    let metadata = serde_json::to_value(WsTicketMetadata {
        scope,
        step_up_verified,
        is_superadmin,
    })
    .map_err(|err| {
        tracing::error!(error = %err, "failed to serialize ws-ticket metadata");
        AppError::new(ErrorCode::InternalError, "failed to issue WebSocket ticket")
    })?;

    let payload = EphemeralTokenPayload::ws_ticket(
        user_id,
        workspace_id,
        session_id.unwrap_or_else(Uuid::nil),
        metadata,
    );
    state
        .ephemeral_tokens
        .insert(&ticket, payload, Duration::from_secs(WS_TICKET_TTL_SECS))?;
    Ok(ticket)
}

/// Atomically consumes a `30s` WebSocket ticket and enforces exact `expected_scope` + `workspace_id`.
#[tracing::instrument(skip(state, ticket), fields(?expected_scope, workspace_id = %workspace_id))]
pub async fn consume_ws_ticket(
    state: &AppState,
    ticket: &str,
    expected_scope: WsScope,
    workspace_id: WorkspaceId,
) -> Result<(AuthUser, bool), AppError> {
    let payload = state
        .ephemeral_tokens
        .consume(ticket, EphemeralTokenKind::WsTicket)
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::Unauthorized,
                "invalid, expired, or already-used WebSocket ticket",
            )
        })?;

    if payload.workspace_id != workspace_id {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "WebSocket ticket is not valid for this workspace",
        ));
    }

    let meta: WsTicketMetadata = serde_json::from_value(payload.metadata).map_err(|_| {
        AppError::new(
            ErrorCode::Forbidden,
            "invalid WebSocket ticket scope metadata",
        )
    })?;
    if meta.scope != expected_scope {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "WebSocket ticket scope does not permit this endpoint",
        ));
    }

    let auth_user = AuthUser {
        user_id: payload.user_id,
        is_superadmin: meta.is_superadmin,
        session_id: (payload.session_id != Uuid::nil()).then_some(payload.session_id),
    };
    Ok((auth_user, meta.step_up_verified))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    const SECRET: &str = "jwt-unit-test-secret-with-32-plus-bytes";

    #[test]
    fn rejects_tampered_wrong_issuer_and_none_case_variants() {
        let uid = UserId::new_v4();
        let token = sign_access_token(SECRET, uid, true, None).unwrap();

        let mut parts: Vec<String> = token.split('.').map(str::to_owned).collect();
        let mut claims: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(&parts[1]).unwrap()).unwrap();
        claims["sub"] = serde_json::json!(UserId::new_v4());
        parts[1] = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
        assert!(verify_access_token(SECRET, &parts.join(".")).is_err());

        let wrong_iss = sign_jwt(
            SECRET,
            &JwtClaims {
                iss: "evil-issuer".to_owned(),
                sub: uid,
                iat: Utc::now().timestamp(),
                nbf: Utc::now().timestamp(),
                exp: Utc::now().timestamp() + 60,
                jti: Uuid::new_v4(),
                purpose: TokenPurpose::Access,
                superadmin: false,
                sid: None,
                remember: None,
            },
        )
        .unwrap();
        assert!(verify_access_token(SECRET, &wrong_iss).is_err());
        assert!(verify_access_token("other-secret-at-least-32-bytes-long", &token).is_err());
    }
}
