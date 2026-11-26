//! Asymmetric `EdDSA` (`Ed25519`) JWT signing/verification and `30s` WS ticket helpers.

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use common::{ErrorCode, UserId, WorkspaceId};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::jwt_keys::JwtKeys;
use crate::auth::rbac::{AuthUser, generate_opaque_token};
use crate::config::JwtAndTotpConfig;
use crate::error::AppError;
use crate::{AppState, EphemeralTokenKind, EphemeralTokenPayload};

pub const JWT_AUDIENCE: &str = "k8sagents-api";
#[cfg(any(test, feature = "test-support"))]
pub const JWT_ISSUER: &str = "k8sagents-control-plane";
#[cfg(any(test, feature = "test-support"))]
pub const ACCESS_TOKEN_TTL_SECS: i64 = 15 * 60;
pub const MFA_CHALLENGE_TTL_SECS: i64 = 5 * 60;
pub const MFA_ENROLL_TTL_SECS: i64 = 10 * 60;
pub const WS_TICKET_TTL_SECS: u64 = 30;
pub const STEP_UP_TTL_SECS: u64 = 30;
const MAX_JWT_LEN: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenPurpose {
    Access,
    MfaChallenge,
    MfaEnroll,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwtClaims {
    pub iss: String,
    pub aud: String,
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
    kid: Option<String>,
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
    #[serde(default)]
    target_id: Option<String>,
}

fn sign_jwt(keys: &JwtKeys, claims: &JwtClaims) -> Result<String, AppError> {
    let header_json = serde_json::to_vec(&JwtHeader {
        alg: "EdDSA".to_owned(),
        kid: Some(keys.signing_kid().to_owned()),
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
    let sig_b64 = keys.sign_ed25519(signing_input.as_bytes());
    Ok(format!("{signing_input}.{sig_b64}"))
}

fn verify_jwt_at(
    keys: &JwtKeys,
    expected_issuer: &str,
    token: &str,
    allowed_purposes: &[TokenPurpose],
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

    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|_| AppError::new(ErrorCode::Unauthorized, "invalid JWT header"))?;
    let header: JwtHeader = serde_json::from_slice(&header_bytes)
        .map_err(|_| AppError::new(ErrorCode::Unauthorized, "invalid JWT header"))?;

    if header.alg != "EdDSA" || header.crit.is_some() {
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "unsupported JWT algorithm",
        ));
    }
    let kid = header
        .kid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::new(ErrorCode::Unauthorized, "JWT missing kid header"))?;

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| AppError::new(ErrorCode::Unauthorized, "invalid JWT signature"))?;
    let signing_input = format!("{header_b64}.{claims_b64}");
    keys.verify_ed25519(kid, signing_input.as_bytes(), &sig_bytes)?;

    let claims_bytes = URL_SAFE_NO_PAD
        .decode(claims_b64)
        .map_err(|_| AppError::new(ErrorCode::Unauthorized, "invalid JWT payload"))?;
    let claims: JwtClaims = serde_json::from_slice(&claims_bytes)
        .map_err(|_| AppError::new(ErrorCode::Unauthorized, "invalid JWT claims"))?;

    if claims.iss != expected_issuer
        || claims.aud != JWT_AUDIENCE
        || !allowed_purposes.contains(&claims.purpose)
    {
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "token purpose, issuer, or audience mismatch",
        ));
    }
    if claims.exp <= now_unix {
        return Err(AppError::new(ErrorCode::TokenExpired, "token expired"));
    }
    if claims.nbf > now_unix || claims.iat > now_unix + 60 {
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "token not yet valid",
        ));
    }
    Ok(claims)
}

#[tracing::instrument(skip(keys, jwt_cfg), fields(user_id = %user_id, is_superadmin, ?session_id))]
pub fn sign_access_token_with_config(
    keys: &JwtKeys,
    jwt_cfg: &JwtAndTotpConfig,
    user_id: UserId,
    is_superadmin: bool,
    session_id: Option<Uuid>,
) -> Result<String, AppError> {
    let now = Utc::now().timestamp();
    sign_jwt(
        keys,
        &JwtClaims {
            iss: jwt_cfg.jwt_issuer.clone(),
            aud: JWT_AUDIENCE.to_owned(),
            sub: user_id,
            iat: now,
            nbf: now,
            exp: now + jwt_cfg.access_ttl_secs,
            jti: Uuid::new_v4(),
            purpose: TokenPurpose::Access,
            superadmin: is_superadmin,
            sid: session_id,
            remember: None,
        },
    )
}

#[cfg(any(test, feature = "test-support"))]
#[tracing::instrument(skip(keys), fields(user_id = %user_id, is_superadmin, ?session_id))]
pub fn sign_access_token(
    keys: &JwtKeys,
    user_id: UserId,
    is_superadmin: bool,
    session_id: Option<Uuid>,
) -> Result<String, AppError> {
    let now = Utc::now().timestamp();
    sign_jwt(
        keys,
        &JwtClaims {
            iss: JWT_ISSUER.to_owned(),
            aud: JWT_AUDIENCE.to_owned(),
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

#[tracing::instrument(skip(keys, issuer), fields(user_id = %user_id, remember_session))]
pub fn sign_mfa_challenge_token_with_issuer(
    keys: &JwtKeys,
    issuer: &str,
    user_id: UserId,
    remember_session: bool,
) -> Result<String, AppError> {
    let now = Utc::now().timestamp();
    sign_jwt(
        keys,
        &JwtClaims {
            iss: issuer.to_owned(),
            aud: JWT_AUDIENCE.to_owned(),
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

#[tracing::instrument(skip(keys, issuer), fields(user_id = %user_id))]
pub fn sign_mfa_enroll_token_with_issuer(
    keys: &JwtKeys,
    issuer: &str,
    user_id: UserId,
) -> Result<String, AppError> {
    let now = Utc::now().timestamp();
    sign_jwt(
        keys,
        &JwtClaims {
            iss: issuer.to_owned(),
            aud: JWT_AUDIENCE.to_owned(),
            sub: user_id,
            iat: now,
            nbf: now,
            exp: now + MFA_ENROLL_TTL_SECS,
            jti: Uuid::new_v4(),
            purpose: TokenPurpose::MfaEnroll,
            superadmin: false,
            sid: None,
            remember: None,
        },
    )
}

#[cfg(any(test, feature = "test-support"))]
#[tracing::instrument(skip(keys), fields(user_id = %user_id, remember_session))]
pub fn sign_mfa_challenge_token(
    keys: &JwtKeys,
    user_id: UserId,
    remember_session: bool,
) -> Result<String, AppError> {
    sign_mfa_challenge_token_with_issuer(keys, JWT_ISSUER, user_id, remember_session)
}

#[tracing::instrument(skip(keys, expected_issuer, token))]
pub fn verify_access_token_with_issuer(
    keys: &JwtKeys,
    expected_issuer: &str,
    token: &str,
) -> Result<JwtClaims, AppError> {
    verify_jwt_at(
        keys,
        expected_issuer,
        token,
        &[TokenPurpose::Access],
        Utc::now().timestamp(),
    )
}

#[tracing::instrument(skip(keys, expected_issuer, token))]
pub fn verify_access_or_enroll_token_with_issuer(
    keys: &JwtKeys,
    expected_issuer: &str,
    token: &str,
) -> Result<JwtClaims, AppError> {
    verify_jwt_at(
        keys,
        expected_issuer,
        token,
        &[TokenPurpose::Access, TokenPurpose::MfaEnroll],
        Utc::now().timestamp(),
    )
}

#[cfg(any(test, feature = "test-support"))]
#[tracing::instrument(skip(keys, token))]
pub fn verify_access_token(keys: &JwtKeys, token: &str) -> Result<JwtClaims, AppError> {
    verify_jwt_at(
        keys,
        JWT_ISSUER,
        token,
        &[TokenPurpose::Access],
        Utc::now().timestamp(),
    )
}

#[cfg(any(test, feature = "test-support"))]
#[tracing::instrument(skip(keys, token))]
pub fn verify_access_token_at(
    keys: &JwtKeys,
    token: &str,
    now_unix: i64,
) -> Result<JwtClaims, AppError> {
    verify_jwt_at(keys, JWT_ISSUER, token, &[TokenPurpose::Access], now_unix)
}

#[tracing::instrument(skip(keys, expected_issuer, token))]
pub fn verify_mfa_challenge_token_with_issuer(
    keys: &JwtKeys,
    expected_issuer: &str,
    token: &str,
) -> Result<JwtClaims, AppError> {
    verify_jwt_at(
        keys,
        expected_issuer,
        token,
        &[TokenPurpose::MfaChallenge],
        Utc::now().timestamp(),
    )
}

#[cfg(any(test, feature = "test-support"))]
#[tracing::instrument(skip(keys, token))]
pub fn verify_mfa_challenge_token(keys: &JwtKeys, token: &str) -> Result<JwtClaims, AppError> {
    verify_mfa_challenge_token_with_issuer(keys, JWT_ISSUER, token)
}

/// Issues a single-use `30s` WebSocket ticket bound to `(user_id, workspace_id, scope, step_up, target_id)`.
#[allow(clippy::too_many_arguments)]
#[tracing::instrument(skip(state, target_id), fields(user_id = %user_id, workspace_id = %workspace_id, ?scope, step_up_verified))]
pub async fn issue_ws_ticket(
    state: &AppState,
    user_id: UserId,
    is_superadmin: bool,
    workspace_id: WorkspaceId,
    session_id: Option<Uuid>,
    scope: WsScope,
    step_up_verified: bool,
    target_id: Option<&str>,
) -> Result<String, AppError> {
    let normalized_target = target_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    if matches!(scope, WsScope::Exec | WsScope::Pty) && normalized_target.is_none() {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "target_id is required when issuing exec or pty WebSocket ticket",
        ));
    }

    let ticket = generate_opaque_token("wst_");
    let metadata = serde_json::to_value(WsTicketMetadata {
        scope,
        step_up_verified,
        is_superadmin,
        target_id: normalized_target,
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
        .insert_async(&ticket, payload, Duration::from_secs(WS_TICKET_TTL_SECS))
        .await?;
    Ok(ticket)
}

/// Atomically consumes a `30s` WebSocket ticket and enforces exact `expected_scope` + `workspace_id`.
#[tracing::instrument(skip(state, ticket), fields(?expected_scope, workspace_id = %workspace_id))]
pub async fn consume_ws_ticket(
    state: &AppState,
    ticket: &str,
    expected_scope: WsScope,
    workspace_id: WorkspaceId,
) -> Result<(AuthUser, bool, Option<String>), AppError> {
    let payload = state
        .ephemeral_tokens
        .consume_async(ticket, EphemeralTokenKind::WsTicket)
        .await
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
    Ok((auth_user, meta.step_up_verified, meta.target_id))
}
