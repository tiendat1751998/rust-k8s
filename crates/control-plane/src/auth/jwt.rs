//! Asymmetric `EdDSA` (`Ed25519`) JWT signing/verification, multi-`kid` key ring, and `30s` WS ticket helpers.

use core::fmt;
use std::collections::BTreeMap;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use common::{ErrorCode, UserId, WorkspaceId, WorkspaceRole};
use ed25519_dalek::pkcs8::{DecodePrivateKey, DecodePublicKey};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::auth::rbac::{AuthUser, generate_opaque_token};
use crate::config::{AppConfig, JwtAndTotpConfig};
use crate::error::AppError;
use crate::{AppState, EphemeralTokenKind, EphemeralTokenPayload};

const HKDF_JWT_INFO: &[u8] = b"k8sagents-jwt-ed25519-v1";
const MIN_JWT_SECRET_BYTES: usize = 32;

pub const JWT_AUDIENCE: &str = "k8sagents-api";
#[cfg(any(test, feature = "test-support"))]
pub const JWT_ISSUER: &str = "k8sagents-control-plane";
#[cfg(any(test, feature = "test-support"))]
pub const ACCESS_TOKEN_TTL_SECS: i64 = 15 * 60;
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
    #[serde(default)]
    solo_admin_authorized: bool,
    is_superadmin: bool,
    #[serde(default)]
    target_id: Option<String>,
    #[serde(default)]
    api_key_max_role: Option<WorkspaceRole>,
}

/// Decoded single-use WebSocket ticket claims including Solo DevOps admin authorization flag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsumedWsTicket {
    pub auth_user: AuthUser,
    pub step_up_verified: bool,
    pub solo_admin_authorized: bool,
    pub target_id: Option<String>,
    pub api_key_max_role: Option<WorkspaceRole>,
}

/// Parameters for issuing a single-use scoped WebSocket ticket with API-key role ceiling preservation.
pub struct WsTicketIssueParams<'a> {
    pub user_id: UserId,
    pub is_superadmin: bool,
    pub workspace_id: WorkspaceId,
    pub session_id: Option<Uuid>,
    pub scope: WsScope,
    pub step_up_verified: bool,
    pub solo_admin_authorized: bool,
    pub target_id: Option<&'a str>,
    pub api_key_max_role: Option<WorkspaceRole>,
    pub ttl_secs: u64,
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

#[tracing::instrument(skip(keys, issuer), fields(user_id = %user_id, remember_session, ttl_secs))]
pub fn sign_mfa_challenge_token_with_ttl(
    keys: &JwtKeys,
    issuer: &str,
    user_id: UserId,
    remember_session: bool,
    ttl_secs: i64,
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
            exp: now + ttl_secs.max(1),
            jti: Uuid::new_v4(),
            purpose: TokenPurpose::MfaChallenge,
            superadmin: false,
            sid: None,
            remember: Some(remember_session),
        },
    )
}

#[tracing::instrument(skip(keys, issuer), fields(user_id = %user_id, ttl_secs))]
pub fn sign_mfa_enroll_token_with_ttl(
    keys: &JwtKeys,
    issuer: &str,
    user_id: UserId,
    ttl_secs: i64,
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
            exp: now + ttl_secs.max(1),
            jti: Uuid::new_v4(),
            purpose: TokenPurpose::MfaEnroll,
            superadmin: false,
            sid: None,
            remember: None,
        },
    )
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

/// Issues a single-use WebSocket ticket bound to `(user_id, workspace_id, scope, step_up, target_id)`.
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
    issue_ws_ticket_with_ttl(
        state,
        user_id,
        is_superadmin,
        workspace_id,
        session_id,
        scope,
        step_up_verified,
        target_id,
        state.config.auth.ws_ticket_ttl_secs,
    )
    .await
}

/// Issues a single-use WebSocket ticket with explicit workspace-resolved `ttl_secs`.
#[allow(clippy::too_many_arguments)]
#[tracing::instrument(skip(state, target_id), fields(user_id = %user_id, workspace_id = %workspace_id, ?scope, step_up_verified, ttl_secs))]
pub async fn issue_ws_ticket_with_ttl(
    state: &AppState,
    user_id: UserId,
    is_superadmin: bool,
    workspace_id: WorkspaceId,
    session_id: Option<Uuid>,
    scope: WsScope,
    step_up_verified: bool,
    target_id: Option<&str>,
    ttl_secs: u64,
) -> Result<String, AppError> {
    issue_ws_ticket_with_governance(
        state,
        user_id,
        is_superadmin,
        workspace_id,
        session_id,
        scope,
        step_up_verified,
        false,
        target_id,
        ttl_secs,
    )
    .await
}

/// Issues a single-use WebSocket ticket carrying explicit `step_up_verified` and `solo_admin_authorized` flags.
#[allow(clippy::too_many_arguments)]
#[tracing::instrument(skip(state, target_id), fields(user_id = %user_id, workspace_id = %workspace_id, ?scope, step_up_verified, solo_admin_authorized, ttl_secs))]
pub async fn issue_ws_ticket_with_governance(
    state: &AppState,
    user_id: UserId,
    is_superadmin: bool,
    workspace_id: WorkspaceId,
    session_id: Option<Uuid>,
    scope: WsScope,
    step_up_verified: bool,
    solo_admin_authorized: bool,
    target_id: Option<&str>,
    ttl_secs: u64,
) -> Result<String, AppError> {
    issue_ws_ticket_with_params(
        state,
        WsTicketIssueParams {
            user_id,
            is_superadmin,
            workspace_id,
            session_id,
            scope,
            step_up_verified,
            solo_admin_authorized,
            target_id,
            api_key_max_role: None,
            ttl_secs,
        },
    )
    .await
}

/// Issues a single-use WebSocket ticket preserving `api_key_max_role` ceiling across WS upgrade.
#[tracing::instrument(skip(state, params), fields(user_id = %params.user_id, workspace_id = %params.workspace_id, scope = ?params.scope, step_up_verified = params.step_up_verified, ttl_secs = params.ttl_secs))]
pub async fn issue_ws_ticket_with_params(
    state: &AppState,
    params: WsTicketIssueParams<'_>,
) -> Result<String, AppError> {
    let normalized_target = params
        .target_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    if matches!(params.scope, WsScope::Exec | WsScope::Pty) && normalized_target.is_none() {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "target_id is required when issuing exec or pty WebSocket ticket",
        ));
    }

    let ticket = generate_opaque_token("wst_");
    let metadata = serde_json::to_value(WsTicketMetadata {
        scope: params.scope,
        step_up_verified: params.step_up_verified,
        solo_admin_authorized: params.solo_admin_authorized,
        is_superadmin: params.is_superadmin,
        target_id: normalized_target,
        api_key_max_role: params.api_key_max_role,
    })
    .map_err(|err| {
        tracing::error!(error = %err, "failed to serialize ws-ticket metadata");
        AppError::new(ErrorCode::InternalError, "failed to issue WebSocket ticket")
    })?;

    let payload = EphemeralTokenPayload::ws_ticket(
        params.user_id,
        params.workspace_id,
        params.session_id.unwrap_or_else(Uuid::nil),
        metadata,
    );
    state
        .ephemeral_tokens
        .insert_async(
            &ticket,
            payload,
            Duration::from_secs(params.ttl_secs.max(1)),
        )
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
    let consumed = consume_ws_ticket_detailed(state, ticket, expected_scope, workspace_id).await?;
    Ok((
        consumed.auth_user,
        consumed.step_up_verified,
        consumed.target_id,
    ))
}

/// Atomically consumes a `30s` WebSocket ticket and returns full governance/step-up metadata.
#[tracing::instrument(skip(state, ticket), fields(?expected_scope, workspace_id = %workspace_id))]
pub async fn consume_ws_ticket_detailed(
    state: &AppState,
    ticket: &str,
    expected_scope: WsScope,
    workspace_id: WorkspaceId,
) -> Result<ConsumedWsTicket, AppError> {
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

    let ticket_sid = (payload.session_id != Uuid::nil()).then_some(payload.session_id);
    let auth_user = AuthUser {
        user_id: payload.user_id,
        is_superadmin: meta.is_superadmin,
        session_id: ticket_sid,
        token_session_id: ticket_sid,
    };
    Ok(ConsumedWsTicket {
        auth_user,
        step_up_verified: meta.step_up_verified,
        solo_admin_authorized: meta.solo_admin_authorized,
        target_id: meta.target_id,
        api_key_max_role: meta.api_key_max_role,
    })
}

/// Active Ed25519 signing key (`signing_kid`) and multi-key `kid -> VerifyingKey` ring.
#[derive(Clone)]
pub struct JwtKeys {
    signing_kid: String,
    signing_key: SigningKey,
    verifying_keys: BTreeMap<String, VerifyingKey>,
}

impl fmt::Debug for JwtKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kids: Vec<&str> = self.verifying_keys.keys().map(String::as_str).collect();
        f.debug_struct("JwtKeys")
            .field("signing_kid", &self.signing_kid)
            .field("verifying_kids", &kids)
            .finish()
    }
}

/// Computes canonical 16-char hex `kid = hex(sha256(vk)[..8])` from an Ed25519 verifying key.
pub fn compute_ed25519_kid(vk: &VerifyingKey) -> String {
    let digest = Sha256::digest(vk.as_bytes());
    hex::encode(&digest[..8])
}

impl JwtKeys {
    /// Builds the `EdDSA` key ring from validated [`AppConfig`].
    pub fn from_config(cfg: &AppConfig) -> anyhow::Result<Self> {
        let signing_key = if let Some(ref pem) = cfg.jwt_keys.signing_key_pem {
            SigningKey::from_pkcs8_pem(pem.expose_secret())
                .map_err(|err| anyhow::anyhow!("invalid JWT_SIGNING_KEY_PEM: {err}"))?
        } else {
            let secret = cfg
                .jwt_secret()
                .ok_or_else(|| anyhow::anyhow!("JWT_SIGNING_KEY_PEM or JWT_SECRET is required"))?;
            derive_ed25519_from_secret(secret)
                .map_err(|err| anyhow::anyhow!("JWT_SECRET derivation failed: {}", err.message()))?
        };

        let vk = signing_key.verifying_key();
        let signing_kid = cfg
            .jwt_keys
            .signing_kid
            .clone()
            .unwrap_or_else(|| compute_ed25519_kid(&vk));

        let mut verifying_keys = BTreeMap::new();
        verifying_keys.insert(signing_kid.clone(), vk);
        for (kid, pem) in &cfg.jwt_keys.verifying_keys_pem {
            let parsed_vk = VerifyingKey::from_public_key_pem(pem)
                .map_err(|err| anyhow::anyhow!("invalid SPKI PEM for kid '{kid}': {err}"))?;
            if let Some(existing) = verifying_keys.get(kid)
                && existing.as_bytes() != parsed_vk.as_bytes()
            {
                anyhow::bail!(
                    "JWT_VERIFYING_KEYS_JSON key for active kid '{kid}' mismatches signing key"
                );
            }
            verifying_keys.insert(kid.clone(), parsed_vk);
        }

        Ok(Self {
            signing_kid,
            signing_key,
            verifying_keys,
        })
    }

    /// Deterministically derives an Ed25519 key ring from a `>= 32`-byte secret via HKDF-SHA256.
    pub fn from_secret(secret: &str) -> Result<Self, AppError> {
        let signing_key = derive_ed25519_from_secret(secret)?;
        let vk = signing_key.verifying_key();
        let signing_kid = compute_ed25519_kid(&vk);
        let mut verifying_keys = BTreeMap::new();
        verifying_keys.insert(signing_kid.clone(), vk);
        Ok(Self {
            signing_kid,
            signing_key,
            verifying_keys,
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn from_pem_and_verifying(
        signing_pem: &str,
        signing_kid: Option<&str>,
        extra_verifying: &[(&str, &str)],
    ) -> anyhow::Result<Self> {
        let signing_key = SigningKey::from_pkcs8_pem(signing_pem)?;
        let vk = signing_key.verifying_key();
        let kid = signing_kid
            .map(str::to_owned)
            .unwrap_or_else(|| compute_ed25519_kid(&vk));
        let mut verifying_keys = BTreeMap::new();
        verifying_keys.insert(kid.clone(), vk);
        for &(extra_kid, pem) in extra_verifying {
            let extra_vk = VerifyingKey::from_public_key_pem(pem)?;
            verifying_keys.insert(extra_kid.to_owned(), extra_vk);
        }
        Ok(Self {
            signing_kid: kid,
            signing_key,
            verifying_keys,
        })
    }

    pub fn signing_kid(&self) -> &str {
        &self.signing_kid
    }

    pub fn verifying_keys_count(&self) -> usize {
        self.verifying_keys.len()
    }

    pub(crate) fn sign_ed25519(&self, signing_input: &[u8]) -> String {
        let sig = self.signing_key.sign(signing_input);
        URL_SAFE_NO_PAD.encode(sig.to_bytes())
    }

    pub(crate) fn verify_ed25519(
        &self,
        kid: &str,
        signing_input: &[u8],
        sig_bytes: &[u8],
    ) -> Result<(), AppError> {
        let Some(vk) = self.verifying_keys.get(kid) else {
            return Err(AppError::new(
                ErrorCode::Unauthorized,
                "unknown JWT signing key id",
            ));
        };
        let sig = Signature::from_slice(sig_bytes)
            .map_err(|_| AppError::new(ErrorCode::Unauthorized, "invalid JWT signature format"))?;
        vk.verify(signing_input, &sig)
            .map_err(|_| AppError::new(ErrorCode::Unauthorized, "invalid token signature"))
    }
}

fn derive_ed25519_from_secret(secret: &str) -> Result<SigningKey, AppError> {
    if secret.trim().len() < MIN_JWT_SECRET_BYTES {
        return Err(AppError::new(
            ErrorCode::InternalError,
            "JWT secret too short for Ed25519 derivation",
        ));
    }
    let hkdf = Hkdf::<Sha256>::new(None, secret.as_bytes());
    let mut seed = Zeroizing::new([0u8; 32]);
    hkdf.expand(HKDF_JWT_INFO, &mut *seed)
        .map_err(|_| AppError::new(ErrorCode::InternalError, "HKDF JWT key expansion failed"))?;
    Ok(SigningKey::from_bytes(&seed))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use chrono::Utc;
    use common::UserId;
    use ed25519_dalek::pkcs8::{EncodePrivateKey, EncodePublicKey};
    use uuid::Uuid;

    use super::*;

    #[test]
    fn eddsa_jwt_rotation_kid_crit_aud_and_hkdf_determinism() {
        let sk1 = SigningKey::from_bytes(&[0x11u8; 32]);
        let sk2 = SigningKey::from_bytes(&[0x22u8; 32]);
        let pem1 = sk1.to_pkcs8_pem(Default::default()).unwrap();
        let pem2 = sk2.to_pkcs8_pem(Default::default()).unwrap();
        let spki1 = sk1
            .verifying_key()
            .to_public_key_pem(Default::default())
            .unwrap();

        let keys_old = JwtKeys::from_pem_and_verifying(pem1.as_str(), Some("k1"), &[]).unwrap();
        let keys_rotated =
            JwtKeys::from_pem_and_verifying(pem2.as_str(), Some("k2"), &[("k1", spki1.as_str())])
                .unwrap();
        assert_eq!(keys_rotated.verifying_keys_count(), 2);

        let uid = UserId::new_v4();
        let sid = Some(Uuid::new_v4());
        let tok_old = sign_access_token(&keys_old, uid, false, sid).unwrap();

        let header_json: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(tok_old.split('.').next().unwrap())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(header_json["alg"], "EdDSA");
        assert_eq!(header_json["kid"], "k1");

        let claims = verify_access_token(&keys_rotated, &tok_old).unwrap();
        assert_eq!((claims.sub, claims.sid), (uid, sid));
        assert_eq!(claims.aud, JWT_AUDIENCE);

        let tok_new = sign_access_token(&keys_rotated, uid, false, sid).unwrap();
        assert!(verify_access_token(&keys_old, &tok_new).is_err());

        let now = Utc::now().timestamp();
        let crit_hdr = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&serde_json::json!({
                "alg": "EdDSA",
                "kid": "k2",
                "crit": ["exp"]
            }))
            .unwrap(),
        );
        let valid_claims = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&serde_json::json!({
                "iss": JWT_ISSUER,
                "aud": JWT_AUDIENCE,
                "sub": uid,
                "iat": now,
                "nbf": now,
                "exp": now + 300,
                "jti": Uuid::new_v4(),
                "purpose": TokenPurpose::Access,
                "superadmin": false,
                "sid": sid
            }))
            .unwrap(),
        );
        let crit_input = format!("{crit_hdr}.{valid_claims}");
        let crit_sig = keys_rotated.sign_ed25519(crit_input.as_bytes());
        assert!(verify_access_token(&keys_rotated, &format!("{crit_input}.{crit_sig}")).is_err());

        let bad_aud_claims = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&serde_json::json!({
                "iss": JWT_ISSUER,
                "aud": "wrong-audience",
                "sub": uid,
                "iat": now,
                "nbf": now,
                "exp": now + 300,
                "jti": Uuid::new_v4(),
                "purpose": TokenPurpose::Access,
                "superadmin": false,
                "sid": sid
            }))
            .unwrap(),
        );
        let ok_hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","kid":"k2"}"#);
        let aud_input = format!("{ok_hdr}.{bad_aud_claims}");
        let aud_sig = keys_rotated.sign_ed25519(aud_input.as_bytes());
        assert!(verify_access_token(&keys_rotated, &format!("{aud_input}.{aud_sig}")).is_err());

        let d1 = JwtKeys::from_secret("secret-at-least-32-bytes-long-abc").unwrap();
        let d2 = JwtKeys::from_secret("secret-at-least-32-bytes-long-abc").unwrap();
        assert_eq!(d1.signing_kid(), d2.signing_kid());
        assert_eq!(d1.signing_kid().len(), 16);
    }
}
