//! OIDC SSO handlers (`/api/v1/auth/oidc/{providers,{provider}/start,{provider}/callback}`).

use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, header};
use axum::response::{IntoResponse, Redirect, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{Duration as ChronoDuration, Utc};
use common::{ErrorCode, UserId};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::Row;
use uuid::Uuid;

use crate::AppState;
use crate::auth::jwt::sign_access_token_with_config;
use crate::auth::oidc_http::{
    fetch_discovery, fetch_oidc_json, post_token_exchange, validate_oidc_url,
};
use crate::auth::oidc_jwks::{JwkSet, VerifiedOidcClaims, verify_oidc_id_token};
use crate::auth::password::hash_password;
use crate::auth::profile::{ClientIp, load_user_profile, resolve_user_workspace};
use crate::auth::rbac::{generate_opaque_token, sha256_hex};
use crate::auth::refresh::build_refresh_cookie;
use crate::config::OidcProviderConfig;
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;
use crate::{EphemeralTokenKind, EphemeralTokenPayload};

const OIDC_STATE_TTL: Duration = Duration::from_secs(600);

#[derive(Serialize)]
struct PublicOidcProvider {
    slug: String,
    display_name: String,
    issuer_url: String,
    scopes: Vec<String>,
}

#[derive(Deserialize)]
pub struct OidcCallbackQuery {
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub error_description: Option<String>,
}

/// `GET /api/v1/auth/oidc/providers` — Lists configured OIDC Relying Party providers without secrets.
pub async fn list_providers(
    State(state): State<AppState>,
    req_id: RequestId,
) -> Result<impl IntoResponse, AppError> {
    let list: Vec<PublicOidcProvider> = state
        .config
        .oidc_providers
        .iter()
        .map(|p| PublicOidcProvider {
            slug: p.slug.clone(),
            display_name: p.display_name.clone(),
            issuer_url: p.issuer_url.clone(),
            scopes: p.scopes.clone(),
        })
        .collect();
    Ok(ok_json(&req_id, list))
}

/// `GET /api/v1/auth/oidc/{provider}/start` — Starts PKCE S256 Authorization Code flow via 302 redirect.
#[tracing::instrument(skip(state, headers), fields(provider = %provider_slug))]
pub async fn oidc_start(
    State(state): State<AppState>,
    Path(provider_slug): Path<String>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let provider = find_provider(&state, &provider_slug)?;
    let discovery = fetch_discovery(provider).await?;
    let mut auth_url = validate_oidc_url(&discovery.authorization_endpoint, "authorization")?;

    let mut verifier_raw = [0u8; 32];
    OsRng.fill_bytes(&mut verifier_raw);
    let code_verifier = URL_SAFE_NO_PAD.encode(verifier_raw);
    let code_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));
    let state_token = generate_opaque_token("oidcs_");
    let nonce = generate_opaque_token("oidcn_");
    let redirect_uri = build_callback_url(&state, &headers, &provider.slug);
    let scope_str = provider.scopes.join(" ");

    state
        .ephemeral_tokens
        .insert_async(
            &state_token,
            EphemeralTokenPayload::oidc_state(&provider.slug, &code_verifier, &nonce),
            OIDC_STATE_TTL,
        )
        .await?;

    auth_url
        .query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &provider.client_id)
        .append_pair("redirect_uri", &redirect_uri)
        .append_pair("scope", &scope_str)
        .append_pair("state", &state_token)
        .append_pair("nonce", &nonce)
        .append_pair("code_challenge", &code_challenge)
        .append_pair("code_challenge_method", "S256");

    Ok(Redirect::to(auth_url.as_str()).into_response())
}

/// `GET /api/v1/auth/oidc/{provider}/callback` — Exchanges code, verifies JWKS ID token, creates session.
#[tracing::instrument(skip(state, headers, query), fields(provider = %provider_slug))]
pub async fn oidc_callback(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    Path(provider_slug): Path<String>,
    headers: HeaderMap,
    Query(query): Query<OidcCallbackQuery>,
) -> Result<Response, AppError> {
    let provider = find_provider(&state, &provider_slug)?;
    if let Some(err_code) = query
        .error
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        tracing::warn!(provider = %provider.slug, error = %err_code, "OIDC callback returned provider error");
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "OIDC provider rejected authorization",
        ));
    }
    let state_token = query
        .state
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::new(ErrorCode::Unauthorized, "missing OIDC state parameter"))?;
    let auth_code = query
        .code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::new(ErrorCode::InvalidInput, "missing OIDC authorization code"))?;

    let stored_state = state
        .ephemeral_tokens
        .consume_async(state_token, EphemeralTokenKind::OidcState)
        .await
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::Unauthorized,
                "invalid, expired, or replayed OIDC state",
            )
        })?;
    if stored_state
        .metadata
        .get("provider")
        .and_then(|v| v.as_str())
        != Some(provider.slug.as_str())
    {
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "OIDC state does not match provider",
        ));
    }
    let code_verifier = stored_state
        .metadata
        .get("code_verifier")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::new(ErrorCode::Unauthorized, "invalid OIDC state verifier"))?;
    let expected_nonce = stored_state
        .metadata
        .get("nonce")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::new(ErrorCode::Unauthorized, "invalid OIDC state nonce"))?;

    let discovery = fetch_discovery(provider).await?;
    let redirect_uri = build_callback_url(&state, &headers, &provider.slug);
    let tok_resp = post_token_exchange(
        &discovery.token_endpoint,
        auth_code,
        &redirect_uri,
        provider,
        code_verifier,
    )
    .await?;
    let id_token = tok_resp
        .id_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::Unauthorized,
                "OIDC token endpoint omitted id_token",
            )
        })?;

    let jwks: JwkSet = fetch_oidc_json(&discovery.jwks_uri, "JWKS").await?;
    let verified = verify_oidc_id_token(
        id_token,
        provider,
        expected_nonce,
        &jwks,
        Utc::now().timestamp(),
    )?;

    let (user_id, is_superadmin) =
        resolve_or_provision_identity(&state, provider, &verified).await?;
    let (workspace_id, active_role) = resolve_user_workspace(
        &state.pool,
        user_id,
        is_superadmin,
        provider.auto_provision_workspace_id,
    )
    .await?;

    let ttl_secs = state.config.jwt_and_totp.refresh_ttl_secs;
    let raw_refresh = generate_opaque_token("k8sr_");
    let token_hash = sha256_hex(&raw_refresh);
    let session_id = Uuid::new_v4();
    let expires_at = Utc::now() + ChronoDuration::seconds(ttl_secs);

    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    sqlx::query(
        "INSERT INTO auth_sessions \
         (id, user_id, workspace_id, token_kind, token_hash, expires_at) \
         VALUES ($1, $2, $3, 'refresh', $4, $5)",
    )
    .bind(session_id)
    .bind(user_id.as_uuid())
    .bind(workspace_id.as_uuid())
    .bind(&token_hash)
    .bind(expires_at)
    .execute(&mut *tx)
    .await?;

    record_audit_event(
        &mut tx,
        AuditEventInsert {
            workspace_id,
            actor_user_id: Some(user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "auth.oidc.login",
            target_type: "user",
            target_id: &user_id.to_string(),
            metadata: serde_json::json!({
                "provider": provider.slug,
                "issuer": verified.issuer,
                "subject": verified.subject,
            }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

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
        &req_id,
        serde_json::json!({
            "mfa_required": false,
            "access_token": access_token,
            "user": profile,
        }),
    )
    .into_response();
    resp.headers_mut().insert(header::SET_COOKIE, cookie);
    Ok(resp)
}

async fn resolve_or_provision_identity(
    state: &AppState,
    provider: &OidcProviderConfig,
    claims: &VerifiedOidcClaims,
) -> Result<(UserId, bool), AppError> {
    if let Some(row) = sqlx::query(
        "SELECT u.id, u.is_active, u.is_superadmin \
         FROM user_identities ui \
         JOIN users u ON u.id = ui.user_id \
         WHERE ui.issuer = $1 AND ui.subject = $2",
    )
    .bind(&claims.issuer)
    .bind(&claims.subject)
    .fetch_optional(&state.pool)
    .await?
    {
        let active: bool = row.try_get("is_active")?;
        if !active {
            return Err(AppError::new(
                ErrorCode::Unauthorized,
                "user account is inactive",
            ));
        }
        return Ok((
            UserId::from_uuid(row.try_get("id")?),
            row.try_get("is_superadmin")?,
        ));
    }

    let email = claims
        .email
        .as_deref()
        .filter(|_| claims.email_verified)
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::Forbidden,
                "OIDC identity is not linked and verified email is required",
            )
        })?;

    if let Some(user_row) =
        sqlx::query("SELECT id, is_active, is_superadmin FROM users WHERE lower(email) = $1")
            .bind(email)
            .fetch_optional(&state.pool)
            .await?
    {
        let active: bool = user_row.try_get("is_active")?;
        if !active {
            return Err(AppError::new(
                ErrorCode::Unauthorized,
                "user account is inactive",
            ));
        }
        let user_id = UserId::from_uuid(user_row.try_get("id")?);
        let is_superadmin: bool = user_row.try_get("is_superadmin")?;
        sqlx::query(
            "INSERT INTO user_identities (id, user_id, issuer, subject, email) \
             VALUES ($1, $2, $3, $4, $5) ON CONFLICT (issuer, subject) DO NOTHING",
        )
        .bind(Uuid::new_v4())
        .bind(user_id.as_uuid())
        .bind(&claims.issuer)
        .bind(&claims.subject)
        .bind(email)
        .execute(&state.pool)
        .await?;
        return Ok((user_id, is_superadmin));
    }

    let ws_id = provider.auto_provision_workspace_id.ok_or_else(|| {
        AppError::new(
            ErrorCode::Forbidden,
            "user account not found and OIDC auto-provisioning is disabled",
        )
    })?;
    let placeholder_pw = format!("OidcAuto_{}_Z9!", generate_opaque_token("k_"));
    let pw_hash = hash_password(&placeholder_pw).await?;

    let mut tx = state.pool.begin().await?;
    let ws_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM workspaces WHERE id = $1)")
            .bind(ws_id.as_uuid())
            .fetch_one(&mut *tx)
            .await?;
    if !ws_exists {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "OIDC auto_provision_workspace_id does not exist",
        ));
    }
    let user_id = UserId::new_v4();
    let display_name = claims.display_name.as_deref().unwrap_or(email);
    sqlx::query(
        "INSERT INTO users (id, email, display_name, password_hash, is_superadmin, is_active) \
         VALUES ($1, $2, $3, $4, false, true)",
    )
    .bind(user_id.as_uuid())
    .bind(email)
    .bind(display_name)
    .bind(&pw_hash)
    .execute(&mut *tx)
    .await?;
    sqlx::query("SELECT set_config('app.workspace_id', $1, true)")
        .bind(ws_id.to_string())
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO workspace_members (workspace_id, user_id, role) \
         VALUES ($1, $2, 'viewer') ON CONFLICT DO NOTHING",
    )
    .bind(ws_id.as_uuid())
    .bind(user_id.as_uuid())
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO user_identities (id, user_id, issuer, subject, email) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(Uuid::new_v4())
    .bind(user_id.as_uuid())
    .bind(&claims.issuer)
    .bind(&claims.subject)
    .bind(email)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok((user_id, false))
}

fn find_provider<'a>(state: &'a AppState, slug: &str) -> Result<&'a OidcProviderConfig, AppError> {
    state
        .config
        .oidc_providers
        .iter()
        .find(|p| p.slug == slug)
        .ok_or_else(|| AppError::new(ErrorCode::NotFound, "unknown OIDC provider"))
}

fn build_callback_url(state: &AppState, headers: &HeaderMap, slug: &str) -> String {
    if let Some(ref base) = state.config.public_control_plane_url {
        return format!("{base}/api/v1/auth/oidc/{slug}/callback");
    }
    if let Some(host) = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|h| !h.is_empty() && !h.contains('/') && !h.chars().any(char::is_whitespace))
    {
        let scheme = if state.config.security.cookie_secure {
            "https"
        } else {
            "http"
        };
        return format!("{scheme}://{host}/api/v1/auth/oidc/{slug}/callback");
    }
    format!(
        "http://{}/api/v1/auth/oidc/{slug}/callback",
        state.config.control_plane_addr
    )
}
