//! OIDC SSO handlers (`/api/v1/auth/oidc/{providers,{provider}/start,{provider}/callback}`).

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, header};
use axum::response::{IntoResponse, Redirect, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{Duration as ChronoDuration, Utc};
use common::ErrorCode;
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::AppState;
use crate::auth::AuthRuntime;
use crate::auth::jwt::{
    sign_access_token_with_config, sign_mfa_challenge_token_with_ttl,
    sign_mfa_enroll_token_with_ttl,
};
use crate::auth::oidc_http::{
    build_callback_url, build_oidc_state_cookie, clear_oidc_state_cookie,
    extract_oidc_state_cookie, fetch_discovery, fetch_oidc_json, post_token_exchange,
    validate_oidc_url,
};
use crate::auth::oidc_identity::resolve_or_provision_oidc_identity;
use crate::auth::oidc_jwks::{JwkSet, verify_oidc_id_token};
use crate::auth::profile::{ClientIp, load_user_profile};
use crate::auth::rbac::{generate_opaque_token, sha256_hex};
use crate::auth::refresh::build_refresh_cookie;
use crate::automation::load_effective_workspace_policy;
use crate::config::OidcProviderConfig;
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;
use crate::{EphemeralTokenKind, EphemeralTokenPayload};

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
#[tracing::instrument(skip(state, runtime, headers), fields(provider = %provider_slug))]
pub async fn oidc_start(
    State(state): State<AppState>,
    Extension(runtime): Extension<Arc<AuthRuntime>>,
    ClientIp(ip_addr): ClientIp,
    Path(provider_slug): Path<String>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let provider = find_provider(&state, &provider_slug)?;
    let ip_key = ip_addr.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    runtime.rate_limiter.check_login_ip(ip_key).await?;

    let redirect_uri = build_callback_url(&state, &headers, &provider.slug)?;
    let discovery = fetch_discovery(provider, state.config.auth.oidc_http_timeout).await?;
    let mut auth_url = validate_oidc_url(&discovery.authorization_endpoint, "authorization")?;

    let mut verifier_raw = [0u8; 32];
    OsRng.fill_bytes(&mut verifier_raw);
    let code_verifier = URL_SAFE_NO_PAD.encode(verifier_raw);
    let code_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));
    let state_token = generate_opaque_token("oidcs_");
    let nonce = generate_opaque_token("oidcn_");
    let scope_str = provider.scopes.join(" ");

    let state_ttl = Duration::from_secs(state.config.auth.oidc_state_ttl_secs);

    state
        .ephemeral_tokens
        .insert_async(
            &state_token,
            EphemeralTokenPayload::oidc_state(
                &provider.slug,
                &code_verifier,
                &nonce,
                &redirect_uri,
            ),
            state_ttl,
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

    let state_cookie = build_oidc_state_cookie(
        &state_token,
        state_ttl.as_secs(),
        state.config.security.cookie_secure,
    )?;
    let mut resp = Redirect::to(auth_url.as_str()).into_response();
    resp.headers_mut().insert(header::SET_COOKIE, state_cookie);
    Ok(resp)
}

/// `GET /api/v1/auth/oidc/{provider}/callback` — Exchanges code, verifies JWKS ID token, creates session.
#[tracing::instrument(skip(state, runtime, headers, query), fields(provider = %provider_slug))]
pub async fn oidc_callback(
    State(state): State<AppState>,
    Extension(runtime): Extension<Arc<AuthRuntime>>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    Path(provider_slug): Path<String>,
    headers: HeaderMap,
    Query(query): Query<OidcCallbackQuery>,
) -> Result<Response, AppError> {
    let provider = find_provider(&state, &provider_slug)?;
    let ip_key = ip_addr.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    runtime.rate_limiter.check_login_ip(ip_key).await?;

    let cookie_secure = state.config.security.cookie_secure;
    let mut resp =
        match oidc_callback_inner(&state, &req_id, ip_addr, provider, &headers, &query).await {
            Ok(r) => r,
            Err(err) => err.into_response(),
        };
    resp.headers_mut()
        .append(header::SET_COOKIE, clear_oidc_state_cookie(cookie_secure));
    Ok(resp)
}

async fn oidc_callback_inner(
    state: &AppState,
    req_id: &RequestId,
    ip_addr: Option<IpAddr>,
    provider: &OidcProviderConfig,
    headers: &HeaderMap,
    query: &OidcCallbackQuery,
) -> Result<Response, AppError> {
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
    let cookie_state = extract_oidc_state_cookie(headers)
        .ok_or_else(|| AppError::new(ErrorCode::Unauthorized, "missing OIDC state cookie"))?;
    if cookie_state.len() != state_token.len()
        || !bool::from(cookie_state.as_bytes().ct_eq(state_token.as_bytes()))
    {
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "OIDC state cookie mismatch",
        ));
    }

    let auth_code = query
        .code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::new(ErrorCode::InvalidInput, "missing OIDC authorization code"))?;

    let redirect_uri = build_callback_url(state, headers, &provider.slug)?;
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
    if stored_state
        .metadata
        .get("redirect_uri")
        .and_then(|v| v.as_str())
        != Some(redirect_uri.as_str())
    {
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "OIDC callback redirect_uri mismatch",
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

    let http_timeout = state.config.auth.oidc_http_timeout;
    let discovery = fetch_discovery(provider, http_timeout).await?;
    let tok_resp = post_token_exchange(
        &discovery.token_endpoint,
        auth_code,
        &redirect_uri,
        provider,
        code_verifier,
        http_timeout,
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

    let jwks: JwkSet = fetch_oidc_json(&discovery.jwks_uri, "JWKS", http_timeout).await?;
    let verified = verify_oidc_id_token(
        id_token,
        provider,
        expected_nonce,
        &jwks,
        Utc::now().timestamp(),
    )?;

    let resolved =
        resolve_or_provision_oidc_identity(state, req_id, ip_addr, provider, &verified).await?;

    if resolved.totp_enabled {
        let policy =
            load_effective_workspace_policy(&state.pool, &state.config, resolved.workspace_id)
                .await?;
        let challenge = sign_mfa_challenge_token_with_ttl(
            &state.jwt_keys,
            &state.config.jwt_and_totp.jwt_issuer,
            resolved.user_id,
            false,
            policy.mfa_challenge_ttl_secs,
        )?;
        return Err(
            AppError::new(ErrorCode::MfaRequired, "TOTP verification required")
                .with_details(serde_json::json!({ "mfa_challenge_token": challenge })),
        );
    }

    if resolved.require_mfa {
        let policy =
            load_effective_workspace_policy(&state.pool, &state.config, resolved.workspace_id)
                .await?;
        let mfa_token = sign_mfa_enroll_token_with_ttl(
            &state.jwt_keys,
            &state.config.jwt_and_totp.jwt_issuer,
            resolved.user_id,
            policy.mfa_enroll_ttl_secs,
        )?;
        return Ok(ok_json(
            req_id,
            serde_json::json!({
                "mfa_enrollment_required": true,
                "mfa_token": mfa_token,
            }),
        )
        .into_response());
    }

    let ttl_secs = state.config.jwt_and_totp.refresh_ttl_secs;
    let raw_refresh = generate_opaque_token("k8sr_");
    let token_hash = sha256_hex(&raw_refresh);
    let session_id = Uuid::new_v4();
    let expires_at = Utc::now() + ChronoDuration::seconds(ttl_secs);

    let mut tx = begin_workspace_tx(&state.pool, resolved.workspace_id).await?;
    sqlx::query(
        "INSERT INTO auth_sessions \
         (id, user_id, workspace_id, token_kind, token_hash, expires_at) \
         VALUES ($1, $2, $3, 'refresh', $4, $5)",
    )
    .bind(session_id)
    .bind(resolved.user_id.as_uuid())
    .bind(resolved.workspace_id.as_uuid())
    .bind(&token_hash)
    .bind(expires_at)
    .execute(&mut *tx)
    .await?;

    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: resolved.workspace_id,
            actor_user_id: Some(resolved.user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "auth.oidc.login",
            target_type: "user",
            target_id: &resolved.user_id.to_string(),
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
        resolved.user_id,
        resolved.is_superadmin,
        Some(session_id),
    )?;
    let profile = load_user_profile(
        &state.pool,
        resolved.user_id,
        resolved.workspace_id,
        resolved.active_role,
    )
    .await?;
    let cookie = build_refresh_cookie(&raw_refresh, ttl_secs, state.config.security.cookie_secure)?;

    let mut resp = ok_json(
        req_id,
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

fn find_provider<'a>(state: &'a AppState, slug: &str) -> Result<&'a OidcProviderConfig, AppError> {
    state
        .config
        .oidc_providers
        .iter()
        .find(|p| p.slug == slug)
        .ok_or_else(|| AppError::new(ErrorCode::NotFound, "unknown OIDC provider"))
}
