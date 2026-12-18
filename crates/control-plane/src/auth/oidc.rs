//! OIDC SSO handlers (`/api/v1/auth/oidc/{providers,{provider}/start,{provider}/callback}`).

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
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

const MAX_OIDC_REDIRECT_LEN: usize = 256;
const OIDC_AUTH_FAILED_REDIRECT: &str = "/login?oidc_error=auth_failed";

#[derive(Serialize)]
struct PublicOidcProvider {
    slug: String,
    display_name: String,
    issuer_url: String,
    scopes: Vec<String>,
}

#[derive(Deserialize)]
pub struct OidcStartQuery {
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub redirect: Option<String>,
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

/// `GET /api/v1/auth/oidc/{provider}/start` — Starts PKCE S256 Authorization Code flow via 303 redirect.
#[tracing::instrument(skip(state, runtime, headers, query), fields(provider = %provider_slug))]
pub async fn oidc_start(
    State(state): State<AppState>,
    Extension(runtime): Extension<Arc<AuthRuntime>>,
    ClientIp(ip_addr): ClientIp,
    Path(provider_slug): Path<String>,
    headers: HeaderMap,
    Query(query): Query<OidcStartQuery>,
) -> Result<Response, AppError> {
    let provider = find_provider(&state, &provider_slug)?;
    let ip_key = ip_addr.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    runtime.rate_limiter.check_login_ip(ip_key).await?;

    let browser_mode = parse_oidc_start_mode(query.mode.as_deref())?;
    let validated_redirect = validate_oidc_redirect(query.redirect.as_deref())?;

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
            EphemeralTokenPayload::oidc_state_with_mode(
                &provider.slug,
                &code_verifier,
                &nonce,
                &redirect_uri,
                browser_mode,
                &validated_redirect,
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
    let mut resp = redirect_see_other_no_store(auth_url.as_str())?;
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
    let html_accept = accepts_html(headers);

    // Pre-consume Login CSRF check runs BEFORE consume_async and BEFORE query.error
    // so missing/forged cookies never burn a valid pending OidcState row.
    let Some(state_token) = query
        .state
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return pre_consume_err(
            html_accept,
            AppError::new(ErrorCode::Unauthorized, "missing OIDC state parameter"),
        );
    };
    let Some(cookie_state) = extract_oidc_state_cookie(headers) else {
        return pre_consume_err(
            html_accept,
            AppError::new(ErrorCode::Unauthorized, "missing OIDC state cookie"),
        );
    };
    if cookie_state.len() != state_token.len()
        || !bool::from(cookie_state.as_bytes().ct_eq(state_token.as_bytes()))
    {
        return pre_consume_err(
            html_accept,
            AppError::new(ErrorCode::Unauthorized, "OIDC state cookie mismatch"),
        );
    }

    if let Some(err_code) = query
        .error
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let consumed = state
            .ephemeral_tokens
            .consume_async(state_token, EphemeralTokenKind::OidcState)
            .await;
        tracing::warn!(
            request_id = %req_id.as_str(),
            provider = %provider.slug,
            error = %err_code,
            state_found = consumed.is_some(),
            "OIDC callback returned provider error"
        );
        let browser_mode = consumed.as_ref().is_some_and(stored_state_browser_mode);
        if browser_mode || html_accept {
            return Ok(redirect_auth_failed());
        }
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "OIDC provider rejected authorization",
        ));
    }

    let Some(auth_code) = query
        .code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return pre_consume_err(
            html_accept,
            AppError::new(ErrorCode::InvalidInput, "missing OIDC authorization code"),
        );
    };
    let redirect_uri = match build_callback_url(state, headers, &provider.slug) {
        Ok(uri) => uri,
        Err(err) => return pre_consume_err(html_accept, err),
    };

    let Some(stored_state) = state
        .ephemeral_tokens
        .consume_async(state_token, EphemeralTokenKind::OidcState)
        .await
    else {
        return pre_consume_err(
            html_accept,
            AppError::new(
                ErrorCode::Unauthorized,
                "invalid, expired, or replayed OIDC state",
            ),
        );
    };

    let browser_mode = stored_state_browser_mode(&stored_state);
    match complete_oidc_callback(
        state,
        req_id,
        ip_addr,
        headers,
        provider,
        &stored_state,
        &redirect_uri,
        auth_code,
    )
    .await
    {
        Ok(resp) => Ok(resp),
        Err(err) if browser_mode => {
            log_oidc_browser_redirect_error(req_id, &provider.slug, &err);
            Ok(redirect_auth_failed())
        }
        Err(err) => Err(err),
    }
}

#[allow(clippy::too_many_arguments)]
async fn complete_oidc_callback(
    state: &AppState,
    req_id: &RequestId,
    ip_addr: Option<IpAddr>,
    headers: &HeaderMap,
    provider: &OidcProviderConfig,
    stored_state: &EphemeralTokenPayload,
    redirect_uri: &str,
    auth_code: &str,
) -> Result<Response, AppError> {
    let browser_mode = stored_state_browser_mode(stored_state);
    let safe_return_to = sanitize_oidc_return_to(
        stored_state
            .metadata
            .get("return_to")
            .and_then(|v| v.as_str()),
    );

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
        != Some(redirect_uri)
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
        redirect_uri,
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
        if browser_mode {
            let safe_tok = validate_jwt_fragment_token(&challenge)?;
            return redirect_see_other_no_store(&format!("/login#oidc_mfa={safe_tok}"));
        }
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
        if browser_mode {
            let safe_tok = validate_jwt_fragment_token(&mfa_token)?;
            return redirect_see_other_no_store(&format!("/login#oidc_enroll={safe_tok}"));
        }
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

    let (ua_hash, ua_hint) = crate::auth::sessions_device::normalize_user_agent(headers);

    let mut tx = begin_workspace_tx(&state.pool, resolved.workspace_id).await?;
    sqlx::query("SELECT id FROM users WHERE id = $1 FOR UPDATE")
        .bind(resolved.user_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?;

    sqlx::query(
        "INSERT INTO auth_sessions \
         (id, user_id, workspace_id, token_kind, token_hash, \
          user_agent_hash, user_agent_hint, created_ip, last_ip, last_used_at, expires_at) \
         VALUES ($1, $2, $3, 'refresh', $4, $5, $6, $7, $8, now(), $9)",
    )
    .bind(session_id)
    .bind(resolved.user_id.as_uuid())
    .bind(resolved.workspace_id.as_uuid())
    .bind(&token_hash)
    .bind(ua_hash.as_deref())
    .bind(ua_hint.as_deref())
    .bind(ip_addr)
    .bind(ip_addr)
    .bind(expires_at)
    .execute(&mut *tx)
    .await?;

    let evicted_ids = crate::auth::sessions_device::enforce_max_active_refresh_sessions_in_tx(
        &mut tx,
        resolved.user_id,
        state.config.auth.max_active_refresh_sessions,
    )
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

    if !evicted_ids.is_empty() {
        crate::auth::sessions_device::cancel_and_publish_revoked_sessions(
            state,
            resolved.user_id,
            &evicted_ids,
        )
        .await;
    }

    let cookie = build_refresh_cookie(&raw_refresh, ttl_secs, state.config.security.cookie_secure)?;
    if browser_mode {
        let mut resp = redirect_see_other_no_store(&safe_return_to)?;
        resp.headers_mut().insert(header::SET_COOKIE, cookie);
        return Ok(resp);
    }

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

fn parse_oidc_start_mode(raw: Option<&str>) -> Result<bool, AppError> {
    match raw {
        None | Some("json") => Ok(false),
        Some("browser") => Ok(true),
        Some(_) => Err(AppError::new(
            ErrorCode::InvalidInput,
            "invalid OIDC mode; expected 'json' or 'browser'",
        )),
    }
}

fn validate_oidc_redirect(raw: Option<&str>) -> Result<String, AppError> {
    let target = raw.unwrap_or("/");
    if target.len() > MAX_OIDC_REDIRECT_LEN {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "OIDC redirect path exceeds maximum length",
        ));
    }
    if !target.starts_with('/') || target.starts_with("//") {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "OIDC redirect must be a single-slash relative path",
        ));
    }
    if !target.is_ascii()
        || target.chars().any(|c| c == '\\' || c.is_ascii_control())
        || HeaderValue::from_str(target).is_err()
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "OIDC redirect contains disallowed characters",
        ));
    }
    let lower = target.to_ascii_lowercase();
    if lower == "/api"
        || lower.starts_with("/api/")
        || lower.starts_with("/api?")
        || lower.starts_with("/api#")
        || lower == "/ws"
        || lower.starts_with("/ws/")
        || lower.starts_with("/ws?")
        || lower.starts_with("/ws#")
        || lower == "/login"
        || lower.starts_with("/login?")
        || lower.starts_with("/login#")
        || lower.starts_with("/login/")
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "OIDC redirect target path is not allowed",
        ));
    }
    Ok(target.to_owned())
}

fn sanitize_oidc_return_to(raw: Option<&str>) -> String {
    match raw.and_then(|s| validate_oidc_redirect(Some(s)).ok()) {
        Some(valid) => valid,
        None => "/".to_owned(),
    }
}

fn stored_state_browser_mode(stored_state: &EphemeralTokenPayload) -> bool {
    stored_state
        .metadata
        .get("browser_mode")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
}

fn accepts_html(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|raw| {
            raw.split(',')
                .filter_map(|item| item.split(';').next())
                .any(|media| media.trim().eq_ignore_ascii_case("text/html"))
        })
}

fn validate_jwt_fragment_token(token: &str) -> Result<&str, AppError> {
    if token.is_empty()
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(AppError::new(
            ErrorCode::InternalError,
            "generated token contains unsafe URL fragment characters",
        ));
    }
    Ok(token)
}

fn redirect_see_other_no_store(location: &str) -> Result<Response, AppError> {
    let loc_val = HeaderValue::from_str(location)
        .map_err(|_| AppError::new(ErrorCode::InternalError, "invalid OIDC redirect location"))?;
    let mut resp = Response::new(axum::body::Body::empty());
    *resp.status_mut() = StatusCode::SEE_OTHER;
    resp.headers_mut().insert(header::LOCATION, loc_val);
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

fn redirect_auth_failed() -> Response {
    (
        StatusCode::SEE_OTHER,
        [
            (
                header::LOCATION,
                HeaderValue::from_static(OIDC_AUTH_FAILED_REDIRECT),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
    )
        .into_response()
}

fn pre_consume_err(html_accept: bool, err: AppError) -> Result<Response, AppError> {
    if html_accept {
        tracing::warn!(
            code = %err.code(),
            message = %err.message(),
            "OIDC pre-consume/state check failed for HTML request; redirecting to login error"
        );
        Ok(redirect_auth_failed())
    } else {
        Err(err)
    }
}

fn log_oidc_browser_redirect_error(req_id: &RequestId, provider_slug: &str, err: &AppError) {
    match err.code() {
        ErrorCode::InternalError | ErrorCode::UpstreamTimeout => {
            tracing::error!(
                request_id = %req_id.as_str(),
                provider = %provider_slug,
                code = %err.code(),
                message = %err.message(),
                "browser OIDC callback failed; redirecting to login error"
            );
        }
        _ => {
            tracing::warn!(
                request_id = %req_id.as_str(),
                provider = %provider_slug,
                code = %err.code(),
                message = %err.message(),
                "browser OIDC callback rejected; redirecting to login error"
            );
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn start_mode_and_redirect_validation_enforce_allowlist() {
        assert!(!parse_oidc_start_mode(None).unwrap());
        assert!(!parse_oidc_start_mode(Some("json")).unwrap());
        assert!(parse_oidc_start_mode(Some("browser")).unwrap());
        for bad_mode in ["", "BROWSER", "xml", "redirect"] {
            assert!(parse_oidc_start_mode(Some(bad_mode)).is_err());
        }

        assert_eq!(validate_oidc_redirect(None).unwrap(), "/");
        assert_eq!(validate_oidc_redirect(Some("/hosts")).unwrap(), "/hosts");
        assert_eq!(
            validate_oidc_redirect(Some("/workloads?tab=pods#list")).unwrap(),
            "/workloads?tab=pods#list"
        );
        let max_path = format!("/{}", "a".repeat(MAX_OIDC_REDIRECT_LEN - 1));
        assert_eq!(validate_oidc_redirect(Some(&max_path)).unwrap(), max_path);

        let too_long = format!("/{}", "a".repeat(MAX_OIDC_REDIRECT_LEN));
        for bad_redirect in [
            "",
            "hosts",
            "https://evil.example",
            "//evil.example",
            "///evil.example",
            "/\\evil.example",
            "/hosts\r\nSet-Cookie: a=b",
            "/hosts\0",
            "/hosts\t",
            "/hosts/café",
            "/api",
            "/api/v1/auth/me",
            "/API/v1/auth/me",
            "/api?x=1",
            "/ws",
            "/ws/stream",
            "/login",
            "/Login",
            "/login?next=/hosts",
            "/login#oidc_mfa=1",
            "/login/",
            too_long.as_str(),
        ] {
            assert!(
                validate_oidc_redirect(Some(bad_redirect)).is_err(),
                "must reject redirect: {bad_redirect:?}"
            );
        }

        assert_eq!(sanitize_oidc_return_to(Some("/hosts")), "/hosts");
        assert_eq!(sanitize_oidc_return_to(Some("//evil.example")), "/");
        assert_eq!(sanitize_oidc_return_to(None), "/");
    }

    #[test]
    fn accept_html_and_fragment_token_validation() {
        let mut hdrs = HeaderMap::new();
        assert!(!accepts_html(&hdrs));

        hdrs.insert(header::ACCEPT, HeaderValue::from_static("application/json"));
        assert!(!accepts_html(&hdrs));

        hdrs.insert(
            header::ACCEPT,
            HeaderValue::from_static("text/html,application/xhtml+xml,application/xml;q=0.9"),
        );
        assert!(accepts_html(&hdrs));

        hdrs.insert(header::ACCEPT, HeaderValue::from_static("TEXT/HTML;q=0.8"));
        assert!(accepts_html(&hdrs));

        hdrs.insert(header::ACCEPT, HeaderValue::from_static("text/html-x"));
        assert!(!accepts_html(&hdrs));

        assert!(validate_jwt_fragment_token("eyJ.abc_123-XYZ.sig").is_ok());
        assert!(validate_jwt_fragment_token("").is_err());
        assert!(validate_jwt_fragment_token("bad#frag").is_err());
        assert!(validate_jwt_fragment_token("bad token").is_err());
    }
}
