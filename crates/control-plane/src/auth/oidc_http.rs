//! SSRF-guarded OIDC discovery, token exchange, and JWKS HTTP helpers.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use axum::http::{HeaderMap, HeaderValue, header};
use common::ErrorCode;
use common::ssrf::is_ssrf_blocked_ip;
use reqwest::{Client, Url, redirect};
use secrecy::ExposeSecret;
use serde::Deserialize;

use crate::AppState;
use crate::config::OidcProviderConfig;
use crate::error::AppError;

const MAX_OIDC_JSON_BYTES: usize = 256 * 1024;
const OIDC_STATE_COOKIE_NAME: &str = "k8sagents_oidc_state";

#[derive(Deserialize)]
pub(super) struct OidcDiscovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
}

#[derive(Deserialize)]
pub(super) struct OidcTokenResponse {
    pub id_token: Option<String>,
}

pub(super) async fn fetch_discovery(
    provider: &OidcProviderConfig,
    timeout: Duration,
) -> Result<OidcDiscovery, AppError> {
    let url = format!("{}/.well-known/openid-configuration", provider.issuer_url);
    let doc: OidcDiscovery = fetch_oidc_json(&url, "discovery", timeout).await?;
    if doc.issuer.trim().trim_end_matches('/') != provider.issuer_url {
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "OIDC discovery issuer mismatch",
        ));
    }
    Ok(doc)
}

pub(super) fn validate_oidc_url(raw: &str, label: &str) -> Result<Url, AppError> {
    let url = Url::parse(raw.trim()).map_err(|_| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid OIDC {label} endpoint URL"),
        )
    })?;
    if !url.username().is_empty() || url.password().is_some() || !url.has_host() {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("OIDC {label} endpoint URL contains disallowed userinfo or missing host"),
        ));
    }
    if url.scheme() == "https" {
        return Ok(url);
    }
    #[cfg(any(test, feature = "test-support"))]
    if url.scheme() == "http" && is_loopback_host(&url) {
        return Ok(url);
    }
    Err(AppError::new(
        ErrorCode::InvalidInput,
        format!("OIDC {label} endpoint must use HTTPS"),
    ))
}

#[cfg(any(test, feature = "test-support"))]
fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(v4)) => v4.is_loopback(),
        Some(url::Host::Ipv6(v6)) => v6.is_loopback(),
        None => false,
    }
}

async fn build_pinned_oidc_client(
    raw_url: &str,
    label: &str,
    timeout: Duration,
) -> Result<(Client, Url), AppError> {
    let url = validate_oidc_url(raw_url, label)?;
    let host_raw = url
        .host_str()
        .ok_or_else(|| AppError::new(ErrorCode::InvalidInput, "OIDC URL missing host"))?;
    let port = url
        .port_or_known_default()
        .ok_or_else(|| AppError::new(ErrorCode::InvalidInput, "OIDC URL missing port"))?;
    let host = host_raw.trim_start_matches('[').trim_end_matches(']');

    let addrs: Vec<SocketAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
        check_oidc_ip(ip)?;
        vec![SocketAddr::new(ip, port)]
    } else {
        let resolved: Vec<SocketAddr> =
            tokio::time::timeout(timeout, tokio::net::lookup_host((host, port)))
                .await
                .map_err(|_| AppError::new(ErrorCode::UpstreamTimeout, "OIDC DNS timeout"))?
                .map_err(|_| AppError::new(ErrorCode::Unauthorized, "OIDC DNS lookup failed"))?
                .collect();
        if resolved.is_empty() {
            return Err(AppError::new(
                ErrorCode::Unauthorized,
                "OIDC host resolved zero addresses",
            ));
        }
        for addr in &resolved {
            check_oidc_ip(addr.ip())?;
        }
        resolved
    };

    let mut builder = Client::builder()
        .no_proxy()
        .redirect(redirect::Policy::none())
        .connect_timeout(timeout)
        .timeout(timeout);
    if host.parse::<IpAddr>().is_err() {
        builder = builder.resolve_to_addrs(host, &addrs);
    }
    let client = builder
        .build()
        .map_err(|_| AppError::new(ErrorCode::InternalError, "OIDC HTTP client init failed"))?;
    Ok((client, url))
}

fn check_oidc_ip(ip: IpAddr) -> Result<(), AppError> {
    #[cfg(any(test, feature = "test-support"))]
    if ip.is_loopback() {
        return Ok(());
    }
    if is_ssrf_blocked_ip(ip, &[]) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "OIDC endpoint IP blocked by SSRF guard",
        ));
    }
    Ok(())
}

pub(super) async fn fetch_oidc_json<T: for<'de> Deserialize<'de>>(
    raw_url: &str,
    label: &str,
    timeout: Duration,
) -> Result<T, AppError> {
    let (client, url) = build_pinned_oidc_client(raw_url, label, timeout).await?;
    let resp = client.get(url).send().await.map_err(|_| {
        AppError::new(
            ErrorCode::UpstreamTimeout,
            format!("OIDC {label} request failed"),
        )
    })?;
    read_bounded_json(resp, label).await
}

pub(super) async fn post_token_exchange(
    token_endpoint: &str,
    code: &str,
    redirect_uri: &str,
    provider: &OidcProviderConfig,
    code_verifier: &str,
    timeout: Duration,
) -> Result<OidcTokenResponse, AppError> {
    let (client, url) = build_pinned_oidc_client(token_endpoint, "token", timeout).await?;
    let resp = client
        .post(url)
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("client_id", provider.client_id.as_str()),
            ("client_secret", provider.client_secret.expose_secret()),
            ("code_verifier", code_verifier),
        ])
        .send()
        .await
        .map_err(|_| AppError::new(ErrorCode::UpstreamTimeout, "OIDC token exchange failed"))?;
    read_bounded_json(resp, "token").await
}

async fn read_bounded_json<T: for<'de> Deserialize<'de>>(
    mut resp: reqwest::Response,
    label: &str,
) -> Result<T, AppError> {
    if !resp.status().is_success() {
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            format!(
                "OIDC {label} endpoint returned HTTP {}",
                resp.status().as_u16()
            ),
        ));
    }
    if let Some(len) = resp.content_length()
        && len > MAX_OIDC_JSON_BYTES as u64
    {
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "OIDC response exceeded size limit",
        ));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|_| AppError::new(ErrorCode::UpstreamTimeout, "OIDC response stream failed"))?
    {
        if buf.len().saturating_add(chunk.len()) > MAX_OIDC_JSON_BYTES {
            return Err(AppError::new(
                ErrorCode::Unauthorized,
                "OIDC response exceeded size limit",
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&buf).map_err(|_| {
        AppError::new(
            ErrorCode::Unauthorized,
            format!("invalid JSON from OIDC {label} endpoint"),
        )
    })
}

pub(super) fn build_callback_url(
    state: &AppState,
    headers: &HeaderMap,
    slug: &str,
) -> Result<String, AppError> {
    if let Some(ref base) = state.config.public_control_plane_url {
        return Ok(format!("{base}/api/v1/auth/oidc/{slug}/callback"));
    }

    #[cfg(not(any(test, feature = "test-support")))]
    {
        let _ = (headers, slug);
        Err(AppError::new(
            ErrorCode::InternalError,
            "PUBLIC_CONTROL_PLANE_URL is required when OIDC is enabled",
        ))
    }

    #[cfg(any(test, feature = "test-support"))]
    {
        if let Some(raw_hdr) = headers.get(header::HOST) {
            let raw_str = raw_hdr
                .to_str()
                .map_err(|_| AppError::new(ErrorCode::InvalidInput, "invalid Host header"))?;
            let host = raw_str.trim();
            if host.is_empty()
                || host.len() > 255
                || host.chars().any(|c| {
                    c.is_whitespace() || c.is_control() || matches!(c, '@' | '?' | '#' | '/' | '\\')
                })
            {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "Host header contains disallowed authority characters",
                ));
            }
            let scheme = if state.config.security.cookie_secure {
                "https"
            } else {
                "http"
            };
            let candidate = format!("{scheme}://{host}/api/v1/auth/oidc/{slug}/callback");
            let parsed = Url::parse(&candidate)
                .map_err(|_| AppError::new(ErrorCode::InvalidInput, "invalid Host header"))?;
            if parsed.host_str().is_none()
                || !parsed.username().is_empty()
                || parsed.password().is_some()
                || parsed.query().is_some()
                || parsed.fragment().is_some()
            {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "invalid Host header",
                ));
            }
            return Ok(candidate);
        }
        Ok(format!(
            "http://{}/api/v1/auth/oidc/{slug}/callback",
            state.config.control_plane_addr
        ))
    }
}

pub(super) fn build_oidc_state_cookie(
    state_token: &str,
    max_age_secs: u64,
    cookie_secure: bool,
) -> Result<HeaderValue, AppError> {
    let secure_attr = if cookie_secure { "; Secure" } else { "" };
    let raw = format!(
        "{OIDC_STATE_COOKIE_NAME}={state_token}; HttpOnly{secure_attr}; SameSite=Lax; Path=/api/v1/auth/oidc; Max-Age={max_age_secs}"
    );
    HeaderValue::from_str(&raw).map_err(|_| {
        AppError::new(
            ErrorCode::InternalError,
            "failed to build OIDC state cookie header",
        )
    })
}

pub(super) fn clear_oidc_state_cookie(cookie_secure: bool) -> HeaderValue {
    if cookie_secure {
        HeaderValue::from_static(
            "k8sagents_oidc_state=; HttpOnly; Secure; SameSite=Lax; Path=/api/v1/auth/oidc; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
        )
    } else {
        HeaderValue::from_static(
            "k8sagents_oidc_state=; HttpOnly; SameSite=Lax; Path=/api/v1/auth/oidc; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
        )
    }
}

pub(super) fn extract_oidc_state_cookie(headers: &HeaderMap) -> Option<String> {
    for hdr in headers.get_all(header::COOKIE) {
        let Ok(raw) = hdr.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let Some((name, val)) = pair.trim().split_once('=') else {
                continue;
            };
            if name.trim() == OIDC_STATE_COOKIE_NAME {
                let token = val.trim();
                if !token.is_empty() {
                    return Some(token.to_owned());
                }
            }
        }
    }
    None
}
