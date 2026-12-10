//! SSRF-pinned Helm repository HTTP client, bounded `index.yaml` parser, and tar-slip-safe `.tgz` chart extractor.

use core::fmt;
use std::io::Read as _;
use std::net::SocketAddr;
use std::path::Component;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::ssrf::{ValidatedUrl, is_ssrf_blocked_ip, validate_https_url_with_allowed_private};
use common::{ErrorCode, InStreamRedactor, sha256_hex};
use flate2::read::MultiGzDecoder;
use reqwest::header::{AUTHORIZATION, ETAG, HeaderMap, HeaderValue, LOCATION, USER_AGENT};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use subtle::ConstantTimeEq as _;
use url::Url;
use zeroize::Zeroizing;

use crate::AppState;
use crate::error::AppError;
use crate::workloads::yaml_subset::{MAX_HELM_INDEX_BYTES, MAX_YAML_DEPTH, parse_yaml_with_limit};

pub const MAX_HELM_INDEX_CHARTS: usize = 2_000;
pub const MAX_HELM_INDEX_VERSIONS: usize = 10_000;
pub const MAX_HELM_CHART_TGZ_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_HELM_TAR_INFLATED_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_HELM_TAR_ENTRIES: usize = 512;
pub const MAX_HELM_EXTRACTED_FILE_BYTES: usize = 512 * 1024;
pub const MAX_HELM_REDIRECT_HOPS: usize = 3;
const MAX_HELM_LOCATION_BYTES: usize = 2048;
const HELM_USER_AGENT: &str = "k8sagents-control-plane/helm-repo-client";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HelmRepoAuthKind {
    None,
    Basic,
    Bearer,
}

impl HelmRepoAuthKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Basic => "basic",
            Self::Bearer => "bearer",
        }
    }

    pub fn parse_db(raw: &str) -> Result<Self, AppError> {
        match raw {
            "none" => Ok(Self::None),
            "basic" => Ok(Self::Basic),
            "bearer" => Ok(Self::Bearer),
            other => Err(AppError::new(
                ErrorCode::InternalError,
                format!("corrupt helm_repositories.auth_kind '{other}'"),
            )),
        }
    }
}

#[derive(Clone)]
pub struct DecryptedHelmRepoAuth {
    pub kind: HelmRepoAuthKind,
    pub username: Option<String>,
    pub secret: Option<Zeroizing<String>>,
}

impl fmt::Debug for DecryptedHelmRepoAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecryptedHelmRepoAuth")
            .field("kind", &self.kind)
            .field("username", &self.username)
            .field("secret", &self.secret.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct HelmChartVersionDto {
    pub version: String,
    pub app_version: Option<String>,
    pub description: Option<String>,
    pub created: Option<String>,
    pub digest: Option<String>,
    pub urls: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HelmChartSummaryDto {
    pub name: String,
    pub latest_version: String,
    pub app_version: Option<String>,
    pub description: Option<String>,
    pub versions: Vec<HelmChartVersionDto>,
}

#[derive(Debug, Clone)]
pub struct ParsedHelmIndex {
    pub charts: Vec<HelmChartSummaryDto>,
    pub total_versions: usize,
    pub index_sha256: String,
    pub index_etag: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExtractedChartFiles {
    pub chart_yaml: Option<String>,
    pub values_yaml: Option<String>,
    pub readme_md: Option<String>,
    pub digest_sha256: String,
    pub size_bytes: usize,
}

pub fn validate_helm_repo_url(state: &AppState, raw: &str) -> Result<ValidatedUrl, AppError> {
    let trimmed = raw.trim();
    #[cfg(any(test, feature = "test-support"))]
    let res = if state.config.allow_loopback_helm_repo_for_tests {
        common::ssrf::validate_url_allowing_http_loopback_for_test(
            trimmed,
            None,
            &state.config.allow_private_helm_repo_cidrs,
        )
    } else {
        validate_https_url_with_allowed_private(
            trimmed,
            None,
            &state.config.allow_private_helm_repo_cidrs,
        )
    };
    #[cfg(not(any(test, feature = "test-support")))]
    let res = validate_https_url_with_allowed_private(
        trimmed,
        None,
        &state.config.allow_private_helm_repo_cidrs,
    );
    res.map_err(|err| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("SSRF guard rejected Helm repository URL: {err}"),
        )
    })
}

fn is_ip_blocked_for_helm(state: &AppState, ip: std::net::IpAddr) -> bool {
    #[cfg(any(test, feature = "test-support"))]
    if state.config.allow_loopback_helm_repo_for_tests {
        return common::ssrf::is_ssrf_blocked_ip_allowing_loopback_for_test(
            ip,
            &state.config.allow_private_helm_repo_cidrs,
        );
    }
    is_ssrf_blocked_ip(ip, &state.config.allow_private_helm_repo_cidrs)
}

async fn resolve_and_pin_helm_url(
    state: &AppState,
    raw_url: &str,
) -> Result<(ValidatedUrl, Vec<SocketAddr>), AppError> {
    let validated = validate_helm_repo_url(state, raw_url)?;
    let addrs = if let Some(ip) = validated.ip {
        if is_ip_blocked_for_helm(state, ip) {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "SSRF guard blocked resolved Helm repository IP address",
            ));
        }
        vec![SocketAddr::new(ip, validated.port)]
    } else {
        let lookup = tokio::net::lookup_host((validated.host.as_str(), validated.port))
            .await
            .map_err(|err| {
                AppError::new(
                    ErrorCode::AgentUnreachable,
                    format!("Helm repository DNS resolution failed: {err}"),
                )
            })?;
        let mut pinned = Vec::new();
        for addr in lookup {
            if is_ip_blocked_for_helm(state, addr.ip()) {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "SSRF guard blocked DNS-resolved Helm repository IP address",
                ));
            }
            pinned.push(addr);
        }
        if pinned.is_empty() {
            return Err(AppError::new(
                ErrorCode::AgentUnreachable,
                "Helm repository DNS returned no addresses",
            ));
        }
        pinned
    };
    Ok((validated, addrs))
}

fn build_auth_header(auth: &DecryptedHelmRepoAuth) -> Result<Option<HeaderValue>, AppError> {
    match auth.kind {
        HelmRepoAuthKind::None => Ok(None),
        HelmRepoAuthKind::Basic => {
            let user = auth.username.as_deref().unwrap_or_default();
            let pass = auth
                .secret
                .as_deref()
                .map(String::as_str)
                .unwrap_or_default();
            let encoded = Zeroizing::new(B64.encode(format!("{user}:{pass}")));
            let mut val =
                HeaderValue::from_str(&format!("Basic {}", encoded.as_str())).map_err(|_| {
                    AppError::new(
                        ErrorCode::InvalidInput,
                        "invalid Helm Basic authorization header value",
                    )
                })?;
            val.set_sensitive(true);
            Ok(Some(val))
        }
        HelmRepoAuthKind::Bearer => {
            let tok = auth
                .secret
                .as_deref()
                .map(String::as_str)
                .unwrap_or_default();
            let mut val = HeaderValue::from_str(&format!("Bearer {tok}")).map_err(|_| {
                AppError::new(
                    ErrorCode::InvalidInput,
                    "invalid Helm Bearer authorization header value",
                )
            })?;
            val.set_sensitive(true);
            Ok(Some(val))
        }
    }
}

fn same_origin(base: &Url, target: &Url) -> bool {
    base.scheme().eq_ignore_ascii_case(target.scheme())
        && base
            .host_str()
            .zip(target.host_str())
            .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
        && base.port_or_known_default() == target.port_or_known_default()
}

fn is_followable_redirect(status: reqwest::StatusCode) -> bool {
    matches!(
        status,
        reqwest::StatusCode::MOVED_PERMANENTLY
            | reqwest::StatusCode::FOUND
            | reqwest::StatusCode::SEE_OTHER
            | reqwest::StatusCode::TEMPORARY_REDIRECT
            | reqwest::StatusCode::PERMANENT_REDIRECT
    )
}

fn build_pinned_helm_client(
    validated: &ValidatedUrl,
    pinned_addrs: &[SocketAddr],
    ca_cert_pem: Option<&str>,
    timeout: Duration,
) -> Result<reqwest::Client, AppError> {
    let builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(timeout)
        .resolve_to_addrs(&validated.host, pinned_addrs);

    #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
    let builder = if let Some(pem) = ca_cert_pem.map(str::trim).filter(|s| !s.is_empty()) {
        let certs = reqwest::Certificate::from_pem_bundle(pem.as_bytes()).map_err(|err| {
            AppError::new(
                ErrorCode::InvalidInput,
                format!("invalid Helm repository CA certificate PEM: {err}"),
            )
        })?;
        certs
            .into_iter()
            .fold(builder, |b, cert| b.add_root_certificate(cert))
    } else {
        builder
    };
    #[cfg(all(target_os = "windows", target_env = "gnu"))]
    if ca_cert_pem.map(str::trim).is_some_and(|s| !s.is_empty()) {
        return Err(AppError::new(
            ErrorCode::InternalError,
            "custom Helm repository CA certificate requires non-windows-gnu TLS build",
        ));
    }

    builder.build().map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("failed to construct Helm repository HTTP client: {err}"),
        )
    })
}

/// Executes an SSRF-pinned HTTP GET bounded by `state.helm_repo_fetch_sem`, `redirect::Policy::none()`,
/// a manual SSRF-pinned redirect loop (`<= MAX_HELM_REDIRECT_HOPS` hops, stripping `Authorization` on
/// cross-origin redirects), `no_proxy()`, shared timeout budget, and `max_bytes`.
pub async fn fetch_pinned_helm_bytes(
    state: &AppState,
    raw_url: &str,
    auth: Option<&DecryptedHelmRepoAuth>,
    ca_cert_pem: Option<&str>,
    max_bytes: usize,
) -> Result<(Vec<u8>, Option<String>), AppError> {
    let _permit =
        state.helm_repo_fetch_sem.acquire().await.map_err(|_| {
            AppError::service_unavailable("Helm repository fetch limiter is closed")
        })?;
    let auth_header = match auth {
        Some(repo_auth) => build_auth_header(repo_auth)?,
        None => None,
    };
    let deadline = tokio::time::Instant::now() + state.config.timings.helm_repo_http_timeout;
    let mut current_url = raw_url.to_owned();
    let mut initial_url: Option<Url> = None;
    let mut send_auth = auth_header.is_some();
    let mut final_resp = None;

    for hop in 0..=MAX_HELM_REDIRECT_HOPS {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(AppError::new(
                ErrorCode::AgentUnreachable,
                "Helm repository request timed out",
            ));
        }
        let (validated, pinned_addrs) =
            tokio::time::timeout(remaining, resolve_and_pin_helm_url(state, &current_url))
                .await
                .map_err(|_| {
                    AppError::new(
                        ErrorCode::AgentUnreachable,
                        "Helm repository DNS resolution timed out",
                    )
                })??;
        match &initial_url {
            None => initial_url = Some(validated.url.clone()),
            Some(orig) => {
                // Permanently strip credentials once any redirect leaves the initial origin.
                send_auth = send_auth && same_origin(orig, &validated.url);
            }
        }

        let req_remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if req_remaining.is_zero() {
            return Err(AppError::new(
                ErrorCode::AgentUnreachable,
                "Helm repository request timed out",
            ));
        }
        let client =
            build_pinned_helm_client(&validated, &pinned_addrs, ca_cert_pem, req_remaining)?;

        let mut headers = HeaderMap::new();
        headers.insert(USER_AGENT, HeaderValue::from_static(HELM_USER_AGENT));
        if send_auth && let Some(ref val) = auth_header {
            headers.insert(AUTHORIZATION, val.clone());
        }

        let resp = client
            .get(validated.url.as_str())
            .headers(headers)
            .send()
            .await
            .map_err(|err| {
                let safe = InStreamRedactor::redact_str(&err.to_string());
                AppError::new(
                    ErrorCode::AgentUnreachable,
                    format!("Helm repository request failed: {safe}"),
                )
            })?;

        let status = resp.status();
        if is_followable_redirect(status) {
            if hop == MAX_HELM_REDIRECT_HOPS {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    format!(
                        "Helm repository HTTP redirect exceeded maximum {MAX_HELM_REDIRECT_HOPS} hops"
                    ),
                ));
            }
            let raw_loc_str = resp
                .headers()
                .get(LOCATION)
                .ok_or_else(|| {
                    AppError::new(
                        ErrorCode::InvalidInput,
                        format!(
                            "Helm repository HTTP redirect ({}) is missing Location header",
                            status.as_u16()
                        ),
                    )
                })?
                .to_str()
                .map_err(|_| {
                    AppError::new(
                        ErrorCode::InvalidInput,
                        "Helm repository HTTP redirect Location header is invalid",
                    )
                })?;
            if raw_loc_str.bytes().any(|b| b.is_ascii_control()) {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "Helm repository HTTP redirect Location header contains control characters",
                ));
            }
            let raw_location = raw_loc_str.trim();
            if raw_location.is_empty() || raw_location.len() > MAX_HELM_LOCATION_BYTES {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "Helm repository HTTP redirect Location header is empty or exceeds 2048 bytes",
                ));
            }
            let next_url = validated.url.join(raw_location).map_err(|err| {
                AppError::new(
                    ErrorCode::InvalidInput,
                    format!("invalid Helm repository redirect Location URL: {err}"),
                )
            })?;
            current_url = next_url.into();
            drop(resp);
            continue;
        }
        if status.is_redirection() {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                format!(
                    "Helm repository HTTP redirect ({}) is blocked by SSRF policy",
                    status.as_u16()
                ),
            ));
        }
        if !status.is_success() {
            return Err(AppError::new(
                ErrorCode::AgentUnreachable,
                format!("Helm repository returned HTTP {}", status.as_u16()),
            ));
        }
        final_resp = Some(resp);
        break;
    }

    let mut resp = final_resp.ok_or_else(|| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("Helm repository HTTP redirect exceeded maximum {MAX_HELM_REDIRECT_HOPS} hops"),
        )
    })?;

    if let Some(cl) = resp.content_length()
        && cl > max_bytes as u64
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("Helm repository response exceeds maximum {max_bytes} byte limit"),
        ));
    }

    let etag = resp
        .headers()
        .get(ETAG)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().chars().take(256).collect::<String>())
        .filter(|s| !s.is_empty());

    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|err| {
        let safe = InStreamRedactor::redact_str(&err.to_string());
        AppError::new(
            ErrorCode::AgentUnreachable,
            format!("failed reading Helm repository response stream: {safe}"),
        )
    })? {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("Helm repository response exceeded maximum {max_bytes} byte limit"),
            ));
        }
        out.extend_from_slice(&chunk);
    }
    Ok((out, etag))
}

/// Fetches `{repo_url}/index.yaml` and parses it in `spawn_blocking` enforcing byte/depth/chart/version bounds.
pub async fn fetch_and_parse_helm_index(
    state: &AppState,
    repo_url: &str,
    auth: &DecryptedHelmRepoAuth,
    ca_cert_pem: Option<&str>,
) -> Result<ParsedHelmIndex, AppError> {
    let base = repo_url.trim_end_matches('/');
    let index_url = format!("{base}/index.yaml");
    let (bytes, etag) = fetch_pinned_helm_bytes(
        state,
        &index_url,
        Some(auth),
        ca_cert_pem,
        MAX_HELM_INDEX_BYTES,
    )
    .await?;
    let sha = sha256_hex(&bytes);
    let parsed = tokio::task::spawn_blocking(move || parse_helm_index_bytes(&bytes))
        .await
        .map_err(|err| {
            AppError::new(
                ErrorCode::InternalError,
                format!("Helm index parser worker panicked: {err}"),
            )
        })??;
    Ok(ParsedHelmIndex {
        charts: parsed.0,
        total_versions: parsed.1,
        index_sha256: sha,
        index_etag: etag,
    })
}

pub fn parse_helm_index_bytes(raw: &[u8]) -> Result<(Vec<HelmChartSummaryDto>, usize), AppError> {
    if raw.len() > MAX_HELM_INDEX_BYTES {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "Helm index.yaml exceeds 4 MiB limit",
        ));
    }
    let text = std::str::from_utf8(raw).map_err(|_| {
        AppError::new(
            ErrorCode::InvalidInput,
            "Helm index.yaml must be valid UTF-8",
        )
    })?;
    let doc = parse_yaml_with_limit(text, MAX_HELM_INDEX_BYTES, MAX_YAML_DEPTH)?;
    let entries = doc
        .get("entries")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidInput,
                "Helm index.yaml missing 'entries' mapping",
            )
        })?;
    if entries.len() > MAX_HELM_INDEX_CHARTS {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("Helm index.yaml exceeds maximum {MAX_HELM_INDEX_CHARTS} charts"),
        ));
    }

    let mut total_versions = 0usize;
    let mut charts = Vec::with_capacity(entries.len());
    for (chart_name, val) in entries {
        let Some(arr) = val.as_array() else {
            continue;
        };
        let mut versions = Vec::with_capacity(arr.len());
        for item in arr {
            total_versions += 1;
            if total_versions > MAX_HELM_INDEX_VERSIONS {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    format!("Helm index.yaml exceeds maximum {MAX_HELM_INDEX_VERSIONS} versions"),
                ));
            }
            let Some(ver) = item
                .get("version")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let urls: Vec<String> = item
                .get("urls")
                .and_then(Value::as_array)
                .map(|u| {
                    u.iter()
                        .filter_map(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            versions.push(HelmChartVersionDto {
                version: ver.to_owned(),
                app_version: item
                    .get("appVersion")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                description: item
                    .get("description")
                    .and_then(Value::as_str)
                    .map(|s| s.chars().take(512).collect()),
                created: item
                    .get("created")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                digest: item
                    .get("digest")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
                urls,
            });
        }
        if let Some(first) = versions.first() {
            charts.push(HelmChartSummaryDto {
                name: chart_name.clone(),
                latest_version: first.version.clone(),
                app_version: first.app_version.clone(),
                description: first.description.clone(),
                versions,
            });
        }
    }
    charts.sort_by(|a, b| a.name.cmp(&b.name));
    Ok((charts, total_versions))
}

/// Resolves a chart `.tgz` URL relative to `repo_url`, downloads it via double-SSRF pinning, and verifies SHA-256 if declared.
pub async fn download_verified_chart_tgz(
    state: &AppState,
    repo_url: &str,
    entry: &HelmChartVersionDto,
    auth: &DecryptedHelmRepoAuth,
    ca_cert_pem: Option<&str>,
) -> Result<(Vec<u8>, String), AppError> {
    let raw_chart_url = entry.urls.first().ok_or_else(|| {
        AppError::new(
            ErrorCode::InvalidInput,
            "chart entry in index.yaml has no download URL",
        )
    })?;
    let base_with_slash = if repo_url.ends_with('/') {
        repo_url.to_owned()
    } else {
        format!("{repo_url}/")
    };
    let base_parsed = Url::parse(&base_with_slash).map_err(|err| {
        AppError::new(ErrorCode::InvalidInput, format!("invalid repo URL: {err}"))
    })?;
    let resolved = if raw_chart_url.contains("://") {
        Url::parse(raw_chart_url)
    } else {
        base_parsed.join(raw_chart_url)
    }
    .map_err(|err| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid chart archive URL in index.yaml: {err}"),
        )
    })?;

    // Forward repo credentials ONLY when the resolved `.tgz` URL stays on the exact same origin.
    let forwarded_auth = same_origin(&base_parsed, &resolved).then_some(auth);
    let (bytes, _) = fetch_pinned_helm_bytes(
        state,
        resolved.as_str(),
        forwarded_auth,
        ca_cert_pem,
        MAX_HELM_CHART_TGZ_BYTES,
    )
    .await?;

    let actual_sha = sha256_hex(&bytes);
    if let Some(expected_raw) = entry.digest.as_deref() {
        verify_helm_digest_hex(expected_raw, &actual_sha)?;
    }
    Ok((bytes, actual_sha))
}

/// Verifies an optional `index.yaml` `digest` field using constant-time equality, rejecting blank/malformed digests.
pub fn verify_helm_digest_hex(expected_raw: &str, actual_sha: &str) -> Result<(), AppError> {
    let trimmed = expected_raw.trim();
    let stripped = trimmed
        .strip_prefix("sha256:")
        .or_else(|| trimmed.strip_prefix("SHA256:"))
        .unwrap_or(trimmed)
        .trim()
        .to_ascii_lowercase();
    if stripped.len() != 64 || !stripped.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "invalid SHA-256 digest in Helm repository index.yaml",
        ));
    }
    if stripped.as_bytes().ct_eq(actual_sha.as_bytes()).unwrap_u8() != 1 {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "downloaded Helm chart archive failed SHA-256 digest verification",
        ));
    }
    Ok(())
}

fn validate_tar_entry_path_cross_platform(path: &std::path::Path) -> Result<Vec<String>, AppError> {
    let raw = path.to_string_lossy();
    let bytes = raw.as_bytes();
    if raw.is_empty()
        || raw.contains('\0')
        || raw.contains('\\')
        || raw.starts_with('/')
        || (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
        || raw.split('/').any(|seg| seg == "..")
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "Helm chart archive contains forbidden path traversal, backslash, drive prefix, or absolute entry",
        ));
    }
    let mut norm_parts = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(seg) => norm_parts.push(seg.to_string_lossy().into_owned()),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "Helm chart archive contains forbidden path traversal or absolute entry",
                ));
            }
        }
    }
    Ok(norm_parts)
}

fn is_allowed_chart_tar_entry_type(etype: tar::EntryType) -> bool {
    matches!(
        etype,
        tar::EntryType::Regular
            | tar::EntryType::Directory
            | tar::EntryType::GNULongName
            | tar::EntryType::GNULongLink
            | tar::EntryType::XHeader
            | tar::EntryType::XGlobalHeader
    )
}

/// Validates a `.tgz` Helm chart archive (`<= 32 MiB` inflated, `<= 512` entries, strict entry-type allowlist, cross-platform path safety) and returns inflated tar bytes.
pub fn validate_chart_tgz_archive(tgz_bytes: &[u8]) -> Result<Vec<u8>, AppError> {
    // Use MultiGzDecoder (matching Go `compress/gzip` in `helm template`) to prevent 2-member gzip smuggling.
    let gz = MultiGzDecoder::new(tgz_bytes);
    let mut inflated = Vec::new();
    gz.take((MAX_HELM_TAR_INFLATED_BYTES as u64).saturating_add(1))
        .read_to_end(&mut inflated)
        .map_err(|err| {
            AppError::new(
                ErrorCode::InvalidInput,
                format!("invalid gzip Helm chart archive: {err}"),
            )
        })?;
    if inflated.len() > MAX_HELM_TAR_INFLATED_BYTES {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "Helm chart archive exceeds maximum 32 MiB decompressed size",
        ));
    }

    let mut archive = tar::Archive::new(std::io::Cursor::new(&inflated));
    let entries = archive.entries().map_err(|err| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid tar Helm chart archive: {err}"),
        )
    })?;
    let mut count = 0usize;
    for entry_res in entries {
        count += 1;
        if count > MAX_HELM_TAR_ENTRIES {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("Helm chart archive exceeds maximum {MAX_HELM_TAR_ENTRIES} tar entries"),
            ));
        }
        let entry = entry_res.map_err(|err| {
            AppError::new(ErrorCode::InvalidInput, format!("corrupt tar entry: {err}"))
        })?;
        let etype = entry.header().entry_type();
        if !is_allowed_chart_tar_entry_type(etype) {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "Helm chart archive contains forbidden tar entry type (symlink/hardlink/device/fifo)",
            ));
        }
        let path = entry.path().map_err(|err| {
            AppError::new(
                ErrorCode::InvalidInput,
                format!("invalid tar entry path: {err}"),
            )
        })?;
        let _ = validate_tar_entry_path_cross_platform(&path)?;
    }
    Ok(inflated)
}

/// Safely extracts `Chart.yaml`, `values.yaml`, and `README.md` from a `.tgz` chart archive with tar-slip/symlink/device/bomb guards.
pub fn extract_chart_metadata_files(
    tgz_bytes: &[u8],
    digest_sha256: String,
) -> Result<ExtractedChartFiles, AppError> {
    let inflated = validate_chart_tgz_archive(tgz_bytes)?;
    let mut archive = tar::Archive::new(std::io::Cursor::new(&inflated));
    let entries = archive.entries().map_err(|err| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid tar Helm chart archive: {err}"),
        )
    })?;

    let (mut chart_yaml, mut values_yaml, mut readme_md) = (None, None, None);
    for entry_res in entries {
        let mut entry = entry_res.map_err(|err| {
            AppError::new(ErrorCode::InvalidInput, format!("corrupt tar entry: {err}"))
        })?;
        let etype = entry.header().entry_type();
        if etype != tar::EntryType::Regular {
            continue;
        }
        let path = entry.path().map_err(|err| {
            AppError::new(
                ErrorCode::InvalidInput,
                format!("invalid tar entry path: {err}"),
            )
        })?;
        let norm_parts = validate_tar_entry_path_cross_platform(&path)?;
        if norm_parts.is_empty() {
            continue;
        }
        // Standard Helm chart layout: `<chart-dir>/<file>` (depth 2) or root `<file>` (depth 1).
        let rel_file = match norm_parts.as_slice() {
            [single] => single.as_str(),
            [_root, file] => file.as_str(),
            _ => continue,
        };
        let target_slot = match rel_file {
            "Chart.yaml" => &mut chart_yaml,
            "values.yaml" => &mut values_yaml,
            "README.md" | "readme.md" => &mut readme_md,
            _ => continue,
        };
        if target_slot.is_some() {
            continue;
        }
        let mut buf = Vec::new();
        entry
            .by_ref()
            .take((MAX_HELM_EXTRACTED_FILE_BYTES as u64).saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|err| {
                AppError::new(
                    ErrorCode::InvalidInput,
                    format!("failed reading '{rel_file}' from chart archive: {err}"),
                )
            })?;
        if buf.len() > MAX_HELM_EXTRACTED_FILE_BYTES {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("Helm chart file '{rel_file}' exceeds 512 KiB limit"),
            ));
        }
        let text = String::from_utf8(buf).map_err(|_| {
            AppError::new(
                ErrorCode::InvalidInput,
                format!("Helm chart file '{rel_file}' is not valid UTF-8"),
            )
        })?;
        *target_slot = Some(text);
    }

    Ok(ExtractedChartFiles {
        chart_yaml,
        values_yaml,
        readme_md,
        digest_sha256,
        size_bytes: tgz_bytes.len(),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;

    fn make_raw_tgz(raw_name: &[u8], etype: tar::EntryType, data: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut tar = tar::Builder::new(&mut enc);
            let mut hdr = tar::Header::new_gnu();
            hdr.set_entry_type(etype);
            hdr.set_size(data.len() as u64);
            hdr.set_mode(0o644);
            hdr.as_gnu_mut().unwrap().name[..raw_name.len()].copy_from_slice(raw_name);
            hdr.set_cksum();
            tar.append(&hdr, data).unwrap();
            tar.finish().unwrap();
        }
        enc.finish().unwrap()
    }

    #[test]
    fn validate_chart_tgz_rejects_devices_symlinks_backslashes_drive_prefixes_and_blank_digest() {
        for (name, etype, label) in [
            (b"chart/link" as &[u8], tar::EntryType::Symlink, "symlink"),
            (b"chart/hlink", tar::EntryType::Link, "hardlink"),
            (b"chart/devc", tar::EntryType::Char, "char device"),
            (b"chart/devb", tar::EntryType::Block, "block device"),
            (b"chart/pipe", tar::EntryType::Fifo, "fifo"),
            (
                b"chart\\..\\evil.txt",
                tar::EntryType::Regular,
                "backslash traversal",
            ),
            (b"C:evil.txt", tar::EntryType::Regular, "drive prefix"),
            (b"/etc/passwd", tar::EntryType::Regular, "absolute path"),
        ] {
            let tgz = make_raw_tgz(name, etype, b"x");
            assert!(
                validate_chart_tgz_archive(&tgz).is_err(),
                "{label} must be rejected"
            );
        }

        let good = make_raw_tgz(
            b"mychart/Chart.yaml",
            tar::EntryType::Regular,
            b"name: ok\n",
        );
        assert!(validate_chart_tgz_archive(&good).is_ok());

        // Blank/malformed digest must fail closed!
        let sha = sha256_hex(&good);
        assert!(verify_helm_digest_hex("sha256:   ", &sha).is_err());
        assert!(verify_helm_digest_hex("", &sha).is_err());
        assert!(verify_helm_digest_hex("not-hex", &sha).is_err());
        assert!(verify_helm_digest_hex(&format!("sha256:{sha}"), &sha).is_ok());

        // Debug redaction on DecryptedHelmRepoAuth
        let sentinel = concat!("helm_", "auth_", "sentinel_999");
        let auth = DecryptedHelmRepoAuth {
            kind: HelmRepoAuthKind::Bearer,
            username: None,
            secret: Some(Zeroizing::new(sentinel.to_owned())),
        };
        let dbg = format!("{auth:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains(sentinel));
    }

    #[test]
    fn validate_chart_tgz_rejects_multi_member_gzip_smuggled_symlink() {
        use std::io::Write as _;

        // Member 1: valid tar entry WITHOUT trailing 1024-byte zero EOF blocks.
        let mut tar1 = Vec::new();
        {
            let mut tb = tar::Builder::new(&mut tar1);
            let mut hdr = tar::Header::new_gnu();
            hdr.set_entry_type(tar::EntryType::Regular);
            hdr.set_size(9);
            hdr.set_mode(0o644);
            let name = b"mychart/Chart.yaml";
            hdr.as_gnu_mut().unwrap().name[..name.len()].copy_from_slice(name);
            hdr.set_cksum();
            tb.append(&hdr, &b"name: ok\n"[..]).unwrap();
            tb.finish().unwrap();
        }
        assert!(tar1.len() >= 1024 && tar1[tar1.len() - 1024..].iter().all(|&b| b == 0));
        tar1.truncate(tar1.len() - 1024);

        let mut member1 = GzEncoder::new(Vec::new(), Compression::default());
        member1.write_all(&tar1).unwrap();
        let mut smuggled = member1.finish().unwrap();

        // Member 2: concatenated gzip member carrying a forbidden symlink tar entry.
        let member2 = make_raw_tgz(b"mychart/evil-link", tar::EntryType::Symlink, b"");
        smuggled.extend_from_slice(&member2);

        assert!(
            validate_chart_tgz_archive(&smuggled).is_err(),
            "multi-member gzip smuggling a tar symlink must be rejected"
        );
    }

    fn build_redirect_test_state() -> AppState {
        use std::sync::Arc;
        use std::sync::atomic::AtomicBool;

        let mek = "00".repeat(32);
        let jwt = concat!("test-jwt-secret-", "must-be-at-least-32-bytes");
        let mut cfg = crate::AppConfig::from_vars([
            ("DATABASE_URL", "postgres://127.0.0.1:5432/test"),
            ("CONTROL_PLANE_ADDR", "127.0.0.1:0"),
            ("JWT_SECRET", jwt),
            ("MASTER_ENCRYPTION_KEY", mek.as_str()),
            ("APP_CORS_ORIGINS", "https://console.example.com"),
        ])
        .unwrap();
        cfg.allow_loopback_helm_repo_for_tests = true;
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://127.0.0.1:5432/test")
            .unwrap();
        let (_tx, readiness) = tokio::sync::watch::channel(crate::ReadinessSnapshot::initial());
        AppState::try_new(
            pool,
            Arc::new(cfg),
            readiness,
            Arc::new(AtomicBool::new(true)),
            tokio_util::sync::CancellationToken::new(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn fetch_pinned_helm_bytes_follows_bounded_redirects_strips_cross_origin_auth_and_blocks_ssrf()
     {
        use std::sync::Arc;

        use axum::Router;
        use axum::extract::State as AxumState;
        use axum::http::{HeaderMap, StatusCode, header};
        use axum::response::IntoResponse as _;
        use axum::routing::get;
        use tokio::net::TcpListener;

        let secret = concat!("helm_", "redir_", "sentinel_123");
        let expected_auth = format!("Basic {}", B64.encode(format!("helmuser:{secret}")));
        let auth = DecryptedHelmRepoAuth {
            kind: HelmRepoAuthKind::Basic,
            username: Some("helmuser".to_owned()),
            secret: Some(Zeroizing::new(secret.to_owned())),
        };

        // Origin B (cross-origin CDN listener on distinct port).
        let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_b = listener_b.local_addr().unwrap();

        // Origin A (primary repo listener).
        let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_a = listener_a.local_addr().unwrap();

        let app_b = Router::new()
            .route(
                "/asset.tgz",
                get(|hdrs: HeaderMap| async move {
                    if hdrs.contains_key(header::AUTHORIZATION) {
                        return (StatusCode::FORBIDDEN, "leaked auth").into_response();
                    }
                    (StatusCode::OK, "cdn-chart-bytes").into_response()
                }),
            )
            .route(
                "/bounce-to-a",
                get({
                    let target = format!("http://{addr_a}/expect-no-auth");
                    move |hdrs: HeaderMap| {
                        let target = target.clone();
                        async move {
                            if hdrs.contains_key(header::AUTHORIZATION) {
                                return (StatusCode::FORBIDDEN, "leaked auth on B").into_response();
                            }
                            (StatusCode::FOUND, [(header::LOCATION, target)]).into_response()
                        }
                    }
                }),
            );
        tokio::spawn(async move {
            let _ = axum::serve(listener_b, app_b).await;
        });

        let exp_a = Arc::new(expected_auth);
        let app_a = Router::new()
            .route(
                "/same-1",
                get(
                    |AxumState(exp): AxumState<Arc<String>>, hdrs: HeaderMap| async move {
                        if hdrs
                            .get(header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            != Some(exp.as_str())
                        {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        (StatusCode::FOUND, [(header::LOCATION, "/same-2")]).into_response()
                    },
                ),
            )
            .route(
                "/same-2",
                get(
                    |AxumState(exp): AxumState<Arc<String>>, hdrs: HeaderMap| async move {
                        if hdrs
                            .get(header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            != Some(exp.as_str())
                        {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        (
                            StatusCode::TEMPORARY_REDIRECT,
                            [(header::LOCATION, "same-3")],
                        )
                            .into_response()
                    },
                ),
            )
            .route(
                "/same-3",
                get(
                    |AxumState(exp): AxumState<Arc<String>>, hdrs: HeaderMap| async move {
                        if hdrs
                            .get(header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            != Some(exp.as_str())
                        {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        (
                            StatusCode::MOVED_PERMANENTLY,
                            [(header::LOCATION, "/final-auth")],
                        )
                            .into_response()
                    },
                ),
            )
            .route(
                "/final-auth",
                get(
                    |AxumState(exp): AxumState<Arc<String>>, hdrs: HeaderMap| async move {
                        if hdrs
                            .get(header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            != Some(exp.as_str())
                        {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        (StatusCode::OK, "same-origin-ok").into_response()
                    },
                ),
            )
            .route(
                "/too-many-1",
                get(|| async { (StatusCode::FOUND, [(header::LOCATION, "/too-many-2")]) }),
            )
            .route(
                "/too-many-2",
                get(|| async { (StatusCode::SEE_OTHER, [(header::LOCATION, "/too-many-3")]) }),
            )
            .route(
                "/too-many-3",
                get(|| async {
                    (
                        StatusCode::PERMANENT_REDIRECT,
                        [(header::LOCATION, "/too-many-4")],
                    )
                }),
            )
            .route(
                "/too-many-4",
                get(|| async { (StatusCode::FOUND, [(header::LOCATION, "/final-auth")]) }),
            )
            .route(
                "/cross-origin",
                get({
                    let target = format!("http://{addr_b}/asset.tgz");
                    move |AxumState(exp): AxumState<Arc<String>>, hdrs: HeaderMap| {
                        let target = target.clone();
                        async move {
                            if hdrs
                                .get(header::AUTHORIZATION)
                                .and_then(|v| v.to_str().ok())
                                != Some(exp.as_str())
                            {
                                return StatusCode::UNAUTHORIZED.into_response();
                            }
                            (StatusCode::FOUND, [(header::LOCATION, target)]).into_response()
                        }
                    }
                }),
            )
            .route(
                "/bounce-back",
                get({
                    let target = format!("http://{addr_b}/bounce-to-a");
                    move || {
                        let target = target.clone();
                        async move { (StatusCode::FOUND, [(header::LOCATION, target)]) }
                    }
                }),
            )
            .route(
                "/expect-no-auth",
                get(|hdrs: HeaderMap| async move {
                    if hdrs.contains_key(header::AUTHORIZATION) {
                        return (StatusCode::FORBIDDEN, "re-attached auth").into_response();
                    }
                    (StatusCode::OK, "no-auth-reattached").into_response()
                }),
            )
            .route(
                "/ssrf-imds",
                get(|| async {
                    (
                        StatusCode::FOUND,
                        [(header::LOCATION, "http://169.254.169.254/latest")],
                    )
                }),
            )
            .route(
                "/ssrf-http",
                get(|| async {
                    (
                        StatusCode::FOUND,
                        [(header::LOCATION, "http://example.com/chart.tgz")],
                    )
                }),
            )
            .route("/missing-loc", get(|| async { StatusCode::FOUND }))
            .route(
                "/empty-loc",
                get(|| async { (StatusCode::FOUND, [(header::LOCATION, "   ")]) }),
            )
            .route(
                "/tab-scheme-loc",
                get({
                    let loc =
                        HeaderValue::from_bytes(format!("ht\ttp://{addr_a}/final-auth").as_bytes())
                            .unwrap();
                    move || {
                        let loc = loc.clone();
                        async move { (StatusCode::FOUND, [(header::LOCATION, loc)]) }
                    }
                }),
            )
            .route(
                "/tab-path-loc",
                get(|| async {
                    let loc = HeaderValue::from_bytes(b"/final-au\tth").unwrap();
                    (StatusCode::FOUND, [(header::LOCATION, loc)])
                }),
            )
            .route(
                "/non-utf8-loc",
                get(|| async {
                    let loc = HeaderValue::from_bytes(b"/same-\xff").unwrap();
                    (StatusCode::FOUND, [(header::LOCATION, loc)])
                }),
            )
            .route(
                "/oversize-loc",
                get(|| async {
                    let loc = HeaderValue::from_str(&format!("/{}", "a".repeat(2049))).unwrap();
                    (StatusCode::FOUND, [(header::LOCATION, loc)])
                }),
            )
            .with_state(exp_a);
        tokio::spawn(async move {
            let _ = axum::serve(listener_a, app_a).await;
        });

        let state = build_redirect_test_state();

        // Authorization headers must always be marked sensitive so logs/debug never expose credentials.
        assert!(
            build_auth_header(&auth).unwrap().unwrap().is_sensitive(),
            "Basic Authorization header must be marked sensitive"
        );
        let bearer_auth = DecryptedHelmRepoAuth {
            kind: HelmRepoAuthKind::Bearer,
            username: None,
            secret: Some(Zeroizing::new(secret.to_owned())),
        };
        assert!(
            build_auth_header(&bearer_auth)
                .unwrap()
                .unwrap()
                .is_sensitive(),
            "Bearer Authorization header must be marked sensitive"
        );

        // 1. Exactly 3 same-origin hops succeed and retain Authorization.
        let (bytes, _) = fetch_pinned_helm_bytes(
            &state,
            &format!("http://{addr_a}/same-1"),
            Some(&auth),
            None,
            1024,
        )
        .await
        .expect("3 same-origin hops must succeed");
        assert_eq!(bytes, b"same-origin-ok");

        // 2. Cross-origin redirect succeeds and strips Authorization.
        let (cdn_bytes, _) = fetch_pinned_helm_bytes(
            &state,
            &format!("http://{addr_a}/cross-origin"),
            Some(&auth),
            None,
            1024,
        )
        .await
        .expect("cross-origin redirect must succeed with auth stripped");
        assert_eq!(cdn_bytes, b"cdn-chart-bytes");

        // 3. Cross-origin bounce-back to origin A does NOT re-attach Authorization.
        let (bounce_bytes, _) = fetch_pinned_helm_bytes(
            &state,
            &format!("http://{addr_a}/bounce-back"),
            Some(&auth),
            None,
            1024,
        )
        .await
        .expect("bounce-back must succeed without re-attaching auth");
        assert_eq!(bounce_bytes, b"no-auth-reattached");

        // 4. Adversarial redirect rejections (>3 hops, IMDS SSRF, non-HTTPS http://, malformed Location).
        for (path, label) in [
            ("/too-many-1", ">3 redirect hops"),
            ("/ssrf-imds", "SSRF IMDS redirect"),
            ("/ssrf-http", "non-HTTPS external redirect"),
            ("/missing-loc", "missing Location header"),
            ("/empty-loc", "empty Location header"),
            ("/tab-scheme-loc", "tab in scheme Location header"),
            ("/tab-path-loc", "tab in path Location header"),
            ("/non-utf8-loc", "non-UTF8 Location header"),
            ("/oversize-loc", ">2048-byte Location header"),
        ] {
            let err = fetch_pinned_helm_bytes(
                &state,
                &format!("http://{addr_a}{path}"),
                Some(&auth),
                None,
                1024,
            )
            .await
            .expect_err(label);
            assert_eq!(err.code(), ErrorCode::InvalidInput, "{label}: {err:?}");
        }

        // 5. Class 3 concurrency: 12 parallel cross-origin redirected fetches bounded by helm_repo_fetch_sem.
        let cross_url = format!("http://{addr_a}/cross-origin");
        let futs =
            (0..12).map(|_| fetch_pinned_helm_bytes(&state, &cross_url, Some(&auth), None, 1024));
        let results = futures_util::future::join_all(futs).await;
        assert_eq!(results.len(), 12);
        for res in results {
            assert_eq!(res.unwrap().0, b"cdn-chart-bytes");
        }
    }
}
