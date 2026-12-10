//! SSRF-pinned Helm repository HTTP client, bounded `index.yaml` parser, and tar-slip-safe `.tgz` chart extractor.

use std::io::Read as _;
use std::net::SocketAddr;
use std::path::Component;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::ssrf::{ValidatedUrl, is_ssrf_blocked_ip, validate_https_url_with_allowed_private};
use common::{ErrorCode, InStreamRedactor, sha256_hex};
use flate2::read::GzDecoder;
use reqwest::header::{AUTHORIZATION, ETAG, HeaderMap, HeaderValue, USER_AGENT};
use serde::{Deserialize, Serialize};
use serde_json::Value;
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

#[derive(Debug, Clone)]
pub struct DecryptedHelmRepoAuth {
    pub kind: HelmRepoAuthKind,
    pub username: Option<String>,
    pub secret: Option<Zeroizing<String>>,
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
            let val =
                HeaderValue::from_str(&format!("Basic {}", encoded.as_str())).map_err(|_| {
                    AppError::new(
                        ErrorCode::InvalidInput,
                        "invalid Helm Basic authorization header value",
                    )
                })?;
            Ok(Some(val))
        }
        HelmRepoAuthKind::Bearer => {
            let tok = auth
                .secret
                .as_deref()
                .map(String::as_str)
                .unwrap_or_default();
            let val = HeaderValue::from_str(&format!("Bearer {tok}")).map_err(|_| {
                AppError::new(
                    ErrorCode::InvalidInput,
                    "invalid Helm Bearer authorization header value",
                )
            })?;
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

/// Executes an SSRF-pinned HTTP GET bounded by `state.helm_repo_fetch_sem`, `redirect::Policy::none()`, `no_proxy()`, and `max_bytes`.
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
    let (validated, pinned_addrs) = resolve_and_pin_helm_url(state, raw_url).await?;
    let timeout: Duration = state.config.timings.helm_repo_http_timeout;

    let builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(timeout)
        .resolve_to_addrs(&validated.host, &pinned_addrs);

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
    let _ = ca_cert_pem;

    let client = builder.build().map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("failed to construct Helm repository HTTP client: {err}"),
        )
    })?;

    let mut headers = HeaderMap::new();
    headers.insert(USER_AGENT, HeaderValue::from_static(HELM_USER_AGENT));
    if let Some(repo_auth) = auth
        && let Some(val) = build_auth_header(repo_auth)?
    {
        headers.insert(AUTHORIZATION, val);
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
    let mut resp = resp;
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
        let expected = expected_raw
            .strip_prefix("sha256:")
            .unwrap_or(expected_raw)
            .trim()
            .to_ascii_lowercase();
        if !expected.is_empty() && expected != actual_sha {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "downloaded Helm chart archive failed SHA-256 digest verification",
            ));
        }
    }
    Ok((bytes, actual_sha))
}

/// Safely extracts `Chart.yaml`, `values.yaml`, and `README.md` from a `.tgz` chart archive with tar-slip/symlink/bomb guards.
pub fn extract_chart_metadata_files(
    tgz_bytes: &[u8],
    digest_sha256: String,
) -> Result<ExtractedChartFiles, AppError> {
    let gz = GzDecoder::new(tgz_bytes);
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

    let (mut chart_yaml, mut values_yaml, mut readme_md) = (None, None, None);
    let mut count = 0usize;
    for entry_res in entries {
        count += 1;
        if count > MAX_HELM_TAR_ENTRIES {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("Helm chart archive exceeds maximum {MAX_HELM_TAR_ENTRIES} tar entries"),
            ));
        }
        let mut entry = entry_res.map_err(|err| {
            AppError::new(ErrorCode::InvalidInput, format!("corrupt tar entry: {err}"))
        })?;
        let etype = entry.header().entry_type();
        if etype.is_symlink() || etype.is_hard_link() {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "Helm chart archive contains forbidden symlink or hardlink entry",
            ));
        }
        let path = entry.path().map_err(|err| {
            AppError::new(
                ErrorCode::InvalidInput,
                format!("invalid tar entry path: {err}"),
            )
        })?;
        let mut norm_parts: Vec<String> = Vec::new();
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
        if !etype.is_file() || norm_parts.is_empty() {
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
