//! Stage 12 node-local Docker Registry HTTP API v2 inspection client (`InspectDockerRegistryV2`).
//!
//! Security & bounded-resource invariants:
//! - Strictly node-local (`127.0.0.1`, `::1`, `localhost`) or RFC1918 private LAN (`allow_private_lan = true`).
//! - Unconditionally blocks IMDS/link-local (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`), ULA, CGNAT,
//!   public internet IPs, and sensitive internal ports (`agent_health_port`, `:22`, `:2379`, `:2380`,
//!   `:5432`, `:6379`, `:6443`, `:8080`, `:8081`, `:8443`, `:9100`, `:10250`).
//! - DNS-pinned `reqwest::Client` with `no_proxy()`, `redirect(Policy::none())` (`3xx` -> `Forbidden`),
//!   `5s` timeout, `Semaphore(4)` concurrency bound, and streaming `<= 1 MiB` response body cap.
//! - Supports Basic Auth and Docker v2 `WWW-Authenticate: Bearer` realm exchange (applying the exact
//!   same SSRF/port/no-redirect guard to the `realm` URL).

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::{
    AgentResponse, DockerRegistryV2Result, EphemeralRegistryAuth, ErrorCode, InStreamRedactor,
    InspectDockerRegistryV2Request, MAX_REGISTRY_V2_BODY_BYTES, MAX_REGISTRY_V2_ITEMS,
    MAX_REGISTRY_V2_LAYERS, REGISTRY_V2_SENSITIVE_PORTS, RegistryLayerSummaryDto, RegistryV2Op,
    ensure_bearer_realm_https_if_required, normalize_ip_addr, validate_oci_reference,
    validate_registry_v2_endpoint_url, verify_registry_auth_origin_binding,
};
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderValue, LINK, WWW_AUTHENTICATE};
use reqwest::{Client, Response, StatusCode};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::config::zero_ssh::{
    REGISTRY_V2_HTTP_TIMEOUT, REGISTRY_V2_MAX_CONCURRENCY, REGISTRY_V2_MAX_CONFIG_BLOB_BYTES,
    REGISTRY_V2_MAX_TOKEN_BODY_BYTES,
};
use crate::sysops::sanitize_single_line;

const MANIFEST_ACCEPT_HEADER: &str = "application/vnd.docker.distribution.manifest.v2+json, \
    application/vnd.oci.image.manifest.v1+json, \
    application/vnd.docker.distribution.manifest.list.v2+json, \
    application/vnd.oci.image.index.v1+json";

const BLOCKED_METADATA_HOSTS: &[&str] = &[
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
    "metadata",
];

/// Bounded edge client executing node-local/LAN Docker Registry HTTP API v2 inspections.
#[derive(Clone)]
pub struct RegistryV2Client {
    sem: Arc<Semaphore>,
    agent_health_port: u16,
}

impl RegistryV2Client {
    /// Constructs a new bounded client blocking `agent_health_port` and sensitive internal ports.
    pub fn new(agent_health_port: u16) -> Self {
        Self {
            sem: Arc::new(Semaphore::new(REGISTRY_V2_MAX_CONCURRENCY)),
            agent_health_port,
        }
    }

    /// Executes a validated, SSRF-guarded Docker Registry v2 catalog, tags, or manifest inspection.
    pub async fn inspect(&self, req: InspectDockerRegistryV2Request) -> AgentResponse {
        if let Err(err) = req.validate() {
            return AgentResponse::Error {
                code: err.error_code(),
                message: err.to_string(),
            };
        }

        let Ok(_permit) = Arc::clone(&self.sem).try_acquire_owned() else {
            return AgentResponse::Error {
                code: ErrorCode::RateLimited,
                message: format!(
                    "docker registry v2 inspection concurrency limit ({REGISTRY_V2_MAX_CONCURRENCY}) reached"
                ),
            };
        };

        let secret_to_scrub = req
            .auth
            .as_ref()
            .map(|a| Zeroizing::new(a.secret.as_str().to_owned()));
        let tls_verify = req.auth.as_ref().is_none_or(|a| a.tls_verify);

        let parsed_endpoint = match validate_registry_v2_endpoint_url(&req.endpoint_url) {
            Ok(u) => u,
            Err(err) => {
                return AgentResponse::Error {
                    code: err.error_code(),
                    message: scrub_registry_err(
                        &err.to_string(),
                        secret_to_scrub.as_deref().map(String::as_str),
                    ),
                };
            }
        };
        if let Some(ref auth) = req.auth
            && let Err(msg) = verify_registry_auth_origin_binding(&parsed_endpoint, auth)
        {
            return AgentResponse::Error {
                code: ErrorCode::Forbidden,
                message: scrub_registry_err(&msg, secret_to_scrub.as_deref().map(String::as_str)),
            };
        }

        let pinned = match validate_and_pin_registry_url(
            &req.endpoint_url,
            req.allow_private_lan,
            self.agent_health_port,
        )
        .await
        {
            Ok(p) => p,
            Err((code, msg)) => {
                return AgentResponse::Error {
                    code,
                    message: scrub_registry_err(
                        &msg,
                        secret_to_scrub.as_deref().map(String::as_str),
                    ),
                };
            }
        };

        let client = match build_pinned_http_client(&pinned, tls_verify) {
            Ok(c) => c,
            Err((code, msg)) => {
                return AgentResponse::Error {
                    code,
                    message: scrub_registry_err(
                        &msg,
                        secret_to_scrub.as_deref().map(String::as_str),
                    ),
                };
            }
        };

        let ctx = RequestCtx {
            client: &client,
            base_url: &pinned.url,
            auth: req.auth.as_ref(),
            allow_private_lan: req.allow_private_lan,
            agent_health_port: self.agent_health_port,
            tls_verify,
        };

        let outcome = match req.op {
            RegistryV2Op::Catalog { limit } => exec_catalog(&ctx, limit).await,
            RegistryV2Op::ListTags { repository, limit } => {
                exec_list_tags(&ctx, &repository, limit).await
            }
            RegistryV2Op::InspectManifest {
                repository,
                reference,
            } => exec_inspect_manifest(&ctx, &repository, &reference).await,
        };

        match outcome {
            Ok(result) => {
                if let Err(err) = result.validate() {
                    return AgentResponse::Error {
                        code: ErrorCode::InternalError,
                        message: format!("registry v2 result failed validation: {err}"),
                    };
                }
                AgentResponse::DockerRegistryV2 {
                    result: Box::new(result),
                }
            }
            Err((code, msg)) => AgentResponse::Error {
                code,
                message: scrub_registry_err(&msg, secret_to_scrub.as_deref().map(String::as_str)),
            },
        }
    }
}

struct RequestCtx<'a> {
    client: &'a Client,
    base_url: &'a Url,
    auth: Option<&'a EphemeralRegistryAuth>,
    allow_private_lan: bool,
    agent_health_port: u16,
    tls_verify: bool,
}

/// DNS-pinned target verified against edge loopback/RFC1918 SSRF & sensitive-port policy.
#[derive(Debug, Clone)]
pub struct PinnedRegistryTarget {
    pub url: Url,
    pub host_for_dns: String,
    pub host_for_reqwest: String,
    pub addrs: Vec<SocketAddr>,
}

/// Validates and DNS-pins a Registry v2 endpoint or Bearer token `realm` URL.
pub async fn validate_and_pin_registry_url(
    raw_url: &str,
    allow_private_lan: bool,
    agent_health_port: u16,
) -> Result<PinnedRegistryTarget, (ErrorCode, String)> {
    let trimmed = raw_url.trim();
    let url = Url::parse(trimmed).map_err(|err| {
        (
            ErrorCode::InvalidInput,
            format!("invalid registry URL: {err}"),
        )
    })?;

    if !matches!(url.scheme(), "http" | "https") {
        return Err((
            ErrorCode::InvalidInput,
            "registry URL scheme must be http or https".to_owned(),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err((
            ErrorCode::Forbidden,
            "registry URL userinfo credentials are forbidden".to_owned(),
        ));
    }
    if url.fragment().is_some() {
        return Err((
            ErrorCode::InvalidInput,
            "registry URL must not contain a fragment".to_owned(),
        ));
    }

    let port = url
        .port_or_known_default()
        .filter(|&p| p != 0)
        .ok_or_else(|| {
            (
                ErrorCode::InvalidInput,
                "registry URL missing valid non-zero port".to_owned(),
            )
        })?;

    if is_blocked_registry_port(port, agent_health_port) {
        return Err((
            ErrorCode::Forbidden,
            format!("registry v2 blocked sensitive internal port :{port}"),
        ));
    }

    let parsed_host = url.host().ok_or_else(|| {
        (
            ErrorCode::InvalidInput,
            "registry URL missing host".to_owned(),
        )
    })?;

    let (host_for_dns, literal_ip) = match parsed_host {
        Host::Domain(dom) => {
            let clean = dom.trim_end_matches('.');
            if clean.is_empty() {
                return Err((ErrorCode::InvalidInput, "registry host is empty".to_owned()));
            }
            let lower = clean.to_ascii_lowercase();
            if BLOCKED_METADATA_HOSTS.contains(&lower.as_str())
                || lower.ends_with(".metadata.google.internal")
            {
                return Err((
                    ErrorCode::Forbidden,
                    format!("registry v2 blocked metadata hostname '{clean}'"),
                ));
            }
            if let Ok(ip) = clean.parse::<IpAddr>() {
                (clean.to_owned(), Some(ip))
            } else {
                (clean.to_owned(), None)
            }
        }
        Host::Ipv4(v4) => (v4.to_string(), Some(IpAddr::V4(v4))),
        Host::Ipv6(v6) => (v6.to_string(), Some(IpAddr::V6(v6))),
    };

    let host_for_reqwest = url.host_str().unwrap_or(host_for_dns.as_str()).to_owned();

    let resolved_addrs: Vec<SocketAddr> = match literal_ip {
        Some(ip) => vec![SocketAddr::new(ip, port)],
        None => {
            let lookup = tokio::time::timeout(
                REGISTRY_V2_HTTP_TIMEOUT,
                tokio::net::lookup_host((host_for_dns.as_str(), port)),
            )
            .await
            .map_err(|_| {
                (
                    ErrorCode::UpstreamTimeout,
                    format!("DNS resolution timed out for registry host '{host_for_dns}'"),
                )
            })?
            .map_err(|err| {
                (
                    ErrorCode::AgentUnreachable,
                    format!("DNS resolution failed for registry host '{host_for_dns}': {err}"),
                )
            })?;
            let addrs: Vec<SocketAddr> = lookup.take(16).collect();
            if addrs.is_empty() {
                return Err((
                    ErrorCode::AgentUnreachable,
                    format!("registry host '{host_for_dns}' resolved to zero addresses"),
                ));
            }
            addrs
        }
    };

    for addr in &resolved_addrs {
        let norm = normalize_ip_addr(addr.ip());
        if !is_allowed_edge_registry_ip(norm, allow_private_lan) {
            return Err((
                ErrorCode::Forbidden,
                format!("registry v2 target IP {norm} blocked by edge SSRF policy"),
            ));
        }
    }

    Ok(PinnedRegistryTarget {
        url,
        host_for_dns,
        host_for_reqwest,
        addrs: resolved_addrs,
    })
}

/// Returns `true` when `port` is a sensitive internal service or agent health port.
pub fn is_blocked_registry_port(port: u16, agent_health_port: u16) -> bool {
    port == 0 || port == agent_health_port || REGISTRY_V2_SENSITIVE_PORTS.contains(&port)
}

/// Strictly permits loopback (`127.0.0.0/8`, `::1`) or RFC1918 IPv4 when `allow_private_lan` is `true`.
/// Unconditionally blocks IMDS/link-local (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`), ULA,
/// CGNAT, unspecified, multicast, broadcast, documentation/reserved, and public internet IPs.
pub fn is_allowed_edge_registry_ip(ip: IpAddr, allow_private_lan: bool) -> bool {
    match normalize_ip_addr(ip) {
        IpAddr::V4(v4) => {
            if v4.is_loopback() {
                return true;
            }
            if v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.octets()[0] == 0
                || v4.octets()[0] >= 240
            {
                return false;
            }
            allow_private_lan && v4.is_private()
        }
        IpAddr::V6(v6) => {
            // Only IPv6 loopback (::1) is allowed; reject link-local (fe80::/10),
            // ULA including AWS IPv6 IMDS (fd00:ec2::254), unspecified, multicast, NAT64, and public IPv6.
            v6.is_loopback()
        }
    }
}

fn build_pinned_http_client(
    pinned: &PinnedRegistryTarget,
    tls_verify: bool,
) -> Result<Client, (ErrorCode, String)> {
    let mut builder = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(REGISTRY_V2_HTTP_TIMEOUT)
        .timeout(REGISTRY_V2_HTTP_TIMEOUT)
        .resolve_to_addrs(&pinned.host_for_reqwest, &pinned.addrs);

    if pinned.host_for_dns != pinned.host_for_reqwest {
        builder = builder.resolve_to_addrs(&pinned.host_for_dns, &pinned.addrs);
    }

    #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
    {
        if !tls_verify {
            builder = builder.danger_accept_invalid_certs(true);
        }
    }
    #[cfg(all(target_os = "windows", target_env = "gnu"))]
    {
        let _ = tls_verify;
    }

    builder.build().map_err(|err| {
        (
            ErrorCode::InternalError,
            format!("building registry v2 HTTP client failed: {err}"),
        )
    })
}

#[derive(Deserialize)]
struct CatalogResponseWire {
    #[serde(default)]
    repositories: Option<Vec<String>>,
}

async fn exec_catalog(
    ctx: &RequestCtx<'_>,
    limit: u16,
) -> Result<DockerRegistryV2Result, (ErrorCode, String)> {
    let effective_limit = usize::from(limit).clamp(1, MAX_REGISTRY_V2_ITEMS);
    let mut url = ctx.base_url.clone();
    url.set_path("/v2/_catalog");
    url.set_query(Some(&format!("n={}", effective_limit + 1)));

    let (resp, _token) = send_registry_get(ctx, &url, None, None).await?;
    let has_link_next = resp.headers().contains_key(LINK);
    let body = read_bounded_body(resp, MAX_REGISTRY_V2_BODY_BYTES).await?;

    let parsed: CatalogResponseWire = serde_json::from_slice(&body).map_err(|err| {
        (
            ErrorCode::InternalError,
            format!("invalid JSON from /v2/_catalog: {err}"),
        )
    })?;

    let mut repositories: Vec<String> = parsed
        .repositories
        .unwrap_or_default()
        .into_iter()
        .map(|r| sanitize_single_line(&r, 255))
        .filter(|r| !r.is_empty())
        .collect();
    let truncated = has_link_next || repositories.len() > effective_limit;
    repositories.truncate(effective_limit);

    Ok(DockerRegistryV2Result::Catalog {
        repositories,
        truncated,
    })
}

#[derive(Deserialize)]
struct TagsListResponseWire {
    #[serde(default)]
    tags: Option<Vec<String>>,
}

async fn exec_list_tags(
    ctx: &RequestCtx<'_>,
    repository: &str,
    limit: u16,
) -> Result<DockerRegistryV2Result, (ErrorCode, String)> {
    let effective_limit = usize::from(limit).clamp(1, MAX_REGISTRY_V2_ITEMS);
    let mut url = ctx.base_url.clone();
    url.set_path(&format!("/v2/{repository}/tags/list"));
    url.set_query(Some(&format!("n={}", effective_limit + 1)));

    let (resp, _token) = send_registry_get(ctx, &url, None, None).await?;
    let has_link_next = resp.headers().contains_key(LINK);
    let body = read_bounded_body(resp, MAX_REGISTRY_V2_BODY_BYTES).await?;

    let parsed: TagsListResponseWire = serde_json::from_slice(&body).map_err(|err| {
        (
            ErrorCode::InternalError,
            format!("invalid JSON from /v2/{repository}/tags/list: {err}"),
        )
    })?;

    let mut tags: Vec<String> = parsed
        .tags
        .unwrap_or_default()
        .into_iter()
        .map(|t| sanitize_single_line(&t, 128))
        .filter(|t| !t.is_empty())
        .collect();
    let truncated = has_link_next || tags.len() > effective_limit;
    tags.truncate(effective_limit);

    Ok(DockerRegistryV2Result::Tags {
        repository: repository.to_owned(),
        tags,
        truncated,
    })
}

async fn exec_inspect_manifest(
    ctx: &RequestCtx<'_>,
    repository: &str,
    reference: &str,
) -> Result<DockerRegistryV2Result, (ErrorCode, String)> {
    let mut url = ctx.base_url.clone();
    url.set_path(&format!("/v2/{repository}/manifests/{reference}"));
    url.set_query(None);

    let (resp, bearer_token) =
        send_registry_get(ctx, &url, Some(MANIFEST_ACCEPT_HEADER), None).await?;

    let header_digest = resp
        .headers()
        .get("docker-content-digest")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|d| !d.is_empty() && d.len() <= 128)
        .map(str::to_owned);
    let header_media_type = resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|ct| ct.split(';').next())
        .map(str::trim)
        .filter(|ct| !ct.is_empty())
        .map(str::to_owned);

    let body = read_bounded_body(resp, MAX_REGISTRY_V2_BODY_BYTES).await?;
    let digest =
        header_digest.unwrap_or_else(|| format!("sha256:{}", hex::encode(Sha256::digest(&body))));

    let doc: serde_json::Value = serde_json::from_slice(&body).map_err(|err| {
        (
            ErrorCode::InternalError,
            format!("invalid manifest JSON from registry v2: {err}"),
        )
    })?;

    let schema_version = doc
        .get("schemaVersion")
        .and_then(serde_json::Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .unwrap_or(2);
    let media_type = doc
        .get("mediaType")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or(header_media_type)
        .unwrap_or_else(|| "application/vnd.docker.distribution.manifest.v2+json".to_owned());

    let mut layers: Vec<RegistryLayerSummaryDto> = Vec::new();
    let mut total_size_bytes: u64 = 0;
    let mut layer_count: u32 = 0;
    let mut architecture: Option<String> = None;
    let mut os: Option<String> = None;

    if let Some(layer_arr) = doc.get("layers").and_then(serde_json::Value::as_array) {
        layer_count = u32::try_from(layer_arr.len()).unwrap_or(u32::MAX);
        for item in layer_arr {
            let size = item
                .get("size")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            total_size_bytes = total_size_bytes.saturating_add(size);
            if layers.len() < MAX_REGISTRY_V2_LAYERS {
                let l_digest = item
                    .get("digest")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let l_media = item
                    .get("mediaType")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                if !l_digest.is_empty() {
                    layers.push(RegistryLayerSummaryDto {
                        digest: sanitize_single_line(l_digest, 128),
                        media_type: sanitize_single_line(l_media, 256),
                        size_bytes: size,
                    });
                }
            }
        }

        if let Some(cfg_obj) = doc.get("config").and_then(serde_json::Value::as_object) {
            let cfg_size = cfg_obj
                .get("size")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            total_size_bytes = total_size_bytes.saturating_add(cfg_size);
            if cfg_size <= REGISTRY_V2_MAX_CONFIG_BLOB_BYTES as u64
                && let Some(cfg_digest) = cfg_obj.get("digest").and_then(serde_json::Value::as_str)
                && cfg_digest.starts_with("sha256:")
                && validate_oci_reference(cfg_digest).is_ok()
                && let Some((arch, image_os)) = fetch_config_platform(
                    ctx,
                    repository,
                    cfg_digest,
                    bearer_token.as_deref().map(String::as_str),
                )
                .await
            {
                architecture = arch;
                os = image_os;
            }
        }
    } else if let Some(manifests_arr) = doc.get("manifests").and_then(serde_json::Value::as_array) {
        layer_count = u32::try_from(manifests_arr.len()).unwrap_or(u32::MAX);
        for item in manifests_arr {
            let size = item
                .get("size")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            total_size_bytes = total_size_bytes.saturating_add(size);
            if architecture.is_none()
                && let Some(platform) = item.get("platform").and_then(serde_json::Value::as_object)
            {
                architecture = platform
                    .get("architecture")
                    .and_then(serde_json::Value::as_str)
                    .map(|s| sanitize_single_line(s, 64))
                    .filter(|s| !s.is_empty());
                os = platform
                    .get("os")
                    .and_then(serde_json::Value::as_str)
                    .map(|s| sanitize_single_line(s, 64))
                    .filter(|s| !s.is_empty());
            }
            if layers.len() < MAX_REGISTRY_V2_LAYERS {
                let m_digest = item
                    .get("digest")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let m_media = item
                    .get("mediaType")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                if !m_digest.is_empty() {
                    layers.push(RegistryLayerSummaryDto {
                        digest: sanitize_single_line(m_digest, 128),
                        media_type: sanitize_single_line(m_media, 256),
                        size_bytes: size,
                    });
                }
            }
        }
    }

    Ok(DockerRegistryV2Result::Manifest {
        repository: repository.to_owned(),
        reference: reference.to_owned(),
        digest: sanitize_single_line(&digest, 128),
        media_type: sanitize_single_line(&media_type, 256),
        schema_version,
        architecture,
        os,
        total_size_bytes,
        layer_count,
        layers,
    })
}

async fn fetch_config_platform(
    ctx: &RequestCtx<'_>,
    repository: &str,
    config_digest: &str,
    cached_bearer: Option<&str>,
) -> Option<(Option<String>, Option<String>)> {
    let mut url = ctx.base_url.clone();
    url.set_path(&format!("/v2/{repository}/blobs/{config_digest}"));
    url.set_query(None);

    let (resp, _token) = send_registry_get(ctx, &url, None, cached_bearer)
        .await
        .ok()?;
    let body = read_bounded_body(resp, REGISTRY_V2_MAX_CONFIG_BLOB_BYTES)
        .await
        .ok()?;
    let doc: serde_json::Value = serde_json::from_slice(&body).ok()?;
    let arch = doc
        .get("architecture")
        .and_then(serde_json::Value::as_str)
        .map(|s| sanitize_single_line(s, 64))
        .filter(|s| !s.is_empty());
    let image_os = doc
        .get("os")
        .and_then(serde_json::Value::as_str)
        .map(|s| sanitize_single_line(s, 64))
        .filter(|s| !s.is_empty());
    Some((arch, image_os))
}

async fn send_registry_get(
    ctx: &RequestCtx<'_>,
    url: &Url,
    accept_header: Option<&str>,
    cached_bearer: Option<&str>,
) -> Result<(Response, Option<Zeroizing<String>>), (ErrorCode, String)> {
    let initial_auth = match cached_bearer {
        Some(tok) => Some(Zeroizing::new(format!("Bearer {tok}"))),
        None => build_initial_auth_header(ctx.auth),
    };

    let resp = execute_single_get(
        ctx.client,
        url,
        accept_header,
        initial_auth.as_deref().map(String::as_str),
    )
    .await?;

    if resp.status().is_redirection() {
        return Err((
            ErrorCode::Forbidden,
            format!(
                "registry v2 returned HTTP {} redirect; redirects are forbidden by SSRF policy",
                resp.status().as_u16()
            ),
        ));
    }

    if resp.status() == StatusCode::UNAUTHORIZED
        && let Some(challenge) = resp
            .headers()
            .get(WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_bearer_challenge)
    {
        let token = exchange_bearer_token(ctx, &challenge).await?;
        let bearer_hdr = Zeroizing::new(format!("Bearer {}", token.as_str()));
        let retry_resp =
            execute_single_get(ctx.client, url, accept_header, Some(bearer_hdr.as_str())).await?;
        if retry_resp.status().is_redirection() {
            return Err((
                ErrorCode::Forbidden,
                format!(
                    "registry v2 returned HTTP {} redirect after auth; redirects are forbidden",
                    retry_resp.status().as_u16()
                ),
            ));
        }
        check_registry_status(retry_resp.status())?;
        return Ok((retry_resp, Some(token)));
    }

    check_registry_status(resp.status())?;
    Ok((resp, cached_bearer.map(|s| Zeroizing::new(s.to_owned()))))
}

async fn execute_single_get(
    client: &Client,
    url: &Url,
    accept_header: Option<&str>,
    auth_header: Option<&str>,
) -> Result<Response, (ErrorCode, String)> {
    let mut req = client.get(url.clone());
    if let Some(acc) = accept_header {
        req = req.header(ACCEPT, acc);
    }
    if let Some(auth_val) = auth_header {
        let mut hv = HeaderValue::from_str(auth_val).map_err(|_| {
            (
                ErrorCode::InvalidInput,
                "invalid Authorization header characters".to_owned(),
            )
        })?;
        hv.set_sensitive(true);
        req = req.header(AUTHORIZATION, hv);
    }
    req.send().await.map_err(|err| {
        if err.is_timeout() {
            (
                ErrorCode::UpstreamTimeout,
                format!("registry v2 request timed out: {err}"),
            )
        } else {
            (
                ErrorCode::AgentUnreachable,
                format!("registry v2 request failed: {err}"),
            )
        }
    })
}

fn check_registry_status(status: StatusCode) -> Result<(), (ErrorCode, String)> {
    if status.is_success() {
        return Ok(());
    }
    let code = match status {
        StatusCode::UNAUTHORIZED => ErrorCode::Unauthorized,
        StatusCode::FORBIDDEN => ErrorCode::Forbidden,
        StatusCode::NOT_FOUND => ErrorCode::NotFound,
        StatusCode::TOO_MANY_REQUESTS => ErrorCode::RateLimited,
        _ => ErrorCode::AgentUnreachable,
    };
    Err((
        code,
        format!("registry v2 returned HTTP {}", status.as_u16()),
    ))
}

fn build_initial_auth_header(auth: Option<&EphemeralRegistryAuth>) -> Option<Zeroizing<String>> {
    let auth = auth?;
    let secret = auth.secret.as_str();
    match auth
        .username
        .as_deref()
        .map(str::trim)
        .filter(|u| !u.is_empty())
    {
        Some(user) => {
            let raw = Zeroizing::new(format!("{user}:{secret}"));
            let encoded = Zeroizing::new(B64.encode(raw.as_bytes()));
            Some(Zeroizing::new(format!("Basic {}", encoded.as_str())))
        }
        None if !secret.is_empty() => Some(Zeroizing::new(format!("Bearer {secret}"))),
        None => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BearerChallenge {
    realm: String,
    service: Option<String>,
    scope: Option<String>,
}

/// Zero-regex parser for `WWW-Authenticate: Bearer realm="...",service="...",scope="..."`.
fn parse_bearer_challenge(header: &str) -> Option<BearerChallenge> {
    let trimmed = header.trim();
    if trimmed.len() < 7 || !trimmed[..7].eq_ignore_ascii_case("bearer ") {
        return None;
    }
    let rest = trimmed[7..].trim();
    let mut params: BTreeMap<String, String> = BTreeMap::new();
    let bytes = rest.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b',' || bytes[i] == b'\t') {
            i += 1;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' && bytes[i] != b',' {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            break;
        }
        let key = rest[key_start..i].trim().to_ascii_lowercase();
        i += 1; // skip '='
        if i >= bytes.len() {
            break;
        }
        let value = if bytes[i] == b'"' {
            i += 1;
            let mut val = String::new();
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                }
                val.push(bytes[i] as char);
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'"' {
                i += 1;
            }
            val
        } else {
            let val_start = i;
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            rest[val_start..i].trim().to_owned()
        };
        if !key.is_empty() {
            params.insert(key, value);
        }
    }

    let realm = params.remove("realm")?;
    if realm.is_empty() {
        return None;
    }
    Some(BearerChallenge {
        realm,
        service: params.remove("service").filter(|s| !s.is_empty()),
        scope: params.remove("scope").filter(|s| !s.is_empty()),
    })
}

#[derive(Deserialize)]
struct BearerTokenWire {
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
}

async fn exchange_bearer_token(
    ctx: &RequestCtx<'_>,
    challenge: &BearerChallenge,
) -> Result<Zeroizing<String>, (ErrorCode, String)> {
    // Reject HTTPS -> HTTP Bearer realm downgrade BEFORE any DNS resolution or socket I/O.
    if let Ok(parsed_realm) = Url::parse(challenge.realm.trim())
        && let Err(msg) =
            ensure_bearer_realm_https_if_required(ctx.base_url, &parsed_realm, ctx.tls_verify)
    {
        return Err((ErrorCode::Forbidden, msg));
    }

    // Re-validate realm URL against the EXACT SAME SSRF + sensitive-port + Policy::none() guard.
    let pinned_realm = validate_and_pin_registry_url(
        &challenge.realm,
        ctx.allow_private_lan,
        ctx.agent_health_port,
    )
    .await?;

    if let Err(msg) =
        ensure_bearer_realm_https_if_required(ctx.base_url, &pinned_realm.url, ctx.tls_verify)
    {
        return Err((ErrorCode::Forbidden, msg));
    }

    let mut realm_url = pinned_realm.url.clone();
    {
        let mut pairs = realm_url.query_pairs_mut();
        if let Some(ref svc) = challenge.service {
            pairs.append_pair("service", svc);
        }
        if let Some(ref scope) = challenge.scope {
            pairs.append_pair("scope", scope);
        }
    }

    let realm_client = build_pinned_http_client(&pinned_realm, ctx.tls_verify)?;
    let basic_auth = build_initial_auth_header(ctx.auth);
    let resp = execute_single_get(
        &realm_client,
        &realm_url,
        None,
        basic_auth.as_deref().map(String::as_str),
    )
    .await?;

    if resp.status().is_redirection() {
        return Err((
            ErrorCode::Forbidden,
            "registry v2 bearer realm returned redirect; redirects are forbidden by SSRF policy"
                .to_owned(),
        ));
    }
    check_registry_status(resp.status())?;

    let body = read_bounded_body(resp, REGISTRY_V2_MAX_TOKEN_BODY_BYTES).await?;
    let parsed: BearerTokenWire = serde_json::from_slice(&body).map_err(|err| {
        (
            ErrorCode::Unauthorized,
            format!("invalid JSON from registry bearer realm: {err}"),
        )
    })?;
    let raw_tok = parsed
        .token
        .or(parsed.access_token)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            (
                ErrorCode::Unauthorized,
                "registry bearer realm response omitted token".to_owned(),
            )
        })?;
    Ok(Zeroizing::new(raw_tok))
}

async fn read_bounded_body(
    mut resp: Response,
    max_bytes: usize,
) -> Result<Vec<u8>, (ErrorCode, String)> {
    let mut buf = Vec::with_capacity(4096.min(max_bytes));
    while let Some(chunk) = resp.chunk().await.map_err(|err| {
        if err.is_timeout() {
            (
                ErrorCode::UpstreamTimeout,
                format!("timed out reading registry v2 response body: {err}"),
            )
        } else {
            (
                ErrorCode::AgentUnreachable,
                format!("error reading registry v2 response body: {err}"),
            )
        }
    })? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err((
                ErrorCode::InvalidInput,
                format!("registry v2 response body exceeded {max_bytes} byte cap"),
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

fn scrub_registry_err(msg: &str, secret: Option<&str>) -> String {
    let mut scrubbed = InStreamRedactor::redact_str(msg);
    if let Some(sec) = secret
        && !sec.is_empty()
    {
        scrubbed = scrubbed.replace(sec, "[REDACTED]");
    }
    sanitize_single_line(&scrubbed, 512)
}
