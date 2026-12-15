//! Outbound-only Kubernetes API NAT relay (`AgentCommand::K8sApiProxy`) with DNS-pinned SSRF guard,
//! strict TLS CA / mTLS pinning, bounded streaming/gzip framing, and jailed in-cluster ServiceAccount auth.

use std::fs::{self, File};
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::k8s_relay::MAX_K8S_PROXY_HEADER_BYTES;
use common::{
    AgentResponse, ErrorCode, InStreamRedactor, IpCidr, K8sApiProxyRequest, K8sApiProxyResponse,
    MAX_K8S_PROXY_REQUEST_BODY_BYTES, MAX_K8S_PROXY_RESPONSE_BODY_BYTES, is_blocked_domain,
    is_in_cluster_k8s_host, is_ssrf_blocked_ip,
};
use flate2::Compression;
use flate2::write::GzEncoder;
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderValue};
use reqwest::{Client, Method, Url};
use tokio::sync::Semaphore;
use url::Host;
use zeroize::Zeroizing;

use crate::config::AgentConfig;
use crate::config::zero_ssh::DEFAULT_ADMIN_KUBECONFIG_PATH;
use crate::k8s_kubeconfig::DEFAULT_K8S_PKI_ROOT;
#[cfg(not(any(test, feature = "test-support")))]
use crate::k8s_kubeconfig::load_host_local_kubeconfig;
#[cfg(any(test, feature = "test-support"))]
use crate::k8s_kubeconfig::load_host_local_kubeconfig_for_tests;

pub const MAX_CONCURRENT_K8S_PROXY: usize = 8;
pub const K8S_RELAY_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
pub const K8S_RELAY_TOTAL_TIMEOUT: Duration = Duration::from_secs(8);
pub const ALLOWED_K8S_API_PORTS: [u16; 4] = [443, 6443, 8443, 10443];
pub const MAX_RAW_K8S_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
pub const K8S_GZIP_THRESHOLD_BYTES: usize = 64 * 1024;

const MAX_SA_TOKEN_BYTES: usize = common::k8s_relay::MAX_K8S_PROXY_TOKEN_BYTES;
const MAX_SA_CA_BYTES: usize = common::k8s_relay::MAX_K8S_PROXY_PEM_BYTES;

const IN_CLUSTER_RFC1918_CIDRS: [IpCidr; 3] = [
    IpCidr {
        addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
        prefix_len: 8,
    },
    IpCidr {
        addr: IpAddr::V4(Ipv4Addr::new(172, 16, 0, 0)),
        prefix_len: 12,
    },
    IpCidr {
        addr: IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)),
        prefix_len: 16,
    },
];

/// Runtime security policy governing `AgentCommand::K8sApiProxy` execution on an edge agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct K8sRelayConfig {
    pub allow_cidrs: Vec<IpCidr>,
    pub in_cluster: bool,
    pub sa_dir: PathBuf,
    pub allow_host_local_kubeconfig: bool,
    pub host_kubeconfig_path: PathBuf,
    pub host_pki_dir: PathBuf,
    #[cfg(any(test, feature = "test-support"))]
    allow_loopback_for_tests: bool,
}

impl K8sRelayConfig {
    /// Builds production fail-closed relay configuration strictly from `AgentConfig`.
    pub fn from_agent_config(cfg: &AgentConfig) -> Self {
        Self::new(
            cfg.k8s_allow_cidrs.clone(),
            cfg.k8s_in_cluster,
            cfg.k8s_sa_dir.clone(),
        )
        .with_host_kubeconfig(
            cfg.zero_ssh.allow_host_local_kubeconfig,
            cfg.zero_ssh.admin_kubeconfig_path.clone(),
        )
        .with_host_pki_dir(cfg.k8s_rescue.pki_dir.clone())
    }

    /// Builds a production fail-closed [`K8sRelayConfig`] (loopback HTTP/ephemeral ports disabled).
    pub fn new(allow_cidrs: Vec<IpCidr>, in_cluster: bool, sa_dir: PathBuf) -> Self {
        Self {
            allow_cidrs,
            in_cluster,
            sa_dir,
            allow_host_local_kubeconfig: false,
            host_kubeconfig_path: PathBuf::from(DEFAULT_ADMIN_KUBECONFIG_PATH),
            host_pki_dir: PathBuf::from(DEFAULT_K8S_PKI_ROOT),
            #[cfg(any(test, feature = "test-support"))]
            allow_loopback_for_tests: false,
        }
    }

    /// Configures host-local kubeconfig relay permission and path (`/etc/kubernetes/admin.conf`).
    pub fn with_host_kubeconfig(mut self, allow: bool, path: PathBuf) -> Self {
        self.allow_host_local_kubeconfig = allow;
        self.host_kubeconfig_path = path;
        self
    }

    /// Configures the PKI root directory confining file-based kubeconfig cert/key references.
    pub fn with_host_pki_dir(mut self, pki_dir: PathBuf) -> Self {
        self.host_pki_dir = pki_dir;
        self
    }

    /// Test-only helper enabling loopback (`127.0.0.1` / `::1`) HTTP and ephemeral TLS ports while keeping IMDS/private SSRF blocks intact.
    #[cfg(any(test, feature = "test-support"))]
    pub fn for_tests_with_loopback(
        allow_cidrs: Vec<IpCidr>,
        in_cluster: bool,
        sa_dir: PathBuf,
    ) -> Self {
        Self {
            allow_cidrs,
            in_cluster,
            sa_dir,
            allow_host_local_kubeconfig: false,
            host_kubeconfig_path: PathBuf::from(DEFAULT_ADMIN_KUBECONFIG_PATH),
            host_pki_dir: PathBuf::from(DEFAULT_K8S_PKI_ROOT),
            allow_loopback_for_tests: true,
        }
    }

    const fn allow_loopback_tests(&self) -> bool {
        #[cfg(any(test, feature = "test-support"))]
        {
            self.allow_loopback_for_tests
        }
        #[cfg(not(any(test, feature = "test-support")))]
        {
            false
        }
    }
}

/// Bounded outbound-only Kubernetes API proxy engine (`Semaphore(8)`, `2s` DNS/connect, `8s` total deadline).
#[derive(Clone, Debug)]
pub struct K8sRelayProxy {
    cfg: K8sRelayConfig,
    sem: Arc<Semaphore>,
}

impl K8sRelayProxy {
    pub fn new(cfg: K8sRelayConfig) -> Self {
        Self {
            cfg,
            sem: Arc::new(Semaphore::new(MAX_CONCURRENT_K8S_PROXY)),
        }
    }

    pub fn config(&self) -> &K8sRelayConfig {
        &self.cfg
    }

    /// Validates, SSRF-pins, and executes one `K8sApiProxyRequest` within bounded concurrency and deadlines.
    #[tracing::instrument(skip(self, req), fields(method = %req.method, path = %req.path_and_query, in_cluster = req.use_in_cluster_sa, host_kubeconfig = req.use_host_local_kubeconfig))]
    pub async fn execute(&self, req: K8sApiProxyRequest) -> AgentResponse {
        self.execute_with_lease(req, false).await
    }

    /// Executes one `K8sApiProxyRequest`, honoring an optional signed `K8sLocalRelay` capability lease.
    #[tracing::instrument(skip(self, req), fields(method = %req.method, path = %req.path_and_query, in_cluster = req.use_in_cluster_sa, host_kubeconfig = req.use_host_local_kubeconfig, lease = allow_host_local_lease))]
    pub async fn execute_with_lease(
        &self,
        req: K8sApiProxyRequest,
        allow_host_local_lease: bool,
    ) -> AgentResponse {
        match self.execute_inner(req, allow_host_local_lease).await {
            Ok(resp) => AgentResponse::K8sApiProxied(resp),
            Err(err) => err.into_agent_response(),
        }
    }

    async fn execute_inner(
        &self,
        req: K8sApiProxyRequest,
        allow_host_local_lease: bool,
    ) -> Result<K8sApiProxyResponse, RelayError> {
        req.validate()
            .map_err(|err| RelayError::invalid_input(err.to_string(), None))?;

        if req.use_in_cluster_sa && !self.cfg.in_cluster {
            return Err(RelayError::forbidden(
                "in-cluster ServiceAccount auth is disabled (AGENT_K8S_IN_CLUSTER=false)",
            ));
        }

        let (
            effective_url,
            effective_ca_owned,
            effective_cert_owned,
            effective_key_owned,
            effective_token,
        ) = if req.use_host_local_kubeconfig {
            if !allow_host_local_lease && !self.cfg.allow_host_local_kubeconfig {
                return Err(RelayError::forbidden(
                    "host_local_kubeconfig relay requires a signed K8sLocalRelay lease or AGENT_K8S_ALLOW_HOST_KUBECONFIG=true",
                ));
            }
            let kc_path = self.cfg.host_kubeconfig_path.clone();
            let pki_dir = self.cfg.host_pki_dir.clone();
            #[cfg(any(test, feature = "test-support"))]
            let allow_ephemeral = self.cfg.allow_loopback_tests();
            let creds = tokio::task::spawn_blocking(move || {
                #[cfg(any(test, feature = "test-support"))]
                {
                    load_host_local_kubeconfig_for_tests(&kc_path, &pki_dir, allow_ephemeral)
                }
                #[cfg(not(any(test, feature = "test-support")))]
                {
                    load_host_local_kubeconfig(&kc_path, &pki_dir)
                }
            })
            .await
            .map_err(|err| {
                RelayError::internal(format!("reading host local kubeconfig failed: {err}"), None)
            })?
            .map_err(|msg| {
                if msg.contains("SSRF") {
                    RelayError::forbidden(msg)
                } else {
                    RelayError::invalid_input(msg, None)
                }
            })?;
            (
                creds.server_url,
                creds.ca_pem,
                creds.client_cert_pem,
                creds.client_key_pem,
                creds.bearer_token,
            )
        } else if req.use_in_cluster_sa {
            let sa_dir = self.cfg.sa_dir.clone();
            let req_has_ca = req.ca_pem.is_some();
            let creds =
                tokio::task::spawn_blocking(move || read_sa_dir_credentials(&sa_dir, req_has_ca))
                    .await
                    .map_err(|err| {
                        RelayError::invalid_input(
                            format!("reading in-cluster ServiceAccount failed: {err}"),
                            None,
                        )
                    })??;
            (
                req.api_server_url.clone(),
                req.ca_pem.clone().or(creds.ca_pem),
                req.client_cert_pem.clone(),
                req.client_key_pem.clone(),
                Some(creds.token),
            )
        } else {
            (
                req.api_server_url.clone(),
                req.ca_pem.clone(),
                req.client_cert_pem.clone(),
                req.client_key_pem.clone(),
                req.bearer_token.clone(),
            )
        };

        let target = parse_and_validate_target(&effective_url, &req.path_and_query, &self.cfg)?;

        if let Some(ca_pem) = effective_ca_owned.as_deref() {
            validate_ca_pem(ca_pem)?;
        }
        if let (Some(cert_pem), Some(key_pem)) = (
            effective_cert_owned.as_deref(),
            effective_key_owned.as_ref(),
        ) {
            validate_client_cert_and_key_pem(cert_pem, key_pem)?;
        }

        let req_body = decode_request_body(req.body_b64.as_deref())?;
        let effective_ca = effective_ca_owned.as_deref();
        let token_for_scrub = effective_token.as_ref().map(|z| z.as_str().to_owned());

        let deadline_fut = tokio::time::timeout(K8S_RELAY_TOTAL_TIMEOUT, async {
            let permit = Arc::clone(&self.sem).acquire_owned().await.map_err(|_| {
                RelayError::internal("k8s proxy concurrency semaphore closed", None)
            })?;

            let pinned_addrs = resolve_and_validate_target(
                &target,
                &self.cfg,
                req.use_in_cluster_sa,
                req.use_host_local_kubeconfig,
            )
            .await?;

            #[cfg(all(target_os = "windows", target_env = "gnu"))]
            if target.scheme_https {
                return Err(RelayError::invalid_input(
                    "Kubernetes API relay HTTPS TLS requires non-windows-gnu build",
                    token_for_scrub.as_deref(),
                ));
            }

            let client = build_pinned_reqwest_client(
                &target,
                &pinned_addrs,
                effective_ca,
                effective_cert_owned.as_deref(),
                effective_key_owned.as_ref(),
                token_for_scrub.as_deref(),
            )?;

            let method = Method::from_bytes(req.method.as_bytes()).map_err(|err| {
                RelayError::invalid_input(format!("invalid HTTP method: {err}"), None)
            })?;

            let mut rb = client.request(method, target.full_url.clone());
            if let Some(ref tok) = effective_token {
                let mut bearer_val = Zeroizing::new(format!("Bearer {}", tok.trim()));
                let hdr = HeaderValue::from_str(&bearer_val).map_err(|_| {
                    RelayError::invalid_input(
                        "bearer token contains invalid HTTP header bytes",
                        token_for_scrub.as_deref(),
                    )
                })?;
                bearer_val.clear();
                rb = rb.header(AUTHORIZATION, hdr);
            }
            if let Some(ref ct) = req.content_type {
                let hdr = HeaderValue::from_str(ct.trim())
                    .map_err(|_| RelayError::invalid_input("invalid content_type header", None))?;
                rb = rb.header(CONTENT_TYPE, hdr);
            }
            if let Some(ref acc) = req.accept {
                let hdr = HeaderValue::from_str(acc.trim())
                    .map_err(|_| RelayError::invalid_input("invalid accept header", None))?;
                rb = rb.header(ACCEPT, hdr);
            }
            if !req_body.is_empty() {
                rb = rb.body(req_body);
            }

            let mut resp = rb.send().await.map_err(|err| {
                if err.is_timeout() {
                    RelayError::upstream_timeout(
                        format!("k8s API request timed out: {err}"),
                        token_for_scrub.as_deref(),
                    )
                } else {
                    RelayError::agent_unreachable(
                        format!("k8s API request failed: {err}"),
                        token_for_scrub.as_deref(),
                    )
                }
            })?;

            let status = resp.status().as_u16();
            let content_type = resp
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .and_then(sanitize_response_content_type);

            if let Some(len) = resp.content_length()
                && len > MAX_RAW_K8S_RESPONSE_BYTES as u64
            {
                return Err(RelayError::invalid_input(
                    format!("k8s API response content-length {len} exceeds 4 MiB limit"),
                    token_for_scrub.as_deref(),
                ));
            }

            let mut raw_body = Vec::new();
            while let Some(chunk) = resp.chunk().await.map_err(|err| {
                if err.is_timeout() {
                    RelayError::upstream_timeout(
                        format!("k8s API response stream timed out: {err}"),
                        token_for_scrub.as_deref(),
                    )
                } else {
                    RelayError::agent_unreachable(
                        format!("k8s API response stream error: {err}"),
                        token_for_scrub.as_deref(),
                    )
                }
            })? {
                if raw_body.len().saturating_add(chunk.len()) > MAX_RAW_K8S_RESPONSE_BYTES {
                    return Err(RelayError::invalid_input(
                        "k8s API response exceeded 4 MiB safety limit",
                        token_for_scrub.as_deref(),
                    ));
                }
                raw_body.extend_from_slice(&chunk);
            }

            drop(permit);

            let (body_b64, is_gzip) = encode_bounded_response_body(raw_body).await?;
            let proxy_resp = K8sApiProxyResponse {
                status,
                content_type,
                body_b64,
                is_gzip,
            };
            proxy_resp.validate().map_err(|err| {
                RelayError::invalid_input(err.to_string(), token_for_scrub.as_deref())
            })?;
            Ok(proxy_resp)
        });

        deadline_fut.await.map_err(|_| {
            RelayError::upstream_timeout(
                "k8s API relay exceeded 8s total request deadline",
                token_for_scrub.as_deref(),
            )
        })?
    }
}

#[derive(Debug)]
struct RelayError {
    code: ErrorCode,
    message: String,
}

impl RelayError {
    fn invalid_input(msg: impl Into<String>, token: Option<&str>) -> Self {
        Self {
            code: ErrorCode::InvalidInput,
            message: scrub_error(&msg.into(), token),
        }
    }

    fn forbidden(msg: impl Into<String>) -> Self {
        Self {
            code: ErrorCode::Forbidden,
            message: scrub_error(&msg.into(), None),
        }
    }

    fn agent_unreachable(msg: impl Into<String>, token: Option<&str>) -> Self {
        Self {
            code: ErrorCode::AgentUnreachable,
            message: scrub_error(&msg.into(), token),
        }
    }

    fn upstream_timeout(msg: impl Into<String>, token: Option<&str>) -> Self {
        Self {
            code: ErrorCode::UpstreamTimeout,
            message: scrub_error(&msg.into(), token),
        }
    }

    fn internal(msg: impl Into<String>, token: Option<&str>) -> Self {
        Self {
            code: ErrorCode::InternalError,
            message: scrub_error(&msg.into(), token),
        }
    }

    fn into_agent_response(self) -> AgentResponse {
        AgentResponse::Error {
            code: self.code,
            message: self.message,
        }
    }
}

fn scrub_error(raw: &str, token: Option<&str>) -> String {
    let mut msg = InStreamRedactor::redact_str(raw);
    if let Some(tok) = token {
        let trimmed = tok.trim();
        if !trimmed.is_empty() {
            msg = msg.replace(trimmed, "[REDACTED]");
        }
    }
    if msg.len() > 512 {
        let mut end = 512;
        while !msg.is_char_boundary(end) {
            end -= 1;
        }
        msg.truncate(end);
    }
    msg
}

struct ParsedTarget {
    #[cfg_attr(not(all(target_os = "windows", target_env = "gnu")), allow(dead_code))]
    scheme_https: bool,
    host_for_dns: String,
    host_for_reqwest: String,
    port: u16,
    literal_ip: Option<IpAddr>,
    is_in_cluster_host: bool,
    is_loopback_target: bool,
    full_url: Url,
}

fn parse_and_validate_target(
    api_server_url: &str,
    path_and_query: &str,
    cfg: &K8sRelayConfig,
) -> Result<ParsedTarget, RelayError> {
    let trimmed = api_server_url.trim();
    let url = Url::parse(trimmed)
        .map_err(|err| RelayError::invalid_input(format!("invalid api_server_url: {err}"), None))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(RelayError::forbidden(
            "api_server_url userinfo credentials are forbidden",
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(RelayError::invalid_input(
            "api_server_url must not contain query or fragment",
            None,
        ));
    }
    if url.path().contains("..") || url.path().contains('\\') {
        return Err(RelayError::invalid_input(
            "api_server_url path contains forbidden traversal sequence",
            None,
        ));
    }

    let host_parsed = url
        .host()
        .ok_or_else(|| RelayError::invalid_input("api_server_url missing host", None))?;
    let port = url
        .port_or_known_default()
        .filter(|&p| p != 0)
        .ok_or_else(|| RelayError::invalid_input("api_server_url missing valid port", None))?;

    let (host_for_dns, literal_ip, is_loopback_target) = match host_parsed {
        Host::Domain(dom) => {
            let clean = dom.trim_end_matches('.');
            if let Ok(ip) = clean.parse::<IpAddr>() {
                (clean.to_owned(), Some(ip), is_loopback_ip(ip))
            } else {
                (clean.to_owned(), None, is_loopback_domain(clean))
            }
        }
        Host::Ipv4(v4) => {
            let ip = IpAddr::V4(v4);
            (v4.to_string(), Some(ip), v4.is_loopback())
        }
        Host::Ipv6(v6) => {
            let ip = IpAddr::V6(v6);
            (v6.to_string(), Some(ip), is_loopback_ip(ip))
        }
    };

    let host_for_reqwest = url.host_str().unwrap_or(host_for_dns.as_str()).to_owned();
    let is_in_cluster_host = literal_ip.is_none() && is_in_cluster_k8s_host(&host_for_dns);
    let allow_loopback = cfg.allow_loopback_tests();

    let scheme_https = match url.scheme() {
        "https" => true,
        "http" if allow_loopback && is_loopback_target => false,
        "http" => {
            return Err(RelayError::invalid_input(
                "k8s proxy api_server_url must use https://",
                None,
            ));
        }
        other => {
            return Err(RelayError::invalid_input(
                format!("unsupported api_server_url scheme '{other}'"),
                None,
            ));
        }
    };

    if is_in_cluster_host {
        if port != 443 && port != 6443 {
            return Err(RelayError::forbidden(format!(
                "in-cluster Kubernetes endpoint port {port} must be 443 or 6443"
            )));
        }
        if !cfg.in_cluster && cfg.allow_cidrs.is_empty() {
            return Err(RelayError::forbidden(
                "in-cluster Kubernetes endpoint is disabled (AGENT_K8S_IN_CLUSTER=false)",
            ));
        }
    } else if !(ALLOWED_K8S_API_PORTS.contains(&port) || (allow_loopback && is_loopback_target)) {
        return Err(RelayError::forbidden(format!(
            "port {port} is not permitted for Kubernetes API relay"
        )));
    }

    if !is_in_cluster_host
        && literal_ip.is_none()
        && !(allow_loopback && is_loopback_target)
        && is_blocked_domain(&host_for_dns)
    {
        return Err(RelayError::forbidden(format!(
            "internal hostname '{host_for_dns}' is blocked by SSRF policy"
        )));
    }

    let authority = match host_parsed {
        Host::Ipv6(_) => format!("[{host_for_dns}]:{port}"),
        _ => format!("{host_for_dns}:{port}"),
    };
    let base_path = url.path().trim_end_matches('/');
    let full_url_str = format!("{}://{authority}{base_path}{path_and_query}", url.scheme());
    let full_url = Url::parse(&full_url_str)
        .map_err(|err| RelayError::invalid_input(format!("invalid target K8s URL: {err}"), None))?;

    Ok(ParsedTarget {
        scheme_https,
        host_for_dns,
        host_for_reqwest,
        port,
        literal_ip,
        is_in_cluster_host,
        is_loopback_target,
        full_url,
    })
}

async fn resolve_and_validate_target(
    target: &ParsedTarget,
    cfg: &K8sRelayConfig,
    use_in_cluster_sa: bool,
    use_host_local_kubeconfig: bool,
) -> Result<Vec<SocketAddr>, RelayError> {
    if let Some(ip) = target.literal_ip {
        validate_resolved_ip(
            ip,
            target,
            cfg,
            use_in_cluster_sa,
            use_host_local_kubeconfig,
        )?;
        return Ok(vec![SocketAddr::new(ip, target.port)]);
    }
    if use_host_local_kubeconfig {
        return Err(RelayError::forbidden(
            "host_local_kubeconfig server must be a literal loopback or RFC1918 IP",
        ));
    }

    let lookup = tokio::time::timeout(
        K8S_RELAY_CONNECT_TIMEOUT,
        tokio::net::lookup_host((target.host_for_dns.as_str(), target.port)),
    )
    .await
    .map_err(|_| {
        RelayError::upstream_timeout("DNS lookup for Kubernetes API endpoint timed out", None)
    })?
    .map_err(|err| {
        RelayError::agent_unreachable(
            format!("failed to resolve Kubernetes API hostname: {err}"),
            None,
        )
    })?;

    let addrs: Vec<SocketAddr> = lookup.collect();
    if addrs.is_empty() {
        return Err(RelayError::agent_unreachable(
            "Kubernetes API hostname resolved to zero addresses",
            None,
        ));
    }
    for addr in &addrs {
        validate_resolved_ip(
            addr.ip(),
            target,
            cfg,
            use_in_cluster_sa,
            use_host_local_kubeconfig,
        )?;
    }
    Ok(addrs)
}

fn validate_resolved_ip(
    ip: IpAddr,
    target: &ParsedTarget,
    cfg: &K8sRelayConfig,
    use_in_cluster_sa: bool,
    use_host_local_kubeconfig: bool,
) -> Result<(), RelayError> {
    if use_host_local_kubeconfig {
        let is_rfc1918 = IN_CLUSTER_RFC1918_CIDRS.iter().any(|c| c.contains(ip));
        if target.literal_ip.is_some() && (is_loopback_ip(ip) || is_rfc1918) {
            return Ok(());
        }
        return Err(RelayError::forbidden(format!(
            "host_local_kubeconfig IP {ip} is outside loopback and RFC1918 private LAN scope"
        )));
    }
    let allow_loopback = cfg.allow_loopback_tests() && target.is_loopback_target;
    if allow_loopback {
        let blocked = if target.literal_ip.is_none() && !is_loopback_ip(ip) {
            true
        } else if is_loopback_ip(ip) {
            false
        } else {
            is_ssrf_blocked_ip(ip, &cfg.allow_cidrs)
        };
        if blocked {
            return Err(RelayError::forbidden(format!(
                "target IP {ip} is blocked by SSRF policy"
            )));
        }
        return Ok(());
    }

    if target.is_in_cluster_host {
        if cfg.in_cluster && use_in_cluster_sa {
            let mut effective =
                Vec::with_capacity(cfg.allow_cidrs.len() + IN_CLUSTER_RFC1918_CIDRS.len());
            effective.extend_from_slice(&cfg.allow_cidrs);
            effective.extend_from_slice(&IN_CLUSTER_RFC1918_CIDRS);
            if is_ssrf_blocked_ip(ip, &effective) {
                return Err(RelayError::forbidden(format!(
                    "resolved in-cluster Kubernetes IP {ip} is blocked by SSRF policy"
                )));
            }
            return Ok(());
        }
        let explicitly_allowed = cfg.allow_cidrs.iter().any(|c| c.contains(ip));
        if !explicitly_allowed || is_ssrf_blocked_ip(ip, &cfg.allow_cidrs) {
            return Err(RelayError::forbidden(format!(
                "in-cluster Kubernetes endpoint resolved IP {ip} is not permitted by AGENT_K8S_ALLOW_CIDRS"
            )));
        }
        return Ok(());
    }

    if is_ssrf_blocked_ip(ip, &cfg.allow_cidrs) {
        return Err(RelayError::forbidden(format!(
            "target IP {ip} is blocked by SSRF policy (set AGENT_K8S_ALLOW_CIDRS for private clusters)"
        )));
    }
    Ok(())
}

#[cfg(not(all(target_os = "windows", target_env = "gnu")))]
fn build_pinned_reqwest_client(
    target: &ParsedTarget,
    pinned_addrs: &[SocketAddr],
    effective_ca_pem: Option<&str>,
    client_cert_pem: Option<&str>,
    client_key_pem: Option<&Zeroizing<String>>,
    token_for_scrub: Option<&str>,
) -> Result<Client, RelayError> {
    let mut builder = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(K8S_RELAY_CONNECT_TIMEOUT)
        .timeout(K8S_RELAY_TOTAL_TIMEOUT)
        .resolve_to_addrs(&target.host_for_reqwest, pinned_addrs);
    if target.host_for_dns != target.host_for_reqwest {
        builder = builder.resolve_to_addrs(&target.host_for_dns, pinned_addrs);
    }

    if let Some(ca_pem) = effective_ca_pem {
        builder = builder.tls_built_in_root_certs(false);
        let certs = reqwest::Certificate::from_pem_bundle(ca_pem.as_bytes()).map_err(|err| {
            RelayError::invalid_input(
                format!("invalid CA certificate PEM: {err}"),
                token_for_scrub,
            )
        })?;
        if certs.is_empty() {
            return Err(RelayError::invalid_input(
                "ca_pem contains no X.509 certificates",
                token_for_scrub,
            ));
        }
        for cert in certs {
            builder = builder.add_root_certificate(cert);
        }
    }

    if let (Some(cert_pem), Some(key_pem)) = (client_cert_pem, client_key_pem) {
        let mut combined = Zeroizing::new(Vec::with_capacity(cert_pem.len() + key_pem.len() + 2));
        combined.extend_from_slice(cert_pem.as_bytes());
        if !cert_pem.ends_with('\n') {
            combined.push(b'\n');
        }
        combined.extend_from_slice(key_pem.as_bytes());
        let identity = reqwest::Identity::from_pem(&combined).map_err(|err| {
            RelayError::invalid_input(
                format!("invalid mTLS client certificate or key PEM: {err}"),
                token_for_scrub,
            )
        })?;
        builder = builder.identity(identity);
    }

    builder.build().map_err(|err| {
        RelayError::internal(
            format!("failed building pinned k8s HTTP client: {err}"),
            token_for_scrub,
        )
    })
}

#[cfg(all(target_os = "windows", target_env = "gnu"))]
fn build_pinned_reqwest_client(
    target: &ParsedTarget,
    pinned_addrs: &[SocketAddr],
    _effective_ca_pem: Option<&str>,
    _client_cert_pem: Option<&str>,
    _client_key_pem: Option<&Zeroizing<String>>,
    token_for_scrub: Option<&str>,
) -> Result<Client, RelayError> {
    let mut builder = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(K8S_RELAY_CONNECT_TIMEOUT)
        .timeout(K8S_RELAY_TOTAL_TIMEOUT)
        .resolve_to_addrs(&target.host_for_reqwest, pinned_addrs);
    if target.host_for_dns != target.host_for_reqwest {
        builder = builder.resolve_to_addrs(&target.host_for_dns, pinned_addrs);
    }
    builder.build().map_err(|err| {
        RelayError::internal(
            format!("failed building pinned k8s HTTP client: {err}"),
            token_for_scrub,
        )
    })
}

struct ServiceAccountCreds {
    token: Zeroizing<String>,
    ca_pem: Option<String>,
}

fn read_sa_dir_credentials(
    sa_dir: &Path,
    req_has_ca: bool,
) -> Result<ServiceAccountCreds, RelayError> {
    let sa_meta = fs::symlink_metadata(sa_dir).map_err(|err| {
        RelayError::forbidden(format!(
            "in-cluster ServiceAccount dir {} unavailable: {err}",
            sa_dir.display()
        ))
    })?;
    if !sa_meta.is_dir() {
        return Err(RelayError::forbidden(format!(
            "AGENT_K8S_SA_DIR {} is not a directory",
            sa_dir.display()
        )));
    }
    let canon_dir = fs::canonicalize(sa_dir).map_err(|err| {
        RelayError::forbidden(format!(
            "failed canonicalizing AGENT_K8S_SA_DIR {}: {err}",
            sa_dir.display()
        ))
    })?;

    let token_bytes = read_contained_sa_file(sa_dir, &canon_dir, "token", MAX_SA_TOKEN_BYTES)?;
    let raw_token = std::str::from_utf8(&token_bytes)
        .map_err(|_| RelayError::invalid_input("ServiceAccount token must be valid UTF-8", None))?;
    let trimmed = raw_token.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_SA_TOKEN_BYTES
        || trimmed.chars().any(char::is_control)
    {
        return Err(RelayError::invalid_input(
            "ServiceAccount token must be printable, non-empty, and <= 16 KiB",
            None,
        ));
    }
    let token = Zeroizing::new(trimmed.to_owned());

    let ca_path = sa_dir.join("ca.crt");
    let ca_pem = match fs::symlink_metadata(&ca_path) {
        Ok(_) => {
            let ca_bytes = read_contained_sa_file(sa_dir, &canon_dir, "ca.crt", MAX_SA_CA_BYTES)?;
            let ca_str = String::from_utf8(ca_bytes.to_vec()).map_err(|_| {
                RelayError::invalid_input("ServiceAccount ca.crt must be valid UTF-8", None)
            })?;
            validate_ca_pem(&ca_str)?;
            Some(ca_str)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if req_has_ca {
                None
            } else {
                return Err(RelayError::forbidden(
                    "in-cluster ServiceAccount ca.crt not found in AGENT_K8S_SA_DIR",
                ));
            }
        }
        Err(err) => {
            return Err(RelayError::forbidden(format!(
                "failed inspecting ServiceAccount ca.crt: {err}"
            )));
        }
    };

    Ok(ServiceAccountCreds { token, ca_pem })
}

fn read_contained_sa_file(
    sa_dir: &Path,
    canon_dir: &Path,
    file_name: &str,
    max_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, RelayError> {
    let candidate = sa_dir.join(file_name);
    if let Err(err) = fs::symlink_metadata(&candidate) {
        return Err(RelayError::forbidden(format!(
            "ServiceAccount {file_name} unavailable: {err}"
        )));
    }
    let canon_file = fs::canonicalize(&candidate).map_err(|err| {
        RelayError::forbidden(format!(
            "ServiceAccount {file_name} could not be resolved safely: {err}"
        ))
    })?;
    if !canon_file.starts_with(canon_dir) || canon_file == canon_dir {
        return Err(RelayError::forbidden(format!(
            "ServiceAccount {file_name} escapes AGENT_K8S_SA_DIR via symlink"
        )));
    }
    let meta = fs::metadata(&canon_file).map_err(|err| {
        RelayError::forbidden(format!(
            "failed inspecting ServiceAccount {file_name}: {err}"
        ))
    })?;
    if !meta.is_file() {
        return Err(RelayError::forbidden(format!(
            "ServiceAccount {file_name} must be a regular file, not a directory"
        )));
    }
    if meta.len() > max_bytes as u64 {
        return Err(RelayError::invalid_input(
            format!("ServiceAccount {file_name} exceeds {max_bytes} byte limit"),
            None,
        ));
    }

    let file = File::open(&canon_file).map_err(|err| {
        RelayError::forbidden(format!("failed opening ServiceAccount {file_name}: {err}"))
    })?;
    let mut buf = Zeroizing::new(Vec::new());
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|err| {
            RelayError::forbidden(format!("failed reading ServiceAccount {file_name}: {err}"))
        })?;
    if buf.len() > max_bytes {
        return Err(RelayError::invalid_input(
            format!("ServiceAccount {file_name} exceeds {max_bytes} byte limit"),
            None,
        ));
    }
    Ok(buf)
}

fn parse_pem_blocks(pem: &str, ctx: &str) -> Result<Vec<(String, Vec<u8>)>, RelayError> {
    let mut blocks = Vec::new();
    let mut current_label: Option<String> = None;
    let mut current_b64 = String::new();
    for line in pem.lines().map(str::trim) {
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("-----BEGIN ")
            && let Some(label) = rest.strip_suffix("-----")
            && current_label.is_none()
        {
            let lbl = label.trim();
            if lbl.is_empty() {
                return Err(RelayError::invalid_input(
                    format!("empty PEM header label in {ctx}"),
                    None,
                ));
            }
            current_label = Some(lbl.to_owned());
            current_b64.clear();
        } else if let Some(rest) = line.strip_prefix("-----END ")
            && let Some(end_label) = rest.strip_suffix("-----")
            && let Some(start_label) = current_label.take()
        {
            if start_label != end_label.trim() {
                return Err(RelayError::invalid_input(
                    format!("mismatched PEM END label in {ctx}"),
                    None,
                ));
            }
            let der = B64.decode(current_b64.as_bytes()).map_err(|_| {
                RelayError::invalid_input(format!("invalid base64 PEM body in {ctx}"), None)
            })?;
            if der.is_empty() {
                return Err(RelayError::invalid_input(
                    format!("empty PEM block body in {ctx}"),
                    None,
                ));
            }
            blocks.push((start_label, der));
            current_b64.clear();
        } else if current_label.is_some() {
            current_b64.push_str(line);
        } else {
            return Err(RelayError::invalid_input(
                format!("unexpected non-PEM text in {ctx}"),
                None,
            ));
        }
    }
    if current_label.is_some() {
        return Err(RelayError::invalid_input(
            format!("unterminated PEM block in {ctx}"),
            None,
        ));
    }
    Ok(blocks)
}

fn validate_ca_pem(pem: &str) -> Result<(), RelayError> {
    let blocks = parse_pem_blocks(pem, "ca_pem")?;
    let cert_count = blocks.iter().filter(|(l, _)| l == "CERTIFICATE").count();
    if cert_count == 0 {
        return Err(RelayError::invalid_input(
            "ca_pem must contain at least one CERTIFICATE PEM block",
            None,
        ));
    }
    Ok(())
}

fn validate_client_cert_and_key_pem(cert_pem: &str, key_pem: &str) -> Result<(), RelayError> {
    let cert_blocks = parse_pem_blocks(cert_pem, "client_cert_pem")?;
    if !cert_blocks.iter().any(|(l, _)| l == "CERTIFICATE") {
        return Err(RelayError::invalid_input(
            "client_cert_pem must contain at least one CERTIFICATE PEM block",
            None,
        ));
    }
    let key_blocks = parse_pem_blocks(key_pem, "client_key_pem")?;
    let has_key = key_blocks.iter().any(|(l, _)| {
        matches!(
            l.as_str(),
            "PRIVATE KEY" | "RSA PRIVATE KEY" | "EC PRIVATE KEY"
        )
    });
    if !has_key {
        return Err(RelayError::invalid_input(
            "client_key_pem must contain a PRIVATE KEY PEM block",
            None,
        ));
    }
    Ok(())
}

fn decode_request_body(body_b64: Option<&str>) -> Result<Vec<u8>, RelayError> {
    let Some(encoded) = body_b64.filter(|s| !s.is_empty()) else {
        return Ok(Vec::new());
    };
    let decoded = B64
        .decode(encoded.as_bytes())
        .map_err(|_| RelayError::invalid_input("body_b64 must be valid base64", None))?;
    if decoded.len() > MAX_K8S_PROXY_REQUEST_BODY_BYTES {
        return Err(RelayError::invalid_input(
            "decoded body_b64 exceeds 512 KiB limit",
            None,
        ));
    }
    Ok(decoded)
}

async fn encode_bounded_response_body(raw_body: Vec<u8>) -> Result<(String, bool), RelayError> {
    if raw_body.len() > K8S_GZIP_THRESHOLD_BYTES
        || raw_body.len() > MAX_K8S_PROXY_RESPONSE_BODY_BYTES
    {
        let compressed = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, RelayError> {
            let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
            encoder.write_all(&raw_body).map_err(|err| {
                RelayError::internal(format!("gzip compress write failed: {err}"), None)
            })?;
            let out = encoder.finish().map_err(|err| {
                RelayError::internal(format!("gzip compress finish failed: {err}"), None)
            })?;
            if out.len() > MAX_K8S_PROXY_RESPONSE_BODY_BYTES {
                return Err(RelayError::invalid_input(
                    format!(
                        "compressed k8s API response ({} bytes) exceeds 700 KiB tunnel frame limit",
                        out.len()
                    ),
                    None,
                ));
            }
            Ok(out)
        })
        .await
        .map_err(|err| RelayError::internal(format!("gzip task join failed: {err}"), None))??;

        Ok((B64.encode(&compressed), true))
    } else {
        Ok((B64.encode(&raw_body), false))
    }
}

fn sanitize_response_content_type(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_K8S_PROXY_HEADER_BYTES
        || trimmed.chars().any(char::is_control)
    {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

fn is_loopback_domain(dom_no_trailing_dot: &str) -> bool {
    let lower = dom_no_trailing_dot.to_ascii_lowercase();
    lower == "localhost" || lower == "localhost.localdomain" || lower.ends_with(".localhost")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pem_validator_accepts_valid_and_rejects_malformed() {
        let ca = common::generate_ca_cert("relay-unit-ca", 30);
        assert!(ca.is_ok());
        if let Ok(ca) = ca {
            assert!(validate_ca_pem(&ca.cert_pem).is_ok());
            assert!(validate_client_cert_and_key_pem(&ca.cert_pem, &ca.key_pem).is_ok());
            assert!(validate_ca_pem(&ca.key_pem).is_err());
        }
        assert!(validate_ca_pem("garbage").is_err());
        assert!(validate_ca_pem("-----BEGIN CERTIFICATE-----\nAAAA").is_err());
    }

    #[test]
    fn scrub_error_strips_opaque_tokens_and_bearer_headers() {
        let out = scrub_error(
            "failed sending to host with Authorization=Bearer eyJabc.def.ghi and opaque=my-secret-xyz-1",
            Some("my-secret-xyz-1"),
        );
        assert!(!out.contains("eyJabc"));
        assert!(!out.contains("my-secret-xyz-1"));
        assert!(out.contains("[REDACTED]"));
    }

    #[test]
    fn in_cluster_service_allows_rfc1918_only_when_enabled_and_sa_active() -> Result<(), String> {
        let cfg_in_cluster = K8sRelayConfig::new(
            Vec::new(),
            true,
            PathBuf::from("/var/run/secrets/kubernetes.io/serviceaccount"),
        );
        let parsed = parse_and_validate_target(
            "https://kubernetes.default.svc:443",
            "/version",
            &cfg_in_cluster,
        )
        .map_err(|e| e.message)?;

        let cluster_ip: IpAddr = "10.96.0.1".parse().map_err(|e| format!("{e}"))?;
        assert!(validate_resolved_ip(cluster_ip, &parsed, &cfg_in_cluster, true, false).is_ok());
        assert!(
            validate_resolved_ip(cluster_ip, &parsed, &cfg_in_cluster, false, false).is_err(),
            "RFC1918 must remain blocked when use_in_cluster_sa=false and allow_cidrs is empty"
        );

        let imds_v4: IpAddr = "169.254.169.254".parse().map_err(|e| format!("{e}"))?;
        let imds_v6: IpAddr = "fd00:ec2::254".parse().map_err(|e| format!("{e}"))?;
        let loopback: IpAddr = "127.0.0.1".parse().map_err(|e| format!("{e}"))?;
        assert!(validate_resolved_ip(imds_v4, &parsed, &cfg_in_cluster, true, false).is_err());
        assert!(validate_resolved_ip(imds_v6, &parsed, &cfg_in_cluster, true, false).is_err());
        assert!(validate_resolved_ip(loopback, &parsed, &cfg_in_cluster, true, false).is_err());

        let cidr = IpCidr::parse("10.96.0.0/12")?;
        let cfg_disabled_with_cidr = K8sRelayConfig::new(
            vec![cidr],
            false,
            PathBuf::from("/var/run/secrets/kubernetes.io/serviceaccount"),
        );
        let parsed_with_cidr = parse_and_validate_target(
            "https://kubernetes.default.svc:443",
            "/version",
            &cfg_disabled_with_cidr,
        )
        .map_err(|e| e.message)?;
        assert!(
            validate_resolved_ip(
                cluster_ip,
                &parsed_with_cidr,
                &cfg_disabled_with_cidr,
                false,
                false,
            )
            .is_ok()
        );
        let outside_ip: IpAddr = "8.8.8.8".parse().map_err(|e| format!("{e}"))?;
        assert!(
            validate_resolved_ip(
                outside_ip,
                &parsed_with_cidr,
                &cfg_disabled_with_cidr,
                false,
                false,
            )
            .is_err()
        );
        Ok(())
    }
}
