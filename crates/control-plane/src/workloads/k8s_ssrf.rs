//! SSRF CIDR filter, DNS IP-pinning resolver, and kubeconfig secret parser.

use core::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::ErrorCode;
use common::ssrf::{IpCidr, is_blocked_domain};
use secrecy::SecretString;
use serde_json::Value;
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::error::AppError;
use crate::workloads::yaml_subset::parse_yaml_or_json;

pub const K8S_CONNECT_TIMEOUT: Duration = Duration::from_millis(800);
pub const ALLOWED_K8S_API_PORTS: &[u16] = &[443, 6443, 8443, 10443];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum K8sEndpointPolicy {
    #[default]
    StrictProduction,
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    TestAllowLoopbackHttp,
}

impl K8sEndpointPolicy {
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub const fn allow_loopback_http_for_test() -> Self {
        Self::TestAllowLoopbackHttp
    }

    pub(crate) const fn allow_insecure_http(self) -> bool {
        match self {
            Self::StrictProduction => false,
            #[cfg(any(test, feature = "test-support"))]
            Self::TestAllowLoopbackHttp => true,
        }
    }

    pub(crate) const fn allow_loopback(self) -> bool {
        match self {
            Self::StrictProduction => false,
            #[cfg(any(test, feature = "test-support"))]
            Self::TestAllowLoopbackHttp => true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedEndpoint {
    pub scheme_https: bool,
    pub host: String,
    pub port: u16,
    pub base_path: String,
    pub authority: String,
}

/// Returns `true` when `ip` is blocked by SSRF policy (`fd00:ec2::254`, ULA, NAT64, CGNAT, IMDS, unapproved RFC1918).
pub fn is_ssrf_blocked_ip(ip: IpAddr, allow_loopback_for_test: bool) -> bool {
    is_ssrf_blocked_ip_with_cidrs(ip, allow_loopback_for_test, &[])
}

/// Checks SSRF IP policy honoring configured `ALLOW_PRIVATE_K8S_CIDRS` for RFC1918 LAN clusters.
pub fn is_ssrf_blocked_ip_with_cidrs(
    ip: IpAddr,
    allow_loopback_for_test: bool,
    allowed_private: &[IpCidr],
) -> bool {
    #[cfg(any(test, feature = "test-support"))]
    if allow_loopback_for_test {
        return common::ssrf::is_ssrf_blocked_ip_allowing_loopback_for_test(ip, allowed_private);
    }
    let _ = allow_loopback_for_test;
    common::ssrf::is_ssrf_blocked_ip(ip, allowed_private)
}

/// Validates a Kubernetes cluster API URL against scheme, port allowlist, query, and SSRF rules.
pub fn validate_api_endpoint(
    raw: &str,
    policy: K8sEndpointPolicy,
) -> Result<ValidatedEndpoint, AppError> {
    validate_api_endpoint_with_cidrs(raw, policy, &[])
}

/// Validates a Kubernetes cluster API URL honoring configured `ALLOW_PRIVATE_K8S_CIDRS`.
pub fn validate_api_endpoint_with_cidrs(
    raw: &str,
    policy: K8sEndpointPolicy,
    allowed_private: &[IpCidr],
) -> Result<ValidatedEndpoint, AppError> {
    validate_api_endpoint_with_default_port(raw, policy, allowed_private, 6443)
}

/// Validates a Kubernetes cluster API URL with explicit default HTTPS port (`6443` kubeadm, `443` EKS).
pub fn validate_api_endpoint_with_default_port(
    raw: &str,
    policy: K8sEndpointPolicy,
    allowed_private: &[IpCidr],
    default_https_port: u16,
) -> Result<ValidatedEndpoint, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "api_endpoint must be between 1 and 1024 characters",
        ));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|_| AppError::new(ErrorCode::InvalidInput, "api_endpoint is not a valid URL"))?;
    let scheme_https = match parsed.scheme() {
        "https" => true,
        "http" if policy.allow_insecure_http() => false,
        _ => {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "api_endpoint must use https://",
            ));
        }
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "api_endpoint must not contain URL credentials",
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "api_endpoint must not contain query strings or fragments",
        ));
    }
    let Some(host_parsed) = parsed.host() else {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "api_endpoint missing host",
        ));
    };
    let port = parsed
        .port()
        .unwrap_or(if scheme_https { default_https_port } else { 80 });
    if port == 0 {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "api_endpoint port must be in 1..=65535",
        ));
    }
    let is_loopback_target = match host_parsed {
        Host::Domain(dom) => {
            let l = dom.trim_end_matches('.').to_ascii_lowercase();
            l == "localhost" || l.ends_with(".localhost")
        }
        Host::Ipv4(v4) => v4.is_loopback(),
        Host::Ipv6(v6) => v6.is_loopback(),
    };
    if !(policy.allow_loopback() && is_loopback_target) && !ALLOWED_K8S_API_PORTS.contains(&port) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "api_endpoint port must be one of 443, 6443, 8443, or 10443",
        ));
    }
    let host = match host_parsed {
        Host::Domain(dom) => {
            if !(policy.allow_loopback() && is_loopback_target) && is_blocked_domain(dom) {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "api_endpoint host is blocked by SSRF policy",
                ));
            }
            dom.to_owned()
        }
        Host::Ipv4(v4) => {
            if is_ssrf_blocked_ip_with_cidrs(
                IpAddr::V4(v4),
                policy.allow_loopback(),
                allowed_private,
            ) {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "api_endpoint IP is blocked by SSRF policy",
                ));
            }
            v4.to_string()
        }
        Host::Ipv6(v6) => {
            if is_ssrf_blocked_ip_with_cidrs(
                IpAddr::V6(v6),
                policy.allow_loopback(),
                allowed_private,
            ) {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "api_endpoint IPv6 address is blocked by SSRF policy",
                ));
            }
            v6.to_string()
        }
    };
    let authority = match host_parsed {
        Host::Ipv6(_) => format!("[{host}]:{port}"),
        _ => format!("{host}:{port}"),
    };
    let base_path = parsed.path().trim_end_matches('/').to_owned();
    Ok(ValidatedEndpoint {
        scheme_https,
        host,
        port,
        base_path,
        authority,
    })
}

/// Resolves DNS hostnames upfront and pins validated non-SSRF [`SocketAddr`] targets.
pub async fn resolve_and_pin(
    endpoint: &ValidatedEndpoint,
    policy: K8sEndpointPolicy,
) -> Result<Vec<SocketAddr>, AppError> {
    resolve_and_pin_with_cidrs(endpoint, policy, &[]).await
}

/// Resolves DNS hostnames upfront and pins validated [`SocketAddr`] honoring `ALLOW_PRIVATE_K8S_CIDRS`.
pub async fn resolve_and_pin_with_cidrs(
    endpoint: &ValidatedEndpoint,
    policy: K8sEndpointPolicy,
    allowed_private: &[IpCidr],
) -> Result<Vec<SocketAddr>, AppError> {
    if let Ok(ip) = endpoint.host.parse::<IpAddr>() {
        if is_ssrf_blocked_ip_with_cidrs(ip, policy.allow_loopback(), allowed_private) {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "cluster endpoint IP is blocked by SSRF policy",
            ));
        }
        return Ok(vec![SocketAddr::new(ip, endpoint.port)]);
    }

    let lookup = tokio::time::timeout(
        K8S_CONNECT_TIMEOUT,
        tokio::net::lookup_host((endpoint.host.as_str(), endpoint.port)),
    )
    .await
    .map_err(|_| {
        AppError::new(
            ErrorCode::UpstreamTimeout,
            "DNS lookup for Kubernetes API endpoint timed out",
        )
    })?
    .map_err(|_| {
        AppError::new(
            ErrorCode::AgentUnreachable,
            "failed to resolve Kubernetes API hostname",
        )
    })?;

    let addrs: Vec<SocketAddr> = lookup.collect();
    if addrs.is_empty() {
        return Err(AppError::new(
            ErrorCode::AgentUnreachable,
            "Kubernetes API hostname resolved to zero addresses",
        ));
    }
    for addr in &addrs {
        if is_ssrf_blocked_ip_with_cidrs(addr.ip(), policy.allow_loopback(), allowed_private) {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "resolved cluster IP is blocked by SSRF policy",
            ));
        }
    }
    Ok(addrs)
}

#[derive(Clone, Default)]
pub struct KubeconfigCredentials {
    pub parsed_server: Option<String>,
    pub bearer_token: Option<SecretString>,
    pub ca_pem: Option<Vec<u8>>,
    pub client_cert_pem: Option<Vec<u8>>,
    pub client_key_pem: Option<Zeroizing<Vec<u8>>>,
    pub insecure_skip_tls_verify: bool,
}

impl fmt::Debug for KubeconfigCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KubeconfigCredentials")
            .field("parsed_server", &self.parsed_server)
            .field(
                "has_bearer_token",
                &self.bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("has_ca_pem", &self.ca_pem.is_some())
            .field("has_client_cert", &self.client_cert_pem.is_some())
            .field("insecure_skip_tls_verify", &self.insecure_skip_tls_verify)
            .finish()
    }
}

impl KubeconfigCredentials {
    /// Parses kubeconfig YAML/JSON or raw bearer token bytes without leaking secrets or touching disk paths.
    pub fn parse_bytes(raw_bytes: &[u8]) -> Result<Self, AppError> {
        let raw_str = std::str::from_utf8(raw_bytes).map_err(|_| {
            AppError::new(ErrorCode::InvalidInput, "kubeconfig must be valid UTF-8")
        })?;
        let trimmed = raw_str.trim();
        if trimmed.is_empty() {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "kubeconfig credentials must not be empty",
            ));
        }
        if !trimmed.contains('\n') && !trimmed.starts_with('{') && !trimmed.contains(':') {
            return Ok(Self {
                bearer_token: Some(SecretString::from(trimmed.to_owned())),
                ..Default::default()
            });
        }
        let doc = parse_yaml_or_json(trimmed)?;
        if let Some(tok) = doc.get("bearer_token").or_else(|| doc.get("token"))
            && let Some(tok_str) = tok.as_str()
        {
            return Ok(Self {
                parsed_server: doc
                    .get("server")
                    .or_else(|| doc.get("api_endpoint"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                bearer_token: Some(SecretString::from(tok_str.trim().to_owned())),
                ..Default::default()
            });
        }

        let current_ctx = doc.get("current-context").and_then(Value::as_str);
        let ctx_entry = doc
            .get("contexts")
            .and_then(Value::as_array)
            .and_then(|arr| {
                current_ctx
                    .and_then(|name| {
                        arr.iter()
                            .find(|c| c.get("name").and_then(Value::as_str) == Some(name))
                    })
                    .or_else(|| arr.first())
            })
            .and_then(|c| c.get("context"));
        let cluster_name = ctx_entry
            .and_then(|c| c.get("cluster"))
            .and_then(Value::as_str);
        let user_name = ctx_entry
            .and_then(|c| c.get("user"))
            .and_then(Value::as_str);

        let cluster_obj = find_named_subobj(&doc, "clusters", "cluster", cluster_name);
        let user_obj = find_named_subobj(&doc, "users", "user", user_name);

        if let Some(c) = cluster_obj
            && c.get("certificate-authority").is_some()
        {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "kubeconfig file-path certificate-authority is disallowed; use certificate-authority-data",
            ));
        }
        if let Some(u) = user_obj {
            for forbidden in ["client-certificate", "client-key", "tokenFile", "exec"] {
                if u.get(forbidden).is_some() {
                    return Err(AppError::new(
                        ErrorCode::InvalidInput,
                        format!("kubeconfig field '{forbidden}' is disallowed for security"),
                    ));
                }
            }
        }

        let parsed_server = cluster_obj
            .and_then(|c| c.get("server"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let insecure_skip_tls_verify = cluster_obj
            .and_then(|c| c.get("insecure-skip-tls-verify"))
            .and_then(Value::as_bool)
            .unwrap_or(false);

        Ok(Self {
            parsed_server,
            bearer_token: user_obj
                .and_then(|u| u.get("token"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| SecretString::from(s.to_owned())),
            ca_pem: decode_opt_b64(
                "certificate-authority-data",
                cluster_obj.and_then(|c| c.get("certificate-authority-data")),
            )?,
            client_cert_pem: decode_opt_b64(
                "client-certificate-data",
                user_obj.and_then(|u| u.get("client-certificate-data")),
            )?,
            client_key_pem: decode_opt_b64(
                "client-key-data",
                user_obj.and_then(|u| u.get("client-key-data")),
            )?
            .map(Zeroizing::new),
            insecure_skip_tls_verify,
        })
    }
}

fn find_named_subobj<'a>(
    doc: &'a Value,
    list_key: &str,
    sub_key: &str,
    target_name: Option<&str>,
) -> Option<&'a Value> {
    doc.get(list_key)
        .and_then(Value::as_array)
        .and_then(|arr| {
            target_name
                .and_then(|n| {
                    arr.iter()
                        .find(|entry| entry.get("name").and_then(Value::as_str) == Some(n))
                })
                .or_else(|| arr.first())
        })
        .and_then(|entry| entry.get(sub_key))
}

fn decode_opt_b64(field: &str, v: Option<&Value>) -> Result<Option<Vec<u8>>, AppError> {
    let Some(s) = v.and_then(Value::as_str).map(str::trim) else {
        return Ok(None);
    };
    if s.is_empty() {
        return Ok(None);
    }
    B64.decode(s.as_bytes()).map(Some).map_err(|_| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("kubeconfig {field} must be valid base64"),
        )
    })
}
