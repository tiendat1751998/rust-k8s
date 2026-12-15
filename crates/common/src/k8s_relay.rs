//! Shared Kubernetes API NAT-relay wire contracts (`AgentCommand::K8sApiProxy`).
//!
//! Designed so control-plane HTTP operations (`direct` or `agent_tunnel`) map identically onto
//! bounded tunnel RPC frames (`<= MAX_TUNNEL_FRAME_BYTES`) without exposing secrets in `Debug`.

use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::DomainError;
use crate::ssrf::validate_k8s_proxy_target_url;

pub const MAX_K8S_PROXY_PATH_AND_QUERY_BYTES: usize = 4096;
pub const MAX_K8S_PROXY_REQUEST_BODY_BYTES: usize = 512 * 1024;
/// Bounded to 700 KiB (~933 KiB base64) so `RpcResponse(K8sApiProxied)` + 13B `TunnelFrame` fits inside `MAX_TUNNEL_FRAME_BYTES = 1 MiB`.
pub const MAX_K8S_PROXY_RESPONSE_BODY_BYTES: usize = 700 * 1024;
pub const MAX_K8S_PROXY_HEADER_BYTES: usize = 256;
pub const MAX_K8S_PROXY_PEM_BYTES: usize = 64 * 1024;
pub const MAX_K8S_PROXY_TOKEN_BYTES: usize = 16 * 1024;

mod opt_zeroizing_serde {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S>(val: &Option<Zeroizing<String>>, ser: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match val {
            Some(s) => ser.serialize_some(s.as_str()),
            None => ser.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(de: D) -> Result<Option<Zeroizing<String>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt: Option<String> = Option::deserialize(de)?;
        Ok(opt.map(Zeroizing::new))
    }
}

/// Outbound-tunnel Kubernetes API proxy RPC payload sent from Control Plane to `k8s-agent`.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct K8sApiProxyRequest {
    pub method: String,
    pub path_and_query: String,
    #[serde(default)]
    pub content_type: Option<String>,
    #[serde(default)]
    pub accept: Option<String>,
    #[serde(default)]
    pub body_b64: Option<String>,
    #[serde(default)]
    pub api_server_url: String,
    #[serde(default)]
    pub ca_pem: Option<String>,
    #[serde(default, with = "opt_zeroizing_serde")]
    pub bearer_token: Option<Zeroizing<String>>,
    #[serde(default)]
    pub client_cert_pem: Option<String>,
    #[serde(default, with = "opt_zeroizing_serde")]
    pub client_key_pem: Option<Zeroizing<String>>,
    #[serde(default)]
    pub use_in_cluster_sa: bool,
    #[serde(default)]
    pub use_host_local_kubeconfig: bool,
}

impl fmt::Debug for K8sApiProxyRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("K8sApiProxyRequest")
            .field("method", &self.method)
            .field("path_and_query", &self.path_and_query)
            .field("content_type", &self.content_type)
            .field("accept", &self.accept)
            .field("body_b64_len", &self.body_b64.as_ref().map(String::len))
            .field("api_server_url", &self.api_server_url)
            .field("ca_pem_present", &self.ca_pem.is_some())
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("client_cert_pem_present", &self.client_cert_pem.is_some())
            .field(
                "client_key_pem",
                &self.client_key_pem.as_ref().map(|_| "[REDACTED]"),
            )
            .field("use_in_cluster_sa", &self.use_in_cluster_sa)
            .field("use_host_local_kubeconfig", &self.use_host_local_kubeconfig)
            .finish()
    }
}

impl K8sApiProxyRequest {
    /// Validates method, bounded path/query traversal hygiene, payload sizes, auth coherence, and target URL SSRF rules.
    pub fn validate(&self) -> Result<(), DomainError> {
        if !matches!(
            self.method.as_str(),
            "GET" | "POST" | "PUT" | "PATCH" | "DELETE"
        ) {
            return Err(DomainError::InvalidInput(
                "k8s proxy method must be GET, POST, PUT, PATCH, or DELETE".to_owned(),
            ));
        }
        validate_k8s_path_and_query(&self.path_and_query)?;
        validate_opt_header("content_type", self.content_type.as_deref())?;
        validate_opt_header("accept", self.accept.as_deref())?;

        if let Some(b64) = self.body_b64.as_deref() {
            if self.method == "GET" && !b64.is_empty() {
                return Err(DomainError::InvalidInput(
                    "k8s proxy GET request cannot carry a request body".to_owned(),
                ));
            }
            validate_std_base64_max_bytes("body_b64", b64, MAX_K8S_PROXY_REQUEST_BODY_BYTES)?;
        }

        if self.use_in_cluster_sa && self.use_host_local_kubeconfig {
            return Err(DomainError::InvalidInput(
                "use_in_cluster_sa and use_host_local_kubeconfig are mutually exclusive".to_owned(),
            ));
        }

        if self.use_host_local_kubeconfig {
            if !self.api_server_url.is_empty() {
                return Err(DomainError::InvalidInput(
                    "use_host_local_kubeconfig requires empty api_server_url (endpoint is derived strictly from local kubeconfig)"
                        .to_owned(),
                ));
            }
        } else {
            validate_k8s_proxy_target_url(&self.api_server_url).map_err(DomainError::from)?;
        }

        if let Some(ca) = self.ca_pem.as_deref()
            && (ca.trim().is_empty() || ca.len() > MAX_K8S_PROXY_PEM_BYTES)
        {
            return Err(DomainError::InvalidInput(
                "ca_pem must be non-empty and <= 64 KiB".to_owned(),
            ));
        }
        if let Some(cert) = self.client_cert_pem.as_deref()
            && (cert.trim().is_empty() || cert.len() > MAX_K8S_PROXY_PEM_BYTES)
        {
            return Err(DomainError::InvalidInput(
                "client_cert_pem must be non-empty and <= 64 KiB".to_owned(),
            ));
        }
        if let Some(key) = self.client_key_pem.as_ref()
            && (key.trim().is_empty() || key.len() > MAX_K8S_PROXY_PEM_BYTES)
        {
            return Err(DomainError::InvalidInput(
                "client_key_pem must be non-empty and <= 64 KiB".to_owned(),
            ));
        }
        if let Some(tok) = self.bearer_token.as_ref()
            && (tok.trim().is_empty()
                || tok.len() > MAX_K8S_PROXY_TOKEN_BYTES
                || tok.chars().any(char::is_control))
        {
            return Err(DomainError::InvalidInput(
                "bearer_token must be printable, non-empty, and <= 16 KiB".to_owned(),
            ));
        }
        if self.client_cert_pem.is_some() != self.client_key_pem.is_some() {
            return Err(DomainError::InvalidInput(
                "client_cert_pem and client_key_pem must be supplied together".to_owned(),
            ));
        }
        if self.use_in_cluster_sa
            && (self.bearer_token.is_some()
                || self.client_cert_pem.is_some()
                || self.client_key_pem.is_some())
        {
            return Err(DomainError::InvalidInput(
                "use_in_cluster_sa cannot be combined with explicit bearer_token or client cert"
                    .to_owned(),
            ));
        }
        if self.use_host_local_kubeconfig
            && (self.ca_pem.is_some()
                || self.bearer_token.is_some()
                || self.client_cert_pem.is_some()
                || self.client_key_pem.is_some())
        {
            return Err(DomainError::InvalidInput(
                "use_host_local_kubeconfig cannot be combined with explicit CA, bearer_token, or client cert"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

/// Bounded Kubernetes API proxy response returned by `k8s-agent` inside `AgentResponse::K8sApiProxied`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct K8sApiProxyResponse {
    pub status: u16,
    #[serde(default)]
    pub content_type: Option<String>,
    pub body_b64: String,
    #[serde(default)]
    pub is_gzip: bool,
}

impl K8sApiProxyResponse {
    /// Validates HTTP status range, header hygiene, and bounded base64 body size.
    pub fn validate(&self) -> Result<(), DomainError> {
        if !(100..=599).contains(&self.status) {
            return Err(DomainError::InvalidInput(
                "k8s proxy response status must be 100..=599".to_owned(),
            ));
        }
        validate_opt_header("content_type", self.content_type.as_deref())?;
        validate_std_base64_max_bytes(
            "body_b64",
            &self.body_b64,
            MAX_K8S_PROXY_RESPONSE_BODY_BYTES,
        )?;
        Ok(())
    }
}

fn validate_opt_header(name: &str, value: Option<&str>) -> Result<(), DomainError> {
    if let Some(raw) = value {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.len() > MAX_K8S_PROXY_HEADER_BYTES
            || raw.chars().any(char::is_control)
        {
            return Err(DomainError::InvalidInput(format!(
                "invalid {name} header value"
            )));
        }
    }
    Ok(())
}

fn validate_k8s_path_and_query(pq: &str) -> Result<(), DomainError> {
    if !pq.starts_with('/')
        || pq.starts_with("//")
        || pq.len() > MAX_K8S_PROXY_PATH_AND_QUERY_BYTES
        || pq.chars().any(|c| c.is_control() || c.is_whitespace())
        || pq.contains('\\')
        || pq.contains('#')
        || pq.contains("..")
    {
        return Err(DomainError::InvalidInput(
            "k8s path_and_query must start with '/', be <= 4096 bytes, and omit '..' or control/whitespace chars"
                .to_owned(),
        ));
    }
    let path_only = pq.split('?').next().unwrap_or(pq);
    let lower_path = path_only.to_ascii_lowercase();
    if lower_path.contains("%2e%2e")
        || lower_path.contains(".%2e")
        || lower_path.contains("%2e.")
        || lower_path.contains("%5c")
    {
        return Err(DomainError::InvalidInput(
            "k8s path_and_query cannot contain encoded path traversal segments".to_owned(),
        ));
    }
    Ok(())
}

fn validate_std_base64_max_bytes(
    field: &str,
    encoded: &str,
    max_decoded_bytes: usize,
) -> Result<usize, DomainError> {
    if encoded.is_empty() {
        return Ok(0);
    }
    let bytes = encoded.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err(DomainError::InvalidInput(format!(
            "{field} must be valid standard base64 (length % 4 == 0)"
        )));
    }
    let pad = bytes.iter().rev().take(2).filter(|&&b| b == b'=').count();
    let payload_len = bytes.len() - pad;
    if !bytes[..payload_len]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'+' || *b == b'/')
    {
        return Err(DomainError::InvalidInput(format!(
            "{field} contains non-base64 characters"
        )));
    }
    let decoded_len = (bytes.len() / 4)
        .checked_mul(3)
        .and_then(|n| n.checked_sub(pad))
        .ok_or_else(|| DomainError::InvalidInput(format!("{field} size overflow")))?;
    if decoded_len > max_decoded_bytes {
        return Err(DomainError::InvalidInput(format!(
            "{field} decoded length ({decoded_len} bytes) exceeds limit ({max_decoded_bytes} bytes)"
        )));
    }
    Ok(decoded_len)
}

fn parse_strict_https_k8s_origin(raw: &str, allowed_ports: &[u16]) -> Option<url::Url> {
    if raw.is_empty()
        || raw.len() > 2048
        || raw != raw.trim()
        || raw.chars().any(char::is_control)
        || raw.contains('\\')
        || raw.contains("..")
    {
        return None;
    }
    let after_scheme = raw.strip_prefix("https://")?;
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let parsed = url::Url::parse(raw).ok()?;
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || !matches!(parsed.path(), "" | "/")
    {
        return None;
    }
    let port = parsed.port_or_known_default()?;
    if !allowed_ports.contains(&port) {
        return None;
    }
    Some(parsed)
}

/// Strictly validates that a kubeconfig server endpoint is a bare local HTTPS literal-loopback Kubernetes API URI
/// with zero userinfo (`@`), query string, fragment, control chars, `\` / `..`, non-root path, or DNS hostname (`localhost`).
pub fn is_local_https_k8s_endpoint(raw: &str) -> bool {
    let Some(parsed) = parse_strict_https_k8s_origin(raw, &[443, 6443, 8443, 10443]) else {
        return false;
    };
    match parsed.host() {
        Some(url::Host::Ipv4(v4)) => v4.is_loopback(),
        Some(url::Host::Ipv6(v6)) => v6.is_loopback(),
        Some(url::Host::Domain(_)) | None => false,
    }
}

/// Strictly validates a host-local kubeconfig `server:` endpoint (`https://` origin-only, no `@`/userinfo/query/fragment/`\`/`..`,
/// path `""` or `"/"`, port `443`/`6443`/`8443`, literal loopback or RFC1918 private LAN IP — never `localhost`, IMDS, or public hosts).
pub fn is_host_kubeconfig_https_endpoint(raw: &str) -> bool {
    let Some(parsed) = parse_strict_https_k8s_origin(raw, &[443, 6443, 8443]) else {
        return false;
    };
    match parsed.host() {
        Some(url::Host::Ipv4(v4)) => v4.is_loopback() || v4.is_private(),
        Some(url::Host::Ipv6(v6)) => {
            v6.is_loopback()
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| v4.is_loopback() || v4.is_private())
        }
        Some(url::Host::Domain(_)) | None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::{is_host_kubeconfig_https_endpoint, is_local_https_k8s_endpoint};

    #[test]
    fn local_and_host_kubeconfig_endpoint_validators_enforce_strict_origin_and_rfc1918() {
        for ok_local in [
            "https://127.0.0.1:6443",
            "https://127.0.0.1:6443/",
            "https://[::1]:6443",
            "https://127.0.0.1:8443",
            "https://127.0.0.1:443",
        ] {
            assert!(
                is_local_https_k8s_endpoint(ok_local),
                "expected local valid: {ok_local}"
            );
            assert!(
                is_host_kubeconfig_https_endpoint(ok_local),
                "expected host kubeconfig valid: {ok_local}"
            );
        }

        for ok_lan in [
            "https://10.10.10.60:6443",
            "https://10.0.0.1:443",
            "https://172.16.5.10:8443",
            "https://192.168.1.50:6443/",
            "https://[::ffff:10.10.10.60]:6443",
        ] {
            assert!(
                !is_local_https_k8s_endpoint(ok_lan),
                "LAN IP must not pass loopback-only validator: {ok_lan}"
            );
            assert!(
                is_host_kubeconfig_https_endpoint(ok_lan),
                "RFC1918 LAN IP must pass host kubeconfig validator: {ok_lan}"
            );
        }

        assert!(is_local_https_k8s_endpoint("https://127.0.0.1:10443"));
        assert!(!is_host_kubeconfig_https_endpoint(
            "https://127.0.0.1:10443"
        ));

        for bad in [
            "http://127.0.0.1:6443",
            "http://10.10.10.60:6443",
            "https://localhost:6443",
            "https://localhost.:6443",
            "https://127.0.0.1:6443\\evil",
            "https://127.0.0.1:6443/..",
            "https://10.10.10.60:6443/api/v1",
            "https://10.10.10.60:6443?foo=bar",
            "https://10.10.10.60:6443#frag",
            "https://user@10.10.10.60:6443",
            "https://169.254.169.254:443",
            "https://[fd00:ec2::254]:443",
            "https://[fe80::1]:6443",
            "https://8.8.8.8:6443",
            "https://evil.example.com:6443",
            "https://10.10.10.60:2375",
            "https://127.0.0.1:9100",
            "https://0.0.0.0:6443",
        ] {
            assert!(
                !is_local_https_k8s_endpoint(bad),
                "must reject in local validator: {bad}"
            );
            assert!(
                !is_host_kubeconfig_https_endpoint(bad),
                "must reject in host kubeconfig validator: {bad}"
            );
        }
    }
}
