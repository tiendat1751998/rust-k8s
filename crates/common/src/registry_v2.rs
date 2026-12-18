//! Stage 12 node-local Docker Registry HTTP API v2 inspection contracts and strict OCI validators.

#![forbid(unsafe_code)]

use core::fmt;

use serde::{Deserialize, Serialize, Serializer};
use url::Url;

use crate::docker_ops_contracts::serialize_redacted_registry_opt;
use crate::docker_stacks::{EphemeralRegistryAuth, validate_ephemeral_registry_auth};
use crate::error::DomainError;

/// Hard streaming HTTP body cap for a single Docker Registry v2 response (`1 MiB`).
pub const MAX_REGISTRY_V2_BODY_BYTES: usize = 1024 * 1024;
/// Maximum catalog repositories or tags returned per Registry v2 query.
pub const MAX_REGISTRY_V2_ITEMS: usize = 200;
/// Maximum manifest layers summarized per `InspectManifest` result.
pub const MAX_REGISTRY_V2_LAYERS: usize = 64;
/// Default page size when `limit` is omitted in `Catalog` or `ListTags`.
pub const DEFAULT_REGISTRY_V2_LIMIT: u16 = 100;
/// Sensitive host/internal control ports unconditionally blocked from Registry v2 SSRF inspection.
pub const REGISTRY_V2_SENSITIVE_PORTS: &[u16] = &[
    22, 2379, 2380, 5432, 6379, 6443, 8080, 8081, 8443, 9100, 10250,
];

const MAX_ENDPOINT_URL_LEN: usize = 512;
const MAX_OCI_REPOSITORY_LEN: usize = 255;
const MAX_OCI_TAG_LEN: usize = 128;
const MAX_REGISTRY_V2_FRAME_BYTES: usize = 512 * 1024;

const fn default_registry_limit() -> u16 {
    DEFAULT_REGISTRY_V2_LIMIT
}

/// Validates an OCI / Docker Registry v2 repository name strictly matching
/// `^[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*$` (`1..=255` bytes).
/// Rejects `..`, `?`, `#`, `%`, whitespace, uppercase, and leading/trailing/consecutive separators.
pub fn validate_oci_repository(repo: &str) -> Result<(), DomainError> {
    if repo.is_empty() || repo.len() > MAX_OCI_REPOSITORY_LEN {
        return Err(DomainError::InvalidInput(format!(
            "OCI repository name must be 1..={MAX_OCI_REPOSITORY_LEN} bytes"
        )));
    }
    for segment in repo.split('/') {
        let bytes = segment.as_bytes();
        if bytes.is_empty() {
            return Err(DomainError::InvalidInput(format!(
                "invalid OCI repository '{repo}': empty path segment"
            )));
        }
        let first = bytes[0];
        let last = bytes[bytes.len() - 1];
        if !is_oci_repo_alnum(first) || !is_oci_repo_alnum(last) {
            return Err(DomainError::InvalidInput(format!(
                "invalid OCI repository '{repo}': segment must begin and end with [a-z0-9]"
            )));
        }
        let mut prev_sep = false;
        for &b in bytes {
            if is_oci_repo_alnum(b) {
                prev_sep = false;
            } else if matches!(b, b'.' | b'_' | b'-') {
                if prev_sep {
                    return Err(DomainError::InvalidInput(format!(
                        "invalid OCI repository '{repo}': consecutive separator characters are forbidden"
                    )));
                }
                prev_sep = true;
            } else {
                return Err(DomainError::InvalidInput(format!(
                    "invalid OCI repository '{repo}': contains forbidden character"
                )));
            }
        }
    }
    Ok(())
}

const fn is_oci_repo_alnum(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit()
}

/// Validates an OCI / Docker Registry v2 tag (`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
/// or digest (`^sha256:[0-9a-f]{64}$`).
pub fn validate_oci_reference(reference: &str) -> Result<(), DomainError> {
    if let Some(hex_part) = reference.strip_prefix("sha256:") {
        if hex_part.len() == 64
            && hex_part
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Ok(());
        }
        return Err(DomainError::InvalidInput(
            "invalid OCI sha256 digest reference (expected sha256:<64 lowercase hex>)".to_owned(),
        ));
    }
    let bytes = reference.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_OCI_TAG_LEN {
        return Err(DomainError::InvalidInput(format!(
            "OCI tag reference must be 1..={MAX_OCI_TAG_LEN} bytes"
        )));
    }
    let first_ok = bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_';
    let rest_ok = bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if !first_ok || !rest_ok {
        return Err(DomainError::InvalidInput(format!(
            "invalid OCI tag reference '{reference}'"
        )));
    }
    Ok(())
}

/// Closed operation union executed by `AgentCommand::InspectDockerRegistryV2`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum RegistryV2Op {
    Catalog {
        #[serde(default = "default_registry_limit")]
        limit: u16,
    },
    ListTags {
        repository: String,
        #[serde(default = "default_registry_limit")]
        limit: u16,
    },
    InspectManifest {
        repository: String,
        reference: String,
    },
}

impl RegistryV2Op {
    pub fn validate(&self) -> Result<(), DomainError> {
        let max_items = MAX_REGISTRY_V2_ITEMS as u16;
        match self {
            Self::Catalog { limit } => {
                if !(1..=max_items).contains(limit) {
                    return Err(DomainError::InvalidInput(format!(
                        "registry catalog limit {limit} must be within 1..={max_items}"
                    )));
                }
            }
            Self::ListTags { repository, limit } => {
                validate_oci_repository(repository)?;
                if !(1..=max_items).contains(limit) {
                    return Err(DomainError::InvalidInput(format!(
                        "registry tags limit {limit} must be within 1..={max_items}"
                    )));
                }
            }
            Self::InspectManifest {
                repository,
                reference,
            } => {
                validate_oci_repository(repository)?;
                validate_oci_reference(reference)?;
            }
        }
        Ok(())
    }
}

/// Request payload for `AgentCommand::InspectDockerRegistryV2`.
/// Redacts `auth.secret` in both `Debug` and non-wire `Serialize`; encrypted WSS framing uses
/// `serialize_wire_inspect_docker_registry_v2` to preserve ephemeral registry credentials.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InspectDockerRegistryV2Request {
    pub endpoint_url: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_redacted_registry_opt"
    )]
    pub auth: Option<EphemeralRegistryAuth>,
    #[serde(default)]
    pub allow_private_lan: bool,
    pub op: RegistryV2Op,
}

impl fmt::Debug for InspectDockerRegistryV2Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InspectDockerRegistryV2Request")
            .field("endpoint_url", &self.endpoint_url)
            .field("auth", &self.auth)
            .field("allow_private_lan", &self.allow_private_lan)
            .field("op", &self.op)
            .finish()
    }
}

impl InspectDockerRegistryV2Request {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_registry_v2_endpoint_url(&self.endpoint_url)?;
        if let Some(ref auth) = self.auth {
            validate_ephemeral_registry_auth(auth)?;
        }
        self.op.validate()
    }
}

/// Validates wire-level syntax of a Docker Registry v2 base endpoint URL (`http://` or `https://`,
/// explicit host, no userinfo/path/query/fragment, non-zero port).
pub fn validate_registry_v2_endpoint_url(raw: &str) -> Result<Url, DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_ENDPOINT_URL_LEN
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(DomainError::InvalidInput(
            "registry endpoint_url must be a clean non-empty URL <= 512 bytes".to_owned(),
        ));
    }
    let parsed = Url::parse(trimmed).map_err(|err| {
        DomainError::InvalidInput(format!("invalid registry endpoint_url: {err}"))
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(DomainError::InvalidInput(
            "registry endpoint_url scheme must be http or https".to_owned(),
        ));
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err(DomainError::InvalidInput(
            "registry endpoint_url missing host".to_owned(),
        ));
    }
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || (parsed.path() != "/" && !parsed.path().is_empty())
        || parsed.port() == Some(0)
    {
        return Err(DomainError::InvalidInput(
            "registry endpoint_url must not include userinfo, path, query, fragment, or port 0"
                .to_owned(),
        ));
    }
    Ok(parsed)
}

/// Normalizes a saved `container_registries.server_address` (`host[:port]` or `http(s)://...`)
/// into a canonical base URL without trailing slash, defaulting scheme-less values to `https://`.
pub fn normalize_registry_base_url(server_address: &str) -> String {
    let trimmed = server_address.trim().trim_end_matches('/');
    if trimmed.contains("://") {
        trimmed.to_owned()
    } else {
        format!("https://{trimmed}")
    }
}

fn canonical_registry_host(url: &Url) -> Option<String> {
    match url.host()? {
        url::Host::Domain(d) => {
            let clean = d.trim_end_matches('.').to_ascii_lowercase();
            if clean.is_empty() {
                return None;
            }
            if let Ok(ip) = clean.parse::<std::net::IpAddr>() {
                Some(crate::secops::normalize_ip_addr(ip).to_string())
            } else {
                Some(clean)
            }
        }
        url::Host::Ipv4(v4) => Some(std::net::IpAddr::V4(v4).to_string()),
        url::Host::Ipv6(v6) => {
            Some(crate::secops::normalize_ip_addr(std::net::IpAddr::V6(v6)).to_string())
        }
    }
}

/// Verifies that `endpoint_url` strictly matches `(host, port_or_default)` of `auth.server_address`,
/// and rejects plaintext `http://` when `auth.tls_verify == true` (unless `auth.server_address`
/// explicitly specifies `http://`) or when `auth.server_address` explicitly specifies `https://`.
pub fn verify_registry_auth_origin_binding(
    endpoint_url: &Url,
    auth: &EphemeralRegistryAuth,
) -> Result<(), String> {
    let raw_addr = auth.server_address.trim();
    let explicit_http = raw_addr
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"));
    let explicit_https = raw_addr
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"));
    let normalized_auth = normalize_registry_base_url(raw_addr);
    let auth_url = validate_registry_v2_endpoint_url(&normalized_auth)
        .map_err(|err| format!("invalid registry auth server_address: {err}"))?;

    let endpoint_host = canonical_registry_host(endpoint_url)
        .ok_or_else(|| "registry endpoint_url missing host".to_owned())?;
    let auth_host = canonical_registry_host(&auth_url)
        .ok_or_else(|| "registry auth server_address missing host".to_owned())?;
    let endpoint_port = endpoint_url
        .port_or_known_default()
        .filter(|&p| p != 0)
        .ok_or_else(|| "registry endpoint_url missing valid port".to_owned())?;
    let auth_port = auth_url
        .port_or_known_default()
        .filter(|&p| p != 0)
        .ok_or_else(|| "registry auth server_address missing valid port".to_owned())?;

    if endpoint_host != auth_host || endpoint_port != auth_port {
        return Err(format!(
            "registry credentials are bound to {auth_host}:{auth_port} and cannot be sent to {endpoint_host}:{endpoint_port}"
        ));
    }
    if endpoint_url.scheme() == "http" && ((auth.tls_verify && !explicit_http) || explicit_https) {
        return Err(
            "refusing to send TLS-verified or https:// registry credentials over plaintext http://"
                .to_owned(),
        );
    }
    Ok(())
}

/// Rejects non-`https` `WWW-Authenticate: Bearer realm` URLs whenever `base_url.scheme() == "https"`
/// or `tls_verify == true`, preventing HTTPS -> HTTP credential downgrade during token exchange.
pub fn ensure_bearer_realm_https_if_required(
    base_url: &Url,
    realm_url: &Url,
    tls_verify: bool,
) -> Result<(), String> {
    if (base_url.scheme() == "https" || tls_verify) && realm_url.scheme() != "https" {
        return Err(
            "registry v2 bearer realm must use https:// (plaintext http:// downgrade forbidden)"
                .to_owned(),
        );
    }
    Ok(())
}

/// Wire-only serializer emitting live [`EphemeralRegistryAuth`] strictly inside encrypted WSS frames.
pub(crate) fn serialize_wire_inspect_docker_registry_v2<S: Serializer>(
    req: &InspectDockerRegistryV2Request,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct WireInspectRegistry<'a> {
        kind: &'static str,
        endpoint_url: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        auth: Option<&'a EphemeralRegistryAuth>,
        allow_private_lan: bool,
        op: &'a RegistryV2Op,
    }

    WireInspectRegistry {
        kind: "inspect_docker_registry_v2",
        endpoint_url: &req.endpoint_url,
        auth: req.auth.as_ref(),
        allow_private_lan: req.allow_private_lan,
        op: &req.op,
    }
    .serialize(serializer)
}

/// Summary of a single OCI/Docker manifest layer or child platform manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryLayerSummaryDto {
    pub digest: String,
    pub media_type: String,
    pub size_bytes: u64,
}

impl RegistryLayerSummaryDto {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_single_line("registry.layer.digest", &self.digest, 1, 160)?;
        validate_single_line("registry.layer.media_type", &self.media_type, 1, 256)?;
        Ok(())
    }
}

/// Tagged result union returned by `AgentCommand::InspectDockerRegistryV2`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum DockerRegistryV2Result {
    Catalog {
        #[serde(default)]
        repositories: Vec<String>,
        #[serde(default)]
        truncated: bool,
    },
    Tags {
        repository: String,
        #[serde(default)]
        tags: Vec<String>,
        #[serde(default)]
        truncated: bool,
    },
    Manifest {
        repository: String,
        reference: String,
        digest: String,
        media_type: String,
        schema_version: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        architecture: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        os: Option<String>,
        total_size_bytes: u64,
        layer_count: u32,
        #[serde(default)]
        layers: Vec<RegistryLayerSummaryDto>,
    },
}

impl DockerRegistryV2Result {
    pub fn validate(&self) -> Result<(), DomainError> {
        match self {
            Self::Catalog { repositories, .. } => {
                if repositories.len() > MAX_REGISTRY_V2_ITEMS {
                    return Err(DomainError::InvalidInput(format!(
                        "catalog repositories count {} exceeds maximum {MAX_REGISTRY_V2_ITEMS}",
                        repositories.len()
                    )));
                }
                for repo in repositories {
                    validate_single_line("registry.repository", repo, 1, MAX_OCI_REPOSITORY_LEN)?;
                }
            }
            Self::Tags {
                repository, tags, ..
            } => {
                validate_oci_repository(repository)?;
                if tags.len() > MAX_REGISTRY_V2_ITEMS {
                    return Err(DomainError::InvalidInput(format!(
                        "repository tags count {} exceeds maximum {MAX_REGISTRY_V2_ITEMS}",
                        tags.len()
                    )));
                }
                for tag in tags {
                    validate_single_line("registry.tag", tag, 1, MAX_OCI_TAG_LEN)?;
                }
            }
            Self::Manifest {
                repository,
                reference,
                digest,
                media_type,
                architecture,
                os,
                layers,
                ..
            } => {
                validate_oci_repository(repository)?;
                validate_oci_reference(reference)?;
                validate_single_line("registry.manifest.digest", digest, 1, 160)?;
                validate_single_line("registry.manifest.media_type", media_type, 1, 256)?;
                if let Some(arch) = architecture {
                    validate_single_line("registry.manifest.architecture", arch, 1, 64)?;
                }
                if let Some(os_name) = os {
                    validate_single_line("registry.manifest.os", os_name, 1, 64)?;
                }
                if layers.len() > MAX_REGISTRY_V2_LAYERS {
                    return Err(DomainError::InvalidInput(format!(
                        "manifest layers count {} exceeds maximum {MAX_REGISTRY_V2_LAYERS}",
                        layers.len()
                    )));
                }
                for layer in layers {
                    layer.validate()?;
                }
            }
        }
        let encoded_len = serde_json::to_vec(self)
            .map_err(|err| DomainError::InvalidFrame(err.to_string()))?
            .len();
        if encoded_len > MAX_REGISTRY_V2_FRAME_BYTES {
            return Err(DomainError::FrameTooLarge {
                size: encoded_len,
                max: MAX_REGISTRY_V2_FRAME_BYTES,
            });
        }
        Ok(())
    }
}

fn validate_single_line(
    field: &str,
    value: &str,
    min_len: usize,
    max_len: usize,
) -> Result<(), DomainError> {
    let trimmed = value.trim();
    if trimmed.len() < min_len || value.len() > max_len || value.chars().any(char::is_control) {
        return Err(DomainError::InvalidInput(format!(
            "{field} must be {min_len}..={max_len} printable single-line bytes"
        )));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use zeroize::Zeroizing;

    use super::*;

    fn mk_auth(server_address: &str, tls_verify: bool) -> EphemeralRegistryAuth {
        EphemeralRegistryAuth {
            server_address: server_address.to_owned(),
            username: Some("ci-reader".to_owned()),
            secret: Zeroizing::new("synthetic-cred".to_owned()),
            tls_verify,
        }
    }

    #[test]
    fn sensitive_ports_include_all_control_plane_and_db_ports() {
        for p in [
            22, 2379, 2380, 5432, 6379, 6443, 8080, 8081, 8443, 9100, 10250,
        ] {
            assert!(REGISTRY_V2_SENSITIVE_PORTS.contains(&p), "missing port {p}");
        }
        assert!(!REGISTRY_V2_SENSITIVE_PORTS.contains(&5000));
        assert!(!REGISTRY_V2_SENSITIVE_PORTS.contains(&443));
    }

    #[test]
    fn verify_registry_auth_origin_binding_enforces_host_port_and_tls() {
        let ep_http_5000 = Url::parse("http://127.0.0.1:5000").unwrap();
        let ep_https_5000 = Url::parse("https://127.0.0.1:5000").unwrap();
        let ep_https_443 = Url::parse("https://registry.example.com:443").unwrap();

        assert!(
            verify_registry_auth_origin_binding(
                &ep_http_5000,
                &mk_auth("http://127.0.0.1:5000", false)
            )
            .is_ok()
        );
        assert!(
            verify_registry_auth_origin_binding(&ep_http_5000, &mk_auth("127.0.0.1:5000", false))
                .is_ok()
        );
        assert!(
            verify_registry_auth_origin_binding(
                &ep_http_5000,
                &mk_auth("http://127.0.0.1:5000", true)
            )
            .is_ok()
        );
        assert!(
            verify_registry_auth_origin_binding(&ep_https_5000, &mk_auth("127.0.0.1:5000", true))
                .is_ok()
        );
        assert!(
            verify_registry_auth_origin_binding(
                &ep_https_443,
                &mk_auth("REGISTRY.EXAMPLE.COM.", true)
            )
            .is_ok()
        );

        assert!(
            verify_registry_auth_origin_binding(&ep_http_5000, &mk_auth("https://ghcr.io", true))
                .is_err()
        );
        assert!(
            verify_registry_auth_origin_binding(
                &ep_http_5000,
                &mk_auth("http://127.0.0.1:5001", false)
            )
            .is_err()
        );
        assert!(
            verify_registry_auth_origin_binding(&ep_http_5000, &mk_auth("127.0.0.1:5000", true))
                .is_err()
        );
        assert!(
            verify_registry_auth_origin_binding(
                &ep_http_5000,
                &mk_auth("https://127.0.0.1:5000", false)
            )
            .is_err()
        );
        assert!(
            verify_registry_auth_origin_binding(
                &Url::parse("http://registry.example.com").unwrap(),
                &mk_auth("registry.example.com", false),
            )
            .is_err()
        );
    }

    #[test]
    fn verify_registry_auth_origin_binding_handles_multibyte_utf8_at_scheme_boundaries() {
        let addr_split_7 = "aaaaéé.example.com";
        let addr_split_8 = "aaaaaéé.example.com";
        let addr_split_7_and_8 = "aaaaaa日.example.com";
        assert!(!addr_split_7.is_char_boundary(7));
        assert!(!addr_split_8.is_char_boundary(8));
        assert!(!addr_split_7_and_8.is_char_boundary(7));
        assert!(!addr_split_7_and_8.is_char_boundary(8));

        let other_https = Url::parse("https://registry.example.com").unwrap();

        for addr in [addr_split_7, addr_split_8, addr_split_7_and_8] {
            let matching_https = Url::parse(&format!("https://{addr}")).unwrap();
            let downgrade_http = Url::parse(&format!("http://{addr}:443")).unwrap();

            assert!(
                verify_registry_auth_origin_binding(&matching_https, &mk_auth(addr, true)).is_ok(),
                "matching IDN origin {addr} should succeed without panicking"
            );
            assert!(
                verify_registry_auth_origin_binding(&other_https, &mk_auth(addr, true)).is_err(),
                "mismatched IDN origin {addr} should return Err without panicking"
            );
            assert!(
                verify_registry_auth_origin_binding(&downgrade_http, &mk_auth(addr, true)).is_err(),
                "plaintext http:// downgrade for TLS-verified IDN {addr} should return Err"
            );
        }

        let ep_http_5000 = Url::parse("http://127.0.0.1:5000").unwrap();
        assert!(
            verify_registry_auth_origin_binding(
                &ep_http_5000,
                &mk_auth("HTTP://127.0.0.1:5000", true)
            )
            .is_ok()
        );
        assert!(
            verify_registry_auth_origin_binding(
                &ep_http_5000,
                &mk_auth("HTTPS://127.0.0.1:5000", false)
            )
            .is_err()
        );
    }

    #[test]
    fn ensure_bearer_realm_https_blocks_downgrade() {
        let https_base = Url::parse("https://registry.example.com:5000").unwrap();
        let http_base = Url::parse("http://127.0.0.1:5000").unwrap();
        let http_realm = Url::parse("http://127.0.0.1:5000/token").unwrap();
        let https_realm = Url::parse("https://auth.example.com/token").unwrap();

        assert!(ensure_bearer_realm_https_if_required(&https_base, &http_realm, false).is_err());
        assert!(ensure_bearer_realm_https_if_required(&https_base, &http_realm, true).is_err());
        assert!(ensure_bearer_realm_https_if_required(&http_base, &http_realm, true).is_err());
        assert!(ensure_bearer_realm_https_if_required(&http_base, &http_realm, false).is_ok());
        assert!(ensure_bearer_realm_https_if_required(&https_base, &https_realm, false).is_ok());
        assert!(ensure_bearer_realm_https_if_required(&https_base, &https_realm, true).is_ok());
    }
}
