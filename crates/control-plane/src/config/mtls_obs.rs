//! Wave 1.4B configuration sections: Agent mTLS PKI, Terminal S3 recording, RDS TLS/IAM,
//! Kubernetes network/TLS policy, and structured JSON logging + OTLP export.

use core::fmt;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use common::pki::validate_ca_bundle;
use common::ssrf::IpCidr;
use secrecy::{ExposeSecret, SecretString};
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use super::parsers::{parse_bool_default, parse_optional_trimmed, parse_range, trim_to_secret};

/// Allowed proxy-forwarded mTLS client certificate header mode (`Off` fail-closed default).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AgentMtlsProxyHeaderMode {
    #[default]
    Off,
    AmznLeaf,
    AmznPassthrough,
    CustomPem,
}

/// Server-side ECDSA P-256 CA, optional direct mTLS listener, and mTLS enforcement config.
#[derive(Clone)]
pub struct AgentPkiConfig {
    pub ca_cert_pem: Option<String>,
    pub ca_key_pem: Option<SecretString>,
    pub require_mtls: bool,
    pub cert_ttl_days: u32,
    pub mtls_bind_addr: Option<SocketAddr>,
    pub mtls_server_cert_pem: Option<String>,
    pub mtls_server_key_pem: Option<SecretString>,
    pub proxy_header_mode: AgentMtlsProxyHeaderMode,
}

impl AgentPkiConfig {
    pub fn ca_key_pem(&self) -> Option<&str> {
        self.ca_key_pem.as_ref().map(ExposeSecret::expose_secret)
    }
}

impl fmt::Debug for AgentPkiConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentPkiConfig")
            .field(
                "ca_cert_pem_len",
                &self.ca_cert_pem.as_ref().map(String::len),
            )
            .field(
                "ca_key_pem",
                &self.ca_key_pem.as_ref().map(|_| "[REDACTED]"),
            )
            .field("require_mtls", &self.require_mtls)
            .field("cert_ttl_days", &self.cert_ttl_days)
            .field("mtls_bind_addr", &self.mtls_bind_addr)
            .field(
                "mtls_server_cert_pem_len",
                &self.mtls_server_cert_pem.as_ref().map(String::len),
            )
            .field(
                "mtls_server_key_pem",
                &self.mtls_server_key_pem.as_ref().map(|_| "[REDACTED]"),
            )
            .field("proxy_header_mode", &self.proxy_header_mode)
            .finish()
    }
}

/// Interactive Host PTY / Exec idle timeout and optional encrypted S3 recording target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalConfig {
    pub idle_timeout: Duration,
    pub recordings_s3_uri: Option<String>,
    pub recordings_endpoint_url: Option<String>,
    pub recordings_region: Option<String>,
}

/// PostgreSQL / AWS RDS authentication mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RdsAuthMode {
    Password,
    Iam,
}

/// AWS RDS TLS CA bundle verification and IAM auth configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RdsConfig {
    pub ca_bundle_path: Option<String>,
    pub auth_mode: RdsAuthMode,
}

/// Kubernetes API SSRF private CIDR allowlist and TLS verification override policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct K8sSecurityConfig {
    pub allow_private_cidrs: Vec<IpCidr>,
    pub allow_insecure_tls: bool,
}

/// Process log formatting mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    Text,
    Json,
}

/// Logging format and optional OTLP/HTTP trace export configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservabilityConfig {
    pub log_format: LogFormat,
    pub otlp_endpoint: Option<String>,
    pub allow_private_cidrs: Vec<IpCidr>,
    pub allow_insecure_http: bool,
}

pub(super) fn parse_agent_pki(map: &mut HashMap<String, String>) -> anyhow::Result<AgentPkiConfig> {
    let ca_cert_pem = load_pem_or_path(
        map.remove("AGENT_CA_CERT_PEM"),
        map.remove("AGENT_CA_CERT_PATH"),
        "AGENT_CA_CERT_PEM",
        "AGENT_CA_CERT_PATH",
    )?;
    let ca_key_pem = load_secret_pem_or_path(
        map.remove("AGENT_CA_KEY_PEM"),
        map.remove("AGENT_CA_KEY_PATH"),
        "AGENT_CA_KEY_PEM",
        "AGENT_CA_KEY_PATH",
    )?;
    let require_mtls = parse_bool_default(map, "AGENT_REQUIRE_MTLS", false)?;
    let cert_ttl_days = parse_range(map, "AGENT_CERT_TTL_DAYS", 7_u32, 1, 30)?;
    let mtls_bind_addr = parse_optional_trimmed(map.remove("AGENT_MTLS_BIND_ADDR"))
        .map(|raw| {
            raw.parse::<SocketAddr>()
                .with_context(|| format!("AGENT_MTLS_BIND_ADDR '{raw}' is invalid SocketAddr"))
        })
        .transpose()?;
    let mtls_server_cert_pem = load_pem_or_path(
        map.remove("AGENT_MTLS_SERVER_CERT_PEM"),
        map.remove("AGENT_MTLS_SERVER_CERT_PATH"),
        "AGENT_MTLS_SERVER_CERT_PEM",
        "AGENT_MTLS_SERVER_CERT_PATH",
    )?;
    let mtls_server_key_pem = load_secret_pem_or_path(
        map.remove("AGENT_MTLS_SERVER_KEY_PEM"),
        map.remove("AGENT_MTLS_SERVER_KEY_PATH"),
        "AGENT_MTLS_SERVER_KEY_PEM",
        "AGENT_MTLS_SERVER_KEY_PATH",
    )?;
    let proxy_header_mode = match parse_optional_trimmed(map.remove("AGENT_MTLS_PROXY_HEADER_MODE"))
    {
        None => AgentMtlsProxyHeaderMode::Off,
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "off" => AgentMtlsProxyHeaderMode::Off,
            "amzn_leaf" => AgentMtlsProxyHeaderMode::AmznLeaf,
            "amzn_passthrough" => AgentMtlsProxyHeaderMode::AmznPassthrough,
            "custom_pem" => AgentMtlsProxyHeaderMode::CustomPem,
            other => bail!(
                "AGENT_MTLS_PROXY_HEADER_MODE must be 'off', 'amzn_leaf', 'amzn_passthrough', or 'custom_pem' (got '{other}')"
            ),
        },
    };

    if ca_key_pem.is_some() && ca_cert_pem.is_none() {
        bail!("AGENT_CA_CERT_PEM or AGENT_CA_CERT_PATH is required when AGENT_CA_KEY is set");
    }
    if require_mtls && (ca_cert_pem.is_none() || ca_key_pem.is_none()) {
        bail!(
            "AGENT_REQUIRE_MTLS=true requires valid AGENT_CA_CERT_(PEM|PATH) and AGENT_CA_KEY_(PEM|PATH)"
        );
    }
    if let Some(ref cert_pem) = ca_cert_pem {
        validate_ca_bundle(
            cert_pem,
            ca_key_pem.as_ref().map(ExposeSecret::expose_secret),
        )
        .context("validating AGENT_CA certificate/key bundle")?;
    }

    let any_mtls_srv =
        mtls_bind_addr.is_some() || mtls_server_cert_pem.is_some() || mtls_server_key_pem.is_some();
    if any_mtls_srv {
        ensure!(
            mtls_bind_addr.is_some()
                && mtls_server_cert_pem.is_some()
                && mtls_server_key_pem.is_some(),
            "AGENT_MTLS_BIND_ADDR, AGENT_MTLS_SERVER_CERT_PATH, and AGENT_MTLS_SERVER_KEY_PATH must all be set together"
        );
        let ca_pem = ca_cert_pem.as_deref().context(
            "AGENT_CA_CERT_PEM or AGENT_CA_CERT_PATH is required when AGENT_MTLS_BIND_ADDR is configured",
        )?;
        #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
        if let (Some(srv_cert), Some(srv_key)) = (
            mtls_server_cert_pem.as_deref(),
            mtls_server_key_pem.as_ref(),
        ) {
            crate::http::server::build_rustls_mtls_acceptor(
                srv_cert,
                srv_key.expose_secret(),
                ca_pem,
            )
            .context("validating AGENT_MTLS server cert/key against agent CA")?;
        }
        #[cfg(all(target_os = "windows", target_env = "gnu"))]
        let _ca_pem_unused = ca_pem;
    }

    Ok(AgentPkiConfig {
        ca_cert_pem,
        ca_key_pem,
        require_mtls,
        cert_ttl_days,
        mtls_bind_addr,
        mtls_server_cert_pem,
        mtls_server_key_pem,
        proxy_header_mode,
    })
}

pub(super) fn parse_terminal_config(
    map: &mut HashMap<String, String>,
    aws_region: Option<&str>,
) -> anyhow::Result<TerminalConfig> {
    let idle_secs = parse_range(map, "TERMINAL_IDLE_TIMEOUT_SECS", 600_u64, 30, 3_600)?;
    let recordings_s3_uri = parse_optional_trimmed(map.remove("TERMINAL_RECORDINGS_S3_URI"));
    if let Some(ref uri) = recordings_s3_uri {
        common::parse_s3_uri_parts(uri, false)
            .map_err(|msg| anyhow::anyhow!("TERMINAL_RECORDINGS_S3_URI invalid: {msg}"))?;
    }

    let recordings_endpoint_url =
        parse_optional_trimmed(map.remove("TERMINAL_RECORDINGS_ENDPOINT_URL"));
    if let Some(ref ep) = recordings_endpoint_url {
        let parsed =
            Url::parse(ep).context("TERMINAL_RECORDINGS_ENDPOINT_URL must be a valid URL")?;
        #[cfg(any(test, feature = "test-support"))]
        let scheme_ok = matches!(parsed.scheme(), "https" | "http");
        #[cfg(not(any(test, feature = "test-support")))]
        let scheme_ok = parsed.scheme() == "https";
        ensure!(
            scheme_ok && parsed.has_host(),
            "TERMINAL_RECORDINGS_ENDPOINT_URL must use https:// with a valid host"
        );
        ensure!(
            parsed.username().is_empty()
                && parsed.password().is_none()
                && parsed.query().is_none()
                && parsed.fragment().is_none(),
            "TERMINAL_RECORDINGS_ENDPOINT_URL must not contain userinfo, query, or fragment"
        );
    }

    let recordings_region = parse_optional_trimmed(map.remove("TERMINAL_RECORDINGS_REGION"))
        .or_else(|| {
            aws_region
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        });
    if recordings_s3_uri.is_some() {
        ensure!(
            recordings_region.is_some(),
            "TERMINAL_RECORDINGS_REGION or AWS_REGION is required when TERMINAL_RECORDINGS_S3_URI is configured"
        );
    }

    Ok(TerminalConfig {
        idle_timeout: Duration::from_secs(idle_secs),
        recordings_s3_uri: recordings_s3_uri.map(|u| u.trim_end_matches('/').to_owned()),
        recordings_endpoint_url: recordings_endpoint_url
            .map(|e| e.trim_end_matches('/').to_owned()),
        recordings_region,
    })
}

pub(super) fn parse_rds_config(
    map: &mut HashMap<String, String>,
    aws_region: Option<&str>,
) -> anyhow::Result<RdsConfig> {
    let ca_bundle_path = parse_optional_trimmed(map.remove("RDS_CA_BUNDLE_PATH"));
    if let Some(ref path) = ca_bundle_path {
        let bytes =
            std::fs::read(path).with_context(|| format!("reading RDS_CA_BUNDLE_PATH '{path}'"))?;
        ensure!(
            !bytes.is_empty(),
            "RDS_CA_BUNDLE_PATH '{path}' must not be empty"
        );
    }
    let auth_mode = match parse_optional_trimmed(map.remove("RDS_AUTH_MODE")) {
        None => RdsAuthMode::Password,
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "password" => RdsAuthMode::Password,
            "iam" => RdsAuthMode::Iam,
            other => bail!("RDS_AUTH_MODE must be 'password' or 'iam' (got '{other}')"),
        },
    };
    if auth_mode == RdsAuthMode::Iam {
        ensure!(
            aws_region.is_some_and(|r| !r.trim().is_empty()),
            "AWS_REGION (or AWS_DEFAULT_REGION) is required when RDS_AUTH_MODE=iam"
        );
    }
    Ok(RdsConfig {
        ca_bundle_path,
        auth_mode,
    })
}

pub(super) fn parse_k8s_security(
    map: &mut HashMap<String, String>,
) -> anyhow::Result<K8sSecurityConfig> {
    let allow_private_cidrs = match parse_optional_trimmed(map.remove("ALLOW_PRIVATE_K8S_CIDRS")) {
        None => Vec::new(),
        Some(raw) => raw
            .split(',')
            .map(|part| IpCidr::parse(part).map_err(anyhow::Error::msg))
            .collect::<anyhow::Result<Vec<_>>>()?,
    };
    let allow_insecure_tls = parse_bool_default(map, "ALLOW_INSECURE_K8S_TLS", false)?;
    Ok(K8sSecurityConfig {
        allow_private_cidrs,
        allow_insecure_tls,
    })
}

pub(super) fn parse_log_format(map: &mut HashMap<String, String>) -> anyhow::Result<LogFormat> {
    match parse_optional_trimmed(map.remove("LOG_FORMAT")) {
        None => Ok(LogFormat::Text),
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "text" => Ok(LogFormat::Text),
            "json" => Ok(LogFormat::Json),
            other => bail!("LOG_FORMAT must be 'text' or 'json' (got '{other}')"),
        },
    }
}

pub(super) fn parse_observability(
    map: &mut HashMap<String, String>,
) -> anyhow::Result<ObservabilityConfig> {
    let log_format = parse_log_format(map)?;
    let allow_private_cidrs = match parse_optional_trimmed(map.remove("ALLOW_PRIVATE_OTEL_CIDRS")) {
        None => Vec::new(),
        Some(raw) => raw
            .split(',')
            .map(|part| IpCidr::parse(part).map_err(anyhow::Error::msg))
            .collect::<anyhow::Result<Vec<_>>>()?,
    };
    let allow_insecure_http = parse_bool_default(map, "OTEL_ALLOW_INSECURE_HTTP", false)?;
    let otlp_endpoint = parse_optional_trimmed(map.remove("OTEL_EXPORTER_OTLP_ENDPOINT"));
    if let Some(ref raw_ep) = otlp_endpoint {
        if allow_insecure_http {
            common::ssrf::validate_http_or_https_url_with_allowed_private(
                raw_ep,
                None,
                &allow_private_cidrs,
                true,
            )
            .map_err(|err| anyhow::anyhow!("OTEL_EXPORTER_OTLP_ENDPOINT rejected: {err}"))?;
        } else {
            #[cfg(not(any(test, feature = "test-support")))]
            common::ssrf::validate_https_url_with_allowed_private(
                raw_ep,
                None,
                &allow_private_cidrs,
            )
            .map_err(|err| anyhow::anyhow!("OTEL_EXPORTER_OTLP_ENDPOINT rejected: {err}"))?;
            #[cfg(any(test, feature = "test-support"))]
            common::ssrf::validate_url_allowing_http_loopback_for_test(
                raw_ep,
                None,
                &allow_private_cidrs,
            )
            .map_err(|err| anyhow::anyhow!("OTEL_EXPORTER_OTLP_ENDPOINT rejected: {err}"))?;
        }
    }
    Ok(ObservabilityConfig {
        log_format,
        otlp_endpoint: otlp_endpoint.map(|s| s.trim_end_matches('/').to_owned()),
        allow_private_cidrs,
        allow_insecure_http,
    })
}

fn load_pem_or_path(
    raw_pem: Option<String>,
    raw_path: Option<String>,
    pem_key: &str,
    path_key: &str,
) -> anyhow::Result<Option<String>> {
    match (
        parse_optional_trimmed(raw_pem),
        parse_optional_trimmed(raw_path),
    ) {
        (Some(_), Some(_)) => bail!("cannot specify both {pem_key} and {path_key}"),
        (Some(pem), None) => Ok(Some(pem)),
        (None, Some(path)) => {
            let content = std::fs::read_to_string(&path)
                .with_context(|| format!("reading {path_key} '{path}'"))?;
            let trimmed = content.trim();
            ensure!(!trimmed.is_empty(), "{path_key} '{path}' is empty");
            Ok(Some(trimmed.to_owned()))
        }
        (None, None) => Ok(None),
    }
}

fn load_secret_pem_or_path(
    raw_pem: Option<String>,
    raw_path: Option<String>,
    pem_key: &str,
    path_key: &str,
) -> anyhow::Result<Option<SecretString>> {
    let pem_opt = raw_pem.and_then(trim_to_secret);
    let path_opt = parse_optional_trimmed(raw_path);
    match (pem_opt, path_opt) {
        (Some(_), Some(_)) => bail!("cannot specify both {pem_key} and {path_key}"),
        (Some(secret), None) => Ok(Some(secret)),
        (None, Some(path)) => {
            let mut content = Zeroizing::new(
                std::fs::read_to_string(&path)
                    .with_context(|| format!("reading {path_key} '{path}'"))?,
            );
            let taken = core::mem::take(&mut *content);
            let secret =
                trim_to_secret(taken).with_context(|| format!("{path_key} '{path}' is empty"))?;
            content.zeroize();
            Ok(Some(secret))
        }
        (None, None) => Ok(None),
    }
}
