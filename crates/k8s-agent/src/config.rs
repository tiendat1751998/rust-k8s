//! Fail-fast edge daemon configuration enforcing strict loopback health binding and secret redaction.

use core::fmt;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;

use anyhow::{Context, bail, ensure};
use common::WorkspaceId;
use secrecy::{ExposeSecret, SecretString};
use tokio_tungstenite::tungstenite::http::Uri;
use zeroize::Zeroize;

use crate::backup::DEFAULT_SECRETS_ENV_PATH;
use crate::backup::s3_writer::{DEFAULT_S3_PART_SIZE_BYTES, S3WriterConfig};

pub const DEFAULT_HEALTH_PORT: u16 = 9100;

/// Validated runtime configuration for `crates/k8s-agent`.
#[derive(Clone)]
pub struct AgentConfig {
    pub control_plane_url: String,
    pub auth_token: SecretString,
    pub workspace_id: WorkspaceId,
    pub health_bind: SocketAddr,
    pub enable_host_shell: bool,
    pub hostname: String,
    pub secrets_env_path: Option<PathBuf>,
    pub s3_writer: Option<S3WriterConfig>,
}

impl AgentConfig {
    /// Loads and validates agent configuration from process environment variables.
    pub fn from_env() -> anyhow::Result<Self> {
        Self::from_vars(std::env::vars())
    }

    /// Loads and validates agent configuration from an arbitrary `(key, value)` iterator.
    pub fn from_vars<I, K, V>(vars: I) -> anyhow::Result<Self>
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let mut map: HashMap<String, String> = vars
            .into_iter()
            .map(|(k, v)| (k.into(), v.into()))
            .collect();

        let control_plane_url = parse_control_plane_url(map.remove("CONTROL_PLANE_URL"))?;
        let auth_token = parse_auth_token(map.remove("AGENT_AUTH_TOKEN"))?;
        let workspace_id = parse_workspace_from_token(auth_token.expose_secret());
        let health_bind = parse_loopback_bind(map.remove("AGENT_HEALTH_BIND"))?;
        let enable_host_shell = parse_bool_default(
            map.remove("AGENT_ENABLE_HOST_SHELL"),
            false,
            "AGENT_ENABLE_HOST_SHELL",
        )?;
        let hostname = parse_hostname(
            map.remove("AGENT_HOSTNAME")
                .or_else(|| map.remove("HOSTNAME"))
                .or_else(|| map.remove("COMPUTERNAME")),
        );
        let secrets_env_path = parse_secrets_env_path(map.remove("AGENT_SECRETS_ENV_PATH"));
        let s3_writer = parse_s3_writer_config(
            map.remove("AWS_ACCESS_KEY_ID"),
            map.remove("AWS_SECRET_ACCESS_KEY"),
            map.remove("AWS_REGION"),
            map.remove("AWS_ENDPOINT_URL")
                .or_else(|| map.remove("S3_ENDPOINT_URL")),
        )?;

        for mut leftover in map.into_values() {
            leftover.zeroize();
        }

        Ok(Self {
            control_plane_url,
            auth_token,
            workspace_id,
            health_bind,
            enable_host_shell,
            hostname,
            secrets_env_path,
            s3_writer,
        })
    }

    pub fn auth_token(&self) -> &str {
        self.auth_token.expose_secret()
    }
}

impl fmt::Debug for AgentConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentConfig")
            .field("control_plane_url", &self.control_plane_url)
            .field("auth_token", &"[REDACTED]")
            .field("health_bind", &self.health_bind)
            .field("enable_host_shell", &self.enable_host_shell)
            .field("hostname", &self.hostname)
            .finish()
    }
}

fn parse_control_plane_url(raw: Option<String>) -> anyhow::Result<String> {
    let val = raw.context("CONTROL_PLANE_URL is required")?;
    let trimmed = val.trim();
    ensure!(!trimmed.is_empty(), "CONTROL_PLANE_URL must not be empty");
    let uri: Uri = trimmed
        .parse()
        .context("CONTROL_PLANE_URL must be a valid WebSocket URI")?;
    let scheme = uri
        .scheme_str()
        .context("CONTROL_PLANE_URL must use lowercase ws:// or wss:// scheme")?;
    ensure!(
        matches!(scheme, "ws" | "wss")
            && (trimmed.starts_with("ws://") || trimmed.starts_with("wss://")),
        "CONTROL_PLANE_URL must use lowercase ws:// or wss:// scheme"
    );
    let authority = uri
        .authority()
        .context("CONTROL_PLANE_URL must include a target authority")?;
    ensure!(
        !authority.as_str().contains('@'),
        "CONTROL_PLANE_URL must not contain userinfo"
    );
    ensure!(
        uri.query().is_none(),
        "CONTROL_PLANE_URL must not contain query parameters"
    );
    let host = uri
        .host()
        .filter(|h| !h.is_empty())
        .context("CONTROL_PLANE_URL must include a target host")?;
    if scheme == "ws" {
        ensure!(
            is_loopback_host(host),
            "CONTROL_PLANE_URL must use wss:// for non-loopback hosts; ws:// is restricted to loopback"
        );
    }
    Ok(trimmed.to_owned())
}

fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Some(ipv6) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        return ipv6
            .parse::<std::net::Ipv6Addr>()
            .is_ok_and(|ip| ip.is_loopback());
    }
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn parse_auth_token(raw: Option<String>) -> anyhow::Result<SecretString> {
    let mut val = raw.context("AGENT_AUTH_TOKEN is required")?;
    let trimmed = val.trim();
    if trimmed.is_empty() {
        val.zeroize();
        bail!("AGENT_AUTH_TOKEN must not be empty");
    }
    if trimmed.len() == val.len() {
        Ok(SecretString::from(val))
    } else {
        let owned = trimmed.to_owned();
        val.zeroize();
        Ok(SecretString::from(owned))
    }
}

fn parse_loopback_bind(raw: Option<String>) -> anyhow::Result<SocketAddr> {
    let addr = match raw {
        Some(val) if !val.trim().is_empty() => val
            .trim()
            .parse::<SocketAddr>()
            .context("AGENT_HEALTH_BIND must be a valid host:port socket address")?,
        _ => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_HEALTH_PORT),
    };
    ensure!(
        addr.ip().is_loopback(),
        "AGENT_HEALTH_BIND must bind strictly to a loopback IP (127.0.0.1 or ::1); refusing {addr}"
    );
    Ok(addr)
}

fn parse_bool_default(
    raw: Option<String>,
    default_val: bool,
    var_name: &str,
) -> anyhow::Result<bool> {
    let Some(val) = raw else {
        return Ok(default_val);
    };
    match val.trim().to_ascii_lowercase().as_str() {
        "" => Ok(default_val),
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        other => bail!("{var_name} must be true/false/1/0, got '{other}'"),
    }
}

fn parse_hostname(raw: Option<String>) -> String {
    raw.map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown-host".to_owned())
}

fn parse_workspace_from_token(token: &str) -> WorkspaceId {
    token
        .trim()
        .strip_prefix("k8sa_")
        .and_then(|rest| rest.split_once('_'))
        .and_then(|(ws_str, _)| ws_str.parse::<WorkspaceId>().ok())
        .unwrap_or_else(WorkspaceId::default_workspace)
}

fn parse_secrets_env_path(raw: Option<String>) -> Option<PathBuf> {
    if let Some(p) = raw.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(p));
    }
    #[cfg(unix)]
    {
        Some(PathBuf::from(DEFAULT_SECRETS_ENV_PATH))
    }
    #[cfg(not(unix))]
    {
        let _ = DEFAULT_SECRETS_ENV_PATH;
        None
    }
}

fn parse_optional_secret(raw: Option<String>) -> Option<SecretString> {
    let mut val = raw?;
    let trimmed = val.trim();
    if trimmed.is_empty() {
        val.zeroize();
        return None;
    }
    if trimmed.len() == val.len() {
        Some(SecretString::from(val))
    } else {
        let owned = trimmed.to_owned();
        val.zeroize();
        Some(SecretString::from(owned))
    }
}

fn parse_s3_writer_config(
    raw_id: Option<String>,
    raw_secret: Option<String>,
    raw_region: Option<String>,
    raw_endpoint: Option<String>,
) -> anyhow::Result<Option<S3WriterConfig>> {
    let access_key_id = parse_optional_secret(raw_id);
    let secret_access_key = parse_optional_secret(raw_secret);
    match (access_key_id, secret_access_key) {
        (None, None) => Ok(None),
        (Some(id), Some(secret)) => {
            let region = raw_region
                .map(|r| r.trim().to_owned())
                .filter(|r| !r.is_empty())
                .unwrap_or_else(|| "us-east-1".to_owned());
            let endpoint_url = raw_endpoint
                .map(|e| e.trim().to_owned())
                .filter(|e| !e.is_empty());
            Ok(Some(S3WriterConfig {
                endpoint_url,
                region,
                access_key_id: id,
                secret_access_key: secret,
                part_size_bytes: DEFAULT_S3_PART_SIZE_BYTES,
                allow_insecure_http_for_tests: false,
            }))
        }
        _ => bail!("AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY must both be set or both omitted"),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn valid_vars() -> Vec<(&'static str, &'static str)> {
        vec![
            (
                "CONTROL_PLANE_URL",
                "wss://cp.internal:8080/api/v1/agents/tunnel",
            ),
            (
                "AGENT_AUTH_TOKEN",
                "k8sa_00000000-0000-0000-0000-000000000001_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            ),
        ]
    }

    #[test]
    fn defaults_loopback_9100_host_shell_false_and_redacts_debug() {
        let cfg = AgentConfig::from_vars(valid_vars()).unwrap();
        assert_eq!(cfg.health_bind.to_string(), "127.0.0.1:9100");
        assert!(!cfg.enable_host_shell);

        let dbg = format!("{cfg:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("0123456789abcdef"));
    }

    #[test]
    fn rejects_non_loopback_binds_and_invalid_urls() {
        for bad_bind in [
            "0.0.0.0:9100",
            "[::]:9100",
            "192.168.1.10:9100",
            "10.0.0.5:9100",
        ] {
            let mut vars = valid_vars();
            vars.push(("AGENT_HEALTH_BIND", bad_bind));
            let err = AgentConfig::from_vars(vars).unwrap_err();
            assert!(
                err.to_string().contains("loopback"),
                "expected loopback error for {bad_bind}, got {err}"
            );
        }

        for good_bind in ["127.0.0.1:9100", "127.0.0.1:0", "[::1]:9100"] {
            let mut vars = valid_vars();
            vars.push(("AGENT_HEALTH_BIND", good_bind));
            assert!(AgentConfig::from_vars(vars).is_ok());
        }

        let bad_urls = [
            "https://cp.internal:8080/api/v1/agents/tunnel",
            "ws://cp.internal:8080/api/v1/agents/tunnel",
            "ws://10.0.0.5:8080/api/v1/agents/tunnel",
            "wss://user:pass@cp.internal/api/v1/agents/tunnel",
            "wss://cp.internal/api/v1/agents/tunnel?tok=secret",
            "WS://127.0.0.1:8080/api/v1/agents/tunnel",
        ];
        for bad_url in bad_urls {
            let vars = vec![("CONTROL_PLANE_URL", bad_url), ("AGENT_AUTH_TOKEN", "tok")];
            assert!(
                AgentConfig::from_vars(vars).is_err(),
                "expected CONTROL_PLANE_URL '{bad_url}' to be rejected"
            );
        }

        let good_urls = [
            "ws://127.0.0.1:8080/api/v1/agents/tunnel",
            "ws://[::1]:8080/api/v1/agents/tunnel",
            "ws://localhost:8080/api/v1/agents/tunnel",
            "wss://cp.internal:8080/api/v1/agents/tunnel",
        ];
        for good_url in good_urls {
            let vars = vec![("CONTROL_PLANE_URL", good_url), ("AGENT_AUTH_TOKEN", "tok")];
            assert!(
                AgentConfig::from_vars(vars).is_ok(),
                "expected CONTROL_PLANE_URL '{good_url}' to be accepted"
            );
        }

        let missing_tok = vec![(
            "CONTROL_PLANE_URL",
            "ws://127.0.0.1:8080/api/v1/agents/tunnel",
        )];
        assert!(AgentConfig::from_vars(missing_tok).is_err());
    }
}
