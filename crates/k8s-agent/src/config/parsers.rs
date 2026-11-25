//! Pure environment-variable and Linux `/proc/self/auxv` parsers for [`super::AgentConfig`].

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use common::WorkspaceId;
use secrecy::SecretString;
use tokio_tungstenite::tungstenite::http::Uri;
use zeroize::Zeroize;

use super::{
    ConfigError, DEFAULT_HEALTH_PORT, DEFAULT_LOG_FILTER, DEFAULT_LOG_PATHS, MIN_PAGE_SIZE_BYTES,
};
use crate::backup::DEFAULT_SECRETS_ENV_PATH;
use crate::backup::s3_writer::{DEFAULT_S3_PART_SIZE_BYTES, S3WriterConfig};
use crate::logs_watcher::LogSourceSpec;

pub fn parse_workspace_from_token(token: &str) -> Result<WorkspaceId, ConfigError> {
    let trimmed = token.trim();
    let rest = trimmed
        .strip_prefix("k8sa_")
        .ok_or(ConfigError::InvalidAuthTokenFormat)?;
    let (ws_str, secret) = rest
        .split_once('_')
        .ok_or(ConfigError::InvalidAuthTokenFormat)?;
    if secret.trim().is_empty() {
        return Err(ConfigError::InvalidAuthTokenFormat);
    }
    ws_str
        .parse::<WorkspaceId>()
        .map_err(|_| ConfigError::InvalidAuthTokenFormat)
}

pub fn detect_hostname(
    agent_hostname: Option<String>,
    env_hostname: Option<String>,
    computername: Option<String>,
    proc_root: &Path,
) -> Result<String, ConfigError> {
    detect_hostname_from_paths(
        agent_hostname,
        env_hostname,
        computername,
        &proc_root.join("sys/kernel/hostname"),
        Path::new("/etc/hostname"),
    )
}

pub(crate) fn detect_hostname_from_paths(
    agent_hostname: Option<String>,
    env_hostname: Option<String>,
    computername: Option<String>,
    proc_hostname_path: &Path,
    etc_hostname_path: &Path,
) -> Result<String, ConfigError> {
    for cand in [agent_hostname, env_hostname, computername] {
        if let Some(host) = trimmed_non_empty(cand) {
            return Ok(host);
        }
    }
    for path in [proc_hostname_path, etc_hostname_path] {
        if let Ok(raw) = std::fs::read_to_string(path) {
            let host = raw.trim();
            if !host.is_empty() {
                return Ok(host.to_owned());
            }
        }
    }
    Err(ConfigError::MissingHostname(
        proc_hostname_path.display().to_string(),
    ))
}

/// Parses Linux `/proc/self/auxv` (`[usize; 2]` native-endian pairs) for `AT_PAGESZ = 6` until `AT_NULL = 0`.
pub fn parse_auxv_page_size(raw: &[u8]) -> Option<u64> {
    const AT_NULL: usize = 0;
    const AT_PAGESZ: usize = 6;
    const WORD_SIZE: usize = std::mem::size_of::<usize>();
    const ENTRY_SIZE: usize = WORD_SIZE * 2;

    let mut rest = raw;
    while rest.len() >= ENTRY_SIZE {
        let (key_bytes, after_key) = rest.split_at(WORD_SIZE);
        let (val_bytes, next) = after_key.split_at(WORD_SIZE);
        rest = next;
        let key = usize::from_ne_bytes(key_bytes.try_into().ok()?);
        let val = usize::from_ne_bytes(val_bytes.try_into().ok()?);
        if key == AT_NULL {
            break;
        }
        if key == AT_PAGESZ {
            let page_size = u64::try_from(val).ok()?;
            return is_valid_page_size(page_size).then_some(page_size);
        }
    }
    None
}

fn is_valid_page_size(page_size: u64) -> bool {
    page_size >= MIN_PAGE_SIZE_BYTES && page_size.is_power_of_two()
}

pub(super) fn detect_os_page_size(
    override_raw: Option<String>,
    proc_root: &Path,
) -> anyhow::Result<u64> {
    if let Some(raw) = trimmed_non_empty(override_raw) {
        let parsed = raw.parse::<u64>().with_context(|| {
            format!("AGENT_OS_PAGE_SIZE must be a positive integer, got '{raw}'")
        })?;
        ensure!(
            is_valid_page_size(parsed),
            "AGENT_OS_PAGE_SIZE must be a power of two >= {MIN_PAGE_SIZE_BYTES}, got {parsed}"
        );
        return Ok(parsed);
    }
    #[cfg(target_os = "linux")]
    {
        let primary = proc_root.join("self").join("auxv");
        let bytes = match std::fs::read(&primary) {
            Ok(data) => data,
            Err(err) if proc_root != Path::new(super::DEFAULT_PROC_ROOT) => {
                std::fs::read("/proc/self/auxv").with_context(|| {
                    format!(
                        "failed to read Linux auxv at {} ({err}) or /proc/self/auxv",
                        primary.display()
                    )
                })?
            }
            Err(err) => {
                bail!("failed to read Linux auxv at {}: {err}", primary.display());
            }
        };
        parse_auxv_page_size(&bytes).context("missing or invalid AT_PAGESZ entry in Linux auxv")
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = proc_root;
        Ok(MIN_PAGE_SIZE_BYTES)
    }
}

pub(super) fn parse_control_plane_url(raw: Option<String>) -> anyhow::Result<String> {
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

pub(super) fn parse_auth_token(raw: Option<String>) -> anyhow::Result<SecretString> {
    let val = raw.context("AGENT_AUTH_TOKEN is required")?;
    trim_to_secret(val).context("AGENT_AUTH_TOKEN must not be empty")
}

pub(super) fn parse_loopback_bind(raw: Option<String>) -> anyhow::Result<SocketAddr> {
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

pub(super) fn parse_bool_default(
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

pub(super) fn parse_log_filter(raw: Option<String>) -> anyhow::Result<String> {
    let filter = trimmed_non_empty(raw).unwrap_or_else(|| DEFAULT_LOG_FILTER.to_owned());
    tracing_subscriber::EnvFilter::try_new(&filter)
        .with_context(|| format!("RUST_LOG directive '{filter}' is invalid"))?;
    Ok(filter)
}

pub(super) fn parse_log_paths(raw: Option<String>) -> anyhow::Result<(Vec<LogSourceSpec>, bool)> {
    let Some(trimmed) = trimmed_non_empty(raw) else {
        let defaults = DEFAULT_LOG_PATHS
            .into_iter()
            .map(|p| LogSourceSpec {
                source: format!("host:{p}"),
                path: PathBuf::from(p),
            })
            .collect();
        return Ok((defaults, false));
    };
    let parsed = trimmed
        .split(',')
        .map(parse_log_entry)
        .collect::<anyhow::Result<Vec<LogSourceSpec>>>()?;
    Ok((parsed, true))
}

fn parse_log_entry(segment: &str) -> anyhow::Result<LogSourceSpec> {
    let entry = segment.trim();
    ensure!(
        !entry.is_empty(),
        "AGENT_LOG_PATHS must not contain empty entries"
    );
    ensure!(
        !entry.contains('\0'),
        "AGENT_LOG_PATHS must not contain NUL bytes"
    );
    let (source, path) = match entry.split_once('=') {
        Some((src, path)) => {
            let (s, p) = (src.trim(), path.trim());
            ensure!(
                !s.is_empty() && !p.is_empty(),
                "AGENT_LOG_PATHS source=path must be non-empty"
            );
            (s.to_owned(), p)
        }
        None => (format!("host:{entry}"), entry),
    };
    Ok(LogSourceSpec {
        source,
        path: PathBuf::from(path),
    })
}

pub(super) fn parse_path_default(
    raw: Option<String>,
    default_path: &str,
    var_name: &str,
) -> anyhow::Result<PathBuf> {
    match trimmed_non_empty(raw) {
        Some(val) => {
            ensure!(!val.contains('\0'), "{var_name} must not contain NUL bytes");
            Ok(PathBuf::from(val))
        }
        None => Ok(PathBuf::from(default_path)),
    }
}

pub(super) fn parse_positive_secs(
    raw: Option<String>,
    default_secs: u64,
    var_name: &str,
) -> anyhow::Result<Duration> {
    let secs = match trimmed_non_empty(raw) {
        Some(val) => val
            .parse::<u64>()
            .with_context(|| format!("{var_name} must be a positive integer"))?,
        None => default_secs,
    };
    ensure!(secs >= 1, "{var_name} must be >= 1 second");
    ensure!(secs <= 86_400 * 365, "{var_name} exceeds maximum 1 year");
    Ok(Duration::from_secs(secs))
}

pub(super) fn parse_secrets_env_path(raw: Option<String>) -> anyhow::Result<Option<PathBuf>> {
    if let Some(p) = trimmed_non_empty(raw) {
        ensure!(
            !p.contains('\0'),
            "AGENT_SECRETS_ENV_PATH must not contain NUL bytes"
        );
        return Ok(Some(PathBuf::from(p)));
    }
    #[cfg(unix)]
    {
        Ok(Some(PathBuf::from(DEFAULT_SECRETS_ENV_PATH)))
    }
    #[cfg(not(unix))]
    {
        let _ = DEFAULT_SECRETS_ENV_PATH;
        Ok(None)
    }
}

fn trimmed_non_empty(raw: Option<String>) -> Option<String> {
    raw.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

fn trim_to_secret(mut val: String) -> Option<SecretString> {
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

pub(super) fn parse_s3_writer_config(
    raw_id: Option<String>,
    raw_secret: Option<String>,
    raw_region: Option<String>,
    raw_endpoint: Option<String>,
) -> anyhow::Result<Option<S3WriterConfig>> {
    let access_key_id = raw_id.and_then(trim_to_secret);
    let secret_access_key = raw_secret.and_then(trim_to_secret);
    match (access_key_id, secret_access_key) {
        (None, None) => Ok(None),
        (Some(id), Some(secret)) => {
            let region = trimmed_non_empty(raw_region).context(
                "AWS_REGION is required when AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY are set",
            )?;
            let endpoint_url = trimmed_non_empty(raw_endpoint);
            Ok(Some(S3WriterConfig {
                endpoint_url,
                region,
                access_key_id: id,
                secret_access_key: secret,
                part_size_bytes: DEFAULT_S3_PART_SIZE_BYTES,
                #[cfg(feature = "test-support")]
                allow_insecure_http_for_tests: false,
            }))
        }
        _ => bail!("AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY must both be set or both omitted"),
    }
}
