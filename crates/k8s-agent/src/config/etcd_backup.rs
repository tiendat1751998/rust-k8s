//! Tier-1 constants and Tier-2 fail-closed env parsing for Stage 9 M9.5 `etcd` snapshot backups.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use tokio_tungstenite::tungstenite::http::Uri;

/// `etcd` snapshot backup opt-in defaults strictly fail-closed (`false`).
pub const DEFAULT_ALLOW_ETCD_SNAPSHOT: bool = false;
/// Default `0700` scratch directory for temporary `etcd` snapshots and quarantined restores.
pub const DEFAULT_ETCD_SNAPSHOT_SCRATCH_DIR: &str = "/var/lib/k8s-agent/etcd-scratch";
/// Default absolute path to `etcdctl`.
pub const DEFAULT_ETCDCTL_BIN: &str = "/usr/local/bin/etcdctl";
/// Default loopback HTTPS endpoint for local control-plane `etcd`.
pub const DEFAULT_ETCD_ENDPOINTS: &str = "https://127.0.0.1:2379";
/// Bounded timeout for `etcdctl snapshot status --write-out=json` verification (`30s`).
pub const ETCD_STATUS_VERIFY_TIMEOUT: Duration = Duration::from_secs(30);

/// Validated agent-local configuration for fail-closed `etcd` snapshot backups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EtcdBackupConfig {
    pub allow_etcd_snapshot: bool,
    pub scratch_dir: PathBuf,
    pub etcdctl_bin: PathBuf,
    pub endpoints: Vec<String>,
    pub cacert_path: Option<PathBuf>,
    pub cert_path: Option<PathBuf>,
    pub key_path: Option<PathBuf>,
}

impl Default for EtcdBackupConfig {
    fn default() -> Self {
        Self {
            allow_etcd_snapshot: DEFAULT_ALLOW_ETCD_SNAPSHOT,
            scratch_dir: PathBuf::from(DEFAULT_ETCD_SNAPSHOT_SCRATCH_DIR),
            etcdctl_bin: PathBuf::from(DEFAULT_ETCDCTL_BIN),
            endpoints: vec![DEFAULT_ETCD_ENDPOINTS.to_owned()],
            cacert_path: None,
            cert_path: None,
            key_path: None,
        }
    }
}

/// Parses Stage 9 M9.5 `etcd` snapshot backup environment variables from `map`.
pub(crate) fn parse_etcd_backup_config(
    map: &mut HashMap<String, String>,
) -> anyhow::Result<EtcdBackupConfig> {
    let allow_etcd_snapshot = parse_bool_default(
        map.remove("AGENT_ALLOW_ETCD_SNAPSHOT"),
        DEFAULT_ALLOW_ETCD_SNAPSHOT,
        "AGENT_ALLOW_ETCD_SNAPSHOT",
    )?;
    let scratch_dir = validate_scratch_dir_path(parse_abs_path(
        map.remove("AGENT_ETCD_SNAPSHOT_SCRATCH_DIR"),
        DEFAULT_ETCD_SNAPSHOT_SCRATCH_DIR,
        "AGENT_ETCD_SNAPSHOT_SCRATCH_DIR",
    )?)?;
    let etcdctl_bin = parse_abs_path(
        map.remove("AGENT_ETCDCTL_BIN"),
        DEFAULT_ETCDCTL_BIN,
        "AGENT_ETCDCTL_BIN",
    )?;
    let endpoints = parse_etcd_endpoints(map.remove("AGENT_ETCD_ENDPOINTS"))?;
    let cacert_path = parse_optional_abs_path(
        map.remove("AGENT_ETCD_CACERT_PATH"),
        "AGENT_ETCD_CACERT_PATH",
    )?;
    let cert_path =
        parse_optional_abs_path(map.remove("AGENT_ETCD_CERT_PATH"), "AGENT_ETCD_CERT_PATH")?;
    let key_path =
        parse_optional_abs_path(map.remove("AGENT_ETCD_KEY_PATH"), "AGENT_ETCD_KEY_PATH")?;

    Ok(EtcdBackupConfig {
        allow_etcd_snapshot,
        scratch_dir,
        etcdctl_bin,
        endpoints,
        cacert_path,
        cert_path,
        key_path,
    })
}

/// Validates a single `etcd` endpoint URL: strict `https://`, loopback or RFC1918 private IP only,
/// no userinfo/query/fragment/control characters, and non-zero TCP port.
pub fn validate_etcd_endpoint(raw: &str, var_name: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim();
    ensure!(!trimmed.is_empty(), "{var_name} endpoint must not be empty");
    ensure!(
        !trimmed.contains('\0') && !trimmed.chars().any(char::is_control),
        "{var_name} must not contain NUL or control characters"
    );
    ensure!(
        trimmed.starts_with("https://"),
        "{var_name} must use lowercase https:// scheme"
    );
    ensure!(
        !trimmed.contains('#'),
        "{var_name} must not contain a URI fragment"
    );
    let uri: Uri = trimmed
        .parse()
        .with_context(|| format!("{var_name} contains invalid URI `{trimmed}`"))?;
    ensure!(
        uri.scheme_str() == Some("https"),
        "{var_name} must use https:// scheme"
    );
    let authority = uri
        .authority()
        .with_context(|| format!("{var_name} must include a target authority"))?;
    ensure!(
        !authority.as_str().contains('@'),
        "{var_name} must not contain userinfo"
    );
    ensure!(
        uri.query().is_none(),
        "{var_name} must not contain query parameters"
    );
    if let Some(port) = uri.port_u16() {
        ensure!(port > 0, "{var_name} port must be between 1 and 65535");
    }
    let host = uri
        .host()
        .filter(|h| !h.is_empty())
        .with_context(|| format!("{var_name} must include a host"))?;
    ensure!(
        is_allowed_etcd_host(host),
        "{var_name} host `{host}` must be loopback (127.0.0.0/8, ::1, localhost) or an RFC1918 private IPv4 address"
    );
    Ok(trimmed.to_owned())
}

fn parse_etcd_endpoints(raw: Option<String>) -> anyhow::Result<Vec<String>> {
    let Some(val) = raw.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) else {
        return Ok(vec![DEFAULT_ETCD_ENDPOINTS.to_owned()]);
    };
    let mut out = Vec::new();
    for entry in val.split(',') {
        let validated = validate_etcd_endpoint(entry, "AGENT_ETCD_ENDPOINTS")?;
        if !out.contains(&validated) {
            out.push(validated);
        }
    }
    ensure!(
        !out.is_empty(),
        "AGENT_ETCD_ENDPOINTS must contain at least one valid https:// endpoint"
    );
    Ok(out)
}

fn is_allowed_etcd_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    let Ok(ip) = unbracketed.parse::<IpAddr>() else {
        return false;
    };
    match ip {
        IpAddr::V4(v4) => is_allowed_etcd_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_allowed_etcd_ipv4(mapped);
            }
            v6.is_loopback()
        }
    }
}

fn is_allowed_etcd_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_loopback() || ip.is_private()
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

fn parse_abs_path(
    raw: Option<String>,
    default_path: &str,
    var_name: &str,
) -> anyhow::Result<PathBuf> {
    let Some(val) = raw else {
        return Ok(PathBuf::from(default_path));
    };
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Ok(PathBuf::from(default_path));
    }
    validate_abs_path(trimmed, var_name)
}

fn parse_optional_abs_path(raw: Option<String>, var_name: &str) -> anyhow::Result<Option<PathBuf>> {
    let Some(val) = raw.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    validate_abs_path(&val, var_name).map(Some)
}

fn validate_abs_path(trimmed: &str, var_name: &str) -> anyhow::Result<PathBuf> {
    ensure!(
        !trimmed.contains('\0') && !trimmed.chars().any(char::is_control),
        "{var_name} must not contain NUL or control characters"
    );
    let path = Path::new(trimmed);
    ensure!(
        !trimmed.split(['/', '\\']).any(|seg| seg == "..")
            && !path.components().any(|c| matches!(c, Component::ParentDir)),
        "{var_name} must not contain '..' path traversal"
    );
    #[cfg(unix)]
    ensure!(path.is_absolute(), "{var_name} must be an absolute path");
    #[cfg(not(unix))]
    ensure!(
        trimmed.starts_with('/') || path.is_absolute(),
        "{var_name} must be an absolute path"
    );
    Ok(PathBuf::from(trimmed))
}

const FORBIDDEN_SCRATCH_EXACT: &[&str] = &[
    "/",
    "/tmp",
    "/var",
    "/var/tmp",
    "/etc",
    "/var/lib/etcd",
    "/usr",
    "/bin",
    "/sbin",
    "/proc",
    "/sys",
    "/dev",
    "/boot",
    "/root",
];

const FORBIDDEN_SCRATCH_PREFIXES: &[&str] = &[
    "/var/lib/etcd/",
    "/etc/",
    "/proc/",
    "/sys/",
    "/dev/",
    "/boot/",
];

fn validate_scratch_dir_path(path: PathBuf) -> anyhow::Result<PathBuf> {
    let raw = path.to_string_lossy().replace('\\', "/");
    let segments: Vec<&str> = raw.split('/').filter(|s| !s.is_empty()).collect();
    let norm = if segments.is_empty() {
        "/".to_owned()
    } else if raw.starts_with('/') {
        format!("/{}", segments.join("/"))
    } else {
        segments.join("/")
    };
    let lower = norm.to_ascii_lowercase();
    let is_drive_root = lower.len() == 2 && lower.ends_with(':');
    ensure!(
        !(FORBIDDEN_SCRATCH_EXACT.contains(&lower.as_str()) || is_drive_root),
        "AGENT_ETCD_SNAPSHOT_SCRATCH_DIR `{}` is a forbidden system or live etcd directory",
        path.display()
    );
    ensure!(
        !FORBIDDEN_SCRATCH_PREFIXES
            .iter()
            .any(|p| lower.starts_with(p)),
        "AGENT_ETCD_SNAPSHOT_SCRATCH_DIR `{}` must not reside inside a system or live etcd directory",
        path.display()
    );
    Ok(path)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_fail_closed_and_valid() {
        let mut map = HashMap::new();
        let cfg = parse_etcd_backup_config(&mut map).unwrap();
        assert!(!cfg.allow_etcd_snapshot);
        assert_eq!(
            cfg.scratch_dir,
            PathBuf::from(DEFAULT_ETCD_SNAPSHOT_SCRATCH_DIR)
        );
        assert_eq!(cfg.etcdctl_bin, PathBuf::from(DEFAULT_ETCDCTL_BIN));
        assert_eq!(cfg.endpoints, vec![DEFAULT_ETCD_ENDPOINTS.to_owned()]);
        assert!(cfg.cacert_path.is_none());
        assert!(cfg.cert_path.is_none());
        assert!(cfg.key_path.is_none());
    }

    #[test]
    fn accepts_loopback_and_rfc1918_https_endpoints() {
        let mut map = HashMap::from([
            ("AGENT_ALLOW_ETCD_SNAPSHOT".to_owned(), "true".to_owned()),
            (
                "AGENT_ETCD_ENDPOINTS".to_owned(),
                "https://127.0.0.1:2379, https://10.0.1.5:2379, https://[::1]:2379".to_owned(),
            ),
            (
                "AGENT_ETCD_CACERT_PATH".to_owned(),
                "/etc/kubernetes/pki/etcd/ca.crt".to_owned(),
            ),
            (
                "AGENT_ETCD_CERT_PATH".to_owned(),
                "/etc/kubernetes/pki/etcd/server.crt".to_owned(),
            ),
            (
                "AGENT_ETCD_KEY_PATH".to_owned(),
                "/etc/kubernetes/pki/etcd/server.key".to_owned(),
            ),
        ]);
        let cfg = parse_etcd_backup_config(&mut map).unwrap();
        assert!(cfg.allow_etcd_snapshot);
        assert_eq!(cfg.endpoints.len(), 3);
        assert!(cfg.cacert_path.is_some());
    }

    #[test]
    fn rejects_insecure_ssrf_and_traversal_values() {
        for bad_ep in [
            "http://127.0.0.1:2379",
            "https://169.254.169.254:2379",
            "https://100.100.100.200:2379",
            "https://[fd00:ec2::254]:2379",
            "https://[fe80::1]:2379",
            "https://8.8.8.8:2379",
            "https://etcd.example.com:2379",
            concat!("https://", "user", ":", "synthetic", "@127.0.0.1:2379"),
            "https://127.0.0.1:2379?foo=1",
            "https://127.0.0.1:0",
        ] {
            assert!(
                validate_etcd_endpoint(bad_ep, "AGENT_ETCD_ENDPOINTS").is_err(),
                "expected endpoint `{bad_ep}` to be rejected"
            );
        }

        for bad_bin in ["etcdctl", "./etcdctl", "/usr/local/../bin/etcdctl"] {
            let mut map = HashMap::from([("AGENT_ETCDCTL_BIN".to_owned(), bad_bin.to_owned())]);
            assert!(
                parse_etcd_backup_config(&mut map).is_err(),
                "expected etcdctl path `{bad_bin}` to be rejected"
            );
        }
    }

    #[test]
    fn rejects_forbidden_scratch_dirs_and_accepts_dedicated_dir() {
        for forbidden in [
            "/",
            "/tmp",
            "/var/lib/etcd",
            "/var/lib/etcd/member",
            "/etc/etcd",
            "C:\\",
            "d:/",
        ] {
            assert!(
                validate_scratch_dir_path(PathBuf::from(forbidden)).is_err(),
                "expected scratch dir `{forbidden}` to be rejected"
            );
        }

        for allowed in ["/var/lib/k8s-agent/etcd-scratch", "/opt/etcd-scratch"] {
            assert!(
                validate_scratch_dir_path(PathBuf::from(allowed)).is_ok(),
                "expected scratch dir `{allowed}` to be accepted"
            );
        }
    }
}
