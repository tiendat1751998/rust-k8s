//! Tier-1 constants and Tier-2 fail-closed env parsing for Stage 5 M2 Linux System Ops.

use std::collections::{BTreeSet, HashMap};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use common::PROTECTED_FIREWALL_TCP_PORTS;
use tokio_tungstenite::tungstenite::http::Uri;

/// Master SysOps opt-in defaults strictly fail-closed (`false`).
pub const DEFAULT_ENABLE_SYSOPS: bool = false;
/// Certbot TLS certificate issuance opt-in defaults strictly fail-closed (`false`), independent of `AGENT_ENABLE_SYSOPS`.
pub const DEFAULT_ALLOW_CERTBOT: bool = false;
/// Sysctl managed drop-in write opt-in defaults strictly fail-closed (`false`), independent of `AGENT_ENABLE_SYSOPS`.
pub const DEFAULT_ALLOW_SYSCTL_WRITE: bool = false;
/// Default `/etc/sysctl.d` drop-in directory for managed sysctl persistence.
pub const DEFAULT_SYSCTL_DROPIN_DIR: &str = "/etc/sysctl.d";
/// Default timeout for Certbot ACME issuance/renewal (`180s`).
pub const DEFAULT_CERTBOT_TIMEOUT_SECS: u64 = 180;
/// Default Let's Encrypt live certificate directory.
pub const DEFAULT_CERTBOT_LIVE_DIR: &str = "/etc/letsencrypt/live";

/// Maximum concurrent active zero-SSH network probes per edge agent.
pub const NET_PROBE_CONCURRENCY: usize = 2;
/// Minimum allowed timeout for `RunNodeNetProbe` (`250ms`).
pub const NET_PROBE_MIN_TIMEOUT_MS: u64 = 250;
/// Maximum allowed timeout for `RunNodeNetProbe` (`5,000ms`).
pub const NET_PROBE_MAX_TIMEOUT_MS: u64 = 5_000;
/// Short bounded TCP banner sniff timeout after connect (`50ms`).
pub const NET_PROBE_BANNER_READ_TIMEOUT: Duration = Duration::from_millis(50);
/// Hard cap for `systemctl is-active sshd` checks during SSH posture audit (`3s`).
pub const SSH_POSTURE_SYSTEMCTL_TIMEOUT: Duration = Duration::from_secs(3);
/// Hard cap for `journalctl` kernel/priority reads (`10s`).
pub const JOURNAL_EXT_CMD_TIMEOUT: Duration = Duration::from_secs(10);
/// Hard cap for `sysctl -p` / `sysctl -w` execution (`10s`).
pub const SYSCTL_APPLY_TIMEOUT: Duration = Duration::from_secs(10);

/// Default `/etc/cron.d` directory for managed cron files (`k8sagents-<slug>`).
pub const DEFAULT_SYSOPS_CRON_D_DIR: &str = "/etc/cron.d";
/// Default system `/etc/crontab` path for read-only schedule listing.
pub const DEFAULT_SYSOPS_CRONTAB_PATH: &str = "/etc/crontab";
/// Default `/etc/nginx` directory root.
pub const DEFAULT_SYSOPS_NGINX_DIR: &str = "/etc/nginx";
/// Default `/var/log/nginx` directory root for read-only traffic & log inspection.
pub const DEFAULT_SYSOPS_NGINX_LOG_DIR: &str = "/var/log/nginx";
/// Default `/etc/passwd` path used to verify cron job execution users.
pub const DEFAULT_SYSOPS_PASSWD_PATH: &str = "/etc/passwd";
/// Default Ubuntu/Debian reboot-required sentinel path.
pub const DEFAULT_SYSOPS_REBOOT_REQUIRED_PATH: &str = "/var/run/reboot-required";

/// Default timeout for fast SysOps commands (`ufw`, `nft`, `iptables`, `systemctl list-timers`, `apt list`).
pub const DEFAULT_SYSOPS_FAST_TIMEOUT_SECS: u64 = 10;
/// Default timeout for Nginx operations (`nginx -t`, `systemctl reload nginx`).
pub const DEFAULT_SYSOPS_NGINX_TIMEOUT_SECS: u64 = 30;
/// Default timeout for APT index refresh and package upgrades.
pub const DEFAULT_SYSOPS_APT_TIMEOUT_SECS: u64 = 180;

/// Per-step cap for `nginx -t` pre-flight validation (`15s`).
pub const NGINX_TEST_STEP_TIMEOUT: Duration = Duration::from_secs(15);
/// Per-step cap for `systemctl reload nginx` (`15s`).
pub const NGINX_RELOAD_STEP_TIMEOUT: Duration = Duration::from_secs(15);
/// Bounded DNS lookup timeout (`3s`) when verifying Nginx `proxy_pass` / `upstream server` hostnames against SSRF.
pub const NGINX_DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(3);
/// Per-target TCP connect timeout for Nginx upstream health probes (`1,500ms`).
pub const NGINX_UPSTREAM_PROBE_CONNECT_TIMEOUT: Duration = Duration::from_millis(1_500);
/// Hard batch wall-clock deadline for all Nginx upstream health probes (`6s`).
pub const NGINX_UPSTREAM_PROBE_BATCH_DEADLINE: Duration = Duration::from_secs(6);
/// Maximum concurrent local/private TCP upstream probes per host inspection.
pub const NGINX_UPSTREAM_PROBE_CONCURRENCY: usize = 4;
/// Timeout passed via `-o DPkg::Lock::Timeout=15` to `apt-get`.
pub const DPKG_LOCK_TIMEOUT_ARG: &str = "DPkg::Lock::Timeout=15";

/// Minimal safe `PATH` exported to SysOps child processes on Unix after `.env_clear()`.
pub const SYSOPS_SAFE_PATH_UNIX: &str =
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
/// Minimal safe locale exported to SysOps child processes for deterministic CLI parsing.
pub const SYSOPS_SAFE_LC_ALL: &str = "C";

/// Warning threshold in remaining days for Nginx public TLS certificates.
pub const NGINX_CERT_WARN_DAYS: i64 = 30;
/// Critical threshold in remaining days for Nginx public TLS certificates.
pub const NGINX_CERT_CRITICAL_DAYS: i64 = 7;
/// Maximum bytes read from a single public PEM file referenced by `ssl_certificate`.
pub const NGINX_CERT_MAX_BYTES: u64 = 64 * 1024;
/// Default file mode for managed cron and newly created Nginx vhost files.
pub const SYSOPS_DEFAULT_FILE_MODE: u32 = 0o644;

const MIN_FAST_TIMEOUT_SECS: u64 = 1;
const MAX_FAST_TIMEOUT_SECS: u64 = 60;
const MIN_NGINX_TIMEOUT_SECS: u64 = 1;
const MAX_NGINX_TIMEOUT_SECS: u64 = 120;
const MIN_APT_TIMEOUT_SECS: u64 = 10;
const MAX_APT_TIMEOUT_SECS: u64 = 1800;
const MIN_CERTBOT_TIMEOUT_SECS: u64 = 10;
const MAX_CERTBOT_TIMEOUT_SECS: u64 = 600;

#[cfg(windows)]
const DEFAULT_WINDOWS_SYSTEM_ROOT: &str = r"C:\Windows";

/// Test-only CLI binary overrides compiled exclusively under `test` / `test-support`.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SysOpsBinOverrides {
    pub ufw_bin: Option<String>,
    pub nft_bin: Option<String>,
    pub iptables_bin: Option<String>,
    pub apt_bin: Option<String>,
    pub apt_get_bin: Option<String>,
    pub systemctl_bin: Option<String>,
    pub nginx_bin: Option<String>,
    pub sysctl_bin: Option<String>,
}

/// Validated agent-local configuration for Stage 5 M2 Linux System Ops.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SysOpsAgentConfig {
    pub enabled: bool,
    pub allow_signal: bool,
    pub allow_firewall: bool,
    pub allow_apt: bool,
    pub allow_cron: bool,
    pub allow_nginx: bool,
    pub allow_certbot: bool,
    pub allow_sysctl_write: bool,
    pub sysctl_dropin_dir: PathBuf,
    pub cron_d_dir: PathBuf,
    pub crontab_path: PathBuf,
    pub nginx_dir: PathBuf,
    pub nginx_log_dir: PathBuf,
    pub passwd_path: PathBuf,
    pub reboot_required_path: PathBuf,
    pub protected_firewall_tcp_ports: BTreeSet<u16>,
    pub fast_timeout: Duration,
    pub nginx_timeout: Duration,
    pub apt_timeout: Duration,
    pub certbot_timeout: Duration,
    #[cfg(windows)]
    pub windows_system_root: PathBuf,
    #[cfg(any(test, feature = "test-support"))]
    pub bin_overrides: SysOpsBinOverrides,
    #[cfg(any(test, feature = "test-support"))]
    pub certbot_bin_override: Option<String>,
    #[cfg(any(test, feature = "test-support"))]
    pub certbot_live_dir_override: Option<PathBuf>,
}

impl SysOpsAgentConfig {
    /// Returns `true` when the master flag or any granular SysOps subsystem is enabled.
    pub const fn is_any_enabled(&self) -> bool {
        self.enabled
            || self.allow_signal
            || self.allow_firewall
            || self.allow_apt
            || self.allow_cron
            || self.allow_nginx
            || self.allow_certbot
            || self.allow_sysctl_write
    }
}

/// Parses Stage 5 M2 SysOps environment variables from `map`, merging protected TCP ports with `control_plane_url`.
pub(crate) fn parse_sysops_config(
    map: &mut HashMap<String, String>,
    control_plane_url: &str,
) -> anyhow::Result<SysOpsAgentConfig> {
    let enabled = parse_bool_default(
        map.remove("AGENT_ENABLE_SYSOPS"),
        DEFAULT_ENABLE_SYSOPS,
        "AGENT_ENABLE_SYSOPS",
    )?;
    let allow_signal = parse_bool_default(
        map.remove("AGENT_SYSOPS_ALLOW_SIGNAL"),
        enabled,
        "AGENT_SYSOPS_ALLOW_SIGNAL",
    )?;
    let allow_firewall = parse_bool_default(
        map.remove("AGENT_SYSOPS_ALLOW_FIREWALL"),
        enabled,
        "AGENT_SYSOPS_ALLOW_FIREWALL",
    )?;
    let allow_apt = parse_bool_default(
        map.remove("AGENT_SYSOPS_ALLOW_APT"),
        enabled,
        "AGENT_SYSOPS_ALLOW_APT",
    )?;
    let allow_cron = parse_bool_default(
        map.remove("AGENT_SYSOPS_ALLOW_CRON"),
        enabled,
        "AGENT_SYSOPS_ALLOW_CRON",
    )?;
    let allow_nginx = parse_bool_default(
        map.remove("AGENT_SYSOPS_ALLOW_NGINX"),
        enabled,
        "AGENT_SYSOPS_ALLOW_NGINX",
    )?;
    let allow_certbot = parse_bool_default(
        map.remove("AGENT_ALLOW_CERTBOT"),
        DEFAULT_ALLOW_CERTBOT,
        "AGENT_ALLOW_CERTBOT",
    )?;
    let allow_sysctl_write = parse_bool_default(
        map.remove("AGENT_ALLOW_SYSCTL_WRITE"),
        DEFAULT_ALLOW_SYSCTL_WRITE,
        "AGENT_ALLOW_SYSCTL_WRITE",
    )?;
    let sysctl_dropin_dir = parse_abs_path(
        map.remove("AGENT_SYSCTL_DROPIN_DIR"),
        DEFAULT_SYSCTL_DROPIN_DIR,
        "AGENT_SYSCTL_DROPIN_DIR",
    )?;

    let cron_d_dir = parse_abs_path(
        map.remove("AGENT_SYSOPS_CRON_D_DIR"),
        DEFAULT_SYSOPS_CRON_D_DIR,
        "AGENT_SYSOPS_CRON_D_DIR",
    )?;
    let crontab_path = parse_abs_path(
        map.remove("AGENT_SYSOPS_CRONTAB_PATH"),
        DEFAULT_SYSOPS_CRONTAB_PATH,
        "AGENT_SYSOPS_CRONTAB_PATH",
    )?;
    let nginx_dir = parse_abs_path(
        map.remove("AGENT_SYSOPS_NGINX_DIR"),
        DEFAULT_SYSOPS_NGINX_DIR,
        "AGENT_SYSOPS_NGINX_DIR",
    )?;
    let nginx_log_dir = parse_abs_path(
        map.remove("AGENT_SYSOPS_NGINX_LOG_DIR"),
        DEFAULT_SYSOPS_NGINX_LOG_DIR,
        "AGENT_SYSOPS_NGINX_LOG_DIR",
    )?;
    let passwd_path = parse_abs_path(
        map.remove("AGENT_SYSOPS_PASSWD_PATH"),
        DEFAULT_SYSOPS_PASSWD_PATH,
        "AGENT_SYSOPS_PASSWD_PATH",
    )?;
    let reboot_required_path = parse_abs_path(
        map.remove("AGENT_SYSOPS_REBOOT_REQUIRED_PATH"),
        DEFAULT_SYSOPS_REBOOT_REQUIRED_PATH,
        "AGENT_SYSOPS_REBOOT_REQUIRED_PATH",
    )?;

    let mut protected_firewall_tcp_ports: BTreeSet<u16> =
        PROTECTED_FIREWALL_TCP_PORTS.iter().copied().collect();
    if let Ok(uri) = control_plane_url.parse::<Uri>() {
        if let Some(port) = uri.port_u16()
            && port > 0
        {
            protected_firewall_tcp_ports.insert(port);
        } else {
            match uri.scheme_str() {
                Some("wss" | "https") => {
                    protected_firewall_tcp_ports.insert(443);
                }
                Some("ws" | "http") => {
                    protected_firewall_tcp_ports.insert(80);
                }
                _ => {}
            }
        }
    }
    for port in parse_port_list(
        map.remove("AGENT_FIREWALL_PROTECTED_PORTS"),
        "AGENT_FIREWALL_PROTECTED_PORTS",
    )? {
        protected_firewall_tcp_ports.insert(port);
    }

    let fast_timeout = parse_secs_range(
        map.remove("AGENT_SYSOPS_FAST_TIMEOUT_SECS"),
        DEFAULT_SYSOPS_FAST_TIMEOUT_SECS,
        MIN_FAST_TIMEOUT_SECS,
        MAX_FAST_TIMEOUT_SECS,
        "AGENT_SYSOPS_FAST_TIMEOUT_SECS",
    )?;
    let nginx_timeout = parse_secs_range(
        map.remove("AGENT_SYSOPS_NGINX_TIMEOUT_SECS"),
        DEFAULT_SYSOPS_NGINX_TIMEOUT_SECS,
        MIN_NGINX_TIMEOUT_SECS,
        MAX_NGINX_TIMEOUT_SECS,
        "AGENT_SYSOPS_NGINX_TIMEOUT_SECS",
    )?;
    let apt_timeout = parse_secs_range(
        map.remove("AGENT_SYSOPS_APT_TIMEOUT_SECS"),
        DEFAULT_SYSOPS_APT_TIMEOUT_SECS,
        MIN_APT_TIMEOUT_SECS,
        MAX_APT_TIMEOUT_SECS,
        "AGENT_SYSOPS_APT_TIMEOUT_SECS",
    )?;
    let certbot_timeout = parse_secs_range(
        map.remove("AGENT_SYSOPS_CERTBOT_TIMEOUT_SECS"),
        DEFAULT_CERTBOT_TIMEOUT_SECS,
        MIN_CERTBOT_TIMEOUT_SECS,
        MAX_CERTBOT_TIMEOUT_SECS,
        "AGENT_SYSOPS_CERTBOT_TIMEOUT_SECS",
    )?;

    #[cfg(windows)]
    let windows_system_root = map
        .get("SYSTEMROOT")
        .or_else(|| map.get("SystemRoot"))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && !s.contains('\0'))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_WINDOWS_SYSTEM_ROOT));

    #[cfg(any(test, feature = "test-support"))]
    let bin_overrides = SysOpsBinOverrides {
        ufw_bin: parse_optional_bin(map.remove("AGENT_SYSOPS_UFW_BIN"), "AGENT_SYSOPS_UFW_BIN")?,
        nft_bin: parse_optional_bin(map.remove("AGENT_SYSOPS_NFT_BIN"), "AGENT_SYSOPS_NFT_BIN")?,
        iptables_bin: parse_optional_bin(
            map.remove("AGENT_SYSOPS_IPTABLES_BIN"),
            "AGENT_SYSOPS_IPTABLES_BIN",
        )?,
        apt_bin: parse_optional_bin(map.remove("AGENT_SYSOPS_APT_BIN"), "AGENT_SYSOPS_APT_BIN")?,
        apt_get_bin: parse_optional_bin(
            map.remove("AGENT_SYSOPS_APT_GET_BIN"),
            "AGENT_SYSOPS_APT_GET_BIN",
        )?,
        systemctl_bin: parse_optional_bin(
            map.remove("AGENT_SYSOPS_SYSTEMCTL_BIN"),
            "AGENT_SYSOPS_SYSTEMCTL_BIN",
        )?,
        nginx_bin: parse_optional_bin(
            map.remove("AGENT_SYSOPS_NGINX_BIN"),
            "AGENT_SYSOPS_NGINX_BIN",
        )?,
        sysctl_bin: parse_optional_bin(
            map.remove("AGENT_SYSOPS_SYSCTL_BIN"),
            "AGENT_SYSOPS_SYSCTL_BIN",
        )?,
    };

    #[cfg(any(test, feature = "test-support"))]
    let certbot_bin_override = parse_optional_bin(
        map.remove("AGENT_SYSOPS_CERTBOT_BIN"),
        "AGENT_SYSOPS_CERTBOT_BIN",
    )?;
    #[cfg(any(test, feature = "test-support"))]
    let certbot_live_dir_override = map
        .remove("AGENT_SYSOPS_CERTBOT_LIVE_DIR")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .map(|raw| {
            parse_abs_path(
                Some(raw),
                DEFAULT_CERTBOT_LIVE_DIR,
                "AGENT_SYSOPS_CERTBOT_LIVE_DIR",
            )
        })
        .transpose()?;

    Ok(SysOpsAgentConfig {
        enabled,
        allow_signal,
        allow_firewall,
        allow_apt,
        allow_cron,
        allow_nginx,
        allow_certbot,
        allow_sysctl_write,
        sysctl_dropin_dir,
        cron_d_dir,
        crontab_path,
        nginx_dir,
        nginx_log_dir,
        passwd_path,
        reboot_required_path,
        protected_firewall_tcp_ports,
        fast_timeout,
        nginx_timeout,
        apt_timeout,
        certbot_timeout,
        #[cfg(windows)]
        windows_system_root,
        #[cfg(any(test, feature = "test-support"))]
        bin_overrides,
        #[cfg(any(test, feature = "test-support"))]
        certbot_bin_override,
        #[cfg(any(test, feature = "test-support"))]
        certbot_live_dir_override,
    })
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

fn parse_port_list(raw: Option<String>, var_name: &str) -> anyhow::Result<Vec<u16>> {
    let Some(val) = raw.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for part in val.split(',') {
        let trimmed = part.trim();
        ensure!(!trimmed.is_empty(), "{var_name} contains empty entry");
        let port: u16 = trimmed
            .parse()
            .with_context(|| format!("{var_name} contains invalid port `{trimmed}`"))?;
        ensure!(port > 0, "{var_name} port must be between 1 and 65535");
        out.push(port);
    }
    Ok(out)
}

fn parse_secs_range(
    raw: Option<String>,
    default_secs: u64,
    min: u64,
    max: u64,
    var_name: &str,
) -> anyhow::Result<Duration> {
    let secs = match raw.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) {
        Some(v) => v
            .parse::<u64>()
            .with_context(|| format!("{var_name} must be a positive integer"))?,
        None => default_secs,
    };
    ensure!(
        (min..=max).contains(&secs),
        "{var_name} must be within {min}..={max} seconds, got {secs}"
    );
    Ok(Duration::from_secs(secs))
}

#[cfg(any(test, feature = "test-support"))]
fn parse_optional_bin(raw: Option<String>, var_name: &str) -> anyhow::Result<Option<String>> {
    let Some(val) = raw.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    ensure!(
        !val.contains('\0') && !val.chars().any(char::is_control),
        "{var_name} must not contain NUL or control characters"
    );
    Ok(Some(val))
}
