//! Tier-1 constants and Tier-2 fail-closed env parsing for Stage 5 M5 Git-to-Deploy CI/CD.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(any(test, feature = "test-support"))]
use anyhow::ensure;
use anyhow::{Context, bail};
use common::IpCidr;

use super::docker_compose::validate_jailed_agent_dir;
use super::k8s::parse_cidr_allowlist;

pub const DEFAULT_ENABLE_GIT_DEPLOY: bool = false;
pub const DEFAULT_DEPLOY_APPS_DIR: &str = "/var/lib/k8s-agent/apps";
pub const DEFAULT_DEPLOY_TIMEOUT_SECS: u64 = 240;
pub const MIN_DEPLOY_TIMEOUT_SECS: u64 = 30;
pub const MAX_DEPLOY_TIMEOUT_SECS: u64 = 540;
pub const DEFAULT_DEPLOY_MAX_CONCURRENCY: usize = 1;
pub const MIN_DEPLOY_MAX_CONCURRENCY: usize = 1;
pub const MAX_DEPLOY_MAX_CONCURRENCY: usize = 2;
pub const MAX_DEPLOY_APP_LOCKS: usize = 64;

pub const DEFAULT_GIT_BIN: &str = "git";
pub const DEFAULT_DEPLOY_DOCKER_BIN: &str = "docker";
pub const GIT_SAFE_PATH_UNIX: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
pub const GIT_SAFE_LC_ALL: &str = "C";

pub const GIT_DEPLOY_KILL_GRACE: Duration = Duration::from_secs(3);
pub const GIT_DEPLOY_PGID_POLL_INTERVAL: Duration = Duration::from_millis(50);
pub const GIT_DEPLOY_PIPE_DRAIN_GRACE: Duration = Duration::from_millis(500);
pub const GIT_DEPLOY_DNS_TIMEOUT: Duration = Duration::from_secs(5);
pub const GIT_DEPLOY_STOP_TIMEOUT_SECS: i64 = 10;
pub const DEFAULT_BLUE_GREEN_DRAIN_SECS: u64 = 3;
pub const MIN_BLUE_GREEN_DRAIN_SECS: u64 = 0;
pub const MAX_BLUE_GREEN_DRAIN_SECS: u64 = 60;
pub const HEALTHCHECK_POLL_INTERVAL: Duration = Duration::from_millis(500);
pub const HEALTHCHECK_CONTAINER_STABLE_WINDOW: Duration = Duration::from_secs(2);
pub const HEALTHCHECK_PROBE_IO_TIMEOUT: Duration = Duration::from_secs(2);

#[cfg(windows)]
const DEFAULT_WINDOWS_SYSTEM_ROOT: &str = r"C:\Windows";

/// Build-time container network isolation policy parsed exclusively from `AGENT_DEPLOY_BUILD_NETWORK`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DeployBuildNetwork {
    /// Fail-closed default (`--network=none`): blocks outbound/IMDS network access during `docker build`.
    #[default]
    None,
    /// Explicitly opted-in default bridge network (`--network=default`). Never allows `host`.
    Default,
}

impl DeployBuildNetwork {
    pub const fn as_docker_flag_value(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Default => "default",
        }
    }
}

/// Validated agent-local configuration for Stage 5 M5 Coolify-style Git-to-Deploy CI/CD.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitDeployConfig {
    pub enabled: bool,
    pub apps_dir: PathBuf,
    pub timeout: Duration,
    pub max_concurrency: usize,
    pub allow_private_git_cidrs: Vec<IpCidr>,
    pub build_network: DeployBuildNetwork,
    pub blue_green_drain: Duration,
    #[cfg(windows)]
    pub windows_system_root: PathBuf,
    #[cfg(windows)]
    pub windows_path: Option<String>,
    #[cfg(any(test, feature = "test-support"))]
    pub git_bin_override: Option<String>,
    #[cfg(any(test, feature = "test-support"))]
    pub docker_bin_override: Option<String>,
    #[cfg(any(test, feature = "test-support"))]
    pub allowed_local_repo_root_for_tests: Option<PathBuf>,
}

pub(crate) fn parse_git_deploy_config(
    map: &mut HashMap<String, String>,
) -> anyhow::Result<GitDeployConfig> {
    let enabled = parse_bool_default(
        map.remove("AGENT_ENABLE_GIT_DEPLOY"),
        DEFAULT_ENABLE_GIT_DEPLOY,
        "AGENT_ENABLE_GIT_DEPLOY",
    )?;
    let raw_dir = map
        .remove("AGENT_DEPLOY_APPS_DIR")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_DEPLOY_APPS_DIR.to_owned());
    let apps_dir = validate_deploy_apps_dir(Path::new(&raw_dir))?;
    let timeout = parse_clamped_timeout(map.remove("AGENT_DEPLOY_TIMEOUT_SECS"))?;
    let max_concurrency = parse_clamped_concurrency(map.remove("AGENT_DEPLOY_MAX_CONCURRENCY"))?;
    let allow_private_git_cidrs = parse_cidr_allowlist(
        map.remove("AGENT_ALLOW_PRIVATE_GIT_CIDRS"),
        "AGENT_ALLOW_PRIVATE_GIT_CIDRS",
        false,
    )?;
    let build_network = parse_deploy_build_network(map.remove("AGENT_DEPLOY_BUILD_NETWORK"))?;
    let blue_green_drain = parse_blue_green_drain(map.remove("AGENT_BLUE_GREEN_DRAIN_SECS"))?;

    #[cfg(windows)]
    let windows_system_root = map
        .get("SYSTEMROOT")
        .or_else(|| map.get("SystemRoot"))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && !s.contains('\0'))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_WINDOWS_SYSTEM_ROOT));
    #[cfg(windows)]
    let windows_path = map
        .get("PATH")
        .or_else(|| map.get("Path"))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && !s.contains('\0'));

    #[cfg(any(test, feature = "test-support"))]
    let git_bin_override =
        parse_optional_bin(map.remove("AGENT_DEPLOY_GIT_BIN"), "AGENT_DEPLOY_GIT_BIN")?;
    #[cfg(any(test, feature = "test-support"))]
    let docker_bin_override = parse_optional_bin(
        map.remove("AGENT_DEPLOY_DOCKER_BIN"),
        "AGENT_DEPLOY_DOCKER_BIN",
    )?;

    Ok(GitDeployConfig {
        enabled,
        apps_dir,
        timeout,
        max_concurrency,
        allow_private_git_cidrs,
        build_network,
        blue_green_drain,
        #[cfg(windows)]
        windows_system_root,
        #[cfg(windows)]
        windows_path,
        #[cfg(any(test, feature = "test-support"))]
        git_bin_override,
        #[cfg(any(test, feature = "test-support"))]
        docker_bin_override,
        #[cfg(any(test, feature = "test-support"))]
        allowed_local_repo_root_for_tests: None,
    })
}

pub fn validate_deploy_apps_dir(path: &Path) -> anyhow::Result<PathBuf> {
    validate_jailed_agent_dir(path, "AGENT_DEPLOY_APPS_DIR")
}

fn parse_deploy_build_network(raw: Option<String>) -> anyhow::Result<DeployBuildNetwork> {
    let Some(val) = raw.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) else {
        return Ok(DeployBuildNetwork::None);
    };
    match val.to_ascii_lowercase().as_str() {
        "none" => Ok(DeployBuildNetwork::None),
        "default" => Ok(DeployBuildNetwork::Default),
        other => bail!(
            "AGENT_DEPLOY_BUILD_NETWORK must be 'none' or 'default' (host network is forbidden), got '{other}'"
        ),
    }
}

fn parse_bool_default(raw: Option<String>, default: bool, name: &str) -> anyhow::Result<bool> {
    let Some(val) = raw.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) else {
        return Ok(default);
    };
    match val.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        other => bail!("{name} must be boolean (true/false), got '{other}'"),
    }
}

fn parse_clamped_timeout(raw: Option<String>) -> anyhow::Result<Duration> {
    let secs = match raw.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) {
        Some(v) => v
            .parse::<u64>()
            .with_context(|| format!("AGENT_DEPLOY_TIMEOUT_SECS must be an integer, got '{v}'"))?,
        None => DEFAULT_DEPLOY_TIMEOUT_SECS,
    };
    Ok(Duration::from_secs(
        secs.clamp(MIN_DEPLOY_TIMEOUT_SECS, MAX_DEPLOY_TIMEOUT_SECS),
    ))
}

fn parse_clamped_concurrency(raw: Option<String>) -> anyhow::Result<usize> {
    let val = match raw.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) {
        Some(v) => v.parse::<usize>().with_context(|| {
            format!("AGENT_DEPLOY_MAX_CONCURRENCY must be an integer, got '{v}'")
        })?,
        None => DEFAULT_DEPLOY_MAX_CONCURRENCY,
    };
    Ok(val.clamp(MIN_DEPLOY_MAX_CONCURRENCY, MAX_DEPLOY_MAX_CONCURRENCY))
}

fn parse_blue_green_drain(raw: Option<String>) -> anyhow::Result<Duration> {
    let secs = match raw.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) {
        Some(v) => v.parse::<u64>().with_context(|| {
            format!("AGENT_BLUE_GREEN_DRAIN_SECS must be a non-negative integer, got '{v}'")
        })?,
        None => DEFAULT_BLUE_GREEN_DRAIN_SECS,
    };
    if !(MIN_BLUE_GREEN_DRAIN_SECS..=MAX_BLUE_GREEN_DRAIN_SECS).contains(&secs) {
        bail!(
            "AGENT_BLUE_GREEN_DRAIN_SECS must be within {MIN_BLUE_GREEN_DRAIN_SECS}..={MAX_BLUE_GREEN_DRAIN_SECS}, got {secs}"
        );
    }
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn git_deploy_config_defaults_fail_closed_and_clamps_bounds() {
        let mut empty = HashMap::new();
        let def = parse_git_deploy_config(&mut empty).unwrap();
        assert!(!def.enabled);
        assert_eq!(def.apps_dir, PathBuf::from(DEFAULT_DEPLOY_APPS_DIR));
        assert_eq!(def.timeout, Duration::from_secs(240));
        assert_eq!(def.max_concurrency, 1);
        assert!(def.allow_private_git_cidrs.is_empty());

        let mut high = HashMap::from([
            ("AGENT_ENABLE_GIT_DEPLOY".to_owned(), "true".to_owned()),
            ("AGENT_DEPLOY_TIMEOUT_SECS".to_owned(), "9999".to_owned()),
            ("AGENT_DEPLOY_MAX_CONCURRENCY".to_owned(), "9".to_owned()),
            (
                "AGENT_ALLOW_PRIVATE_GIT_CIDRS".to_owned(),
                "10.0.0.0/8".to_owned(),
            ),
        ]);
        let parsed = parse_git_deploy_config(&mut high).unwrap();
        assert!(parsed.enabled);
        assert_eq!(parsed.timeout, Duration::from_secs(540));
        assert_eq!(parsed.max_concurrency, 2);
        assert_eq!(parsed.allow_private_git_cidrs.len(), 1);

        let mut bad_imds = HashMap::from([(
            "AGENT_ALLOW_PRIVATE_GIT_CIDRS".to_owned(),
            "169.254.0.0/16".to_owned(),
        )]);
        assert!(parse_git_deploy_config(&mut bad_imds).is_err());
    }
}
