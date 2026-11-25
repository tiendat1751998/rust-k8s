//! Fail-fast edge daemon configuration centralizing all env reads, fail-fast validations, and redaction.

mod parsers;

use core::fmt;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use common::WorkspaceId;
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroize;

use crate::backup::s3_writer::S3WriterConfig;
use crate::dispatcher::{
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_HEARTBEAT_INTERVAL, DEFAULT_MAX_BACKOFF,
    DEFAULT_SERVER_SILENCE_TIMEOUT, TunnelClientConfig,
};
use crate::logs_watcher::LogSourceSpec;

#[cfg(test)]
pub(crate) use parsers::detect_hostname_from_paths;
pub use parsers::{detect_hostname, parse_auxv_page_size, parse_workspace_from_token};

pub const DEFAULT_HEALTH_PORT: u16 = 9100;
pub const DEFAULT_LOG_FILTER: &str = "info,k8s_agent=info";
pub const DEFAULT_LOG_PATHS: [&str; 2] = ["/var/log/syslog", "/var/log/messages"];
pub const DEFAULT_DOCKER_SOCK_PATH: &str = "/var/run/docker.sock";
pub const DEFAULT_PROC_ROOT: &str = "/proc";
pub const DEFAULT_ROOT_MOUNT: &str = "/";
pub const DEFAULT_OS_RELEASE_PATH: &str = "/etc/os-release";
pub const DEFAULT_METRICS_INTERVAL_SECS: u64 = 15;
const MIN_PAGE_SIZE_BYTES: u64 = 4096;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    #[error("AGENT_AUTH_TOKEN must match k8sa_<workspace_uuid>_<non-empty-secret>")]
    InvalidAuthTokenFormat,
    #[error("hostname could not be detected from env, {0}, or /etc/hostname")]
    MissingHostname(String),
}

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
    pub log_filter: String,
    pub log_paths: Vec<LogSourceSpec>,
    pub log_paths_explicit: bool,
    pub docker_sock_path: PathBuf,
    pub proc_root: PathBuf,
    pub root_mount: PathBuf,
    pub os_release_path: PathBuf,
    pub metrics_interval: Duration,
    pub tunnel_config: TunnelClientConfig,
    pub os_page_size: u64,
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

        let control_plane_url = parsers::parse_control_plane_url(map.remove("CONTROL_PLANE_URL"))?;
        let auth_token = parsers::parse_auth_token(map.remove("AGENT_AUTH_TOKEN"))?;
        let workspace_id = parse_workspace_from_token(auth_token.expose_secret())?;
        let health_bind = parsers::parse_loopback_bind(map.remove("AGENT_HEALTH_BIND"))?;
        let enable_host_shell = parsers::parse_bool_default(
            map.remove("AGENT_ENABLE_HOST_SHELL"),
            false,
            "AGENT_ENABLE_HOST_SHELL",
        )?;
        let proc_root = parsers::parse_path_default(
            map.remove("AGENT_PROC_ROOT"),
            DEFAULT_PROC_ROOT,
            "AGENT_PROC_ROOT",
        )?;
        let hostname = detect_hostname(
            map.remove("AGENT_HOSTNAME"),
            map.remove("HOSTNAME"),
            map.remove("COMPUTERNAME"),
            &proc_root,
        )?;
        let secrets_env_path =
            parsers::parse_secrets_env_path(map.remove("AGENT_SECRETS_ENV_PATH"))?;
        let s3_writer = parsers::parse_s3_writer_config(
            map.remove("AWS_ACCESS_KEY_ID"),
            map.remove("AWS_SECRET_ACCESS_KEY"),
            map.remove("AWS_REGION"),
            map.remove("AWS_ENDPOINT_URL")
                .or_else(|| map.remove("S3_ENDPOINT_URL")),
        )?;
        let log_filter = parsers::parse_log_filter(map.remove("RUST_LOG"))?;
        let (log_paths, log_paths_explicit) =
            parsers::parse_log_paths(map.remove("AGENT_LOG_PATHS"))?;
        let docker_sock_path = parsers::parse_path_default(
            map.remove("AGENT_DOCKER_SOCK"),
            DEFAULT_DOCKER_SOCK_PATH,
            "AGENT_DOCKER_SOCK",
        )?;
        let root_mount = parsers::parse_path_default(
            map.remove("AGENT_ROOT_MOUNT"),
            DEFAULT_ROOT_MOUNT,
            "AGENT_ROOT_MOUNT",
        )?;
        let os_release_path = parsers::parse_path_default(
            map.remove("AGENT_OS_RELEASE_PATH"),
            DEFAULT_OS_RELEASE_PATH,
            "AGENT_OS_RELEASE_PATH",
        )?;
        let metrics_interval = parsers::parse_positive_secs(
            map.remove("AGENT_METRICS_INTERVAL_SECS"),
            DEFAULT_METRICS_INTERVAL_SECS,
            "AGENT_METRICS_INTERVAL_SECS",
        )?;
        let tunnel_config = TunnelClientConfig {
            heartbeat_interval: parsers::parse_positive_secs(
                map.remove("AGENT_HEARTBEAT_INTERVAL_SECS"),
                DEFAULT_HEARTBEAT_INTERVAL.as_secs(),
                "AGENT_HEARTBEAT_INTERVAL_SECS",
            )?,
            silence_timeout: parsers::parse_positive_secs(
                map.remove("AGENT_SERVER_SILENCE_TIMEOUT_SECS"),
                DEFAULT_SERVER_SILENCE_TIMEOUT.as_secs(),
                "AGENT_SERVER_SILENCE_TIMEOUT_SECS",
            )?,
            connect_timeout: parsers::parse_positive_secs(
                map.remove("AGENT_CONNECT_TIMEOUT_SECS"),
                DEFAULT_CONNECT_TIMEOUT.as_secs(),
                "AGENT_CONNECT_TIMEOUT_SECS",
            )?,
            max_backoff: parsers::parse_positive_secs(
                map.remove("AGENT_MAX_BACKOFF_SECS"),
                DEFAULT_MAX_BACKOFF.as_secs(),
                "AGENT_MAX_BACKOFF_SECS",
            )?,
        };
        let os_page_size =
            parsers::detect_os_page_size(map.remove("AGENT_OS_PAGE_SIZE"), &proc_root)?;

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
            log_filter,
            log_paths,
            log_paths_explicit,
            docker_sock_path,
            proc_root,
            root_mount,
            os_release_path,
            metrics_interval,
            tunnel_config,
            os_page_size,
        })
    }

    pub fn auth_token(&self) -> &str {
        self.auth_token.expose_secret()
    }

    /// Resolves startup log specs, skipping absent default files while keeping explicit entries.
    pub fn resolve_log_sources(&self) -> Vec<LogSourceSpec> {
        if self.log_paths_explicit {
            return self.log_paths.clone();
        }
        self.log_paths
            .iter()
            .filter(|spec| spec.path.exists())
            .cloned()
            .collect()
    }
}

impl fmt::Debug for AgentConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentConfig")
            .field("control_plane_url", &self.control_plane_url)
            .field("auth_token", &"[REDACTED]")
            .field("workspace_id", &self.workspace_id)
            .field("health_bind", &self.health_bind)
            .field("enable_host_shell", &self.enable_host_shell)
            .field("hostname", &self.hostname)
            .field("log_filter", &self.log_filter)
            .field("log_paths", &self.log_paths)
            .field("log_paths_explicit", &self.log_paths_explicit)
            .field("docker_sock_path", &self.docker_sock_path)
            .field("proc_root", &self.proc_root)
            .field("root_mount", &self.root_mount)
            .field("os_release_path", &self.os_release_path)
            .field("metrics_interval", &self.metrics_interval)
            .field("tunnel_config", &self.tunnel_config)
            .field("os_page_size", &self.os_page_size)
            .field("s3_writer", &self.s3_writer)
            .finish()
    }
}

#[cfg(test)]
mod tests;
