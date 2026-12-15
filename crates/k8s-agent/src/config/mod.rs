//! Fail-fast edge daemon configuration centralizing all env reads, security allowlists, auxv page-size parsing, and redaction.

mod aws;
pub mod child_env;
pub mod db_ops;
pub mod docker_compose;
pub mod etcd_backup;
pub mod git_deploy;
pub mod host_files;
pub mod host_telemetry;
mod k8s;
pub mod k8s_rescue;
mod logs;
pub mod pg_ha;
pub mod script_runner;
pub mod sysops;
pub mod token_file;
pub mod zero_ssh;

use core::fmt;
use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use common::{
    DEFAULT_STREAM_STALL_TIMEOUT_SECS, IpCidr, MAX_STREAM_STALL_TIMEOUT_SECS,
    MIN_STREAM_STALL_TIMEOUT_SECS, NodeId, P256SigningKey, ValidatedUnitName, WorkspaceId,
    extract_cert_metadata, parse_enroll_token, parse_node_spiffe_uri, verify_cert_matches_key,
};
use secrecy::{ExposeSecret, SecretString};
use tokio_tungstenite::tungstenite::http::Uri;
use zeroize::{Zeroize, Zeroizing};

use crate::backup::DEFAULT_SECRETS_ENV_PATH;
use crate::backup::s3_writer::{DEFAULT_S3_PART_SIZE_BYTES, S3WriterConfig};
use crate::dispatcher::{
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_HEARTBEAT_INTERVAL, DEFAULT_MAX_BACKOFF,
    DEFAULT_SERVER_SILENCE_TIMEOUT, TunnelClientConfig,
};
use crate::docker_ops::DEFAULT_EXEC_IDLE_TIMEOUT;
use crate::logs_watcher::LogSourceSpec;
use crate::mtls::{
    DEFAULT_MTLS_RENEW_RATIO_PCT, MAX_MTLS_RENEW_RATIO_PCT, MIN_MTLS_RENEW_RATIO_PCT,
    recover_cert_dir_on_disk,
};
use crate::pty_session::DEFAULT_PTY_MAX_DURATION;

pub use aws::{AwsEnvConfig, validate_pod_identity_uri};
pub use child_env::{
    CHILD_PGID_REAP_GRACE, CHILD_PGID_REAP_POLL, DEFAULT_PROCESS_GROUP_KILL_GRACE,
    DEFAULT_SAFE_PATH, MINIMAL_SYSTEMD_ENV_KEYS, SAFE_CHILD_ENV_KEYS, STREAM_COALESCE_FLUSH_BYTES,
    STREAM_COALESCE_INTERVAL, STREAM_PIPE_DRAIN_KILLED, STREAM_PIPE_DRAIN_NORMAL,
    collect_minimal_systemd_env, collect_safe_child_env,
};
pub use db_ops::{
    DEFAULT_DB_OPS_DUMP_DIR, DEFAULT_DB_OPS_DUMP_TIMEOUT_SECS, DEFAULT_DB_OPS_MAX_CONCURRENCY,
    DEFAULT_ENABLE_DB_OPS, DbOpsConfig,
};
pub use docker_compose::{
    DEFAULT_COMPOSE_MAX_CONCURRENCY, DEFAULT_COMPOSE_STACKS_DIR, DEFAULT_COMPOSE_TIMEOUT_SECS,
    DockerComposeAgentConfig,
};
pub use etcd_backup::EtcdBackupConfig;
pub use git_deploy::{
    DEFAULT_DEPLOY_APPS_DIR, DEFAULT_DEPLOY_MAX_CONCURRENCY, DEFAULT_DEPLOY_TIMEOUT_SECS,
    DEFAULT_ENABLE_GIT_DEPLOY, DeployBuildNetwork, GitDeployConfig,
};
pub use host_files::{
    DEFAULT_ALLOWED_FILE_ROOTS, DEFAULT_HOST_DIR_MODE, DEFAULT_HOST_FILE_MODE,
    HostFilesAgentConfig, STAGED_FILE_TTL, parse_allowed_file_roots,
};
pub use k8s::DEFAULT_K8S_SA_DIR;
pub use k8s_rescue::K8sRescueAgentConfig;
pub use logs::{
    DEFAULT_ALLOWED_LOG_ROOTS, DEFAULT_LOG_FILTER, DEFAULT_LOG_PATHS, LogArchiveAgentConfig,
    MAX_LOG_SOURCES,
};
pub use script_runner::{
    DEFAULT_ENABLE_SCRIPT_RUNNER, DEFAULT_SCRIPT_MAX_CONCURRENT, MAX_SCRIPT_MAX_CONCURRENT,
    MIN_SCRIPT_MAX_CONCURRENT, SAFE_SCRIPT_HOME_UNIX, SAFE_SCRIPT_LANG, SAFE_SCRIPT_PATH_UNIX,
    SCRIPT_KILL_GRACE, SCRIPT_PGID_POLL_INTERVAL, SCRIPT_PIPE_DRAIN_GRACE, ScriptRunnerAgentConfig,
};
pub use sysops::SysOpsAgentConfig;
#[cfg(any(test, feature = "test-support"))]
pub use sysops::SysOpsBinOverrides;
pub use zero_ssh::{
    DEFAULT_ADMIN_KUBECONFIG_PATH, DEFAULT_AGENT_STATE_DIR, ZeroSshAgentConfig,
    load_pinned_command_verify_pubkey, parse_verifying_key_hex,
    persist_pinned_command_verify_pubkey, verify_or_pin_command_verify_pubkey,
};

pub const DEFAULT_HEALTH_PORT: u16 = 9100;
pub const DEFAULT_DOCKER_SOCK_PATH: &str = "/var/run/docker.sock";
pub const DEFAULT_PROC_ROOT: &str = "/proc";
pub const DEFAULT_ROOT_MOUNT: &str = "/";
pub const DEFAULT_OS_RELEASE_PATH: &str = "/etc/os-release";
pub const DEFAULT_METRICS_INTERVAL_SECS: u64 = 15;
pub const DEFAULT_MTLS_CERT_DIR: &str = "/var/lib/k8s-agent/certs";

const MIN_PAGE_SIZE_BYTES: u64 = 4096;
const MIN_EXEC_IDLE_TIMEOUT_SECS: u64 = 30;
const MAX_EXEC_IDLE_TIMEOUT_SECS: u64 = 86_400;
const MIN_PTY_MAX_DURATION_SECS: u64 = 60;
const MAX_PTY_MAX_DURATION_SECS: u64 = 86_400;
const MAX_S3_PART_SIZE_BYTES: usize = 536_870_912;

/// Parses only `AGENT_HEALTH_BIND` from env for `--healthcheck` without requiring tunnel URL or tokens.
pub fn parse_healthcheck_bind_from_env() -> anyhow::Result<SocketAddr> {
    parse_loopback_bind(std::env::var("AGENT_HEALTH_BIND").ok())
}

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
    pub auth_token: Option<SecretString>,
    pub token_file: Option<PathBuf>,
    pub enroll_token: Option<SecretString>,
    pub mtls_cert_dir: PathBuf,
    pub ca_cert_path: Option<PathBuf>,
    pub workspace_id: WorkspaceId,
    pub node_id: Option<NodeId>,
    pub health_bind: SocketAddr,
    pub enable_host_shell: bool,
    pub allow_root_container_exec: bool,
    pub hostname: String,
    pub secrets_env_path: Option<PathBuf>,
    pub s3_writer: Option<S3WriterConfig>,
    pub aws_creds: AwsEnvConfig,
    pub allowed_volume_roots: Vec<PathBuf>,
    pub allowed_local_nfs_roots: Vec<PathBuf>,
    pub allowed_log_roots: Vec<PathBuf>,
    pub allowed_systemd_units: Vec<String>,
    pub k8s_allow_cidrs: Vec<IpCidr>,
    pub k8s_in_cluster: bool,
    pub k8s_sa_dir: PathBuf,
    pub k8s_rescue: K8sRescueAgentConfig,
    pub host_files: HostFilesAgentConfig,
    pub script_runner: ScriptRunnerAgentConfig,
    pub sysops: SysOpsAgentConfig,
    pub docker_compose: DockerComposeAgentConfig,
    pub etcd_backup: EtcdBackupConfig,
    pub git_deploy: GitDeployConfig,
    pub db_ops: DbOpsConfig,
    pub zero_ssh: ZeroSshAgentConfig,
    pub log_filter: String,
    pub log_paths: Vec<LogSourceSpec>,
    pub log_paths_explicit: bool,
    pub log_archive: LogArchiveAgentConfig,
    pub docker_sock_path: PathBuf,
    pub proc_root: PathBuf,
    pub root_mount: PathBuf,
    pub os_release_path: PathBuf,
    pub metrics_interval: Duration,
    pub tunnel_config: TunnelClientConfig,
    pub exec_idle_timeout: Duration,
    pub pty_max_duration: Duration,
    pub stream_stall_timeout: Duration,
    pub mtls_renew_ratio_pct: u8,
    pub s3_part_size_bytes: usize,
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

        let control_plane_url = parse_control_plane_url(map.remove("CONTROL_PLANE_URL"))?;
        let mtls_cert_dir = parse_path_default(
            map.remove("AGENT_MTLS_CERT_DIR"),
            DEFAULT_MTLS_CERT_DIR,
            "AGENT_MTLS_CERT_DIR",
        )?;
        let ca_cert_path =
            parse_optional_path(map.remove("AGENT_CA_CERT_PATH"), "AGENT_CA_CERT_PATH")?;
        let token_file = token_file::parse_token_file_path(map.remove("AGENT_TOKEN_FILE"))?;
        let resolved_auth = resolve_agent_auth(
            map.remove("AGENT_AUTH_TOKEN"),
            map.remove("AGENT_ENROLL_TOKEN"),
            token_file.as_deref(),
            &mtls_cert_dir,
        )?;
        let health_bind = parse_loopback_bind(map.remove("AGENT_HEALTH_BIND"))?;
        let enable_host_shell = parse_bool_default(
            map.remove("AGENT_ENABLE_HOST_SHELL"),
            false,
            "AGENT_ENABLE_HOST_SHELL",
        )?;
        let allow_root_container_exec = parse_bool_default(
            map.remove("AGENT_ALLOW_ROOT_CONTAINER_EXEC"),
            false,
            "AGENT_ALLOW_ROOT_CONTAINER_EXEC",
        )?;
        let proc_root = parse_path_default(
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
        let secrets_env_path = parse_secrets_env_path(map.remove("AGENT_SECRETS_ENV_PATH"))?;
        let s3_part_size_bytes = parse_usize_range(
            map.remove("AGENT_S3_PART_SIZE_BYTES"),
            DEFAULT_S3_PART_SIZE_BYTES,
            DEFAULT_S3_PART_SIZE_BYTES,
            MAX_S3_PART_SIZE_BYTES,
            "AGENT_S3_PART_SIZE_BYTES",
        )?;

        let raw_aws_id = map.remove("AWS_ACCESS_KEY_ID");
        let raw_aws_secret = map.remove("AWS_SECRET_ACCESS_KEY");
        let raw_aws_region = map.remove("AWS_REGION");
        let aws_region_fallback = raw_aws_region.clone();
        let raw_aws_endpoint = map
            .remove("AWS_ENDPOINT_URL")
            .or_else(|| map.remove("S3_ENDPOINT_URL"));
        let s3_writer = parse_s3_writer_config(
            raw_aws_id.clone(),
            raw_aws_secret.clone(),
            raw_aws_region.clone(),
            raw_aws_endpoint.clone(),
            s3_part_size_bytes,
        )?;
        let aws_creds = aws::parse_aws_env_config(
            &mut map,
            raw_aws_id,
            raw_aws_secret,
            raw_aws_region,
            raw_aws_endpoint,
            s3_part_size_bytes,
        )?;

        let env_node_id = logs::parse_optional_node_id(map.remove("AGENT_NODE_ID"))?;
        let node_id = env_node_id.or(resolved_auth.node_id);
        let allowed_volume_roots = parse_path_list(
            map.remove("AGENT_ALLOWED_VOLUME_ROOTS"),
            "AGENT_ALLOWED_VOLUME_ROOTS",
        )?;
        let allowed_local_nfs_roots = parse_path_list(
            map.remove("AGENT_ALLOWED_LOCAL_NFS_ROOTS"),
            "AGENT_ALLOWED_LOCAL_NFS_ROOTS",
        )?;
        let allowed_log_roots =
            logs::parse_allowed_log_roots(map.remove("AGENT_ALLOWED_LOG_ROOTS"))?;
        let allowed_systemd_units =
            parse_allowed_systemd_units(map.remove("AGENT_ALLOWED_SYSTEMD_UNITS"))?;
        let k8s_allow_cidrs = k8s::parse_k8s_allow_cidrs(map.remove("AGENT_K8S_ALLOW_CIDRS"))?;
        let k8s_in_cluster = parse_bool_default(
            map.remove("AGENT_K8S_IN_CLUSTER"),
            false,
            "AGENT_K8S_IN_CLUSTER",
        )?;
        let k8s_sa_dir = parse_path_default(
            map.remove("AGENT_K8S_SA_DIR"),
            DEFAULT_K8S_SA_DIR,
            "AGENT_K8S_SA_DIR",
        )?;
        let k8s_rescue = k8s_rescue::parse_k8s_rescue_config(&mut map)?;
        let host_files = host_files::parse_host_files_config(&mut map)?;
        let script_runner = script_runner::parse_script_runner_config(&mut map)?;
        let sysops = sysops::parse_sysops_config(&mut map, &control_plane_url)?;
        let docker_compose = docker_compose::parse_docker_compose_config(&mut map)?;
        let etcd_backup = etcd_backup::parse_etcd_backup_config(&mut map)?;
        let git_deploy = git_deploy::parse_git_deploy_config(&mut map)?;
        let db_ops = db_ops::parse_db_ops_config(&mut map)?;
        let zero_ssh = zero_ssh::parse_zero_ssh_config(&mut map)?;
        let log_filter = logs::parse_log_filter(map.remove("RUST_LOG"))?;
        let (log_paths, log_paths_explicit) = logs::parse_log_paths(map.remove("AGENT_LOG_PATHS"))?;
        let log_archive = logs::parse_log_archive_config(&mut map, aws_region_fallback.as_deref())?;
        let docker_sock_path = parse_path_default(
            map.remove("AGENT_DOCKER_SOCK"),
            DEFAULT_DOCKER_SOCK_PATH,
            "AGENT_DOCKER_SOCK",
        )?;
        let root_mount = parse_path_default(
            map.remove("AGENT_ROOT_MOUNT"),
            DEFAULT_ROOT_MOUNT,
            "AGENT_ROOT_MOUNT",
        )?;
        let os_release_path = parse_path_default(
            map.remove("AGENT_OS_RELEASE_PATH"),
            DEFAULT_OS_RELEASE_PATH,
            "AGENT_OS_RELEASE_PATH",
        )?;
        let metrics_interval = parse_positive_secs(
            map.remove("AGENT_METRICS_INTERVAL_SECS"),
            DEFAULT_METRICS_INTERVAL_SECS,
            "AGENT_METRICS_INTERVAL_SECS",
        )?;
        let tunnel_config = TunnelClientConfig {
            heartbeat_interval: parse_positive_secs(
                map.remove("AGENT_HEARTBEAT_INTERVAL_SECS"),
                DEFAULT_HEARTBEAT_INTERVAL.as_secs(),
                "AGENT_HEARTBEAT_INTERVAL_SECS",
            )?,
            silence_timeout: parse_positive_secs(
                map.remove("AGENT_SERVER_SILENCE_TIMEOUT_SECS"),
                DEFAULT_SERVER_SILENCE_TIMEOUT.as_secs(),
                "AGENT_SERVER_SILENCE_TIMEOUT_SECS",
            )?,
            connect_timeout: parse_positive_secs(
                map.remove("AGENT_CONNECT_TIMEOUT_SECS"),
                DEFAULT_CONNECT_TIMEOUT.as_secs(),
                "AGENT_CONNECT_TIMEOUT_SECS",
            )?,
            max_backoff: parse_positive_secs(
                map.remove("AGENT_MAX_BACKOFF_SECS"),
                DEFAULT_MAX_BACKOFF.as_secs(),
                "AGENT_MAX_BACKOFF_SECS",
            )?,
        };
        let exec_idle_timeout = parse_u64_range_secs(
            map.remove("AGENT_EXEC_IDLE_TIMEOUT_SECS"),
            DEFAULT_EXEC_IDLE_TIMEOUT.as_secs(),
            MIN_EXEC_IDLE_TIMEOUT_SECS,
            MAX_EXEC_IDLE_TIMEOUT_SECS,
            "AGENT_EXEC_IDLE_TIMEOUT_SECS",
        )?;
        let pty_max_duration = parse_u64_range_secs(
            map.remove("AGENT_PTY_MAX_DURATION_SECS"),
            DEFAULT_PTY_MAX_DURATION.as_secs(),
            MIN_PTY_MAX_DURATION_SECS,
            MAX_PTY_MAX_DURATION_SECS,
            "AGENT_PTY_MAX_DURATION_SECS",
        )?;
        let stream_stall_timeout = parse_u64_range_secs(
            map.remove("AGENT_STREAM_STALL_TIMEOUT_SECS"),
            DEFAULT_STREAM_STALL_TIMEOUT_SECS,
            MIN_STREAM_STALL_TIMEOUT_SECS,
            MAX_STREAM_STALL_TIMEOUT_SECS,
            "AGENT_STREAM_STALL_TIMEOUT_SECS",
        )?;
        let mtls_renew_ratio_pct = parse_u8_range(
            map.remove("AGENT_MTLS_RENEW_RATIO_PCT"),
            DEFAULT_MTLS_RENEW_RATIO_PCT,
            MIN_MTLS_RENEW_RATIO_PCT,
            MAX_MTLS_RENEW_RATIO_PCT,
            "AGENT_MTLS_RENEW_RATIO_PCT",
        )?;
        let os_page_size = detect_os_page_size(map.remove("AGENT_OS_PAGE_SIZE"), &proc_root)?;

        for mut leftover in map.into_values() {
            leftover.zeroize();
        }

        Ok(Self {
            control_plane_url,
            auth_token: resolved_auth.auth_token,
            token_file,
            enroll_token: resolved_auth.enroll_token,
            mtls_cert_dir,
            ca_cert_path,
            workspace_id: resolved_auth.workspace_id,
            node_id,
            health_bind,
            enable_host_shell,
            allow_root_container_exec,
            hostname,
            secrets_env_path,
            s3_writer,
            aws_creds,
            allowed_volume_roots,
            allowed_local_nfs_roots,
            allowed_log_roots,
            allowed_systemd_units,
            k8s_allow_cidrs,
            k8s_in_cluster,
            k8s_sa_dir,
            k8s_rescue,
            host_files,
            script_runner,
            sysops,
            docker_compose,
            etcd_backup,
            git_deploy,
            db_ops,
            zero_ssh,
            log_filter,
            log_paths,
            log_paths_explicit,
            log_archive,
            docker_sock_path,
            proc_root,
            root_mount,
            os_release_path,
            metrics_interval,
            tunnel_config,
            exec_idle_timeout,
            pty_max_duration,
            stream_stall_timeout,
            mtls_renew_ratio_pct,
            s3_part_size_bytes,
            os_page_size,
        })
    }

    pub fn auth_token(&self) -> Option<&str> {
        self.auth_token.as_ref().map(ExposeSecret::expose_secret)
    }

    /// Resolves startup log specs (exact + 1-level wildcards, jailed inside `AGENT_ALLOWED_LOG_ROOTS`, capped at 64).
    pub fn resolve_log_sources(&self) -> Vec<LogSourceSpec> {
        logs::resolve_log_sources_jailed(
            &self.log_paths,
            self.log_paths_explicit,
            &self.allowed_log_roots,
            false,
        )
        .unwrap_or_default()
    }

    /// Resolves log sources strictly, returning an error if an explicit path violates `AGENT_ALLOWED_LOG_ROOTS`.
    pub fn try_resolve_log_sources(&self) -> anyhow::Result<Vec<LogSourceSpec>> {
        logs::resolve_log_sources_jailed(
            &self.log_paths,
            self.log_paths_explicit,
            &self.allowed_log_roots,
            true,
        )
    }
}

impl fmt::Debug for AgentConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentConfig")
            .field("control_plane_url", &self.control_plane_url)
            .field(
                "auth_token",
                &self.auth_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("token_file", &self.token_file)
            .field(
                "enroll_token",
                &self.enroll_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("mtls_cert_dir", &self.mtls_cert_dir)
            .field("ca_cert_path", &self.ca_cert_path)
            .field("workspace_id", &self.workspace_id)
            .field("node_id", &self.node_id)
            .field("health_bind", &self.health_bind)
            .field("enable_host_shell", &self.enable_host_shell)
            .field("hostname", &self.hostname)
            .field("allowed_volume_roots", &self.allowed_volume_roots)
            .field("allowed_local_nfs_roots", &self.allowed_local_nfs_roots)
            .field("allowed_log_roots", &self.allowed_log_roots)
            .field("allowed_systemd_units", &self.allowed_systemd_units)
            .field("k8s_allow_cidrs", &self.k8s_allow_cidrs)
            .field("k8s_in_cluster", &self.k8s_in_cluster)
            .field("k8s_sa_dir", &self.k8s_sa_dir)
            .field("k8s_rescue", &self.k8s_rescue)
            .field("host_files", &self.host_files)
            .field("script_runner", &self.script_runner)
            .field("sysops", &self.sysops)
            .field("docker_compose", &self.docker_compose)
            .field("etcd_backup", &self.etcd_backup)
            .field("git_deploy", &self.git_deploy)
            .field("db_ops", &self.db_ops)
            .field("zero_ssh", &self.zero_ssh)
            .field("aws_creds", &self.aws_creds)
            .field("log_filter", &self.log_filter)
            .field("log_paths", &self.log_paths)
            .field("log_paths_explicit", &self.log_paths_explicit)
            .field("log_archive", &self.log_archive)
            .field("docker_sock_path", &self.docker_sock_path)
            .field("proc_root", &self.proc_root)
            .field("root_mount", &self.root_mount)
            .field("os_release_path", &self.os_release_path)
            .field("metrics_interval", &self.metrics_interval)
            .field("tunnel_config", &self.tunnel_config)
            .field("exec_idle_timeout", &self.exec_idle_timeout)
            .field("pty_max_duration", &self.pty_max_duration)
            .field("stream_stall_timeout", &self.stream_stall_timeout)
            .field("mtls_renew_ratio_pct", &self.mtls_renew_ratio_pct)
            .field("s3_part_size_bytes", &self.s3_part_size_bytes)
            .field("os_page_size", &self.os_page_size)
            .field("s3_writer", &self.s3_writer)
            .finish()
    }
}

struct ResolvedAgentAuth {
    auth_token: Option<SecretString>,
    enroll_token: Option<SecretString>,
    workspace_id: WorkspaceId,
    node_id: Option<NodeId>,
}

fn resolve_agent_auth(
    raw_auth: Option<String>,
    raw_enroll: Option<String>,
    token_file: Option<&Path>,
    mtls_cert_dir: &Path,
) -> anyhow::Result<ResolvedAgentAuth> {
    let env_auth_token = trim_secret(raw_auth);
    let enroll_token = trim_secret(raw_enroll);
    let persisted_auth_token = match token_file {
        Some(path) => token_file::read_persisted_token_if_exists(path)
            .context("loading persisted token from AGENT_TOKEN_FILE")?,
        None => None,
    };

    let env_auth_ws = env_auth_token
        .as_ref()
        .map(|tok| parse_workspace_from_token(tok.expose_secret()))
        .transpose()?;
    let persisted_ws = persisted_auth_token
        .as_ref()
        .and_then(|tok| parse_workspace_from_token(tok.expose_secret()).ok());
    if let (Some(p), Some(e)) = (persisted_ws, env_auth_ws) {
        ensure!(
            p == e,
            "AGENT_TOKEN_FILE and AGENT_AUTH_TOKEN belong to different workspace UUIDs ({p} vs {e})"
        );
    }
    let auth_token = persisted_auth_token.or(env_auth_token);
    let auth_ws = persisted_ws.or(env_auth_ws);

    let enroll_ws = enroll_token
        .as_ref()
        .map(|tok| {
            parse_enroll_token(tok.expose_secret())
                .map_err(|err| anyhow::anyhow!("AGENT_ENROLL_TOKEN invalid: {err}"))
        })
        .transpose()?;

    match (auth_ws, enroll_ws) {
        (Some(a), Some(e)) => {
            ensure!(
                a == e,
                "AGENT_AUTH_TOKEN and AGENT_ENROLL_TOKEN belong to different workspace UUIDs ({a} vs {e})"
            );
            Ok(ResolvedAgentAuth {
                auth_token,
                enroll_token,
                workspace_id: a,
                node_id: None,
            })
        }
        (Some(ws), None) | (None, Some(ws)) => Ok(ResolvedAgentAuth {
            auth_token,
            enroll_token,
            workspace_id: ws,
            node_id: None,
        }),
        (None, None) => {
            let (ws, nid) = workspace_and_node_from_persisted_cert(mtls_cert_dir)?;
            Ok(ResolvedAgentAuth {
                auth_token: None,
                enroll_token: None,
                workspace_id: ws,
                node_id: Some(nid),
            })
        }
    }
}

pub(crate) fn read_private_key_0600(key_path: &Path) -> anyhow::Result<Zeroizing<String>> {
    let meta = fs::symlink_metadata(key_path).with_context(|| {
        format!(
            "failed inspecting persisted client key at {}",
            key_path.display()
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        bail!(
            "persisted client key at {} must be a regular non-symlink file",
            key_path.display()
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        ensure!(
            (mode & 0o077) == 0,
            "persisted client key at {} has insecure permissions {:03o}; require owner-only (0600)",
            key_path.display(),
            mode
        );
    }
    let raw = fs::read_to_string(key_path).with_context(|| {
        format!(
            "failed reading persisted client key at {}",
            key_path.display()
        )
    })?;
    Ok(Zeroizing::new(raw))
}

pub(crate) fn read_regular_cert_pem(cert_path: &Path) -> anyhow::Result<String> {
    let meta = fs::symlink_metadata(cert_path).with_context(|| {
        format!(
            "failed inspecting persisted client certificate at {}",
            cert_path.display()
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        bail!(
            "persisted client certificate at {} must be a regular non-symlink file",
            cert_path.display()
        );
    }
    fs::read_to_string(cert_path).with_context(|| {
        format!(
            "failed reading persisted client certificate at {}",
            cert_path.display()
        )
    })
}

fn workspace_and_node_from_persisted_cert(
    cert_dir: &Path,
) -> anyhow::Result<(WorkspaceId, NodeId)> {
    recover_cert_dir_on_disk(cert_dir)?;
    let cert_path = cert_dir.join("client.crt");
    let key_path = cert_dir.join("client.key");
    if fs::symlink_metadata(&cert_path).is_err() || fs::symlink_metadata(&key_path).is_err() {
        bail!(
            "AGENT_AUTH_TOKEN, AGENT_ENROLL_TOKEN, or enrolled mTLS certificate/key in {} is required",
            cert_dir.display()
        );
    }
    let key_pem = read_private_key_0600(&key_path)?;
    let signing_key = P256SigningKey::from_pkcs8_pem(&key_pem)
        .map_err(|err| anyhow::anyhow!("invalid persisted client key: {err}"))?;
    drop(key_pem);

    let cert_pem = read_regular_cert_pem(&cert_path)?;
    verify_cert_matches_key(&cert_pem, &signing_key)
        .map_err(|err| anyhow::anyhow!("persisted client key/cert SPKI mismatch: {err}"))?;
    let meta = extract_cert_metadata(&cert_pem)
        .map_err(|err| anyhow::anyhow!("invalid persisted client certificate: {err}"))?;
    ensure!(
        meta.spiffe_ids.len() == 1,
        "persisted client certificate at {} must contain exactly 1 SPIFFE SAN URI",
        cert_path.display()
    );
    let (ws_id, node_id) = parse_node_spiffe_uri(&meta.spiffe_ids[0]).map_err(|err| {
        anyhow::anyhow!(
            "persisted client certificate at {} has invalid node SPIFFE SAN URI: {err}",
            cert_path.display()
        )
    })?;
    Ok((ws_id, node_id))
}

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

#[cfg(test)]
pub(crate) fn detect_hostname_from_paths(
    agent_hostname: Option<String>,
    env_hostname: Option<String>,
    computername: Option<String>,
    proc_hostname_path: &Path,
    etc_hostname_path: &Path,
) -> Result<String, ConfigError> {
    detect_hostname_from_paths_impl(
        agent_hostname,
        env_hostname,
        computername,
        proc_hostname_path,
        etc_hostname_path,
    )
}

#[cfg(not(test))]
fn detect_hostname_from_paths(
    agent_hostname: Option<String>,
    env_hostname: Option<String>,
    computername: Option<String>,
    proc_hostname_path: &Path,
    etc_hostname_path: &Path,
) -> Result<String, ConfigError> {
    detect_hostname_from_paths_impl(
        agent_hostname,
        env_hostname,
        computername,
        proc_hostname_path,
        etc_hostname_path,
    )
}

fn detect_hostname_from_paths_impl(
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
        if let Ok(raw) = fs::read_to_string(path) {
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

fn detect_os_page_size(override_raw: Option<String>, proc_root: &Path) -> anyhow::Result<u64> {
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
        let bytes = match fs::read(&primary) {
            Ok(data) => data,
            Err(err) if proc_root != Path::new(DEFAULT_PROC_ROOT) => fs::read("/proc/self/auxv")
                .with_context(|| {
                    format!(
                        "failed to read Linux auxv at {} ({err}) or /proc/self/auxv",
                        primary.display()
                    )
                })?,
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

fn parse_optional_path(raw: Option<String>, var_name: &str) -> anyhow::Result<Option<PathBuf>> {
    let Some(val) = trimmed_non_empty(raw) else {
        return Ok(None);
    };
    ensure!(!val.contains('\0'), "{var_name} must not contain NUL bytes");
    Ok(Some(PathBuf::from(val)))
}

fn parse_path_default(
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

fn parse_path_list(raw: Option<String>, var_name: &str) -> anyhow::Result<Vec<PathBuf>> {
    let Some(val) = trimmed_non_empty(raw) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for part in val.split(',') {
        let trimmed = part.trim();
        ensure!(!trimmed.is_empty(), "{var_name} contains empty list entry");
        ensure!(
            !trimmed.contains('\0'),
            "{var_name} must not contain NUL bytes"
        );
        out.push(PathBuf::from(trimmed));
    }
    Ok(out)
}

fn parse_allowed_systemd_units(raw: Option<String>) -> anyhow::Result<Vec<String>> {
    let Some(val) = trimmed_non_empty(raw) else {
        return Ok(Vec::new());
    };
    let mut units = Vec::new();
    for entry in val.split(',') {
        let trimmed = entry.trim();
        let validated = ValidatedUnitName::parse(trimmed).map_err(|err| {
            anyhow::anyhow!("invalid entry `{trimmed}` in AGENT_ALLOWED_SYSTEMD_UNITS: {err}")
        })?;
        units.push(validated.as_str().to_owned());
    }
    Ok(units)
}

fn parse_positive_secs(
    raw: Option<String>,
    default_secs: u64,
    var_name: &str,
) -> anyhow::Result<Duration> {
    parse_u64_range_secs(raw, default_secs, 1, 86_400 * 365, var_name)
}

fn parse_u64_range_secs(
    raw: Option<String>,
    default_secs: u64,
    min: u64,
    max: u64,
    var_name: &str,
) -> anyhow::Result<Duration> {
    let secs = match trimmed_non_empty(raw) {
        Some(val) => val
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

fn parse_u8_range(
    raw: Option<String>,
    default_val: u8,
    min: u8,
    max: u8,
    var_name: &str,
) -> anyhow::Result<u8> {
    let val = match trimmed_non_empty(raw) {
        Some(v) => v
            .parse::<u8>()
            .with_context(|| format!("{var_name} must be an integer percentage"))?,
        None => default_val,
    };
    ensure!(
        (min..=max).contains(&val),
        "{var_name} must be within {min}..={max}, got {val}"
    );
    Ok(val)
}

fn parse_usize_range(
    raw: Option<String>,
    default_val: usize,
    min: usize,
    max: usize,
    var_name: &str,
) -> anyhow::Result<usize> {
    let val = match trimmed_non_empty(raw) {
        Some(v) => v
            .parse::<usize>()
            .with_context(|| format!("{var_name} must be a positive integer"))?,
        None => default_val,
    };
    ensure!(
        (min..=max).contains(&val),
        "{var_name} must be within {min}..={max} bytes, got {val}"
    );
    Ok(val)
}

fn parse_secrets_env_path(raw: Option<String>) -> anyhow::Result<Option<PathBuf>> {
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

fn trim_secret(raw: Option<String>) -> Option<SecretString> {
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
    part_size_bytes: usize,
) -> anyhow::Result<Option<S3WriterConfig>> {
    let access_key_id = trim_secret(raw_id);
    let secret_access_key = trim_secret(raw_secret);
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
                part_size_bytes,
                #[cfg(feature = "test-support")]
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
    use common::{
        NodeId, format_enroll_spiffe_uri, generate_agent_csr, generate_ca_cert,
        sign_agent_leaf_cert, verify_agent_csr,
    };
    use uuid::Uuid;

    const VALID_WS: &str = "11111111-2222-4333-8444-555555555555";
    const VALID_TOKEN: &str = "k8sa_11111111-2222-4333-8444-555555555555_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn valid_vars() -> Vec<(&'static str, &'static str)> {
        vec![
            (
                "CONTROL_PLANE_URL",
                "wss://cp.internal:8080/api/v1/agents/tunnel",
            ),
            ("AGENT_AUTH_TOKEN", VALID_TOKEN),
            ("AGENT_HOSTNAME", "edge-unit-01"),
        ]
    }

    fn temp_test_dir(prefix: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("{prefix}_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn encode_auxv_entries(pairs: &[(usize, usize)]) -> Vec<u8> {
        let mut out = Vec::with_capacity(pairs.len() * std::mem::size_of::<usize>() * 2);
        for &(k, v) in pairs {
            out.extend_from_slice(&k.to_ne_bytes());
            out.extend_from_slice(&v.to_ne_bytes());
        }
        out
    }

    #[test]
    fn defaults_loopback_9100_host_shell_false_and_redacts_debug() {
        let cfg = AgentConfig::from_vars(valid_vars()).unwrap();
        assert_eq!(cfg.health_bind.to_string(), "127.0.0.1:9100");
        assert!(!cfg.enable_host_shell);
        assert_eq!(cfg.workspace_id.to_string(), VALID_WS);
        assert_eq!(cfg.hostname, "edge-unit-01");
        assert_eq!(cfg.docker_sock_path, PathBuf::from("/var/run/docker.sock"));
        assert_eq!(cfg.proc_root, PathBuf::from("/proc"));
        assert_eq!(cfg.root_mount, PathBuf::from("/"));
        assert_eq!(cfg.os_release_path, PathBuf::from("/etc/os-release"));
        assert_eq!(cfg.metrics_interval, Duration::from_secs(15));
        assert_eq!(
            cfg.tunnel_config.heartbeat_interval,
            Duration::from_secs(15)
        );
        assert_eq!(cfg.tunnel_config.silence_timeout, Duration::from_secs(45));
        assert_eq!(cfg.tunnel_config.connect_timeout, Duration::from_secs(10));
        assert_eq!(cfg.tunnel_config.max_backoff, Duration::from_secs(30));
        assert_eq!(cfg.exec_idle_timeout, Duration::from_secs(600));
        assert_eq!(cfg.pty_max_duration, Duration::from_secs(1_800));
        assert_eq!(cfg.mtls_renew_ratio_pct, 50);
        assert_eq!(cfg.s3_part_size_bytes, 5_242_880);
        assert_eq!(cfg.aws_creds.s3_part_size_bytes, 5_242_880);
        assert!(cfg.os_page_size >= 4096 && cfg.os_page_size.is_power_of_two());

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

        for bad_url in [
            "https://cp.internal:8080/api/v1/agents/tunnel",
            "ws://cp.internal:8080/api/v1/agents/tunnel",
            "ws://10.0.0.5:8080/api/v1/agents/tunnel",
            "wss://user:pass@cp.internal/api/v1/agents/tunnel",
            "wss://cp.internal/api/v1/agents/tunnel?tok=secret",
            "WS://127.0.0.1:8080/api/v1/agents/tunnel",
        ] {
            let mut vars = valid_vars();
            vars[0].1 = bad_url;
            assert!(AgentConfig::from_vars(vars).is_err(), "bad URL: {bad_url}");
        }

        for good_url in [
            "ws://127.0.0.1:8080/api/v1/agents/tunnel",
            "ws://[::1]:8080/api/v1/agents/tunnel",
            "ws://localhost:8080/api/v1/agents/tunnel",
            "wss://cp.internal:8080/api/v1/agents/tunnel",
        ] {
            let mut vars = valid_vars();
            vars[0].1 = good_url;
            assert!(AgentConfig::from_vars(vars).is_ok(), "good URL: {good_url}");
        }

        let missing_tok = [
            (
                "CONTROL_PLANE_URL",
                "ws://127.0.0.1:8080/api/v1/agents/tunnel",
            ),
            ("AGENT_HOSTNAME", "edge-unit-01"),
        ];
        assert!(AgentConfig::from_vars(missing_tok).is_err());
    }

    #[test]
    fn parse_workspace_from_token_rejects_malformed_tokens_without_default_fallback() {
        assert_eq!(
            parse_workspace_from_token(VALID_TOKEN).unwrap().to_string(),
            VALID_WS
        );
        for bad in [
            "",
            "tok",
            "k8sa_",
            "k8sa_not-a-uuid_secret",
            "k8sa_11111111-2222-4333-8444-555555555555_",
            "k8sa_11111111-2222-4333-8444-555555555555_   ",
            "prefix_11111111-2222-4333-8444-555555555555_secret",
        ] {
            assert!(parse_workspace_from_token(bad).is_err(), "bad token: {bad}");
            let mut vars = valid_vars();
            vars[1].1 = bad;
            assert!(AgentConfig::from_vars(vars).is_err());
        }
    }

    #[test]
    fn detect_hostname_follows_priority_chain_and_fails_fast_when_missing() {
        let dir = temp_test_dir("agent-hostname-test");
        let proc_dir = dir.join("proc");
        fs::create_dir_all(proc_dir.join("sys/kernel")).unwrap();
        let proc_hostname = proc_dir.join("sys/kernel/hostname");
        let etc_hostname = dir.join("etc-hostname");
        fs::write(&proc_hostname, "proc-host.local\n").unwrap();
        fs::write(&etc_hostname, "etc-host.local\n").unwrap();

        assert_eq!(
            detect_hostname_from_paths(
                Some(" agent-host ".into()),
                Some("env-host".into()),
                Some("win-host".into()),
                &proc_hostname,
                &etc_hostname
            )
            .unwrap(),
            "agent-host"
        );
        assert_eq!(
            detect_hostname_from_paths(
                Some("  ".into()),
                Some("env-host".into()),
                Some("win-host".into()),
                &proc_hostname,
                &etc_hostname
            )
            .unwrap(),
            "env-host"
        );
        assert_eq!(
            detect_hostname_from_paths(
                None,
                None,
                Some("win-host".into()),
                &proc_hostname,
                &etc_hostname
            )
            .unwrap(),
            "win-host"
        );
        assert_eq!(
            detect_hostname_from_paths(None, None, None, &proc_hostname, &etc_hostname).unwrap(),
            "proc-host.local"
        );

        fs::write(&proc_hostname, "   \n").unwrap();
        assert_eq!(
            detect_hostname_from_paths(None, None, None, &proc_hostname, &etc_hostname).unwrap(),
            "etc-host.local"
        );

        fs::remove_file(&proc_hostname).unwrap();
        fs::write(&etc_hostname, "\n").unwrap();
        assert!(
            detect_hostname_from_paths(None, None, None, &proc_hostname, &etc_hostname).is_err()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_auxv_page_size_decodes_4k_16k_64k_and_rejects_invalid() {
        const AT_NULL: usize = 0;
        const AT_UID: usize = 11;
        const AT_PAGESZ: usize = 6;

        for expected in [4096_usize, 16384_usize, 65536_usize] {
            let raw = encode_auxv_entries(&[(AT_UID, 1000), (AT_PAGESZ, expected), (AT_NULL, 0)]);
            assert_eq!(parse_auxv_page_size(&raw), Some(expected as u64));
        }

        let after_null = encode_auxv_entries(&[(AT_NULL, 0), (AT_PAGESZ, 4096)]);
        assert_eq!(parse_auxv_page_size(&after_null), None);

        let missing = encode_auxv_entries(&[(AT_UID, 0), (AT_NULL, 0)]);
        assert_eq!(parse_auxv_page_size(&missing), None);

        for bad_sz in [0_usize, 2048_usize, 12288_usize] {
            let raw = encode_auxv_entries(&[(AT_PAGESZ, bad_sz), (AT_NULL, 0)]);
            assert_eq!(parse_auxv_page_size(&raw), None);
        }
    }

    #[test]
    fn s3_writer_requires_aws_region_when_credentials_are_configured() {
        let mut missing_region = valid_vars();
        missing_region.push(("AWS_ACCESS_KEY_ID", "AKIAWRITEONLYAGENT01"));
        missing_region.push(("AWS_SECRET_ACCESS_KEY", "secret-val"));
        assert!(AgentConfig::from_vars(missing_region).is_err());

        let mut blank_region = valid_vars();
        blank_region.push(("AWS_ACCESS_KEY_ID", "AKIAWRITEONLYAGENT01"));
        blank_region.push(("AWS_SECRET_ACCESS_KEY", "secret-val"));
        blank_region.push(("AWS_REGION", "   "));
        assert!(AgentConfig::from_vars(blank_region).is_err());

        let mut complete = valid_vars();
        complete.push(("AWS_ACCESS_KEY_ID", "AKIAWRITEONLYAGENT01"));
        complete.push(("AWS_SECRET_ACCESS_KEY", "secret-val"));
        complete.push(("AWS_REGION", "eu-west-1"));
        complete.push(("AWS_ENDPOINT_URL", "https://minio.internal:9000"));
        complete.push(("AGENT_S3_PART_SIZE_BYTES", "16777216"));
        let cfg = AgentConfig::from_vars(complete).unwrap();
        let s3 = cfg.s3_writer.unwrap();
        assert_eq!(s3.region, "eu-west-1");
        assert_eq!(s3.part_size_bytes, 16_777_216);
        assert_eq!(
            s3.endpoint_url.as_deref(),
            Some("https://minio.internal:9000")
        );
    }

    #[test]
    fn externalized_overrides_and_numeric_bounds_are_enforced() {
        let mut vars = valid_vars();
        vars.extend([
            ("AGENT_DOCKER_SOCK", "/run/user/1000/docker.sock"),
            ("AGENT_PROC_ROOT", "/host/proc"),
            ("AGENT_ROOT_MOUNT", "/host"),
            ("AGENT_OS_RELEASE_PATH", "/host/etc/os-release"),
            ("AGENT_METRICS_INTERVAL_SECS", "30"),
            ("AGENT_HEARTBEAT_INTERVAL_SECS", "20"),
            ("AGENT_SERVER_SILENCE_TIMEOUT_SECS", "90"),
            ("AGENT_CONNECT_TIMEOUT_SECS", "12"),
            ("AGENT_MAX_BACKOFF_SECS", "120"),
            ("AGENT_EXEC_IDLE_TIMEOUT_SECS", "900"),
            ("AGENT_PTY_MAX_DURATION_SECS", "3600"),
            ("AGENT_MTLS_RENEW_RATIO_PCT", "75"),
            ("AGENT_S3_PART_SIZE_BYTES", "16777216"),
            ("AGENT_OS_PAGE_SIZE", "65536"),
        ]);
        let cfg = AgentConfig::from_vars(vars).unwrap();
        assert_eq!(
            cfg.docker_sock_path,
            PathBuf::from("/run/user/1000/docker.sock")
        );
        assert_eq!(cfg.proc_root, PathBuf::from("/host/proc"));
        assert_eq!(cfg.root_mount, PathBuf::from("/host"));
        assert_eq!(cfg.os_release_path, PathBuf::from("/host/etc/os-release"));
        assert_eq!(cfg.metrics_interval, Duration::from_secs(30));
        assert_eq!(
            cfg.tunnel_config.heartbeat_interval,
            Duration::from_secs(20)
        );
        assert_eq!(cfg.tunnel_config.silence_timeout, Duration::from_secs(90));
        assert_eq!(cfg.tunnel_config.connect_timeout, Duration::from_secs(12));
        assert_eq!(cfg.tunnel_config.max_backoff, Duration::from_secs(120));
        assert_eq!(cfg.exec_idle_timeout, Duration::from_secs(900));
        assert_eq!(cfg.pty_max_duration, Duration::from_secs(3600));
        assert_eq!(cfg.mtls_renew_ratio_pct, 75);
        assert_eq!(cfg.s3_part_size_bytes, 16_777_216);
        assert_eq!(cfg.aws_creds.s3_part_size_bytes, 16_777_216);
        assert_eq!(cfg.os_page_size, 65536);

        for (k, v) in [
            ("AGENT_SECRETS_ENV_PATH", "/tmp/sec\0.env"),
            ("AGENT_METRICS_INTERVAL_SECS", "0"),
            ("AGENT_HEARTBEAT_INTERVAL_SECS", "0"),
            ("AGENT_SERVER_SILENCE_TIMEOUT_SECS", "abc"),
            ("AGENT_CONNECT_TIMEOUT_SECS", "0"),
            ("AGENT_MAX_BACKOFF_SECS", "0"),
            ("AGENT_EXEC_IDLE_TIMEOUT_SECS", "29"),
            ("AGENT_EXEC_IDLE_TIMEOUT_SECS", "86401"),
            ("AGENT_PTY_MAX_DURATION_SECS", "59"),
            ("AGENT_PTY_MAX_DURATION_SECS", "86401"),
            ("AGENT_MTLS_RENEW_RATIO_PCT", "9"),
            ("AGENT_MTLS_RENEW_RATIO_PCT", "91"),
            ("AGENT_S3_PART_SIZE_BYTES", "5242879"),
            ("AGENT_S3_PART_SIZE_BYTES", "536870913"),
            ("AGENT_OS_PAGE_SIZE", "2048"),
            ("AGENT_OS_PAGE_SIZE", "12288"),
        ] {
            let mut bad = valid_vars();
            bad.push((k, v));
            assert!(
                AgentConfig::from_vars(bad).is_err(),
                "expected {k}='{v}' to fail validation"
            );
        }
    }

    #[test]
    fn parse_healthcheck_bind_defaults_without_tunnel_url_or_tokens() {
        let addr = parse_healthcheck_bind_from_env().unwrap();
        assert_eq!(addr.to_string(), "127.0.0.1:9100");
        assert_eq!(
            parse_loopback_bind(Some("  ".into())).unwrap().to_string(),
            "127.0.0.1:9100"
        );
        assert_eq!(
            parse_loopback_bind(Some("[::1]:9191".into()))
                .unwrap()
                .to_string(),
            "[::1]:9191"
        );
        assert!(parse_loopback_bind(Some("0.0.0.0:9100".into())).is_err());
    }

    #[test]
    fn accepts_enroll_token_without_auth_token_and_defaults_allowlists_empty() {
        let ws = WorkspaceId::new_v4();
        let enroll = format!("k8se_{ws}_{}", "b".repeat(64));
        let cfg = AgentConfig::from_vars([
            (
                "CONTROL_PLANE_URL",
                "wss://cp.internal/api/v1/agents/tunnel",
            ),
            ("AGENT_ENROLL_TOKEN", enroll.as_str()),
            ("AGENT_HOSTNAME", "edge-enroll-01"),
            ("AGENT_OS_PAGE_SIZE", "4096"),
        ])
        .expect("enroll token alone must configure agent");

        assert!(cfg.auth_token().is_none());
        assert_eq!(
            cfg.enroll_token.as_ref().map(ExposeSecret::expose_secret),
            Some(enroll.as_str())
        );
        assert_eq!(cfg.workspace_id, ws);
        assert!(cfg.allowed_volume_roots.is_empty());
        assert!(cfg.allowed_local_nfs_roots.is_empty());
        assert!(cfg.allowed_systemd_units.is_empty());

        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains(&enroll));
    }

    #[test]
    fn recovers_workspace_from_persisted_mtls_cert_without_tokens() {
        let ws = WorkspaceId::new_v4();
        let node = NodeId::new_v4();
        let dir = temp_test_dir("cfg_cert_recover");
        let ca = generate_ca_cert("test-ca", 30).unwrap();
        let key = P256SigningKey::generate().unwrap();
        let uri = format_enroll_spiffe_uri(ws, "edge-node").unwrap();
        let csr = generate_agent_csr(&key, "edge-node", &uri).unwrap();
        let verified = verify_agent_csr(&csr).unwrap();
        let (leaf_pem, _) =
            sign_agent_leaf_cert(&ca.cert_pem, &ca.key_pem, &verified, ws, node, 30).unwrap();

        fs::write(dir.join("client.crt"), leaf_pem).unwrap();
        let key_path = dir.join("client.key");
        fs::write(&key_path, key.to_pkcs8_pem().unwrap().as_bytes()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        fs::write(dir.join("ca.crt"), ca.cert_pem).unwrap();

        let dir_str = dir.to_string_lossy().into_owned();
        let ca_str = dir.join("ca.crt").to_string_lossy().into_owned();
        let cfg = AgentConfig::from_vars([
            (
                "CONTROL_PLANE_URL",
                "wss://cp.internal/api/v1/agents/tunnel",
            ),
            ("AGENT_MTLS_CERT_DIR", dir_str.as_str()),
            ("AGENT_CA_CERT_PATH", ca_str.as_str()),
            ("AGENT_HOSTNAME", "edge-node"),
            ("AGENT_OS_PAGE_SIZE", "4096"),
        ])
        .expect("persisted client.crt + client.key must configure agent");

        assert_eq!(cfg.workspace_id, ws);
        assert!(cfg.auth_token().is_none());
        assert!(cfg.enroll_token.is_none());
        assert_eq!(cfg.mtls_cert_dir, dir);
        assert_eq!(cfg.ca_cert_path, Some(dir.join("ca.crt")));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fails_fast_when_auth_enroll_and_cert_are_all_missing_or_mismatch() {
        let missing_dir = temp_test_dir("cfg_missing_cert");
        let missing_str = missing_dir.to_string_lossy().into_owned();
        let err = AgentConfig::from_vars([
            (
                "CONTROL_PLANE_URL",
                "wss://cp.internal/api/v1/agents/tunnel",
            ),
            ("AGENT_MTLS_CERT_DIR", missing_str.as_str()),
            ("AGENT_HOSTNAME", "edge-node"),
            ("AGENT_OS_PAGE_SIZE", "4096"),
        ])
        .unwrap_err();
        assert!(err.to_string().contains("AGENT_AUTH_TOKEN"));
        let _ = fs::remove_dir_all(&missing_dir);

        let ws1 = WorkspaceId::new_v4();
        let ws2 = WorkspaceId::new_v4();
        let auth = format!("k8sa_{ws1}_secretvalue");
        let enroll = format!("k8se_{ws2}_{}", "a".repeat(64));
        let mismatch = AgentConfig::from_vars([
            (
                "CONTROL_PLANE_URL",
                "wss://cp.internal/api/v1/agents/tunnel",
            ),
            ("AGENT_AUTH_TOKEN", auth.as_str()),
            ("AGENT_ENROLL_TOKEN", enroll.as_str()),
            ("AGENT_HOSTNAME", "edge-node"),
            ("AGENT_OS_PAGE_SIZE", "4096"),
        ])
        .unwrap_err();
        assert!(mismatch.to_string().contains("workspace"));
    }

    #[test]
    fn parses_allowlists_and_all_aws_credential_env_vars_and_redacts_secrets() {
        let ws = WorkspaceId::new_v4();
        let auth = format!("k8sa_{ws}_secretvalue");
        let cfg = AgentConfig::from_vars([
            (
                "CONTROL_PLANE_URL",
                "wss://cp.internal/api/v1/agents/tunnel",
            ),
            ("AGENT_AUTH_TOKEN", auth.as_str()),
            ("AGENT_HOSTNAME", "edge-aws-01"),
            ("AGENT_OS_PAGE_SIZE", "4096"),
            ("AGENT_ALLOWED_VOLUME_ROOTS", "/srv/volumes, /var/lib/data"),
            ("AGENT_ALLOWED_LOCAL_NFS_ROOTS", "/mnt/backups"),
            ("AGENT_ALLOWED_SYSTEMD_UNITS", "nginx.service, postgres"),
            ("AWS_WEB_IDENTITY_TOKEN_FILE", "/var/run/secrets/eks.token"),
            ("AWS_ROLE_ARN", "arn:aws:iam::123456789012:role/backup"),
            (
                "AWS_CONTAINER_CREDENTIALS_FULL_URI",
                "http://169.254.170.23/v1/credentials",
            ),
            (
                "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
                "/var/run/secrets/eks-pod-identity",
            ),
            ("AWS_CONTAINER_AUTHORIZATION_TOKEN", "pod-identity-secret"),
            (
                "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
                "/v2/credentials/abc",
            ),
            ("AWS_SESSION_TOKEN", "sts-session-secret"),
            ("AWS_EC2_METADATA_DISABLED", "true"),
            ("AWS_REGION", "ap-southeast-1"),
        ])
        .expect("allowlists and AWS env vars must parse");

        assert_eq!(
            cfg.allowed_volume_roots,
            vec![
                PathBuf::from("/srv/volumes"),
                PathBuf::from("/var/lib/data")
            ]
        );
        assert_eq!(
            cfg.allowed_local_nfs_roots,
            vec![PathBuf::from("/mnt/backups")]
        );
        assert_eq!(
            cfg.allowed_systemd_units,
            vec!["nginx.service".to_string(), "postgres".to_string()]
        );
        assert_eq!(
            cfg.aws_creds.web_identity_token_file,
            Some(PathBuf::from("/var/run/secrets/eks.token"))
        );
        assert_eq!(
            cfg.aws_creds.role_arn.as_deref(),
            Some("arn:aws:iam::123456789012:role/backup")
        );
        assert!(cfg.aws_creds.ec2_metadata_disabled);
        assert_eq!(cfg.aws_creds.region.as_deref(), Some("ap-southeast-1"));
        assert_eq!(
            cfg.aws_creds.expose_session_token(),
            Some("sts-session-secret")
        );
        assert_eq!(
            cfg.aws_creds.expose_container_auth_token(),
            Some("pod-identity-secret")
        );

        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("pod-identity-secret"));
        assert!(!dbg.contains("sts-session-secret"));

        let bad = AgentConfig::from_vars([
            (
                "CONTROL_PLANE_URL",
                "wss://cp.internal/api/v1/agents/tunnel",
            ),
            ("AGENT_AUTH_TOKEN", auth.as_str()),
            ("AGENT_HOSTNAME", "edge-aws-01"),
            ("AGENT_OS_PAGE_SIZE", "4096"),
            ("AGENT_ALLOWED_SYSTEMD_UNITS", "../evil.service"),
        ])
        .unwrap_err();
        assert!(bad.to_string().contains("SYSTEMD"));
    }
}
