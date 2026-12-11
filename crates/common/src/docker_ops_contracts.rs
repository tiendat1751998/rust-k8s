//! Stage 5 M3 Docker container create/recreate, Compose v2 studio, and shell preset wire contracts.

#![forbid(unsafe_code)]

use core::fmt;
use std::collections::BTreeMap;
use std::net::IpAddr;

use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret, SecretString};
use serde::ser::{SerializeSeq, SerializeStruct};
use serde::{Deserialize, Serialize, Serializer};

use crate::compose_guard::validate_compose_yaml_security;
pub use crate::docker_stacks::{DockerMountKind, MAX_COMPOSE_YAML_BYTES};
use crate::docker_stacks::{
    EphemeralRegistryAuth, MAX_CONTAINER_STOP_TIMEOUT_SECS, default_stop_timeout_secs,
    is_reserved_network_name, is_valid_docker_name, validate_container_target_path,
    validate_ephemeral_registry_auth, validate_safe_bind_source,
};
use crate::error::DomainError;
use crate::git_deploy::is_blocked_proxy_env_key;
use crate::host_telemetry::{ContainerLiveStatsDto, MAX_TELEMETRY_CONTAINERS};
use crate::tunnel::{MAX_TUNNEL_FRAME_BYTES, valid_docker_ident};

/// Maximum size of a `.env` dotenv secret payload (`64 KiB`).
pub const MAX_COMPOSE_ENV_BYTES: usize = 65_536;
/// Maximum captured stdout/stderr bytes per `docker compose` action (`256 KiB`).
pub const MAX_COMPOSE_DEPLOY_LOG_BYTES: usize = 262_144;
/// Maximum environment variables allowed when creating a standalone container.
pub const MAX_CONTAINER_ENV_VARS: usize = 128;
/// Maximum port bindings allowed when creating a standalone container.
pub const MAX_CONTAINER_PORTS: usize = 64;
/// Maximum mounts allowed when creating a standalone container.
pub const MAX_CONTAINER_MOUNTS: usize = 32;
/// Suffix inserted into temporary backup container names during safe atomic recreate.
pub const DOCKER_RECREATE_BACKUP_SUFFIX: &str = "-recreate-bak-";
/// Maximum duration (seconds) for the non-TTY `/bin/bash` availability probe before `/bin/sh` fallback.
pub const EXEC_SHELL_PROBE_TIMEOUT_SECS: u64 = 2;
/// Owner-only directory permissions for materialized Compose project directories (`0o700`).
pub const DOCKER_COMPOSE_PROJECT_DIR_MODE: u32 = 0o700;
/// Owner-only file permissions for `.env` and ephemeral `DOCKER_CONFIG/config.json` (`0o600`).
pub const DOCKER_COMPOSE_SECRET_FILE_MODE: u32 = 0o600;
/// Maximum serialized JSON byte budget for Stage 5 M3 Docker RPC responses (`MAX_TUNNEL_FRAME_BYTES - 2048`).
pub const MAX_DOCKER_OPS_RESPONSE_FRAME_BYTES: usize = MAX_TUNNEL_FRAME_BYTES - 2048;

pub const DEFAULT_COMPOSE_LOG_TAIL_LINES: u16 = 200;
pub const MAX_COMPOSE_LOG_TAIL_LINES: u16 = 1000;
pub const MAX_COMPOSE_SERVICES: usize = 64;
pub const MAX_CONTAINER_LABELS: usize = 64;
pub const MAX_CONTAINER_CMD_ARGS: usize = 128;
pub const MAX_CONTAINER_RETRIES_ON_FAILURE: u16 = 100;
/// Minimum container memory override (`64 MiB`) for `RecreateContainerRequest`.
pub const MIN_RECREATE_MEMORY_MB: u32 = 64;
/// Maximum container memory override (`64 GiB`) for `RecreateContainerRequest`.
pub const MAX_RECREATE_MEMORY_MB: u32 = 65_536;
/// Minimum container CPU override (`100` millicores) for `RecreateContainerRequest`.
pub const MIN_RECREATE_CPU_MILLICORES: u32 = 100;
/// Maximum container CPU override (`64` vCPUs) for `RecreateContainerRequest`.
pub const MAX_RECREATE_CPU_MILLICORES: u32 = 64_000;
/// Maximum Docker volumes returned in `DockerVolumeUsageReport`.
pub const MAX_DOCKER_VOLUME_USAGE_ITEMS: usize = 500;
/// Maximum endpoints returned in `DockerNetworkDetailDto`.
pub const MAX_DOCKER_NETWORK_ENDPOINTS: usize = 500;
/// Maximum IPAM pools returned in `DockerNetworkDetailDto`.
pub const MAX_DOCKER_NETWORK_IPAM_POOLS: usize = 32;
/// Maximum `ExecContainer.user` length.
pub const MAX_CONTAINER_EXEC_USER_LEN: usize = 64;
/// Maximum `ComposeStackActionRequest.service` length.
pub const MAX_COMPOSE_SERVICE_NAME_LEN: usize = 64;

/// Image pull behavior when creating a container.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DockerPullPolicy {
    #[default]
    Missing,
    Always,
    Never,
}

/// Container restart policy modeled as a typed Tier-1 enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DockerRestartPolicy {
    #[default]
    No,
    Always,
    #[serde(alias = "unless-stopped")]
    UnlessStopped,
    #[serde(alias = "on-failure")]
    OnFailure,
}

impl DockerRestartPolicy {
    pub const fn as_docker_str(self) -> &'static str {
        match self {
            Self::No => "no",
            Self::Always => "always",
            Self::UnlessStopped => "unless-stopped",
            Self::OnFailure => "on-failure",
        }
    }
}

/// Transport protocol for published container ports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DockerPortProtocol {
    #[default]
    Tcp,
    Udp,
}

impl DockerPortProtocol {
    pub const fn as_docker_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// Discriminator between legacy structured stacks and native `docker compose` v2 YAML stacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DockerStackKind {
    #[default]
    Structured,
    ComposeYaml,
}

/// Supported shell-free `docker compose` v2 sub-actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComposeActionKind {
    Up,
    Pull,
    Down,
    Restart,
    Logs,
    Ps,
}

/// Outcome status of a `docker compose` deployment or lifecycle action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComposeDeployStatus {
    Running,
    Succeeded,
    Failed,
}

/// Update semantics for encrypted `.env` payloads attached to Compose stacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComposeEnvUpdateMode {
    #[default]
    Keep,
    Replace,
    Clear,
}

/// Interactive container exec shell selection preset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerShellPreset {
    #[default]
    Auto,
    Bash,
    Sh,
}

const fn default_true() -> bool {
    true
}

fn serialize_secret_redacted<S: Serializer>(_: &SecretString, ser: S) -> Result<S::Ok, S::Error> {
    ser.serialize_str("[REDACTED]")
}

fn serialize_secret_redacted_opt<S: Serializer>(
    val: &Option<SecretString>,
    ser: S,
) -> Result<S::Ok, S::Error> {
    match val {
        Some(_) => ser.serialize_str("[REDACTED]"),
        None => ser.serialize_none(),
    }
}

struct RedactedRegistry<'a>(&'a EphemeralRegistryAuth);

impl Serialize for RedactedRegistry<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut st = serializer.serialize_struct("EphemeralRegistryAuth", 4)?;
        st.serialize_field("server_address", &self.0.server_address)?;
        st.serialize_field("username", &self.0.username)?;
        st.serialize_field("secret", "[REDACTED]")?;
        st.serialize_field("tls_verify", &self.0.tls_verify)?;
        st.end()
    }
}

fn serialize_redacted_registry_opt<S: Serializer>(
    val: &Option<EphemeralRegistryAuth>,
    ser: S,
) -> Result<S::Ok, S::Error> {
    match val {
        Some(reg) => RedactedRegistry(reg).serialize(ser),
        None => ser.serialize_none(),
    }
}

fn serialize_redacted_registries<S: Serializer>(
    vals: &[EphemeralRegistryAuth],
    ser: S,
) -> Result<S::Ok, S::Error> {
    let mut seq = ser.serialize_seq(Some(vals.len()))?;
    for reg in vals {
        seq.serialize_element(&RedactedRegistry(reg))?;
    }
    seq.end()
}

fn bad_in(msg: impl Into<String>) -> DomainError {
    DomainError::InvalidInput(msg.into())
}

fn check_response_frame_bound<T: Serialize>(value: &T) -> Result<(), DomainError> {
    let size = serde_json::to_vec(value)
        .map_err(|err| DomainError::InvalidFrame(err.to_string()))?
        .len();
    if size > MAX_DOCKER_OPS_RESPONSE_FRAME_BYTES {
        return Err(DomainError::FrameTooLarge {
            size,
            max: MAX_DOCKER_OPS_RESPONSE_FRAME_BYTES,
        });
    }
    Ok(())
}

fn validate_image_ref(image: &str) -> Result<(), DomainError> {
    let trimmed = image.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
        || trimmed.contains("://")
    {
        return Err(bad_in("invalid container image reference"));
    }
    Ok(())
}

fn is_valid_env_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    if bytes.is_empty() || bytes.len() > 256 {
        return false;
    }
    (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Validates a Docker exec `user` specifier strictly matching `^[A-Za-z0-9_.-]+(:[A-Za-z0-9_.-]+)?$`
/// (`<= 64` bytes, no leading `-`, no `..`, no whitespace/control chars).
pub fn is_valid_container_exec_user(raw: &str) -> bool {
    if raw.is_empty()
        || raw.len() > MAX_CONTAINER_EXEC_USER_LEN
        || raw.starts_with('-')
        || raw.contains("..")
    {
        return false;
    }
    let mut parts = raw.split(':');
    let Some(user) = parts.next() else {
        return false;
    };
    let group = parts.next();
    if parts.next().is_some() {
        return false;
    }
    let valid_part = |p: &str| {
        !p.is_empty()
            && !p.starts_with('-')
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    };
    valid_part(user) && group.is_none_or(valid_part)
}

fn validate_hostname_rfc1123(host: &str) -> Result<(), DomainError> {
    if host.is_empty()
        || host.len() > 63
        || host.starts_with('-')
        || host.ends_with('-')
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
    {
        return Err(bad_in(format!("invalid container hostname '{host}'")));
    }
    Ok(())
}

/// Published port specification for standalone container creation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContainerPortBinding {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_port: Option<u16>,
    pub container_port: u16,
    #[serde(default)]
    pub protocol: DockerPortProtocol,
}

impl ContainerPortBinding {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.container_port == 0 {
            return Err(bad_in("container_port must be within 1..=65535"));
        }
        if self.host_port == Some(0) {
            return Err(bad_in("host_port must be within 1..=65535"));
        }
        if let Some(ref ip) = self.host_ip {
            let trimmed = ip.trim();
            if trimmed.is_empty()
                || trimmed.len() > 64
                || trimmed.chars().any(char::is_control)
                || trimmed.parse::<IpAddr>().is_err()
            {
                return Err(bad_in(format!("invalid host_ip '{ip}'")));
            }
        }
        Ok(())
    }
}

/// Secret-safe environment variable entry whose value is redacted in `Debug` & plain `Serialize`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContainerEnvSecret {
    pub key: String,
    #[serde(serialize_with = "serialize_secret_redacted")]
    pub value: SecretString,
}

impl fmt::Debug for ContainerEnvSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContainerEnvSecret")
            .field("key", &self.key)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

impl ContainerEnvSecret {
    pub fn validate(&self) -> Result<(), DomainError> {
        if !is_valid_env_key(&self.key) {
            return Err(bad_in(format!(
                "invalid container env variable key '{}'",
                self.key
            )));
        }
        let val = self.value.expose_secret();
        if val.len() > 16_384 || val.contains('\0') {
            return Err(bad_in(format!(
                "container env '{}' value exceeds 16 KiB or contains NUL",
                self.key
            )));
        }
        Ok(())
    }
}

/// Volume or host bind-mount specification for standalone container creation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContainerMountSpec {
    pub kind: DockerMountKind,
    pub source: String,
    pub target: String,
    #[serde(default)]
    pub read_only: bool,
}

impl ContainerMountSpec {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_container_target_path(&self.target).map_err(bad_in)?;
        match self.kind {
            DockerMountKind::Volume => {
                if !is_valid_docker_name(&self.source) {
                    return Err(bad_in(format!(
                        "invalid named volume source '{}'",
                        self.source
                    )));
                }
            }
            DockerMountKind::Bind => validate_safe_bind_source(&self.source).map_err(bad_in)?,
        }
        Ok(())
    }
}

/// Request payload to create (and optionally start) a hardened standalone Docker container.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateContainerRequest {
    pub name: String,
    pub image: String,
    #[serde(default)]
    pub pull_policy: DockerPullPolicy,
    #[serde(default)]
    pub restart_policy: DockerRestartPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart_max_retries: Option<u16>,
    #[serde(default)]
    pub env: Vec<ContainerEnvSecret>,
    #[serde(default)]
    pub ports: Vec<ContainerPortBinding>,
    #[serde(default)]
    pub mounts: Vec<ContainerMountSpec>,
    #[serde(default)]
    pub allow_bind_mounts: bool,
    #[serde(default)]
    pub allow_existing_volumes: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    #[serde(default)]
    pub extra_networks: Vec<String>,
    #[serde(default)]
    pub cmd: Vec<String>,
    #[serde(default)]
    pub entrypoint: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_limit_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nano_cpus: Option<u64>,
    #[serde(default = "default_true")]
    pub start: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_redacted_registry_opt"
    )]
    pub registry: Option<EphemeralRegistryAuth>,
}

impl fmt::Debug for CreateContainerRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateContainerRequest")
            .field("name", &self.name)
            .field("image", &self.image)
            .field("pull_policy", &self.pull_policy)
            .field("restart_policy", &self.restart_policy)
            .field("restart_max_retries", &self.restart_max_retries)
            .field("env", &self.env)
            .field("ports", &self.ports)
            .field("mounts", &self.mounts)
            .field("allow_bind_mounts", &self.allow_bind_mounts)
            .field("allow_existing_volumes", &self.allow_existing_volumes)
            .field("network", &self.network)
            .field("extra_networks", &self.extra_networks)
            .field("cmd", &self.cmd)
            .field("entrypoint", &self.entrypoint)
            .field("working_dir", &self.working_dir)
            .field("hostname", &self.hostname)
            .field("labels", &self.labels)
            .field("memory_limit_bytes", &self.memory_limit_bytes)
            .field("nano_cpus", &self.nano_cpus)
            .field("start", &self.start)
            .field("registry", &self.registry)
            .finish()
    }
}

impl CreateContainerRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        if !is_valid_docker_name(&self.name) {
            return Err(bad_in(format!("invalid container name '{}'", self.name)));
        }
        validate_image_ref(&self.image)?;
        if let Some(retries) = self.restart_max_retries
            && retries > MAX_CONTAINER_RETRIES_ON_FAILURE
        {
            return Err(bad_in(format!(
                "restart_max_retries exceeds maximum {MAX_CONTAINER_RETRIES_ON_FAILURE}"
            )));
        }
        if self.env.len() > MAX_CONTAINER_ENV_VARS {
            return Err(bad_in(format!(
                "container env count {} exceeds maximum {MAX_CONTAINER_ENV_VARS}",
                self.env.len()
            )));
        }
        for e in &self.env {
            e.validate()?;
        }
        if self.ports.len() > MAX_CONTAINER_PORTS {
            return Err(bad_in(format!(
                "container ports count {} exceeds maximum {MAX_CONTAINER_PORTS}",
                self.ports.len()
            )));
        }
        for p in &self.ports {
            p.validate()?;
        }
        if self.mounts.len() > MAX_CONTAINER_MOUNTS {
            return Err(bad_in(format!(
                "container mounts count {} exceeds maximum {MAX_CONTAINER_MOUNTS}",
                self.mounts.len()
            )));
        }
        for m in &self.mounts {
            m.validate()?;
            if m.kind == DockerMountKind::Bind && !self.allow_bind_mounts {
                return Err(bad_in(
                    "bind mounts require explicit allow_bind_mounts=true",
                ));
            }
        }
        if let Some(ref net) = self.network {
            let trimmed = net.trim();
            let lower = trimmed.to_ascii_lowercase();
            if matches!(lower.as_str(), "host")
                || lower.starts_with("host:")
                || lower.starts_with("container:")
            {
                return Err(bad_in(format!("container network '{net}' is forbidden")));
            }
            if !matches!(lower.as_str(), "bridge" | "none") && !is_valid_docker_name(trimmed) {
                return Err(bad_in(format!("invalid container network '{net}'")));
            }
        }
        if self.extra_networks.len() > 16 {
            return Err(bad_in("extra_networks exceeds maximum 16"));
        }
        for net in &self.extra_networks {
            if !is_valid_docker_name(net) || is_reserved_network_name(net) {
                return Err(bad_in(format!("invalid or reserved extra_network '{net}'")));
            }
        }
        if self.cmd.len() > MAX_CONTAINER_CMD_ARGS
            || self.cmd.iter().any(|a| a.len() > 4096 || a.contains('\0'))
        {
            return Err(bad_in("container cmd exceeds bounds or contains NUL"));
        }
        if self.entrypoint.len() > MAX_CONTAINER_CMD_ARGS
            || self
                .entrypoint
                .iter()
                .any(|a| a.len() > 4096 || a.contains('\0'))
        {
            return Err(bad_in(
                "container entrypoint exceeds bounds or contains NUL",
            ));
        }
        if let Some(ref wd) = self.working_dir {
            validate_container_target_path(wd).map_err(bad_in)?;
        }
        if let Some(ref host) = self.hostname {
            validate_hostname_rfc1123(host)?;
        }
        if self.labels.len() > MAX_CONTAINER_LABELS
            || self.labels.iter().any(|(k, v)| {
                k.is_empty()
                    || k.len() > 256
                    || k.contains('\0')
                    || k.chars().any(char::is_control)
                    || v.len() > 4096
                    || v.contains('\0')
            })
        {
            return Err(bad_in(
                "container labels exceed bounds or contain control chars",
            ));
        }
        if let Some(mem) = self.memory_limit_bytes
            && (mem == 0 || i64::try_from(mem).is_err())
        {
            return Err(bad_in("memory_limit_bytes must be within 1..=i64::MAX"));
        }
        if let Some(cpu) = self.nano_cpus
            && (cpu == 0 || i64::try_from(cpu).is_err())
        {
            return Err(bad_in("nano_cpus must be within 1..=i64::MAX"));
        }
        if let Some(ref reg) = self.registry {
            validate_ephemeral_registry_auth(reg)?;
        }
        Ok(())
    }
}

/// Request payload to safely recreate an existing container with pull-before-stop and auto-rollback.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecreateContainerRequest {
    pub container_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_image: Option<String>,
    #[serde(default = "default_true")]
    pub pull_image: bool,
    #[serde(default = "default_stop_timeout_secs")]
    pub stop_timeout_secs: u16,
    #[serde(default)]
    pub allow_bind_mounts: bool,
    #[serde(default)]
    pub allow_existing_volumes: bool,
    #[serde(default)]
    pub env_overrides: Vec<ContainerEnvSecret>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_bindings: Option<Vec<ContainerPortBinding>>,
    #[serde(default)]
    pub allow_privileged_ports: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart_policy: Option<DockerRestartPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mb: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_millicores: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_redacted_registry_opt"
    )]
    pub registry: Option<EphemeralRegistryAuth>,
}

impl Default for RecreateContainerRequest {
    fn default() -> Self {
        Self {
            container_id: String::new(),
            new_image: None,
            pull_image: true,
            stop_timeout_secs: default_stop_timeout_secs(),
            allow_bind_mounts: false,
            allow_existing_volumes: false,
            env_overrides: Vec::new(),
            port_bindings: None,
            allow_privileged_ports: false,
            restart_policy: None,
            memory_mb: None,
            cpu_millicores: None,
            registry: None,
        }
    }
}

impl fmt::Debug for RecreateContainerRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecreateContainerRequest")
            .field("container_id", &self.container_id)
            .field("new_image", &self.new_image)
            .field("pull_image", &self.pull_image)
            .field("stop_timeout_secs", &self.stop_timeout_secs)
            .field("allow_bind_mounts", &self.allow_bind_mounts)
            .field("allow_existing_volumes", &self.allow_existing_volumes)
            .field("env_overrides", &self.env_overrides)
            .field("port_bindings", &self.port_bindings)
            .field("allow_privileged_ports", &self.allow_privileged_ports)
            .field("restart_policy", &self.restart_policy)
            .field("memory_mb", &self.memory_mb)
            .field("cpu_millicores", &self.cpu_millicores)
            .field("registry", &self.registry)
            .finish()
    }
}

impl RecreateContainerRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        if !valid_docker_ident(&self.container_id) {
            return Err(bad_in("invalid container_id"));
        }
        if let Some(ref img) = self.new_image {
            validate_image_ref(img)?;
        }
        if !(1..=MAX_CONTAINER_STOP_TIMEOUT_SECS).contains(&self.stop_timeout_secs) {
            return Err(bad_in(format!(
                "stop_timeout_secs must be within 1..={MAX_CONTAINER_STOP_TIMEOUT_SECS}"
            )));
        }
        if self.env_overrides.len() > MAX_CONTAINER_ENV_VARS {
            return Err(bad_in(format!(
                "env_overrides count {} exceeds maximum {MAX_CONTAINER_ENV_VARS}",
                self.env_overrides.len()
            )));
        }
        for env_entry in &self.env_overrides {
            env_entry.validate()?;
            if is_blocked_proxy_env_key(&env_entry.key) {
                return Err(DomainError::Forbidden(format!(
                    "container env override key '{}' is forbidden",
                    env_entry.key
                )));
            }
        }
        if let Some(ref ports) = self.port_bindings {
            if ports.len() > MAX_CONTAINER_PORTS {
                return Err(bad_in(format!(
                    "port_bindings count {} exceeds maximum {MAX_CONTAINER_PORTS}",
                    ports.len()
                )));
            }
            for binding in ports {
                binding.validate()?;
                if binding.host_port.is_some_and(|hp| hp < 1024) && !self.allow_privileged_ports {
                    return Err(DomainError::Forbidden(
                        "privileged host_port (< 1024) requires allow_privileged_ports=true"
                            .to_owned(),
                    ));
                }
            }
        }
        if let Some(mb) = self.memory_mb
            && !(MIN_RECREATE_MEMORY_MB..=MAX_RECREATE_MEMORY_MB).contains(&mb)
        {
            return Err(bad_in(format!(
                "memory_mb must be within {MIN_RECREATE_MEMORY_MB}..={MAX_RECREATE_MEMORY_MB}"
            )));
        }
        if let Some(cpu) = self.cpu_millicores
            && !(MIN_RECREATE_CPU_MILLICORES..=MAX_RECREATE_CPU_MILLICORES).contains(&cpu)
        {
            return Err(bad_in(format!(
                "cpu_millicores must be within {MIN_RECREATE_CPU_MILLICORES}..={MAX_RECREATE_CPU_MILLICORES}"
            )));
        }
        if let Some(ref reg) = self.registry {
            validate_ephemeral_registry_auth(reg)?;
        }
        Ok(())
    }
}

/// Request payload for `AgentCommand::StreamDockerPull` (redacts registry credentials in Debug/Serialize).
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PullDockerImageRequest {
    pub image: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_redacted_registry_opt"
    )]
    pub registry: Option<EphemeralRegistryAuth>,
}

impl fmt::Debug for PullDockerImageRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PullDockerImageRequest")
            .field("image", &self.image)
            .field("registry", &self.registry)
            .finish()
    }
}

impl PullDockerImageRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.image.trim().is_empty()
            || self.image.len() > 512
            || self.image.chars().any(char::is_control)
        {
            return Err(bad_in("invalid image reference"));
        }
        if let Some(ref reg) = self.registry {
            validate_ephemeral_registry_auth(reg)?;
        }
        Ok(())
    }
}

/// Request payload to execute a shell-free `docker compose` v2 lifecycle action on an edge node.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeStackActionRequest {
    pub stack_name: String,
    pub action: ComposeActionKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compose_yaml: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_secret_redacted_opt"
    )]
    pub env_dotenv: Option<SecretString>,
    #[serde(default)]
    pub clear_env: bool,
    #[serde(default)]
    pub remove_volumes: bool,
    #[serde(default)]
    pub remove_files: bool,
    #[serde(default)]
    pub allow_existing_volumes: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tail_lines: Option<u16>,
    #[serde(default, serialize_with = "serialize_redacted_registries")]
    pub registries: Vec<EphemeralRegistryAuth>,
}

impl fmt::Debug for ComposeStackActionRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ComposeStackActionRequest")
            .field("stack_name", &self.stack_name)
            .field("action", &self.action)
            .field(
                "compose_yaml_bytes",
                &self.compose_yaml.as_ref().map(String::len),
            )
            .field(
                "env_dotenv",
                &self.env_dotenv.as_ref().map(|_| "[REDACTED]"),
            )
            .field("clear_env", &self.clear_env)
            .field("remove_volumes", &self.remove_volumes)
            .field("remove_files", &self.remove_files)
            .field("allow_existing_volumes", &self.allow_existing_volumes)
            .field("service", &self.service)
            .field("tail_lines", &self.tail_lines)
            .field("registries", &self.registries)
            .finish()
    }
}

impl ComposeStackActionRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        if !is_valid_docker_name(&self.stack_name) || self.stack_name.contains("..") {
            return Err(bad_in(format!(
                "invalid compose stack_name '{}'",
                self.stack_name
            )));
        }
        match self.compose_yaml.as_deref() {
            Some(yaml) => {
                let _report = validate_compose_yaml_security(yaml)?;
            }
            None if matches!(self.action, ComposeActionKind::Up | ComposeActionKind::Pull) => {
                return Err(bad_in(
                    "compose_yaml is required for 'up' and 'pull' actions",
                ));
            }
            None => {}
        }
        if let Some(ref env_secret) = self.env_dotenv {
            let raw = env_secret.expose_secret();
            if raw.len() > MAX_COMPOSE_ENV_BYTES || raw.contains('\0') {
                return Err(bad_in(format!(
                    "env_dotenv exceeds {MAX_COMPOSE_ENV_BYTES} bytes or contains NUL"
                )));
            }
        }
        if let Some(ref svc) = self.service {
            if self.action == ComposeActionKind::Down {
                return Err(bad_in("service filter is not supported for 'down' action"));
            }
            if !is_valid_docker_name(svc)
                || svc.len() > MAX_COMPOSE_SERVICE_NAME_LEN
                || svc.starts_with('-')
                || svc.contains("..")
            {
                return Err(bad_in(format!("invalid compose service filter '{svc}'")));
            }
        }
        if let Some(tail) = self.tail_lines
            && !(1..=MAX_COMPOSE_LOG_TAIL_LINES).contains(&tail)
        {
            return Err(bad_in(format!(
                "tail_lines must be within 1..={MAX_COMPOSE_LOG_TAIL_LINES}"
            )));
        }
        if self.remove_files && self.action != ComposeActionKind::Down {
            return Err(bad_in("remove_files is only valid for 'down' action"));
        }
        if self.registries.len() > 32 {
            return Err(bad_in("too many registry credentials (max 32)"));
        }
        for reg in &self.registries {
            validate_ephemeral_registry_auth(reg)?;
        }
        Ok(())
    }
}

/// Result returned by `AgentCommand::CreateContainer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateContainerResult {
    pub id: String,
    pub name: String,
    pub image: String,
    pub started: bool,
    pub state: String,
    #[serde(default)]
    pub warnings: Vec<String>,
}

impl CreateContainerResult {
    pub fn validate(&self) -> Result<(), DomainError> {
        if !valid_docker_ident(&self.id) {
            return Err(bad_in("invalid container id in CreateContainerResult"));
        }
        if !is_valid_docker_name(&self.name) {
            return Err(bad_in("invalid container name in CreateContainerResult"));
        }
        validate_image_ref(&self.image)?;
        if self.state.is_empty() || self.state.len() > 64 || self.state.contains('\0') {
            return Err(bad_in("invalid state in CreateContainerResult"));
        }
        if self.warnings.len() > 64
            || self
                .warnings
                .iter()
                .any(|w| w.len() > 2048 || w.contains('\0'))
        {
            return Err(bad_in("invalid warnings in CreateContainerResult"));
        }
        check_response_frame_bound(self)
    }
}

/// Result returned by `AgentCommand::RecreateContainer` (covering both commit and automatic rollback).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecreateContainerResult {
    pub old_container_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_container_id: Option<String>,
    pub name: String,
    pub image: String,
    pub recreated: bool,
    pub rolled_back: bool,
    pub was_running: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_error: Option<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

impl RecreateContainerResult {
    pub fn validate(&self) -> Result<(), DomainError> {
        if !valid_docker_ident(&self.old_container_id) {
            return Err(bad_in(
                "invalid old_container_id in RecreateContainerResult",
            ));
        }
        if let Some(ref nid) = self.new_container_id
            && !valid_docker_ident(nid)
        {
            return Err(bad_in(
                "invalid new_container_id in RecreateContainerResult",
            ));
        }
        if !is_valid_docker_name(&self.name) {
            return Err(bad_in("invalid name in RecreateContainerResult"));
        }
        validate_image_ref(&self.image)?;
        if let Some(ref reason) = self.failure_reason
            && (reason.len() > 4096 || reason.contains('\0'))
        {
            return Err(bad_in("invalid failure_reason in RecreateContainerResult"));
        }
        if let Some(ref err) = self.rollback_error
            && (err.len() > 4096 || err.contains('\0'))
        {
            return Err(bad_in("invalid rollback_error in RecreateContainerResult"));
        }
        if self.warnings.len() > 64
            || self
                .warnings
                .iter()
                .any(|w| w.len() > 2048 || w.contains('\0'))
        {
            return Err(bad_in("invalid warnings in RecreateContainerResult"));
        }
        check_response_frame_bound(self)
    }
}

/// Service runtime summary parsed from `docker compose ps --format json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeServiceStatus {
    pub service: String,
    pub container_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_id: Option<String>,
    #[serde(default)]
    pub image: String,
    pub state: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub ports: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health: Option<String>,
}

impl ComposeServiceStatus {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.service.is_empty() || self.service.len() > 128 || self.service.contains('\0') {
            return Err(bad_in("invalid service in ComposeServiceStatus"));
        }
        if self.container_name.len() > 256 || self.container_name.contains('\0') {
            return Err(bad_in("invalid container_name in ComposeServiceStatus"));
        }
        if let Some(ref cid) = self.container_id
            && (cid.len() > 128 || cid.contains('\0'))
        {
            return Err(bad_in("invalid container_id in ComposeServiceStatus"));
        }
        if self.image.len() > 512 || self.image.contains('\0') {
            return Err(bad_in("invalid image in ComposeServiceStatus"));
        }
        if self.state.len() > 64 || self.state.contains('\0') {
            return Err(bad_in("invalid state in ComposeServiceStatus"));
        }
        if self.status.len() > 256 || self.status.contains('\0') {
            return Err(bad_in("invalid status in ComposeServiceStatus"));
        }
        if self.ports.len() > 64 || self.ports.iter().any(|p| p.len() > 128 || p.contains('\0')) {
            return Err(bad_in("invalid ports in ComposeServiceStatus"));
        }
        if let Some(ref h) = self.health
            && (h.len() > 64 || h.contains('\0'))
        {
            return Err(bad_in("invalid health in ComposeServiceStatus"));
        }
        Ok(())
    }
}

/// Result returned by `AgentCommand::ComposeStackAction`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeStackActionResult {
    pub stack_name: String,
    pub action: ComposeActionKind,
    pub status: ComposeDeployStatus,
    pub exit_code: i32,
    #[serde(default)]
    pub output: String,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub services: Vec<ComposeServiceStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compose_sha256: Option<String>,
    pub duration_ms: u64,
}

impl ComposeStackActionResult {
    pub fn validate(&self) -> Result<(), DomainError> {
        if !is_valid_docker_name(&self.stack_name) {
            return Err(bad_in("invalid stack_name in ComposeStackActionResult"));
        }
        if self.output.len() > MAX_COMPOSE_DEPLOY_LOG_BYTES || self.output.contains('\0') {
            return Err(bad_in(format!(
                "compose output exceeds {MAX_COMPOSE_DEPLOY_LOG_BYTES} bytes or contains NUL"
            )));
        }
        if self.services.len() > MAX_COMPOSE_SERVICES {
            return Err(bad_in(format!(
                "compose services count {} exceeds maximum {MAX_COMPOSE_SERVICES}",
                self.services.len()
            )));
        }
        for svc in &self.services {
            svc.validate()?;
        }
        if let Some(ref sha) = self.compose_sha256
            && (sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(bad_in("invalid compose_sha256 in ComposeStackActionResult"));
        }
        check_response_frame_bound(self)
    }
}

/// Live container CPU/memory/network/PIDs snapshot returned by `AgentCommand::InspectContainerLiveStats`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DockerContainerLiveStatsSnapshot {
    pub captured_at: DateTime<Utc>,
    pub docker_available: bool,
    #[serde(default)]
    pub containers: Vec<ContainerLiveStatsDto>,
}

impl DockerContainerLiveStatsSnapshot {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.containers.len() > MAX_TELEMETRY_CONTAINERS {
            return Err(bad_in(format!(
                "live stats containers {} exceeds maximum {MAX_TELEMETRY_CONTAINERS}",
                self.containers.len()
            )));
        }
        check_response_frame_bound(self)
    }
}

/// Per-volume disk usage & container reference summary returned inside [`DockerVolumeUsageReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DockerVolumeUsageItem {
    pub name: String,
    pub driver: String,
    pub mountpoint: String,
    pub scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    pub ref_count: i64,
    #[serde(default)]
    pub used_by_containers: Vec<String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

/// Aggregated Docker volume usage report returned by `AgentCommand::InspectDockerVolumeUsage`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DockerVolumeUsageReport {
    pub captured_at: DateTime<Utc>,
    #[serde(default)]
    pub volumes: Vec<DockerVolumeUsageItem>,
    pub total_size_bytes: u64,
    pub total_count: u64,
    #[serde(default)]
    pub truncated: bool,
}

impl DockerVolumeUsageReport {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.volumes.len() > MAX_DOCKER_VOLUME_USAGE_ITEMS {
            return Err(bad_in(format!(
                "docker volume usage items {} exceeds maximum {MAX_DOCKER_VOLUME_USAGE_ITEMS}",
                self.volumes.len()
            )));
        }
        check_response_frame_bound(self)
    }
}

/// IPAM pool block inside [`DockerNetworkDetailDto`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DockerNetworkIpamPoolDto {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subnet: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_range: Option<String>,
}

/// Attached container endpoint inside [`DockerNetworkDetailDto`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DockerNetworkEndpointDto {
    pub container_id: String,
    pub container_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac_address: Option<String>,
}

/// Detailed Docker network inspection returned by `AgentCommand::InspectDockerNetworkDetail`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DockerNetworkDetailDto {
    pub id: String,
    pub name: String,
    pub driver: String,
    pub scope: String,
    pub internal: bool,
    pub attachable: bool,
    #[serde(default)]
    pub enable_ipv6: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(default)]
    pub ipam_driver: String,
    #[serde(default)]
    pub ipam_pools: Vec<DockerNetworkIpamPoolDto>,
    #[serde(default)]
    pub endpoints: Vec<DockerNetworkEndpointDto>,
    #[serde(default)]
    pub options: BTreeMap<String, String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub endpoints_truncated: bool,
}

impl DockerNetworkDetailDto {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.id.is_empty() || self.id.len() > 128 || self.id.contains('\0') {
            return Err(bad_in("invalid network id in DockerNetworkDetailDto"));
        }
        if self.name.is_empty() || self.name.len() > 128 || self.name.contains('\0') {
            return Err(bad_in("invalid network name in DockerNetworkDetailDto"));
        }
        if self.ipam_pools.len() > MAX_DOCKER_NETWORK_IPAM_POOLS {
            return Err(bad_in("DockerNetworkDetailDto ipam_pools exceeds bound"));
        }
        if self.endpoints.len() > MAX_DOCKER_NETWORK_ENDPOINTS {
            return Err(bad_in("DockerNetworkDetailDto endpoints exceeds bound"));
        }
        check_response_frame_bound(self)
    }
}

// ---------------------------------------------------------------------------
// Wire-only secret passthrough serializers (strictly for encrypted WSS TunnelFrame)
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct WireContainerEnvSecret<'a> {
    key: &'a str,
    value: &'a str,
}

pub(crate) fn serialize_wire_create_container<S: Serializer>(
    req: &CreateContainerRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct WireCreate<'a> {
        kind: &'static str,
        name: &'a str,
        image: &'a str,
        pull_policy: DockerPullPolicy,
        restart_policy: DockerRestartPolicy,
        #[serde(skip_serializing_if = "Option::is_none")]
        restart_max_retries: Option<u16>,
        env: Vec<WireContainerEnvSecret<'a>>,
        ports: &'a [ContainerPortBinding],
        mounts: &'a [ContainerMountSpec],
        allow_bind_mounts: bool,
        allow_existing_volumes: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        network: Option<&'a str>,
        extra_networks: &'a [String],
        cmd: &'a [String],
        entrypoint: &'a [String],
        #[serde(skip_serializing_if = "Option::is_none")]
        working_dir: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        hostname: Option<&'a str>,
        labels: &'a BTreeMap<String, String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        memory_limit_bytes: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        nano_cpus: Option<u64>,
        start: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        registry: Option<&'a EphemeralRegistryAuth>,
    }

    let env = req
        .env
        .iter()
        .map(|e| WireContainerEnvSecret {
            key: &e.key,
            value: e.value.expose_secret(),
        })
        .collect();

    WireCreate {
        kind: "create_container",
        name: &req.name,
        image: &req.image,
        pull_policy: req.pull_policy,
        restart_policy: req.restart_policy,
        restart_max_retries: req.restart_max_retries,
        env,
        ports: &req.ports,
        mounts: &req.mounts,
        allow_bind_mounts: req.allow_bind_mounts,
        allow_existing_volumes: req.allow_existing_volumes,
        network: req.network.as_deref(),
        extra_networks: &req.extra_networks,
        cmd: &req.cmd,
        entrypoint: &req.entrypoint,
        working_dir: req.working_dir.as_deref(),
        hostname: req.hostname.as_deref(),
        labels: &req.labels,
        memory_limit_bytes: req.memory_limit_bytes,
        nano_cpus: req.nano_cpus,
        start: req.start,
        registry: req.registry.as_ref(),
    }
    .serialize(serializer)
}

pub(crate) fn serialize_wire_recreate_container<S: Serializer>(
    req: &RecreateContainerRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct WireRecreate<'a> {
        kind: &'static str,
        container_id: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        new_image: Option<&'a str>,
        pull_image: bool,
        stop_timeout_secs: u16,
        allow_bind_mounts: bool,
        allow_existing_volumes: bool,
        env_overrides: Vec<WireContainerEnvSecret<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        port_bindings: Option<&'a [ContainerPortBinding]>,
        allow_privileged_ports: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        restart_policy: Option<DockerRestartPolicy>,
        #[serde(skip_serializing_if = "Option::is_none")]
        memory_mb: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cpu_millicores: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        registry: Option<&'a EphemeralRegistryAuth>,
    }

    let env_overrides = req
        .env_overrides
        .iter()
        .map(|e| WireContainerEnvSecret {
            key: &e.key,
            value: e.value.expose_secret(),
        })
        .collect();

    WireRecreate {
        kind: "recreate_container",
        container_id: &req.container_id,
        new_image: req.new_image.as_deref(),
        pull_image: req.pull_image,
        stop_timeout_secs: req.stop_timeout_secs,
        allow_bind_mounts: req.allow_bind_mounts,
        allow_existing_volumes: req.allow_existing_volumes,
        env_overrides,
        port_bindings: req.port_bindings.as_deref(),
        allow_privileged_ports: req.allow_privileged_ports,
        restart_policy: req.restart_policy,
        memory_mb: req.memory_mb,
        cpu_millicores: req.cpu_millicores,
        registry: req.registry.as_ref(),
    }
    .serialize(serializer)
}

pub(crate) fn serialize_wire_compose_stack_action<S: Serializer>(
    req: &ComposeStackActionRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serialize_wire_compose_stack_action_with_kind("compose_stack_action", req, serializer)
}

pub(crate) fn serialize_wire_stream_compose_stack_action<S: Serializer>(
    req: &ComposeStackActionRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serialize_wire_compose_stack_action_with_kind("stream_compose_action", req, serializer)
}

fn serialize_wire_compose_stack_action_with_kind<S: Serializer>(
    kind: &'static str,
    req: &ComposeStackActionRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct WireCompose<'a> {
        kind: &'static str,
        stack_name: &'a str,
        action: ComposeActionKind,
        #[serde(skip_serializing_if = "Option::is_none")]
        compose_yaml: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        env_dotenv: Option<&'a str>,
        clear_env: bool,
        remove_volumes: bool,
        remove_files: bool,
        allow_existing_volumes: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        service: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tail_lines: Option<u16>,
        registries: &'a [EphemeralRegistryAuth],
    }

    WireCompose {
        kind,
        stack_name: &req.stack_name,
        action: req.action,
        compose_yaml: req.compose_yaml.as_deref(),
        env_dotenv: req.env_dotenv.as_ref().map(ExposeSecret::expose_secret),
        clear_env: req.clear_env,
        remove_volumes: req.remove_volumes,
        remove_files: req.remove_files,
        allow_existing_volumes: req.allow_existing_volumes,
        service: req.service.as_deref(),
        tail_lines: req.tail_lines,
        registries: &req.registries,
    }
    .serialize(serializer)
}

pub(crate) fn serialize_wire_stream_docker_pull<S: Serializer>(
    req: &PullDockerImageRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct WirePull<'a> {
        kind: &'static str,
        image: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        registry: Option<&'a EphemeralRegistryAuth>,
    }

    WirePull {
        kind: "stream_docker_pull",
        image: &req.image,
        registry: req.registry.as_ref(),
    }
    .serialize(serializer)
}
