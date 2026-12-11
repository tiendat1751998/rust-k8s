//! Stage 5 M5 Coolify-style Git-to-Deploy CI/CD shared wire contracts, enums, and validators.

#![forbid(unsafe_code)]

mod wire;

use core::fmt;
use std::collections::BTreeMap;

use secrecy::{ExposeSecret, SecretString};
use serde::ser::{SerializeSeq, SerializeStruct};
use serde::{Deserialize, Serialize, Serializer};
use uuid::Uuid;

use crate::docker_stacks::{
    EphemeralRegistryAuth, is_valid_docker_name, validate_container_target_path,
    validate_ephemeral_registry_auth, validate_safe_bind_source,
};
use crate::error::DomainError;
use crate::sysops::{validate_nginx_server_name, validate_nginx_vhost_name};
use crate::tunnel::MAX_TUNNEL_FRAME_BYTES;

pub(crate) use wire::{
    serialize_wire_git_deploy_build, serialize_wire_git_deploy_rollback,
    serialize_wire_git_fetch_manifest, serialize_wire_stream_git_deploy_build,
};

pub const MAX_DEPLOY_BUILD_LOG_BYTES: usize = 262_144;
pub const MAX_DEPLOY_ENV_VARS: usize = 128;
pub const MAX_DEPLOY_BUILD_ARGS: usize = 64;
pub const MAX_DEPLOY_MANIFEST_BYTES: usize = 262_144;
pub const MAX_DEPLOY_VOLUME_BINDINGS: usize = 32;
pub const DEFAULT_DEPLOY_HEALTHCHECK_PATH: &str = "/healthz";
pub const DEFAULT_DEPLOY_HEALTHCHECK_TIMEOUT_SECS: u16 = 15;
pub const MIN_DEPLOY_HEALTHCHECK_TIMEOUT_SECS: u16 = 1;
pub const MAX_DEPLOY_HEALTHCHECK_TIMEOUT_SECS: u16 = 120;
pub const MIN_DEPLOY_MEMORY_MB: u32 = 64;
pub const MAX_DEPLOY_MEMORY_MB: u32 = 65_536;
pub const MIN_DEPLOY_CPU_MILLICORES: u32 = 100;
pub const MAX_DEPLOY_CPU_MILLICORES: u32 = 64_000;
pub const DEPLOY_IMAGE_PREFIX: &str = "k8sagents-app-";
pub const DEPLOY_DIR_MODE: u32 = 0o700;
pub const DEPLOY_SECRET_FILE_MODE: u32 = 0o600;
pub const MAX_GIT_DEPLOY_RESPONSE_FRAME_BYTES: usize = MAX_TUNNEL_FRAME_BYTES - 2048;

/// Proxy environment variable keys blocked in build args, runtime env, and Dockerfiles (case-insensitive).
pub const PROXY_ENV_DENYLIST: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "FTP_PROXY",
];

/// Returns `true` if `key` matches any blocked proxy environment variable (case-insensitive).
pub fn is_blocked_proxy_env_key(key: &str) -> bool {
    let trimmed = key.trim();
    PROXY_ENV_DENYLIST
        .iter()
        .any(|blocked| trimmed.eq_ignore_ascii_case(blocked))
}

const MAX_SLUG_LEN: usize = 48;
const MAX_BRANCH_LEN: usize = 128;
const MAX_REPO_PATH_LEN: usize = 512;
const MAX_ENV_KEY_LEN: usize = 256;
const MAX_ENV_VALUE_LEN: usize = 16_384;
const MAX_BUILD_ARG_VALUE_LEN: usize = 4096;
const MAX_REPO_URL_LEN: usize = 2048;
const MIN_DEPLOY_TIMEOUT_SECS: u32 = 30;
const MAX_DEPLOY_TIMEOUT_SECS: u32 = 540;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeployBuildKind {
    Dockerfile,
    Compose,
    K8sManifest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeployReleaseStatus {
    Queued,
    Building,
    Deploying,
    Succeeded,
    Failed,
    RolledBack,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeployAppStatus {
    #[default]
    Idle,
    Deploying,
    Running,
    Failed,
    RolledBack,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeployTriggerKind {
    Manual,
    Webhook,
    Rollback,
}

/// Candidate container readiness probe strategy for zero-downtime blue-green swaps.
/// Defaults to `Tcp` so legacy Dockerfile apps without `/healthz` remain backward-compatible.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthcheckKind {
    Http,
    #[default]
    Tcp,
    Container,
}

impl HealthcheckKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Tcp => "tcp",
            Self::Container => "container",
        }
    }
}

impl fmt::Display for HealthcheckKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for HealthcheckKind {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "http" => Ok(Self::Http),
            "tcp" => Ok(Self::Tcp),
            "container" => Ok(Self::Container),
            other => Err(bad_in(format!("invalid healthcheck kind '{other}'"))),
        }
    }
}

/// Active/candidate slot discriminator for Nginx-fronted blue-green deployments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeploySlot {
    Blue,
    Green,
}

impl DeploySlot {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Blue => "blue",
            Self::Green => "green",
        }
    }

    pub const fn opposite(self) -> Self {
        match self {
            Self::Blue => Self::Green,
            Self::Green => Self::Blue,
        }
    }
}

impl fmt::Display for DeploySlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for DeploySlot {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "blue" => Ok(Self::Blue),
            "green" => Ok(Self::Green),
            other => Err(bad_in(format!("invalid deploy slot '{other}'"))),
        }
    }
}

fn default_healthcheck_path() -> String {
    DEFAULT_DEPLOY_HEALTHCHECK_PATH.to_owned()
}

const fn default_healthcheck_timeout_secs() -> u16 {
    DEFAULT_DEPLOY_HEALTHCHECK_TIMEOUT_SECS
}

/// Validates a relative HTTP readiness probe path (`/` prefix, `<= 256` bytes, printable ASCII excl. `#` & `\`, no `..`).
pub fn validate_healthcheck_path(path: &str) -> Result<(), DomainError> {
    if path.is_empty()
        || path.len() > 256
        || !path.starts_with('/')
        || path.contains("..")
        || path.contains('\\')
        || !path
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'#' | b'\\'))
    {
        return Err(bad_in(format!("invalid healthcheck_path '{path}'")));
    }
    Ok(())
}

/// Volume or host bind-mount entry attached to a Dockerfile deploy container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeployVolumeBinding {
    pub source: String,
    pub target: String,
    #[serde(default)]
    pub read_only: bool,
}

impl DeployVolumeBinding {
    /// Returns `true` when `source` looks like a host filesystem path rather than a named Docker volume.
    pub fn is_bind_mount(&self) -> bool {
        self.source.starts_with('/')
            || self.source.starts_with('.')
            || self.source.starts_with('~')
            || self.source.contains('/')
            || self.source.contains('\\')
    }

    pub fn validate(&self) -> Result<(), DomainError> {
        validate_container_target_path(&self.target).map_err(bad_in)?;
        if self.is_bind_mount() {
            validate_safe_bind_source(&self.source).map_err(bad_in)?;
        } else if !is_valid_docker_name(&self.source) {
            return Err(bad_in(format!(
                "invalid named volume source '{}'",
                self.source
            )));
        }
        Ok(())
    }
}

fn bad_in(msg: impl Into<String>) -> DomainError {
    DomainError::InvalidInput(msg.into())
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

fn is_valid_env_key(key: &str) -> bool {
    let b = key.as_bytes();
    !b.is_empty()
        && b.len() <= MAX_ENV_KEY_LEN
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
}

/// Validates a deploy app slug (`1..=48` lowercase `[a-z0-9-]`, alphanumeric start/end).
pub fn validate_deploy_slug(slug: &str) -> Result<(), DomainError> {
    let b = slug.as_bytes();
    let edge = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    if b.is_empty()
        || b.len() > MAX_SLUG_LEN
        || !edge(b[0])
        || !edge(b[b.len() - 1])
        || !b.iter().all(|&c| edge(c) || c == b'-')
    {
        return Err(bad_in(format!("invalid deploy slug '{slug}'")));
    }
    Ok(())
}

/// Validates a Git branch name, blocking flag injection (`-`), traversal (`..`), and ref metacharacters.
pub fn validate_git_branch(branch: &str) -> Result<(), DomainError> {
    if branch.is_empty()
        || branch.len() > MAX_BRANCH_LEN
        || branch == "@"
        || branch.starts_with('-')
        || branch.starts_with('/')
        || branch.ends_with('/')
        || branch.starts_with('.')
        || branch.ends_with('.')
        || branch.ends_with(".lock")
        || branch.contains("..")
        || branch.contains("//")
        || branch.contains("/.")
        || branch.contains(".lock/")
        || branch.contains("@{")
        || branch.contains('\\')
        || branch.chars().any(|c| {
            c.is_control() || c.is_whitespace() || matches!(c, '~' | '^' | ':' | '?' | '*' | '[')
        })
    {
        return Err(bad_in(format!("invalid git branch '{branch}'")));
    }
    Ok(())
}

/// Validates a relative repository path, rejecting `..`, leading `/`, `\`, NUL, control chars, and drive letters.
pub fn validate_relative_repo_path(path: &str) -> Result<(), DomainError> {
    let b = path.as_bytes();
    if path.is_empty()
        || path.len() > MAX_REPO_PATH_LEN
        || path.contains('\0')
        || path.chars().any(char::is_control)
        || path.starts_with('-')
        || path.starts_with('/')
        || path.starts_with('~')
        || path.contains('\\')
        || path.contains("//")
        || (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
    {
        return Err(bad_in(format!("invalid relative repository path '{path}'")));
    }
    if path == "." {
        return Ok(());
    }
    if path.ends_with('/')
        || path
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(bad_in(format!(
            "repository path '{path}' contains forbidden traversal segment"
        )));
    }
    Ok(())
}

fn validate_relative_repo_file_path(path: &str) -> Result<(), DomainError> {
    validate_relative_repo_path(path)?;
    if path == "." {
        return Err(bad_in("repository file path must not be '.'"));
    }
    Ok(())
}

/// Validates a 40-character hexadecimal Git commit SHA.
pub fn validate_commit_sha(sha: &str) -> Result<(), DomainError> {
    if sha.len() != 40 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad_in("commit_sha must be 40 hexadecimal characters"));
    }
    Ok(())
}

/// Validates a local deploy image tag strictly prefixed with `k8sagents-app-<slug>:`.
pub fn validate_deploy_image_tag(slug: &str, image_tag: &str) -> Result<(), DomainError> {
    validate_deploy_slug(slug)?;
    let prefix = format!("{DEPLOY_IMAGE_PREFIX}{slug}:");
    let Some(tag) = image_tag.strip_prefix(&prefix) else {
        return Err(bad_in(format!("image_tag must start with '{prefix}'")));
    };
    let tb = tag.as_bytes();
    if tb.is_empty()
        || tb.len() > 128
        || tb[0] == b'.'
        || tb[0] == b'-'
        || tag.contains("..")
        || !tb
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(bad_in(format!("invalid image tag suffix '{tag}'")));
    }
    Ok(())
}

fn validate_repo_url_syntax(raw: &str) -> Result<(), DomainError> {
    let t = raw.trim();
    if t.is_empty()
        || t.len() > MAX_REPO_URL_LEN
        || t.starts_with('-')
        || t.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(bad_in("invalid repo_url"));
    }
    Ok(())
}

fn validate_git_auth_and_timeout(
    user: Option<&str>,
    token: Option<&SecretString>,
    timeout_secs: Option<u32>,
) -> Result<(), DomainError> {
    if let Some(u) = user
        && (u.trim().is_empty()
            || u.len() > 256
            || u.contains(':')
            || u.chars().any(char::is_control))
    {
        return Err(bad_in("invalid deploy_username"));
    }
    if let Some(tok) = token {
        let raw = tok.expose_secret();
        if raw.is_empty() || raw.len() > MAX_ENV_VALUE_LEN || raw.chars().any(char::is_control) {
            return Err(bad_in("invalid deploy_token"));
        }
    }
    if let Some(t) = timeout_secs
        && !(MIN_DEPLOY_TIMEOUT_SECS..=MAX_DEPLOY_TIMEOUT_SECS).contains(&t)
    {
        return Err(bad_in(format!(
            "timeout_secs must be within {MIN_DEPLOY_TIMEOUT_SECS}..={MAX_DEPLOY_TIMEOUT_SECS}"
        )));
    }
    Ok(())
}

fn validate_ports_and_env(
    env_vars: &[DeployRuntimeEnvSecret],
    target_port: Option<u16>,
    host_port: Option<u16>,
) -> Result<(), DomainError> {
    if env_vars.len() > MAX_DEPLOY_ENV_VARS {
        return Err(bad_in(format!(
            "env_vars exceeds max {MAX_DEPLOY_ENV_VARS}"
        )));
    }
    for e in env_vars {
        e.validate()?;
    }
    if target_port == Some(0) || host_port == Some(0) {
        return Err(bad_in("target_port and host_port must be 1..=65535"));
    }
    if host_port.is_some() && target_port.is_none() {
        return Err(bad_in("host_port requires target_port"));
    }
    Ok(())
}

fn check_response_frame_bound<T: Serialize>(value: &T) -> Result<(), DomainError> {
    let size = serde_json::to_vec(value)
        .map_err(|err| DomainError::InvalidFrame(err.to_string()))?
        .len();
    if size > MAX_GIT_DEPLOY_RESPONSE_FRAME_BYTES {
        return Err(DomainError::FrameTooLarge {
            size,
            max: MAX_GIT_DEPLOY_RESPONSE_FRAME_BYTES,
        });
    }
    Ok(())
}

/// Secret-safe runtime env variable whose value redacts to `"[REDACTED]"` on Debug/Serialize.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeployRuntimeEnvSecret {
    pub key: String,
    #[serde(serialize_with = "serialize_secret_redacted")]
    pub value: SecretString,
}

impl fmt::Debug for DeployRuntimeEnvSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeployRuntimeEnvSecret")
            .field("key", &self.key)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

impl DeployRuntimeEnvSecret {
    pub fn validate(&self) -> Result<(), DomainError> {
        if !is_valid_env_key(&self.key) {
            return Err(bad_in(format!("invalid deploy env key '{}'", self.key)));
        }
        if is_blocked_proxy_env_key(&self.key) {
            return Err(bad_in(format!(
                "deploy env '{}' is a blocked proxy environment variable",
                self.key
            )));
        }
        let val = self.value.expose_secret();
        if val.len() > MAX_ENV_VALUE_LEN || val.contains('\0') {
            return Err(bad_in(format!(
                "deploy env '{}' value exceeds {MAX_ENV_VALUE_LEN} bytes or contains NUL",
                self.key
            )));
        }
        Ok(())
    }
}

/// Request payload for `AgentCommand::GitDeployBuild`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitDeployBuildRequest {
    pub release_id: Uuid,
    pub slug: String,
    pub repo_url: String,
    pub branch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_commit_sha: Option<String>,
    pub build_kind: DeployBuildKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dockerfile_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_context_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compose_path: Option<String>,
    #[serde(default)]
    pub build_args: BTreeMap<String, String>,
    #[serde(default)]
    pub env_vars: Vec<DeployRuntimeEnvSecret>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_port: Option<u16>,
    #[serde(default)]
    pub allow_bind_mounts: bool,
    #[serde(default)]
    pub allow_privileged_ports: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deploy_username: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_secret_redacted_opt"
    )]
    pub deploy_token: Option<SecretString>,
    #[serde(default, serialize_with = "serialize_redacted_registries")]
    pub registries: Vec<EphemeralRegistryAuth>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u32>,
    #[serde(default)]
    pub healthcheck_kind: HealthcheckKind,
    #[serde(default = "default_healthcheck_path")]
    pub healthcheck_path: String,
    #[serde(default = "default_healthcheck_timeout_secs")]
    pub healthcheck_timeout_secs: u16,
    #[serde(default)]
    pub nginx_auto_proxy: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_slot: Option<DeploySlot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_upstream_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mb: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_millicores: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub docker_network: Option<String>,
    #[serde(default)]
    pub volume_bindings: Vec<DeployVolumeBinding>,
    #[serde(default)]
    pub allow_existing_volumes: bool,
}

fn is_sensitive_build_arg_key(key: &str) -> bool {
    let up = key.to_ascii_uppercase();
    const PATTERNS: &[&str] = &[
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "TOKEN",
        "PRIVATE_KEY",
        "API_KEY",
        "CREDENTIAL",
        "DATABASE_URL",
        "DSN",
        "AUTH",
    ];
    PATTERNS.iter().any(|p| up.contains(p))
}

fn is_sensitive_build_arg_value(val: &str) -> bool {
    let t = val.trim();
    const PREFIXES: &[&str] = &[
        "-----BEGIN",
        "ghp_",
        "glpat-",
        "sk-",
        "k8sa_",
        "AKIA",
        "Bearer ",
        "Basic ",
    ];
    PREFIXES.iter().any(|p| t.starts_with(p)) || crate::InStreamRedactor::redact_str(val) != val
}

impl GitDeployBuildRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_deploy_slug(&self.slug)?;
        validate_repo_url_syntax(&self.repo_url)?;
        validate_git_branch(&self.branch)?;
        if let Some(ref sha) = self.pinned_commit_sha {
            validate_commit_sha(sha)?;
        }
        if let Some(ref p) = self.dockerfile_path {
            validate_relative_repo_file_path(p)?;
        }
        if let Some(ref p) = self.build_context_dir {
            validate_relative_repo_path(p)?;
        }
        if let Some(ref p) = self.compose_path {
            validate_relative_repo_file_path(p)?;
        }
        if self.build_args.len() > MAX_DEPLOY_BUILD_ARGS {
            return Err(bad_in("invalid build_args count"));
        }
        for (k, v) in &self.build_args {
            if !is_valid_env_key(k) || v.len() > MAX_BUILD_ARG_VALUE_LEN || v.contains('\0') {
                return Err(bad_in("invalid build_args"));
            }
            if is_blocked_proxy_env_key(k) {
                return Err(bad_in(format!(
                    "build_arg '{k}' is a blocked proxy environment variable"
                )));
            }
            if is_sensitive_build_arg_key(k) || is_sensitive_build_arg_value(v) {
                return Err(bad_in(format!(
                    "build_arg '{k}' looks like a secret; pass secrets via runtime env_vars instead"
                )));
            }
            if self.env_vars.iter().any(|e| e.key.eq_ignore_ascii_case(k)) {
                return Err(bad_in(format!(
                    "build_arg '{k}' collides with runtime env_vars"
                )));
            }
        }
        validate_ports_and_env(&self.env_vars, self.target_port, self.host_port)?;
        if let Some(hp) = self.host_port
            && hp < 1024
            && !self.allow_privileged_ports
        {
            return Err(bad_in(format!(
                "host_port {hp} (< 1024) requires explicit allow_privileged_ports=true"
            )));
        }
        if self.registries.len() > 32 {
            return Err(bad_in("too many registry credentials (max 32)"));
        }
        for reg in &self.registries {
            validate_ephemeral_registry_auth(reg)?;
        }
        validate_git_auth_and_timeout(
            self.deploy_username.as_deref(),
            self.deploy_token.as_ref(),
            self.timeout_secs,
        )?;
        validate_healthcheck_path(&self.healthcheck_path)?;
        if !(MIN_DEPLOY_HEALTHCHECK_TIMEOUT_SECS..=MAX_DEPLOY_HEALTHCHECK_TIMEOUT_SECS)
            .contains(&self.healthcheck_timeout_secs)
        {
            return Err(bad_in(format!(
                "healthcheck_timeout_secs must be within {MIN_DEPLOY_HEALTHCHECK_TIMEOUT_SECS}..={MAX_DEPLOY_HEALTHCHECK_TIMEOUT_SECS}"
            )));
        }
        if let Some(ref domain) = self.public_domain {
            validate_nginx_server_name(domain)?;
        }
        if self.nginx_auto_proxy {
            if self.public_domain.is_none() {
                return Err(bad_in("nginx_auto_proxy=true requires public_domain"));
            }
            if self.build_kind == DeployBuildKind::Dockerfile && self.target_port.is_none() {
                return Err(bad_in(
                    "nginx_auto_proxy=true on dockerfile deploy requires target_port",
                ));
            }
        }
        if self.active_upstream_port == Some(0) {
            return Err(bad_in("active_upstream_port must be 1..=65535"));
        }
        if let Some(mem) = self.memory_mb
            && !(MIN_DEPLOY_MEMORY_MB..=MAX_DEPLOY_MEMORY_MB).contains(&mem)
        {
            return Err(bad_in(format!(
                "memory_mb must be within {MIN_DEPLOY_MEMORY_MB}..={MAX_DEPLOY_MEMORY_MB}"
            )));
        }
        if let Some(cpu) = self.cpu_millicores
            && !(MIN_DEPLOY_CPU_MILLICORES..=MAX_DEPLOY_CPU_MILLICORES).contains(&cpu)
        {
            return Err(bad_in(format!(
                "cpu_millicores must be within {MIN_DEPLOY_CPU_MILLICORES}..={MAX_DEPLOY_CPU_MILLICORES}"
            )));
        }
        if let Some(ref net) = self.docker_network {
            if net.is_empty()
                || net.len() > 128
                || net != net.trim()
                || net.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                return Err(bad_in(format!(
                    "docker_network '{net}' must not be empty or contain whitespace/control chars"
                )));
            }
            let lower = net.to_ascii_lowercase();
            if lower == "host"
                || lower.starts_with("host:")
                || lower.starts_with("container:")
                || lower.starts_with("ns:")
                || lower.starts_with("service:")
            {
                return Err(bad_in(format!("docker_network '{net}' is forbidden")));
            }
            if !matches!(lower.as_str(), "bridge" | "none") && !is_valid_docker_name(net) {
                return Err(bad_in(format!("invalid docker_network '{net}'")));
            }
        }
        if self.volume_bindings.len() > MAX_DEPLOY_VOLUME_BINDINGS {
            return Err(bad_in(format!(
                "volume_bindings exceeds maximum {MAX_DEPLOY_VOLUME_BINDINGS}"
            )));
        }
        for binding in &self.volume_bindings {
            binding.validate()?;
            if binding.is_bind_mount() && !self.allow_bind_mounts {
                return Err(bad_in(
                    "volume_bindings bind mount requires explicit allow_bind_mounts=true",
                ));
            }
        }
        Ok(())
    }
}

/// Request payload for `AgentCommand::GitDeployRollback` (local image swap without git clone).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitDeployRollbackRequest {
    pub release_id: Uuid,
    pub slug: String,
    pub image_tag: String,
    #[serde(default)]
    pub env_vars: Vec<DeployRuntimeEnvSecret>,
    #[serde(default)]
    pub replace_env: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_port: Option<u16>,
    #[serde(default)]
    pub allow_privileged_ports: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub nginx_auto_proxy: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_slot: Option<DeploySlot>,
}

impl GitDeployRollbackRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_deploy_image_tag(&self.slug, &self.image_tag)?;
        validate_ports_and_env(&self.env_vars, self.target_port, self.host_port)?;
        if let Some(hp) = self.host_port
            && hp < 1024
            && !self.allow_privileged_ports
        {
            return Err(bad_in(format!(
                "host_port {hp} (< 1024) requires explicit allow_privileged_ports=true"
            )));
        }
        if let Some(ref domain) = self.public_domain {
            validate_nginx_server_name(domain)?;
        }
        if self.nginx_auto_proxy {
            if self.public_domain.is_none() {
                return Err(bad_in(
                    "rollback nginx_auto_proxy=true requires public_domain",
                ));
            }
            if self.target_port.is_none() {
                return Err(bad_in(
                    "rollback nginx_auto_proxy=true requires target_port",
                ));
            }
        }
        Ok(())
    }
}

/// Request payload for `AgentCommand::GitFetchManifest` (ephemeral clone returning K8s YAML).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitFetchManifestRequest {
    pub slug: String,
    pub repo_url: String,
    pub branch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_commit_sha: Option<String>,
    pub manifest_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deploy_username: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_secret_redacted_opt"
    )]
    pub deploy_token: Option<SecretString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u32>,
}

impl GitFetchManifestRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_deploy_slug(&self.slug)?;
        validate_repo_url_syntax(&self.repo_url)?;
        validate_git_branch(&self.branch)?;
        if let Some(ref sha) = self.pinned_commit_sha {
            validate_commit_sha(sha)?;
        }
        validate_relative_repo_file_path(&self.manifest_path)?;
        validate_git_auth_and_timeout(
            self.deploy_username.as_deref(),
            self.deploy_token.as_ref(),
            self.timeout_secs,
        )
    }
}

/// Outcome returned by `AgentCommand::GitDeployBuild` and `AgentCommand::GitDeployRollback`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitDeployOutcome {
    pub release_id: Uuid,
    pub slug: String,
    pub status: DeployReleaseStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_id: Option<String>,
    #[serde(default)]
    pub build_log: String,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_slot: Option<DeploySlot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_upstream_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nginx_vhost_filename: Option<String>,
}

impl GitDeployOutcome {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_deploy_slug(&self.slug)?;
        if let Some(ref sha) = self.commit_sha {
            validate_commit_sha(sha)?;
        }
        if let Some(ref tag) = self.image_tag {
            validate_deploy_image_tag(&self.slug, tag)?;
        }
        if let Some(ref cid) = self.container_id
            && (cid.is_empty() || cid.len() > 128 || cid.contains('\0'))
        {
            return Err(bad_in("invalid container_id"));
        }
        if self.build_log.len() > MAX_DEPLOY_BUILD_LOG_BYTES || self.build_log.contains('\0') {
            return Err(bad_in("build_log exceeds cap or contains NUL"));
        }
        if let Some(ref msg) = self.error_message
            && (msg.len() > 4096 || msg.contains('\0'))
        {
            return Err(bad_in("invalid error_message"));
        }
        if self.active_upstream_port == Some(0) {
            return Err(bad_in("active_upstream_port must be 1..=65535"));
        }
        if let Some(ref vhost) = self.nginx_vhost_filename {
            validate_nginx_vhost_name(vhost)?;
        }
        check_response_frame_bound(self)
    }
}

/// Request payload for `AgentCommand::GitDeployTeardown` removing app containers/stack and managed Nginx vhost.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitDeployTeardownRequest {
    pub app_slug: String,
    pub build_kind: DeployBuildKind,
    #[serde(default)]
    pub remove_nginx_vhost: bool,
}

impl GitDeployTeardownRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_deploy_slug(&self.app_slug)
    }
}

/// Result returned by `AgentCommand::GitDeployTeardown`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitDeployTeardownResult {
    pub removed_containers: u32,
    pub removed_nginx_vhost: bool,
    #[serde(default)]
    pub warnings: Vec<String>,
}

impl GitDeployTeardownResult {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.warnings.len() > 64
            || self
                .warnings
                .iter()
                .any(|w| w.len() > 2048 || w.contains('\0'))
        {
            return Err(bad_in("invalid warnings in GitDeployTeardownResult"));
        }
        check_response_frame_bound(self)
    }
}

/// Result returned by `AgentCommand::GitFetchManifest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitManifestFetchedResult {
    pub slug: String,
    pub commit_sha: String,
    pub manifest_path: String,
    pub manifest_yaml: String,
    pub manifest_sha256: String,
    pub duration_ms: u64,
}

impl GitManifestFetchedResult {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_deploy_slug(&self.slug)?;
        validate_commit_sha(&self.commit_sha)?;
        validate_relative_repo_file_path(&self.manifest_path)?;
        if self.manifest_yaml.len() > MAX_DEPLOY_MANIFEST_BYTES || self.manifest_yaml.contains('\0')
        {
            return Err(bad_in("manifest_yaml exceeds cap or contains NUL"));
        }
        if self.manifest_sha256.len() != 64
            || !self.manifest_sha256.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(bad_in("invalid manifest_sha256"));
        }
        check_response_frame_bound(self)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn validators_enforce_slug_branch_and_repo_path_bounds() {
        assert!(validate_deploy_slug("web-api-01").is_ok());
        for bad in ["", "-app", "app-", "BadCase", "a_b", &"a".repeat(49)] {
            assert!(validate_deploy_slug(bad).is_err(), "slug {bad}");
        }
        assert!(validate_git_branch("release/v1.2").is_ok());
        for bad in [
            "",
            "@",
            "-main",
            "a..b",
            "a//b",
            "a/.hidden",
            "a.lock/b",
            "bad.lock",
            "a@{1}",
            "a b",
        ] {
            assert!(validate_git_branch(bad).is_err(), "branch {bad}");
        }
        assert!(validate_relative_repo_path(".").is_ok());
        assert!(validate_relative_repo_path("deploy/Dockerfile").is_ok());
        for bad in [
            "",
            "-Dockerfile",
            "/etc/passwd",
            "../x",
            "a/../b",
            "a\\b",
            "C:foo",
            "a\0b",
        ] {
            assert!(validate_relative_repo_path(bad).is_err(), "path {bad}");
        }
        assert!(validate_deploy_image_tag("api", "k8sagents-app-api:abc123").is_ok());
        assert!(validate_deploy_image_tag("api", "other:abc").is_err());

        // Secret-looking build_args & env_vars collision rejection
        let mk_req = |build_args: BTreeMap<String, String>,
                      env_vars: Vec<DeployRuntimeEnvSecret>| {
            GitDeployBuildRequest {
                release_id: Uuid::new_v4(),
                slug: "web".to_owned(),
                repo_url: "https://example.com/org/repo.git".to_owned(),
                branch: "main".to_owned(),
                pinned_commit_sha: None,
                build_kind: DeployBuildKind::Dockerfile,
                dockerfile_path: Some("Dockerfile".to_owned()),
                build_context_dir: Some(".".to_owned()),
                compose_path: None,
                build_args,
                env_vars,
                target_port: None,
                host_port: None,
                allow_bind_mounts: false,
                allow_privileged_ports: false,
                deploy_username: None,
                deploy_token: None,
                registries: Vec::new(),
                timeout_secs: None,
                healthcheck_kind: HealthcheckKind::Http,
                healthcheck_path: DEFAULT_DEPLOY_HEALTHCHECK_PATH.to_owned(),
                healthcheck_timeout_secs: DEFAULT_DEPLOY_HEALTHCHECK_TIMEOUT_SECS,
                nginx_auto_proxy: false,
                public_domain: None,
                active_slot: None,
                active_upstream_port: None,
                memory_mb: None,
                cpu_millicores: None,
                docker_network: None,
                volume_bindings: Vec::new(),
                allow_existing_volumes: false,
            }
        };
        assert!(
            mk_req(
                BTreeMap::from([("API_TOKEN".to_owned(), "abc".to_owned())]),
                Vec::new()
            )
            .validate()
            .is_err()
        );
        let fake_bearer = format!("{}{}", concat!("Bea", "rer "), "synthetic_val_99");
        let fake_dsn = format!(
            "{}://{}:{}@db.internal:5432/app",
            "postgres",
            "appuser",
            concat!("synth_dsn_", "pw_4455")
        );
        let fake_lower_bearer = format!("{}{}", concat!("bea", "rer "), "synthetic_tok_77");
        for bad_val in [fake_bearer, fake_dsn, fake_lower_bearer] {
            assert!(
                mk_req(
                    BTreeMap::from([("BUILD_MODE".to_owned(), bad_val)]),
                    Vec::new()
                )
                .validate()
                .is_err()
            );
        }
        assert!(
            mk_req(
                BTreeMap::from([("APP_ENV".to_owned(), "prod".to_owned())]),
                vec![DeployRuntimeEnvSecret {
                    key: "APP_ENV".to_owned(),
                    value: SecretString::from("prod".to_owned()),
                }]
            )
            .validate()
            .is_err()
        );
    }
}
