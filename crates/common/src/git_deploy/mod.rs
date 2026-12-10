//! Stage 5 M5 Coolify-style Git-to-Deploy CI/CD shared wire contracts, enums, and validators.

#![forbid(unsafe_code)]

mod wire;

use core::fmt;
use std::collections::BTreeMap;

use secrecy::{ExposeSecret, SecretString};
use serde::ser::{SerializeSeq, SerializeStruct};
use serde::{Deserialize, Serialize, Serializer};
use uuid::Uuid;

use crate::docker_stacks::{EphemeralRegistryAuth, validate_ephemeral_registry_auth};
use crate::error::DomainError;
use crate::tunnel::MAX_TUNNEL_FRAME_BYTES;

pub(crate) use wire::{
    serialize_wire_git_deploy_build, serialize_wire_git_deploy_rollback,
    serialize_wire_git_fetch_manifest,
};

pub const MAX_DEPLOY_BUILD_LOG_BYTES: usize = 262_144;
pub const MAX_DEPLOY_ENV_VARS: usize = 128;
pub const MAX_DEPLOY_BUILD_ARGS: usize = 64;
pub const MAX_DEPLOY_MANIFEST_BYTES: usize = 262_144;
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
        )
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
