//! Closed `AgentCommand` / `AgentResponse` RPC enums, validated wrappers, and telemetry DTOs.

use core::fmt;

use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::dto::{
    BackupManifestInfo, DockerContainerInspect, DockerContainerSummary, HostDiskInfo,
    HostInspectInfo, HostProcessInfo, LogBatchItem, LogHistogramBucket, SwarmNodeSummary,
    SwarmServiceInspect, SwarmServiceSummary,
};
use crate::error::{DomainError, ErrorCode, MAX_PAGE_LIMIT};
use crate::ids::{BackupRunId, PolicyId};

fn bad_in(msg: &'static str) -> DomainError {
    DomainError::InvalidInput(msg.to_owned())
}

/// Strictly validated `systemd` unit name (`[A-Za-z0-9@._-]{1,128}`, no `.`/`..` or leading `-`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct ValidatedUnitName(String);

impl ValidatedUnitName {
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        let ok = (1..=128).contains(&raw.len())
            && raw != "."
            && !raw.starts_with('-')
            && !raw.contains("..")
            && raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'@' | b'.' | b'_' | b'-'));
        ok.then(|| Self(raw.to_owned()))
            .ok_or_else(|| bad_in("invalid systemd unit name"))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ValidatedUnitName {
    type Error = DomainError;
    fn try_from(v: String) -> Result<Self, Self::Error> {
        Self::parse(&v)
    }
}
impl fmt::Display for ValidatedUnitName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Agent-local secret reference strictly matching `^env:[A-Z0-9_]+$`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct SecretRefName(String);

impl SecretRefName {
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        let var = raw
            .strip_prefix("env:")
            .ok_or_else(|| bad_in("secret_ref must start with 'env:'"))?;
        let ok = (1..=128).contains(&var.len())
            && var
                .bytes()
                .all(|b| matches!(b, b'A'..=b'Z' | b'0'..=b'9' | b'_'));
        ok.then(|| Self(raw.to_owned()))
            .ok_or_else(|| bad_in("secret_ref must match ^env:[A-Z0-9_]+$"))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
    pub fn env_var_name(&self) -> &str {
        self.0.strip_prefix("env:").unwrap_or(&self.0)
    }
}

impl TryFrom<String> for SecretRefName {
    type Error = DomainError;
    fn try_from(v: String) -> Result<Self, Self::Error> {
        Self::parse(&v)
    }
}
impl fmt::Display for SecretRefName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SystemdAction {
    Start,
    Stop,
    Restart,
    Status,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupDriver {
    Postgres,
    VolumeDir,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupDestKind {
    S3Worm,
    LocalNfs,
}

fn serialize_redacted<S: serde::Serializer>(_: &SecretString, ser: S) -> Result<S::Ok, S::Error> {
    ser.serialize_str("[REDACTED]")
}

fn serialize_redacted_opt<S: serde::Serializer>(
    val: &Option<SecretString>,
    ser: S,
) -> Result<S::Ok, S::Error> {
    match val {
        Some(_) => ser.serialize_str("[REDACTED]"),
        None => ser.serialize_none(),
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AgentCommand {
    InspectHost {},
    ReadJournal {
        unit: ValidatedUnitName,
        lines: u16,
    },
    StreamLogs {
        source: Option<String>,
        filter: Option<String>,
        tail_lines: u16,
    },
    QueryLogs {
        source: Option<String>,
        query: Option<String>,
        limit: u16,
    },
    QueryLogHistogram {
        source: Option<String>,
        query: Option<String>,
        window_secs: u32,
        bucket_secs: u32,
    },
    RestartContainer {
        container_id: String,
    },
    ScaleSwarmService {
        service_id: String,
        replicas: u16,
    },
    DrainNode {
        target_node: String,
    },
    ExecContainer {
        container_id: String,
        cmd: Vec<String>,
        cols: u16,
        rows: u16,
    },
    RunBackup {
        run_id: BackupRunId,
        policy_id: PolicyId,
        driver: BackupDriver,
        target_path_or_db: String,
        secret_ref: SecretRefName,
        x25519_public_key: String,
        dest_kind: BackupDestKind,
        dest_uri: String,
    },
    RunRestore {
        run_id: BackupRunId,
        source_run_id: BackupRunId,
        driver: BackupDriver,
        target_path_or_db: String,
        secret_ref: SecretRefName,
        dest_kind: BackupDestKind,
        artifact_uri: String,
        dry_run: bool,
        #[serde(serialize_with = "serialize_redacted")]
        x25519_private_key: SecretString,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            serialize_with = "serialize_redacted_opt"
        )]
        presigned_get_url: Option<SecretString>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_sha256_manifest: Option<String>,
    },
    OpenHostPty {
        cols: u16,
        rows: u16,
    },
    SystemdOp {
        unit: ValidatedUnitName,
        action: SystemdAction,
    },
    ListHostDisks {},
    ListHostProcesses {
        limit: u16,
    },
    ListContainers {
        all: bool,
    },
    InspectContainer {
        container_id: String,
    },
    ListSwarmServices {},
    InspectSwarmService {
        service_id: String,
    },
    ListSwarmNodes {},
}

#[derive(Deserialize)]
#[serde(
    remote = "AgentCommand",
    tag = "kind",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum AgentCommandDef {
    InspectHost {},
    ReadJournal {
        unit: ValidatedUnitName,
        lines: u16,
    },
    StreamLogs {
        source: Option<String>,
        filter: Option<String>,
        tail_lines: u16,
    },
    QueryLogs {
        source: Option<String>,
        query: Option<String>,
        limit: u16,
    },
    QueryLogHistogram {
        source: Option<String>,
        query: Option<String>,
        window_secs: u32,
        bucket_secs: u32,
    },
    RestartContainer {
        container_id: String,
    },
    ScaleSwarmService {
        service_id: String,
        replicas: u16,
    },
    DrainNode {
        target_node: String,
    },
    ExecContainer {
        container_id: String,
        cmd: Vec<String>,
        cols: u16,
        rows: u16,
    },
    RunBackup {
        run_id: BackupRunId,
        policy_id: PolicyId,
        driver: BackupDriver,
        target_path_or_db: String,
        secret_ref: SecretRefName,
        x25519_public_key: String,
        dest_kind: BackupDestKind,
        dest_uri: String,
    },
    RunRestore {
        run_id: BackupRunId,
        source_run_id: BackupRunId,
        driver: BackupDriver,
        target_path_or_db: String,
        secret_ref: SecretRefName,
        dest_kind: BackupDestKind,
        artifact_uri: String,
        dry_run: bool,
        x25519_private_key: SecretString,
        #[serde(default)]
        presigned_get_url: Option<SecretString>,
        #[serde(default)]
        expected_sha256_manifest: Option<String>,
    },
    OpenHostPty {
        cols: u16,
        rows: u16,
    },
    SystemdOp {
        unit: ValidatedUnitName,
        action: SystemdAction,
    },
    ListHostDisks {},
    ListHostProcesses {
        limit: u16,
    },
    ListContainers {
        all: bool,
    },
    InspectContainer {
        container_id: String,
    },
    ListSwarmServices {},
    InspectSwarmService {
        service_id: String,
    },
    ListSwarmNodes {},
}

impl<'de> Deserialize<'de> for AgentCommand {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let cmd = AgentCommandDef::deserialize(deserializer)?;
        cmd.validate().map_err(serde::de::Error::custom)?;
        Ok(cmd)
    }
}

fn blank(s: &str) -> bool {
    s.trim().is_empty()
}
fn valid_pty(cols: u16, rows: u16) -> bool {
    (1..=500).contains(&cols) && (1..=500).contains(&rows)
}
pub(crate) fn valid_docker_ident(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s != "."
        && !s.starts_with('-')
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b':'))
}
fn valid_exec_cmd(cmd: &[String]) -> bool {
    let Some(first) = cmd.first() else {
        return false;
    };
    if cmd.len() > 64 || blank(first) {
        return false;
    }
    let total_bytes: usize = cmd.iter().map(String::len).sum();
    total_bytes <= 4096 && cmd.iter().all(|arg| !arg.contains('\0'))
}

impl AgentCommand {
    pub fn validate(&self) -> Result<(), DomainError> {
        let max_lim = MAX_PAGE_LIMIT;
        let msg = match self {
            Self::ReadJournal { lines: n, .. } if !(1..=200).contains(n) => "lines 1..=200",
            Self::StreamLogs { tail_lines: n, .. } if *n > 1000 => "tail_lines <= 1000",
            Self::QueryLogs { limit: n, .. } if !(1..=max_lim).contains(n) => "limit 1..=100",
            Self::QueryLogHistogram {
                window_secs: w,
                bucket_secs: b,
                ..
            } if *w == 0 || *b == 0 || w.div_ceil(*b) > 240 => "bad histogram window",
            Self::RestartContainer { container_id: id }
            | Self::InspectContainer { container_id: id }
                if !valid_docker_ident(id) =>
            {
                "invalid container_id"
            }
            Self::ScaleSwarmService {
                service_id: id,
                replicas: r,
            } if !valid_docker_ident(id) || *r > 500 => "invalid swarm scale params",
            Self::InspectSwarmService { service_id: id } if !valid_docker_ident(id) => {
                "invalid service_id"
            }
            Self::DrainNode { target_node: n } if !valid_docker_ident(n) => "invalid target_node",
            Self::ExecContainer {
                container_id: id,
                cmd,
                cols: c,
                rows: r,
            } if !valid_docker_ident(id) || !valid_exec_cmd(cmd) || !valid_pty(*c, *r) => {
                "bad exec params"
            }
            Self::RunBackup {
                target_path_or_db: t,
                x25519_public_key: k,
                dest_uri: u,
                ..
            } if blank(t) || blank(k) || blank(u) => "backup fields empty",
            Self::RunRestore {
                target_path_or_db: t,
                artifact_uri: u,
                x25519_private_key: k,
                presigned_get_url: p,
                expected_sha256_manifest: sha,
                ..
            } if blank(t)
                || blank(u)
                || blank(k.expose_secret())
                || p.as_ref().is_some_and(|s| {
                    let v = s.expose_secret().trim();
                    v.is_empty() || (!v.starts_with("https://") && !v.starts_with("http://"))
                })
                || sha.as_ref().is_some_and(|h| {
                    h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit())
                }) =>
            {
                "restore fields empty or invalid"
            }
            Self::OpenHostPty { cols: c, rows: r } if !valid_pty(*c, *r) => "invalid pty dims",
            Self::ListHostProcesses { limit: n } if !(1..=200).contains(n) => "limit 1..=200",
            _ => return Ok(()),
        };
        Err(bad_in(msg))
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AgentResponse {
    CommandOk {
        message: Option<String>,
        detail: Option<serde_json::Value>,
    },
    HostInspect(HostInspectInfo),
    BackupManifest(BackupManifestInfo),
    StreamOpened {
        stream_id: u64,
    },
    LogQueryResult {
        items: Vec<LogBatchItem>,
        has_more: bool,
    },
    LogHistogramResult {
        buckets: Vec<LogHistogramBucket>,
    },
    DisksList {
        disks: Vec<HostDiskInfo>,
    },
    ProcessesList {
        processes: Vec<HostProcessInfo>,
    },
    ContainersList {
        docker_available: bool,
        swarm_active: bool,
        containers: Vec<DockerContainerSummary>,
    },
    ContainerInspect(DockerContainerInspect),
    SwarmServicesList {
        docker_available: bool,
        swarm_active: bool,
        services: Vec<SwarmServiceSummary>,
    },
    SwarmServiceInspect(SwarmServiceInspect),
    SwarmNodesList {
        docker_available: bool,
        swarm_active: bool,
        nodes: Vec<SwarmNodeSummary>,
    },
    Error {
        code: ErrorCode,
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpcRequest {
    pub id: Uuid,
    pub cmd: AgentCommand,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpcResponse {
    pub id: Uuid,
    pub resp: AgentResponse,
}
