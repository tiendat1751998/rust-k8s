//! Closed `AgentCommand` / `AgentResponse` RPC enums, validated wrappers, and telemetry DTOs.

use core::fmt;

use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{DomainError, ErrorCode, MAX_PAGE_LIMIT};
use crate::ids::{BackupRunId, NodeId, PolicyId};

fn bad_in(msg: &'static str) -> DomainError {
    DomainError::InvalidInput(msg.to_owned())
}

/// Strictly validated `systemd` unit name (`[A-Za-z0-9@._-]{1,128}`, no `..` or leading `-`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct ValidatedUnitName(String);

impl ValidatedUnitName {
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        let ok = (1..=128).contains(&raw.len())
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
            Self::RestartContainer { container_id: id } if blank(id) => "container_id empty",
            Self::ScaleSwarmService {
                service_id: id,
                replicas: r,
            } if blank(id) || *r > 500 => "invalid swarm scale params",
            Self::DrainNode { target_node: n } if blank(n) => "target_node empty",
            Self::ExecContainer {
                container_id: id,
                cmd,
                cols: c,
                rows: r,
            } if blank(id) || cmd.first().is_none_or(|arg| blank(arg)) || !valid_pty(*c, *r) => {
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
                ..
            } if blank(t)
                || blank(u)
                || blank(k.expose_secret())
                || p.as_ref().is_some_and(|s| {
                    let v = s.expose_secret().trim();
                    v.is_empty() || (!v.starts_with("https://") && !v.starts_with("http://"))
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostInspectInfo {
    pub hostname: String,
    pub os_name: String,
    pub os_arch: String,
    pub kernel_version: String,
    pub uptime_secs: u64,
    pub agent_version: String,
    pub docker_available: bool,
    pub swarm_active: bool,
    pub host_shell_enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupManifestInfo {
    pub run_id: BackupRunId,
    pub artifact_uri: String,
    pub sha256_manifest: String,
    pub bytes_uncompressed: u64,
    pub bytes_compressed: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostDiskInfo {
    pub mount_point: String,
    pub fs_type: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostProcessInfo {
    pub pid: u32,
    pub name: String,
    pub state: String,
    pub rss_bytes: u64,
    pub cpu_pct: Option<f32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogBatchItem {
    pub ts: DateTime<Utc>,
    pub node: String,
    pub source: String,
    pub level: LogLevel,
    pub line: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogHistogramBucket {
    pub bucket_at: DateTime<Utc>,
    pub error_count: u64,
    pub warn_count: u64,
    pub info_count: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NodeMetricsSample {
    pub node_id: NodeId,
    pub recorded_at: DateTime<Utc>,
    pub cpu_pct: f32,
    pub mem_used_bytes: i64,
    pub mem_total_bytes: i64,
    pub disk_used_bytes: i64,
    pub disk_total_bytes: i64,
    pub net_rx_bytes_sec: i64,
    pub net_tx_bytes_sec: i64,
    pub load_1m: f32,
    pub dropped_logs_total: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricsBatch {
    pub samples: Vec<NodeMetricsSample>,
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
