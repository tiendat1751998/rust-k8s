//! Bounded multiplexed tunnel framing, closed `AgentCommand`/`AgentResponse` RPC codecs, and telemetry DTOs.

use core::fmt;
use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub use crate::backup_contracts::{BackupDriver, BackupJobPhase, RetentionPolicySpec};
use crate::backup_contracts::{
    BackupDriverOptions, BackupProgressFrame, validate_backup_exec_params,
};
use crate::devsecops::{
    AgentTokenRotatedAck, CaptureHostBaselineRequest, HostBaselineSnapshot, RotateAgentTokenRequest,
};
use crate::docker_stacks::{
    DockerImageDto, DockerNetworkDto, DockerPruneReport, DockerStackInspectReport, DockerStackSpec,
    DockerVolumeDto, EphemeralRegistryAuth, MAX_CONTAINER_LOG_TAIL_LINES,
    MAX_CONTAINER_STOP_TIMEOUT_SECS, default_container_log_tail, default_stop_timeout_secs,
    is_reserved_network_name, is_valid_docker_name, validate_container_logs_response,
    validate_ephemeral_registry_auth, validate_network_driver, validate_volume_driver,
};
use crate::error::{DomainError, ErrorCode, MAX_PAGE_LIMIT};
use crate::host_telemetry::{HostDeepTelemetrySnapshot, InspectHostDeepTelemetryRequest};
use crate::ids::{BackupRunId, NodeId, PolicyId};
use crate::k8s_discovery::{InspectK8sClusterDiscoveryRequest, K8sClusterDiscoverySnapshot};
use crate::k8s_relay::{K8sApiProxyRequest, K8sApiProxyResponse};
use crate::k8s_rescue::{
    InspectK8sNodeHealthRequest, K8sNodeHealthSnapshot, K8sNodeRemediationResult,
    RemediateK8sNodeRequest,
};
use crate::log_archive::{LogArchiveManifestFrame, LogSourceInfoDto};
use crate::pg_ha::{
    InspectPgReplicationRequest, PgReplicationSnapshot, PromotePgStandbyRequest,
    PromotePgStandbyResult,
};
use crate::systemd_units::{ListSystemdUnitsRequest, SystemdUnitsSnapshot};

pub const TUNNEL_PROTOCOL_VERSION: u8 = 1;
pub const MAX_TUNNEL_FRAME_BYTES: usize = 1_048_576;
/// Maximum base64 character length allowed per terminal `Stdin` chunk (`64 KiB` raw payload).
pub const MAX_TERMINAL_STDIN_B64_LEN: usize = 87_384;
const FRAME_HEADER_LEN: usize = 14;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum FrameKind {
    Heartbeat = 1,
    MetricsBatch = 2,
    LogBatch = 3,
    RpcRequest = 4,
    RpcResponse = 5,
    StreamData = 6,
    StreamClose = 7,
    BackupProgress = 8,
    LogArchiveManifest = 9,
}

impl FrameKind {
    fn from_u8(byte: u8) -> Result<Self, DomainError> {
        Ok(match byte {
            1 => Self::Heartbeat,
            2 => Self::MetricsBatch,
            3 => Self::LogBatch,
            4 => Self::RpcRequest,
            5 => Self::RpcResponse,
            6 => Self::StreamData,
            7 => Self::StreamClose,
            8 => Self::BackupProgress,
            9 => Self::LogArchiveManifest,
            _ => return Err(bad_frame(&format!("unknown frame kind: {byte}"))),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelFrame {
    pub version: u8,
    pub stream_id: u64,
    pub kind: FrameKind,
    pub payload: Vec<u8>,
}

/// Handshake and periodic keep-alive metadata carried inside `FrameKind::Heartbeat`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelHeartbeat {
    pub agent_version: String,
    pub os_arch: String,
    pub host_shell_enabled: bool,
    pub dropped_logs_total: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sent_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub docker_available: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swarm_active: Option<bool>,
}

/// Scrubbed live log chunk carried inside `FrameKind::StreamData` for `AgentCommand::StreamLogs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogStreamChunk {
    pub items: Vec<LogBatchItem>,
    #[serde(default)]
    pub dropped: u64,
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
    #[serde(default)]
    pub run_metadata: serde_json::Value,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerContainerSummary {
    pub id: String,
    pub names: Vec<String>,
    pub image: String,
    pub state: String,
    pub status: String,
    pub created_at: Option<DateTime<Utc>>,
    pub ports: Vec<String>,
    pub labels: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerContainerInspect {
    pub id: String,
    pub name: String,
    pub image: String,
    pub state: String,
    pub restart_count: u32,
    pub created_at: Option<DateTime<Utc>>,
    pub cmd: Vec<String>,
    pub env: Vec<String>,
    pub mounts: Vec<String>,
    pub networks: Vec<String>,
    pub labels: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwarmServiceSummary {
    pub id: String,
    pub name: String,
    pub image: String,
    pub mode: String,
    pub replicas_desired: Option<u64>,
    pub replicas_running: Option<u64>,
    pub version_index: Option<u64>,
    pub labels: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwarmServiceInspect {
    pub id: String,
    pub name: String,
    pub image: String,
    pub mode: String,
    pub replicas_desired: Option<u64>,
    pub version_index: Option<u64>,
    pub env: Vec<String>,
    pub ports: Vec<String>,
    pub labels: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwarmNodeSummary {
    pub id: String,
    pub hostname: String,
    pub role: String,
    pub availability: String,
    pub state: String,
    pub addr: Option<String>,
    pub engine_version: Option<String>,
    pub is_leader: bool,
}

/// Interactive terminal/exec stream envelope shared across TunnelFrame::StreamData and WS clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum TerminalStreamFrame {
    Stdin { data_b64: String },
    Resize { cols: u16, rows: u16 },
    Stdout { data_b64: String },
    Stderr { data_b64: String },
    Exit { code: i32 },
}

impl TerminalStreamFrame {
    pub fn clamped_dims(cols: u16, rows: u16) -> (u16, u16) {
        (cols.clamp(1, 500), rows.clamp(1, 500))
    }
}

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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        since: Option<DateTime<Utc>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        until: Option<DateTime<Utc>>,
        #[serde(default)]
        include_rotated: bool,
    },
    QueryLogHistogram {
        source: Option<String>,
        query: Option<String>,
        window_secs: u32,
        bucket_secs: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        since: Option<DateTime<Utc>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        until: Option<DateTime<Utc>>,
        #[serde(default)]
        include_rotated: bool,
    },
    ListLogSources,
    ShipLogArchives {
        s3_uri: String,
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bwlimit_kbps: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_secs: Option<u32>,
        #[serde(default)]
        driver_options: BackupDriverOptions,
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bwlimit_kbps: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_secs: Option<u32>,
        #[serde(default)]
        driver_options: BackupDriverOptions,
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
    DeployDockerStack {
        stack_name: String,
        spec_sha256: String,
        spec: DockerStackSpec,
        #[serde(default)]
        registries: Vec<EphemeralRegistryAuth>,
    },
    InspectDockerStack {
        stack_name: String,
    },
    RemoveDockerStack {
        stack_name: String,
        #[serde(default)]
        remove_volumes: bool,
    },
    ListDockerVolumes,
    CreateDockerVolume {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        driver: Option<String>,
        #[serde(default)]
        labels: BTreeMap<String, String>,
    },
    RemoveDockerVolume {
        name: String,
        #[serde(default)]
        force: bool,
    },
    PruneDockerVolumes,
    ListDockerNetworks,
    CreateDockerNetwork {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        driver: Option<String>,
        #[serde(default)]
        internal: bool,
        #[serde(default)]
        attachable: bool,
        #[serde(default)]
        labels: BTreeMap<String, String>,
    },
    RemoveDockerNetwork {
        id_or_name: String,
    },
    PruneDockerNetworks,
    ListDockerImages,
    PullDockerImage {
        image: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        registry: Option<EphemeralRegistryAuth>,
    },
    RemoveDockerImage {
        image_id: String,
        #[serde(default)]
        force: bool,
    },
    PruneDockerImages {
        #[serde(default)]
        dangling_only: bool,
    },
    /// Proxies an authenticated Kubernetes API request over the agent's outbound tunnel (`M3`).
    K8sApiProxy(K8sApiProxyRequest),
    /// Captures a bounded host sysctl, systemd unit, kernel, and Docker configuration snapshot (`M5`).
    CaptureHostBaseline(CaptureHostBaselineRequest),
    /// Rotates the edge agent's active bearer token atomically during a grace window (`M5`).
    RotateAgentToken(RotateAgentTokenRequest),
    /// Inspects PostgreSQL streaming replication status and WAL lag via agent-local `env:` DSN (`M6`).
    InspectPgReplication(InspectPgReplicationRequest),
    /// Promotes a PostgreSQL streaming standby cleanly via bounded `pg_promote()` (`M6`).
    PromotePgStandby(PromotePgStandbyRequest),
    /// Inspects Kubernetes node services, ports, swap, disk pressure, static pods, PKI, and journals (`M7`).
    InspectK8sNodeHealth(InspectK8sNodeHealthRequest),
    /// Executes an allowlisted Kubernetes node rescue remediation action (`M7`).
    RemediateK8sNode(RemediateK8sNodeRequest),
    InspectHostDeepTelemetry(InspectHostDeepTelemetryRequest),
    ListSystemdUnits(ListSystemdUnitsRequest),
    InspectK8sClusterDiscovery(InspectK8sClusterDiscoveryRequest),
    StartContainer {
        container_id: String,
    },
    StopContainer {
        container_id: String,
        #[serde(default = "default_stop_timeout_secs")]
        timeout_secs: u16,
    },
    RemoveContainer {
        container_id: String,
        #[serde(default)]
        force: bool,
    },
    ReadContainerLogs {
        container_id: String,
        #[serde(default = "default_container_log_tail")]
        tail_lines: u16,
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        since: Option<DateTime<Utc>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        until: Option<DateTime<Utc>>,
        #[serde(default)]
        include_rotated: bool,
    },
    QueryLogHistogram {
        source: Option<String>,
        query: Option<String>,
        window_secs: u32,
        bucket_secs: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        since: Option<DateTime<Utc>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        until: Option<DateTime<Utc>>,
        #[serde(default)]
        include_rotated: bool,
    },
    ListLogSources,
    ShipLogArchives {
        s3_uri: String,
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
        #[serde(default)]
        bwlimit_kbps: Option<u32>,
        #[serde(default)]
        timeout_secs: Option<u32>,
        #[serde(default)]
        driver_options: BackupDriverOptions,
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
        #[serde(default)]
        bwlimit_kbps: Option<u32>,
        #[serde(default)]
        timeout_secs: Option<u32>,
        #[serde(default)]
        driver_options: BackupDriverOptions,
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
    DeployDockerStack {
        stack_name: String,
        spec_sha256: String,
        spec: DockerStackSpec,
        #[serde(default)]
        registries: Vec<EphemeralRegistryAuth>,
    },
    InspectDockerStack {
        stack_name: String,
    },
    RemoveDockerStack {
        stack_name: String,
        #[serde(default)]
        remove_volumes: bool,
    },
    ListDockerVolumes,
    CreateDockerVolume {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        driver: Option<String>,
        #[serde(default)]
        labels: BTreeMap<String, String>,
    },
    RemoveDockerVolume {
        name: String,
        #[serde(default)]
        force: bool,
    },
    PruneDockerVolumes,
    ListDockerNetworks,
    CreateDockerNetwork {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        driver: Option<String>,
        #[serde(default)]
        internal: bool,
        #[serde(default)]
        attachable: bool,
        #[serde(default)]
        labels: BTreeMap<String, String>,
    },
    RemoveDockerNetwork {
        id_or_name: String,
    },
    PruneDockerNetworks,
    ListDockerImages,
    PullDockerImage {
        image: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        registry: Option<EphemeralRegistryAuth>,
    },
    RemoveDockerImage {
        image_id: String,
        #[serde(default)]
        force: bool,
    },
    PruneDockerImages {
        #[serde(default)]
        dangling_only: bool,
    },
    K8sApiProxy(K8sApiProxyRequest),
    CaptureHostBaseline(CaptureHostBaselineRequest),
    RotateAgentToken(RotateAgentTokenRequest),
    InspectPgReplication(InspectPgReplicationRequest),
    PromotePgStandby(PromotePgStandbyRequest),
    InspectK8sNodeHealth(InspectK8sNodeHealthRequest),
    RemediateK8sNode(RemediateK8sNodeRequest),
    InspectHostDeepTelemetry(InspectHostDeepTelemetryRequest),
    ListSystemdUnits(ListSystemdUnitsRequest),
    InspectK8sClusterDiscovery(InspectK8sClusterDiscoveryRequest),
    StartContainer {
        container_id: String,
    },
    StopContainer {
        container_id: String,
        #[serde(default = "default_stop_timeout_secs")]
        timeout_secs: u16,
    },
    RemoveContainer {
        container_id: String,
        #[serde(default)]
        force: bool,
    },
    ReadContainerLogs {
        container_id: String,
        #[serde(default = "default_container_log_tail")]
        tail_lines: u16,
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
            Self::QueryLogs {
                limit: n,
                since,
                until,
                ..
            } => {
                if !(1..=max_lim).contains(n) {
                    return Err(bad_in("limit 1..=100"));
                }
                if let (Some(s), Some(u)) = (since, until)
                    && u < s
                {
                    return Err(bad_in("until must be >= since"));
                }
                return Ok(());
            }
            Self::QueryLogHistogram {
                window_secs: w,
                bucket_secs: b,
                since,
                until,
                ..
            } => {
                if *w == 0 || *b == 0 || w.div_ceil(*b) > 240 {
                    return Err(bad_in("bad histogram window"));
                }
                if let (Some(s), Some(u)) = (since, until)
                    && u < s
                {
                    return Err(bad_in("until must be >= since"));
                }
                return Ok(());
            }
            Self::RestartContainer { container_id: id }
            | Self::InspectContainer { container_id: id }
            | Self::StartContainer { container_id: id }
            | Self::RemoveContainer {
                container_id: id, ..
            } if !valid_docker_ident(id) => "invalid container_id",
            Self::StopContainer {
                container_id: id,
                timeout_secs: t,
            } if !valid_docker_ident(id) || !(1..=MAX_CONTAINER_STOP_TIMEOUT_SECS).contains(t) => {
                "invalid stop_container params"
            }
            Self::ReadContainerLogs {
                container_id: id,
                tail_lines: n,
            } if !valid_docker_ident(id) || !(1..=MAX_CONTAINER_LOG_TAIL_LINES).contains(n) => {
                "invalid read_container_logs params"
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
                driver,
                target_path_or_db: t,
                x25519_public_key: k,
                dest_uri: u,
                bwlimit_kbps,
                timeout_secs,
                driver_options,
                ..
            } => {
                if blank(t) || blank(k) || blank(u) {
                    return Err(bad_in("backup fields empty"));
                }
                return validate_backup_exec_params(
                    *driver,
                    *bwlimit_kbps,
                    *timeout_secs,
                    driver_options,
                );
            }
            Self::RunRestore {
                driver,
                target_path_or_db: t,
                artifact_uri: u,
                x25519_private_key: k,
                presigned_get_url: p,
                expected_sha256_manifest: sha,
                bwlimit_kbps,
                timeout_secs,
                driver_options,
                ..
            } => {
                if blank(t)
                    || blank(u)
                    || blank(k.expose_secret())
                    || p.as_ref().is_some_and(|s| {
                        let v = s.expose_secret().trim();
                        v.is_empty() || (!v.starts_with("https://") && !v.starts_with("http://"))
                    })
                    || sha
                        .as_ref()
                        .is_some_and(|h| h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()))
                {
                    return Err(bad_in("restore fields empty or invalid"));
                }
                return validate_backup_exec_params(
                    *driver,
                    *bwlimit_kbps,
                    *timeout_secs,
                    driver_options,
                );
            }
            Self::OpenHostPty { cols: c, rows: r } if !valid_pty(*c, *r) => "invalid pty dims",
            Self::ListHostProcesses { limit: n } if !(1..=200).contains(n) => "limit 1..=200",
            Self::DeployDockerStack {
                stack_name,
                spec_sha256,
                spec,
                registries,
            } => {
                if !is_valid_docker_name(stack_name) {
                    return Err(bad_in("invalid stack_name"));
                }
                if spec_sha256.len() != 64 || !spec_sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(bad_in("invalid spec_sha256"));
                }
                spec.validate_bounds().map_err(DomainError::InvalidInput)?;
                if registries.len() > 32 {
                    return Err(bad_in("too many registry credentials"));
                }
                for reg in registries {
                    validate_ephemeral_registry_auth(reg)?;
                }
                return Ok(());
            }
            Self::InspectDockerStack { stack_name }
            | Self::RemoveDockerStack { stack_name, .. }
                if !is_valid_docker_name(stack_name) =>
            {
                "invalid stack_name"
            }
            Self::CreateDockerVolume {
                name,
                driver,
                labels,
            } => {
                if !is_valid_docker_name(name) {
                    return Err(bad_in("invalid volume name"));
                }
                validate_volume_driver(driver.as_deref()).map_err(DomainError::InvalidInput)?;
                if labels.len() > 64 {
                    return Err(bad_in("too many volume labels"));
                }
                return Ok(());
            }
            Self::RemoveDockerVolume { name, .. } if !is_valid_docker_name(name) => {
                "invalid volume name"
            }
            Self::CreateDockerNetwork {
                name,
                driver,
                labels,
                ..
            } => {
                if !is_valid_docker_name(name) || is_reserved_network_name(name) {
                    return Err(bad_in("invalid or reserved network name"));
                }
                validate_network_driver(driver.as_deref()).map_err(DomainError::InvalidInput)?;
                if labels.len() > 64 {
                    return Err(bad_in("too many network labels"));
                }
                return Ok(());
            }
            Self::RemoveDockerNetwork { id_or_name }
                if {
                    let trimmed = id_or_name.trim();
                    trimmed.is_empty() || trimmed.len() > 128 || is_reserved_network_name(trimmed)
                } =>
            {
                "invalid or reserved network id_or_name"
            }
            Self::PullDockerImage { image, registry } => {
                if image.trim().is_empty()
                    || image.len() > 512
                    || image.chars().any(char::is_control)
                {
                    return Err(bad_in("invalid image reference"));
                }
                if let Some(reg) = registry {
                    validate_ephemeral_registry_auth(reg)?;
                }
                return Ok(());
            }
            Self::RemoveDockerImage { image_id, .. }
                if image_id.trim().is_empty()
                    || image_id.len() > 256
                    || image_id.chars().any(char::is_control) =>
            {
                "invalid image_id"
            }
            Self::K8sApiProxy(req) => return req.validate(),
            Self::CaptureHostBaseline(req) => return req.validate(),
            Self::RotateAgentToken(req) => return req.validate(),
            Self::InspectPgReplication(req) => return req.validate(),
            Self::PromotePgStandby(req) => return req.validate(),
            Self::InspectK8sNodeHealth(req) => return req.validate(),
            Self::RemediateK8sNode(req) => return req.validate(),
            Self::InspectHostDeepTelemetry(req) => return req.validate(),
            Self::ListSystemdUnits(req) => return req.validate(),
            Self::InspectK8sClusterDiscovery(req) => return req.validate(),
            Self::ShipLogArchives { s3_uri } => {
                crate::s3::parse_s3_uri_parts(s3_uri, false).map_err(bad_in)?;
                return Ok(());
            }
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
    LogSources {
        sources: Vec<LogSourceInfoDto>,
    },
    LogArchivesShipped {
        manifests: Vec<LogArchiveManifestFrame>,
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
    DockerStackDeployed(DockerStackInspectReport),
    DockerStackInspected(DockerStackInspectReport),
    DockerStackRemoved {
        stack_name: String,
        removed_containers: u32,
        removed_networks: u32,
        removed_volumes: u32,
    },
    DockerVolumes(Vec<DockerVolumeDto>),
    DockerVolumeCreated(DockerVolumeDto),
    DockerVolumeRemoved {
        name: String,
    },
    DockerNetworks(Vec<DockerNetworkDto>),
    DockerNetworkCreated(DockerNetworkDto),
    DockerNetworkRemoved {
        id_or_name: String,
    },
    DockerImages(Vec<DockerImageDto>),
    DockerImagePulled(DockerImageDto),
    DockerImageRemoved {
        image_id: String,
    },
    DockerPruned(DockerPruneReport),
    K8sApiProxied(K8sApiProxyResponse),
    HostBaseline(HostBaselineSnapshot),
    AgentTokenRotated(AgentTokenRotatedAck),
    PgReplication(PgReplicationSnapshot),
    PgStandbyPromoted(PromotePgStandbyResult),
    K8sNodeHealth(K8sNodeHealthSnapshot),
    K8sNodeRemediation(K8sNodeRemediationResult),
    HostDeepTelemetry(Box<HostDeepTelemetrySnapshot>),
    SystemdUnitsList(SystemdUnitsSnapshot),
    K8sClusterDiscovery(K8sClusterDiscoverySnapshot),
    ContainerLogs {
        container_id: String,
        lines: Vec<String>,
        truncated: bool,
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

fn bad_frame(msg: &str) -> DomainError {
    DomainError::InvalidFrame(msg.to_owned())
}

fn frame_len_u32(len: usize) -> Result<u32, DomainError> {
    u32::try_from(len)
        .ok()
        .filter(|_| len <= MAX_TUNNEL_FRAME_BYTES)
        .ok_or(DomainError::FrameTooLarge {
            size: len,
            max: MAX_TUNNEL_FRAME_BYTES,
        })
}

/// Wire-only serializer that emits the live `X25519` private key strictly for encrypted WSS frames.
#[derive(Serialize)]
struct WireRpcRequest<'a> {
    id: Uuid,
    cmd: WireCmd<'a>,
}

struct WireCmd<'a>(&'a AgentCommand);

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum WireRunRestore<'a> {
    RunRestore {
        run_id: BackupRunId,
        source_run_id: BackupRunId,
        driver: BackupDriver,
        target_path_or_db: &'a str,
        secret_ref: &'a SecretRefName,
        dest_kind: BackupDestKind,
        artifact_uri: &'a str,
        dry_run: bool,
        x25519_private_key: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        presigned_get_url: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        expected_sha256_manifest: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        bwlimit_kbps: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        timeout_secs: Option<u32>,
        driver_options: &'a BackupDriverOptions,
    },
}

impl serde::Serialize for WireCmd<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            AgentCommand::RunRestore {
                run_id,
                source_run_id,
                driver,
                target_path_or_db,
                secret_ref,
                dest_kind,
                artifact_uri,
                dry_run,
                x25519_private_key,
                presigned_get_url,
                expected_sha256_manifest,
                bwlimit_kbps,
                timeout_secs,
                driver_options,
            } => WireRunRestore::RunRestore {
                run_id: *run_id,
                source_run_id: *source_run_id,
                driver: *driver,
                target_path_or_db,
                secret_ref,
                dest_kind: *dest_kind,
                artifact_uri,
                dry_run: *dry_run,
                x25519_private_key: x25519_private_key.expose_secret(),
                presigned_get_url: presigned_get_url.as_ref().map(ExposeSecret::expose_secret),
                expected_sha256_manifest: expected_sha256_manifest.as_deref(),
                bwlimit_kbps: *bwlimit_kbps,
                timeout_secs: *timeout_secs,
                driver_options,
            }
            .serialize(serializer),
            AgentCommand::RotateAgentToken(req) => {
                #[derive(Serialize)]
                #[serde(tag = "kind", rename_all = "snake_case")]
                enum WireRotateAgentToken<'a> {
                    RotateAgentToken { new_token: &'a str, grace_secs: u64 },
                }
                WireRotateAgentToken::RotateAgentToken {
                    new_token: req.new_token.expose_secret(),
                    grace_secs: req.grace_secs,
                }
                .serialize(serializer)
            }
            other => other.serialize(serializer),
        }
    }
}

fn validate_rpc_response(resp: &AgentResponse) -> Result<(), DomainError> {
    match resp {
        AgentResponse::HostBaseline(snap) => snap.validate(),
        AgentResponse::AgentTokenRotated(ack) => ack.validate(),
        AgentResponse::PgReplication(snap) => snap.validate(),
        AgentResponse::PgStandbyPromoted(res) => res.validate(),
        AgentResponse::K8sNodeHealth(snap) => snap.validate(),
        AgentResponse::K8sNodeRemediation(res) => res.validate(),
        AgentResponse::HostDeepTelemetry(snap) => snap.validate(),
        AgentResponse::SystemdUnitsList(snap) => snap.validate(),
        AgentResponse::K8sClusterDiscovery(snap) => snap.validate(),
        AgentResponse::ContainerLogs {
            container_id,
            lines,
            ..
        } => validate_container_logs_response(container_id, lines),
        _ => Ok(()),
    }
}

impl TunnelFrame {
    /// Serializes a frame after verifying payload length fits within `MAX_TUNNEL_FRAME_BYTES`.
    pub fn encode(&self) -> Result<Vec<u8>, DomainError> {
        if self.version != TUNNEL_PROTOCOL_VERSION {
            return Err(bad_frame(&format!("unsupported version {}", self.version)));
        }
        let payload_len = frame_len_u32(self.payload.len())?;
        let mut out = Vec::with_capacity(FRAME_HEADER_LEN + self.payload.len());
        out.extend_from_slice(&[self.version, self.kind as u8]);
        out.extend_from_slice(&self.stream_id.to_be_bytes());
        out.extend_from_slice(&payload_len.to_be_bytes());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    /// Decodes a wire frame, rejecting oversize payload lengths before allocating buffers.
    pub fn decode(bytes: &[u8]) -> Result<Self, DomainError> {
        let Some((hdr, body)) = bytes.split_first_chunk::<FRAME_HEADER_LEN>() else {
            return Err(bad_frame("frame shorter than 14-byte header"));
        };
        let [ver, kb, s0, s1, s2, s3, s4, s5, s6, s7, l0, l1, l2, l3] = *hdr;
        if ver != TUNNEL_PROTOCOL_VERSION {
            return Err(bad_frame(&format!("unsupported version {ver}")));
        }
        let kind = FrameKind::from_u8(kb)?;
        let stream_id = u64::from_be_bytes([s0, s1, s2, s3, s4, s5, s6, s7]);
        let payload_len = u32::from_be_bytes([l0, l1, l2, l3]) as usize;
        let expected = frame_len_u32(payload_len)? as usize;
        if body.len() != expected {
            return Err(bad_frame("frame length mismatch"));
        }
        Ok(Self {
            version: ver,
            stream_id,
            kind,
            payload: body.to_vec(),
        })
    }

    /// Encodes a validated [`RpcRequest`] into an `RpcRequest` tunnel frame, preserving live `RunRestore` key material only on the encrypted wire.
    pub fn encode_rpc_request(req: &RpcRequest) -> Result<Self, DomainError> {
        req.cmd.validate()?;
        let payload = serde_json::to_vec(&WireRpcRequest {
            id: req.id,
            cmd: WireCmd(&req.cmd),
        })
        .map_err(|err| DomainError::InvalidFrame(err.to_string()))?;
        let _len = frame_len_u32(payload.len())?;
        Ok(Self {
            version: TUNNEL_PROTOCOL_VERSION,
            stream_id: 0,
            kind: FrameKind::RpcRequest,
            payload,
        })
    }

    /// Decodes and validates an [`RpcRequest`] from an `RpcRequest` frame after enforcing frame size bounds.
    pub fn decode_rpc_request(&self) -> Result<RpcRequest, DomainError> {
        if self.version != TUNNEL_PROTOCOL_VERSION {
            return Err(bad_frame(&format!("unsupported version {}", self.version)));
        }
        if self.kind != FrameKind::RpcRequest {
            return Err(bad_frame("expected RpcRequest frame kind"));
        }
        let _len = frame_len_u32(self.payload.len())?;
        serde_json::from_slice(&self.payload)
            .map_err(|err| DomainError::InvalidInput(err.to_string()))
    }

    /// Encodes an [`RpcResponse`] into an `RpcResponse` tunnel frame within `MAX_TUNNEL_FRAME_BYTES`.
    pub fn encode_rpc_response(resp: &RpcResponse) -> Result<Self, DomainError> {
        let payload =
            serde_json::to_vec(resp).map_err(|err| DomainError::InvalidFrame(err.to_string()))?;
        let _len = frame_len_u32(payload.len())?;
        Ok(Self {
            version: TUNNEL_PROTOCOL_VERSION,
            stream_id: 0,
            kind: FrameKind::RpcResponse,
            payload,
        })
    }

    /// Decodes an [`RpcResponse`] from an `RpcResponse` frame after enforcing frame size bounds.
    pub fn decode_rpc_response(&self) -> Result<RpcResponse, DomainError> {
        let decoded = self.decode_rpc_response_raw()?;
        validate_rpc_response(&decoded.resp)?;
        Ok(decoded)
    }

    /// Decodes an [`RpcResponse`] frame, converting post-JSON validation failures into
    /// `AgentResponse::Error { code: ErrorCode::InvalidInput, .. }` while preserving `RpcResponse.id`.
    ///
    /// Tunnel sessions use this so invalid/out-of-bounds agent replies fail the waiting RPC
    /// immediately (releasing leases/locks) rather than dangling until RPC timeout.
    pub fn decode_rpc_response_or_rpc_error(&self) -> Result<RpcResponse, DomainError> {
        let decoded = self.decode_rpc_response_raw()?;
        if let Err(err) = validate_rpc_response(&decoded.resp) {
            return Ok(RpcResponse {
                id: decoded.id,
                resp: AgentResponse::Error {
                    code: crate::ErrorCode::InvalidInput,
                    message: err.to_string(),
                },
            });
        }
        Ok(decoded)
    }

    fn decode_rpc_response_raw(&self) -> Result<RpcResponse, DomainError> {
        if self.version != TUNNEL_PROTOCOL_VERSION {
            return Err(bad_frame(&format!("unsupported version {}", self.version)));
        }
        if self.kind != FrameKind::RpcResponse {
            return Err(bad_frame("expected RpcResponse frame kind"));
        }
        let _len = frame_len_u32(self.payload.len())?;
        serde_json::from_slice(&self.payload)
            .map_err(|err| DomainError::InvalidFrame(err.to_string()))
    }

    /// Encodes a [`TunnelHeartbeat`] payload into a `Heartbeat` tunnel frame.
    pub fn encode_heartbeat(hb: &TunnelHeartbeat) -> Result<Self, DomainError> {
        let payload =
            serde_json::to_vec(hb).map_err(|err| DomainError::InvalidFrame(err.to_string()))?;
        let _len = frame_len_u32(payload.len())?;
        Ok(Self {
            version: TUNNEL_PROTOCOL_VERSION,
            stream_id: 0,
            kind: FrameKind::Heartbeat,
            payload,
        })
    }

    /// Decodes an optional [`TunnelHeartbeat`] from a `Heartbeat` frame (`Ok(None)` when payload is empty).
    pub fn decode_heartbeat(&self) -> Result<Option<TunnelHeartbeat>, DomainError> {
        if self.version != TUNNEL_PROTOCOL_VERSION {
            return Err(bad_frame(&format!("unsupported version {}", self.version)));
        }
        if self.kind != FrameKind::Heartbeat {
            return Err(bad_frame("expected Heartbeat frame kind"));
        }
        let _len = frame_len_u32(self.payload.len())?;
        if self.payload.is_empty() {
            return Ok(None);
        }
        serde_json::from_slice(&self.payload)
            .map(Some)
            .map_err(|err| DomainError::InvalidFrame(err.to_string()))
    }

    /// Encodes a [`MetricsBatch`] payload into a `MetricsBatch` tunnel frame within `MAX_TUNNEL_FRAME_BYTES`.
    pub fn encode_metrics_batch(batch: &MetricsBatch) -> Result<Self, DomainError> {
        if batch.samples.len() > 1024 {
            return Err(bad_frame("metrics batch exceeds 1024 samples"));
        }
        let payload =
            serde_json::to_vec(batch).map_err(|err| DomainError::InvalidFrame(err.to_string()))?;
        let _len = frame_len_u32(payload.len())?;
        Ok(Self {
            version: TUNNEL_PROTOCOL_VERSION,
            stream_id: 0,
            kind: FrameKind::MetricsBatch,
            payload,
        })
    }

    /// Decodes a [`MetricsBatch`] from a `MetricsBatch` frame after enforcing version, kind, and size bounds.
    pub fn decode_metrics_batch(&self) -> Result<MetricsBatch, DomainError> {
        if self.version != TUNNEL_PROTOCOL_VERSION {
            return Err(bad_frame(&format!("unsupported version {}", self.version)));
        }
        if self.kind != FrameKind::MetricsBatch {
            return Err(bad_frame("expected MetricsBatch frame kind"));
        }
        let _len = frame_len_u32(self.payload.len())?;
        let batch: MetricsBatch = serde_json::from_slice(&self.payload)
            .map_err(|err| DomainError::InvalidFrame(err.to_string()))?;
        if batch.samples.len() > 1024 {
            return Err(bad_frame("metrics batch exceeds 1024 samples"));
        }
        Ok(batch)
    }

    /// Encodes a validated [`BackupProgressFrame`] into a `BackupProgress` tunnel frame (`kind = 8`).
    pub fn backup_progress(progress: &BackupProgressFrame) -> Result<Self, DomainError> {
        Self::encode_backup_progress(progress)
    }

    /// Encodes a validated [`BackupProgressFrame`] into a `BackupProgress` tunnel frame within `MAX_TUNNEL_FRAME_BYTES`.
    pub fn encode_backup_progress(progress: &BackupProgressFrame) -> Result<Self, DomainError> {
        progress.validate()?;
        let scrubbed = BackupProgressFrame::new_redacted(
            progress.run_id,
            progress.phase,
            progress.bytes_processed,
            progress.throughput_bps,
            progress.log_line.as_deref(),
        );
        scrubbed.validate()?;
        let payload = serde_json::to_vec(&scrubbed)
            .map_err(|err| DomainError::InvalidFrame(err.to_string()))?;
        let _len = frame_len_u32(payload.len())?;
        Ok(Self {
            version: TUNNEL_PROTOCOL_VERSION,
            stream_id: 0,
            kind: FrameKind::BackupProgress,
            payload,
        })
    }

    /// Decodes and validates a [`BackupProgressFrame`] from a `BackupProgress` tunnel frame.
    pub fn decode_backup_progress(&self) -> Result<BackupProgressFrame, DomainError> {
        if self.version != TUNNEL_PROTOCOL_VERSION {
            return Err(bad_frame(&format!("unsupported version {}", self.version)));
        }
        if self.kind != FrameKind::BackupProgress {
            return Err(bad_frame("expected BackupProgress frame kind"));
        }
        let _len = frame_len_u32(self.payload.len())?;
        let progress: BackupProgressFrame = serde_json::from_slice(&self.payload)
            .map_err(|err| DomainError::InvalidFrame(err.to_string()))?;
        progress.validate()?;
        Ok(progress)
    }

    /// Encodes a validated [`LogArchiveManifestFrame`] into a `LogArchiveManifest` tunnel frame (`kind = 9`).
    pub fn encode_log_archive_manifest(
        manifest: &LogArchiveManifestFrame,
    ) -> Result<Self, DomainError> {
        manifest.validate()?;
        let payload = serde_json::to_vec(manifest)
            .map_err(|err| DomainError::InvalidFrame(err.to_string()))?;
        let _len = frame_len_u32(payload.len())?;
        Ok(Self {
            version: TUNNEL_PROTOCOL_VERSION,
            stream_id: 0,
            kind: FrameKind::LogArchiveManifest,
            payload,
        })
    }

    /// Decodes and validates a [`LogArchiveManifestFrame`] from a `LogArchiveManifest` tunnel frame (`kind = 9`).
    pub fn decode_log_archive_manifest(&self) -> Result<LogArchiveManifestFrame, DomainError> {
        if self.version != TUNNEL_PROTOCOL_VERSION {
            return Err(bad_frame(&format!("unsupported version {}", self.version)));
        }
        if self.kind != FrameKind::LogArchiveManifest {
            return Err(bad_frame("expected LogArchiveManifest frame kind"));
        }
        let _len = frame_len_u32(self.payload.len())?;
        let manifest: LogArchiveManifestFrame = serde_json::from_slice(&self.payload)
            .map_err(|err| DomainError::InvalidFrame(err.to_string()))?;
        manifest.validate()?;
        Ok(manifest)
    }
}
