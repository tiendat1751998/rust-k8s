//! Bounded multiplexed tunnel framing and closed typed `AgentCommand` / `AgentResponse` RPCs.

use core::fmt;

use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{DomainError, ErrorCode, MAX_PAGE_LIMIT};
use crate::ids::{BackupRunId, NodeId, PolicyId};

pub const TUNNEL_PROTOCOL_VERSION: u8 = 1;
pub const MAX_TUNNEL_FRAME_BYTES: usize = 1_048_576;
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

fn bad_frame(msg: &str) -> DomainError {
    DomainError::InvalidFrame(msg.to_owned())
}

fn bad_in(msg: &'static str) -> DomainError {
    DomainError::InvalidInput(msg.to_owned())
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

fn serialize_secret_string<S: serde::Serializer>(
    s: &SecretString,
    ser: S,
) -> Result<S::Ok, S::Error> {
    ser.serialize_str(s.expose_secret())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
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
        driver: BackupDriver,
        target_path_or_db: String,
        secret_ref: SecretRefName,
        dest_kind: BackupDestKind,
        artifact_uri: String,
        dry_run: bool,
        #[serde(serialize_with = "serialize_secret_string")]
        x25519_private_key: SecretString,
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
            } if blank(id) || cmd.is_empty() || !valid_pty(*c, *r) => "bad exec params",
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
                ..
            } if blank(t) || blank(u) || blank(k.expose_secret()) => "restore fields empty",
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
