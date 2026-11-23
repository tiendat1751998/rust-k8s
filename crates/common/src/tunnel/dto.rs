//! Telemetry, host inspection, Docker/Swarm, and terminal stream payload DTOs.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::ids::{BackupRunId, NodeId};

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

/// Maximum base64 character length allowed per terminal `Stdin` chunk (`64 KiB` raw payload).
pub const MAX_TERMINAL_STDIN_B64_LEN: usize = 87_384;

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
