//! Shared tunnel telemetry DTOs, terminal envelopes, and validated host/systemd/secret primitives.

use core::fmt;
use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::agent_lease::NodeDiscoveredCapabilities;
use crate::error::DomainError;
use crate::ids::{BackupRunId, NodeId};

/// Maximum entries per category reported inside [`NodeHealthSummary`].
pub const MAX_HEALTH_SUMMARY_ITEMS: usize = 32;
/// Maximum byte length of each container/unit name inside [`NodeHealthSummary`].
pub const MAX_HEALTH_SUMMARY_ITEM_BYTES: usize = 128;

/// Best-effort bounded node health summary embedded optionally inside [`TunnelHeartbeat`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeHealthSummary {
    #[serde(default)]
    pub stopped_containers: Vec<String>,
    #[serde(default)]
    pub oom_killed_containers: Vec<String>,
    #[serde(default)]
    pub failed_systemd_units: Vec<String>,
}

impl NodeHealthSummary {
    pub fn validate(&self) -> Result<(), DomainError> {
        for list in [
            &self.stopped_containers,
            &self.oom_killed_containers,
            &self.failed_systemd_units,
        ] {
            if list.len() > MAX_HEALTH_SUMMARY_ITEMS {
                return Err(DomainError::InvalidInput(format!(
                    "health_summary list count {} exceeds maximum {MAX_HEALTH_SUMMARY_ITEMS}",
                    list.len()
                )));
            }
            for item in list {
                if item.is_empty()
                    || item.len() > MAX_HEALTH_SUMMARY_ITEM_BYTES
                    || item.contains('\0')
                    || item.chars().any(char::is_control)
                {
                    return Err(DomainError::InvalidInput(format!(
                        "health_summary item must be 1..={MAX_HEALTH_SUMMARY_ITEM_BYTES} printable bytes"
                    )));
                }
            }
        }
        Ok(())
    }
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
    #[serde(default)]
    pub script_runner_enabled: bool,
    #[serde(default)]
    pub file_manager_enabled: bool,
    #[serde(default)]
    pub sysops_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_summary: Option<NodeHealthSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_x25519_pubkey_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovered_capabilities: Option<NodeDiscoveredCapabilities>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_time_ticks: Option<u64>,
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

pub(super) fn bad_in(msg: &'static str) -> DomainError {
    DomainError::InvalidInput(msg.to_owned())
}

pub(super) fn blank(s: &str) -> bool {
    s.trim().is_empty()
}

pub(super) fn valid_pty(cols: u16, rows: u16) -> bool {
    (1..=500).contains(&cols) && (1..=500).contains(&rows)
}

/// Validates a strictly ASCII Docker identifier (`[A-Za-z0-9_.:-]{1,128}`, no leading `-` or `..`).
pub fn valid_docker_ident(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s != "."
        && !s.starts_with('-')
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b':'))
}

pub(super) fn valid_exec_cmd(cmd: &[String]) -> bool {
    let Some(first) = cmd.first() else {
        return false;
    };
    if cmd.len() > 64 || blank(first) {
        return false;
    }
    let total_bytes: usize = cmd.iter().map(String::len).sum();
    total_bytes <= 4096 && cmd.iter().all(|arg| !arg.contains('\0'))
}

pub(super) fn serialize_redacted<S: serde::Serializer>(
    _: &SecretString,
    ser: S,
) -> Result<S::Ok, S::Error> {
    ser.serialize_str("[REDACTED]")
}

pub(super) fn serialize_redacted_opt<S: serde::Serializer>(
    val: &Option<SecretString>,
    ser: S,
) -> Result<S::Ok, S::Error> {
    match val {
        Some(_) => ser.serialize_str("[REDACTED]"),
        None => ser.serialize_none(),
    }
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

/// Secret reference strictly matching `^env:[A-Z0-9_]{1,128}$` or `^vault:<canonical-lowercase-uuid>$`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct SecretRefName(String);

impl SecretRefName {
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        if let Some(var) = raw.strip_prefix("env:") {
            let ok = (1..=128).contains(&var.len())
                && var
                    .bytes()
                    .all(|b| matches!(b, b'A'..=b'Z' | b'0'..=b'9' | b'_'));
            return ok
                .then(|| Self(raw.to_owned()))
                .ok_or_else(|| bad_in("secret_ref must match ^env:[A-Z0-9_]{1,128}$"));
        }
        if let Some(id_str) = raw.strip_prefix("vault:") {
            let parsed = Uuid::parse_str(id_str)
                .map_err(|_| bad_in("vault secret_ref must carry a canonical lowercase UUID"))?;
            if parsed.is_nil() {
                return Err(bad_in("vault secret_ref UUID must not be nil"));
            }
            if id_str != parsed.hyphenated().to_string() {
                return Err(bad_in(
                    "vault secret_ref UUID must be canonical lowercase hyphenated",
                ));
            }
            return Ok(Self(raw.to_owned()));
        }
        Err(bad_in(
            "secret_ref must match ^env:[A-Z0-9_]{1,128}$ or ^vault:<canonical-lowercase-uuid>$",
        ))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the environment variable name when this reference uses `env:<KEY>`.
    pub fn env_key(&self) -> Option<&str> {
        self.0.strip_prefix("env:")
    }

    /// Returns the workspace vault secret UUID when this reference uses `vault:<uuid>`.
    pub fn vault_secret_id(&self) -> Option<Uuid> {
        self.0
            .strip_prefix("vault:")
            .and_then(|raw| Uuid::parse_str(raw).ok())
    }

    /// Backwards-compatible accessor returning `<KEY>` for `env:<KEY>` references.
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
    #[serde(rename = "s3_standard")]
    S3Standard,
    LocalNfs,
}
