//! Deep host telemetry wire DTOs, bounded validation, and idempotent stream redaction.

#![forbid(unsafe_code)]

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::DomainError;
use crate::redactor::InStreamRedactor;

pub const DEFAULT_HOST_TELEMETRY_PROCESS_LIMIT: u16 = 25;
pub const MAX_HOST_TELEMETRY_PROCESS_LIMIT: u16 = 50;
pub const MAX_DEEP_TELEMETRY_JSON_BYTES: usize = 512 * 1024;
pub const MAX_TELEMETRY_CORES: usize = 256;
pub const MAX_TELEMETRY_MOUNTS: usize = 64;
pub const MAX_TELEMETRY_DISK_IO: usize = 64;
pub const MAX_TELEMETRY_NICS: usize = 64;
pub const MAX_TELEMETRY_LISTENING_PORTS: usize = 128;
pub const MAX_TELEMETRY_PROCESSES: usize = 50;
pub const MAX_TELEMETRY_THERMAL_ZONES: usize = 32;
pub const MAX_TELEMETRY_CONTAINERS: usize = 32;

const fn default_process_limit() -> u16 {
    DEFAULT_HOST_TELEMETRY_PROCESS_LIMIT
}

const fn default_true() -> bool {
    true
}

/// Request dispatched over the agent tunnel to collect a deep point-in-time host telemetry snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InspectHostDeepTelemetryRequest {
    #[serde(default = "default_process_limit")]
    pub process_limit: u16,
    #[serde(default = "default_true")]
    pub include_containers: bool,
}

impl Default for InspectHostDeepTelemetryRequest {
    fn default() -> Self {
        Self {
            process_limit: DEFAULT_HOST_TELEMETRY_PROCESS_LIMIT,
            include_containers: true,
        }
    }
}

impl InspectHostDeepTelemetryRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        if !(1..=MAX_HOST_TELEMETRY_PROCESS_LIMIT).contains(&self.process_limit) {
            return Err(DomainError::InvalidInput(format!(
                "process_limit must be between 1 and {MAX_HOST_TELEMETRY_PROCESS_LIMIT}"
            )));
        }
        Ok(())
    }
}

/// Transport protocol for a host listening socket entry parsed from `/proc/net/{tcp,tcp6,udp,udp6}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListeningProto {
    Tcp,
    Tcp6,
    Udp,
    Udp6,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostMountTelemetryDto {
    #[serde(default)]
    pub device: String,
    #[serde(default)]
    pub mount_point: String,
    #[serde(default)]
    pub fs_type: String,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub total_bytes: u64,
    #[serde(default)]
    pub used_bytes: u64,
    #[serde(default)]
    pub available_bytes: u64,
    #[serde(default)]
    pub inodes_total: u64,
    #[serde(default)]
    pub inodes_used: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostDiskIoDto {
    #[serde(default)]
    pub device: String,
    #[serde(default)]
    pub reads_completed: u64,
    #[serde(default)]
    pub writes_completed: u64,
    #[serde(default)]
    pub read_bytes: u64,
    #[serde(default)]
    pub write_bytes: u64,
    #[serde(default)]
    pub io_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostNicTelemetryDto {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub oper_state: String,
    #[serde(default)]
    pub mtu: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed_mbps: Option<u32>,
    #[serde(default)]
    pub rx_bytes: u64,
    #[serde(default)]
    pub tx_bytes: u64,
    #[serde(default)]
    pub rx_packets: u64,
    #[serde(default)]
    pub tx_packets: u64,
    #[serde(default)]
    pub rx_errs: u64,
    #[serde(default)]
    pub tx_errs: u64,
    #[serde(default)]
    pub rx_drop: u64,
    #[serde(default)]
    pub tx_drop: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostListeningPortDto {
    pub protocol: ListeningProto,
    #[serde(default)]
    pub bind_addr: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub inode: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostProcessTelemetryDto {
    #[serde(default)]
    pub pid: u32,
    #[serde(default)]
    pub uid: u32,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub threads: u32,
    #[serde(default)]
    pub cpu_pct: f32,
    #[serde(default)]
    pub rss_bytes: u64,
    #[serde(default)]
    pub cmdline: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_time_ticks: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostThermalZoneDto {
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub temp_celsius: f32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContainerLiveStatsDto {
    #[serde(default)]
    pub container_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub image: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub cpu_pct: f32,
    #[serde(default)]
    pub mem_usage_bytes: u64,
    #[serde(default)]
    pub mem_limit_bytes: u64,
    #[serde(default)]
    pub net_rx_bytes: u64,
    #[serde(default)]
    pub net_tx_bytes: u64,
    #[serde(default)]
    pub block_read_bytes: u64,
    #[serde(default)]
    pub block_write_bytes: u64,
    #[serde(default)]
    pub pids: u64,
}

/// Complete bounded point-in-time deep host telemetry snapshot (`<= 512 KiB` serialized JSON).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostDeepTelemetrySnapshot {
    pub checked_at: DateTime<Utc>,
    #[serde(default)]
    pub cpu_model: String,
    #[serde(default)]
    pub logical_cores: u16,
    #[serde(default)]
    pub per_core_pct: Vec<f32>,
    #[serde(default)]
    pub load_1m: f64,
    #[serde(default)]
    pub load_5m: f64,
    #[serde(default)]
    pub load_15m: f64,
    #[serde(default)]
    pub uptime_secs: u64,
    #[serde(default)]
    pub kernel_version: String,
    #[serde(default)]
    pub os_pretty_name: String,
    #[serde(default)]
    pub mem_total_bytes: u64,
    #[serde(default)]
    pub mem_used_bytes: u64,
    #[serde(default)]
    pub mem_available_bytes: u64,
    #[serde(default)]
    pub mem_buffers_bytes: u64,
    #[serde(default)]
    pub mem_cached_bytes: u64,
    #[serde(default)]
    pub swap_total_bytes: u64,
    #[serde(default)]
    pub swap_used_bytes: u64,
    #[serde(default)]
    pub mounts: Vec<HostMountTelemetryDto>,
    #[serde(default)]
    pub disk_io: Vec<HostDiskIoDto>,
    #[serde(default)]
    pub network_interfaces: Vec<HostNicTelemetryDto>,
    #[serde(default)]
    pub listening_ports: Vec<HostListeningPortDto>,
    #[serde(default)]
    pub top_processes: Vec<HostProcessTelemetryDto>,
    #[serde(default)]
    pub thermal_zones: Vec<HostThermalZoneDto>,
    #[serde(default)]
    pub containers: Vec<ContainerLiveStatsDto>,
    #[serde(default)]
    pub docker_available: bool,
}

impl HostDeepTelemetrySnapshot {
    /// Validates all collection count caps, finite numeric fields, and serialized wire size (`<= 512 KiB`).
    pub fn validate(&self) -> Result<(), DomainError> {
        check_cap("per_core_pct", self.per_core_pct.len(), MAX_TELEMETRY_CORES)?;
        check_cap("mounts", self.mounts.len(), MAX_TELEMETRY_MOUNTS)?;
        check_cap("disk_io", self.disk_io.len(), MAX_TELEMETRY_DISK_IO)?;
        check_cap(
            "network_interfaces",
            self.network_interfaces.len(),
            MAX_TELEMETRY_NICS,
        )?;
        check_cap(
            "listening_ports",
            self.listening_ports.len(),
            MAX_TELEMETRY_LISTENING_PORTS,
        )?;
        check_cap(
            "top_processes",
            self.top_processes.len(),
            MAX_TELEMETRY_PROCESSES,
        )?;
        check_cap(
            "thermal_zones",
            self.thermal_zones.len(),
            MAX_TELEMETRY_THERMAL_ZONES,
        )?;
        check_cap(
            "containers",
            self.containers.len(),
            MAX_TELEMETRY_CONTAINERS,
        )?;

        for &pct in &self.per_core_pct {
            if !pct.is_finite() || !(0.0..=100.0).contains(&pct) {
                return Err(DomainError::InvalidInput(
                    "per_core_pct values must be finite between 0.0 and 100.0".to_owned(),
                ));
            }
        }
        for (name, val) in [
            ("load_1m", self.load_1m),
            ("load_5m", self.load_5m),
            ("load_15m", self.load_15m),
        ] {
            if !val.is_finite() || val < 0.0 {
                return Err(DomainError::InvalidInput(format!(
                    "{name} must be finite and non-negative"
                )));
            }
        }
        for proc_item in &self.top_processes {
            if !proc_item.cpu_pct.is_finite() || proc_item.cpu_pct < 0.0 {
                return Err(DomainError::InvalidInput(
                    "top_processes.cpu_pct must be finite and non-negative".to_owned(),
                ));
            }
        }
        for tz in &self.thermal_zones {
            if !tz.temp_celsius.is_finite() || !(-100.0..=300.0).contains(&tz.temp_celsius) {
                return Err(DomainError::InvalidInput(
                    "thermal_zones.temp_celsius must be finite between -100.0 and 300.0".to_owned(),
                ));
            }
        }
        for ctr in &self.containers {
            if !ctr.cpu_pct.is_finite() || ctr.cpu_pct < 0.0 {
                return Err(DomainError::InvalidInput(
                    "containers.cpu_pct must be finite and non-negative".to_owned(),
                ));
            }
        }

        let size = serde_json::to_vec(self)
            .map_err(|err| DomainError::InvalidFrame(err.to_string()))?
            .len();
        if size > MAX_DEEP_TELEMETRY_JSON_BYTES {
            return Err(DomainError::FrameTooLarge {
                size,
                max: MAX_DEEP_TELEMETRY_JSON_BYTES,
            });
        }
        Ok(())
    }

    /// Idempotently scrubs free-form process command lines, container metadata, and OS/CPU strings.
    pub fn redact_in_place(&mut self) {
        self.cpu_model = InStreamRedactor::redact_str(&self.cpu_model);
        self.os_pretty_name = InStreamRedactor::redact_str(&self.os_pretty_name);
        self.kernel_version = InStreamRedactor::redact_str(&self.kernel_version);
        for lp in &mut self.listening_ports {
            if let Some(ref mut proc_name) = lp.process_name {
                *proc_name = InStreamRedactor::redact_str(proc_name);
            }
        }
        for proc_item in &mut self.top_processes {
            proc_item.cmdline = InStreamRedactor::redact_str(&proc_item.cmdline);
        }
        for ctr in &mut self.containers {
            ctr.name = InStreamRedactor::redact_str(&ctr.name);
            ctr.image = InStreamRedactor::redact_str(&ctr.image);
        }
    }
}

fn check_cap(field: &str, len: usize, max: usize) -> Result<(), DomainError> {
    if len > max {
        return Err(DomainError::InvalidInput(format!(
            "{field} count {len} exceeds maximum {max}"
        )));
    }
    Ok(())
}
