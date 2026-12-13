//! Stage 3 M1 enterprise backup contracts, driver options, GFS retention, and progress telemetry.

use core::fmt;
use core::str::FromStr;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::docker_stacks::is_valid_docker_name;
use crate::error::DomainError;
use crate::redactor::InStreamRedactor;

pub const MIN_BACKUP_TIMEOUT_SECS: u32 = 60;
pub const MAX_BACKUP_TIMEOUT_SECS: u32 = 14_400;
pub const DEFAULT_BACKUP_TIMEOUT_SECS: u32 = 1_800;
pub const MIN_BACKUP_BWLIMIT_KBPS: u32 = 256;
pub const MAX_BACKUP_BWLIMIT_KBPS: u32 = 10_485_760;
pub const MAX_GFS_RETENTION_COUNT: u16 = 3_650;
pub const MAX_REPLICA_LAG_SECS: u32 = 86_400;
pub const MAX_MIN_FREE_BYTES: u64 = 1_125_899_906_842_624;
pub const MAX_PROGRESS_LOG_LINE_BYTES: usize = 2_048;

/// Supported Stage 3 M1 backup and disaster-recovery drivers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupDriver {
    Postgres,
    VolumeDir,
    Mysql,
    Mongodb,
    Valkey,
    Etcd,
}

impl BackupDriver {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Postgres => "postgres",
            Self::VolumeDir => "volume_dir",
            Self::Mysql => "mysql",
            Self::Mongodb => "mongodb",
            Self::Valkey => "valkey",
            Self::Etcd => "etcd",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw.trim() {
            "postgres" => Ok(Self::Postgres),
            "volume_dir" => Ok(Self::VolumeDir),
            "mysql" => Ok(Self::Mysql),
            "mongodb" => Ok(Self::Mongodb),
            "valkey" => Ok(Self::Valkey),
            "etcd" => Ok(Self::Etcd),
            other => Err(DomainError::InvalidInput(format!(
                "invalid backup driver '{other}'"
            ))),
        }
    }
}

impl fmt::Display for BackupDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for BackupDriver {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<&str> for BackupDriver {
    type Error = DomainError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl TryFrom<String> for BackupDriver {
    type Error = DomainError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

/// Fine-grained backup/restore execution phase persisted on `backup_runs.phase`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupJobPhase {
    #[default]
    Queued,
    Preflight,
    Dumping,
    Encrypting,
    Uploading,
    Verifying,
    Restoring,
    Swapping,
    RolledBack,
    Completed,
    Failed,
}

impl BackupJobPhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Preflight => "preflight",
            Self::Dumping => "dumping",
            Self::Encrypting => "encrypting",
            Self::Uploading => "uploading",
            Self::Verifying => "verifying",
            Self::Restoring => "restoring",
            Self::Swapping => "swapping",
            Self::RolledBack => "rolled_back",
            Self::Completed => "completed",
            Self::Failed => "failed",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw.trim() {
            "queued" => Ok(Self::Queued),
            "preflight" => Ok(Self::Preflight),
            "dumping" => Ok(Self::Dumping),
            "encrypting" => Ok(Self::Encrypting),
            "uploading" => Ok(Self::Uploading),
            "verifying" => Ok(Self::Verifying),
            "restoring" => Ok(Self::Restoring),
            "swapping" => Ok(Self::Swapping),
            "rolled_back" => Ok(Self::RolledBack),
            "completed" => Ok(Self::Completed),
            "failed" => Ok(Self::Failed),
            other => Err(DomainError::InvalidInput(format!(
                "invalid backup job phase '{other}'"
            ))),
        }
    }
}

impl fmt::Display for BackupJobPhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for BackupJobPhase {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<&str> for BackupJobPhase {
    type Error = DomainError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl TryFrom<String> for BackupJobPhase {
    type Error = DomainError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

/// Strictly closed per-driver options (`#[serde(deny_unknown_fields)]` blocks arbitrary shell flags).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BackupDriverOptions {
    pub prefer_replica: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_replica_lag_secs: Option<u32>,
    pub mongo_oplog: bool,
    pub mysql_gtid_purged_off: bool,
    pub strip_definer: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub create_pre_restore_snapshot: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub docker_volume_name: Option<String>,
}

impl BackupDriverOptions {
    /// Validates driver option compatibility and bounded replica lag limits.
    pub fn validate(&self, driver: BackupDriver) -> Result<(), DomainError> {
        let supports_replica = matches!(
            driver,
            BackupDriver::Postgres | BackupDriver::Mysql | BackupDriver::Mongodb
        );
        if self.prefer_replica && !supports_replica {
            return Err(DomainError::InvalidInput(format!(
                "prefer_replica is not supported for driver '{}'",
                driver.as_str()
            )));
        }
        if let Some(lag) = self.max_replica_lag_secs {
            if !supports_replica {
                return Err(DomainError::InvalidInput(format!(
                    "max_replica_lag_secs is not supported for driver '{}'",
                    driver.as_str()
                )));
            }
            if !(1..=MAX_REPLICA_LAG_SECS).contains(&lag) {
                return Err(DomainError::InvalidInput(format!(
                    "max_replica_lag_secs must be between 1 and {MAX_REPLICA_LAG_SECS}"
                )));
            }
        }
        if self.mongo_oplog && driver != BackupDriver::Mongodb {
            return Err(DomainError::InvalidInput(
                "mongo_oplog is only supported for driver 'mongodb'".to_owned(),
            ));
        }
        if (self.mysql_gtid_purged_off || self.strip_definer) && driver != BackupDriver::Mysql {
            return Err(DomainError::InvalidInput(
                "mysql_gtid_purged_off and strip_definer are only supported for driver 'mysql'"
                    .to_owned(),
            ));
        }
        if let Some(ref vol) = self.docker_volume_name {
            if driver != BackupDriver::VolumeDir {
                return Err(DomainError::InvalidInput(
                    "docker_volume_name is only supported for driver 'volume_dir'".to_owned(),
                ));
            }
            if !is_valid_docker_name(vol) {
                return Err(DomainError::InvalidInput(format!(
                    "invalid docker_volume_name '{vol}'"
                )));
            }
        }
        Ok(())
    }
}

/// Grandfather-Father-Son (GFS) retention buckets and minimum disk headroom threshold.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RetentionPolicySpec {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub daily: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub weekly: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub monthly: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_free_bytes: Option<u64>,
}

impl RetentionPolicySpec {
    /// Validates GFS bucket caps (`1..=3650`) and safe `min_free_bytes` bounds.
    pub fn validate(&self) -> Result<(), DomainError> {
        for (name, bucket) in [
            ("daily", self.daily),
            ("weekly", self.weekly),
            ("monthly", self.monthly),
        ] {
            if let Some(v) = bucket
                && !(1..=MAX_GFS_RETENTION_COUNT).contains(&v)
            {
                return Err(DomainError::InvalidInput(format!(
                    "retention_policy.{name} must be between 1 and {MAX_GFS_RETENTION_COUNT}"
                )));
            }
        }
        if let Some(bytes) = self.min_free_bytes
            && !(1..=MAX_MIN_FREE_BYTES).contains(&bytes)
        {
            return Err(DomainError::InvalidInput(format!(
                "retention_policy.min_free_bytes must be between 1 and {MAX_MIN_FREE_BYTES}"
            )));
        }
        Ok(())
    }
}

/// Non-blocking backup/restore progress frame carried over `FrameKind::BackupProgress = 8`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupProgressFrame {
    pub run_id: Uuid,
    pub phase: BackupJobPhase,
    pub bytes_processed: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub throughput_bps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_line: Option<String>,
}

impl BackupProgressFrame {
    /// Builds a progress frame after scrubbing `log_line` with [`InStreamRedactor`] and UTF-8 truncating to `<= 2048` bytes.
    pub fn new_redacted(
        run_id: impl Into<Uuid>,
        phase: BackupJobPhase,
        bytes_processed: u64,
        throughput_bps: Option<u64>,
        log_line: Option<&str>,
    ) -> Self {
        let redacted = log_line.map(|raw| {
            let scrubbed = InStreamRedactor::redact_str(raw);
            truncate_utf8_bytes(&scrubbed, MAX_PROGRESS_LOG_LINE_BYTES)
        });
        Self {
            run_id: run_id.into(),
            phase,
            bytes_processed,
            throughput_bps,
            log_line: redacted,
        }
    }

    /// Validates `log_line` size limits prior to wire framing or after wire decoding.
    pub fn validate(&self) -> Result<(), DomainError> {
        if let Some(ref line) = self.log_line
            && line.len() > MAX_PROGRESS_LOG_LINE_BYTES
        {
            return Err(DomainError::InvalidInput(format!(
                "backup progress log_line length {} exceeds {} bytes",
                line.len(),
                MAX_PROGRESS_LOG_LINE_BYTES
            )));
        }
        Ok(())
    }
}

/// Validates shared Stage 3 M1 execution bounds for `RunBackup` and `RunRestore`.
pub fn validate_backup_exec_params(
    driver: BackupDriver,
    bwlimit_kbps: Option<u32>,
    timeout_secs: Option<u32>,
    driver_options: &BackupDriverOptions,
) -> Result<(), DomainError> {
    if let Some(bw) = bwlimit_kbps
        && !(MIN_BACKUP_BWLIMIT_KBPS..=MAX_BACKUP_BWLIMIT_KBPS).contains(&bw)
    {
        return Err(DomainError::InvalidInput(format!(
            "bwlimit_kbps must be between {MIN_BACKUP_BWLIMIT_KBPS} and {MAX_BACKUP_BWLIMIT_KBPS}"
        )));
    }
    if let Some(timeout) = timeout_secs
        && !(MIN_BACKUP_TIMEOUT_SECS..=MAX_BACKUP_TIMEOUT_SECS).contains(&timeout)
    {
        return Err(DomainError::InvalidInput(format!(
            "timeout_secs must be between {MIN_BACKUP_TIMEOUT_SECS} and {MAX_BACKUP_TIMEOUT_SECS}"
        )));
    }
    driver_options.validate(driver)
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}
