//! Stage 3 M6 PostgreSQL streaming replication HA and standby promotion wire contracts.

#![deny(unsafe_code)]

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::DomainError;
use crate::tunnel::SecretRefName;

/// Maximum number of streaming replication peers returned in one telemetry snapshot.
pub const MAX_PG_REPLICAS: usize = 32;
/// Minimum allowed timeout in seconds for `pg_promote(wait_seconds => ...)`.
pub const MIN_PG_PROMOTE_WAIT_SECS: u16 = 5;
/// Maximum allowed timeout in seconds for `pg_promote(wait_seconds => ...)`.
pub const MAX_PG_PROMOTE_WAIT_SECS: u16 = 120;
/// Maximum length of an optional PostgreSQL data directory path.
pub const MAX_PG_DATA_DIR_LEN: usize = 512;

const MAX_SHORT_FIELD_LEN: usize = 128;
const MAX_LSN_LEN: usize = 64;
const MAX_STATE_LEN: usize = 64;
const MAX_MESSAGE_LEN: usize = 512;
const MAX_DSN_REF_LEN: usize = 128;

fn validate_printable(
    field: &str,
    value: &str,
    min_len: usize,
    max_len: usize,
) -> Result<(), DomainError> {
    let trimmed = value.trim();
    if trimmed.len() < min_len || value.len() > max_len || value.chars().any(char::is_control) {
        return Err(DomainError::InvalidInput(format!(
            "{field} must be {min_len}..={max_len} printable bytes"
        )));
    }
    Ok(())
}

/// Validates an optional PostgreSQL `PGDATA` path (`/` prefix, `<= 512` bytes, no traversal or control chars).
pub fn validate_pg_data_dir(pg_data_dir: Option<&str>) -> Result<(), DomainError> {
    let Some(dir) = pg_data_dir else {
        return Ok(());
    };
    if dir.is_empty()
        || dir.len() > MAX_PG_DATA_DIR_LEN
        || !dir.starts_with('/')
        || dir.chars().any(char::is_control)
        || dir.contains('\\')
        || dir.split('/').any(|seg| seg == "..")
    {
        return Err(DomainError::InvalidInput(format!(
            "pg_data_dir must be an absolute POSIX path <= {MAX_PG_DATA_DIR_LEN} bytes without '..' or control characters"
        )));
    }
    Ok(())
}

/// Validates a PostgreSQL DSN environment secret reference (`env:<KEY>` within 5..=128 bytes).
pub fn validate_pg_dsn_secret_ref(secret_ref: &SecretRefName) -> Result<(), DomainError> {
    if secret_ref.as_str().len() > MAX_DSN_REF_LEN {
        return Err(DomainError::InvalidInput(format!(
            "dsn_secret_ref exceeds {MAX_DSN_REF_LEN} bytes"
        )));
    }
    Ok(())
}

/// Inspect streaming replication topology and lag on a managed PostgreSQL host (`AgentCommand::InspectPgReplication`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InspectPgReplicationRequest {
    pub dsn_secret_ref: SecretRefName,
}

impl InspectPgReplicationRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_pg_dsn_secret_ref(&self.dsn_secret_ref)
    }
}

/// Per-replica streaming stat sampled from `pg_stat_replication` on a PostgreSQL primary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PgReplicaPeerStat {
    pub application_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_addr: Option<String>,
    pub state: String,
    pub sync_state: String,
    pub replay_lag_bytes: i64,
}

impl PgReplicaPeerStat {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_printable(
            "application_name",
            &self.application_name,
            1,
            MAX_SHORT_FIELD_LEN,
        )?;
        if let Some(addr) = self.client_addr.as_deref() {
            validate_printable("client_addr", addr, 1, MAX_SHORT_FIELD_LEN)?;
        }
        validate_printable("state", &self.state, 1, MAX_STATE_LEN)?;
        validate_printable("sync_state", &self.sync_state, 1, MAX_STATE_LEN)?;
        if self.replay_lag_bytes < 0 {
            return Err(DomainError::InvalidInput(
                "replay_lag_bytes must be >= 0".to_owned(),
            ));
        }
        Ok(())
    }
}

/// PostgreSQL streaming replication telemetry snapshot returned by `k8s-agent`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PgReplicationSnapshot {
    pub is_in_recovery: bool,
    pub pg_version: String,
    pub current_or_receive_lsn: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replay_lsn: Option<String>,
    pub replay_lag_bytes: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wal_receiver_status: Option<String>,
    #[serde(default)]
    pub replicas: Vec<PgReplicaPeerStat>,
    pub captured_at: DateTime<Utc>,
}

impl PgReplicationSnapshot {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_printable("pg_version", &self.pg_version, 1, MAX_SHORT_FIELD_LEN)?;
        validate_printable(
            "current_or_receive_lsn",
            &self.current_or_receive_lsn,
            1,
            MAX_LSN_LEN,
        )?;
        if let Some(lsn) = self.replay_lsn.as_deref() {
            validate_printable("replay_lsn", lsn, 1, MAX_LSN_LEN)?;
        }
        if self.replay_lag_bytes < 0 {
            return Err(DomainError::InvalidInput(
                "replay_lag_bytes must be >= 0".to_owned(),
            ));
        }
        if let Some(status) = self.wal_receiver_status.as_deref() {
            validate_printable("wal_receiver_status", status, 1, MAX_SHORT_FIELD_LEN)?;
        }
        if self.replicas.len() > MAX_PG_REPLICAS {
            return Err(DomainError::InvalidInput(format!(
                "replicas count {} exceeds maximum {MAX_PG_REPLICAS}",
                self.replicas.len()
            )));
        }
        for peer in &self.replicas {
            peer.validate()?;
        }
        Ok(())
    }
}

/// Request dispatched to promote a standby PostgreSQL instance (`pg_promote`) safely.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromotePgStandbyRequest {
    pub dsn_secret_ref: SecretRefName,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pg_data_dir: Option<String>,
    pub wait_secs: u16,
}

impl PromotePgStandbyRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_pg_dsn_secret_ref(&self.dsn_secret_ref)?;
        validate_pg_data_dir(self.pg_data_dir.as_deref())?;
        if !(MIN_PG_PROMOTE_WAIT_SECS..=MAX_PG_PROMOTE_WAIT_SECS).contains(&self.wait_secs) {
            return Err(DomainError::InvalidInput(format!(
                "wait_secs must be between {MIN_PG_PROMOTE_WAIT_SECS} and {MAX_PG_PROMOTE_WAIT_SECS}"
            )));
        }
        Ok(())
    }
}

/// Result of a guarded standby promotion RPC from `k8s-agent`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromotePgStandbyResult {
    pub promoted: bool,
    pub post_promote_in_recovery: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeline_or_lsn: Option<String>,
    pub message: String,
}

impl PromotePgStandbyResult {
    pub fn validate(&self) -> Result<(), DomainError> {
        if let Some(lsn) = self.timeline_or_lsn.as_deref() {
            validate_printable("timeline_or_lsn", lsn, 1, MAX_SHORT_FIELD_LEN)?;
        }
        validate_printable("message", &self.message, 1, MAX_MESSAGE_LEN)
    }
}
