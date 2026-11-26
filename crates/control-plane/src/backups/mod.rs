//! Zero-Knowledge `X25519` backups domain module (`Group 8`: `/api/v1/backups/*`, scheduler, S3 auditor verify & step-up restore).

pub mod dispatch;
pub mod dto;
pub mod net_guard;
pub mod policies;
pub mod restore;
pub mod runs;
pub mod s3_auditor;
pub mod s3_sigv4;
pub mod scheduler;
pub mod validation;
pub mod verify;

use core::fmt;
use core::str::FromStr;

use axum::Router;
use axum::routing::{get, post};
use chrono::{DateTime, Utc};
use common::{BackupDestKind, BackupDriver, BackupRunId, ErrorCode, NodeId, PolicyId, WorkspaceId};
use serde::{Deserialize, Serialize};
use tokio::task::JoinHandle;

use crate::AppState;
use crate::error::AppError;

pub use dispatch::dispatch_backup_policy;
pub use policies::{
    CreateBackupPolicyRequest, UpdateBackupPolicyRequest, validate_create_policy_request,
};
pub use validation::{
    next_cron_after, parse_x25519_key_b32, validate_cron_expr, validate_dest_uri,
    validate_policy_name, validate_target_path_or_db, validate_x25519_public_key,
};

/// Trigger origin persisted in `backup_runs.trigger_kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupTriggerKind {
    Cron,
    Manual,
    Verify,
    Restore,
}

impl BackupTriggerKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cron => "cron",
            Self::Manual => "manual",
            Self::Verify => "verify",
            Self::Restore => "restore",
        }
    }
}

impl fmt::Display for BackupTriggerKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for BackupTriggerKind {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "cron" => Ok(Self::Cron),
            "manual" => Ok(Self::Manual),
            "verify" => Ok(Self::Verify),
            "restore" => Ok(Self::Restore),
            other => Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("invalid backup trigger_kind '{other}'"),
            )),
        }
    }
}

/// Lifecycle state persisted in `backup_runs.status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupRunStatus {
    Queued,
    Running,
    Succeeded,
    Failed,
    Archived,
}

impl BackupRunStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Archived => "archived",
        }
    }
}

impl fmt::Display for BackupRunStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for BackupRunStatus {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "queued" => Ok(Self::Queued),
            "running" => Ok(Self::Running),
            "succeeded" => Ok(Self::Succeeded),
            "failed" => Ok(Self::Failed),
            "archived" => Ok(Self::Archived),
            other => Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("invalid backup run status '{other}'"),
            )),
        }
    }
}

pub(crate) const fn driver_as_str(driver: BackupDriver) -> &'static str {
    match driver {
        BackupDriver::Postgres => "postgres",
        BackupDriver::VolumeDir => "volume_dir",
    }
}

pub(crate) fn parse_driver(raw: &str) -> Result<BackupDriver, AppError> {
    match raw.trim() {
        "postgres" => Ok(BackupDriver::Postgres),
        "volume_dir" => Ok(BackupDriver::VolumeDir),
        other => Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid backup driver '{other}'"),
        )),
    }
}

pub(crate) const fn dest_kind_as_str(kind: BackupDestKind) -> &'static str {
    match kind {
        BackupDestKind::S3Worm => "s3_worm",
        BackupDestKind::LocalNfs => "local_nfs",
    }
}

pub(crate) fn parse_dest_kind(raw: &str) -> Result<BackupDestKind, AppError> {
    match raw.trim() {
        "s3_worm" => Ok(BackupDestKind::S3Worm),
        "local_nfs" => Ok(BackupDestKind::LocalNfs),
        other => Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid backup dest_kind '{other}'"),
        )),
    }
}

/// Public DTO representing a row in `backup_policies`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupPolicyDto {
    pub id: PolicyId,
    pub workspace_id: WorkspaceId,
    pub node_id: NodeId,
    pub name: String,
    pub driver: BackupDriver,
    pub target_path_or_db: String,
    pub secret_ref: String,
    pub x25519_public_key: String,
    pub dest_kind: BackupDestKind,
    pub dest_uri: String,
    pub cron_expr: String,
    pub retention_count: i32,
    pub enabled: bool,
    pub next_run_at: DateTime<Utc>,
    pub locked_until: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

/// Public DTO representing a row in `backup_runs`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupRunDto {
    pub id: BackupRunId,
    pub workspace_id: WorkspaceId,
    pub policy_id: PolicyId,
    pub node_id: NodeId,
    pub trigger_kind: BackupTriggerKind,
    pub status: BackupRunStatus,
    pub artifact_uri: Option<String>,
    pub sha256_manifest: Option<String>,
    pub bytes_uncompressed: Option<i64>,
    pub bytes_compressed: Option<i64>,
    pub error_message: Option<String>,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
}

/// Timeout-protected (`15s`) Group 8 policy CRUD and run ledger REST routes.
pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/backups/policies",
            get(policies::list_policies).post(policies::create_policy),
        )
        .route(
            "/api/v1/backups/policies/{id}",
            get(policies::get_policy)
                .put(policies::update_policy)
                .delete(policies::delete_policy),
        )
        .route("/api/v1/backups/runs", get(runs::list_runs))
        .route("/api/v1/backups/runs/{id}", get(runs::get_run))
}

/// Long-running (`300s`-timeout) Group 8 backup/verify/restore trigger routes.
pub fn long_ops_router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/backups/policies/{id}/trigger",
            post(policies::trigger_policy),
        )
        .route("/api/v1/backups/runs/{id}/verify", post(verify::verify_run))
        .route(
            "/api/v1/backups/runs/{id}/restore",
            post(restore::restore_run),
        )
}

/// Spawns the `FOR UPDATE SKIP LOCKED` backup cron scheduler & retention worker.
pub fn spawn_workers(state: &AppState) -> Vec<JoinHandle<()>> {
    vec![scheduler::spawn_scheduler_worker(
        state.clone(),
        state.config.timings.backup_scheduler_interval,
        state.shutdown.child_token(),
    )]
}
