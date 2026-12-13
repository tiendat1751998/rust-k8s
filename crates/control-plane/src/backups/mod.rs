//! Zero-Knowledge `X25519` backups domain module (`Group 8`: `/api/v1/backups/*`, scheduler, S3 auditor verify & step-up restore).

pub mod backup_alerts;
pub mod cron_schedule;
pub mod gfs_retention;
pub mod net_guard;
pub mod policies;
pub mod policy_validation;
pub mod progress;
pub mod restore;
pub mod rollback;
pub mod runs;
pub mod s3_auditor;
pub mod scheduler;
pub mod storage_summary;
pub mod verify;

use core::fmt;
use core::str::FromStr;

use axum::Router;
use axum::routing::{get, post};
use chrono::{DateTime, Utc};
use common::{
    BackupDestKind, BackupDriver, BackupDriverOptions, BackupJobPhase, BackupRunId, ErrorCode,
    NodeId, PolicyId, RetentionPolicySpec, WorkspaceId,
};
use serde::{Deserialize, Serialize};
use tokio::task::JoinHandle;

use crate::AppState;
use crate::error::AppError;

pub use cron_schedule::{CronSchedule, next_cron_after, validate_cron_expr};
pub use policies::{
    CreateBackupPolicyHttpRequest, CreateBackupPolicyRequest, UpdateBackupPolicyRequest,
    parse_x25519_key_b32, validate_create_policy_request, validate_dest_uri,
    validate_docker_volume_name, validate_policy_name, validate_target_path_or_db,
    validate_x25519_public_key,
};
pub use progress::BackupJobRuntime;
pub use runs::dispatch_backup_policy;

/// Trigger origin persisted in `backup_runs.trigger_kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupTriggerKind {
    Cron,
    Manual,
    Verify,
    Restore,
    PreRestore,
}

impl BackupTriggerKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cron => "cron",
            Self::Manual => "manual",
            Self::Verify => "verify",
            Self::Restore => "restore",
            Self::PreRestore => "pre_restore",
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
            "pre_restore" => Ok(Self::PreRestore),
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
    driver.as_str()
}

pub(crate) fn parse_driver(raw: &str) -> Result<BackupDriver, AppError> {
    raw.parse::<BackupDriver>().map_err(AppError::from)
}

pub(crate) const fn dest_kind_as_str(kind: BackupDestKind) -> &'static str {
    match kind {
        BackupDestKind::S3Worm => "s3_worm",
        BackupDestKind::S3Standard => "s3_standard",
        BackupDestKind::LocalNfs => "local_nfs",
    }
}

pub(crate) fn parse_dest_kind(raw: &str) -> Result<BackupDestKind, AppError> {
    match raw.trim() {
        "s3_worm" => Ok(BackupDestKind::S3Worm),
        "s3_standard" => Ok(BackupDestKind::S3Standard),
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
    pub timeout_secs: i32,
    pub bwlimit_kbps: Option<i32>,
    pub auto_verify: bool,
    pub retention_policy: RetentionPolicySpec,
    pub driver_options: BackupDriverOptions,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub docker_volume_name: Option<String>,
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
    pub phase: BackupJobPhase,
    pub progress_bytes: i64,
    pub throughput_bps: Option<i64>,
    pub artifact_uri: Option<String>,
    pub sha256_manifest: Option<String>,
    pub bytes_uncompressed: Option<i64>,
    pub bytes_compressed: Option<i64>,
    pub error_message: Option<String>,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub verified_at: Option<DateTime<Utc>>,
    pub source_run_id: Option<BackupRunId>,
    pub pre_restore_run_id: Option<BackupRunId>,
    pub run_metadata: serde_json::Value,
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
        .route(
            "/api/v1/backups/storage/summary",
            get(storage_summary::get_storage_summary),
        )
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
        .route(
            "/api/v1/backups/runs/{id}/rollback",
            post(rollback::rollback_run),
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
