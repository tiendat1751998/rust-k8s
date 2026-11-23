//! Backup policy request payloads, boundary validators, and SQLx row mappers.

use chrono::{DateTime, Utc};
use common::{
    BackupDestKind, BackupDriver, BackupRunId, ErrorCode, NodeId, PolicyId, SecretRefName,
    WorkspaceId,
};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use crate::backups::{
    BackupPolicyDto, BackupRunDto, parse_dest_kind, parse_driver, validate_cron_expr,
    validate_dest_uri, validate_policy_name, validate_target_path_or_db,
    validate_x25519_public_key,
};
use crate::error::AppError;

const DEFAULT_RETENTION_COUNT: i32 = 14;
const MAX_RETENTION_COUNT: i32 = 10_000;
pub(crate) const POLICY_COLUMNS: &str = "id, workspace_id, node_id, name, driver, target_path_or_db, \
    secret_ref, x25519_public_key, dest_kind, dest_uri, cron_expr, retention_count, \
    enabled, next_run_at, locked_until, created_at";

/// Request payload for `POST /api/v1/backups/policies`.
#[derive(Debug, Clone, Deserialize)]
pub struct CreateBackupPolicyRequest {
    pub node_id: NodeId,
    pub name: String,
    pub driver: BackupDriver,
    pub target_path_or_db: String,
    pub secret_ref: String,
    pub x25519_public_key: String,
    pub dest_kind: BackupDestKind,
    pub dest_uri: String,
    pub cron_expr: String,
    #[serde(default)]
    pub retention_count: Option<i32>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

/// Request payload for `PUT /api/v1/backups/policies/{id}`.
#[derive(Debug, Clone, Deserialize)]
pub struct UpdateBackupPolicyRequest {
    #[serde(default)]
    pub node_id: Option<NodeId>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub driver: Option<BackupDriver>,
    #[serde(default)]
    pub target_path_or_db: Option<String>,
    #[serde(default)]
    pub secret_ref: Option<String>,
    #[serde(default)]
    pub x25519_public_key: Option<String>,
    #[serde(default)]
    pub dest_kind: Option<BackupDestKind>,
    #[serde(default)]
    pub dest_uri: Option<String>,
    #[serde(default)]
    pub cron_expr: Option<String>,
    #[serde(default)]
    pub retention_count: Option<i32>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct ValidatedPolicyInput {
    pub node_id: NodeId,
    pub name: String,
    pub driver: BackupDriver,
    pub target_path_or_db: String,
    pub secret_ref: SecretRefName,
    pub x25519_public_key: String,
    pub dest_kind: BackupDestKind,
    pub dest_uri: String,
    pub cron_expr: String,
    pub retention_count: i32,
    pub enabled: bool,
    pub next_run_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
pub struct ListPoliciesQuery {
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<u16>,
    #[serde(default)]
    pub node_id: Option<NodeId>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[derive(Debug, Serialize)]
pub struct DeletedPolicyResponse {
    pub deleted: bool,
    pub id: PolicyId,
}

/// Validates every policy invariant at API boundary (`^env:[A-Z0-9_]+$`, non-PEM pubkey, `retention >= 1`, cron).
pub fn validate_create_policy_request(
    req: &CreateBackupPolicyRequest,
) -> Result<ValidatedPolicyInput, AppError> {
    let name = validate_policy_name(&req.name)?;
    let target_path_or_db = validate_target_path_or_db(req.driver, &req.target_path_or_db)?;
    let secret_ref = SecretRefName::parse(&req.secret_ref)?;
    let x25519_public_key = validate_x25519_public_key(&req.x25519_public_key)?;
    let dest_uri = validate_dest_uri(req.dest_kind, &req.dest_uri)?;
    let schedule = validate_cron_expr(&req.cron_expr)?;
    let next_run_at = schedule.next_after(Utc::now())?;
    let retention_count = req.retention_count.unwrap_or(DEFAULT_RETENTION_COUNT);
    if !(1..=MAX_RETENTION_COUNT).contains(&retention_count) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("retention_count must be between 1 and {MAX_RETENTION_COUNT}"),
        ));
    }

    Ok(ValidatedPolicyInput {
        node_id: req.node_id,
        name,
        driver: req.driver,
        target_path_or_db,
        secret_ref,
        x25519_public_key,
        dest_kind: req.dest_kind,
        dest_uri,
        cron_expr: req.cron_expr.trim().to_owned(),
        retention_count,
        enabled: req.enabled.unwrap_or(true),
        next_run_at,
    })
}

pub(crate) fn row_to_policy_dto(row: &sqlx::postgres::PgRow) -> Result<BackupPolicyDto, AppError> {
    let driver_raw: String = row.try_get("driver")?;
    let dest_raw: String = row.try_get("dest_kind")?;
    Ok(BackupPolicyDto {
        id: PolicyId::from(row.try_get::<Uuid, _>("id")?),
        workspace_id: WorkspaceId::from(row.try_get::<Uuid, _>("workspace_id")?),
        node_id: NodeId::from(row.try_get::<Uuid, _>("node_id")?),
        name: row.try_get("name")?,
        driver: parse_driver(&driver_raw)?,
        target_path_or_db: row.try_get("target_path_or_db")?,
        secret_ref: row.try_get("secret_ref")?,
        x25519_public_key: row.try_get("x25519_public_key")?,
        dest_kind: parse_dest_kind(&dest_raw)?,
        dest_uri: row.try_get("dest_uri")?,
        cron_expr: row.try_get("cron_expr")?,
        retention_count: row.try_get("retention_count")?,
        enabled: row.try_get("enabled")?,
        next_run_at: row.try_get("next_run_at")?,
        locked_until: row.try_get("locked_until")?,
        created_at: row.try_get("created_at")?,
    })
}

pub(crate) fn row_to_run_dto(row: &sqlx::postgres::PgRow) -> Result<BackupRunDto, AppError> {
    let trigger_raw: String = row.try_get("trigger_kind")?;
    let status_raw: String = row.try_get("status")?;
    Ok(BackupRunDto {
        id: BackupRunId::from(row.try_get::<Uuid, _>("id")?),
        workspace_id: WorkspaceId::from(row.try_get::<Uuid, _>("workspace_id")?),
        policy_id: PolicyId::from(row.try_get::<Uuid, _>("policy_id")?),
        node_id: NodeId::from(row.try_get::<Uuid, _>("node_id")?),
        trigger_kind: trigger_raw.parse()?,
        status: status_raw.parse()?,
        artifact_uri: row.try_get("artifact_uri")?,
        sha256_manifest: row.try_get("sha256_manifest")?,
        bytes_uncompressed: row.try_get("bytes_uncompressed")?,
        bytes_compressed: row.try_get("bytes_compressed")?,
        error_message: row.try_get("error_message")?,
        started_at: row.try_get("started_at")?,
        finished_at: row.try_get("finished_at")?,
    })
}
