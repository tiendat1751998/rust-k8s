//! CRUD handlers for `/api/v1/backups/policies` (`/{id}`) and manual trigger.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use chrono::{DateTime, Datelike, Duration, Timelike, Utc};
use common::{
    BackupDestKind, BackupDriver, BackupRunId, DomainError, ErrorCode, NodeId, PageCursor,
    PolicyId, SecretRefName, WorkspaceId, clamp_limit,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{Postgres, QueryBuilder, Row};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::AppState;
use crate::approvals::{
    ACTION_BACKUP_POLICY_DELETE, canonical_payload_sha256, consume_four_eyes_defer_audit_in_tx,
};
use crate::auth::profile::ClientIp;
use crate::auth::rbac::{AuthUser, StepUpVerified, WorkspaceContext, WorkspaceRole};
use crate::backups::runs::dispatch_backup_policy;
use crate::backups::{
    BackupPolicyDto, BackupRunDto, BackupTriggerKind, dest_kind_as_str, driver_as_str,
    parse_dest_kind, parse_driver,
};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::{ok_json, paginated_json};

async fn ensure_node_in_workspace(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    workspace_id: WorkspaceId,
    node_id: NodeId,
) -> Result<(), AppError> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM nodes WHERE id = $1 AND workspace_id = $2)",
    )
    .bind(node_id.as_uuid())
    .bind(workspace_id.as_uuid())
    .fetch_one(&mut **tx)
    .await?;
    if !exists {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "target node does not exist in active workspace",
        ));
    }
    Ok(())
}

/// `GET /api/v1/backups/policies` (`viewer+`).
#[tracing::instrument(skip(state, query), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn list_policies(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    Query(query): Query<ListPoliciesQuery>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Viewer)?;
    let limit = clamp_limit(query.limit)?;
    let cursor = match query.cursor.as_deref() {
        Some(raw) => {
            let decoded = PageCursor::decode(raw)?;
            let ts = decoded.ts.ok_or_else(|| {
                DomainError::InvalidCursor("cursor missing created_at timestamp".to_owned())
            })?;
            Some((ts, decoded.id))
        }
        None => None,
    };

    let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(format!(
        "SELECT {POLICY_COLUMNS} FROM backup_policies WHERE workspace_id = "
    ));
    qb.push_bind(ws.workspace_id.as_uuid());

    if let Some(nid) = query.node_id {
        qb.push(" AND node_id = ");
        qb.push_bind(nid.as_uuid());
    }
    if let Some(enabled) = query.enabled {
        qb.push(" AND enabled = ");
        qb.push_bind(enabled);
    }
    if let Some((cur_ts, cur_id)) = cursor {
        qb.push(" AND (created_at, id) < (");
        qb.push_bind(cur_ts);
        qb.push(", ");
        qb.push_bind(cur_id);
        qb.push(")");
    }

    qb.push(" ORDER BY created_at DESC, id DESC LIMIT ");
    qb.push_bind(i64::from(limit) + 1);

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let rows = qb.build().fetch_all(&mut *tx).await?;
    tx.commit().await?;

    let has_more = rows.len() > usize::from(limit);
    let mut items = Vec::with_capacity(rows.len().min(usize::from(limit)));
    for row in rows.into_iter().take(usize::from(limit)) {
        items.push(row_to_policy_dto(&row)?);
    }
    let next_cursor = if has_more {
        items
            .last()
            .map(|p| {
                PageCursor {
                    ts: Some(p.created_at),
                    sort_key: None,
                    id: p.id.as_uuid(),
                }
                .encode()
            })
            .transpose()?
    } else {
        None
    };

    Ok(paginated_json(&req_id, items, next_cursor, has_more, limit))
}

/// `GET /api/v1/backups/policies/{id}` (`viewer+`).
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, policy_id = %policy_id))]
pub async fn get_policy(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    Path(policy_id): Path<PolicyId>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Viewer)?;
    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let query =
        format!("SELECT {POLICY_COLUMNS} FROM backup_policies WHERE id = $1 AND workspace_id = $2");
    let row = sqlx::query(&query)
        .bind(policy_id.as_uuid())
        .bind(ws.workspace_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AppError::new(ErrorCode::NotFound, "backup policy not found"))?;
    tx.commit().await?;
    Ok(ok_json(&req_id, row_to_policy_dto(&row)?))
}

/// `POST /api/v1/backups/policies` (`admin`).
#[tracing::instrument(skip(state, req), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn create_policy(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    ClientIp(ip_addr): ClientIp,
    Json(req): Json<CreateBackupPolicyRequest>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Admin)?;
    let valid = validate_create_policy_request(&req)?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    ensure_node_in_workspace(&mut tx, ws.workspace_id, valid.node_id).await?;

    let policy_id = PolicyId::new_v4();
    let sql = format!(
        "INSERT INTO backup_policies \
         (id, workspace_id, node_id, name, driver, target_path_or_db, secret_ref, \
          x25519_public_key, dest_kind, dest_uri, cron_expr, retention_count, enabled, next_run_at) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) \
         RETURNING {POLICY_COLUMNS}"
    );
    let row = sqlx::query(&sql)
        .bind(policy_id.as_uuid())
        .bind(ws.workspace_id.as_uuid())
        .bind(valid.node_id.as_uuid())
        .bind(&valid.name)
        .bind(driver_as_str(valid.driver))
        .bind(&valid.target_path_or_db)
        .bind(valid.secret_ref.as_str())
        .bind(&valid.x25519_public_key)
        .bind(dest_kind_as_str(valid.dest_kind))
        .bind(&valid.dest_uri)
        .bind(&valid.cron_expr)
        .bind(valid.retention_count)
        .bind(valid.enabled)
        .bind(valid.next_run_at)
        .fetch_one(&mut *tx)
        .await?;

    let dto = row_to_policy_dto(&row)?;
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "backup_policy.created",
            target_type: "backup_policy",
            target_id: &dto.id.to_string(),
            metadata: json!({
                "name": dto.name,
                "driver": dto.driver,
                "dest_kind": dto.dest_kind,
                "retention_count": dto.retention_count,
            }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok((StatusCode::CREATED, ok_json(&req_id, dto)))
}

/// `PUT /api/v1/backups/policies/{id}` (`admin`).
#[tracing::instrument(skip(state, req), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, policy_id = %policy_id))]
pub async fn update_policy(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    ClientIp(ip_addr): ClientIp,
    Path(policy_id): Path<PolicyId>,
    Json(req): Json<UpdateBackupPolicyRequest>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Admin)?;
    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let fetch_sql = format!(
        "SELECT {POLICY_COLUMNS} FROM backup_policies WHERE id = $1 AND workspace_id = $2 FOR UPDATE"
    );
    let existing = row_to_policy_dto(
        &sqlx::query(&fetch_sql)
            .bind(policy_id.as_uuid())
            .bind(ws.workspace_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(|| AppError::new(ErrorCode::NotFound, "backup policy not found"))?,
    )?;

    let merged = CreateBackupPolicyRequest {
        node_id: req.node_id.unwrap_or(existing.node_id),
        name: req.name.unwrap_or_else(|| existing.name.clone()),
        driver: req.driver.unwrap_or(existing.driver),
        target_path_or_db: req
            .target_path_or_db
            .unwrap_or_else(|| existing.target_path_or_db.clone()),
        secret_ref: req
            .secret_ref
            .unwrap_or_else(|| existing.secret_ref.clone()),
        x25519_public_key: req
            .x25519_public_key
            .unwrap_or_else(|| existing.x25519_public_key.clone()),
        dest_kind: req.dest_kind.unwrap_or(existing.dest_kind),
        dest_uri: req.dest_uri.unwrap_or_else(|| existing.dest_uri.clone()),
        cron_expr: req.cron_expr.unwrap_or_else(|| existing.cron_expr.clone()),
        retention_count: Some(req.retention_count.unwrap_or(existing.retention_count)),
        enabled: Some(req.enabled.unwrap_or(existing.enabled)),
    };
    let valid = validate_create_policy_request(&merged)?;
    ensure_node_in_workspace(&mut tx, ws.workspace_id, valid.node_id).await?;

    let next_run_at =
        if valid.cron_expr != existing.cron_expr || (!existing.enabled && valid.enabled) {
            next_cron_after(&valid.cron_expr, Utc::now())?
        } else {
            existing.next_run_at
        };

    let update_sql = format!(
        "UPDATE backup_policies SET \
            node_id = $3, name = $4, driver = $5, target_path_or_db = $6, secret_ref = $7, \
            x25519_public_key = $8, dest_kind = $9, dest_uri = $10, cron_expr = $11, \
            retention_count = $12, enabled = $13, next_run_at = $14 \
         WHERE id = $1 AND workspace_id = $2 RETURNING {POLICY_COLUMNS}"
    );
    let updated = row_to_policy_dto(
        &sqlx::query(&update_sql)
            .bind(policy_id.as_uuid())
            .bind(ws.workspace_id.as_uuid())
            .bind(valid.node_id.as_uuid())
            .bind(&valid.name)
            .bind(driver_as_str(valid.driver))
            .bind(&valid.target_path_or_db)
            .bind(valid.secret_ref.as_str())
            .bind(&valid.x25519_public_key)
            .bind(dest_kind_as_str(valid.dest_kind))
            .bind(&valid.dest_uri)
            .bind(&valid.cron_expr)
            .bind(valid.retention_count)
            .bind(valid.enabled)
            .bind(next_run_at)
            .fetch_one(&mut *tx)
            .await?,
    )?;

    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "backup_policy.updated",
            target_type: "backup_policy",
            target_id: &updated.id.to_string(),
            metadata: json!({ "enabled": updated.enabled, "retention_count": updated.retention_count }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok(ok_json(&req_id, updated))
}

/// `DELETE /api/v1/backups/policies/{id}` (`admin` + `StepUpVerified` + optional 4-Eyes).
#[tracing::instrument(skip(state, headers), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, policy_id = %policy_id))]
pub async fn delete_policy(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    ClientIp(ip_addr): ClientIp,
    headers: HeaderMap,
    Path(policy_id): Path<PolicyId>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Admin)?;
    let policy_target = policy_id.to_string();
    StepUpVerified::peek_for_action_from_headers(
        &state.ephemeral_tokens,
        &headers,
        auth.user_id,
        ws.workspace_id,
        Some((ACTION_BACKUP_POLICY_DELETE, &policy_target)),
    )
    .await?;

    // Total lock order: (1) backup_policies/backup_runs -> (2) change_requests -> (3) audit_chain_state.
    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let locked_policy: Option<uuid::Uuid> = sqlx::query_scalar(
        "SELECT id FROM backup_policies WHERE id = $1 AND workspace_id = $2 FOR UPDATE",
    )
    .bind(policy_id.as_uuid())
    .bind(ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    if locked_policy.is_none() {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::NotFound,
            "backup policy not found",
        ));
    }

    let has_runs: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM backup_runs WHERE policy_id = $1 AND workspace_id = $2)",
    )
    .bind(policy_id.as_uuid())
    .bind(ws.workspace_id.as_uuid())
    .fetch_one(&mut *tx)
    .await?;
    if has_runs {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            "cannot delete backup policy that has existing backup runs",
        ));
    }

    let payload_sha256 = canonical_payload_sha256(&json!({ "policy_id": policy_id }));
    let four_eyes_audit = consume_four_eyes_defer_audit_in_tx(
        &mut tx,
        &state,
        ws.workspace_id,
        auth.user_id,
        req_id.as_uuid(),
        ip_addr,
        &headers,
        ACTION_BACKUP_POLICY_DELETE,
        &policy_target,
        &payload_sha256,
        true,
    )
    .await?;

    let del_res = sqlx::query("DELETE FROM backup_policies WHERE id = $1 AND workspace_id = $2")
        .bind(policy_id.as_uuid())
        .bind(ws.workspace_id.as_uuid())
        .execute(&mut *tx)
        .await;
    let res = match del_res {
        Ok(r) => r,
        Err(sqlx::Error::Database(db_err)) if db_err.code().as_deref() == Some("23503") => {
            tx.rollback().await?;
            return Err(AppError::new(
                ErrorCode::Conflict,
                "cannot delete backup policy referenced by existing backup runs",
            ));
        }
        Err(err) => return Err(AppError::from(err)),
    };
    if res.rows_affected() == 0 {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::NotFound,
            "backup policy not found",
        ));
    }

    let _step_up = StepUpVerified::consume_for_action_from_headers(
        &state.ephemeral_tokens,
        &headers,
        auth.user_id,
        ws.workspace_id,
        Some((ACTION_BACKUP_POLICY_DELETE, &policy_target)),
    )
    .await?;

    if let Some(audit) = four_eyes_audit {
        audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await?;
    }
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: true,
            action: "backup_policy.deleted",
            target_type: "backup_policy",
            target_id: &policy_target,
            metadata: json!({}),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(ok_json(
        &req_id,
        DeletedPolicyResponse {
            deleted: true,
            id: policy_id,
        },
    ))
}

/// `POST /api/v1/backups/policies/{id}/trigger` (`operator+`).
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, policy_id = %policy_id))]
pub async fn trigger_policy(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    ClientIp(ip_addr): ClientIp,
    Path(policy_id): Path<PolicyId>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Operator)?;
    let run = dispatch_backup_policy(
        &state,
        ws.workspace_id,
        Some(auth.user_id),
        Some(&req_id),
        ip_addr,
        policy_id,
        BackupTriggerKind::Manual,
    )
    .await?;
    Ok(ok_json(&req_id, run))
}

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

pub fn validate_policy_name(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 120 || trimmed.chars().any(char::is_control) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "policy name must be 1..=120 non-control characters",
        ));
    }
    Ok(trimmed.to_owned())
}

pub fn validate_target_path_or_db(driver: BackupDriver, raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || trimmed.contains('\0')
        || trimmed.chars().any(char::is_control)
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "target_path_or_db must be a non-empty valid identifier or path",
        ));
    }
    match driver {
        BackupDriver::Postgres => {
            if trimmed.starts_with('-')
                || trimmed.contains("://")
                || trimmed
                    .chars()
                    .any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')))
            {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "postgres target_path_or_db must be a database name (use secret_ref env:VAR for DSN)",
                ));
            }
        }
        BackupDriver::VolumeDir => {
            if trimmed.split(['/', '\\']).any(|seg| seg == "..") {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "volume_dir target_path_or_db must not contain '..' path traversal",
                ));
            }
            if is_forbidden_system_dir(trimmed) {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "volume_dir target_path_or_db must not target protected system directories (/etc, /usr, /bin, /sbin, /boot, /root, /proc, /sys)",
                ));
            }
        }
        BackupDriver::Mysql | BackupDriver::Mongodb | BackupDriver::Valkey => {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "driver implementation pending Wave 6B/6C",
            ));
        }
    }
    Ok(trimmed.to_owned())
}

fn is_forbidden_system_dir(raw: &str) -> bool {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    let without_drive = if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        &trimmed[2..]
    } else {
        trimmed
    };
    let mut segs = without_drive
        .split(['/', '\\'])
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != ".");
    let Some(first) = segs.next() else {
        return true;
    };
    let lower = first.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "etc"
            | "usr"
            | "bin"
            | "sbin"
            | "boot"
            | "root"
            | "proc"
            | "sys"
            | "dev"
            | "lib"
            | "lib64"
            | "run"
            | "windows"
    ) {
        return true;
    }
    lower == "var"
        && segs
            .next()
            .is_some_and(|second| second.eq_ignore_ascii_case("run"))
}

pub fn validate_dest_uri(dest_kind: BackupDestKind, raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || trimmed.contains('\0')
        || trimmed.chars().any(char::is_control)
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "dest_uri must be a non-empty destination URI or path",
        ));
    }
    if trimmed.split(['/', '\\']).any(|seg| seg == "..") {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "dest_uri must not contain '..' segments",
        ));
    }
    match dest_kind {
        BackupDestKind::S3Worm => {
            let rest = trimmed.strip_prefix("s3://").ok_or_else(|| {
                AppError::new(
                    ErrorCode::InvalidInput,
                    "s3_worm dest_uri must start with s3://",
                )
            })?;
            let (bucket, _) = rest.split_once('/').unwrap_or((rest, ""));
            if bucket.len() < 3
                || bucket.len() > 63
                || !bucket
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.')
            {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "s3_worm dest_uri bucket name is invalid",
                ));
            }
        }
        BackupDestKind::LocalNfs => {
            if trimmed.contains("://") {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "local_nfs dest_uri must be a filesystem directory path, not a URL",
                ));
            }
            if is_forbidden_system_dir(trimmed) {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "local_nfs dest_uri must not target root or protected system directories",
                ));
            }
        }
    }
    Ok(trimmed.to_owned())
}

/// Validates a recipient `X25519` public key (rejects PEM private keys) and returns canonical hex.
pub fn validate_x25519_public_key(raw: &str) -> Result<String, AppError> {
    let bytes = parse_x25519_key_b32(raw, "x25519_public_key")?;
    Ok(hex::encode(*bytes))
}

/// Decodes a 32-byte `X25519` key from 64-char hex or base64 into `Zeroizing<[u8; 32]>`.
pub fn parse_x25519_key_b32(raw: &str, field_name: &str) -> Result<Zeroizing<[u8; 32]>, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains("BEGIN")
        || trimmed.contains("PRIVATE KEY")
        || trimmed.chars().any(char::is_control)
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("{field_name} must be a raw 32-byte hex or base64 X25519 key"),
        ));
    }

    let decoded = if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        hex::decode(trimmed).map_err(|_| {
            AppError::new(ErrorCode::InvalidInput, format!("invalid hex {field_name}"))
        })?
    } else if let Ok(bytes) = B64_STD.decode(trimmed) {
        bytes
    } else {
        B64_URL.decode(trimmed).map_err(|_| {
            AppError::new(
                ErrorCode::InvalidInput,
                format!("{field_name} must be 32-byte hex or base64"),
            )
        })?
    };

    if decoded.len() != 32 {
        let mut wiped = decoded;
        wiped.iter_mut().for_each(|b| *b = 0);
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("{field_name} must decode to exactly 32 bytes"),
        ));
    }

    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&decoded);
    let zeros = [0u8; 32];
    if bool::from(out.ct_eq(&zeros)) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("{field_name} must not be all-zero"),
        ));
    }
    Ok(out)
}

/// Parsed 5-field UTC cron schedule (`minute hour dom month dow`).
#[derive(Debug, Clone)]
pub struct CronSchedule {
    minutes: [bool; 60],
    hours: [bool; 24],
    dom: [bool; 32],
    dom_wildcard: bool,
    month: [bool; 13],
    dow: [bool; 7],
    dow_wildcard: bool,
}

impl CronSchedule {
    pub fn parse(expr: &str) -> Result<Self, AppError> {
        let parts: Vec<&str> = expr.split_whitespace().collect();
        if parts.len() != 5 {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "cron_expr must have exactly 5 whitespace-separated fields",
            ));
        }

        let mut minutes = [false; 60];
        let _min_wild = parse_cron_field(parts[0], 0, 59, &mut minutes)?;
        let mut hours = [false; 24];
        let _hour_wild = parse_cron_field(parts[1], 0, 23, &mut hours)?;
        let mut dom = [false; 32];
        let dom_wildcard = parse_cron_field(parts[2], 1, 31, &mut dom)?;
        let mut month = [false; 13];
        let _month_wild = parse_cron_field(parts[3], 1, 12, &mut month)?;
        let mut dow_raw = [false; 8];
        let dow_wildcard = parse_cron_field(parts[4], 0, 7, &mut dow_raw)?;
        let mut dow = [false; 7];
        dow.copy_from_slice(&dow_raw[..7]);
        dow[0] |= dow_raw[7];

        Ok(Self {
            minutes,
            hours,
            dom,
            dom_wildcard,
            month,
            dow,
            dow_wildcard,
        })
    }

    pub fn next_after(&self, after: DateTime<Utc>) -> Result<DateTime<Utc>, AppError> {
        let mut cur = after
            .with_second(0)
            .and_then(|dt| dt.with_nanosecond(0))
            .unwrap_or(after)
            + Duration::minutes(1);

        for _day_step in 0..1500 {
            let m = cur.month() as usize;
            let d = cur.day() as usize;
            let wd = cur.weekday().num_days_from_sunday() as usize;
            let day_ok = self.month[m]
                && if !self.dom_wildcard && !self.dow_wildcard {
                    self.dom[d] || self.dow[wd]
                } else {
                    self.dom[d] && self.dow[wd]
                };

            if day_ok {
                let start_h = cur.hour() as usize;
                let mut start_min = cur.minute() as usize;
                for h in start_h..24 {
                    if !self.hours[h] {
                        start_min = 0;
                        continue;
                    }
                    for (min, &enabled) in self.minutes.iter().enumerate().skip(start_min) {
                        if enabled {
                            return cur
                                .date_naive()
                                .and_hms_opt(h as u32, min as u32, 0)
                                .map(|ndt| DateTime::from_naive_utc_and_offset(ndt, Utc))
                                .ok_or_else(|| {
                                    AppError::new(ErrorCode::InternalError, "cron time overflow")
                                });
                        }
                    }
                    start_min = 0;
                }
            }

            cur = (cur + Duration::days(1))
                .date_naive()
                .and_hms_opt(0, 0, 0)
                .map(|ndt| DateTime::from_naive_utc_and_offset(ndt, Utc))
                .ok_or_else(|| AppError::new(ErrorCode::InternalError, "cron calendar overflow"))?;
        }

        Err(AppError::new(
            ErrorCode::InvalidInput,
            "cron_expr does not fire within 1500 days",
        ))
    }
}

fn parse_cron_field(
    field: &str,
    min: usize,
    max: usize,
    out: &mut [bool],
) -> Result<bool, AppError> {
    let trimmed = field.trim();
    if trimmed == "*" {
        out[min..=max].fill(true);
        return Ok(true);
    }

    for part in trimmed.split(',') {
        let (range_str, step) = match part.split_once('/') {
            Some((r, s)) => {
                let step = s.parse::<usize>().map_err(|_| {
                    AppError::new(ErrorCode::InvalidInput, "invalid cron step value")
                })?;
                if step == 0 {
                    return Err(AppError::new(
                        ErrorCode::InvalidInput,
                        "cron step must be >= 1",
                    ));
                }
                (r, step)
            }
            None => (part, 1),
        };

        let (start, end) = if range_str == "*" {
            (min, max)
        } else if let Some((a, b)) = range_str.split_once('-') {
            let start = parse_cron_num(a, min, max)?;
            let end = parse_cron_num(b, min, max)?;
            if start > end {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "cron range start exceeds end",
                ));
            }
            (start, end)
        } else {
            let val = parse_cron_num(range_str, min, max)?;
            (val, val)
        };

        let mut cur = start;
        while cur <= end {
            out[cur] = true;
            cur += step;
        }
    }

    if !out[min..=max].iter().any(|&v| v) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "cron field selects no valid values",
        ));
    }
    Ok(false)
}

fn parse_cron_num(raw: &str, min: usize, max: usize) -> Result<usize, AppError> {
    let v = raw
        .parse::<usize>()
        .map_err(|_| AppError::new(ErrorCode::InvalidInput, "invalid cron numeric field"))?;
    if v < min || v > max {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("cron value {v} out of range {min}..={max}"),
        ));
    }
    Ok(v)
}

pub fn validate_cron_expr(raw: &str) -> Result<CronSchedule, AppError> {
    CronSchedule::parse(raw)
}

pub fn next_cron_after(raw: &str, after: DateTime<Utc>) -> Result<DateTime<Utc>, AppError> {
    CronSchedule::parse(raw)?.next_after(after)
}

#[cfg(test)]
mod tests {
    use common::BackupDriver;

    use super::validate_target_path_or_db;

    #[test]
    fn volume_dir_rejects_system_directories_and_traversal() {
        for bad in [
            "/etc/cron.d",
            "/ETC/k8s-agent",
            "/usr/local/bin",
            "\\usr\\bin",
            "/bin/sh",
            "/sbin/init",
            "/boot/grub",
            "/root/.ssh",
            "/proc/1",
            "/sys/kernel",
            "/var/lib/../etc/passwd",
        ] {
            assert!(
                validate_target_path_or_db(BackupDriver::VolumeDir, bad).is_err(),
                "expected system/traversal path rejection for {bad}"
            );
        }
        assert!(
            validate_target_path_or_db(BackupDriver::VolumeDir, "/var/lib/postgresql/data").is_ok()
        );
        for pending in [
            BackupDriver::Mysql,
            BackupDriver::Mongodb,
            BackupDriver::Valkey,
        ] {
            let res = validate_target_path_or_db(pending, "app_db");
            assert_eq!(
                res.err()
                    .map(|e| (e.code(), e.message().contains("Wave 6B/6C"))),
                Some((common::ErrorCode::InvalidInput, true))
            );
        }
    }
}
