//! CRUD handlers for `/api/v1/backups/policies` (`/{id}`) and manual trigger.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use chrono::Utc;
use common::{DomainError, ErrorCode, NodeId, PageCursor, PolicyId, WorkspaceId, clamp_limit};
use serde_json::json;
use sqlx::{Postgres, QueryBuilder};

use crate::AppState;
use crate::approvals::{
    ACTION_BACKUP_POLICY_DELETE, canonical_payload_sha256, consume_four_eyes_defer_audit_in_tx,
};
use crate::auth::profile::ClientIp;
use crate::auth::rbac::{AuthUser, StepUpVerified, WorkspaceContext, WorkspaceRole};
use crate::backups::dispatch::dispatch_backup_policy;
use crate::backups::{BackupTriggerKind, dest_kind_as_str, driver_as_str, next_cron_after};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::{ok_json, paginated_json};

pub use crate::backups::dto::{
    CreateBackupPolicyRequest, DeletedPolicyResponse, ListPoliciesQuery, UpdateBackupPolicyRequest,
    ValidatedPolicyInput, validate_create_policy_request,
};
pub(crate) use crate::backups::dto::{POLICY_COLUMNS, row_to_policy_dto, row_to_run_dto};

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
