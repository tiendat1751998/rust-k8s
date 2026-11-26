//! Automation playbooks CRUD & manual trigger handlers (`/api/v1/automation/playbooks*`).

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use common::{DomainError, ErrorCode, PageCursor, PlaybookId, clamp_limit};
use sqlx::{Postgres, QueryBuilder};

use crate::AppState;
use crate::alerts::rule_validation::map_json_rejection;
use crate::approvals::{
    ACTION_PLAYBOOK_TRIGGER, canonical_payload_sha256, consume_four_eyes_defer_audit_in_tx,
};
use crate::auth::profile::ClientIp;
use crate::auth::rbac::{AuthUser, WorkspaceContext, WorkspaceRole};
use crate::automation::dispatch::execute_playbook_command;
use crate::backups::BackupTriggerKind;
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::{ok_json, paginated_json};
use crate::inventory::hosts::escape_ilike_pattern;

pub use super::playbook_validation::{
    CreatePlaybookRequest, DEFAULT_COOLDOWN_SECS, ListPlaybooksQuery, MAX_COOLDOWN_SECS,
    MIN_COOLDOWN_SECS, PlaybookCommand, PlaybookDto, PlaybookTriggerKind, UpdatePlaybookRequest,
    ValidatedPlaybookInput, validate_create_playbook_request,
};
use super::playbook_validation::{
    PLAYBOOK_COLUMNS, row_to_playbook_dto, validate_playbook_name, validate_trigger_filter,
};

/// `GET /api/v1/automation/playbooks` (`viewer+`).
#[tracing::instrument(skip(state, query), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn list_playbooks(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    Query(query): Query<ListPlaybooksQuery>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Viewer)?;
    let limit = clamp_limit(query.limit)?;
    let trigger_kind = query
        .trigger_kind
        .as_deref()
        .map(str::parse::<PlaybookTriggerKind>)
        .transpose()?;
    let cursor = match query.cursor.as_deref() {
        Some(raw) => {
            let dec = PageCursor::decode(raw)?;
            let ts = dec.ts.ok_or_else(|| {
                DomainError::InvalidCursor("cursor missing created_at timestamp".to_owned())
            })?;
            Some((ts, dec.id))
        }
        None => None,
    };
    let search = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(escape_ilike_pattern);

    let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(format!(
        "SELECT {PLAYBOOK_COLUMNS} FROM automation_playbooks WHERE workspace_id = "
    ));
    qb.push_bind(ws.workspace_id.as_uuid());
    if let Some(kind) = trigger_kind {
        qb.push(" AND trigger_kind = ");
        qb.push_bind(kind.as_str());
    }
    if let Some(enabled) = query.enabled {
        qb.push(" AND enabled = ");
        qb.push_bind(enabled);
    }
    if let Some(ref pat) = search {
        qb.push(" AND name ILIKE ");
        qb.push_bind(pat.as_str());
        qb.push(" ESCAPE '\\'");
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
        items.push(row_to_playbook_dto(&row)?);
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

/// `GET /api/v1/automation/playbooks/{id}` (`viewer+`).
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, playbook_id = %raw_id))]
pub async fn get_playbook(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    Path(raw_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Viewer)?;
    let playbook_id: PlaybookId = raw_id.parse()?;
    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let sql = format!(
        "SELECT {PLAYBOOK_COLUMNS} FROM automation_playbooks WHERE id = $1 AND workspace_id = $2"
    );
    let row = sqlx::query(&sql)
        .bind(playbook_id.as_uuid())
        .bind(ws.workspace_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AppError::new(ErrorCode::NotFound, "automation playbook not found"))?;
    tx.commit().await?;
    Ok(ok_json(&req_id, row_to_playbook_dto(&row)?))
}

/// `POST /api/v1/automation/playbooks` (`admin`).
#[tracing::instrument(skip(state, payload), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn create_playbook(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    auth: AuthUser,
    ws: WorkspaceContext,
    payload: Result<Json<CreatePlaybookRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Admin)?;
    let req = map_json_rejection(payload)?;
    let valid = validate_create_playbook_request(&req)?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let sql = format!(
        "INSERT INTO automation_playbooks \
         (workspace_id, name, trigger_kind, trigger_filter, compiled_command, pre_approved, enabled, next_run_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
         RETURNING {PLAYBOOK_COLUMNS}"
    );
    let row = sqlx::query(&sql)
        .bind(ws.workspace_id.as_uuid())
        .bind(&valid.name)
        .bind(valid.trigger_kind.as_str())
        .bind(sqlx::types::Json(&valid.trigger_filter))
        .bind(sqlx::types::Json(&valid.compiled_command))
        .bind(valid.pre_approved)
        .bind(valid.enabled)
        .bind(valid.next_run_at)
        .fetch_one(&mut *tx)
        .await?;

    let dto = row_to_playbook_dto(&row)?;
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "automation.playbook.created",
            target_type: "automation_playbook",
            target_id: &dto.id.to_string(),
            metadata: serde_json::json!({
                "name": dto.name,
                "trigger_kind": dto.trigger_kind,
                "command_kind": dto.compiled_command.kind_name(),
                "pre_approved": dto.pre_approved,
            }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok((StatusCode::CREATED, ok_json(&req_id, dto)))
}

/// `PUT /api/v1/automation/playbooks/{id}` (`admin`).
#[tracing::instrument(skip(state, payload), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, playbook_id = %raw_id))]
pub async fn update_playbook(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    auth: AuthUser,
    ws: WorkspaceContext,
    Path(raw_id): Path<String>,
    payload: Result<Json<UpdatePlaybookRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Admin)?;
    let playbook_id: PlaybookId = raw_id.parse()?;
    let req = map_json_rejection(payload)?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let fetch_sql = format!(
        "SELECT {PLAYBOOK_COLUMNS} FROM automation_playbooks WHERE id = $1 AND workspace_id = $2 FOR UPDATE"
    );
    let Some(existing_row) = sqlx::query(&fetch_sql)
        .bind(playbook_id.as_uuid())
        .bind(ws.workspace_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?
    else {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::NotFound,
            "automation playbook not found",
        ));
    };
    let cur = row_to_playbook_dto(&existing_row)?;

    let name = validate_playbook_name(req.name.as_deref().unwrap_or(&cur.name))?;
    let trigger_kind = match req.trigger_kind.as_deref() {
        Some(raw) => raw.parse::<PlaybookTriggerKind>()?,
        None => cur.trigger_kind,
    };
    let compiled_command = match req.compiled_command {
        Some(val) => PlaybookCommand::parse_and_validate(&val)?,
        None => cur.compiled_command,
    };
    let merged_filter = req
        .trigger_filter
        .unwrap_or_else(|| cur.trigger_filter.clone());
    let (trigger_filter, computed_next) =
        validate_trigger_filter(trigger_kind, merged_filter, req.cron_expr.as_deref())?;
    let pre_approved = req.pre_approved.unwrap_or(cur.pre_approved);
    let enabled = req.enabled.unwrap_or(cur.enabled);
    let next_run_at = match trigger_kind {
        PlaybookTriggerKind::Cron => {
            let cron_changed = trigger_filter.get("cron_expr")
                != cur.trigger_filter.get("cron_expr")
                || cur.trigger_kind != PlaybookTriggerKind::Cron
                || (!cur.enabled && enabled);
            if cron_changed || cur.next_run_at.is_none() {
                computed_next
            } else {
                cur.next_run_at
            }
        }
        PlaybookTriggerKind::Incident | PlaybookTriggerKind::NodeOffline => None,
    };

    let update_sql = format!(
        "UPDATE automation_playbooks \
         SET name = $3, trigger_kind = $4, trigger_filter = $5, compiled_command = $6, \
             pre_approved = $7, enabled = $8, next_run_at = $9 \
         WHERE id = $1 AND workspace_id = $2 \
         RETURNING {PLAYBOOK_COLUMNS}"
    );
    let updated_row = sqlx::query(&update_sql)
        .bind(playbook_id.as_uuid())
        .bind(ws.workspace_id.as_uuid())
        .bind(&name)
        .bind(trigger_kind.as_str())
        .bind(sqlx::types::Json(&trigger_filter))
        .bind(sqlx::types::Json(&compiled_command))
        .bind(pre_approved)
        .bind(enabled)
        .bind(next_run_at)
        .fetch_one(&mut *tx)
        .await?;

    let dto = row_to_playbook_dto(&updated_row)?;
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "automation.playbook.updated",
            target_type: "automation_playbook",
            target_id: &dto.id.to_string(),
            metadata: serde_json::json!({
                "enabled": dto.enabled,
                "pre_approved": dto.pre_approved,
                "trigger_kind": dto.trigger_kind,
            }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok(ok_json(&req_id, dto))
}

/// `DELETE /api/v1/automation/playbooks/{id}` (`admin`).
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, playbook_id = %raw_id))]
pub async fn delete_playbook(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    auth: AuthUser,
    ws: WorkspaceContext,
    Path(raw_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Admin)?;
    let playbook_id: PlaybookId = raw_id.parse()?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let deleted_name: Option<String> = sqlx::query_scalar(
        "DELETE FROM automation_playbooks WHERE id = $1 AND workspace_id = $2 RETURNING name",
    )
    .bind(playbook_id.as_uuid())
    .bind(ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;

    let Some(name) = deleted_name else {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::NotFound,
            "automation playbook not found",
        ));
    };
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "automation.playbook.deleted",
            target_type: "automation_playbook",
            target_id: &playbook_id.to_string(),
            metadata: serde_json::json!({ "name": name }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok(ok_json(
        &req_id,
        serde_json::json!({ "id": playbook_id, "deleted": true }),
    ))
}

/// `POST /api/v1/automation/playbooks/{id}/trigger` (`operator+`) — Executes typed command outside DB TX.
#[tracing::instrument(skip(state, headers), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, playbook_id = %raw_id))]
pub async fn trigger_playbook(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    auth: AuthUser,
    ws: WorkspaceContext,
    headers: HeaderMap,
    Path(raw_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Operator)?;
    let playbook_id: PlaybookId = raw_id.parse()?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let sql = format!(
        "SELECT {PLAYBOOK_COLUMNS} FROM automation_playbooks WHERE id = $1 AND workspace_id = $2 FOR UPDATE"
    );
    let Some(row) = sqlx::query(&sql)
        .bind(playbook_id.as_uuid())
        .bind(ws.workspace_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?
    else {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::NotFound,
            "automation playbook not found",
        ));
    };
    let playbook = row_to_playbook_dto(&row)?;
    if !playbook.enabled || !playbook.pre_approved {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "automation playbook must be enabled and pre_approved before triggering",
        ));
    }
    let updated = sqlx::query(
        "UPDATE automation_playbooks SET last_triggered_at = now() \
         WHERE id = $1 AND workspace_id = $2 AND enabled = true AND pre_approved = true",
    )
    .bind(playbook_id.as_uuid())
    .bind(ws.workspace_id.as_uuid())
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() != 1 {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "automation playbook must be enabled and pre_approved before triggering",
        ));
    }
    let payload_sha256 =
        canonical_payload_sha256(&serde_json::json!({ "playbook_id": playbook_id }));
    let four_eyes_audit = consume_four_eyes_defer_audit_in_tx(
        &mut tx,
        &state,
        ws.workspace_id,
        auth.user_id,
        req_id.as_uuid(),
        ip_addr,
        &headers,
        ACTION_PLAYBOOK_TRIGGER,
        &playbook_id.to_string(),
        &payload_sha256,
        false,
    )
    .await?;
    if let Some(audit) = four_eyes_audit {
        audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await?;
    }
    tx.commit().await?;

    let state_bg = state.clone();
    let ws_id = ws.workspace_id;
    let actor_uid = auth.user_id;
    let req_id_bg = req_id.clone();
    let pb_id = playbook.id;
    let pb_name = playbook.name.clone();
    let pb_cmd = playbook.compiled_command.clone();
    let outcome = tokio::spawn(async move {
        execute_playbook_command(
            &state_bg,
            ws_id,
            Some(actor_uid),
            Some(&req_id_bg),
            ip_addr,
            pb_id,
            &pb_name,
            "manual",
            BackupTriggerKind::Manual,
            &pb_cmd,
        )
        .await
    })
    .await
    .map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("playbook trigger task failed: {err}"),
        )
    })??;
    Ok(ok_json(&req_id, outcome))
}
