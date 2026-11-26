//! Alert rule CRUD handlers (`GET/POST/PUT/DELETE /api/v1/alerts/rules`) with workspace RLS & audit.

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use common::{DomainError, ErrorCode, PageCursor, RuleId, WorkspaceId, clamp_limit};
use sqlx::{Postgres, QueryBuilder, Row};

use crate::auth::profile::ClientIp;
use crate::auth::rbac::{AuthUser, WorkspaceContext, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::{ok_json, paginated_json};
use crate::inventory::hosts::escape_ilike_pattern;
use crate::{AlertSeverity, AppState};

use super::rule_validation::map_json_rejection;
pub use super::rule_validation::{
    AlertRuleDto, CreateAlertRuleRequest, ListRulesQuery, MAX_WINDOW_SECS, MIN_WINDOW_SECS,
    UpdateAlertRuleRequest, ValidatedRuleInput, merge_preserved_channel_secrets,
    redact_notify_channels, validate_rule_input,
};

fn map_rule_row(row: &sqlx::postgres::PgRow) -> Result<AlertRuleDto, AppError> {
    let target_scope: sqlx::types::Json<serde_json::Value> = row.try_get("target_scope")?;
    let notify_channels: sqlx::types::Json<serde_json::Value> = row.try_get("notify_channels")?;
    Ok(AlertRuleDto {
        id: RuleId::from_uuid(row.try_get("id")?),
        workspace_id: WorkspaceId::from_uuid(row.try_get("workspace_id")?),
        name: row.try_get("name")?,
        metric_name: row.try_get::<String, _>("metric_name")?.parse()?,
        operator: row.try_get::<String, _>("operator")?.parse()?,
        threshold: row.try_get("threshold")?,
        window_secs: row.try_get("window_secs")?,
        severity: row.try_get::<String, _>("severity")?.parse()?,
        target_scope: target_scope.0,
        notify_channels: redact_notify_channels(&notify_channels.0),
        silenced_until: row.try_get("silenced_until")?,
        enabled: row.try_get("enabled")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

/// `GET /api/v1/alerts/rules` (`viewer+`) — Cursor-paginated alert rules list (`limit <= 100`).
#[tracing::instrument(skip(state, query), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn list_rules(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    Query(query): Query<ListRulesQuery>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Viewer)?;
    let limit = clamp_limit(query.limit)?;
    let severity = query
        .severity
        .as_deref()
        .map(str::parse::<AlertSeverity>)
        .transpose()?;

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

    let search = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(escape_ilike_pattern);

    let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(
        "SELECT id, workspace_id, name, metric_name, operator, threshold, window_secs, \
                severity, target_scope, notify_channels, silenced_until, enabled, created_at, updated_at \
         FROM alert_rules WHERE workspace_id = ",
    );
    qb.push_bind(ws.workspace_id.as_uuid());

    if let Some(enabled) = query.enabled {
        qb.push(" AND enabled = ");
        qb.push_bind(enabled);
    }
    if let Some(sev) = severity {
        qb.push(" AND severity = ");
        qb.push_bind(sev.as_str());
    }
    if let Some(ref pat) = search {
        qb.push(" AND (name ILIKE ");
        qb.push_bind(pat.as_str());
        qb.push(" ESCAPE '\\' OR metric_name ILIKE ");
        qb.push_bind(pat.as_str());
        qb.push(" ESCAPE '\\')");
    }
    if let Some((cur_ts, cur_id)) = cursor {
        qb.push(" AND (created_at < ");
        qb.push_bind(cur_ts);
        qb.push(" OR (created_at = ");
        qb.push_bind(cur_ts);
        qb.push(" AND id < ");
        qb.push_bind(cur_id);
        qb.push("))");
    }
    qb.push(" ORDER BY created_at DESC, id DESC LIMIT ");
    qb.push_bind(i64::from(limit) + 1);

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let rows = qb.build().fetch_all(&mut *tx).await?;
    tx.commit().await?;

    let has_more = rows.len() > usize::from(limit);
    let mut items = Vec::with_capacity(rows.len().min(usize::from(limit)));
    for row in rows.into_iter().take(usize::from(limit)) {
        items.push(map_rule_row(&row)?);
    }

    let next_cursor = if has_more {
        items
            .last()
            .map(|last| {
                PageCursor {
                    ts: Some(last.created_at),
                    sort_key: None,
                    id: last.id.as_uuid(),
                }
                .encode()
            })
            .transpose()?
    } else {
        None
    };

    Ok(paginated_json(&req_id, items, next_cursor, has_more, limit))
}

/// `GET /api/v1/alerts/rules/{id}` (`viewer+`).
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, rule_id = %raw_id))]
pub async fn get_rule(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    Path(raw_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Viewer)?;
    let rule_id: RuleId = raw_id.parse()?;
    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let row = sqlx::query(
        "SELECT id, workspace_id, name, metric_name, operator, threshold, window_secs, \
                severity, target_scope, notify_channels, silenced_until, enabled, created_at, updated_at \
         FROM alert_rules WHERE id = $1 AND workspace_id = $2",
    )
    .bind(rule_id.as_uuid())
    .bind(ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;

    let Some(row) = row else {
        return Err(AppError::new(ErrorCode::NotFound, "alert rule not found"));
    };
    Ok(ok_json(&req_id, map_rule_row(&row)?))
}

/// `POST /api/v1/alerts/rules` (`operator+`).
#[tracing::instrument(skip(state, payload), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn create_rule(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    auth: AuthUser,
    ws: WorkspaceContext,
    payload: Result<Json<CreateAlertRuleRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Operator)?;
    let req = map_json_rejection(payload)?;
    let mut v = validate_rule_input(
        &req.name,
        &req.metric_name,
        &req.operator,
        req.threshold,
        req.window_secs,
        &req.severity,
        req.target_scope.unwrap_or_else(|| serde_json::json!({})),
        req.notify_channels.unwrap_or_else(|| serde_json::json!([])),
        req.silenced_until,
        req.enabled,
    )?;
    crate::crypto::encrypt_notify_channels_secrets(
        &state.crypto,
        ws.workspace_id,
        &mut v.notify_channels,
    )
    .await?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let row = sqlx::query(
        "INSERT INTO alert_rules \
         (workspace_id, name, metric_name, operator, threshold, window_secs, \
          severity, target_scope, notify_channels, silenced_until, enabled) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
         RETURNING id, workspace_id, name, metric_name, operator, threshold, window_secs, \
                   severity, target_scope, notify_channels, silenced_until, enabled, created_at, updated_at",
    )
    .bind(ws.workspace_id.as_uuid())
    .bind(&v.name)
    .bind(v.metric_name.as_str())
    .bind(v.operator.as_str())
    .bind(v.threshold)
    .bind(v.window_secs)
    .bind(v.severity.as_str())
    .bind(sqlx::types::Json(&v.target_scope))
    .bind(sqlx::types::Json(&v.notify_channels))
    .bind(v.silenced_until)
    .bind(v.enabled)
    .fetch_one(&mut *tx)
    .await?;

    let dto = map_rule_row(&row)?;
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "alert_rule.created",
            target_type: "alert_rule",
            target_id: &dto.id.to_string(),
            metadata: serde_json::json!({
                "name": dto.name,
                "metric_name": dto.metric_name,
                "window_secs": dto.window_secs,
                "severity": dto.severity,
            }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok((StatusCode::CREATED, ok_json(&req_id, dto)))
}

/// `PUT /api/v1/alerts/rules/{id}` (`operator+`).
#[tracing::instrument(skip(state, payload), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, rule_id = %raw_id))]
pub async fn update_rule(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    auth: AuthUser,
    ws: WorkspaceContext,
    Path(raw_id): Path<String>,
    payload: Result<Json<UpdateAlertRuleRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Operator)?;
    let rule_id: RuleId = raw_id.parse()?;
    let req = map_json_rejection(payload)?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let existing = sqlx::query(
        "SELECT id, workspace_id, name, metric_name, operator, threshold, window_secs, \
                severity, target_scope, notify_channels, silenced_until, enabled, created_at, updated_at \
         FROM alert_rules WHERE id = $1 AND workspace_id = $2 FOR UPDATE",
    )
    .bind(rule_id.as_uuid())
    .bind(ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;

    let Some(existing_row) = existing else {
        tx.rollback().await?;
        return Err(AppError::new(ErrorCode::NotFound, "alert rule not found"));
    };
    let raw_existing_channels = existing_row
        .try_get::<sqlx::types::Json<serde_json::Value>, _>("notify_channels")?
        .0;
    let prev_updated_at: chrono::DateTime<chrono::Utc> = existing_row.try_get("updated_at")?;
    let cur = map_rule_row(&existing_row)?;
    tx.commit().await?;

    let plain_existing_channels = crate::crypto::decrypt_notify_channels_secrets(
        &state.crypto,
        ws.workspace_id,
        &raw_existing_channels,
    )
    .await?;
    let merged_notify_channels = match req.notify_channels {
        Some(incoming) => merge_preserved_channel_secrets(&plain_existing_channels, incoming)?,
        None => plain_existing_channels,
    };

    let mut v = validate_rule_input(
        req.name.as_deref().unwrap_or(&cur.name),
        req.metric_name
            .as_deref()
            .unwrap_or(cur.metric_name.as_str()),
        req.operator.as_deref().unwrap_or(cur.operator.as_str()),
        req.threshold.unwrap_or(cur.threshold),
        req.window_secs.unwrap_or(cur.window_secs),
        req.severity.as_deref().unwrap_or(cur.severity.as_str()),
        req.target_scope.unwrap_or(cur.target_scope),
        merged_notify_channels,
        req.silenced_until.unwrap_or(cur.silenced_until),
        req.enabled.unwrap_or(cur.enabled),
    )?;
    crate::crypto::encrypt_notify_channels_secrets(
        &state.crypto,
        ws.workspace_id,
        &mut v.notify_channels,
    )
    .await?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let Some(updated) = sqlx::query(
        "UPDATE alert_rules \
         SET name = $3, metric_name = $4, operator = $5, threshold = $6, window_secs = $7, \
             severity = $8, target_scope = $9, notify_channels = $10, silenced_until = $11, \
             enabled = $12, updated_at = now() \
         WHERE id = $1 AND workspace_id = $2 AND updated_at = $13 \
         RETURNING id, workspace_id, name, metric_name, operator, threshold, window_secs, \
                   severity, target_scope, notify_channels, silenced_until, enabled, created_at, updated_at",
    )
    .bind(rule_id.as_uuid())
    .bind(ws.workspace_id.as_uuid())
    .bind(&v.name)
    .bind(v.metric_name.as_str())
    .bind(v.operator.as_str())
    .bind(v.threshold)
    .bind(v.window_secs)
    .bind(v.severity.as_str())
    .bind(sqlx::types::Json(&v.target_scope))
    .bind(sqlx::types::Json(&v.notify_channels))
    .bind(v.silenced_until)
    .bind(v.enabled)
    .bind(prev_updated_at)
    .fetch_optional(&mut *tx)
    .await?
    else {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            "alert rule was concurrently modified; reload and retry",
        ));
    };

    let dto = map_rule_row(&updated)?;
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "alert_rule.updated",
            target_type: "alert_rule",
            target_id: &dto.id.to_string(),
            metadata: serde_json::json!({
                "enabled": dto.enabled,
                "silenced_until": dto.silenced_until,
                "window_secs": dto.window_secs,
            }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok(ok_json(&req_id, dto))
}

/// `DELETE /api/v1/alerts/rules/{id}` (`operator+`).
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, rule_id = %raw_id))]
pub async fn delete_rule(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    auth: AuthUser,
    ws: WorkspaceContext,
    Path(raw_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Operator)?;
    let rule_id: RuleId = raw_id.parse()?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let deleted_name: Option<String> = sqlx::query_scalar(
        "DELETE FROM alert_rules WHERE id = $1 AND workspace_id = $2 RETURNING name",
    )
    .bind(rule_id.as_uuid())
    .bind(ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;

    let Some(name) = deleted_name else {
        tx.rollback().await?;
        return Err(AppError::new(ErrorCode::NotFound, "alert rule not found"));
    };

    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "alert_rule.deleted",
            target_type: "alert_rule",
            target_id: &rule_id.to_string(),
            metadata: serde_json::json!({ "name": name }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok(ok_json(
        &req_id,
        serde_json::json!({ "id": rule_id, "deleted": true }),
    ))
}
