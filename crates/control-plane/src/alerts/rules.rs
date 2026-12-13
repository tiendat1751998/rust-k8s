//! Alert rule CRUD handlers (`GET/POST/PUT/DELETE /api/v1/alerts/rules`) with workspace RLS & audit.

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use common::{
    Capability, ClusterId, DomainError, ErrorCode, NodeId, PageCursor, RuleId, WorkspaceId,
    clamp_limit,
};
use serde::{Deserialize, Deserializer, Serialize};
use sqlx::{Postgres, QueryBuilder, Row};

use crate::auth::policy::PolicyEngine;
use crate::auth::profile::ClientIp;
use crate::auth::rbac::{AuthUser, WorkspaceContext, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::{ok_json, paginated_json};
use crate::inventory::hosts::escape_ilike_pattern;
use crate::workloads::rbac_scope::RequestAuditCtx;
use crate::{AlertSeverity, AppState};

use super::channels::validate_notify_channels;
pub use super::channels::{merge_preserved_channel_secrets, redact_notify_channels};
use super::evaluator::{RuleEvalRecord, dry_run_rule_against_workspace};
use super::{AlertOperator, MetricKind};

fn map_rule_row(row: &sqlx::postgres::PgRow) -> Result<AlertRuleDto, AppError> {
    let target_scope: sqlx::types::Json<serde_json::Value> = row.try_get("target_scope")?;
    let notify_channels: sqlx::types::Json<serde_json::Value> = row.try_get("notify_channels")?;
    let escalation_channels: sqlx::types::Json<serde_json::Value> =
        row.try_get("escalation_channels")?;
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
        escalation_after_mins: row.try_get("escalation_after_mins")?,
        escalation_channels: redact_notify_channels(&escalation_channels.0),
        resolve_consecutive_cycles: row.try_get("resolve_consecutive_cycles")?,
        notify_on_resolve: row.try_get("notify_on_resolve")?,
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
    policy: PolicyEngine,
    Query(query): Query<ListRulesQuery>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::AlertsRead, WorkspaceRole::Viewer)?;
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
                severity, target_scope, notify_channels, escalation_after_mins, \
                escalation_channels, resolve_consecutive_cycles, notify_on_resolve, \
                silenced_until, enabled, created_at, updated_at \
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
    policy: PolicyEngine,
    Path(raw_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::AlertsRead, WorkspaceRole::Viewer)?;
    let rule_id: RuleId = raw_id.parse()?;
    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let row = sqlx::query(
        "SELECT id, workspace_id, name, metric_name, operator, threshold, window_secs, \
                severity, target_scope, notify_channels, escalation_after_mins, \
                escalation_channels, resolve_consecutive_cycles, notify_on_resolve, \
                silenced_until, enabled, created_at, updated_at \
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
    policy: PolicyEngine,
    payload: Result<Json<CreateAlertRuleRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::AlertsWrite, WorkspaceRole::Operator)?;
    let req = map_json_rejection(payload)?;
    let mut v = validate_rule_input_full(
        &req.name,
        &req.metric_name,
        &req.operator,
        req.threshold,
        req.window_secs,
        &req.severity,
        req.target_scope.unwrap_or_else(|| serde_json::json!({})),
        req.notify_channels.unwrap_or_else(|| serde_json::json!([])),
        req.escalation_after_mins,
        req.escalation_channels
            .unwrap_or_else(|| serde_json::json!([])),
        req.silenced_until,
        req.enabled,
        req.resolve_consecutive_cycles,
        req.notify_on_resolve,
    )?;
    crate::crypto::encrypt_notify_channels_secrets(
        &state.crypto,
        ws.workspace_id,
        &mut v.notify_channels,
    )
    .await?;
    crate::crypto::encrypt_notify_channels_secrets(
        &state.crypto,
        ws.workspace_id,
        &mut v.escalation_channels,
    )
    .await?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let row = sqlx::query(
        "INSERT INTO alert_rules \
         (workspace_id, name, metric_name, operator, threshold, window_secs, \
          severity, target_scope, notify_channels, escalation_after_mins, \
          escalation_channels, resolve_consecutive_cycles, notify_on_resolve, \
          silenced_until, enabled) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) \
         RETURNING id, workspace_id, name, metric_name, operator, threshold, window_secs, \
                   severity, target_scope, notify_channels, escalation_after_mins, \
                   escalation_channels, resolve_consecutive_cycles, notify_on_resolve, \
                   silenced_until, enabled, created_at, updated_at",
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
    .bind(v.escalation_after_mins)
    .bind(sqlx::types::Json(&v.escalation_channels))
    .bind(v.resolve_consecutive_cycles)
    .bind(v.notify_on_resolve)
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
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, rule_id = %raw_id))]
pub async fn update_rule(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<UpdateAlertRuleRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    let RequestAuditCtx {
        req_id,
        ip_addr,
        auth,
        ws,
        policy,
        ..
    } = ctx;
    policy.require_workspace(Capability::AlertsWrite, WorkspaceRole::Operator)?;
    let rule_id: RuleId = raw_id.parse()?;
    let req = map_json_rejection(payload)?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let existing = sqlx::query(
        "SELECT id, workspace_id, name, metric_name, operator, threshold, window_secs, \
                severity, target_scope, notify_channels, escalation_after_mins, \
                escalation_channels, resolve_consecutive_cycles, notify_on_resolve, \
                silenced_until, enabled, created_at, updated_at \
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
    let raw_existing_escalation = existing_row
        .try_get::<sqlx::types::Json<serde_json::Value>, _>("escalation_channels")?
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
    let plain_existing_escalation = crate::crypto::decrypt_notify_channels_secrets(
        &state.crypto,
        ws.workspace_id,
        &raw_existing_escalation,
    )
    .await?;
    let merged_notify_channels = match req.notify_channels {
        Some(incoming) => merge_preserved_channel_secrets(&plain_existing_channels, incoming)?,
        None => plain_existing_channels,
    };
    let merged_escalation_channels = match req.escalation_channels {
        Some(incoming) => merge_preserved_channel_secrets(&plain_existing_escalation, incoming)?,
        None => plain_existing_escalation,
    };

    let mut v = validate_rule_input_full(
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
        req.escalation_after_mins
            .unwrap_or(cur.escalation_after_mins),
        merged_escalation_channels,
        req.silenced_until.unwrap_or(cur.silenced_until),
        req.enabled.unwrap_or(cur.enabled),
        req.resolve_consecutive_cycles
            .unwrap_or(cur.resolve_consecutive_cycles),
        req.notify_on_resolve.unwrap_or(cur.notify_on_resolve),
    )?;
    crate::crypto::encrypt_notify_channels_secrets(
        &state.crypto,
        ws.workspace_id,
        &mut v.notify_channels,
    )
    .await?;
    crate::crypto::encrypt_notify_channels_secrets(
        &state.crypto,
        ws.workspace_id,
        &mut v.escalation_channels,
    )
    .await?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let Some(updated) = sqlx::query(
        "UPDATE alert_rules \
         SET name = $3, metric_name = $4, operator = $5, threshold = $6, window_secs = $7, \
             severity = $8, target_scope = $9, notify_channels = $10, \
             escalation_after_mins = $11, escalation_channels = $12, \
             resolve_consecutive_cycles = $13, notify_on_resolve = $14, \
             silenced_until = $15, enabled = $16, updated_at = now() \
         WHERE id = $1 AND workspace_id = $2 AND updated_at = $17 \
         RETURNING id, workspace_id, name, metric_name, operator, threshold, window_secs, \
                   severity, target_scope, notify_channels, escalation_after_mins, \
                   escalation_channels, resolve_consecutive_cycles, notify_on_resolve, \
                   silenced_until, enabled, created_at, updated_at",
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
    .bind(v.escalation_after_mins)
    .bind(sqlx::types::Json(&v.escalation_channels))
    .bind(v.resolve_consecutive_cycles)
    .bind(v.notify_on_resolve)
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
    policy: PolicyEngine,
    Path(raw_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::AlertsWrite, WorkspaceRole::Operator)?;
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

const MAX_MUTE_DURATION_MINUTES: i64 = 43_200; // 30 days

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MuteAlertRuleRequest {
    pub duration_minutes: Option<i64>,
}

/// `POST /api/v1/alerts/rules/{id}/mute` (`operator+`) — Sets or clears `alert_rules.silenced_until`.
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, rule_id = %raw_id))]
pub async fn mute_rule(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<MuteAlertRuleRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    let RequestAuditCtx {
        req_id,
        ip_addr,
        auth,
        ws,
        policy,
        ..
    } = ctx;
    policy.require_workspace(Capability::AlertsWrite, WorkspaceRole::Operator)?;
    let rule_id: RuleId = raw_id.parse()?;
    let req = map_json_rejection(payload)?;
    let next_silenced_until = match req.duration_minutes {
        Some(mins) => {
            if !(1..=MAX_MUTE_DURATION_MINUTES).contains(&mins) {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    format!("duration_minutes must be between 1 and {MAX_MUTE_DURATION_MINUTES}"),
                ));
            }
            Some(Utc::now() + chrono::Duration::minutes(mins))
        }
        None => None,
    };

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let Some(updated) = sqlx::query(
        "UPDATE alert_rules \
         SET silenced_until = $3, updated_at = now() \
         WHERE id = $1 AND workspace_id = $2 \
         RETURNING id, workspace_id, name, metric_name, operator, threshold, window_secs, \
                   severity, target_scope, notify_channels, escalation_after_mins, \
                   escalation_channels, resolve_consecutive_cycles, notify_on_resolve, \
                   silenced_until, enabled, created_at, updated_at",
    )
    .bind(rule_id.as_uuid())
    .bind(ws.workspace_id.as_uuid())
    .bind(next_silenced_until)
    .fetch_optional(&mut *tx)
    .await?
    else {
        tx.rollback().await?;
        return Err(AppError::new(ErrorCode::NotFound, "alert rule not found"));
    };

    let dto = map_rule_row(&updated)?;
    let action = if next_silenced_until.is_some() {
        "alert_rule.muted"
    } else {
        "alert_rule.unmuted"
    };
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action,
            target_type: "alert_rule",
            target_id: &dto.id.to_string(),
            metadata: serde_json::json!({
                "duration_minutes": req.duration_minutes,
                "silenced_until": dto.silenced_until,
            }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok(ok_json(&req_id, dto))
}

/// `POST /api/v1/alerts/rules/dry-run` (`operator+`) — Evaluates a proposed alert rule without DB writes or notifications.
#[tracing::instrument(skip(state, payload), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn dry_run_rule(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    payload: Result<Json<CreateAlertRuleRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::AlertsWrite, WorkspaceRole::Operator)?;
    let req = map_json_rejection(payload)?;
    let v = validate_rule_input_full(
        &req.name,
        &req.metric_name,
        &req.operator,
        req.threshold,
        req.window_secs,
        &req.severity,
        req.target_scope.unwrap_or_else(|| serde_json::json!({})),
        req.notify_channels.unwrap_or_else(|| serde_json::json!([])),
        req.escalation_after_mins,
        req.escalation_channels
            .unwrap_or_else(|| serde_json::json!([])),
        req.silenced_until,
        req.enabled,
        req.resolve_consecutive_cycles,
        req.notify_on_resolve,
    )?;

    let eval_rule = RuleEvalRecord {
        id: RuleId::new_v4(),
        name: v.name,
        metric_name: v.metric_name,
        operator: v.operator,
        threshold: v.threshold,
        window_secs: v.window_secs,
        severity: v.severity,
        target_scope: v.target_scope,
        notify_channels: serde_json::json!([]),
    };
    let result =
        dry_run_rule_against_workspace(&state, ws.workspace_id, eval_rule, Utc::now()).await?;
    Ok(ok_json(&req_id, result))
}

pub const MIN_WINDOW_SECS: i32 = 15;
pub const MAX_WINDOW_SECS: i32 = 86_400;
pub const MIN_ESCALATION_AFTER_MINS: i32 = 1;
pub const MAX_ESCALATION_AFTER_MINS: i32 = 1_440;
pub const MIN_RESOLVE_CONSECUTIVE_CYCLES: i32 = 1;
pub const MAX_RESOLVE_CONSECUTIVE_CYCLES: i32 = 20;
pub const DEFAULT_RESOLVE_CONSECUTIVE_CYCLES: i32 = 2;
const MAX_RULE_NAME_LEN: usize = 128;
const MAX_SCOPE_NODE_IDS: usize = 200;

const fn default_window_secs() -> i32 {
    60
}

const fn default_enabled() -> bool {
    true
}

const fn default_resolve_consecutive_cycles() -> i32 {
    DEFAULT_RESOLVE_CONSECUTIVE_CYCLES
}

const fn default_notify_on_resolve() -> bool {
    true
}

fn deserialize_double_option<'de, D>(
    deserializer: D,
) -> Result<Option<Option<DateTime<Utc>>>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<DateTime<Utc>>::deserialize(deserializer).map(Some)
}

fn deserialize_double_option_i32<'de, D>(deserializer: D) -> Result<Option<Option<i32>>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<i32>::deserialize(deserializer).map(Some)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateAlertRuleRequest {
    pub name: String,
    pub metric_name: String,
    pub operator: String,
    pub threshold: f64,
    #[serde(default = "default_window_secs")]
    pub window_secs: i32,
    pub severity: String,
    #[serde(default)]
    pub target_scope: Option<serde_json::Value>,
    #[serde(default)]
    pub notify_channels: Option<serde_json::Value>,
    #[serde(default)]
    pub escalation_after_mins: Option<i32>,
    #[serde(default)]
    pub escalation_channels: Option<serde_json::Value>,
    #[serde(default)]
    pub silenced_until: Option<DateTime<Utc>>,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default = "default_resolve_consecutive_cycles")]
    pub resolve_consecutive_cycles: i32,
    #[serde(default = "default_notify_on_resolve")]
    pub notify_on_resolve: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateAlertRuleRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub metric_name: Option<String>,
    #[serde(default)]
    pub operator: Option<String>,
    #[serde(default)]
    pub threshold: Option<f64>,
    #[serde(default)]
    pub window_secs: Option<i32>,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub target_scope: Option<serde_json::Value>,
    #[serde(default)]
    pub notify_channels: Option<serde_json::Value>,
    #[serde(default, deserialize_with = "deserialize_double_option_i32")]
    pub escalation_after_mins: Option<Option<i32>>,
    #[serde(default)]
    pub escalation_channels: Option<serde_json::Value>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub silenced_until: Option<Option<DateTime<Utc>>>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub resolve_consecutive_cycles: Option<i32>,
    #[serde(default)]
    pub notify_on_resolve: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct ListRulesQuery {
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<u16>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub q: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AlertRuleDto {
    pub id: RuleId,
    pub workspace_id: WorkspaceId,
    pub name: String,
    pub metric_name: MetricKind,
    pub operator: AlertOperator,
    pub threshold: f64,
    pub window_secs: i32,
    pub severity: AlertSeverity,
    pub target_scope: serde_json::Value,
    pub notify_channels: serde_json::Value,
    pub escalation_after_mins: Option<i32>,
    pub escalation_channels: serde_json::Value,
    pub resolve_consecutive_cycles: i32,
    pub notify_on_resolve: bool,
    pub silenced_until: Option<DateTime<Utc>>,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

pub struct ValidatedRuleInput {
    pub name: String,
    pub metric_name: MetricKind,
    pub operator: AlertOperator,
    pub threshold: f64,
    pub window_secs: i32,
    pub severity: AlertSeverity,
    pub target_scope: serde_json::Value,
    pub notify_channels: serde_json::Value,
    pub escalation_after_mins: Option<i32>,
    pub escalation_channels: serde_json::Value,
    pub resolve_consecutive_cycles: i32,
    pub notify_on_resolve: bool,
    pub silenced_until: Option<DateTime<Utc>>,
    pub enabled: bool,
}

#[allow(clippy::too_many_arguments)]
pub fn validate_rule_input(
    raw_name: &str,
    raw_metric: &str,
    raw_op: &str,
    threshold: f64,
    window_secs: i32,
    raw_severity: &str,
    target_scope: serde_json::Value,
    notify_channels: serde_json::Value,
    silenced_until: Option<DateTime<Utc>>,
    enabled: bool,
) -> Result<ValidatedRuleInput, AppError> {
    validate_rule_input_with_escalation(
        raw_name,
        raw_metric,
        raw_op,
        threshold,
        window_secs,
        raw_severity,
        target_scope,
        notify_channels,
        None,
        serde_json::json!([]),
        silenced_until,
        enabled,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn validate_rule_input_with_escalation(
    raw_name: &str,
    raw_metric: &str,
    raw_op: &str,
    threshold: f64,
    window_secs: i32,
    raw_severity: &str,
    target_scope: serde_json::Value,
    notify_channels: serde_json::Value,
    escalation_after_mins: Option<i32>,
    escalation_channels: serde_json::Value,
    silenced_until: Option<DateTime<Utc>>,
    enabled: bool,
) -> Result<ValidatedRuleInput, AppError> {
    validate_rule_input_full(
        raw_name,
        raw_metric,
        raw_op,
        threshold,
        window_secs,
        raw_severity,
        target_scope,
        notify_channels,
        escalation_after_mins,
        escalation_channels,
        silenced_until,
        enabled,
        DEFAULT_RESOLVE_CONSECUTIVE_CYCLES,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn validate_rule_input_full(
    raw_name: &str,
    raw_metric: &str,
    raw_op: &str,
    threshold: f64,
    window_secs: i32,
    raw_severity: &str,
    target_scope: serde_json::Value,
    notify_channels: serde_json::Value,
    escalation_after_mins: Option<i32>,
    escalation_channels: serde_json::Value,
    silenced_until: Option<DateTime<Utc>>,
    enabled: bool,
    resolve_consecutive_cycles: i32,
    notify_on_resolve: bool,
) -> Result<ValidatedRuleInput, AppError> {
    if raw_name.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "rule name must not contain control characters",
        ));
    }
    let name = raw_name.trim();
    if name.is_empty() || name.len() > MAX_RULE_NAME_LEN {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "rule name must be between 1 and 128 characters",
        ));
    }
    let metric_name: MetricKind = raw_metric.parse()?;
    let operator: AlertOperator = raw_op.parse()?;
    if !threshold.is_finite() {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "threshold must be a finite number",
        ));
    }
    if !(MIN_WINDOW_SECS..=MAX_WINDOW_SECS).contains(&window_secs) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("window_secs must be between {MIN_WINDOW_SECS} and {MAX_WINDOW_SECS}"),
        ));
    }
    if !(MIN_RESOLVE_CONSECUTIVE_CYCLES..=MAX_RESOLVE_CONSECUTIVE_CYCLES)
        .contains(&resolve_consecutive_cycles)
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!(
                "resolve_consecutive_cycles must be between {MIN_RESOLVE_CONSECUTIVE_CYCLES} and {MAX_RESOLVE_CONSECUTIVE_CYCLES}"
            ),
        ));
    }
    let severity: AlertSeverity = raw_severity.parse()?;
    validate_target_scope(&target_scope)?;
    validate_notify_channels(&notify_channels)?;
    validate_escalation_policy(escalation_after_mins, &escalation_channels)?;

    Ok(ValidatedRuleInput {
        name: name.to_owned(),
        metric_name,
        operator,
        threshold,
        window_secs,
        severity,
        target_scope,
        notify_channels,
        escalation_after_mins,
        escalation_channels,
        resolve_consecutive_cycles,
        notify_on_resolve,
        silenced_until,
        enabled,
    })
}

fn validate_escalation_policy(
    escalation_after_mins: Option<i32>,
    escalation_channels: &serde_json::Value,
) -> Result<(), AppError> {
    validate_notify_channels(escalation_channels)?;
    let has_channels = escalation_channels
        .as_array()
        .is_some_and(|arr| !arr.is_empty());
    match (escalation_after_mins, has_channels) {
        (None, false) => Ok(()),
        (Some(mins), true) => {
            if !(MIN_ESCALATION_AFTER_MINS..=MAX_ESCALATION_AFTER_MINS).contains(&mins) {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    format!(
                        "escalation_after_mins must be between {MIN_ESCALATION_AFTER_MINS} and {MAX_ESCALATION_AFTER_MINS}"
                    ),
                ));
            }
            Ok(())
        }
        (Some(mins), false) => {
            if !(MIN_ESCALATION_AFTER_MINS..=MAX_ESCALATION_AFTER_MINS).contains(&mins) {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    format!(
                        "escalation_after_mins must be between {MIN_ESCALATION_AFTER_MINS} and {MAX_ESCALATION_AFTER_MINS}"
                    ),
                ));
            }
            Err(AppError::new(
                ErrorCode::InvalidInput,
                "escalation_channels must contain at least one channel when escalation_after_mins is set",
            ))
        }
        (None, true) => Err(AppError::new(
            ErrorCode::InvalidInput,
            "escalation_after_mins must be set (1..=1440) when escalation_channels is non-empty",
        )),
    }
}

fn validate_target_scope(scope: &serde_json::Value) -> Result<(), AppError> {
    let Some(obj) = scope.as_object() else {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "target_scope must be a JSON object",
        ));
    };
    if let Some(node_val) = obj.get("node_id")
        && !node_val.is_null()
    {
        let raw = node_val.as_str().ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidInput,
                "target_scope.node_id must be a UUID string",
            )
        })?;
        let _: NodeId = raw.parse()?;
    }
    if let Some(cluster_val) = obj.get("cluster_id")
        && !cluster_val.is_null()
    {
        let raw = cluster_val.as_str().ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidInput,
                "target_scope.cluster_id must be a UUID string",
            )
        })?;
        let _: ClusterId = raw.parse()?;
    }
    if let Some(nodes_val) = obj.get("node_ids")
        && !nodes_val.is_null()
    {
        let arr = nodes_val.as_array().ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidInput,
                "target_scope.node_ids must be an array",
            )
        })?;
        if arr.len() > MAX_SCOPE_NODE_IDS {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "target_scope.node_ids exceeds 200 entries",
            ));
        }
        for item in arr {
            let raw = item.as_str().ok_or_else(|| {
                AppError::new(
                    ErrorCode::InvalidInput,
                    "target_scope.node_ids items must be UUIDs",
                )
            })?;
            let _: NodeId = raw.parse()?;
        }
    }
    if let Some(app_val) = obj.get("deploy_app_id")
        && !app_val.is_null()
    {
        let raw = app_val.as_str().ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidInput,
                "target_scope.deploy_app_id must be a UUID string",
            )
        })?;
        uuid::Uuid::parse_str(raw).map_err(|_| {
            AppError::new(
                ErrorCode::InvalidInput,
                "target_scope.deploy_app_id must be a valid UUID",
            )
        })?;
    }
    Ok(())
}

pub(crate) fn map_json_rejection<T>(
    payload: Result<Json<T>, JsonRejection>,
) -> Result<T, AppError> {
    match payload {
        Ok(Json(val)) => Ok(val),
        Err(rej) => Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid request payload: {}", rej.body_text()),
        )),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn resolve_consecutive_cycles_enforces_bounds_and_defaults() {
        let ok = validate_rule_input_full(
            "CPU Auto-Resolve",
            "cpu_pct",
            "gt",
            85.0,
            60,
            "warning",
            serde_json::json!({}),
            serde_json::json!([]),
            None,
            serde_json::json!([]),
            None,
            true,
            3,
            false,
        )
        .unwrap();
        assert_eq!(ok.resolve_consecutive_cycles, 3);
        assert!(!ok.notify_on_resolve);

        for bad_cycles in [0, -1, 21] {
            assert!(
                validate_rule_input_full(
                    "Bad Cycles",
                    "cpu_pct",
                    "gt",
                    85.0,
                    60,
                    "warning",
                    serde_json::json!({}),
                    serde_json::json!([]),
                    None,
                    serde_json::json!([]),
                    None,
                    true,
                    bad_cycles,
                    true,
                )
                .is_err(),
                "expected resolve_consecutive_cycles={bad_cycles} to fail"
            );
        }
    }
}
