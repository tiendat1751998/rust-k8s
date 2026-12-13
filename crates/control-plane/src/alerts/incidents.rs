//! Incident listing, detail view, and terminal `open -> acknowledged -> resolved` state transitions.

use core::fmt;
use core::str::FromStr;

use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use common::{
    Capability, DomainError, ErrorCode, IncidentId, NodeId, PageCursor, RuleId, UserId,
    WorkspaceId, clamp_limit,
};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, QueryBuilder, Row};
use uuid::Uuid;

use crate::alerts::notifiers::{
    IncidentRichMeta, NotifierClient, PagerDutyEventAction, PendingNotification,
    build_incident_resolved_notifications, build_pagerduty_lifecycle_notifications,
};
use crate::auth::policy::PolicyEngine;
use crate::auth::profile::ClientIp;
use crate::auth::rbac::{AuthUser, WorkspaceContext, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::{ok_json, paginated_json};
use crate::inventory::hosts::escape_ilike_pattern;
use crate::{AlertSeverity, AppState, SystemEvent};

/// Lifecycle state matching `incidents.status` PostgreSQL constraint (`resolved` is terminal).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentStatus {
    Open,
    Acknowledged,
    Resolved,
}

impl IncidentStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Acknowledged => "acknowledged",
            Self::Resolved => "resolved",
        }
    }
}

impl fmt::Display for IncidentStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for IncidentStatus {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "open" => Ok(Self::Open),
            "acknowledged" => Ok(Self::Acknowledged),
            "resolved" => Ok(Self::Resolved),
            other => Err(DomainError::InvalidInput(format!(
                "invalid incident status '{other}'; expected open, acknowledged, or resolved"
            ))),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct ListIncidentsQuery {
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<u16>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub q: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IncidentDto {
    pub id: IncidentId,
    pub workspace_id: WorkspaceId,
    pub rule_id: Option<RuleId>,
    pub node_id: Option<NodeId>,
    pub fingerprint: String,
    pub severity: AlertSeverity,
    pub status: IncidentStatus,
    pub title: String,
    pub summary: String,
    pub acknowledged_by: Option<UserId>,
    pub opened_at: DateTime<Utc>,
    pub escalated_at: Option<DateTime<Utc>>,
    pub resolved_at: Option<DateTime<Utc>>,
    pub recovery_streak: i32,
    pub auto_resolved: bool,
    pub resolved_value: Option<f64>,
    pub duration_secs: Option<i64>,
}

const INCIDENT_COLUMNS: &str = "id, workspace_id, rule_id, node_id, fingerprint, severity, status, \
    title, summary, acknowledged_by, opened_at, escalated_at, resolved_at, \
    recovery_streak, auto_resolved, resolved_value, duration_secs";

fn map_incident_row(row: &sqlx::postgres::PgRow) -> Result<IncidentDto, AppError> {
    Ok(IncidentDto {
        id: IncidentId::from_uuid(row.try_get("id")?),
        workspace_id: WorkspaceId::from_uuid(row.try_get("workspace_id")?),
        rule_id: row
            .try_get::<Option<Uuid>, _>("rule_id")?
            .map(RuleId::from_uuid),
        node_id: row
            .try_get::<Option<Uuid>, _>("node_id")?
            .map(NodeId::from_uuid),
        fingerprint: row.try_get("fingerprint")?,
        severity: row.try_get::<String, _>("severity")?.parse()?,
        status: row.try_get::<String, _>("status")?.parse()?,
        title: row.try_get("title")?,
        summary: row.try_get("summary")?,
        acknowledged_by: row
            .try_get::<Option<Uuid>, _>("acknowledged_by")?
            .map(UserId::from_uuid),
        opened_at: row.try_get("opened_at")?,
        escalated_at: row.try_get("escalated_at")?,
        resolved_at: row.try_get("resolved_at")?,
        recovery_streak: row.try_get("recovery_streak")?,
        auto_resolved: row.try_get("auto_resolved")?,
        resolved_value: row.try_get("resolved_value")?,
        duration_secs: row.try_get("duration_secs")?,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ManualIncidentAction {
    Acknowledged,
    Resolved,
}

async fn dispatch_manual_incident_notifications(
    state: &AppState,
    dto: &IncidentDto,
    action: ManualIncidentAction,
) {
    let Some(rule_id) = dto.rule_id else {
        return;
    };

    let (rule_row, ws_settings_opt, target_hostname) =
        match begin_workspace_tx(&state.pool, dto.workspace_id).await {
            Ok(mut tx) => {
                let rule_res = sqlx::query(
                    "SELECT metric_name, notify_channels, escalation_channels, notify_on_resolve \
                     FROM alert_rules WHERE id = $1 AND workspace_id = $2",
                )
                .bind(rule_id.as_uuid())
                .bind(dto.workspace_id.as_uuid())
                .fetch_optional(&mut *tx)
                .await;
                let ws_res: Result<Option<sqlx::types::Json<serde_json::Value>>, _> =
                    sqlx::query_scalar("SELECT settings FROM workspaces WHERE id = $1")
                        .bind(dto.workspace_id.as_uuid())
                        .fetch_optional(&mut *tx)
                        .await;
                let host_res: Result<Option<String>, _> = match dto.node_id {
                    Some(nid) => {
                        sqlx::query_scalar(
                            "SELECT hostname FROM nodes WHERE id = $1 AND workspace_id = $2",
                        )
                        .bind(nid.as_uuid())
                        .bind(dto.workspace_id.as_uuid())
                        .fetch_optional(&mut *tx)
                        .await
                    }
                    None => Ok(None),
                };
                if let Err(err) = tx.commit().await {
                    tracing::warn!(
                        workspace_id = %dto.workspace_id,
                        incident_id = %dto.id,
                        error = ?err,
                        "failed committing read tx for manual incident notification"
                    );
                    return;
                }
                match (rule_res, ws_res, host_res) {
                    (Ok(Some(r)), Ok(ws_s), Ok(h)) => (r, ws_s, h),
                    (Ok(None), _, _) => return,
                    (Err(err), _, _) | (_, Err(err), _) | (_, _, Err(err)) => {
                        tracing::warn!(
                            workspace_id = %dto.workspace_id,
                            incident_id = %dto.id,
                            error = ?err,
                            "failed loading rule channels for manual incident notification"
                        );
                        return;
                    }
                }
            }
            Err(err) => {
                tracing::warn!(
                    workspace_id = %dto.workspace_id,
                    incident_id = %dto.id,
                    error = ?err,
                    "failed opening read tx for manual incident notification"
                );
                return;
            }
        };

    let metric_name: String = rule_row.try_get("metric_name").unwrap_or_default();
    let notify_on_resolve: bool = rule_row.try_get("notify_on_resolve").unwrap_or(true);
    let raw_primary = rule_row
        .try_get::<sqlx::types::Json<serde_json::Value>, _>("notify_channels")
        .map_or_else(|_| serde_json::json!([]), |j| j.0);
    let raw_esc = rule_row
        .try_get::<sqlx::types::Json<serde_json::Value>, _>("escalation_channels")
        .map_or_else(|_| serde_json::json!([]), |j| j.0);
    let ws_settings_raw = ws_settings_opt.map_or_else(|| serde_json::json!({}), |j| j.0);

    let ws_settings = match crate::crypto::decrypt_settings_secrets(
        &state.crypto,
        dto.workspace_id,
        &ws_settings_raw,
    )
    .await
    {
        Ok(s) => s,
        Err(err) => {
            tracing::error!(
                workspace_id = %dto.workspace_id,
                incident_id = %dto.id,
                error = ?err,
                "failed decrypting workspace settings for manual incident notification"
            );
            return;
        }
    };
    let primary_channels = match crate::crypto::decrypt_notify_channels_secrets(
        &state.crypto,
        dto.workspace_id,
        &raw_primary,
    )
    .await
    {
        Ok(c) => c,
        Err(err) => {
            tracing::error!(
                workspace_id = %dto.workspace_id,
                incident_id = %dto.id,
                error = ?err,
                "failed decrypting primary notify_channels for manual incident notification"
            );
            return;
        }
    };
    let esc_channels = if dto.escalated_at.is_some() {
        match crate::crypto::decrypt_notify_channels_secrets(
            &state.crypto,
            dto.workspace_id,
            &raw_esc,
        )
        .await
        {
            Ok(c) => Some(c),
            Err(err) => {
                tracing::error!(
                    workspace_id = %dto.workspace_id,
                    incident_id = %dto.id,
                    error = ?err,
                    "failed decrypting escalation_channels for manual incident notification"
                );
                None
            }
        }
    } else {
        None
    };

    match action {
        ManualIncidentAction::Acknowledged => {
            let pd_notifs = build_pagerduty_lifecycle_notifications(
                PagerDutyEventAction::Acknowledge,
                &dto.fingerprint,
                &primary_channels,
                esc_channels.as_ref(),
                &ws_settings,
            );
            if !pd_notifs.is_empty() {
                let pd_notifier = NotifierClient::from_config_for_trusted_pagerduty(&state.config);
                let report = pd_notifier.dispatch_pending(pd_notifs).await;
                if report.failed > 0 {
                    tracing::warn!(
                        workspace_id = %dto.workspace_id,
                        incident_id = %dto.id,
                        failed = report.failed,
                        "some PagerDuty acknowledge notifications failed"
                    );
                }
            }
        }
        ManualIncidentAction::Resolved => {
            if notify_on_resolve {
                let all = build_incident_resolved_notifications(
                    dto.workspace_id,
                    dto.id,
                    dto.rule_id,
                    dto.node_id,
                    &dto.fingerprint,
                    dto.severity,
                    &dto.title,
                    &dto.summary,
                    &primary_channels,
                    esc_channels.as_ref(),
                    &ws_settings,
                    dto.opened_at,
                    dto.resolved_at.unwrap_or_else(Utc::now),
                    false,
                    dto.resolved_value,
                    dto.duration_secs,
                    IncidentRichMeta {
                        target: target_hostname.as_deref(),
                        metric: (!metric_name.is_empty()).then_some(metric_name.as_str()),
                        observed_value: dto.resolved_value,
                    },
                );
                let (pd_notifs, other_notifs): (Vec<_>, Vec<_>) = all
                    .into_iter()
                    .partition(|n| matches!(n, PendingNotification::PagerDuty { .. }));
                if !pd_notifs.is_empty() {
                    let pd_notifier =
                        NotifierClient::from_config_for_trusted_pagerduty(&state.config);
                    let report = pd_notifier.dispatch_pending(pd_notifs).await;
                    if report.failed > 0 {
                        tracing::warn!(
                            workspace_id = %dto.workspace_id,
                            incident_id = %dto.id,
                            failed = report.failed,
                            "some PagerDuty resolve notifications failed"
                        );
                    }
                }
                if !other_notifs.is_empty() {
                    let notifier = NotifierClient::from_config(&state.config);
                    let report = notifier.dispatch_pending(other_notifs).await;
                    if report.failed > 0 {
                        tracing::warn!(
                            workspace_id = %dto.workspace_id,
                            incident_id = %dto.id,
                            failed = report.failed,
                            "some manual resolve notifications failed"
                        );
                    }
                }
            } else {
                let pd_notifs = build_pagerduty_lifecycle_notifications(
                    PagerDutyEventAction::Resolve,
                    &dto.fingerprint,
                    &primary_channels,
                    esc_channels.as_ref(),
                    &ws_settings,
                );
                if !pd_notifs.is_empty() {
                    let pd_notifier =
                        NotifierClient::from_config_for_trusted_pagerduty(&state.config);
                    let report = pd_notifier.dispatch_pending(pd_notifs).await;
                    if report.failed > 0 {
                        tracing::warn!(
                            workspace_id = %dto.workspace_id,
                            incident_id = %dto.id,
                            failed = report.failed,
                            "some PagerDuty resolve notifications failed"
                        );
                    }
                }
            }
        }
    }
}

/// `GET /api/v1/incidents` (`viewer+`) — Cursor-paginated feed (`limit <= 100`) filtered by status & severity.
#[tracing::instrument(skip(state, query), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn list_incidents(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Query(query): Query<ListIncidentsQuery>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::AlertsRead, WorkspaceRole::Viewer)?;
    let limit = clamp_limit(query.limit)?;
    let status = query
        .status
        .as_deref()
        .map(str::parse::<IncidentStatus>)
        .transpose()?;
    let severity = query
        .severity
        .as_deref()
        .map(str::parse::<AlertSeverity>)
        .transpose()?;
    let node_id = query
        .node_id
        .as_deref()
        .map(str::parse::<NodeId>)
        .transpose()?;

    let cursor = match query.cursor.as_deref() {
        Some(raw) => {
            let decoded = PageCursor::decode(raw)?;
            let ts = decoded.ts.ok_or_else(|| {
                DomainError::InvalidCursor("cursor missing opened_at timestamp".to_owned())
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

    let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(format!(
        "SELECT {INCIDENT_COLUMNS} FROM incidents WHERE workspace_id = "
    ));
    qb.push_bind(ws.workspace_id.as_uuid());

    if let Some(st) = status {
        qb.push(" AND status = ");
        qb.push_bind(st.as_str());
    }
    if let Some(sev) = severity {
        qb.push(" AND severity = ");
        qb.push_bind(sev.as_str());
    }
    if let Some(nid) = node_id {
        qb.push(" AND node_id = ");
        qb.push_bind(nid.as_uuid());
    }
    if let Some(ref pat) = search {
        qb.push(" AND (title ILIKE ");
        qb.push_bind(pat.as_str());
        qb.push(" ESCAPE '\\' OR summary ILIKE ");
        qb.push_bind(pat.as_str());
        qb.push(" ESCAPE '\\')");
    }
    if let Some((cur_ts, cur_id)) = cursor {
        qb.push(" AND (opened_at < ");
        qb.push_bind(cur_ts);
        qb.push(" OR (opened_at = ");
        qb.push_bind(cur_ts);
        qb.push(" AND id < ");
        qb.push_bind(cur_id);
        qb.push("))");
    }
    qb.push(" ORDER BY opened_at DESC, id DESC LIMIT ");
    qb.push_bind(i64::from(limit) + 1);

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let rows = qb.build().fetch_all(&mut *tx).await?;
    tx.commit().await?;

    let has_more = rows.len() > usize::from(limit);
    let mut items = Vec::with_capacity(rows.len().min(usize::from(limit)));
    for row in rows.into_iter().take(usize::from(limit)) {
        items.push(map_incident_row(&row)?);
    }

    let next_cursor = if has_more {
        items
            .last()
            .map(|last| {
                PageCursor {
                    ts: Some(last.opened_at),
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

/// `GET /api/v1/incidents/{id}` (`viewer+`).
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, incident_id = %raw_id))]
pub async fn get_incident(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Path(raw_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::AlertsRead, WorkspaceRole::Viewer)?;
    let incident_id: IncidentId = raw_id.parse()?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let row = sqlx::query(&format!(
        "SELECT {INCIDENT_COLUMNS} FROM incidents WHERE id = $1 AND workspace_id = $2"
    ))
    .bind(incident_id.as_uuid())
    .bind(ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;

    let Some(row) = row else {
        return Err(AppError::new(ErrorCode::NotFound, "incident not found"));
    };
    Ok(ok_json(&req_id, map_incident_row(&row)?))
}

/// `POST /api/v1/incidents/{id}/ack` (`operator+`) — Allowed ONLY when `status = 'open'`.
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, incident_id = %raw_id))]
pub async fn ack_incident(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Path(raw_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::AlertsWrite, WorkspaceRole::Operator)?;
    let incident_id: IncidentId = raw_id.parse()?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let cur_status: Option<String> = sqlx::query_scalar(
        "SELECT status FROM incidents WHERE id = $1 AND workspace_id = $2 FOR UPDATE",
    )
    .bind(incident_id.as_uuid())
    .bind(ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;

    let Some(raw_status) = cur_status else {
        tx.rollback().await?;
        return Err(AppError::new(ErrorCode::NotFound, "incident not found"));
    };
    let status: IncidentStatus = raw_status.parse()?;
    if status != IncidentStatus::Open {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            format!("cannot acknowledge incident in '{status}' state"),
        ));
    }

    let updated = sqlx::query(&format!(
        "UPDATE incidents SET status = 'acknowledged', acknowledged_by = $3 \
         WHERE id = $1 AND workspace_id = $2 \
         RETURNING {INCIDENT_COLUMNS}"
    ))
    .bind(incident_id.as_uuid())
    .bind(ws.workspace_id.as_uuid())
    .bind(auth.user_id.as_uuid())
    .fetch_one(&mut *tx)
    .await?;

    let dto = map_incident_row(&updated)?;
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "incident.acknowledged",
            target_type: "incident",
            target_id: &dto.id.to_string(),
            metadata: serde_json::json!({
                "previous_status": "open",
                "new_status": "acknowledged",
                "fingerprint": dto.fingerprint,
            }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    dispatch_manual_incident_notifications(&state, &dto, ManualIncidentAction::Acknowledged).await;

    Ok(ok_json(&req_id, dto))
}

/// `POST /api/v1/incidents/{id}/resolve` (`operator+`) — Terminal transition (`resolved` -> `409`).
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, incident_id = %raw_id))]
pub async fn resolve_incident(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Path(raw_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::AlertsWrite, WorkspaceRole::Operator)?;
    let incident_id: IncidentId = raw_id.parse()?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let cur_status: Option<String> = sqlx::query_scalar(
        "SELECT status FROM incidents WHERE id = $1 AND workspace_id = $2 FOR UPDATE",
    )
    .bind(incident_id.as_uuid())
    .bind(ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;

    let Some(raw_status) = cur_status else {
        tx.rollback().await?;
        return Err(AppError::new(ErrorCode::NotFound, "incident not found"));
    };
    let prev_status: IncidentStatus = raw_status.parse()?;
    if prev_status == IncidentStatus::Resolved {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            "incident is already resolved and terminal",
        ));
    }

    let updated = sqlx::query(&format!(
        "UPDATE incidents \
         SET status = 'resolved', \
             auto_resolved = FALSE, \
             resolved_at = now(), \
             duration_secs = GREATEST(0, EXTRACT(EPOCH FROM (now() - opened_at))::bigint) \
         WHERE id = $1 AND workspace_id = $2 \
         RETURNING {INCIDENT_COLUMNS}"
    ))
    .bind(incident_id.as_uuid())
    .bind(ws.workspace_id.as_uuid())
    .fetch_one(&mut *tx)
    .await?;

    let dto = map_incident_row(&updated)?;
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "incident.resolved",
            target_type: "incident",
            target_id: &dto.id.to_string(),
            metadata: serde_json::json!({
                "previous_status": prev_status.as_str(),
                "new_status": "resolved",
                "auto_resolved": false,
                "duration_secs": dto.duration_secs,
                "fingerprint": dto.fingerprint,
            }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    crate::ha::event_bus::publish_system_event(
        &state.pool,
        &state.event_tx,
        state.replica_id,
        state.config.ha.internal_mesh_secret(),
        state.config.ha.is_cluster(),
        SystemEvent::IncidentResolved {
            workspace_id: ws.workspace_id,
            incident_id: dto.id,
        },
    )
    .await;

    dispatch_manual_incident_notifications(&state, &dto, ManualIncidentAction::Resolved).await;

    Ok(ok_json(&req_id, dto))
}
