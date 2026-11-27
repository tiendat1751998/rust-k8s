//! Strictly read-only cursor-paginated `GET /api/v1/audit` reader over append-only `audit_events`.

use axum::extract::{Query, State};
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use common::{DomainError, PageCursor, UserId, WorkspaceId, clamp_limit};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, QueryBuilder, Row};
use uuid::Uuid;

use crate::AppState;
use crate::auth::rbac::{AuthUser, WorkspaceContext, WorkspaceRole};
use crate::db::{
    begin_workspace_repeatable_read_tx, begin_workspace_tx, verify_workspace_audit_chain,
};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::{ok_json, paginated_json};
use crate::inventory::hosts::escape_ilike_pattern;

#[derive(Debug, Deserialize)]
pub struct ListAuditQuery {
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<u16>,
    #[serde(default)]
    pub step_up: Option<bool>,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub actor_user_id: Option<String>,
    #[serde(default)]
    pub target_type: Option<String>,
    #[serde(default)]
    pub q: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditEventDto {
    pub id: Uuid,
    pub workspace_id: WorkspaceId,
    pub actor_user_id: Option<UserId>,
    pub actor_email: Option<String>,
    pub actor_display_name: Option<String>,
    pub request_id: Option<Uuid>,
    pub step_up: bool,
    pub action: String,
    pub target_type: String,
    pub target_id: String,
    pub metadata: serde_json::Value,
    pub ip_addr: Option<String>,
    pub occurred_at: DateTime<Utc>,
}

fn escape_like_prefix(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 1);
    for ch in raw.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out.push('%');
    out
}

/// `GET /api/v1/audit` (`admin`) — Read-only cursor-paginated `audit_events` (`limit <= 100`).
#[tracing::instrument(skip(state, query), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn list_audit_events(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    Query(query): Query<ListAuditQuery>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Admin)?;
    let limit = clamp_limit(query.limit)?;
    let actor_user_id = query
        .actor_user_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::parse::<UserId>)
        .transpose()?;

    let cursor = match query.cursor.as_deref() {
        Some(raw) => {
            let dec = PageCursor::decode(raw)?;
            let ts = dec.ts.ok_or_else(|| {
                DomainError::InvalidCursor("cursor missing occurred_at timestamp".to_owned())
            })?;
            Some((ts, dec.id))
        }
        None => None,
    };

    let action_prefix = query
        .action
        .as_deref()
        .map(str::trim)
        .map(|s| s.trim_end_matches('*'))
        .filter(|s| !s.is_empty())
        .map(escape_like_prefix);
    let target_type = query
        .target_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let search = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(escape_ilike_pattern);

    let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(
        "SELECT a.id, a.workspace_id, a.actor_user_id, u.email AS actor_email, \
                u.display_name AS actor_display_name, a.request_id, a.step_up, \
                a.action, a.target_type, a.target_id, a.metadata, \
                host(a.ip_addr) AS ip_addr, a.occurred_at \
         FROM audit_events a \
         LEFT JOIN users u ON u.id = a.actor_user_id \
         WHERE a.workspace_id = ",
    );
    qb.push_bind(ws.workspace_id.as_uuid());

    if let Some(step_up) = query.step_up {
        qb.push(" AND a.step_up = ");
        qb.push_bind(step_up);
    }
    if let Some(ref pat) = action_prefix {
        qb.push(" AND a.action LIKE ");
        qb.push_bind(pat.as_str());
        qb.push(" ESCAPE '\\'");
    }
    if let Some(uid) = actor_user_id {
        qb.push(" AND a.actor_user_id = ");
        qb.push_bind(uid.as_uuid());
    }
    if let Some(ref tt) = target_type {
        qb.push(" AND a.target_type = ");
        qb.push_bind(tt.as_str());
    }
    if let Some(ref pat) = search {
        qb.push(" AND (a.action ILIKE ");
        qb.push_bind(pat.as_str());
        qb.push(" ESCAPE '\\' OR a.target_id ILIKE ");
        qb.push_bind(pat.as_str());
        qb.push(" ESCAPE '\\' OR COALESCE(u.email, '') ILIKE ");
        qb.push_bind(pat.as_str());
        qb.push(" ESCAPE '\\')");
    }
    if let Some((cur_ts, cur_id)) = cursor {
        qb.push(" AND (a.occurred_at, a.id) < (");
        qb.push_bind(cur_ts);
        qb.push(", ");
        qb.push_bind(cur_id);
        qb.push(")");
    }

    qb.push(" ORDER BY a.occurred_at DESC, a.id DESC LIMIT ");
    qb.push_bind(i64::from(limit) + 1);

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let rows = qb.build().fetch_all(&mut *tx).await?;
    tx.commit().await?;

    let has_more = rows.len() > usize::from(limit);
    let mut items = Vec::with_capacity(rows.len().min(usize::from(limit)));
    for row in rows.into_iter().take(usize::from(limit)) {
        let meta: sqlx::types::Json<serde_json::Value> = row.try_get("metadata")?;
        items.push(AuditEventDto {
            id: row.try_get("id")?,
            workspace_id: WorkspaceId::from_uuid(row.try_get("workspace_id")?),
            actor_user_id: row
                .try_get::<Option<Uuid>, _>("actor_user_id")?
                .map(UserId::from_uuid),
            actor_email: row.try_get("actor_email")?,
            actor_display_name: row.try_get("actor_display_name")?,
            request_id: row.try_get("request_id")?,
            step_up: row.try_get("step_up")?,
            action: row.try_get("action")?,
            target_type: row.try_get("target_type")?,
            target_id: row.try_get("target_id")?,
            metadata: meta.0,
            ip_addr: row.try_get("ip_addr")?,
            occurred_at: row.try_get("occurred_at")?,
        });
    }

    let next_cursor = if has_more {
        items
            .last()
            .map(|ev| {
                PageCursor {
                    ts: Some(ev.occurred_at),
                    sort_key: None,
                    id: ev.id,
                }
                .encode()
            })
            .transpose()?
    } else {
        None
    };

    Ok(paginated_json(&req_id, items, next_cursor, has_more, limit))
}

/// `GET /api/v1/audit/verify-chain` (`admin`) — Verifies contiguous `HMAC-SHA256` hash chain for workspace audit rows.
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn verify_audit_chain(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Admin)?;
    let mut tx = begin_workspace_repeatable_read_tx(&state.pool, ws.workspace_id).await?;
    let report =
        verify_workspace_audit_chain(&mut tx, state.audit_chain_key.as_bytes(), ws.workspace_id)
            .await?;
    tx.commit().await?;
    Ok(ok_json(&req_id, report))
}
