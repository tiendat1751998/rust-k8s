//! Request/response DTOs for `/api/v1/workspaces/members*`.

use std::net::IpAddr;

use axum::extract::{FromRequestParts, Query, State};
use axum::http::HeaderMap;
use axum::http::request::Parts;
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use common::{DomainError, PageCursor, UserId, WorkspaceId, clamp_limit};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, QueryBuilder, Row};

use crate::AppState;
use crate::auth::profile::ClientIp;
use crate::auth::rbac::{AuthUser, WorkspaceContext, WorkspaceRole};
use crate::db::begin_workspace_tx;
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::paginated_json;
use crate::inventory::hosts::escape_ilike_pattern;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceMemberDto {
    pub workspace_id: WorkspaceId,
    pub user_id: UserId,
    pub email: String,
    pub display_name: String,
    pub role: WorkspaceRole,
    pub totp_enabled: bool,
    pub is_active: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
pub struct ListMembersQuery {
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<u16>,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub q: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddWorkspaceMemberRequest {
    #[serde(default)]
    pub user_id: Option<UserId>,
    #[serde(default)]
    pub email: Option<String>,
    pub role: WorkspaceRole,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceMemberUpdate {
    pub role: WorkspaceRole,
}

pub(crate) fn map_member_row(
    row: &sqlx::postgres::PgRow,
    workspace_id: WorkspaceId,
) -> Result<WorkspaceMemberDto, AppError> {
    Ok(WorkspaceMemberDto {
        workspace_id,
        user_id: UserId::from_uuid(row.try_get("user_id")?),
        email: row.try_get("email")?,
        display_name: row.try_get("display_name")?,
        role: WorkspaceRole::from_db_str(&row.try_get::<String, _>("role")?)?,
        totp_enabled: row.try_get("totp_enabled")?,
        is_active: row.try_get("is_active")?,
        created_at: row.try_get("created_at")?,
    })
}

/// Bundled request identity, workspace context, headers, request ID, and client IP for member handlers.
pub struct MemberAuditCtx {
    pub req_id: RequestId,
    pub ip_addr: Option<IpAddr>,
    pub auth: AuthUser,
    pub ws: WorkspaceContext,
    pub headers: HeaderMap,
}

impl FromRequestParts<AppState> for MemberAuditCtx {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let req_id = RequestId::from_request_parts(parts, state).await?;
        let ClientIp(ip_addr) = ClientIp::from_request_parts(parts, state).await?;
        let auth = AuthUser::from_request_parts(parts, state).await?;
        let ws = WorkspaceContext::from_request_parts(parts, state).await?;
        Ok(Self {
            req_id,
            ip_addr,
            auth,
            ws,
            headers: parts.headers.clone(),
        })
    }
}

/// `GET /api/v1/workspaces/members` (`admin`).
#[tracing::instrument(skip(state, query), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn list_members(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    Query(query): Query<ListMembersQuery>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Admin)?;
    let limit = clamp_limit(query.limit)?;
    let role_filter = query
        .role
        .as_deref()
        .map(str::parse::<WorkspaceRole>)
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

    let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(
        "SELECT wm.user_id, wm.role, wm.created_at, u.email, u.display_name, u.totp_enabled, u.is_active \
         FROM workspace_members wm \
         JOIN users u ON u.id = wm.user_id \
         WHERE wm.workspace_id = ",
    );
    qb.push_bind(ws.workspace_id.as_uuid());

    if let Some(role) = role_filter {
        qb.push(" AND wm.role = ");
        qb.push_bind(role.as_str());
    }
    if let Some(ref pat) = search {
        qb.push(" AND (u.email ILIKE ");
        qb.push_bind(pat.as_str());
        qb.push(" ESCAPE '\\' OR u.display_name ILIKE ");
        qb.push_bind(pat.as_str());
        qb.push(" ESCAPE '\\')");
    }
    if let Some((cur_ts, cur_id)) = cursor {
        qb.push(" AND (wm.created_at, wm.user_id) > (");
        qb.push_bind(cur_ts);
        qb.push(", ");
        qb.push_bind(cur_id);
        qb.push(")");
    }
    qb.push(" ORDER BY wm.created_at ASC, wm.user_id ASC LIMIT ");
    qb.push_bind(i64::from(limit) + 1);

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let rows = qb.build().fetch_all(&mut *tx).await?;
    tx.commit().await?;

    let has_more = rows.len() > usize::from(limit);
    let mut items = Vec::with_capacity(rows.len().min(usize::from(limit)));
    for row in rows.into_iter().take(usize::from(limit)) {
        items.push(map_member_row(&row, ws.workspace_id)?);
    }
    let next_cursor = if has_more {
        items
            .last()
            .map(|m| {
                PageCursor {
                    ts: Some(m.created_at),
                    sort_key: None,
                    id: m.user_id.as_uuid(),
                }
                .encode()
            })
            .transpose()?
    } else {
        None
    };

    Ok(paginated_json(&req_id, items, next_cursor, has_more, limit))
}
