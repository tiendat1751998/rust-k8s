//! Workspace RBAC membership CRUD (`/api/v1/workspaces/members*`) with `FOR UPDATE` `LAST ADMIN` `409` guard.

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use common::{DomainError, ErrorCode, PageCursor, UserId, WorkspaceId, clamp_limit};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, QueryBuilder, Row};
use uuid::Uuid;

use crate::AppState;
use crate::alerts::rule_validation::map_json_rejection;
use crate::auth::profile::ClientIp;
use crate::auth::rbac::{
    AuthUser, WorkspaceContext, WorkspaceRole, revoke_workspace_user_sessions,
};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::{ok_json, paginated_json};
use crate::inventory::hosts::escape_ilike_pattern;

const LAST_ADMIN_MSG: &str = "Cannot remove or demote the last workspace admin";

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

fn map_member_row(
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

/// `POST /api/v1/workspaces/members` (`admin`) — Adds an existing active user to the workspace.
#[tracing::instrument(skip(state, payload), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn add_member(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    auth: AuthUser,
    ws: WorkspaceContext,
    payload: Result<Json<AddWorkspaceMemberRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Admin)?;
    let req = map_json_rejection(payload)?;

    let email_norm = req
        .email
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    if req.user_id.is_none() && email_norm.is_none() {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "either user_id or email is required",
        ));
    }

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let user_row =
        match (req.user_id, email_norm.as_deref()) {
            (Some(uid), Some(email)) => {
                sqlx::query(
                    "SELECT id, email, display_name, totp_enabled, is_active \
                 FROM users WHERE id = $1 AND lower(email) = $2",
                )
                .bind(uid.as_uuid())
                .bind(email)
                .fetch_optional(&mut *tx)
                .await?
            }
            (Some(uid), None) => sqlx::query(
                "SELECT id, email, display_name, totp_enabled, is_active FROM users WHERE id = $1",
            )
            .bind(uid.as_uuid())
            .fetch_optional(&mut *tx)
            .await?,
            (None, Some(email)) => {
                sqlx::query(
                    "SELECT id, email, display_name, totp_enabled, is_active \
                 FROM users WHERE lower(email) = $1",
                )
                .bind(email)
                .fetch_optional(&mut *tx)
                .await?
            }
            (None, None) => None,
        };

    let Some(user_row) = user_row else {
        tx.rollback().await?;
        return Err(AppError::new(ErrorCode::NotFound, "user account not found"));
    };
    let target_id = UserId::from_uuid(user_row.try_get("id")?);
    let is_active: bool = user_row.try_get("is_active")?;
    if !is_active {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "cannot add an inactive user to workspace",
        ));
    }

    let existing_member: Option<String> = sqlx::query_scalar(
        "SELECT role FROM workspace_members WHERE workspace_id = $1 AND user_id = $2 FOR UPDATE",
    )
    .bind(ws.workspace_id.as_uuid())
    .bind(target_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    if existing_member.is_some() {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            "user is already a member of this workspace",
        ));
    }

    let created_at: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO workspace_members (workspace_id, user_id, role) \
         VALUES ($1, $2, $3) RETURNING created_at",
    )
    .bind(ws.workspace_id.as_uuid())
    .bind(target_id.as_uuid())
    .bind(req.role.as_str())
    .fetch_one(&mut *tx)
    .await?;

    let email: String = user_row.try_get("email")?;
    let dto = WorkspaceMemberDto {
        workspace_id: ws.workspace_id,
        user_id: target_id,
        email: email.clone(),
        display_name: user_row.try_get("display_name")?,
        role: req.role,
        totp_enabled: user_row.try_get("totp_enabled")?,
        is_active,
        created_at,
    };

    record_audit_event(
        &mut tx,
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "workspace_member.added",
            target_type: "workspace_member",
            target_id: &target_id.to_string(),
            metadata: serde_json::json!({ "role": req.role.as_str(), "email": email }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok((StatusCode::CREATED, ok_json(&req_id, dto)))
}

/// `PATCH /api/v1/workspaces/members/{user_id}` (`admin`) — Updates role with `FOR UPDATE` `LAST ADMIN` `409` guard.
#[tracing::instrument(skip(state, payload), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, target_user_id = %raw_uid))]
pub async fn update_member_role(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    auth: AuthUser,
    ws: WorkspaceContext,
    Path(raw_uid): Path<String>,
    payload: Result<Json<WorkspaceMemberUpdate>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Admin)?;
    let target_id: UserId = raw_uid.parse()?;
    let req = map_json_rejection(payload)?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let admin_ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT user_id FROM workspace_members WHERE workspace_id = $1 AND role = 'admin' ORDER BY user_id ASC FOR UPDATE",
    )
    .bind(ws.workspace_id.as_uuid())
    .fetch_all(&mut *tx)
    .await?;

    let member_row = sqlx::query(
        "SELECT wm.user_id, wm.role, wm.created_at, u.email, u.display_name, u.totp_enabled, u.is_active \
         FROM workspace_members wm \
         JOIN users u ON u.id = wm.user_id \
         WHERE wm.workspace_id = $1 AND wm.user_id = $2 \
         FOR UPDATE OF wm",
    )
    .bind(ws.workspace_id.as_uuid())
    .bind(target_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;

    let Some(row) = member_row else {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::NotFound,
            "workspace member not found",
        ));
    };
    let mut dto = map_member_row(&row, ws.workspace_id)?;

    if dto.role == WorkspaceRole::Admin && req.role != WorkspaceRole::Admin && admin_ids.len() <= 1
    {
        tx.rollback().await?;
        return Err(AppError::new(ErrorCode::Conflict, LAST_ADMIN_MSG));
    }

    if dto.role != req.role {
        let prev_role = dto.role;
        sqlx::query(
            "UPDATE workspace_members SET role = $3 WHERE workspace_id = $1 AND user_id = $2",
        )
        .bind(ws.workspace_id.as_uuid())
        .bind(target_id.as_uuid())
        .bind(req.role.as_str())
        .execute(&mut *tx)
        .await?;

        let revoked = revoke_workspace_user_sessions(&mut *tx, ws.workspace_id, target_id).await?;
        dto.role = req.role;

        record_audit_event(
            &mut tx,
            AuditEventInsert {
                workspace_id: ws.workspace_id,
                actor_user_id: Some(auth.user_id),
                request_id: req_id.as_uuid(),
                step_up: false,
                action: "workspace_member.role_updated",
                target_type: "workspace_member",
                target_id: &target_id.to_string(),
                metadata: serde_json::json!({
                    "previous_role": prev_role.as_str(),
                    "new_role": req.role.as_str(),
                    "revoked_sessions": revoked,
                }),
                ip_addr,
            },
        )
        .await?;
    }
    tx.commit().await?;

    Ok(ok_json(&req_id, dto))
}

/// `DELETE /api/v1/workspaces/members/{user_id}` (`admin`) — Removes member with `FOR UPDATE` `LAST ADMIN` `409` & revokes sessions.
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, target_user_id = %raw_uid))]
pub async fn remove_member(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    auth: AuthUser,
    ws: WorkspaceContext,
    Path(raw_uid): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Admin)?;
    let target_id: UserId = raw_uid.parse()?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let admin_ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT user_id FROM workspace_members WHERE workspace_id = $1 AND role = 'admin' ORDER BY user_id ASC FOR UPDATE",
    )
    .bind(ws.workspace_id.as_uuid())
    .fetch_all(&mut *tx)
    .await?;

    let cur_role_raw: Option<String> = sqlx::query_scalar(
        "SELECT role FROM workspace_members WHERE workspace_id = $1 AND user_id = $2 FOR UPDATE",
    )
    .bind(ws.workspace_id.as_uuid())
    .bind(target_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;

    let Some(raw_role) = cur_role_raw else {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::NotFound,
            "workspace member not found",
        ));
    };
    let cur_role = WorkspaceRole::from_db_str(&raw_role)?;
    if cur_role == WorkspaceRole::Admin && admin_ids.len() <= 1 {
        tx.rollback().await?;
        return Err(AppError::new(ErrorCode::Conflict, LAST_ADMIN_MSG));
    }

    sqlx::query("DELETE FROM workspace_members WHERE workspace_id = $1 AND user_id = $2")
        .bind(ws.workspace_id.as_uuid())
        .bind(target_id.as_uuid())
        .execute(&mut *tx)
        .await?;

    let revoked = revoke_workspace_user_sessions(&mut *tx, ws.workspace_id, target_id).await?;
    record_audit_event(
        &mut tx,
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "workspace_member.removed",
            target_type: "workspace_member",
            target_id: &target_id.to_string(),
            metadata: serde_json::json!({
                "previous_role": cur_role.as_str(),
                "revoked_sessions": revoked,
            }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok(ok_json(
        &req_id,
        serde_json::json!({
            "user_id": target_id,
            "removed": true,
            "revoked_sessions": revoked,
        }),
    ))
}
