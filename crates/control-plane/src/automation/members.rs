//! Workspace RBAC membership CRUD (`/api/v1/workspaces/members*`) with `FOR UPDATE` `LAST ADMIN` `409` guard.

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use common::{ErrorCode, UserId};
use sqlx::Row;
use uuid::Uuid;

use crate::AppState;
use crate::alerts::rule_validation::map_json_rejection;
use crate::approvals::{
    ACTION_MEMBER_ADD_ADMIN, ACTION_MEMBER_PROMOTE_ADMIN, canonical_payload_sha256,
};
use crate::auth::profile::ClientIp;
use crate::auth::rbac::{
    AuthUser, StepUpVerified, WorkspaceContext, WorkspaceRole, revoke_workspace_user_sessions,
};
use crate::automation::invitations::{
    consume_admin_role_guards_in_tx, ensure_direct_member_add_allowed, uninvited_cross_tenant_err,
};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;

pub use super::member_dto::{
    AddWorkspaceMemberRequest, ListMembersQuery, WorkspaceMemberDto, WorkspaceMemberUpdate,
    list_members,
};
use super::member_dto::{MemberAuditCtx, map_member_row};

const LAST_ADMIN_MSG: &str = "Cannot remove or demote the last workspace admin";

/// `POST /api/v1/workspaces/members` (`admin`) — Adds an existing active invited user (or any active user by superadmin).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn add_member(
    State(state): State<AppState>,
    ctx: MemberAuditCtx,
    payload: Result<Json<AddWorkspaceMemberRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    let MemberAuditCtx {
        req_id,
        ip_addr,
        auth,
        ws,
        headers,
    } = ctx;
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

    let is_admin_add = req.role == WorkspaceRole::Admin;
    let bind_target = req.user_id.map_or_else(
        || email_norm.as_deref().unwrap_or_default().to_owned(),
        |uid| uid.to_string(),
    );
    if is_admin_add {
        StepUpVerified::peek_for_action_from_headers(
            &state.ephemeral_tokens,
            &headers,
            auth.user_id,
            ws.workspace_id,
            Some((ACTION_MEMBER_ADD_ADMIN, &bind_target)),
        )
        .await?;
    }

    // Total lock order: (1) workspace_members -> (2) change_requests -> (3) audit_chain_state.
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
        return Err(uninvited_cross_tenant_err());
    };
    let is_active: bool = user_row.try_get("is_active")?;
    if !is_active {
        tx.rollback().await?;
        return Err(uninvited_cross_tenant_err());
    }
    let target_id = UserId::from_uuid(user_row.try_get("id")?);
    let email: String = user_row.try_get("email")?;
    if let Err(err) =
        ensure_direct_member_add_allowed(&mut tx, ws.workspace_id, auth.is_superadmin, &email).await
    {
        tx.rollback().await?;
        return Err(err);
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

    let four_eyes_audit = if is_admin_add {
        let payload_sha256 = canonical_payload_sha256(
            &serde_json::json!({ "role": "admin", "target": &bind_target }),
        );
        consume_admin_role_guards_in_tx(
            &mut tx,
            &state,
            ws,
            auth.user_id,
            ACTION_MEMBER_ADD_ADMIN,
            &bind_target,
            &payload_sha256,
            req_id.as_uuid(),
            ip_addr,
            &headers,
        )
        .await?
    } else {
        None
    };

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
            step_up: is_admin_add,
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
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, target_user_id = %raw_uid))]
pub async fn update_member_role(
    State(state): State<AppState>,
    ctx: MemberAuditCtx,
    Path(raw_uid): Path<String>,
    payload: Result<Json<WorkspaceMemberUpdate>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    let MemberAuditCtx {
        req_id,
        ip_addr,
        auth,
        ws,
        headers,
    } = ctx;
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

    let role_changed = dto.role != req.role;
    if role_changed {
        let prev_role = dto.role;
        let promoted_to_admin =
            prev_role != WorkspaceRole::Admin && req.role == WorkspaceRole::Admin;
        let target_str = target_id.to_string();
        if promoted_to_admin {
            StepUpVerified::peek_for_action_from_headers(
                &state.ephemeral_tokens,
                &headers,
                auth.user_id,
                ws.workspace_id,
                Some((ACTION_MEMBER_PROMOTE_ADMIN, &target_str)),
            )
            .await?;
        }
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

        let four_eyes_audit = if promoted_to_admin {
            let payload_sha256 = canonical_payload_sha256(
                &serde_json::json!({ "role": "admin", "user_id": target_id }),
            );
            consume_admin_role_guards_in_tx(
                &mut tx,
                &state,
                ws,
                auth.user_id,
                ACTION_MEMBER_PROMOTE_ADMIN,
                &target_str,
                &payload_sha256,
                req_id.as_uuid(),
                ip_addr,
                &headers,
            )
            .await?
        } else {
            None
        };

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
                step_up: promoted_to_admin,
                action: "workspace_member.role_updated",
                target_type: "workspace_member",
                target_id: &target_str,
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
    if role_changed {
        state
            .active_ws
            .cancel_user_workspace(ws.workspace_id, target_id);
    }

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
    sqlx::query(
        "DELETE FROM workspace_invitations \
         WHERE workspace_id = $1 AND lower(email) = lower((SELECT email FROM users WHERE id = $2))",
    )
    .bind(ws.workspace_id.as_uuid())
    .bind(target_id.as_uuid())
    .execute(&mut *tx)
    .await?;

    let revoked = revoke_workspace_user_sessions(&mut *tx, ws.workspace_id, target_id).await?;
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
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
    state
        .active_ws
        .cancel_user_workspace(ws.workspace_id, target_id);

    Ok(ok_json(
        &req_id,
        serde_json::json!({
            "user_id": target_id,
            "removed": true,
            "revoked_sessions": revoked,
        }),
    ))
}
