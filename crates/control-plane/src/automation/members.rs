//! Workspace RBAC membership CRUD (`/api/v1/workspaces/members*`) with `FOR UPDATE` `LAST ADMIN` `409` guard.

use core::fmt;
use std::net::IpAddr;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use common::{Capability, DomainError, ErrorCode, PageCursor, UserId, WorkspaceId, clamp_limit};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, QueryBuilder, Row};
use uuid::Uuid;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{
    ACTION_MEMBER_ADD_ADMIN, ACTION_MEMBER_DEMOTE_ADMIN, ACTION_MEMBER_PROMOTE_ADMIN,
    ACTION_MEMBER_REMOVE_ADMIN, canonical_payload_sha256,
};
use crate::auth::password::{hash_password_for_email, validate_password_policy};
use crate::auth::policy::{PolicyEngine, fence_workspace_users};
use crate::auth::profile::ClientIp;
use crate::auth::rbac::{
    AuthUser, StepUpVerified, WorkspaceContext, WorkspaceRole, revoke_workspace_user_sessions,
};
use crate::automation::invitations::{
    consume_admin_role_guards_in_tx, consume_mandatory_admin_role_guards_in_tx,
    ensure_direct_member_add_allowed, normalize_invite_email, uninvited_cross_tenant_err,
};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::{ok_json, paginated_json};
use crate::inventory::hosts::escape_ilike_pattern;

const LAST_ADMIN_MSG: &str = "Cannot remove or demote the last workspace admin";
const MIN_LOCAL_USER_PASSWORD_CHARS: usize = 12;
const MAX_LOCAL_USER_PASSWORD_CHARS: usize = 128;
const MAX_DISPLAY_NAME_CHARS: usize = 120;

struct PreparedLocalUser {
    email: String,
    display_name: String,
    password_hash: String,
}

fn validate_local_user_email(raw: &str) -> Result<String, AppError> {
    let email = normalize_invite_email(raw)?;
    let valid_parts = email.split_once('@').is_some_and(|(local, domain)| {
        !local.is_empty() && !domain.is_empty() && !domain.contains('@')
    });
    if !valid_parts {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "email must be a valid email address",
        ));
    }
    Ok(email)
}

fn resolve_local_user_display_name(
    raw: Option<&str>,
    normalized_email: &str,
) -> Result<String, AppError> {
    let candidate = match raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(name) => name,
        None => normalized_email
            .split_once('@')
            .map(|(local, _)| local.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or(normalized_email),
    };
    let char_len = candidate.chars().count();
    if !(1..=MAX_DISPLAY_NAME_CHARS).contains(&char_len) || candidate.chars().any(char::is_control)
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "display_name must be 1..=120 printable characters without control characters",
        ));
    }
    Ok(candidate.to_owned())
}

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
        policy,
        headers,
    } = ctx;
    policy.require_workspace(Capability::IamManage, WorkspaceRole::Admin)?;
    let req = map_json_rejection(payload)?;
    if req.role != WorkspaceRole::Viewer {
        policy.require_workspace_admin()?;
    } else {
        policy.require_delegatable_legacy_role(WorkspaceRole::Viewer)?;
    }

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

    let validated_local_input = if let Some(ref pw) = req.password {
        policy.require_workspace_admin()?;
        if !auth.is_superadmin {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "creating local user accounts requires platform superadmin privilege; use workspace invitations",
            ));
        }
        if req.user_id.is_some() {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "user_id must be omitted when creating a new local user with password",
            ));
        }
        let raw_email = req.email.as_deref().ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidInput,
                "email is required when creating a new local user with password",
            )
        })?;
        let email = validate_local_user_email(raw_email)?;
        let display_name = resolve_local_user_display_name(req.display_name.as_deref(), &email)?;
        let pw_str = pw.expose_secret();
        let pw_chars = pw_str.chars().count();
        if !(MIN_LOCAL_USER_PASSWORD_CHARS..=MAX_LOCAL_USER_PASSWORD_CHARS).contains(&pw_chars) {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "password must be between 12 and 128 characters",
            ));
        }
        validate_password_policy(pw_str, Some(&email))?;
        Some((email, display_name))
    } else {
        None
    };

    let is_admin_add = req.role == WorkspaceRole::Admin;
    let bind_target = if let Some((ref local_email, _)) = validated_local_input {
        local_email.clone()
    } else {
        req.user_id.map_or_else(
            || email_norm.as_deref().unwrap_or_default().to_owned(),
            |uid| uid.to_string(),
        )
    };
    let peeked_step_up = if is_admin_add {
        Some(
            StepUpVerified::peek_with_governance(
                &state,
                &headers,
                &auth,
                ws,
                Some((ACTION_MEMBER_ADD_ADMIN, &bind_target)),
            )
            .await?,
        )
    } else {
        None
    };

    // Compute Argon2id password hash strictly BEFORE opening the DB transaction so KDF latency
    // never holds the `workspaces FOR UPDATE` row lock.
    let prepared_local_user =
        if let (Some((email, display_name)), Some(pw)) = (validated_local_input, &req.password) {
            let password_hash = hash_password_for_email(pw.expose_secret(), &email).await?;
            Some(PreparedLocalUser {
                email,
                display_name,
                password_hash,
            })
        } else {
            None
        };

    // Total lock order: (1) workspaces -> (2) workspace_members -> (3) users -> (4) change_requests -> (5) audit_chain_state.
    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let ws_locked: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM workspaces WHERE id = $1 FOR UPDATE")
            .bind(ws.workspace_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await?;
    if ws_locked.is_none() {
        tx.rollback().await?;
        return Err(AppError::new(ErrorCode::NotFound, "workspace not found"));
    }

    let (target_id, email, display_name, totp_enabled, is_active, created_local_user) =
        if let Some(local_user) = prepared_local_user {
            let existing_user: Option<Uuid> =
                sqlx::query_scalar("SELECT id FROM users WHERE lower(email) = $1")
                    .bind(&local_user.email)
                    .fetch_optional(&mut *tx)
                    .await?;
            if existing_user.is_some() {
                tx.rollback().await?;
                return Err(AppError::new(
                    ErrorCode::Conflict,
                    "user account already exists; omit password to add existing user",
                ));
            }
            let new_uid = UserId::new_v4();
            let insert_res = sqlx::query(
                "INSERT INTO users (id, email, display_name, password_hash, is_superadmin, is_active) \
                 VALUES ($1, $2, $3, $4, false, true)",
            )
            .bind(new_uid.as_uuid())
            .bind(&local_user.email)
            .bind(&local_user.display_name)
            .bind(&local_user.password_hash)
            .execute(&mut *tx)
            .await;
            if let Err(err) = insert_res {
                let is_unique_violation = matches!(
                    &err,
                    sqlx::Error::Database(db_err) if db_err.code().as_deref() == Some("23505")
                );
                tx.rollback().await?;
                if is_unique_violation {
                    return Err(AppError::new(
                        ErrorCode::Conflict,
                        "user account already exists; omit password to add existing user",
                    ));
                }
                return Err(err.into());
            }
            (
                new_uid,
                local_user.email,
                local_user.display_name,
                false,
                true,
                true,
            )
        } else {
            let user_row = match (req.user_id, email_norm.as_deref()) {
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
            if let Err(err) = ensure_direct_member_add_allowed(
                &mut tx,
                ws.workspace_id,
                auth.is_superadmin,
                &email,
            )
            .await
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
            (
                target_id,
                email,
                user_row.try_get("display_name")?,
                user_row.try_get("totp_enabled")?,
                is_active,
                false,
            )
        };

    let created_at: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO workspace_members (workspace_id, user_id, role) \
         VALUES ($1, $2, $3) RETURNING created_at",
    )
    .bind(ws.workspace_id.as_uuid())
    .bind(target_id.as_uuid())
    .bind(req.role.as_str())
    .fetch_one(&mut *tx)
    .await?;

    let (four_eyes_audit, step_up_used) = if is_admin_add {
        let payload_sha256 = canonical_payload_sha256(
            &serde_json::json!({ "role": "admin", "target": &bind_target }),
        );
        consume_admin_role_guards_in_tx(
            &mut tx,
            &state,
            &auth,
            ws,
            ACTION_MEMBER_ADD_ADMIN,
            &bind_target,
            &payload_sha256,
            req_id.as_uuid(),
            ip_addr,
            &headers,
            peeked_step_up.is_some_and(|s| s.used_totp),
        )
        .await?
    } else {
        (None, false)
    };

    let dto = WorkspaceMemberDto {
        workspace_id: ws.workspace_id,
        user_id: target_id,
        email: email.clone(),
        display_name: display_name.clone(),
        role: req.role,
        totp_enabled,
        is_active,
        created_at,
    };

    if let Some(audit) = four_eyes_audit {
        audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await?;
    }
    if created_local_user {
        record_audit_event(
            &mut tx,
            state.audit_chain_key.as_bytes(),
            AuditEventInsert {
                workspace_id: ws.workspace_id,
                actor_user_id: Some(auth.user_id),
                request_id: req_id.as_uuid(),
                step_up: step_up_used,
                action: "workspace_member.local_user_created",
                target_type: "user",
                target_id: &target_id.to_string(),
                metadata: serde_json::json!({
                    "role": req.role.as_str(),
                    "email": email,
                    "display_name": display_name,
                }),
                ip_addr,
            },
        )
        .await?;
    }
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: step_up_used,
            action: "workspace_member.added",
            target_type: "workspace_member",
            target_id: &target_id.to_string(),
            metadata: serde_json::json!({
                "role": req.role.as_str(),
                "email": email,
                "local_user_created": created_local_user,
            }),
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
        policy,
        headers,
    } = ctx;
    policy.require_workspace(Capability::IamManage, WorkspaceRole::Admin)?;
    let target_id: UserId = raw_uid.parse()?;
    if !policy.is_workspace_admin() && target_id == auth.user_id {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "non-admin IAM manager cannot modify their own workspace membership role",
        ));
    }
    let req = map_json_rejection(payload)?;
    if req.role != WorkspaceRole::Viewer {
        policy.require_workspace_admin()?;
    } else {
        policy.require_delegatable_legacy_role(WorkspaceRole::Viewer)?;
    }

    // Total lock order: (1) workspaces -> (2) workspace_members -> (3) change_requests -> (4) audit_chain_state.
    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let ws_locked: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM workspaces WHERE id = $1 FOR UPDATE")
            .bind(ws.workspace_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await?;
    if ws_locked.is_none() {
        tx.rollback().await?;
        return Err(AppError::new(ErrorCode::NotFound, "workspace not found"));
    }
    let admin_ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT wm.user_id \
         FROM workspace_members wm \
         JOIN users u ON u.id = wm.user_id \
         WHERE wm.workspace_id = $1 AND wm.role = 'admin' AND u.is_active = true \
         ORDER BY wm.user_id ASC \
         FOR UPDATE OF wm",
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
    if dto.role != WorkspaceRole::Viewer
        && let Err(err) = policy.require_workspace_admin()
    {
        tx.rollback().await?;
        return Err(err);
    }

    let remaining_active_admins = admin_ids
        .iter()
        .filter(|&&id| id != target_id.as_uuid())
        .count();
    if dto.role == WorkspaceRole::Admin
        && req.role != WorkspaceRole::Admin
        && remaining_active_admins == 0
    {
        tx.rollback().await?;
        return Err(AppError::new(ErrorCode::Conflict, LAST_ADMIN_MSG));
    }

    let role_changed = dto.role != req.role;
    if role_changed {
        let prev_role = dto.role;
        let promoted_to_admin =
            prev_role != WorkspaceRole::Admin && req.role == WorkspaceRole::Admin;
        let demoted_from_admin =
            prev_role == WorkspaceRole::Admin && req.role != WorkspaceRole::Admin;
        let target_str = target_id.to_string();
        let peeked_step_up = if promoted_to_admin {
            Some(
                StepUpVerified::peek_with_governance(
                    &state,
                    &headers,
                    &auth,
                    ws,
                    Some((ACTION_MEMBER_PROMOTE_ADMIN, &target_str)),
                )
                .await?,
            )
        } else if demoted_from_admin {
            Some(
                StepUpVerified::peek_with_governance(
                    &state,
                    &headers,
                    &auth,
                    ws,
                    Some((ACTION_MEMBER_DEMOTE_ADMIN, &target_str)),
                )
                .await?,
            )
        } else {
            None
        };
        sqlx::query(
            "UPDATE workspace_members \
             SET role = $3, \
                 custom_policy_only = CASE WHEN $3 = 'admin' THEN false ELSE custom_policy_only END \
             WHERE workspace_id = $1 AND user_id = $2",
        )
        .bind(ws.workspace_id.as_uuid())
        .bind(target_id.as_uuid())
        .bind(req.role.as_str())
        .execute(&mut *tx)
        .await?;
        if promoted_to_admin {
            sqlx::query("DELETE FROM iam_member_roles WHERE workspace_id = $1 AND user_id = $2")
                .bind(ws.workspace_id.as_uuid())
                .bind(target_id.as_uuid())
                .execute(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM iam_resource_grants WHERE workspace_id = $1 AND user_id = $2")
                .bind(ws.workspace_id.as_uuid())
                .bind(target_id.as_uuid())
                .execute(&mut *tx)
                .await?;
        }

        let revoked = revoke_workspace_user_sessions(&mut *tx, ws.workspace_id, target_id).await?;
        dto.role = req.role;

        let (four_eyes_audit, step_up_used) = if promoted_to_admin {
            let payload_sha256 = canonical_payload_sha256(
                &serde_json::json!({ "role": "admin", "user_id": target_id }),
            );
            consume_admin_role_guards_in_tx(
                &mut tx,
                &state,
                &auth,
                ws,
                ACTION_MEMBER_PROMOTE_ADMIN,
                &target_str,
                &payload_sha256,
                req_id.as_uuid(),
                ip_addr,
                &headers,
                peeked_step_up.is_some_and(|s| s.used_totp),
            )
            .await?
        } else if demoted_from_admin {
            let payload_sha256 = canonical_payload_sha256(&serde_json::json!({
                "previous_role": "admin",
                "role": req.role.as_str(),
                "user_id": target_id,
            }));
            let (audit, used_totp) = consume_mandatory_admin_role_guards_in_tx(
                &mut tx,
                &state,
                &auth,
                ws,
                ACTION_MEMBER_DEMOTE_ADMIN,
                &target_str,
                &payload_sha256,
                req_id.as_uuid(),
                ip_addr,
                &headers,
                peeked_step_up.is_some_and(|s| s.used_totp),
            )
            .await?;
            (Some(audit), used_totp)
        } else {
            (None, false)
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
                step_up: step_up_used,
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
        fence_workspace_users(&state, ws.workspace_id, &[target_id]).await;
    }

    Ok(ok_json(&req_id, dto))
}

/// `DELETE /api/v1/workspaces/members/{user_id}` (`admin`) — Removes member with `FOR UPDATE` `LAST ADMIN` `409`,
/// mandatory 4-Eyes on peer-admin removal, IAM role/grant cleanup, session revocation, and optional orphan user purge.
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, target_user_id = %raw_uid, purge_orphan_user = query.purge_orphan_user))]
pub async fn remove_member(
    State(state): State<AppState>,
    ctx: MemberAuditCtx,
    Path(raw_uid): Path<String>,
    Query(query): Query<RemoveMemberQuery>,
) -> Result<impl IntoResponse, AppError> {
    let MemberAuditCtx {
        req_id,
        ip_addr,
        auth,
        ws,
        policy,
        headers,
    } = ctx;
    policy.require_workspace(Capability::IamManage, WorkspaceRole::Admin)?;
    if query.purge_orphan_user {
        policy.require_workspace_admin()?;
    }
    let target_id: UserId = raw_uid.parse()?;
    if !policy.is_workspace_admin() && target_id == auth.user_id {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "non-admin IAM manager cannot remove their own workspace membership",
        ));
    }
    let target_str = target_id.to_string();

    // Total lock order: (1) workspaces -> (2) workspace_members -> (3) iam_* -> (4) users -> (5) change_requests -> (6) audit_chain_state.
    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let ws_locked: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM workspaces WHERE id = $1 FOR UPDATE")
            .bind(ws.workspace_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await?;
    if ws_locked.is_none() {
        tx.rollback().await?;
        return Err(AppError::new(ErrorCode::NotFound, "workspace not found"));
    }
    let admin_ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT wm.user_id \
         FROM workspace_members wm \
         JOIN users u ON u.id = wm.user_id \
         WHERE wm.workspace_id = $1 AND wm.role = 'admin' AND u.is_active = true \
         ORDER BY wm.user_id ASC \
         FOR UPDATE OF wm",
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
    if cur_role != WorkspaceRole::Viewer
        && let Err(err) = policy.require_workspace_admin()
    {
        tx.rollback().await?;
        return Err(err);
    }
    let remaining_active_admins = admin_ids
        .iter()
        .filter(|&&id| id != target_id.as_uuid())
        .count();
    if cur_role == WorkspaceRole::Admin && remaining_active_admins == 0 {
        tx.rollback().await?;
        return Err(AppError::new(ErrorCode::Conflict, LAST_ADMIN_MSG));
    }

    let removing_admin = cur_role == WorkspaceRole::Admin;
    let peeked_step_up = if removing_admin {
        Some(
            StepUpVerified::peek_with_governance(
                &state,
                &headers,
                &auth,
                ws,
                Some((ACTION_MEMBER_REMOVE_ADMIN, &target_str)),
            )
            .await?,
        )
    } else {
        None
    };

    sqlx::query("DELETE FROM iam_member_roles WHERE workspace_id = $1 AND user_id = $2")
        .bind(ws.workspace_id.as_uuid())
        .bind(target_id.as_uuid())
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM iam_resource_grants WHERE workspace_id = $1 AND user_id = $2")
        .bind(ws.workspace_id.as_uuid())
        .bind(target_id.as_uuid())
        .execute(&mut *tx)
        .await?;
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

    let mut user_purged = false;
    let mut user_deactivated = false;
    if query.purge_orphan_user {
        let is_superadmin: Option<bool> =
            sqlx::query_scalar("SELECT is_superadmin FROM users WHERE id = $1 FOR UPDATE")
                .bind(target_id.as_uuid())
                .fetch_optional(&mut *tx)
                .await?;
        if is_superadmin == Some(true) {
            tx.rollback().await?;
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "cannot purge a superadmin user account",
            ));
        }
        let remaining_memberships: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM workspace_members WHERE user_id = $1")
                .bind(target_id.as_uuid())
                .fetch_one(&mut *tx)
                .await?;
        if remaining_memberships == 0 && is_superadmin == Some(false) {
            sqlx::query("SAVEPOINT purge_orphan_user")
                .execute(&mut *tx)
                .await?;
            match sqlx::query(
                "DELETE FROM users \
                 WHERE id = $1 AND is_superadmin = false \
                   AND NOT EXISTS (SELECT 1 FROM workspace_members WHERE user_id = $1)",
            )
            .bind(target_id.as_uuid())
            .execute(&mut *tx)
            .await
            {
                Ok(res) => {
                    sqlx::query("RELEASE SAVEPOINT purge_orphan_user")
                        .execute(&mut *tx)
                        .await?;
                    user_purged = res.rows_affected() == 1;
                }
                Err(sqlx::Error::Database(db_err)) if db_err.code().as_deref() == Some("23503") => {
                    sqlx::query("ROLLBACK TO SAVEPOINT purge_orphan_user")
                        .execute(&mut *tx)
                        .await?;
                    sqlx::query("RELEASE SAVEPOINT purge_orphan_user")
                        .execute(&mut *tx)
                        .await?;
                    sqlx::query(
                        "UPDATE users SET is_active = false, updated_at = now() \
                         WHERE id = $1 AND is_superadmin = false",
                    )
                    .bind(target_id.as_uuid())
                    .execute(&mut *tx)
                    .await?;
                    sqlx::query("DELETE FROM auth_sessions WHERE user_id = $1")
                        .bind(target_id.as_uuid())
                        .execute(&mut *tx)
                        .await?;
                    user_deactivated = true;
                }
                Err(err) => {
                    return Err(err.into());
                }
            }
        }
    }

    let (four_eyes_audit, step_up_used) = if removing_admin {
        let payload_sha256 = canonical_payload_sha256(&serde_json::json!({
            "previous_role": "admin",
            "user_id": target_id,
        }));
        let (audit, used_totp) = consume_mandatory_admin_role_guards_in_tx(
            &mut tx,
            &state,
            &auth,
            ws,
            ACTION_MEMBER_REMOVE_ADMIN,
            &target_str,
            &payload_sha256,
            req_id.as_uuid(),
            ip_addr,
            &headers,
            peeked_step_up.is_some_and(|s| s.used_totp),
        )
        .await?;
        (Some(audit), used_totp)
    } else {
        (None, false)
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
            step_up: step_up_used,
            action: "workspace_member.removed",
            target_type: "workspace_member",
            target_id: &target_str,
            metadata: serde_json::json!({
                "previous_role": cur_role.as_str(),
                "revoked_sessions": revoked,
                "user_purged": user_purged,
                "user_deactivated": user_deactivated,
            }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;
    fence_workspace_users(&state, ws.workspace_id, &[target_id]).await;

    Ok(ok_json(
        &req_id,
        serde_json::json!({
            "user_id": target_id,
            "removed": true,
            "revoked_sessions": revoked,
            "user_purged": user_purged,
            "user_deactivated": user_deactivated,
        }),
    ))
}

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

#[derive(Debug, Default, Deserialize)]
pub struct RemoveMemberQuery {
    #[serde(default)]
    pub purge_orphan_user: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddWorkspaceMemberRequest {
    #[serde(default)]
    pub user_id: Option<UserId>,
    #[serde(default)]
    pub email: Option<String>,
    pub role: WorkspaceRole,
    #[serde(default)]
    pub password: Option<SecretString>,
    #[serde(default)]
    pub display_name: Option<String>,
}

impl fmt::Debug for AddWorkspaceMemberRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AddWorkspaceMemberRequest")
            .field("user_id", &self.user_id)
            .field("email", &self.email)
            .field("role", &self.role)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("display_name", &self.display_name)
            .finish()
    }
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

/// Bundled request identity, workspace context, IAM policy, headers, request ID, and client IP for member handlers.
pub struct MemberAuditCtx {
    pub req_id: RequestId,
    pub ip_addr: Option<IpAddr>,
    pub auth: AuthUser,
    pub ws: WorkspaceContext,
    pub policy: PolicyEngine,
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
        let policy = PolicyEngine::from_request_parts(parts, state).await?;
        Ok(Self {
            req_id,
            ip_addr,
            auth,
            ws,
            policy,
            headers: parts.headers.clone(),
        })
    }
}

/// `GET /api/v1/workspaces/members` (`iam:manage` / `admin`).
#[tracing::instrument(skip(state, query), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn list_members(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Query(query): Query<ListMembersQuery>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::IamManage, WorkspaceRole::Admin)?;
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
