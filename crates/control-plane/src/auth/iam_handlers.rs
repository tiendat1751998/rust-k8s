//! Granular IAM REST handlers (`/api/v1/auth/me/permissions`, `/api/v1/iam/roles*`, `/api/v1/iam/members/{id}/policy`).
//!
//! Enforces strict total lock order (`workspaces -> workspace_members -> iam_roles -> iam_member_roles/grants
//! -> change_requests -> audit_chain_state`), Step-Up + workspace 4-Eyes governance, and post-commit HA
//! stream fencing (`UserWorkspaceAccessRevoked`).

use axum::Json;
use axum::Router;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, put};
use common::{
    Capability, CreateIamRoleRequest, DeleteIamRoleResponse, ErrorCode, GrantEffect, IamRoleDto,
    MAX_IAM_ROLES_PER_WORKSPACE, MemberIamPolicyDto, ResourceKind, UpdateIamRoleRequest,
    UpdateMemberIamPolicyRequest, UserId, WorkspaceId, WorkspaceRole, validate_iam_capabilities,
    validate_iam_role_description, validate_iam_role_name, validate_iam_role_slug,
    validate_member_policy_inputs,
};
use serde_json::json;
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{
    ACTION_IAM_MEMBER_POLICY_UPDATE, ACTION_IAM_ROLE_DELETE, ACTION_IAM_ROLE_MUTATE,
    canonical_payload_sha256,
};
use crate::auth::policy::{PolicyEngine, fence_workspace_users, load_member_policy_rows_in_tx};
use crate::auth::rbac::StepUpVerified;
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;
use crate::workloads::rbac_scope::{RequestAuditCtx, consume_governance_gates_on_tx};

/// Timeout-protected REST routes for granular IAM role & member policy management (`/api/v1/iam/*`).
pub fn iam_router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/iam/roles", get(list_roles).post(create_role))
        .route(
            "/api/v1/iam/roles/{id}",
            put(update_role).delete(delete_role),
        )
        .route(
            "/api/v1/iam/members/{user_id}/policy",
            get(get_member_policy).put(update_member_policy),
        )
}

/// `GET /api/v1/auth/me/permissions` — Returns live effective capabilities, assigned roles, and grants.
#[tracing::instrument(skip(policy), fields(user_id = %policy.user_id(), workspace_id = %policy.workspace_id()))]
pub async fn me_permissions(
    req_id: RequestId,
    policy: PolicyEngine,
) -> Result<impl IntoResponse, AppError> {
    Ok(ok_json(&req_id, policy.effective_permissions_dto()))
}

/// `GET /api/v1/iam/roles` (`iam:manage` / `admin`) — Lists workspace custom IAM roles with member counts.
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn list_roles(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_workspace(Capability::IamManage, WorkspaceRole::Admin)?;

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let rows = sqlx::query(
        "SELECT r.id, r.workspace_id, r.slug, r.name, r.description, r.capabilities, \
                r.is_builtin, r.created_by, r.created_at, r.updated_at, \
                COUNT(mr.user_id) AS member_count \
         FROM iam_roles r \
         LEFT JOIN iam_member_roles mr \
           ON mr.workspace_id = r.workspace_id AND mr.role_id = r.id \
         WHERE r.workspace_id = $1 \
         GROUP BY r.id \
         ORDER BY r.is_builtin DESC, r.name ASC, r.id ASC",
    )
    .bind(ctx.ws.workspace_id.as_uuid())
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    let mut roles = Vec::with_capacity(rows.len());
    for row in &rows {
        roles.push(map_role_row(row)?);
    }
    Ok(ok_json(&ctx.req_id, roles))
}

/// `POST /api/v1/iam/roles` (`iam:manage` / `admin` + Step-Up + workspace 4-Eyes).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn create_role(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    payload: Result<Json<CreateIamRoleRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_workspace(Capability::IamManage, WorkspaceRole::Admin)?;
    let req = map_json_rejection(payload)?;

    let slug = validate_iam_role_slug(&req.slug)?;
    let name = validate_iam_role_name(&req.name)?;
    let description = validate_iam_role_description(&req.description)?;
    let capabilities = validate_iam_capabilities(&req.capabilities)?;
    enforce_no_role_cap_amplification(&ctx.policy, &capabilities)?;
    let cap_strs: Vec<String> = capabilities.iter().map(|c| c.as_str().to_owned()).collect();

    let peeked = StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_IAM_ROLE_MUTATE, &slug)),
    )
    .await?;

    let payload_sha256 = canonical_payload_sha256(&json!({
        "capabilities": &cap_strs,
        "description": &description,
        "name": &name,
        "slug": &slug,
    }));

    // Lock order: workspaces -> iam_roles -> change_requests -> audit_chain_state.
    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    lock_workspace_row(&mut tx, ctx.ws.workspace_id).await?;

    let existing_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM iam_roles WHERE workspace_id = $1")
            .bind(ctx.ws.workspace_id.as_uuid())
            .fetch_one(&mut *tx)
            .await?;
    if usize::try_from(existing_count).unwrap_or(usize::MAX) >= MAX_IAM_ROLES_PER_WORKSPACE {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("workspace cannot exceed {MAX_IAM_ROLES_PER_WORKSPACE} IAM roles"),
        ));
    }

    let inserted = sqlx::query(
        "INSERT INTO iam_roles \
         (workspace_id, slug, name, description, capabilities, is_builtin, created_by) \
         VALUES ($1, $2, $3, $4, $5, false, $6) \
         RETURNING id, workspace_id, slug, name, description, capabilities, is_builtin, \
                   created_by, created_at, updated_at, 0::bigint AS member_count",
    )
    .bind(ctx.ws.workspace_id.as_uuid())
    .bind(&slug)
    .bind(&name)
    .bind(&description)
    .bind(&cap_strs)
    .bind(ctx.auth.user_id.as_uuid())
    .fetch_one(&mut *tx)
    .await
    .map_err(map_unique_role_err)?;
    let dto = map_role_row(&inserted)?;

    let (used_totp, approval_audit) = consume_governance_gates_on_tx(
        &mut tx,
        &state,
        &ctx,
        ACTION_IAM_ROLE_MUTATE,
        &slug,
        Some((ACTION_IAM_ROLE_MUTATE, &payload_sha256)),
        peeked.used_totp,
    )
    .await?;

    if let Some(audit) = approval_audit {
        audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await?;
    }
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up: used_totp,
            action: "iam.role.created",
            target_type: "iam_role",
            target_id: &dto.id.to_string(),
            metadata: json!({
                "slug": dto.slug,
                "name": dto.name,
                "capabilities": cap_strs,
            }),
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok((StatusCode::CREATED, ok_json(&ctx.req_id, dto)))
}

/// `PUT /api/v1/iam/roles/{id}` (`iam:manage` / `admin` + Step-Up + workspace 4-Eyes + HA fencing).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, role_id = %id))]
pub async fn update_role(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
    payload: Result<Json<UpdateIamRoleRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_workspace(Capability::IamManage, WorkspaceRole::Admin)?;
    let req = map_json_rejection(payload)?;

    let name = validate_iam_role_name(&req.name)?;
    let description = validate_iam_role_description(&req.description)?;
    let capabilities = validate_iam_capabilities(&req.capabilities)?;
    enforce_no_role_cap_amplification(&ctx.policy, &capabilities)?;
    let cap_strs: Vec<String> = capabilities.iter().map(|c| c.as_str().to_owned()).collect();
    let target_str = id.to_string();

    let peeked = StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_IAM_ROLE_MUTATE, &target_str)),
    )
    .await?;

    let payload_sha256 = canonical_payload_sha256(&json!({
        "capabilities": &cap_strs,
        "description": &description,
        "name": &name,
        "role_id": id,
    }));

    // Lock order: workspaces -> iam_roles -> iam_member_roles -> change_requests -> audit_chain_state.
    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    lock_workspace_row(&mut tx, ctx.ws.workspace_id).await?;

    let existing = sqlx::query(
        "SELECT is_builtin, slug FROM iam_roles WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(ctx.ws.workspace_id.as_uuid())
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(existing) = existing else {
        tx.rollback().await?;
        return Err(AppError::new(ErrorCode::NotFound, "IAM role not found"));
    };
    let is_builtin: bool = existing.try_get("is_builtin")?;
    if is_builtin {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            "built-in IAM roles cannot be modified",
        ));
    }

    let affected_uuids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT user_id FROM iam_member_roles \
         WHERE workspace_id = $1 AND role_id = $2 ORDER BY user_id ASC",
    )
    .bind(ctx.ws.workspace_id.as_uuid())
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;
    if !ctx.policy.is_workspace_admin() && affected_uuids.contains(&ctx.auth.user_id.as_uuid()) {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "non-admin IAM manager cannot modify a role assigned to themselves",
        ));
    }

    let updated = sqlx::query(
        "UPDATE iam_roles \
         SET name = $3, description = $4, capabilities = $5, updated_at = now() \
         WHERE workspace_id = $1 AND id = $2 \
         RETURNING id, workspace_id, slug, name, description, capabilities, is_builtin, \
                   created_by, created_at, updated_at, $6::bigint AS member_count",
    )
    .bind(ctx.ws.workspace_id.as_uuid())
    .bind(id)
    .bind(&name)
    .bind(&description)
    .bind(&cap_strs)
    .bind(i64::try_from(affected_uuids.len()).unwrap_or(i64::MAX))
    .fetch_one(&mut *tx)
    .await
    .map_err(map_unique_role_err)?;
    let dto = map_role_row(&updated)?;

    let (used_totp, approval_audit) = consume_governance_gates_on_tx(
        &mut tx,
        &state,
        &ctx,
        ACTION_IAM_ROLE_MUTATE,
        &target_str,
        Some((ACTION_IAM_ROLE_MUTATE, &payload_sha256)),
        peeked.used_totp,
    )
    .await?;

    if let Some(audit) = approval_audit {
        audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await?;
    }
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up: used_totp,
            action: "iam.role.updated",
            target_type: "iam_role",
            target_id: &target_str,
            metadata: json!({
                "slug": dto.slug,
                "name": dto.name,
                "capabilities": cap_strs,
                "affected_members": affected_uuids.len(),
            }),
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    let affected_users: Vec<UserId> = affected_uuids
        .iter()
        .copied()
        .map(UserId::from_uuid)
        .collect();
    fence_workspace_users(&state, ctx.ws.workspace_id, &affected_users).await;
    Ok(ok_json(&ctx.req_id, dto))
}

/// `DELETE /api/v1/iam/roles/{id}` (`iam:manage` / `admin` + Step-Up + workspace 4-Eyes + HA fencing).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, role_id = %id))]
pub async fn delete_role(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_workspace(Capability::IamManage, WorkspaceRole::Admin)?;
    let target_str = id.to_string();

    let peeked = StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_IAM_ROLE_DELETE, &target_str)),
    )
    .await?;

    // Lock order: workspaces -> iam_roles -> iam_member_roles -> change_requests -> audit_chain_state.
    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    lock_workspace_row(&mut tx, ctx.ws.workspace_id).await?;

    let existing = sqlx::query(
        "SELECT slug, is_builtin FROM iam_roles WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(ctx.ws.workspace_id.as_uuid())
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(existing) = existing else {
        tx.rollback().await?;
        return Err(AppError::new(ErrorCode::NotFound, "IAM role not found"));
    };
    let slug: String = existing.try_get("slug")?;
    let is_builtin: bool = existing.try_get("is_builtin")?;
    if is_builtin {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            "built-in IAM roles cannot be deleted",
        ));
    }

    let affected_uuids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT user_id FROM iam_member_roles \
         WHERE workspace_id = $1 AND role_id = $2 ORDER BY user_id ASC",
    )
    .bind(ctx.ws.workspace_id.as_uuid())
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;
    if !ctx.policy.is_workspace_admin() && affected_uuids.contains(&ctx.auth.user_id.as_uuid()) {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "non-admin IAM manager cannot delete a role assigned to themselves",
        ));
    }

    sqlx::query("DELETE FROM iam_roles WHERE workspace_id = $1 AND id = $2")
        .bind(ctx.ws.workspace_id.as_uuid())
        .bind(id)
        .execute(&mut *tx)
        .await?;

    let payload_sha256 = canonical_payload_sha256(&json!({
        "role_id": id,
        "slug": &slug,
    }));
    let (used_totp, approval_audit) = consume_governance_gates_on_tx(
        &mut tx,
        &state,
        &ctx,
        ACTION_IAM_ROLE_DELETE,
        &target_str,
        Some((ACTION_IAM_ROLE_DELETE, &payload_sha256)),
        peeked.used_totp,
    )
    .await?;

    if let Some(audit) = approval_audit {
        audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await?;
    }
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up: used_totp,
            action: "iam.role.deleted",
            target_type: "iam_role",
            target_id: &target_str,
            metadata: json!({
                "slug": slug,
                "affected_members": affected_uuids.len(),
            }),
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    let affected_users: Vec<UserId> = affected_uuids
        .iter()
        .copied()
        .map(UserId::from_uuid)
        .collect();
    fence_workspace_users(&state, ctx.ws.workspace_id, &affected_users).await;
    Ok(ok_json(
        &ctx.req_id,
        DeleteIamRoleResponse {
            deleted: true,
            id,
            affected_members: affected_uuids.len(),
        },
    ))
}

/// `GET /api/v1/iam/members/{user_id}/policy` (`iam:manage` / `admin`).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, target_user_id = %raw_uid))]
pub async fn get_member_policy(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_uid): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_workspace(Capability::IamManage, WorkspaceRole::Admin)?;
    let target_user_id: UserId = raw_uid.parse()?;

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let Some(dto) = load_member_policy_in_tx(&mut tx, ctx.ws.workspace_id, target_user_id).await?
    else {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::NotFound,
            "workspace member not found",
        ));
    };
    tx.commit().await?;

    Ok(ok_json(&ctx.req_id, dto))
}

/// `PUT /api/v1/iam/members/{user_id}/policy` (`iam:manage` / `admin` + Step-Up + workspace 4-Eyes + HA fencing).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, target_user_id = %raw_uid))]
pub async fn update_member_policy(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_uid): Path<String>,
    payload: Result<Json<UpdateMemberIamPolicyRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_workspace(Capability::IamManage, WorkspaceRole::Admin)?;
    let target_user_id: UserId = raw_uid.parse()?;
    if !ctx.policy.is_workspace_admin() && target_user_id == ctx.auth.user_id {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "non-admin IAM manager cannot modify their own IAM policy",
        ));
    }
    let req = map_json_rejection(payload)?;

    let (role_ids, normalized_grants) = validate_member_policy_inputs(&req.role_ids, &req.grants)?;
    if !ctx.policy.is_workspace_admin() {
        for g in &normalized_grants {
            if g.effect == GrantEffect::Allow
                && !ctx.policy.allows_delegating_capability(
                    g.capability,
                    g.resource_kind,
                    g.resource_id.as_deref(),
                )
            {
                return Err(AppError::new(
                    ErrorCode::Forbidden,
                    format!(
                        "non-admin IAM manager cannot grant capability '{}' on '{:?}' that they do not hold",
                        g.capability, g.resource_kind
                    ),
                ));
            }
        }
    }
    let target_str = target_user_id.to_string();

    let peeked = StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_IAM_MEMBER_POLICY_UPDATE, &target_str)),
    )
    .await?;

    let grants_digest_json: Vec<serde_json::Value> = normalized_grants
        .iter()
        .map(|g| {
            json!({
                "capability": g.capability.as_str(),
                "effect": g.effect.as_str(),
                "resource_id": g.resource_id,
                "resource_kind": g.resource_kind.as_str(),
            })
        })
        .collect();
    let payload_sha256 = canonical_payload_sha256(&json!({
        "custom_policy_only": req.custom_policy_only,
        "grants": grants_digest_json,
        "role_ids": &role_ids,
        "user_id": target_user_id,
    }));

    // Strict total lock order:
    // workspaces -> workspace_members -> iam_roles -> iam_member_roles/grants -> change_requests -> audit_chain_state.
    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    lock_workspace_row(&mut tx, ctx.ws.workspace_id).await?;

    let member_role_raw: Option<String> = sqlx::query_scalar(
        "SELECT role FROM workspace_members WHERE workspace_id = $1 AND user_id = $2 FOR UPDATE",
    )
    .bind(ctx.ws.workspace_id.as_uuid())
    .bind(target_user_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    let Some(member_role_raw) = member_role_raw else {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::NotFound,
            "workspace member not found",
        ));
    };
    let member_role = WorkspaceRole::from_db_str(&member_role_raw)?;
    if member_role == WorkspaceRole::Admin && !ctx.policy.is_workspace_admin() {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "workspace admin role required to modify an admin member policy",
        ));
    }
    if member_role == WorkspaceRole::Admin
        && (req.custom_policy_only || !role_ids.is_empty() || !normalized_grants.is_empty())
    {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "workspace admins cannot be assigned custom_policy_only, custom roles, or resource grants",
        ));
    }
    if !req.custom_policy_only
        && let Err(err) = ctx.policy.require_delegatable_legacy_role(member_role)
    {
        tx.rollback().await?;
        return Err(err);
    }

    if !role_ids.is_empty() {
        let locked_roles = sqlx::query(
            "SELECT id, capabilities FROM iam_roles \
             WHERE workspace_id = $1 AND id = ANY($2::uuid[]) \
             ORDER BY id ASC FOR UPDATE",
        )
        .bind(ctx.ws.workspace_id.as_uuid())
        .bind(role_ids.as_slice())
        .fetch_all(&mut *tx)
        .await?;
        if locked_roles.len() != role_ids.len() {
            tx.rollback().await?;
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "one or more role_ids do not exist in this workspace",
            ));
        }
        if !ctx.policy.is_workspace_admin() {
            for row in &locked_roles {
                let raw_caps: Vec<String> = row.try_get("capabilities")?;
                for raw in &raw_caps {
                    let cap = raw.parse::<Capability>()?;
                    if !ctx
                        .policy
                        .allows_delegating_capability(cap, ResourceKind::Wildcard, None)
                    {
                        tx.rollback().await?;
                        return Err(AppError::new(
                            ErrorCode::Forbidden,
                            format!(
                                "non-admin IAM manager cannot assign role containing capability '{cap}' that they do not hold"
                            ),
                        ));
                    }
                }
            }
        }
    }

    sqlx::query(
        "UPDATE workspace_members SET custom_policy_only = $3 \
         WHERE workspace_id = $1 AND user_id = $2",
    )
    .bind(ctx.ws.workspace_id.as_uuid())
    .bind(target_user_id.as_uuid())
    .bind(req.custom_policy_only)
    .execute(&mut *tx)
    .await?;

    sqlx::query("DELETE FROM iam_member_roles WHERE workspace_id = $1 AND user_id = $2")
        .bind(ctx.ws.workspace_id.as_uuid())
        .bind(target_user_id.as_uuid())
        .execute(&mut *tx)
        .await?;
    if !role_ids.is_empty() {
        sqlx::query(
            "INSERT INTO iam_member_roles (workspace_id, user_id, role_id, assigned_by) \
             SELECT $1, $2, r, $3 FROM UNNEST($4::uuid[]) AS r",
        )
        .bind(ctx.ws.workspace_id.as_uuid())
        .bind(target_user_id.as_uuid())
        .bind(ctx.auth.user_id.as_uuid())
        .bind(role_ids.as_slice())
        .execute(&mut *tx)
        .await?;
    }

    sqlx::query("DELETE FROM iam_resource_grants WHERE workspace_id = $1 AND user_id = $2")
        .bind(ctx.ws.workspace_id.as_uuid())
        .bind(target_user_id.as_uuid())
        .execute(&mut *tx)
        .await?;
    if !normalized_grants.is_empty() {
        let caps: Vec<&str> = normalized_grants
            .iter()
            .map(|g| g.capability.as_str())
            .collect();
        let kinds: Vec<&str> = normalized_grants
            .iter()
            .map(|g| g.resource_kind.as_str())
            .collect();
        let rids: Vec<Option<&str>> = normalized_grants
            .iter()
            .map(|g| g.resource_id.as_deref())
            .collect();
        let effects: Vec<&str> = normalized_grants
            .iter()
            .map(|g| g.effect.as_str())
            .collect();
        sqlx::query(
            "INSERT INTO iam_resource_grants \
             (workspace_id, user_id, capability, resource_kind, resource_id, effect, granted_by) \
             SELECT $1, $2, cap, rk, rid, eff, $3 \
             FROM UNNEST($4::text[], $5::text[], $6::text[], $7::text[]) AS t(cap, rk, rid, eff)",
        )
        .bind(ctx.ws.workspace_id.as_uuid())
        .bind(target_user_id.as_uuid())
        .bind(ctx.auth.user_id.as_uuid())
        .bind(caps.as_slice())
        .bind(kinds.as_slice())
        .bind(rids.as_slice())
        .bind(effects.as_slice())
        .execute(&mut *tx)
        .await?;
    }

    let (used_totp, approval_audit) = consume_governance_gates_on_tx(
        &mut tx,
        &state,
        &ctx,
        ACTION_IAM_MEMBER_POLICY_UPDATE,
        &target_str,
        Some((ACTION_IAM_MEMBER_POLICY_UPDATE, &payload_sha256)),
        peeked.used_totp,
    )
    .await?;

    let dto = load_member_policy_in_tx(&mut tx, ctx.ws.workspace_id, target_user_id)
        .await?
        .ok_or_else(|| AppError::new(ErrorCode::NotFound, "workspace member not found"))?;

    if let Some(audit) = approval_audit {
        audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await?;
    }
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up: used_totp,
            action: "iam.member_policy.updated",
            target_type: "workspace_member",
            target_id: &target_str,
            metadata: json!({
                "custom_policy_only": req.custom_policy_only,
                "role_ids": role_ids,
                "grant_count": normalized_grants.len(),
            }),
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    fence_workspace_users(&state, ctx.ws.workspace_id, &[target_user_id]).await;
    Ok(ok_json(&ctx.req_id, dto))
}

fn enforce_no_role_cap_amplification(
    policy: &PolicyEngine,
    capabilities: &[Capability],
) -> Result<(), AppError> {
    if policy.is_workspace_admin() {
        return Ok(());
    }
    for &cap in capabilities {
        if !policy.allows_delegating_capability(cap, ResourceKind::Wildcard, None) {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                format!(
                    "non-admin IAM manager cannot include capability '{cap}' that they do not hold"
                ),
            ));
        }
    }
    Ok(())
}

async fn lock_workspace_row(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: WorkspaceId,
) -> Result<(), AppError> {
    let ws_locked: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM workspaces WHERE id = $1 FOR UPDATE")
            .bind(workspace_id.as_uuid())
            .fetch_optional(&mut **tx)
            .await?;
    if ws_locked.is_none() {
        return Err(AppError::new(ErrorCode::NotFound, "workspace not found"));
    }
    Ok(())
}

async fn load_member_policy_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: WorkspaceId,
    target_user_id: UserId,
) -> Result<Option<MemberIamPolicyDto>, AppError> {
    let Some(loaded) = load_member_policy_rows_in_tx(tx, workspace_id, target_user_id).await?
    else {
        return Ok(None);
    };
    Ok(Some(MemberIamPolicyDto {
        workspace_id,
        user_id: target_user_id,
        base_role: loaded.base_role,
        custom_policy_only: loaded.custom_policy_only,
        allowed_namespaces: loaded.allowed_namespaces,
        allowed_cluster_ids: loaded.allowed_cluster_ids,
        roles: loaded.roles,
        grants: loaded.grants,
    }))
}

fn map_role_row(row: &sqlx::postgres::PgRow) -> Result<IamRoleDto, AppError> {
    let raw_caps: Vec<String> = row.try_get("capabilities")?;
    let mut capabilities = Vec::with_capacity(raw_caps.len());
    for raw in &raw_caps {
        capabilities.push(raw.parse::<Capability>()?);
    }
    Ok(IamRoleDto {
        id: row.try_get("id")?,
        workspace_id: WorkspaceId::from_uuid(row.try_get("workspace_id")?),
        slug: row.try_get("slug")?,
        name: row.try_get("name")?,
        description: row.try_get("description")?,
        capabilities,
        is_builtin: row.try_get("is_builtin")?,
        member_count: row.try_get("member_count")?,
        created_by: row
            .try_get::<Option<Uuid>, _>("created_by")?
            .map(UserId::from_uuid),
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

fn map_unique_role_err(err: sqlx::Error) -> AppError {
    if let sqlx::Error::Database(ref db_err) = err
        && db_err.code().as_deref() == Some("23505")
    {
        return AppError::new(
            ErrorCode::Conflict,
            "an IAM role with this slug or name already exists in this workspace",
        );
    }
    AppError::from(err)
}
