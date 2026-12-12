//! HTTP handlers for `POST/GET /api/v1/approvals` and `/api/v1/approvals/{id}/{approve,reject}`.

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use chrono::Utc;
use common::{Capability, DomainError, ErrorCode, PageCursor, clamp_limit};
use serde::Deserialize;
use serde_json::json;
use sqlx::{Postgres, QueryBuilder};
use uuid::Uuid;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::auth::policy::{PolicyEngine, PolicyResource};
use crate::auth::profile::ClientIp;
use crate::auth::rbac::{AuthUser, WorkspaceContext, WorkspaceRole};
use crate::automation::load_effective_workspace_policy;
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::{ok_json, paginated_json};

use super::dto::{
    validate_action_and_target_with_default, validate_action_kind, validate_target_id,
};
use super::service::{
    ApprovalActionStatus, ChangeRequestDto, CreateApprovalRequest, RejectApprovalRequest,
    compute_expiry, decode_or_compute_payload_sha256, map_change_request_row, map_domain_err,
};

const APPROVAL_COLUMNS: &str = "id, workspace_id, action_kind, target_id, payload_sha256, \
    requested_by, approved_by, status, reason, created_at, decided_at, expires_at";

#[derive(Debug, Deserialize)]
pub struct ListApprovalsQuery {
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<u16>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub action_kind: Option<String>,
    #[serde(default)]
    pub target_id: Option<String>,
}

/// `POST /api/v1/approvals` (`operator+` or custom-policy write capability) — Creates a pending 4-Eyes approval request.
#[tracing::instrument(skip(state, payload, iam), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn create_approval(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    auth: AuthUser,
    ws: WorkspaceContext,
    iam: PolicyEngine,
    payload: Result<Json<CreateApprovalRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    iam.can_request_approvals()?;
    let req = map_json_rejection(payload)?;
    let policy =
        load_effective_workspace_policy(&state.pool, &state.config, ws.workspace_id).await?;
    let (action_kind, target_id, reason, ttl_secs) = validate_action_and_target_with_default(
        &req.action_kind,
        &req.target_id,
        req.reason.as_deref(),
        req.ttl_secs,
        policy.approval_ttl_secs,
    )?;
    iam.require_approval_action_capability(&action_kind)?;
    let payload_sha256 = decode_or_compute_payload_sha256(&req)?;
    let expires_at = compute_expiry(ttl_secs);

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let row = sqlx::query(&format!(
        "INSERT INTO change_requests \
         (workspace_id, action_kind, target_id, payload_sha256, requested_by, status, reason, expires_at) \
         VALUES ($1, $2, $3, $4, $5, 'pending', $6, $7) \
         RETURNING {APPROVAL_COLUMNS}"
    ))
    .bind(ws.workspace_id.as_uuid())
    .bind(&action_kind)
    .bind(&target_id)
    .bind(payload_sha256.as_slice())
    .bind(auth.user_id.as_uuid())
    .bind(reason.as_deref())
    .bind(expires_at)
    .fetch_one(&mut *tx)
    .await?;

    let dto = map_change_request_row(&row)?;
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "approval.requested",
            target_type: "change_request",
            target_id: &dto.id.to_string(),
            metadata: json!({
                "action_kind": dto.action_kind,
                "target_id": dto.target_id,
                "payload_sha256": dto.payload_sha256,
                "expires_at": dto.expires_at,
            }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    crate::alerts::notifiers::dispatch_telegram_approval_prompt(
        &state,
        ws.workspace_id,
        dto.id,
        &dto.action_kind,
        &dto.target_id,
        dto.reason.as_deref(),
    )
    .await;

    Ok((StatusCode::CREATED, ok_json(&req_id, dto)))
}

/// `GET /api/v1/approvals` (`operator+` or custom-policy write capability) — Cursor-paginated list of workspace change requests.
#[tracing::instrument(skip(state, query, iam), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn list_approvals(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    iam: PolicyEngine,
    Query(query): Query<ListApprovalsQuery>,
) -> Result<impl IntoResponse, AppError> {
    iam.can_request_approvals()?;
    let limit = clamp_limit(query.limit).map_err(map_domain_err)?;
    let status_filter = query
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::parse::<ApprovalActionStatus>)
        .transpose()?;
    let action_kind_filter = query
        .action_kind
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(validate_action_kind)
        .transpose()?;
    let target_id_filter = query
        .target_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(validate_target_id)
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

    let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(format!(
        "SELECT {APPROVAL_COLUMNS} FROM change_requests WHERE workspace_id = "
    ));
    qb.push_bind(ws.workspace_id.as_uuid());
    if !iam.is_workspace_admin()
        && !iam.allows(
            Capability::IamManage,
            PolicyResource::Workspace,
            WorkspaceRole::Admin,
        )
    {
        qb.push(" AND requested_by = ");
        qb.push_bind(auth.user_id.as_uuid());
    }
    if let Some(st) = status_filter {
        qb.push(" AND status = ");
        qb.push_bind(st.as_str());
    }
    if let Some(ref ak) = action_kind_filter {
        qb.push(" AND action_kind = ");
        qb.push_bind(ak.as_str());
    }
    if let Some(ref tid) = target_id_filter {
        qb.push(" AND target_id = ");
        qb.push_bind(tid.as_str());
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
    let mut items: Vec<ChangeRequestDto> = Vec::with_capacity(rows.len().min(usize::from(limit)));
    for row in rows.into_iter().take(usize::from(limit)) {
        items.push(map_change_request_row(&row)?);
    }
    let next_cursor = if has_more {
        items
            .last()
            .map(|c| {
                PageCursor {
                    ts: Some(c.created_at),
                    sort_key: None,
                    id: c.id,
                }
                .encode()
            })
            .transpose()?
    } else {
        None
    };

    Ok(paginated_json(&req_id, items, next_cursor, has_more, limit))
}

/// `POST /api/v1/approvals/{id}/approve` (`admin`, `approved_by != requested_by`).
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, approval_id = %id))]
pub async fn approve_approval(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    auth: AuthUser,
    ws: WorkspaceContext,
    iam: PolicyEngine,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    iam.require_workspace_admin()?;
    if auth.session_id.is_none() {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "interactive session authentication is required for four-eyes approval",
        ));
    }
    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let existing = sqlx::query(&format!(
        "SELECT {APPROVAL_COLUMNS} FROM change_requests WHERE id = $1 AND workspace_id = $2 FOR UPDATE"
    ))
    .bind(id)
    .bind(ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| AppError::new(ErrorCode::NotFound, "approval request not found"))?;

    let dto = map_change_request_row(&existing)?;
    if dto.status != ApprovalActionStatus::Pending {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            format!("approval request is already {}", dto.status.as_str()),
        ));
    }
    if dto.expires_at <= Utc::now() {
        sqlx::query(
            "UPDATE change_requests SET status = 'expired', decided_at = now() WHERE id = $1 AND workspace_id = $2",
        )
        .bind(id)
        .bind(ws.workspace_id.as_uuid())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "approval request has expired",
        ));
    }
    if dto.requested_by == auth.user_id {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "4-eyes approval forbids approving your own change request",
        ));
    }

    let updated = sqlx::query(&format!(
        "UPDATE change_requests \
         SET status = 'approved', approved_by = $3, decided_at = now() \
         WHERE id = $1 AND workspace_id = $2 AND status = 'pending' \
         RETURNING {APPROVAL_COLUMNS}"
    ))
    .bind(id)
    .bind(ws.workspace_id.as_uuid())
    .bind(auth.user_id.as_uuid())
    .fetch_one(&mut *tx)
    .await?;

    let updated_dto = map_change_request_row(&updated)?;
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "approval.approved",
            target_type: "change_request",
            target_id: &updated_dto.id.to_string(),
            metadata: json!({
                "action_kind": updated_dto.action_kind,
                "target_id": updated_dto.target_id,
                "requested_by": updated_dto.requested_by,
                "approved_by": auth.user_id,
            }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok(ok_json(&req_id, updated_dto))
}

/// `POST /api/v1/approvals/{id}/reject` (`admin`).
#[tracing::instrument(skip(state, ctx, raw_body), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, approval_id = %id))]
pub async fn reject_approval(
    State(state): State<AppState>,
    ctx: crate::workloads::rbac_scope::RequestAuditCtx,
    Path(id): Path<Uuid>,
    raw_body: axum::body::Bytes,
) -> Result<impl IntoResponse, AppError> {
    let crate::workloads::rbac_scope::RequestAuditCtx {
        req_id,
        ip_addr,
        auth,
        ws,
        policy: iam,
        ..
    } = ctx;
    iam.require_workspace_admin()?;
    if auth.session_id.is_none() {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "interactive session authentication is required to reject four-eyes requests",
        ));
    }
    let parsed: RejectApprovalRequest = if raw_body.is_empty() {
        RejectApprovalRequest { reason: None }
    } else {
        serde_json::from_slice(&raw_body).map_err(|_| {
            AppError::new(
                ErrorCode::InvalidInput,
                "invalid JSON payload for approval rejection",
            )
        })?
    };
    let reason = parsed
        .reason
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    if let Some(ref r) = reason
        && (r.len() > 500 || r.chars().any(char::is_control))
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "rejection reason must be <= 500 printable characters",
        ));
    }

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let existing = sqlx::query(&format!(
        "SELECT {APPROVAL_COLUMNS} FROM change_requests WHERE id = $1 AND workspace_id = $2 FOR UPDATE"
    ))
    .bind(id)
    .bind(ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| AppError::new(ErrorCode::NotFound, "approval request not found"))?;

    let dto = map_change_request_row(&existing)?;
    if dto.status != ApprovalActionStatus::Pending {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            format!("approval request is already {}", dto.status.as_str()),
        ));
    }

    let updated = sqlx::query(&format!(
        "UPDATE change_requests \
         SET status = 'rejected', reason = COALESCE($3, reason), decided_at = now() \
         WHERE id = $1 AND workspace_id = $2 AND status = 'pending' \
         RETURNING {APPROVAL_COLUMNS}"
    ))
    .bind(id)
    .bind(ws.workspace_id.as_uuid())
    .bind(reason.as_deref())
    .fetch_one(&mut *tx)
    .await?;

    let updated_dto = map_change_request_row(&updated)?;
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "approval.rejected",
            target_type: "change_request",
            target_id: &updated_dto.id.to_string(),
            metadata: json!({
                "action_kind": updated_dto.action_kind,
                "target_id": updated_dto.target_id,
                "requested_by": updated_dto.requested_by,
                "rejected_by": auth.user_id,
                "reason": updated_dto.reason,
            }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok(ok_json(&req_id, updated_dto))
}
