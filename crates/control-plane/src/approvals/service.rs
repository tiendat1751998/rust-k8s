//! 4-Eyes `change_requests` service logic: non-self-approval, expiry, and atomic consume.

use std::net::IpAddr;

use axum::http::HeaderMap;
use chrono::{DateTime, Utc};
use common::{ErrorCode, UserId, WorkspaceId};
use serde_json::json;
use sqlx::{Postgres, Row, Transaction};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::AppState;
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;

pub use super::dto::{
    ACTION_APIKEY_ROTATE, ACTION_BACKUP_POLICY_DELETE, ACTION_BACKUP_RESTORE,
    ACTION_BACKUP_ROLLBACK, ACTION_CLUSTER_MUTATE, ACTION_DOCKER_CONTAINER_REMOVE,
    ACTION_DOCKER_IMAGE_PRUNE, ACTION_DOCKER_IMAGE_REMOVE, ACTION_DOCKER_NETWORK_PRUNE,
    ACTION_DOCKER_STACK_BIND_MOUNT, ACTION_DOCKER_STACK_REMOVE_VOLUMES, ACTION_DOCKER_VOLUME_PRUNE,
    ACTION_DOCKER_VOLUME_REMOVE, ACTION_DRIFT_ACCEPT, ACTION_GITOPS_SYNC, ACTION_HELM_ROLLBACK,
    ACTION_HELM_UNINSTALL, ACTION_HOST_DRAIN, ACTION_HOST_FILE_MUTATE, ACTION_HOST_PTY,
    ACTION_HOST_ROTATE_TOKEN, ACTION_HOST_SYSTEMD_STOP, ACTION_K8S_KUBE_SYSTEM_MUTATE,
    ACTION_K8S_RESCUE_REMEDIATE, ACTION_MEMBER_ADD_ADMIN, ACTION_MEMBER_INVITE_ADMIN,
    ACTION_MEMBER_PROMOTE_ADMIN, ACTION_PG_PROMOTE, ACTION_PLAYBOOK_TRIGGER,
    ACTION_REGISTRY_DELETE, ACTION_REGISTRY_MUTATE, ACTION_SCRIPT_RUN,
    ACTION_SETTINGS_SECURITY_DOWNGRADE, ApprovalActionStatus, ChangeRequestDto,
    CreateApprovalRequest, RejectApprovalRequest, X_APPROVAL_REQUEST_ID_HEADER,
    canonical_payload_sha256, merge_ws_approval_header,
};
pub(crate) use super::dto::{
    compute_expiry, decode_or_compute_payload_sha256, map_change_request_row, map_domain_err,
};

/// Deferred `approval.consumed` audit payload so callers lock/mutate domain rows BEFORE `audit_chain_state`.
#[derive(Debug, Clone)]
pub struct ConsumedApprovalAudit {
    pub workspace_id: WorkspaceId,
    pub actor_user_id: UserId,
    pub request_id: Option<Uuid>,
    pub ip_addr: Option<IpAddr>,
    pub approval_id: Uuid,
    pub action_kind: String,
    pub target_id: String,
    pub requested_by: UserId,
    pub approved_by: UserId,
    pub step_up_used: bool,
}

impl ConsumedApprovalAudit {
    /// Writes `approval.consumed` into caller's open transaction AFTER all domain writes.
    pub async fn record(
        self,
        tx: &mut Transaction<'_, Postgres>,
        chain_key: &[u8; 32],
    ) -> Result<(), AppError> {
        record_audit_event(
            tx,
            chain_key,
            AuditEventInsert {
                workspace_id: self.workspace_id,
                actor_user_id: Some(self.actor_user_id),
                request_id: self.request_id,
                step_up: self.step_up_used,
                action: "approval.consumed",
                target_type: "change_request",
                target_id: &self.approval_id.to_string(),
                metadata: json!({
                    "action_kind": self.action_kind,
                    "target_id": self.target_id,
                    "requested_by": self.requested_by,
                    "approved_by": self.approved_by,
                }),
                ip_addr: self.ip_addr,
            },
        )
        .await?;
        Ok(())
    }
}

/// Checks whether 4-Eyes approval is enabled for `workspace_id` (`workspaces.settings.require_four_eyes` fallback to `AppConfig`).
pub async fn is_four_eyes_enabled(
    state: &AppState,
    workspace_id: WorkspaceId,
) -> Result<bool, AppError> {
    let val: Option<Option<bool>> = sqlx::query_scalar(
        "SELECT (settings->>'require_four_eyes')::boolean FROM workspaces WHERE id = $1",
    )
    .bind(workspace_id.as_uuid())
    .fetch_optional(&state.pool)
    .await?;
    Ok(val
        .flatten()
        .unwrap_or(state.config.require_four_eyes_default))
}

/// Enforces and atomically consumes a single-use `approved` `X-Approval-Request-Id` when 4-Eyes is enabled on the workspace.
#[allow(clippy::too_many_arguments)]
pub async fn consume_four_eyes_if_enabled(
    state: &AppState,
    workspace_id: WorkspaceId,
    actor_user_id: UserId,
    request_id: Option<Uuid>,
    ip_addr: Option<IpAddr>,
    headers: &HeaderMap,
    expected_action: &str,
    expected_target_id: &str,
    expected_payload_sha256: &[u8; 32],
    step_up_used: bool,
) -> Result<Option<Uuid>, AppError> {
    if !is_four_eyes_enabled(state, workspace_id).await? {
        return Ok(None);
    }

    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let consumed = consume_four_eyes_defer_audit_in_tx(
        &mut tx,
        state,
        workspace_id,
        actor_user_id,
        request_id,
        ip_addr,
        headers,
        expected_action,
        expected_target_id,
        expected_payload_sha256,
        step_up_used,
    )
    .await?;
    let approval_id = consumed.as_ref().map(|a| a.approval_id);
    if let Some(audit) = consumed {
        audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await?;
    }
    tx.commit().await?;
    Ok(approval_id)
}

fn parse_approval_header_id(headers: &HeaderMap, scope_label: &str) -> Result<Uuid, AppError> {
    let raw_id = headers
        .get(&X_APPROVAL_REQUEST_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::Forbidden,
                format!(
                    "{scope_label} requires 4-eyes approval; missing X-Approval-Request-Id header"
                ),
            )
        })?;
    Uuid::parse_str(raw_id).map_err(|_| {
        AppError::new(
            ErrorCode::InvalidInput,
            "X-Approval-Request-Id must be a valid UUID",
        )
    })
}

/// Checks workspace 4-Eyes toggle and atomically consumes `X-Approval-Request-Id` inside caller's TX,
/// returning a deferred [`ConsumedApprovalAudit`] that MUST be recorded AFTER all domain mutations.
#[allow(clippy::too_many_arguments)]
pub async fn consume_four_eyes_defer_audit_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    state: &AppState,
    workspace_id: WorkspaceId,
    actor_user_id: UserId,
    request_id: Option<Uuid>,
    ip_addr: Option<IpAddr>,
    headers: &HeaderMap,
    expected_action: &str,
    expected_target_id: &str,
    expected_payload_sha256: &[u8; 32],
    step_up_used: bool,
) -> Result<Option<ConsumedApprovalAudit>, AppError> {
    let val: Option<Option<bool>> = sqlx::query_scalar(
        "SELECT (settings->>'require_four_eyes')::boolean FROM workspaces WHERE id = $1",
    )
    .bind(workspace_id.as_uuid())
    .fetch_optional(&mut **tx)
    .await?;
    let enabled = val
        .flatten()
        .unwrap_or(state.config.require_four_eyes_default);
    if !enabled {
        return Ok(None);
    }

    let approval_id = parse_approval_header_id(headers, "workspace")?;

    let audit = consume_approval_defer_audit_tx(
        tx,
        workspace_id,
        actor_user_id,
        request_id,
        ip_addr,
        approval_id,
        expected_action,
        expected_target_id,
        expected_payload_sha256,
        step_up_used,
    )
    .await?;
    Ok(Some(audit))
}

/// Unconditionally consumes `X-Approval-Request-Id` inside caller's TX regardless of workspace
/// `require_four_eyes` toggle (mandatory 4-Eyes actions such as `pg.promote`).
#[allow(clippy::too_many_arguments)]
pub async fn consume_mandatory_four_eyes_defer_audit_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: WorkspaceId,
    actor_user_id: UserId,
    request_id: Option<Uuid>,
    ip_addr: Option<IpAddr>,
    headers: &HeaderMap,
    expected_action: &str,
    expected_target_id: &str,
    expected_payload_sha256: &[u8; 32],
    step_up_used: bool,
) -> Result<ConsumedApprovalAudit, AppError> {
    let approval_id = parse_approval_header_id(headers, "action")?;
    consume_approval_defer_audit_tx(
        tx,
        workspace_id,
        actor_user_id,
        request_id,
        ip_addr,
        approval_id,
        expected_action,
        expected_target_id,
        expected_payload_sha256,
        step_up_used,
    )
    .await
}

/// Consumes an approved 4-eyes `change_requests` row inside an already-open RLS transaction without touching `audit_chain_state`.
#[allow(clippy::too_many_arguments)]
pub async fn consume_approval_defer_audit_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: WorkspaceId,
    actor_user_id: UserId,
    request_id: Option<Uuid>,
    ip_addr: Option<IpAddr>,
    approval_id: Uuid,
    expected_action: &str,
    expected_target_id: &str,
    expected_payload_sha256: &[u8; 32],
    step_up_used: bool,
) -> Result<ConsumedApprovalAudit, AppError> {
    let row = sqlx::query(
        "SELECT action_kind, target_id, payload_sha256, requested_by, approved_by, status, expires_at \
         FROM change_requests WHERE id = $1 AND workspace_id = $2 FOR UPDATE",
    )
    .bind(approval_id)
    .bind(workspace_id.as_uuid())
    .fetch_optional(&mut **tx)
    .await?;

    let Some(row) = row else {
        return Err(AppError::new(
            ErrorCode::NotFound,
            "approval request not found in workspace",
        ));
    };

    let action_kind: String = row.try_get("action_kind")?;
    let target_id: String = row.try_get("target_id")?;
    let payload_sha256: Vec<u8> = row.try_get("payload_sha256")?;
    let requested_by = UserId::from_uuid(row.try_get("requested_by")?);
    let approved_by: Option<Uuid> = row.try_get("approved_by")?;
    let status: ApprovalActionStatus = row.try_get::<String, _>("status")?.parse()?;
    let expires_at: DateTime<Utc> = row.try_get("expires_at")?;

    if action_kind != expected_action || target_id != expected_target_id {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "approval request does not match requested action or target",
        ));
    }
    if !bool::from(payload_sha256.as_slice().ct_eq(expected_payload_sha256)) {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "approval request payload_sha256 does not match execution payload",
        ));
    }

    match status {
        ApprovalActionStatus::Consumed => {
            return Err(AppError::new(
                ErrorCode::Conflict,
                "approval request has already been consumed",
            ));
        }
        ApprovalActionStatus::Pending => {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "approval request is still pending admin approval",
            ));
        }
        ApprovalActionStatus::Rejected | ApprovalActionStatus::Expired => {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                format!("approval request is {}", status.as_str()),
            ));
        }
        ApprovalActionStatus::Approved => {}
    }

    if expires_at <= Utc::now() {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "approval request has expired",
        ));
    }
    let Some(approver) = approved_by.map(UserId::from_uuid) else {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "approval request is missing approver",
        ));
    };
    if approver == requested_by {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "4-eyes approval cannot be self-approved",
        ));
    }

    let res = sqlx::query(
        "UPDATE change_requests SET status = 'consumed' \
         WHERE id = $1 AND workspace_id = $2 AND status = 'approved'",
    )
    .bind(approval_id)
    .bind(workspace_id.as_uuid())
    .execute(&mut **tx)
    .await?;
    if res.rows_affected() != 1 {
        return Err(AppError::new(
            ErrorCode::Conflict,
            "approval request was concurrently consumed",
        ));
    }

    Ok(ConsumedApprovalAudit {
        workspace_id,
        actor_user_id,
        request_id,
        ip_addr,
        approval_id,
        action_kind,
        target_id,
        requested_by,
        approved_by: approver,
        step_up_used,
    })
}
