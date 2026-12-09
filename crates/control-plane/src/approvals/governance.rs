//! Workspace governance mode (`solo_devops` vs `team_four_eyes`) single-source-of-truth PG16 enforcement.

use std::net::IpAddr;

use axum::http::HeaderMap;
use common::{ErrorCode, GovernanceMode, UserId, WorkspaceId};
use serde_json::json;
use sqlx::{PgConnection, PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::AppState;
use crate::auth::rbac::WorkspaceRole;
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;

use super::dto::X_APPROVAL_REQUEST_ID_HEADER;
use super::service::{
    ConsumedApprovalAudit, consume_four_eyes_defer_audit_in_tx,
    consume_mandatory_four_eyes_defer_audit_in_tx,
};

/// Deferred governance audit emitted inside caller's TX AFTER domain mutations succeed.
#[derive(Debug, Clone)]
pub enum GovernanceApprovalAudit {
    Consumed(ConsumedApprovalAudit),
    SoloAdminBypass {
        workspace_id: WorkspaceId,
        actor_user_id: UserId,
        request_id: Option<Uuid>,
        ip_addr: Option<IpAddr>,
        action_kind: String,
        target_id: String,
        step_up_used: bool,
    },
}

impl GovernanceApprovalAudit {
    pub fn approval_id(&self) -> Option<Uuid> {
        match self {
            Self::Consumed(audit) => Some(audit.approval_id),
            Self::SoloAdminBypass { .. } => None,
        }
    }

    pub const fn governance_mode(&self) -> GovernanceMode {
        match self {
            Self::Consumed(_) => GovernanceMode::TeamFourEyes,
            Self::SoloAdminBypass { .. } => GovernanceMode::SoloDevops,
        }
    }

    /// Writes `approval.consumed` or `approval.solo_bypass` into caller's open transaction AFTER domain writes.
    pub async fn record(
        self,
        tx: &mut Transaction<'_, Postgres>,
        chain_key: &[u8; 32],
    ) -> Result<(), AppError> {
        match self {
            Self::Consumed(audit) => audit.record(tx, chain_key).await,
            Self::SoloAdminBypass {
                workspace_id,
                actor_user_id,
                request_id,
                ip_addr,
                action_kind,
                target_id,
                step_up_used,
            } => {
                record_audit_event(
                    tx,
                    chain_key,
                    AuditEventInsert {
                        workspace_id,
                        actor_user_id: Some(actor_user_id),
                        request_id,
                        step_up: step_up_used,
                        action: "approval.solo_bypass",
                        target_type: "governance",
                        target_id: &target_id,
                        metadata: json!({
                            "action_kind": action_kind,
                            "target_id": target_id,
                            "governance_mode": GovernanceMode::SoloDevops.as_str(),
                            "solo_admin_bypass": true,
                        }),
                        ip_addr,
                    },
                )
                .await?;
                Ok(())
            }
        }
    }
}

/// Pure policy check: ONLY an interactive browser session (`has_interactive_session == true`)
/// holding `WorkspaceRole::Admin` in `GovernanceMode::SoloDevops` bypasses 2nd-Admin 4-Eyes.
pub const fn solo_admin_bypasses_four_eyes(
    mode: GovernanceMode,
    role: WorkspaceRole,
    has_interactive_session: bool,
) -> bool {
    has_interactive_session
        && matches!(
            (mode, role),
            (GovernanceMode::SoloDevops, WorkspaceRole::Admin)
        )
}

/// Loads authoritative `workspaces.governance_mode` inside an active PostgreSQL transaction (zero in-memory cache).
pub async fn load_workspace_governance_mode_in_tx(
    tx: &mut PgConnection,
    workspace_id: WorkspaceId,
) -> Result<GovernanceMode, AppError> {
    let raw: Option<String> =
        sqlx::query_scalar("SELECT governance_mode FROM workspaces WHERE id = $1")
            .bind(workspace_id.as_uuid())
            .fetch_optional(tx)
            .await?;
    let Some(mode_str) = raw else {
        return Err(AppError::new(ErrorCode::NotFound, "workspace not found"));
    };
    Ok(mode_str.parse()?)
}

/// Loads authoritative `workspaces.governance_mode` directly from PG16 pool (zero in-memory cache).
pub async fn load_workspace_governance_mode(
    pool: &PgPool,
    workspace_id: WorkspaceId,
) -> Result<GovernanceMode, AppError> {
    let raw: Option<String> =
        sqlx::query_scalar("SELECT governance_mode FROM workspaces WHERE id = $1")
            .bind(workspace_id.as_uuid())
            .fetch_optional(pool)
            .await?;
    let Some(mode_str) = raw else {
        return Err(AppError::new(ErrorCode::NotFound, "workspace not found"));
    };
    Ok(mode_str.parse()?)
}

/// Counts active workspace administrators including platform superadmins matching `auth/rbac.rs`.
pub async fn count_active_workspace_admins_in_tx(
    tx: &mut PgConnection,
    workspace_id: WorkspaceId,
) -> Result<i64, AppError> {
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) \
         FROM users u \
         LEFT JOIN workspace_members wm \
           ON wm.user_id = u.id AND wm.workspace_id = $1 \
         WHERE u.is_active = true \
           AND (wm.role = 'admin' OR (u.is_superadmin = true AND wm.user_id IS NULL))",
    )
    .bind(workspace_id.as_uuid())
    .fetch_one(tx)
    .await?;
    Ok(count)
}

/// Counts active workspace administrators including platform superadmins directly from PG16 pool.
pub async fn count_active_workspace_admins(
    pool: &PgPool,
    workspace_id: WorkspaceId,
) -> Result<i64, AppError> {
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) \
         FROM users u \
         LEFT JOIN workspace_members wm \
           ON wm.user_id = u.id AND wm.workspace_id = $1 \
         WHERE u.is_active = true \
           AND (wm.role = 'admin' OR (u.is_superadmin = true AND wm.user_id IS NULL))",
    )
    .bind(workspace_id.as_uuid())
    .fetch_one(pool)
    .await?;
    Ok(count)
}

/// Governance-aware workspace-policy 4-Eyes check & atomic consume outside an open transaction.
#[allow(clippy::too_many_arguments)]
pub async fn consume_four_eyes_if_enabled_with_governance(
    state: &AppState,
    workspace_id: WorkspaceId,
    actor_user_id: UserId,
    actor_role: WorkspaceRole,
    has_interactive_session: bool,
    request_id: Option<Uuid>,
    ip_addr: Option<IpAddr>,
    headers: &HeaderMap,
    expected_action: &str,
    expected_target_id: &str,
    expected_payload_sha256: &[u8; 32],
    step_up_used: bool,
) -> Result<Option<Uuid>, AppError> {
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let audit = consume_four_eyes_defer_audit_in_tx_with_governance(
        &mut tx,
        state,
        workspace_id,
        actor_user_id,
        actor_role,
        has_interactive_session,
        request_id,
        ip_addr,
        headers,
        expected_action,
        expected_target_id,
        expected_payload_sha256,
        step_up_used,
    )
    .await?;
    let approval_id = audit
        .as_ref()
        .and_then(GovernanceApprovalAudit::approval_id);
    if let Some(a) = audit {
        a.record(&mut tx, state.audit_chain_key.as_bytes()).await?;
    }
    tx.commit().await?;
    Ok(approval_id)
}

/// Governance-aware workspace-policy 4-Eyes check inside caller's active transaction.
///
/// - `TeamFourEyes` (default): preserves 100% of existing `consume_four_eyes_defer_audit_in_tx` behavior.
/// - `SoloDevops`: ONLY interactive `WorkspaceRole::Admin` sessions bypass the 2nd-Admin ticket when no explicit
///   `X-Approval-Request-Id` header is provided; `Operator`/`Viewer`/API-keys NEVER get Solo Admin bypass.
#[allow(clippy::too_many_arguments)]
pub async fn consume_four_eyes_defer_audit_in_tx_with_governance(
    tx: &mut Transaction<'_, Postgres>,
    state: &AppState,
    workspace_id: WorkspaceId,
    actor_user_id: UserId,
    actor_role: WorkspaceRole,
    has_interactive_session: bool,
    request_id: Option<Uuid>,
    ip_addr: Option<IpAddr>,
    headers: &HeaderMap,
    expected_action: &str,
    expected_target_id: &str,
    expected_payload_sha256: &[u8; 32],
    step_up_used: bool,
) -> Result<Option<GovernanceApprovalAudit>, AppError> {
    let mode = load_workspace_governance_mode_in_tx(&mut *tx, workspace_id).await?;
    let has_approval_header = headers.get(&X_APPROVAL_REQUEST_ID_HEADER).is_some();
    if solo_admin_bypasses_four_eyes(mode, actor_role, has_interactive_session)
        && !has_approval_header
    {
        return Ok(Some(GovernanceApprovalAudit::SoloAdminBypass {
            workspace_id,
            actor_user_id,
            request_id,
            ip_addr,
            action_kind: expected_action.to_owned(),
            target_id: expected_target_id.to_owned(),
            step_up_used,
        }));
    }

    let consumed = consume_four_eyes_defer_audit_in_tx(
        tx,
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
    Ok(consumed.map(GovernanceApprovalAudit::Consumed))
}

/// Governance-aware mandatory 4-Eyes check inside caller's active transaction.
///
/// - `TeamFourEyes` (default): unconditionally requires & consumes approved peer `X-Approval-Request-Id`.
/// - `SoloDevops`: ONLY interactive `WorkspaceRole::Admin` sessions bypass the 2nd-Admin ticket when no explicit
///   `X-Approval-Request-Id` header is provided; `Operator`/`Viewer`/API-keys NEVER get Solo Admin bypass.
#[allow(clippy::too_many_arguments)]
pub async fn consume_mandatory_four_eyes_defer_audit_in_tx_with_governance(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: WorkspaceId,
    actor_user_id: UserId,
    actor_role: WorkspaceRole,
    has_interactive_session: bool,
    request_id: Option<Uuid>,
    ip_addr: Option<IpAddr>,
    headers: &HeaderMap,
    expected_action: &str,
    expected_target_id: &str,
    expected_payload_sha256: &[u8; 32],
    step_up_used: bool,
) -> Result<GovernanceApprovalAudit, AppError> {
    let mode = load_workspace_governance_mode_in_tx(&mut *tx, workspace_id).await?;
    let has_approval_header = headers.get(&X_APPROVAL_REQUEST_ID_HEADER).is_some();
    if solo_admin_bypasses_four_eyes(mode, actor_role, has_interactive_session)
        && !has_approval_header
    {
        return Ok(GovernanceApprovalAudit::SoloAdminBypass {
            workspace_id,
            actor_user_id,
            request_id,
            ip_addr,
            action_kind: expected_action.to_owned(),
            target_id: expected_target_id.to_owned(),
            step_up_used,
        });
    }

    let consumed = consume_mandatory_four_eyes_defer_audit_in_tx(
        tx,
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
    Ok(GovernanceApprovalAudit::Consumed(consumed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn solo_admin_bypass_strictly_requires_solo_devops_admin_role_and_interactive_session() {
        assert!(solo_admin_bypasses_four_eyes(
            GovernanceMode::SoloDevops,
            WorkspaceRole::Admin,
            true,
        ));
        assert!(!solo_admin_bypasses_four_eyes(
            GovernanceMode::SoloDevops,
            WorkspaceRole::Admin,
            false,
        ));
        assert!(!solo_admin_bypasses_four_eyes(
            GovernanceMode::SoloDevops,
            WorkspaceRole::Operator,
            true,
        ));
        assert!(!solo_admin_bypasses_four_eyes(
            GovernanceMode::SoloDevops,
            WorkspaceRole::Viewer,
            true,
        ));
        assert!(!solo_admin_bypasses_four_eyes(
            GovernanceMode::TeamFourEyes,
            WorkspaceRole::Admin,
            true,
        ));
        assert!(!solo_admin_bypasses_four_eyes(
            GovernanceMode::TeamFourEyes,
            WorkspaceRole::Operator,
            true,
        ));
        assert!(!solo_admin_bypasses_four_eyes(
            GovernanceMode::TeamFourEyes,
            WorkspaceRole::Viewer,
            true,
        ));
    }
}
