//! `PATCH /api/v1/hosts/{id}/shell-approval` — Admin + bound Step-Up + optional 4-Eyes gate for Host PTY approval.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use common::{ErrorCode, NodeId};
use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::AppState;
use crate::approvals::{
    ACTION_HOST_SHELL_APPROVAL, canonical_payload_sha256, consume_four_eyes_defer_audit_in_tx,
};
use crate::auth::profile::ClientIp;
use crate::auth::rbac::{AuthUser, StepUpVerified, WorkspaceContext, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateHostShellApprovalRequest {
    pub approved: bool,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct HostShellApprovalResponse {
    pub node_id: NodeId,
    pub host_shell_approved: bool,
    pub host_shell_enabled: bool,
}

/// `PATCH /api/v1/hosts/{id}/shell-approval` (`admin` + `host.shell_approval` Step-Up + 4-Eyes when enabled).
#[tracing::instrument(skip(state, headers, payload), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, host_id = %raw_id))]
pub async fn update_host_shell_approval(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    (auth, ws): (AuthUser, WorkspaceContext),
    headers: HeaderMap,
    Path(raw_id): Path<String>,
    Json(payload): Json<UpdateHostShellApprovalRequest>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Admin)?;
    let node_id: NodeId = raw_id.parse()?;
    let node_target = node_id.to_string();

    if let Some(ref reason) = payload.reason {
        let r = reason.trim();
        if r.len() > 256 || r.chars().any(char::is_control) {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "reason must be <= 256 printable characters",
            ));
        }
    }

    StepUpVerified::peek_for_action_from_headers(
        &state.ephemeral_tokens,
        &headers,
        auth.user_id,
        ws.workspace_id,
        Some(("host.shell_approval", &node_target)),
    )
    .await?;

    #[cfg(any(test, feature = "test-support"))]
    if let Some(mem) = state.tunnel_hub.in_memory_store() {
        let rec = mem
            .get(node_id)
            .filter(|n| n.workspace_id == ws.workspace_id)
            .ok_or_else(|| AppError::new(ErrorCode::NotFound, "host not found in workspace"))?;
        let _step_up = StepUpVerified::consume_for_action_from_headers(
            &state.ephemeral_tokens,
            &headers,
            auth.user_id,
            ws.workspace_id,
            Some(("host.shell_approval", &node_target)),
        )
        .await?;
        mem.set_host_shell_approved(node_id, payload.approved);
        state
            .tunnel_hub
            .set_host_shell_approved(ws.workspace_id, node_id, payload.approved);
        return Ok(ok_json(
            &req_id,
            HostShellApprovalResponse {
                node_id,
                host_shell_approved: payload.approved,
                host_shell_enabled: rec.host_shell_enabled && payload.approved,
            },
        ));
    }

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let existing = sqlx::query(
        "SELECT host_shell_enabled FROM nodes WHERE id = $1 AND workspace_id = $2 FOR UPDATE",
    )
    .bind(node_id.as_uuid())
    .bind(ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    if existing.is_none() {
        tx.rollback().await?;
        return Err(AppError::new(ErrorCode::NotFound, "host not found"));
    }

    let payload_sha = canonical_payload_sha256(&serde_json::json!({
        "node_id": node_id,
        "approved": payload.approved,
    }));
    let four_eyes_audit = consume_four_eyes_defer_audit_in_tx(
        &mut tx,
        &state,
        ws.workspace_id,
        auth.user_id,
        req_id.as_uuid(),
        ip_addr,
        &headers,
        ACTION_HOST_SHELL_APPROVAL,
        &node_target,
        &payload_sha,
        true,
    )
    .await?;

    let _step_up = StepUpVerified::consume_for_action_from_headers(
        &state.ephemeral_tokens,
        &headers,
        auth.user_id,
        ws.workspace_id,
        Some(("host.shell_approval", &node_target)),
    )
    .await?;

    let updated = sqlx::query(
        "UPDATE nodes SET host_shell_approved = $3, updated_at = now() \
         WHERE id = $1 AND workspace_id = $2 \
         RETURNING host_shell_enabled, host_shell_approved",
    )
    .bind(node_id.as_uuid())
    .bind(ws.workspace_id.as_uuid())
    .bind(payload.approved)
    .fetch_one(&mut *tx)
    .await?;

    let agent_enabled: bool = updated.try_get("host_shell_enabled")?;
    let approved: bool = updated.try_get("host_shell_approved")?;
    let action = if approved {
        "host.shell.approved"
    } else {
        "host.shell.revoked"
    };
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: true,
            action,
            target_type: "node",
            target_id: &node_target,
            metadata: serde_json::json!({
                "approved": approved,
                "agent_reported_enabled": agent_enabled,
                "reason": payload.reason.as_deref().map(str::trim),
            }),
            ip_addr,
        },
    )
    .await?;
    if let Some(audit) = four_eyes_audit {
        audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await?;
    }
    tx.commit().await?;

    state
        .tunnel_hub
        .set_host_shell_approved(ws.workspace_id, node_id, approved);

    Ok(ok_json(
        &req_id,
        HostShellApprovalResponse {
            node_id,
            host_shell_approved: approved,
            host_shell_enabled: agent_enabled && approved,
        },
    ))
}
