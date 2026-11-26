//! Audit hash-chain integrity verifier endpoint (`GET /api/v1/audit/verify-chain`).

use axum::extract::State;
use axum::response::IntoResponse;

use crate::AppState;
use crate::auth::rbac::{AuthUser, WorkspaceContext, WorkspaceRole};
use crate::db::{begin_workspace_repeatable_read_tx, verify_workspace_audit_chain};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;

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
