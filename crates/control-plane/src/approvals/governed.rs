//! Cohesive `GovernedMutationTx` helper unifying Step-Up TOTP peek/consume, 4-Eyes approval
//! consumption, and atomic workspace RLS cryptographic audit recording inside a single short TX.

#![forbid(unsafe_code)]

use serde_json::Value;
use sqlx::{Postgres, Transaction};

use crate::AppState;
use crate::approvals::{
    GovernanceApprovalAudit, canonical_payload_sha256,
    consume_four_eyes_defer_audit_in_tx_with_governance,
    consume_mandatory_four_eyes_defer_audit_in_tx_with_governance,
};
use crate::auth::StepUpVerified;
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::workloads::rbac_scope::RequestAuditCtx;

/// 4-Eyes enforcement policy applied inside [`GovernedMutationTx`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FourEyesGate {
    /// Enforce Step-Up only (no 4-Eyes ticket).
    None,
    /// Mandatory 4-Eyes in `team_four_eyes` mode (interactive Admin bypass in `solo_devops`).
    Mandatory { payload_sha256: [u8; 32] },
    /// Workspace-policy 4-Eyes (enforced when workspace `require_four_eyes = true`).
    WorkspacePolicy { payload_sha256: [u8; 32] },
}

impl FourEyesGate {
    /// Builds a mandatory 4-Eyes gate from a canonical JSON payload value.
    pub fn mandatory_json(canonical_payload: &Value) -> Self {
        Self::Mandatory {
            payload_sha256: canonical_payload_sha256(canonical_payload),
        }
    }

    /// Builds a workspace-policy 4-Eyes gate from a canonical JSON payload value.
    pub fn workspace_policy_json(canonical_payload: &Value) -> Self {
        Self::WorkspacePolicy {
            payload_sha256: canonical_payload_sha256(canonical_payload),
        }
    }

    /// Returns the expected SHA-256 payload digest when 4-Eyes is active.
    pub const fn payload_sha256(&self) -> Option<[u8; 32]> {
        match *self {
            Self::None => None,
            Self::Mandatory { payload_sha256 } | Self::WorkspacePolicy { payload_sha256 } => {
                Some(payload_sha256)
            }
        }
    }
}

/// Specification passed to [`GovernedMutationTx::begin`].
#[derive(Debug, Clone, Copy)]
pub struct GovernedMutationSpec<'a> {
    pub action: &'a str,
    pub target_binding: &'a str,
    pub four_eyes: FourEyesGate,
}

/// Active workspace-scoped PostgreSQL transaction with verified Step-Up + optional 4-Eyes
/// governance tokens consumed atomically alongside domain mutations and audit events.
pub struct GovernedMutationTx<'a> {
    tx: Transaction<'a, Postgres>,
    state: &'a AppState,
    ctx: &'a RequestAuditCtx,
    step_up_used: bool,
    approval_audit: Option<GovernanceApprovalAudit>,
}

impl<'a> GovernedMutationTx<'a> {
    /// Peeks Step-Up outside DB TX, opens a workspace-RLS transaction, consumes Step-Up and
    /// configured 4-Eyes gate inside the transaction so any later domain error rolls back cleanly.
    pub async fn begin(
        state: &'a AppState,
        ctx: &'a RequestAuditCtx,
        spec: GovernedMutationSpec<'_>,
    ) -> Result<Self, AppError> {
        StepUpVerified::peek_with_governance(
            state,
            &ctx.headers,
            &ctx.auth,
            ctx.ws,
            Some((spec.action, spec.target_binding)),
        )
        .await?;

        let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
        let step_up = StepUpVerified::consume_with_governance_in_tx(
            &mut tx,
            state,
            &ctx.headers,
            &ctx.auth,
            ctx.ws,
            Some((spec.action, spec.target_binding)),
        )
        .await?;

        let approval_audit = match spec.four_eyes {
            FourEyesGate::None => None,
            FourEyesGate::Mandatory { payload_sha256 } => Some(
                consume_mandatory_four_eyes_defer_audit_in_tx_with_governance(
                    &mut tx,
                    ctx.ws.workspace_id,
                    ctx.auth.user_id,
                    ctx.ws.role,
                    ctx.auth.session_id.is_some(),
                    ctx.req_id.as_uuid(),
                    ctx.ip_addr,
                    &ctx.headers,
                    spec.action,
                    spec.target_binding,
                    &payload_sha256,
                    step_up.used_totp,
                )
                .await?,
            ),
            FourEyesGate::WorkspacePolicy { payload_sha256 } => {
                consume_four_eyes_defer_audit_in_tx_with_governance(
                    &mut tx,
                    state,
                    ctx.ws.workspace_id,
                    ctx.auth.user_id,
                    ctx.ws.role,
                    ctx.auth.session_id.is_some(),
                    ctx.req_id.as_uuid(),
                    ctx.ip_addr,
                    &ctx.headers,
                    spec.action,
                    spec.target_binding,
                    &payload_sha256,
                    step_up.used_totp,
                )
                .await?
            }
        };

        Ok(Self {
            tx,
            state,
            ctx,
            step_up_used: step_up.used_totp,
            approval_audit,
        })
    }

    /// Mutable reference to the active workspace-RLS transaction for domain writes.
    pub fn tx_mut(&mut self) -> &mut Transaction<'a, Postgres> {
        &mut self.tx
    }

    /// Returns whether cryptographic TOTP Step-Up was exercised by the actor.
    pub const fn step_up_used(&self) -> bool {
        self.step_up_used
    }

    /// Records deferred 4-Eyes governance audit + domain audit event and commits the transaction.
    pub async fn commit_with_audit(
        mut self,
        audit_action: &str,
        target_type: &str,
        target_id: &str,
        metadata: Value,
    ) -> Result<bool, AppError> {
        if let Some(approval_audit) = self.approval_audit.take() {
            approval_audit
                .record(&mut self.tx, self.state.audit_chain_key.as_bytes())
                .await?;
        }
        record_audit_event(
            &mut self.tx,
            self.state.audit_chain_key.as_bytes(),
            AuditEventInsert {
                workspace_id: self.ctx.ws.workspace_id,
                actor_user_id: Some(self.ctx.auth.user_id),
                request_id: self.ctx.req_id.as_uuid(),
                step_up: self.step_up_used,
                action: audit_action,
                target_type,
                target_id,
                metadata,
                ip_addr: self.ctx.ip_addr,
            },
        )
        .await?;
        self.tx.commit().await?;
        Ok(self.step_up_used)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn four_eyes_gate_canonical_digest_is_key_order_independent_and_tamper_sensitive() {
        let a = FourEyesGate::mandatory_json(&json!({ "b": 2, "a": 1 }));
        let b = FourEyesGate::mandatory_json(&json!({ "a": 1, "b": 2 }));
        let c = FourEyesGate::mandatory_json(&json!({ "a": 1, "b": 3 }));
        assert_eq!(a.payload_sha256(), b.payload_sha256());
        assert_ne!(a.payload_sha256(), c.payload_sha256());
        assert!(FourEyesGate::None.payload_sha256().is_none());
    }
}
