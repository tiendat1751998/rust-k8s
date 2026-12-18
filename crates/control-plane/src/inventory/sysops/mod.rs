//! Stage 5 M2 Linux System Ops REST endpoints (`/api/v1/hosts/{id}/{processes,firewall,packages,schedules,nginx}*`).
//!
//! Enforces workspace RLS, Admin RBAC + interactive-session-only Solo/Team governance parity,
//! per-host PG16 `ephemeral_tokens` CAS leases (`409`), cancel-safe `tokio::spawn` execution,
//! honest `step_up: used_totp` audit fidelity, and secret scrubbing.

pub mod certbot;
pub mod firewall;
pub mod fleet;
pub mod nginx;
pub mod nginx_revisions;
pub mod nginx_store;
pub mod nginx_traffic;
pub mod packages;
pub mod process;
pub mod schedules;

use std::net::IpAddr;
use std::time::Duration;

use axum::extract::Query;
use axum::extract::rejection::QueryRejection;
use common::{
    Capability, ClusterId, ErrorCode, GovernanceMode, InStreamRedactor, NodeId, UserId, WorkspaceId,
};
use serde_json::Value;
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

use crate::AppState;
use crate::approvals::{
    canonical_payload_sha256, consume_mandatory_four_eyes_defer_audit_in_tx_with_governance,
};
use crate::auth::rbac::StepUpVerified;
use crate::auth::{PolicyEngine, PolicyResource, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::ephemeral::{release_lease_async, try_acquire_lease_async};
use crate::error::AppError;
use crate::workloads::rbac_scope::RequestAuditCtx;

/// Closed set of distributed PG16 `ephemeral_tokens` lease domains for SysOps long mutations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SysOpsLeaseKind {
    Apt,
    Nginx,
}

impl SysOpsLeaseKind {
    pub(crate) fn lease_key(self, workspace_id: WorkspaceId, node_id: NodeId) -> String {
        match self {
            Self::Apt => format!("sysops_apt_lease:{workspace_id}:{node_id}"),
            Self::Nginx => format!("sysops_nginx_lease:{workspace_id}:{node_id}"),
        }
    }

    pub(crate) const fn busy_message(self) -> &'static str {
        match self {
            Self::Apt => "another APT package operation is currently in progress for this host",
            Self::Nginx => {
                "another Nginx configuration mutation is currently in progress for this host"
            }
        }
    }

    pub(crate) fn lease_ttl(self, state: &AppState) -> Duration {
        match self {
            Self::Apt => state.config.timings.sysops_apt_lease_ttl,
            Self::Nginx => state.config.timings.sysops_nginx_lease_ttl,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct AuditContextOwned {
    pub workspace_id: WorkspaceId,
    pub actor_user_id: UserId,
    pub request_id: Option<Uuid>,
    pub ip_addr: Option<IpAddr>,
}

impl From<&RequestAuditCtx> for AuditContextOwned {
    fn from(ctx: &RequestAuditCtx) -> Self {
        Self {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: ctx.auth.user_id,
            request_id: ctx.req_id.as_uuid(),
            ip_addr: ctx.ip_addr,
        }
    }
}

pub(crate) struct AuthorizedSysOpsMutation {
    pub hostname: String,
    pub step_up_used: bool,
    pub governance_mode: GovernanceMode,
}

pub(crate) struct LeasedSysOpsSpec<'a> {
    pub node_id: NodeId,
    pub lease_kind: SysOpsLeaseKind,
    pub action_const: &'a str,
    pub approval_payload: &'a Value,
    pub start_audit_action: &'a str,
    pub start_metadata: Value,
}

pub(crate) struct AcquiredSysOpsLease {
    pub hostname: String,
    pub lease_key: String,
    pub lease_owner: Uuid,
    pub step_up_used: bool,
    pub governance_mode: GovernanceMode,
}

pub(crate) fn map_query_rejection<T>(res: Result<Query<T>, QueryRejection>) -> Result<T, AppError> {
    res.map(|Query(v)| v).map_err(|err| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid query parameters: {}", err.body_text()),
        )
    })
}

/// Maps edge agent `AgentResponse::Error` to sanitized [`AppError`], preserving conflict/4xx/timeout semantics.
pub(crate) fn map_sysops_agent_err(code: ErrorCode, raw_message: &str) -> AppError {
    let message = InStreamRedactor::redact_str(raw_message);
    match code {
        ErrorCode::InvalidInput
        | ErrorCode::Forbidden
        | ErrorCode::NotFound
        | ErrorCode::Conflict
        | ErrorCode::UnprocessableEntity
        | ErrorCode::RateLimited
        | ErrorCode::UpstreamTimeout
        | ErrorCode::InternalError => AppError::new(code, message),
        _ => AppError::new(ErrorCode::AgentUnreachable, message),
    }
}

pub(crate) async fn load_node_hostname_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: WorkspaceId,
    node_id: NodeId,
) -> Result<String, AppError> {
    let hostname: Option<String> =
        sqlx::query_scalar("SELECT hostname FROM nodes WHERE id = $1 AND workspace_id = $2")
            .bind(node_id.as_uuid())
            .bind(workspace_id.as_uuid())
            .fetch_optional(&mut **tx)
            .await?;
    hostname.ok_or_else(|| AppError::new(ErrorCode::NotFound, "node not found"))
}

pub(crate) async fn load_node_hostname_and_cluster(
    state: &AppState,
    workspace_id: WorkspaceId,
    node_id: NodeId,
) -> Result<(String, Option<ClusterId>), AppError> {
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let row =
        sqlx::query("SELECT hostname, cluster_id FROM nodes WHERE id = $1 AND workspace_id = $2")
            .bind(node_id.as_uuid())
            .bind(workspace_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(|| AppError::new(ErrorCode::NotFound, "node not found"))?;
    tx.commit().await?;
    let hostname: String = row.try_get("hostname")?;
    let cluster_id = row
        .try_get::<Option<Uuid>, _>("cluster_id")?
        .map(ClusterId::from_uuid);
    Ok((hostname, cluster_id))
}

/// Loads `(hostname, cluster_id)` without leaking a `404` vs `403` node-existence oracle
/// to non-workspace-scoped callers.
pub(crate) async fn load_sysops_node_or_forbidden(
    state: &AppState,
    policy: &PolicyEngine,
    node_id: NodeId,
    cap: Capability,
    legacy_min_role: WorkspaceRole,
) -> Result<(String, Option<ClusterId>), AppError> {
    match load_node_hostname_and_cluster(state, policy.workspace_id(), node_id).await {
        Ok(pair) => Ok(pair),
        Err(err) if err.code() == ErrorCode::NotFound => {
            if !policy.allows(cap, PolicyResource::Workspace, legacy_min_role) {
                return Err(AppError::new(
                    ErrorCode::Forbidden,
                    format!(
                        "insufficient permissions for capability `{}` on requested node",
                        cap.as_str()
                    ),
                ));
            }
            Err(err)
        }
        Err(err) => Err(err),
    }
}

/// Loads `(hostname, cluster_id)` and enforces node-level capability authorization while
/// preventing `404` vs `403` existence oracles for non-workspace-scoped callers.
pub(crate) async fn load_authorized_sysops_node(
    state: &AppState,
    policy: &PolicyEngine,
    node_id: NodeId,
    cap: Capability,
    legacy_min_role: WorkspaceRole,
) -> Result<(String, Option<ClusterId>), AppError> {
    let (hostname, cluster_id) =
        load_sysops_node_or_forbidden(state, policy, node_id, cap, legacy_min_role).await?;
    policy.require_node(cap, node_id, cluster_id, legacy_min_role)?;
    Ok((hostname, cluster_id))
}

pub(crate) async fn record_sysops_audit_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    audit_chain_key: &[u8; 32],
    audit_ctx: AuditContextOwned,
    node_id: NodeId,
    step_up: bool,
    action: &str,
    metadata: Value,
) -> Result<(), AppError> {
    record_audit_event(
        tx,
        audit_chain_key,
        AuditEventInsert {
            workspace_id: audit_ctx.workspace_id,
            actor_user_id: Some(audit_ctx.actor_user_id),
            request_id: audit_ctx.request_id,
            step_up,
            action,
            target_type: "node",
            target_id: &node_id.to_string(),
            metadata,
            ip_addr: audit_ctx.ip_addr,
        },
    )
    .await?;
    Ok(())
}

pub(crate) async fn record_sysops_audit(
    state: &AppState,
    audit_ctx: AuditContextOwned,
    node_id: NodeId,
    step_up: bool,
    action: &str,
    metadata: Value,
) -> Result<(), AppError> {
    let mut tx = begin_workspace_tx(&state.pool, audit_ctx.workspace_id).await?;
    record_sysops_audit_in_tx(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        audit_ctx,
        node_id,
        step_up,
        action,
        metadata,
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

pub(crate) async fn release_sysops_lease_with_warn(
    pool: &sqlx::PgPool,
    lease_key: &str,
    owner_id: Uuid,
) {
    if let Err(err) = release_lease_async(pool, lease_key, owner_id).await {
        tracing::warn!(
            error = ?err,
            lease_key = %lease_key,
            owner_id = %owner_id,
            "failed releasing sysops node lease"
        );
    }
}

/// Authorizes fast non-leased SysOps mutations (Process Signal, Firewall, Cron):
/// RLS node check -> Step-Up peek -> mandatory 4-Eyes consume -> Step-Up consume -> audit commit.
pub(crate) async fn authorize_sysops_mutation(
    state: &AppState,
    ctx: &RequestAuditCtx,
    node_id: NodeId,
    action_const: &str,
    approval_payload: &Value,
) -> Result<AuthorizedSysOpsMutation, AppError> {
    let target = node_id.to_string();
    let (hostname, _) = load_node_hostname_and_cluster(state, ctx.ws.workspace_id, node_id).await?;
    let peeked = StepUpVerified::peek_with_governance(
        state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((action_const, &target)),
    )
    .await?;

    let approval_sha = canonical_payload_sha256(approval_payload);
    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let approval_audit = match consume_mandatory_four_eyes_defer_audit_in_tx_with_governance(
        &mut tx,
        ctx.ws.workspace_id,
        ctx.auth.user_id,
        ctx.ws.role,
        ctx.auth.session_id.is_some(),
        ctx.req_id.as_uuid(),
        ctx.ip_addr,
        &ctx.headers,
        action_const,
        &target,
        &approval_sha,
        peeked.used_totp,
    )
    .await
    {
        Ok(audit) => audit,
        Err(err) => {
            tx.rollback().await?;
            return Err(err);
        }
    };

    let step_up = match StepUpVerified::consume_with_governance(
        state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((action_const, &target)),
    )
    .await
    {
        Ok(s) => s,
        Err(err) => {
            tx.rollback().await?;
            return Err(err);
        }
    };

    let governance_mode = approval_audit.governance_mode();
    approval_audit
        .record(&mut tx, state.audit_chain_key.as_bytes())
        .await?;
    tx.commit().await?;
    Ok(AuthorizedSysOpsMutation {
        hostname,
        step_up_used: step_up.used_totp,
        governance_mode,
    })
}

/// Authorizes & acquires a distributed PG16 `ephemeral_tokens` CAS lease for long SysOps mutations (APT/Nginx).
pub(crate) async fn begin_leased_sysops_mutation(
    state: &AppState,
    ctx: &RequestAuditCtx,
    spec: LeasedSysOpsSpec<'_>,
) -> Result<AcquiredSysOpsLease, AppError> {
    let node_id = spec.node_id;
    let node_str = node_id.to_string();
    let _ = load_node_hostname_and_cluster(state, ctx.ws.workspace_id, node_id).await?;
    let peeked = StepUpVerified::peek_with_governance(
        state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((spec.action_const, &node_str)),
    )
    .await?;

    let approval_sha = canonical_payload_sha256(spec.approval_payload);
    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let hostname = load_node_hostname_in_tx(&mut tx, ctx.ws.workspace_id, node_id).await?;

    let approval_audit = match consume_mandatory_four_eyes_defer_audit_in_tx_with_governance(
        &mut tx,
        ctx.ws.workspace_id,
        ctx.auth.user_id,
        ctx.ws.role,
        ctx.auth.session_id.is_some(),
        ctx.req_id.as_uuid(),
        ctx.ip_addr,
        &ctx.headers,
        spec.action_const,
        &node_str,
        &approval_sha,
        peeked.used_totp,
    )
    .await
    {
        Ok(audit) => audit,
        Err(err) => {
            tx.rollback().await?;
            return Err(err);
        }
    };

    let lease_key = spec.lease_kind.lease_key(ctx.ws.workspace_id, node_id);
    let lease_owner = Uuid::new_v4();
    let acquired = try_acquire_lease_async(
        &state.pool,
        &lease_key,
        lease_owner,
        spec.lease_kind.lease_ttl(state),
    )
    .await?;
    if !acquired {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            spec.lease_kind.busy_message(),
        ));
    }

    let finish = async {
        let step_up = StepUpVerified::consume_with_governance(
            state,
            &ctx.headers,
            &ctx.auth,
            ctx.ws,
            Some((spec.action_const, &node_str)),
        )
        .await?;
        let governance_mode = approval_audit.governance_mode();
        approval_audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await?;
        record_sysops_audit_in_tx(
            &mut tx,
            state.audit_chain_key.as_bytes(),
            AuditContextOwned::from(ctx),
            node_id,
            step_up.used_totp,
            spec.start_audit_action,
            spec.start_metadata,
        )
        .await?;
        Ok::<_, AppError>((step_up.used_totp, governance_mode))
    }
    .await;

    let (step_up_used, governance_mode) = match finish {
        Ok(pair) => pair,
        Err(err) => {
            if let Err(rb_err) = tx.rollback().await {
                tracing::warn!(error = ?rb_err, "rollback failed after leased sysops auth error");
            }
            release_sysops_lease_with_warn(&state.pool, &lease_key, lease_owner).await;
            return Err(err);
        }
    };

    if let Err(err) = tx.commit().await {
        release_sysops_lease_with_warn(&state.pool, &lease_key, lease_owner).await;
        return Err(err.into());
    }

    Ok(AcquiredSysOpsLease {
        hostname,
        lease_key,
        lease_owner,
        step_up_used,
        governance_mode,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn sysops_lease_keys_and_agent_error_mapping_preserve_semantics() {
        let ws = WorkspaceId::new_v4();
        let node = NodeId::new_v4();
        assert_eq!(
            SysOpsLeaseKind::Apt.lease_key(ws, node),
            format!("sysops_apt_lease:{ws}:{node}")
        );
        assert_eq!(
            SysOpsLeaseKind::Nginx.lease_key(ws, node),
            format!("sysops_nginx_lease:{ws}:{node}")
        );

        for code in [
            ErrorCode::InvalidInput,
            ErrorCode::Forbidden,
            ErrorCode::NotFound,
            ErrorCode::Conflict,
            ErrorCode::UnprocessableEntity,
            ErrorCode::RateLimited,
            ErrorCode::UpstreamTimeout,
            ErrorCode::InternalError,
        ] {
            let err = map_sysops_agent_err(code, "detail");
            assert_eq!(err.code(), code);
        }
        let secret = format!("{}{}", concat!("ghp_", "SysOpsMapTest"), "0123456789abcdef");
        let mapped = map_sysops_agent_err(ErrorCode::Conflict, &format!("lock token={secret}"));
        assert_eq!(mapped.code(), ErrorCode::Conflict);
        assert!(!mapped.message().contains(&secret));
    }
}
