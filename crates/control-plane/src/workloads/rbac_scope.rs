//! Workload cluster resolution, single-node PolicyEngine resolution, `kube-system` 4-Eyes, and Exec audit helpers.

use std::net::IpAddr;

use axum::extract::FromRequestParts;
use axum::http::HeaderMap;
use axum::http::request::Parts;
use common::{ClusterId, NodeId, UserId, WorkspaceId};
use serde_json::Value;
use uuid::Uuid;

use crate::AppState;
use crate::approvals::{
    ACTION_K8S_KUBE_SYSTEM_MUTATE, GovernanceApprovalAudit, canonical_payload_sha256,
    consume_four_eyes_defer_audit_in_tx_with_governance,
    consume_four_eyes_if_enabled_with_governance,
};
use crate::auth::profile::ClientIp;
use crate::auth::{AuthUser, PolicyEngine, StepUpVerified, WorkspaceContext, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;

/// Resolves effective Kubernetes `ClusterId` (matching `resolve_workspace_k8s_client_pg` ordering);
/// callers enforce `PolicyEngine` afterward.
pub async fn resolve_effective_k8s_cluster_id(
    state: &AppState,
    workspace_id: WorkspaceId,
    requested_cluster_id: Option<ClusterId>,
) -> Result<Option<ClusterId>, AppError> {
    if let Some(cid) = requested_cluster_id {
        return Ok(Some(cid));
    }
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let id: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM clusters WHERE workspace_id = $1 AND kind = 'kubernetes' \
         ORDER BY (status = 'healthy') DESC, created_at ASC LIMIT 1",
    )
    .bind(workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(id.map(ClusterId::from_uuid))
}

/// Resolves and authorizes a single Docker/Swarm target node strictly via `PolicyEngine`.
pub async fn resolve_scoped_single_docker_node_with_policy(
    adapter: &crate::workloads::docker::DockerWorkloadsAdapter,
    state: &AppState,
    policy: &PolicyEngine,
    cap: common::Capability,
    min_role: WorkspaceRole,
    explicit_node_id: Option<NodeId>,
) -> Result<NodeId, AppError> {
    if let Some(nid) = explicit_node_id {
        policy
            .require_node_lookup(state, cap, nid, min_role)
            .await?;
        return adapter
            .resolve_single_target(policy.workspace_id(), Some(nid))
            .await;
    }
    let nid = adapter
        .resolve_single_target(policy.workspace_id(), None)
        .await?;
    policy
        .require_node_lookup(state, cap, nid, min_role)
        .await?;
    Ok(nid)
}

/// Enforces `kube-system` 4-Eyes approval when workspace 4-Eyes is enabled, binding `cluster_id`.
#[allow(clippy::too_many_arguments)]
pub async fn check_kube_system_four_eyes(
    state: &AppState,
    workspace_id: WorkspaceId,
    actor_user_id: UserId,
    actor_role: WorkspaceRole,
    has_interactive_session: bool,
    request_id: Option<Uuid>,
    ip_addr: Option<IpAddr>,
    headers: &HeaderMap,
    cluster_id: Option<ClusterId>,
    kind: &str,
    namespace: &str,
    name: &str,
    payload: Value,
    step_up_used: bool,
) -> Result<(), AppError> {
    if !namespace.eq_ignore_ascii_case("kube-system") {
        return Ok(());
    }
    let cid = cluster_id.unwrap_or_else(|| ClusterId::from_uuid(Uuid::nil()));
    let target_id = format!("{cid}:{kind}:{namespace}:{name}");
    let mut payload_obj = match payload {
        Value::Object(map) => map,
        other => {
            let mut m = serde_json::Map::new();
            m.insert("value".to_owned(), other);
            m
        }
    };
    payload_obj.insert("cluster_id".to_owned(), serde_json::json!(cid));
    let payload_sha256 = canonical_payload_sha256(&Value::Object(payload_obj));
    consume_four_eyes_if_enabled_with_governance(
        state,
        workspace_id,
        actor_user_id,
        actor_role,
        has_interactive_session,
        request_id,
        ip_addr,
        headers,
        ACTION_K8S_KUBE_SYSTEM_MUTATE,
        &target_id,
        &payload_sha256,
        step_up_used,
    )
    .await?;
    Ok(())
}

/// Input metadata for persisting `exec.opened` / `exec.closed` step-up audit rows.
pub struct ExecWsAudit<'a> {
    pub workspace_id: WorkspaceId,
    pub actor_user_id: UserId,
    pub request_id: Option<Uuid>,
    pub ip_addr: Option<IpAddr>,
    pub step_up: bool,
    pub action: &'a str,
    pub target_id: &'a str,
    pub metadata: Value,
}

/// Persists `exec.opened` or `exec.closed` step-up audit row when PG is active.
pub async fn record_exec_ws_audit(
    state: &AppState,
    audit: ExecWsAudit<'_>,
) -> Result<(), AppError> {
    let mut tx = begin_workspace_tx(&state.pool, audit.workspace_id).await?;
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: audit.workspace_id,
            actor_user_id: Some(audit.actor_user_id),
            request_id: audit.request_id,
            step_up: audit.step_up,
            action: audit.action,
            target_type: "workload",
            target_id: audit.target_id,
            metadata: audit.metadata,
            ip_addr: audit.ip_addr,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Bundled request identity, workspace RBAC context, live IAM policy, headers, request ID, and IP.
pub struct RequestAuditCtx {
    pub req_id: RequestId,
    pub ip_addr: Option<IpAddr>,
    pub auth: AuthUser,
    pub ws: WorkspaceContext,
    pub policy: PolicyEngine,
    pub headers: HeaderMap,
}

impl FromRequestParts<AppState> for RequestAuditCtx {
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

/// Consumes 4-Eyes (when requested) and Step-Up inside an existing workspace PG transaction.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn consume_governance_gates_on_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    state: &AppState,
    ctx: &RequestAuditCtx,
    step_up_action: &str,
    target_id: &str,
    four_eyes: Option<(&str, &[u8; 32])>,
    peeked_totp: bool,
) -> Result<(bool, Option<GovernanceApprovalAudit>), AppError> {
    let approval_audit = match four_eyes {
        Some((action, sha)) => {
            consume_four_eyes_defer_audit_in_tx_with_governance(
                tx,
                state,
                ctx.ws.workspace_id,
                ctx.auth.user_id,
                ctx.ws.role,
                ctx.auth.session_id.is_some(),
                ctx.req_id.as_uuid(),
                ctx.ip_addr,
                &ctx.headers,
                action,
                target_id,
                sha,
                peeked_totp,
            )
            .await?
        }
        None => None,
    };
    let step_up = StepUpVerified::consume_with_governance_in_tx(
        tx,
        state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((step_up_action, target_id)),
    )
    .await?;
    Ok((step_up.used_totp, approval_audit))
}

/// Atomically consumes Step-Up and optional 4-Eyes in a single PG transaction, rolling back cleanly on failure.
pub(crate) async fn consume_governance_gates_in_tx(
    state: &AppState,
    ctx: &RequestAuditCtx,
    step_up_action: &str,
    target_id: &str,
    four_eyes: Option<(&str, &[u8; 32])>,
    peeked_totp: bool,
) -> Result<bool, AppError> {
    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let (used_totp, approval_audit) = match consume_governance_gates_on_tx(
        &mut tx,
        state,
        ctx,
        step_up_action,
        target_id,
        four_eyes,
        peeked_totp,
    )
    .await
    {
        Ok(res) => res,
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(err);
        }
    };
    if let Some(audit) = approval_audit {
        audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await?;
    }
    tx.commit().await?;
    Ok(used_totp)
}

/// Persists a single workspace-scoped audit event in its own short RLS transaction.
pub(crate) async fn record_workload_audit(
    state: &AppState,
    ctx: &RequestAuditCtx,
    step_up: bool,
    action: &str,
    target_type: &str,
    target_id: &str,
    metadata: Value,
) -> Result<(), AppError> {
    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up,
            action,
            target_type,
            target_id,
            metadata,
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(())
}
