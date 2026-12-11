//! Workspace member namespace/cluster RBAC scoping, `kube-system` 4-Eyes, and Exec audit helpers.

use std::collections::HashSet;
use std::net::IpAddr;

use axum::extract::FromRequestParts;
use axum::http::HeaderMap;
use axum::http::request::Parts;
use common::{ClusterId, ErrorCode, NodeId, UserId, WorkspaceId};
use serde_json::Value;
use sqlx::Row;
use uuid::Uuid;

use crate::AppState;
use crate::approvals::{
    ACTION_K8S_KUBE_SYSTEM_MUTATE, GovernanceApprovalAudit, canonical_payload_sha256,
    consume_four_eyes_defer_audit_in_tx_with_governance,
    consume_four_eyes_if_enabled_with_governance,
};
use crate::auth::profile::ClientIp;
use crate::auth::{AuthUser, StepUpVerified, WorkspaceContext, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;

/// Resolved per-member `allowed_namespaces` & `allowed_cluster_ids` constraints (`None` = unrestricted).
#[derive(Debug, Clone, Default)]
pub struct MemberRbacScope {
    pub allowed_namespaces: Option<Vec<String>>,
    pub allowed_cluster_ids: Option<Vec<Uuid>>,
}

impl MemberRbacScope {
    pub fn check_namespace(&self, namespace: &str) -> Result<(), AppError> {
        if let Some(ref allowed) = self.allowed_namespaces
            && !allowed.iter().any(|ns| ns == namespace)
        {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                format!("namespace '{namespace}' is outside member allowed_namespaces scope"),
            ));
        }
        Ok(())
    }

    pub fn check_explicit_cluster(&self, cluster_id: Option<ClusterId>) -> Result<(), AppError> {
        if let Some(cid) = cluster_id {
            self.check_cluster(cid)?;
        }
        Ok(())
    }

    pub fn check_cluster(&self, cluster_id: ClusterId) -> Result<(), AppError> {
        if let Some(ref allowed) = self.allowed_cluster_ids
            && !allowed.contains(&cluster_id.as_uuid())
        {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "cluster is outside member allowed_cluster_ids scope",
            ));
        }
        Ok(())
    }
}

/// Loads `workspace_members.{allowed_namespaces, allowed_cluster_ids}` for non-superadmin users in PG.
pub async fn load_member_rbac_scope(
    state: &AppState,
    workspace_id: WorkspaceId,
    auth: &AuthUser,
) -> Result<MemberRbacScope, AppError> {
    if auth.is_superadmin {
        return Ok(MemberRbacScope::default());
    }

    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let row = sqlx::query(
        "SELECT allowed_namespaces, allowed_cluster_ids \
         FROM workspace_members WHERE workspace_id = $1 AND user_id = $2",
    )
    .bind(workspace_id.as_uuid())
    .bind(auth.user_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;

    let Some(row) = row else {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "user is not a member of the requested workspace",
        ));
    };
    let allowed_namespaces: Option<Vec<String>> = row.try_get("allowed_namespaces")?;
    let allowed_cluster_ids: Option<Vec<Uuid>> = row.try_get("allowed_cluster_ids")?;
    Ok(MemberRbacScope {
        allowed_namespaces,
        allowed_cluster_ids,
    })
}

/// Resolves effective Kubernetes `ClusterId` (matching `resolve_workspace_k8s_client_pg` ordering) for scope enforcement.
pub async fn check_k8s_cluster_scope(
    state: &AppState,
    workspace_id: WorkspaceId,
    scope: &MemberRbacScope,
    requested_cluster_id: Option<ClusterId>,
) -> Result<Option<ClusterId>, AppError> {
    scope.check_explicit_cluster(requested_cluster_id)?;

    let effective: Option<Uuid> = match requested_cluster_id {
        Some(cid) => {
            scope.check_cluster(cid)?;
            return Ok(Some(cid));
        }
        None => {
            let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
            let id = sqlx::query_scalar(
                "SELECT id FROM clusters WHERE workspace_id = $1 AND kind = 'kubernetes' \
                 ORDER BY (status = 'healthy') DESC, created_at ASC LIMIT 1",
            )
            .bind(workspace_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await?;
            tx.commit().await?;
            id
        }
    };
    if let Some(cid_uuid) = effective {
        let cid = ClusterId::from_uuid(cid_uuid);
        scope.check_cluster(cid)?;
        return Ok(Some(cid));
    }
    Ok(None)
}

/// Enforces `allowed_cluster_ids` on Docker/Swarm standalone or clustered node mutations.
pub async fn check_docker_node_scope(
    state: &AppState,
    workspace_id: WorkspaceId,
    auth: &AuthUser,
    node_id: NodeId,
) -> Result<(), AppError> {
    let scope = load_member_rbac_scope(state, workspace_id, auth).await?;
    let Some(ref allowed) = scope.allowed_cluster_ids else {
        return Ok(());
    };

    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let node_cid: Option<Option<Uuid>> =
        sqlx::query_scalar("SELECT cluster_id FROM nodes WHERE id = $1 AND workspace_id = $2")
            .bind(node_id.as_uuid())
            .bind(workspace_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await?;
    tx.commit().await?;

    let cid_ok = node_cid.flatten().is_some_and(|cid| allowed.contains(&cid));
    if !cid_ok {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "node is outside member allowed_cluster_ids scope",
        ));
    }
    Ok(())
}

/// Batched `MemberRbacScope` (`allowed_cluster_ids`) check across multiple `NodeId`s (`<= 2` PG queries total).
pub async fn check_docker_nodes_scope(
    state: &AppState,
    workspace_id: WorkspaceId,
    auth: &AuthUser,
    node_ids: &[NodeId],
) -> Result<(), AppError> {
    let scope = load_member_rbac_scope(state, workspace_id, auth).await?;
    verify_nodes_against_scope(state, workspace_id, &scope, node_ids, false).await
}

/// Batched `MemberRbacScope` check for historical target rows whose `node_id` may be `NULL` (`ON DELETE SET NULL`).
/// Cluster-scoped members fail closed (`403 FORBIDDEN`) if any target has a deleted (`None`) node or zero targets.
pub async fn check_docker_target_nodes_scope(
    state: &AppState,
    workspace_id: WorkspaceId,
    auth: &AuthUser,
    target_nodes: &[Option<NodeId>],
) -> Result<(), AppError> {
    let scope = load_member_rbac_scope(state, workspace_id, auth).await?;
    if scope.allowed_cluster_ids.is_none() {
        return Ok(());
    }
    let has_deleted = target_nodes.is_empty() || target_nodes.iter().any(Option::is_none);
    let node_ids: Vec<NodeId> = target_nodes.iter().flatten().copied().collect();
    verify_nodes_against_scope(state, workspace_id, &scope, &node_ids, has_deleted).await
}

async fn verify_nodes_against_scope(
    state: &AppState,
    workspace_id: WorkspaceId,
    scope: &MemberRbacScope,
    node_ids: &[NodeId],
    has_deleted_nodes: bool,
) -> Result<(), AppError> {
    if scope.allowed_cluster_ids.is_none() {
        return Ok(());
    }
    if has_deleted_nodes {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "target includes deleted node outside member allowed_cluster_ids scope",
        ));
    }
    if node_ids.is_empty() {
        return Ok(());
    }
    let Some(allowed_nodes) = load_allowed_node_ids(state, workspace_id, scope).await? else {
        return Ok(());
    };
    if node_ids.iter().any(|nid| !allowed_nodes.contains(nid)) {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "node is outside member allowed_cluster_ids scope",
        ));
    }
    Ok(())
}

/// Resolves optional allowed `NodeId` filter for Docker/Swarm reads and checks any explicit `node_id`.
pub async fn resolve_allowed_docker_read_nodes(
    state: &AppState,
    workspace_id: WorkspaceId,
    auth: &AuthUser,
    explicit_node_id: Option<NodeId>,
) -> Result<Option<HashSet<NodeId>>, AppError> {
    let scope = load_member_rbac_scope(state, workspace_id, auth).await?;
    if let Some(nid) = explicit_node_id {
        check_docker_node_scope(state, workspace_id, auth, nid).await?;
    }
    load_allowed_node_ids(state, workspace_id, &scope).await
}

/// Resolves and authorizes a single Docker/Swarm target node against `allowed_cluster_ids`.
pub async fn resolve_scoped_single_docker_node(
    adapter: &crate::workloads::docker::DockerWorkloadsAdapter,
    state: &AppState,
    workspace_id: WorkspaceId,
    auth: &AuthUser,
    explicit_node_id: Option<NodeId>,
) -> Result<NodeId, AppError> {
    if let Some(nid) = explicit_node_id {
        check_docker_node_scope(state, workspace_id, auth, nid).await?;
        return adapter.resolve_single_target(workspace_id, Some(nid)).await;
    }
    let scope = load_member_rbac_scope(state, workspace_id, auth).await?;
    let nid = adapter.resolve_single_target(workspace_id, None).await?;
    if scope.allowed_cluster_ids.is_some() {
        check_docker_node_scope(state, workspace_id, auth, nid).await?;
    }
    Ok(nid)
}

/// Loads `NodeId` allowlist matching `scope.allowed_cluster_ids` (`None` when member is cluster-unrestricted).
pub async fn load_allowed_node_ids(
    state: &AppState,
    workspace_id: WorkspaceId,
    scope: &MemberRbacScope,
) -> Result<Option<HashSet<NodeId>>, AppError> {
    let Some(ref allowed) = scope.allowed_cluster_ids else {
        return Ok(None);
    };

    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let node_uuids: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM nodes WHERE workspace_id = $1 AND cluster_id = ANY($2)")
            .bind(workspace_id.as_uuid())
            .bind(allowed.as_slice())
            .fetch_all(&mut *tx)
            .await?;
    tx.commit().await?;
    Ok(Some(
        node_uuids.into_iter().map(NodeId::from_uuid).collect(),
    ))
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

/// Bundled request identity, workspace RBAC context, headers, request ID, and IP.
pub struct RequestAuditCtx {
    pub req_id: RequestId,
    pub ip_addr: Option<IpAddr>,
    pub auth: AuthUser,
    pub ws: WorkspaceContext,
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
        Ok(Self {
            req_id,
            ip_addr,
            auth,
            ws,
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
