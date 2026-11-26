//! Workspace member namespace/cluster RBAC scoping, `kube-system` 4-Eyes, and Exec audit helpers.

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
    ACTION_K8S_KUBE_SYSTEM_MUTATE, canonical_payload_sha256, consume_four_eyes_if_enabled,
};
use crate::auth::profile::ClientIp;
use crate::auth::{AuthUser, WorkspaceContext};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
#[cfg(any(test, feature = "test-support"))]
use crate::workloads::k8s::{K8sTestOverride, OptionalK8sOverride};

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
    #[cfg(any(test, feature = "test-support"))]
    if state.tunnel_hub.in_memory_store().is_some() {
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
    #[cfg(any(test, feature = "test-support"))]
    if state.tunnel_hub.in_memory_store().is_some() {
        return Ok(requested_cluster_id);
    }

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
    #[cfg(any(test, feature = "test-support"))]
    if let Some(mem) = state.tunnel_hub.in_memory_store() {
        let cid = mem.get(node_id).and_then(|n| n.cluster_id);
        let ok = cid.is_some_and(|c| allowed.contains(&c.as_uuid()));
        if !ok {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "node is outside member allowed_cluster_ids scope",
            ));
        }
        return Ok(());
    }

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

/// Enforces `kube-system` 4-Eyes approval when workspace 4-Eyes is enabled.
#[allow(clippy::too_many_arguments)]
pub async fn check_kube_system_four_eyes(
    state: &AppState,
    workspace_id: WorkspaceId,
    actor_user_id: UserId,
    request_id: Option<Uuid>,
    ip_addr: Option<IpAddr>,
    headers: &HeaderMap,
    kind: &str,
    namespace: &str,
    name: &str,
    payload: Value,
    step_up_used: bool,
) -> Result<(), AppError> {
    if !namespace.eq_ignore_ascii_case("kube-system") {
        return Ok(());
    }
    let target_id = format!("{kind}:{namespace}:{name}");
    let payload_sha256 = canonical_payload_sha256(&payload);
    consume_four_eyes_if_enabled(
        state,
        workspace_id,
        actor_user_id,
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
    pub action: &'a str,
    pub target_id: &'a str,
    pub metadata: Value,
}

/// Persists `exec.opened` or `exec.closed` step-up audit row when PG is active.
pub async fn record_exec_ws_audit(
    state: &AppState,
    audit: ExecWsAudit<'_>,
) -> Result<(), AppError> {
    #[cfg(any(test, feature = "test-support"))]
    if state.tunnel_hub.in_memory_store().is_some() {
        return Ok(());
    }
    let mut tx = begin_workspace_tx(&state.pool, audit.workspace_id).await?;
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: audit.workspace_id,
            actor_user_id: Some(audit.actor_user_id),
            request_id: audit.request_id,
            step_up: true,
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

/// Bundled request identity, workspace RBAC context, headers, request ID, IP, and test override.
pub struct RequestAuditCtx {
    pub req_id: RequestId,
    pub ip_addr: Option<IpAddr>,
    pub auth: AuthUser,
    pub ws: WorkspaceContext,
    pub headers: HeaderMap,
    #[cfg(any(test, feature = "test-support"))]
    pub k8s_ov: Option<K8sTestOverride>,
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
        #[cfg(any(test, feature = "test-support"))]
        let Ok(OptionalK8sOverride(k8s_ov)) =
            OptionalK8sOverride::from_request_parts(parts, state).await;
        Ok(Self {
            req_id,
            ip_addr,
            auth,
            ws,
            headers: parts.headers.clone(),
            #[cfg(any(test, feature = "test-support"))]
            k8s_ov,
        })
    }
}
