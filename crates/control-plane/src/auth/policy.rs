//! Live single-query PostgreSQL 16 granular IAM policy evaluator (`PolicyEngine`).
//!
//! Zero cross-request caching in `AppState`: every request loads live membership, assigned
//! `iam_roles`, and `iam_resource_grants` under workspace `FORCE`-RLS once and caches the
//! immutable snapshot strictly inside Axum `Parts::extensions` for the request lifetime.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use common::{
    Capability, ClusterId, EffectivePermissionsDto, ErrorCode, GrantEffect, IamResourceGrantDto,
    IamRoleSummaryDto, NodeId, ResourceKind, UserId, WorkspaceId, WorkspaceRole,
};
use secrecy::ExposeSecret;
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

use crate::AppState;
use crate::approvals::{
    ACTION_AGENT_TOKEN_ISSUE, ACTION_APIKEY_CREATE, ACTION_APIKEY_ROTATE,
    ACTION_BACKUP_POLICY_DELETE, ACTION_BACKUP_RESTORE, ACTION_BACKUP_ROLLBACK,
    ACTION_CLUSTER_MUTATE, ACTION_DB_CONN_DELETE, ACTION_DB_CONN_DUMP, ACTION_DB_CONN_MUTATE,
    ACTION_DB_RESTORE_COMMIT, ACTION_DB_SESSION_SIGNAL, ACTION_DEPLOY_APP_DELETE,
    ACTION_DEPLOY_APP_MUTATE, ACTION_DEPLOY_APP_ROLLBACK, ACTION_DEPLOY_APP_TRIGGER,
    ACTION_DOCKER_CONTAINER_BIND_MOUNT, ACTION_DOCKER_CONTAINER_REMOVE, ACTION_DOCKER_IMAGE_PRUNE,
    ACTION_DOCKER_IMAGE_REMOVE, ACTION_DOCKER_NETWORK_PRUNE, ACTION_DOCKER_STACK_BIND_MOUNT,
    ACTION_DOCKER_STACK_REMOVE_VOLUMES, ACTION_DOCKER_VOLUME_PRUNE, ACTION_DOCKER_VOLUME_REMOVE,
    ACTION_DRIFT_ACCEPT, ACTION_GIT_PROVIDER_DELETE, ACTION_GIT_PROVIDER_MUTATE,
    ACTION_GITOPS_DELETE_WEBHOOK, ACTION_GITOPS_SYNC, ACTION_HELM_INSTALL, ACTION_HELM_REPO_DELETE,
    ACTION_HELM_REPO_MUTATE, ACTION_HELM_ROLLBACK, ACTION_HELM_UNINSTALL, ACTION_HELM_UPGRADE,
    ACTION_HOST_CRON_MUTATE, ACTION_HOST_DRAIN, ACTION_HOST_FILE_MUTATE,
    ACTION_HOST_FIREWALL_MUTATE, ACTION_HOST_NGINX_MUTATE, ACTION_HOST_PACKAGES_MUTATE,
    ACTION_HOST_PROCESS_SIGNAL, ACTION_HOST_PTY, ACTION_HOST_ROTATE_TOKEN,
    ACTION_HOST_SHELL_APPROVAL, ACTION_HOST_SYSTEMD_STOP, ACTION_IAM_MEMBER_POLICY_UPDATE,
    ACTION_IAM_ROLE_DELETE, ACTION_IAM_ROLE_MUTATE, ACTION_K8S_KUBE_SYSTEM_MUTATE,
    ACTION_K8S_RESCUE_REMEDIATE, ACTION_K8S_SECRET_MUTATE, ACTION_MEMBER_ADD_ADMIN,
    ACTION_MEMBER_BIND_TELEGRAM, ACTION_MEMBER_DEMOTE_ADMIN, ACTION_MEMBER_INVITE_ADMIN,
    ACTION_MEMBER_PROMOTE_ADMIN, ACTION_MEMBER_REMOVE_ADMIN, ACTION_PG_PROMOTE,
    ACTION_PLAYBOOK_TRIGGER, ACTION_REDIS_MUTATE, ACTION_REGISTRY_DELETE, ACTION_REGISTRY_MUTATE,
    ACTION_SCRIPT_RUN, ACTION_SETTINGS_SECURITY_DOWNGRADE,
};
use crate::auth::rbac::{ApiKeyWorkspaceScope, AuthUser, WorkspaceContext};
use crate::db::begin_workspace_tx;
use crate::error::AppError;

/// Target resource descriptor evaluated against custom roles, grants, and cluster/namespace scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyResource<'a> {
    Workspace,
    Node {
        node_id: NodeId,
        cluster_id: Option<ClusterId>,
    },
    Cluster {
        cluster_id: Option<ClusterId>,
        namespace: Option<&'a str>,
    },
    /// Cluster-scoped Kubernetes object (e.g. `ClusterRole`, `ClusterRoleBinding`, `Namespace`, `CRD`, `Node`).
    /// Rejected for namespace-scoped members unless overridden by Step 5 (`custom_policy_only && explicit_allow_match`).
    K8sClusterScoped {
        cluster_id: Option<ClusterId>,
    },
    DeployApp {
        app_id: Uuid,
        node_id: Option<NodeId>,
        cluster_id: Option<ClusterId>,
        namespace: Option<&'a str>,
    },
    DbConnection {
        connection_id: Uuid,
        node_id: Option<NodeId>,
        cluster_id: Option<ClusterId>,
    },
    /// Ad-hoc inline DB target (`connection_id == None`). NEVER matches `ResourceKind::DbConnection` grants.
    InlineDbTarget {
        node_id: NodeId,
        cluster_id: Option<ClusterId>,
    },
    GitProvider {
        provider_id: Uuid,
    },
    /// Nginx virtual host scoped to `<node_uuid>:<vhost>` (or node-level when `vhost` is `None`).
    NginxVhost {
        node_id: NodeId,
        cluster_id: Option<ClusterId>,
        vhost: Option<&'a str>,
    },
    DockerStack {
        stack_id: &'a str,
        node_id: Option<NodeId>,
        cluster_id: Option<ClusterId>,
    },
}

#[derive(Debug, Clone)]
struct PolicySnapshot {
    workspace_id: WorkspaceId,
    user_id: UserId,
    base_role: WorkspaceRole,
    is_superadmin: bool,
    api_key_max_role: Option<WorkspaceRole>,
    custom_policy_only: bool,
    allowed_namespaces: Option<Vec<String>>,
    allowed_cluster_ids: Option<Vec<Uuid>>,
    assigned_roles: Vec<IamRoleSummaryDto>,
    role_capabilities: BTreeSet<Capability>,
    grants: Vec<IamResourceGrantDto>,
}

/// Request-scoped IAM authorization engine loaded live from PG16 (`FORCE`-RLS).
#[derive(Debug, Clone)]
pub struct PolicyEngine {
    inner: Arc<PolicySnapshot>,
}

impl PolicyEngine {
    /// Loads a fresh per-request policy snapshot via a single batched RLS-scoped PG16 query.
    #[tracing::instrument(skip(state), fields(workspace_id = %workspace_id, user_id = %auth.user_id))]
    pub async fn load(
        state: &AppState,
        workspace_id: WorkspaceId,
        auth: &AuthUser,
        api_key_max_role: Option<WorkspaceRole>,
    ) -> Result<Self, AppError> {
        Self::load_from_pool(&state.pool, workspace_id, auth, api_key_max_role).await
    }

    /// Loads a fresh policy snapshot directly from a PG16 pool (used by `PolicyEngine::load` & WS fencing).
    pub async fn load_from_pool(
        pool: &sqlx::PgPool,
        workspace_id: WorkspaceId,
        auth: &AuthUser,
        api_key_max_role: Option<WorkspaceRole>,
    ) -> Result<Self, AppError> {
        let mut tx = begin_workspace_tx(pool, workspace_id).await?;
        let loaded = load_member_policy_rows_in_tx(&mut tx, workspace_id, auth.user_id).await?;

        let Some(loaded) = loaded else {
            if auth.is_superadmin {
                let ws_exists: bool =
                    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM workspaces WHERE id = $1)")
                        .bind(workspace_id.as_uuid())
                        .fetch_one(&mut *tx)
                        .await?;
                tx.commit().await?;
                if !ws_exists {
                    return Err(AppError::new(
                        ErrorCode::Forbidden,
                        "workspace access denied",
                    ));
                }
                return Ok(Self::from_parts(PolicySnapshot {
                    workspace_id,
                    user_id: auth.user_id,
                    base_role: WorkspaceRole::Admin,
                    is_superadmin: true,
                    api_key_max_role,
                    custom_policy_only: false,
                    allowed_namespaces: None,
                    allowed_cluster_ids: None,
                    assigned_roles: Vec::new(),
                    role_capabilities: BTreeSet::new(),
                    grants: Vec::new(),
                }));
            }
            tx.commit().await?;
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "user is not a member of the requested workspace",
            ));
        };
        tx.commit().await?;

        let mut role_capabilities = BTreeSet::new();
        for role in &loaded.roles {
            for &cap in &role.capabilities {
                role_capabilities.insert(cap);
            }
        }

        Ok(Self::from_parts(PolicySnapshot {
            workspace_id,
            user_id: auth.user_id,
            base_role: loaded.base_role,
            is_superadmin: auth.is_superadmin,
            api_key_max_role,
            custom_policy_only: loaded.custom_policy_only,
            allowed_namespaces: loaded.allowed_namespaces,
            allowed_cluster_ids: loaded.allowed_cluster_ids,
            assigned_roles: loaded.roles,
            role_capabilities,
            grants: loaded.grants,
        }))
    }

    /// Loads a fresh `PolicyEngine` inside an existing workspace-scoped PostgreSQL transaction
    /// without acquiring a second pool connection (used by webhook creator verification).
    pub(crate) async fn load_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        workspace_id: WorkspaceId,
        user_id: UserId,
        is_superadmin: bool,
        api_key_max_role: Option<WorkspaceRole>,
    ) -> Result<Option<Self>, AppError> {
        let loaded = load_member_policy_rows_in_tx(tx, workspace_id, user_id).await?;
        let Some(loaded) = loaded else {
            if is_superadmin {
                return Ok(Some(Self::from_parts(PolicySnapshot {
                    workspace_id,
                    user_id,
                    base_role: WorkspaceRole::Admin,
                    is_superadmin: true,
                    api_key_max_role,
                    custom_policy_only: false,
                    allowed_namespaces: None,
                    allowed_cluster_ids: None,
                    assigned_roles: Vec::new(),
                    role_capabilities: BTreeSet::new(),
                    grants: Vec::new(),
                })));
            }
            return Ok(None);
        };
        let mut role_capabilities = BTreeSet::new();
        for role in &loaded.roles {
            for &cap in &role.capabilities {
                role_capabilities.insert(cap);
            }
        }
        Ok(Some(Self::from_parts(PolicySnapshot {
            workspace_id,
            user_id,
            base_role: loaded.base_role,
            is_superadmin,
            api_key_max_role,
            custom_policy_only: loaded.custom_policy_only,
            allowed_namespaces: loaded.allowed_namespaces,
            allowed_cluster_ids: loaded.allowed_cluster_ids,
            assigned_roles: loaded.roles,
            role_capabilities,
            grants: loaded.grants,
        })))
    }

    fn from_parts(snapshot: PolicySnapshot) -> Self {
        Self {
            inner: Arc::new(snapshot),
        }
    }

    pub fn workspace_id(&self) -> WorkspaceId {
        self.inner.workspace_id
    }

    pub fn user_id(&self) -> UserId {
        self.inner.user_id
    }

    pub fn base_role(&self) -> WorkspaceRole {
        self.inner.base_role
    }

    pub fn effective_role(&self) -> WorkspaceRole {
        self.inner
            .api_key_max_role
            .map_or(self.inner.base_role, |cap| self.inner.base_role.min(cap))
    }

    pub fn is_custom_policy_only(&self) -> bool {
        self.inner.custom_policy_only
    }

    pub fn allowed_cluster_ids(&self) -> Option<&[Uuid]> {
        self.inner.allowed_cluster_ids.as_deref()
    }

    pub fn allowed_namespaces(&self) -> Option<&[String]> {
        self.inner.allowed_namespaces.as_deref()
    }

    pub fn api_key_max_role(&self) -> Option<WorkspaceRole> {
        self.inner.api_key_max_role
    }

    /// Enforces strict uncapped workspace Admin privilege for break-glass / host-escape / cluster-wide escalations.
    /// Cannot be bypassed by `custom_policy_only` or custom roles/grants, and obeys API-key `max_role`.
    pub fn require_workspace_admin(&self) -> Result<(), AppError> {
        let s = &self.inner;
        if (s.is_superadmin || s.base_role == WorkspaceRole::Admin)
            && matches!(s.api_key_max_role, None | Some(WorkspaceRole::Admin))
        {
            Ok(())
        } else {
            Err(AppError::new(
                ErrorCode::Forbidden,
                "this privileged operation requires uncapped workspace admin role",
            ))
        }
    }

    pub fn is_workspace_admin(&self) -> bool {
        self.require_workspace_admin().is_ok()
    }

    /// Single source of truth enforcing API-key `max_role` ceiling before any roles or grants.
    fn check_api_key_ceiling(&self, cap: Capability) -> Result<(), AppError> {
        let Some(max_role) = self.inner.api_key_max_role else {
            return Ok(());
        };
        match max_role {
            WorkspaceRole::Viewer if !cap.is_read_only() => Err(AppError::new(
                ErrorCode::Forbidden,
                format!("API key max_role 'viewer' denies capability '{cap}'"),
            )),
            WorkspaceRole::Operator
                if !Capability::legacy_role_capabilities(WorkspaceRole::Operator)
                    .contains(&cap) =>
            {
                Err(AppError::new(
                    ErrorCode::Forbidden,
                    format!("API key max_role 'operator' denies capability '{cap}'"),
                ))
            }
            _ => Ok(()),
        }
    }

    /// Enforces no-privilege-amplification for non-Admin `iam:manage` callers creating/updating roles or grants.
    pub fn allows_delegating_capability(
        &self,
        cap: Capability,
        kind: ResourceKind,
        resource_id: Option<&str>,
    ) -> bool {
        if self.is_workspace_admin() {
            return true;
        }
        if self.check_api_key_ceiling(cap).is_err() {
            return false;
        }
        let s = &self.inner;
        if s.grants.iter().any(|g| {
            g.effect == GrantEffect::Deny
                && g.capability == cap
                && deny_covers_delegation(g, kind, resource_id)
        }) {
            return false;
        }
        let explicit_allow_match = s.grants.iter().any(|g| {
            g.effect == GrantEffect::Allow
                && g.capability == cap
                && !is_grant_shadowed_by_deny(&s.grants, g)
                && allow_covers_delegation(g, kind, resource_id)
        });
        if s.custom_policy_only && explicit_allow_match {
            return true;
        }
        let holds_role_or_legacy = s.role_capabilities.contains(&cap)
            || (!s.custom_policy_only
                && Capability::legacy_role_capabilities(self.effective_role()).contains(&cap));
        if s.allowed_cluster_ids.is_some() || s.allowed_namespaces.is_some() {
            // Legacy cluster/namespace restrictions cannot be encoded into role/grant wildcards:
            // fail closed on Wildcard, namespace-scoped principals, and non-Cluster resources whose
            // cluster cannot be verified synchronously.
            if s.allowed_namespaces.is_some() || kind != ResourceKind::Cluster {
                return false;
            }
            let Some(allowed_cids) = s.allowed_cluster_ids.as_deref() else {
                return false;
            };
            let Some(cid) = resource_id.and_then(|r| Uuid::parse_str(r).ok()) else {
                return false;
            };
            return allowed_cids.contains(&cid) && (holds_role_or_legacy || explicit_allow_match);
        }
        holds_role_or_legacy || explicit_allow_match
    }

    /// Rejects non-Admin `iam:manage` callers from granting a legacy role (`Viewer`, etc.)
    /// whose built-in capabilities the caller does not hold without scope/deny restrictions.
    pub fn require_delegatable_legacy_role(&self, role: WorkspaceRole) -> Result<(), AppError> {
        if self.is_workspace_admin() {
            return Ok(());
        }
        for cap in Capability::legacy_role_capabilities(role) {
            if !self.allows_delegating_capability(cap, ResourceKind::Wildcard, None) {
                return Err(AppError::new(
                    ErrorCode::Forbidden,
                    format!(
                        "non-admin IAM manager cannot grant legacy role '{}' capability '{cap}' that they do not hold",
                        role.as_str()
                    ),
                ));
            }
        }
        Ok(())
    }

    /// True when the principal holds an explicit unshadowed `Allow` grant of `kind` for `cap`.
    pub fn has_explicit_resource_allow(&self, cap: Capability, kind: ResourceKind) -> bool {
        self.inner.grants.iter().any(|g| {
            g.effect == GrantEffect::Allow
                && g.capability == cap
                && g.resource_kind == kind
                && !is_grant_shadowed_by_deny(&self.inner.grants, g)
        })
    }

    /// True if the principal has unrestricted workspace-wide access to ALL nodes for `cap`
    /// (neither `allowed_cluster_ids` nor any node/cluster `Deny` grant restricts them).
    pub fn has_unrestricted_node_access(
        &self,
        cap: Capability,
        legacy_min_role: WorkspaceRole,
    ) -> bool {
        if self.inner.is_superadmin {
            return true;
        }
        let has_scoped_deny = self.inner.grants.iter().any(|g| {
            g.effect == GrantEffect::Deny
                && g.capability == cap
                && matches!(g.resource_kind, ResourceKind::Node | ResourceKind::Cluster)
        });
        self.inner.allowed_cluster_ids.is_none()
            && !has_scoped_deny
            && self
                .evaluate(cap, PolicyResource::Workspace, legacy_min_role)
                .is_ok()
    }

    /// True if evaluating node-level requests requires looking up `nodes.cluster_id` in PG.
    pub fn needs_node_cluster_lookup(&self) -> bool {
        if self.inner.is_superadmin {
            return false;
        }
        self.inner.allowed_cluster_ids.is_some()
            || self
                .inner
                .grants
                .iter()
                .any(|g| g.resource_kind == ResourceKind::Cluster)
    }

    /// Batched `nodes.cluster_id` lookup (0 queries when `!self.needs_node_cluster_lookup()`).
    pub async fn lookup_node_clusters(
        &self,
        state: &AppState,
        node_ids: &[NodeId],
    ) -> Result<HashMap<NodeId, Option<ClusterId>>, AppError> {
        if node_ids.is_empty() || !self.needs_node_cluster_lookup() {
            return Ok(HashMap::new());
        }
        let uuids: Vec<Uuid> = node_ids.iter().map(|n| n.as_uuid()).collect();
        let mut tx = begin_workspace_tx(&state.pool, self.workspace_id()).await?;
        let rows = sqlx::query(
            "SELECT id, cluster_id FROM nodes WHERE workspace_id = $1 AND id = ANY($2::uuid[])",
        )
        .bind(self.workspace_id().as_uuid())
        .bind(uuids.as_slice())
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let mut map = HashMap::with_capacity(rows.len());
        for row in rows {
            let nid = NodeId::from_uuid(row.try_get::<Uuid, _>("id")?);
            let cid = row
                .try_get::<Option<Uuid>, _>("cluster_id")?
                .map(ClusterId::from_uuid);
            map.insert(nid, cid);
        }
        Ok(map)
    }

    /// Resolves the exact set of authorized workspace `NodeId`s for `cap` in 1 batched RLS query.
    /// Returns `Ok(None)` when the principal has unrestricted workspace-wide access to all nodes
    /// (zero extra PG queries), or `Ok(Some(set))` when scoped/filtered.
    pub async fn resolve_allowed_nodes(
        &self,
        state: &AppState,
        cap: Capability,
        legacy_min_role: WorkspaceRole,
        explicit_node_id: Option<NodeId>,
    ) -> Result<Option<HashSet<NodeId>>, AppError> {
        if let Some(nid) = explicit_node_id {
            self.require_node_lookup(state, cap, nid, legacy_min_role)
                .await?;
            return Ok(Some(HashSet::from([nid])));
        }
        if self.has_unrestricted_node_access(cap, legacy_min_role) {
            return Ok(None);
        }
        let mut tx = begin_workspace_tx(&state.pool, self.workspace_id()).await?;
        let rows = sqlx::query("SELECT id, cluster_id FROM nodes WHERE workspace_id = $1")
            .bind(self.workspace_id().as_uuid())
            .fetch_all(&mut *tx)
            .await?;
        tx.commit().await?;
        let mut allowed = HashSet::with_capacity(rows.len());
        for row in rows {
            let nid = NodeId::from_uuid(row.try_get::<Uuid, _>("id")?);
            let cid = row
                .try_get::<Option<Uuid>, _>("cluster_id")?
                .map(ClusterId::from_uuid);
            if self.allows(
                cap,
                PolicyResource::Node {
                    node_id: nid,
                    cluster_id: cid,
                },
                legacy_min_role,
            ) {
                allowed.insert(nid);
            }
        }
        Ok(Some(allowed))
    }

    /// Exact 6-step Mini-ADR-011 authorization evaluator.
    pub fn evaluate(
        &self,
        cap: Capability,
        target: PolicyResource<'_>,
        legacy_min_role: WorkspaceRole,
    ) -> Result<(), AppError> {
        let s = &self.inner;

        // Step 1: Superadmin bypass (never active for API keys since auth.is_superadmin == false).
        if s.is_superadmin {
            return Ok(());
        }

        // Step 2: Uncapped workspace Admin obeys allowed_cluster_ids/allowed_namespaces when set, else Allow.
        if s.base_role == WorkspaceRole::Admin && s.api_key_max_role.is_none() {
            self.check_legacy_cluster_and_ns_scope(target)?;
            return Ok(());
        }

        // Step 3: API-key max_role ceiling applies before all roles and grants.
        self.check_api_key_ceiling(cap)?;

        // Step 4: Explicit Deny wins unconditionally across all matching scopes.
        if s.grants.iter().any(|g| {
            g.effect == GrantEffect::Deny && g.capability == cap && grant_matches(g, target)
        }) {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                format!("explicit IAM deny policy forbids '{cap}'"),
            ));
        }

        let explicit_allow_match = s.grants.iter().any(|g| {
            g.effect == GrantEffect::Allow && g.capability == cap && grant_matches(g, target)
        });

        // Step 5: Cluster/Namespace scope (standalone explicit Allow grant overrides when custom_policy_only).
        if !(s.custom_policy_only && explicit_allow_match) {
            self.check_legacy_cluster_and_ns_scope(target)?;
        }

        // Step 6: Custom-policy-only (strict Deny-by-Default) vs legacy compat additive mode.
        if s.custom_policy_only {
            if s.role_capabilities.contains(&cap) || explicit_allow_match {
                Ok(())
            } else {
                Err(AppError::new(
                    ErrorCode::Forbidden,
                    format!("missing required IAM capability '{cap}'"),
                ))
            }
        } else if self.effective_role().satisfies(legacy_min_role)
            || s.role_capabilities.contains(&cap)
            || explicit_allow_match
        {
            Ok(())
        } else {
            Err(AppError::new(
                ErrorCode::Forbidden,
                format!(
                    "requires workspace role '{}' or IAM capability '{cap}'",
                    legacy_min_role.as_str()
                ),
            ))
        }
    }

    fn check_legacy_cluster_and_ns_scope(
        &self,
        target: PolicyResource<'_>,
    ) -> Result<(), AppError> {
        let s = &self.inner;
        if let Some(ref allowed_clusters) = s.allowed_cluster_ids {
            match target {
                PolicyResource::Node { cluster_id, .. }
                | PolicyResource::InlineDbTarget { cluster_id, .. }
                | PolicyResource::NginxVhost { cluster_id, .. } => {
                    if !cluster_id.is_some_and(|cid| allowed_clusters.contains(&cid.as_uuid())) {
                        return Err(AppError::new(
                            ErrorCode::Forbidden,
                            "node is outside member allowed_cluster_ids scope",
                        ));
                    }
                }
                PolicyResource::Cluster {
                    cluster_id: Some(cid),
                    ..
                }
                | PolicyResource::K8sClusterScoped {
                    cluster_id: Some(cid),
                } => {
                    if !allowed_clusters.contains(&cid.as_uuid()) {
                        return Err(AppError::new(
                            ErrorCode::Forbidden,
                            "cluster is outside member allowed_cluster_ids scope",
                        ));
                    }
                }
                PolicyResource::DeployApp {
                    node_id: Some(_),
                    cluster_id,
                    ..
                }
                | PolicyResource::DbConnection {
                    node_id: Some(_),
                    cluster_id,
                    ..
                }
                | PolicyResource::DockerStack {
                    node_id: Some(_),
                    cluster_id,
                    ..
                } if !cluster_id.is_some_and(|cid| allowed_clusters.contains(&cid.as_uuid())) => {
                    return Err(AppError::new(
                        ErrorCode::Forbidden,
                        "resource node is outside member allowed_cluster_ids scope",
                    ));
                }
                _ => {}
            }
        }

        if let Some(ref allowed_ns) = s.allowed_namespaces {
            match target {
                PolicyResource::Cluster {
                    namespace: Some(ns),
                    ..
                }
                | PolicyResource::DeployApp {
                    namespace: Some(ns),
                    ..
                } => {
                    if !allowed_ns.iter().any(|allowed| allowed == ns) {
                        return Err(AppError::new(
                            ErrorCode::Forbidden,
                            format!("namespace '{ns}' is outside member allowed_namespaces scope"),
                        ));
                    }
                }
                PolicyResource::K8sClusterScoped { .. } => {
                    return Err(AppError::new(
                        ErrorCode::Forbidden,
                        "namespace-scoped members cannot access cluster-scoped Kubernetes resources",
                    ));
                }
                _ => {}
            }
        }
        Ok(())
    }

    pub fn allows(
        &self,
        cap: Capability,
        target: PolicyResource<'_>,
        legacy_min_role: WorkspaceRole,
    ) -> bool {
        self.evaluate(cap, target, legacy_min_role).is_ok()
    }

    pub fn require_workspace(
        &self,
        cap: Capability,
        legacy_min_role: WorkspaceRole,
    ) -> Result<(), AppError> {
        self.evaluate(cap, PolicyResource::Workspace, legacy_min_role)
    }

    pub fn require_node(
        &self,
        cap: Capability,
        node_id: NodeId,
        cluster_id: Option<ClusterId>,
        legacy_min_role: WorkspaceRole,
    ) -> Result<(), AppError> {
        self.evaluate(
            cap,
            PolicyResource::Node {
                node_id,
                cluster_id,
            },
            legacy_min_role,
        )
    }

    /// Evaluates a node-scoped capability, lazily querying `nodes.cluster_id` only when needed.
    pub async fn require_node_lookup(
        &self,
        state: &AppState,
        cap: Capability,
        node_id: NodeId,
        legacy_min_role: WorkspaceRole,
    ) -> Result<(), AppError> {
        self.require_node_lookup_pool(&state.pool, cap, node_id, legacy_min_role)
            .await
    }

    pub async fn require_node_lookup_pool(
        &self,
        pool: &sqlx::PgPool,
        cap: Capability,
        node_id: NodeId,
        legacy_min_role: WorkspaceRole,
    ) -> Result<(), AppError> {
        let cluster_id = if self.needs_node_cluster_lookup() {
            lookup_node_cluster_id_pool(pool, self.workspace_id(), node_id).await?
        } else {
            None
        };
        self.require_node(cap, node_id, cluster_id, legacy_min_role)
    }

    pub fn require_cluster(
        &self,
        cap: Capability,
        cluster_id: Option<ClusterId>,
        namespace: Option<&str>,
        legacy_min_role: WorkspaceRole,
    ) -> Result<(), AppError> {
        self.evaluate(
            cap,
            PolicyResource::Cluster {
                cluster_id,
                namespace,
            },
            legacy_min_role,
        )
    }

    pub fn require_k8s_cluster_scoped(
        &self,
        cap: Capability,
        cluster_id: Option<ClusterId>,
        legacy_min_role: WorkspaceRole,
    ) -> Result<(), AppError> {
        self.evaluate(
            cap,
            PolicyResource::K8sClusterScoped { cluster_id },
            legacy_min_role,
        )
    }

    pub fn require_deploy_app(
        &self,
        cap: Capability,
        app_id: Uuid,
        node_id: Option<NodeId>,
        cluster_id: Option<ClusterId>,
        namespace: Option<&str>,
        legacy_min_role: WorkspaceRole,
    ) -> Result<(), AppError> {
        self.evaluate(
            cap,
            PolicyResource::DeployApp {
                app_id,
                node_id,
                cluster_id,
                namespace,
            },
            legacy_min_role,
        )
    }

    pub fn require_db_connection(
        &self,
        cap: Capability,
        connection_id: Uuid,
        node_id: Option<NodeId>,
        cluster_id: Option<ClusterId>,
        legacy_min_role: WorkspaceRole,
    ) -> Result<(), AppError> {
        self.evaluate(
            cap,
            PolicyResource::DbConnection {
                connection_id,
                node_id,
                cluster_id,
            },
            legacy_min_role,
        )
    }

    pub fn require_inline_db_target(
        &self,
        cap: Capability,
        node_id: NodeId,
        cluster_id: Option<ClusterId>,
        legacy_min_role: WorkspaceRole,
    ) -> Result<(), AppError> {
        self.evaluate(
            cap,
            PolicyResource::InlineDbTarget {
                node_id,
                cluster_id,
            },
            legacy_min_role,
        )
    }

    pub fn require_git_provider(
        &self,
        cap: Capability,
        provider_id: Uuid,
        legacy_min_role: WorkspaceRole,
    ) -> Result<(), AppError> {
        self.evaluate(
            cap,
            PolicyResource::GitProvider { provider_id },
            legacy_min_role,
        )
    }

    pub fn require_nginx_vhost(
        &self,
        cap: Capability,
        node_id: NodeId,
        cluster_id: Option<ClusterId>,
        vhost: &str,
        legacy_min_role: WorkspaceRole,
    ) -> Result<(), AppError> {
        self.evaluate(
            cap,
            PolicyResource::NginxVhost {
                node_id,
                cluster_id,
                vhost: Some(vhost),
            },
            legacy_min_role,
        )
    }

    /// Authorizes listing Nginx vhosts/revisions on `node_id` (passes if node-level `NginxRead` OR
    /// any specific `Allow(NginxRead, NginxVhost, "<node_id>:*")` grant exists on `node_id`).
    pub fn require_nginx_list(
        &self,
        node_id: NodeId,
        cluster_id: Option<ClusterId>,
    ) -> Result<(), AppError> {
        self.require_nginx_node_entry(
            Capability::NginxRead,
            node_id,
            cluster_id,
            WorkspaceRole::Viewer,
        )
    }

    /// Pre-lookup node/cluster gate for Nginx revision detail/rollback endpoints: fails closed
    /// with `403` before DB lookup if the caller cannot access `node_id` at node or vhost level.
    pub fn require_nginx_node_entry(
        &self,
        cap: Capability,
        node_id: NodeId,
        cluster_id: Option<ClusterId>,
        legacy_min_role: WorkspaceRole,
    ) -> Result<(), AppError> {
        let node_target = PolicyResource::NginxVhost {
            node_id,
            cluster_id,
            vhost: None,
        };
        if self.evaluate(cap, node_target, legacy_min_role).is_ok() {
            return Ok(());
        }
        self.check_api_key_ceiling(cap)?;
        if self.inner.grants.iter().any(|g| {
            g.effect == GrantEffect::Deny && g.capability == cap && grant_matches(g, node_target)
        }) {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                format!("explicit IAM deny policy forbids '{cap}'"),
            ));
        }
        if !self.inner.custom_policy_only {
            self.check_legacy_cluster_and_ns_scope(node_target)?;
        }
        let prefix = format!("{node_id}:");
        let has_vhost_allow = self.inner.grants.iter().any(|g| {
            g.effect == GrantEffect::Allow
                && g.capability == cap
                && g.resource_kind == ResourceKind::NginxVhost
                && g.resource_id
                    .as_deref()
                    .is_none_or(|rid| rid.starts_with(&prefix))
                && !is_grant_shadowed_by_deny(&self.inner.grants, g)
        });
        if has_vhost_allow {
            return Ok(());
        }
        Err(AppError::new(
            ErrorCode::Forbidden,
            format!("missing required IAM capability '{cap}'"),
        ))
    }

    pub fn require_docker_stack(
        &self,
        cap: Capability,
        stack_id: &str,
        node_id: Option<NodeId>,
        cluster_id: Option<ClusterId>,
        legacy_min_role: WorkspaceRole,
    ) -> Result<(), AppError> {
        self.evaluate(
            cap,
            PolicyResource::DockerStack {
                stack_id,
                node_id,
                cluster_id,
            },
            legacy_min_role,
        )
    }

    pub async fn require_docker_stack_lookup(
        &self,
        state: &AppState,
        cap: Capability,
        stack_id: &str,
        node_id: NodeId,
        legacy_min_role: WorkspaceRole,
    ) -> Result<(), AppError> {
        let cluster_id = if self.needs_node_cluster_lookup() {
            lookup_node_cluster_id(state, self.workspace_id(), node_id).await?
        } else {
            None
        };
        self.require_docker_stack(cap, stack_id, Some(node_id), cluster_id, legacy_min_role)
    }

    /// True if the principal can access `cap` on at least one resource scope (used for filtered list endpoints).
    pub fn allows_any_scope(&self, cap: Capability, legacy_min_role: WorkspaceRole) -> bool {
        if self.require_workspace(cap, legacy_min_role).is_ok() {
            return true;
        }
        let s = &self.inner;
        if self.check_api_key_ceiling(cap).is_err() {
            return false;
        }
        // Wildcard Deny blocks all scopes unconditionally.
        if s.grants.iter().any(|g| {
            g.effect == GrantEffect::Deny
                && g.capability == cap
                && g.resource_kind == ResourceKind::Wildcard
        }) {
            return false;
        }
        // Any non-shadowed Allow grant permits entry so the handler can filter rows per-item.
        s.grants.iter().any(|g| {
            g.effect == GrantEffect::Allow
                && g.capability == cap
                && !is_grant_shadowed_by_deny(&s.grants, g)
        })
    }

    pub fn require_any_scope(
        &self,
        cap: Capability,
        legacy_min_role: WorkspaceRole,
    ) -> Result<(), AppError> {
        if self.allows_any_scope(cap, legacy_min_role) {
            Ok(())
        } else {
            Err(AppError::new(
                ErrorCode::Forbidden,
                format!("missing required IAM capability '{cap}'"),
            ))
        }
    }

    /// Allows entry to multi-capability endpoints (e.g. `GET /db-ops/connections`) if ANY `(cap, legacy_role)` passes.
    pub fn require_any_of_scopes(
        &self,
        checks: &[(Capability, WorkspaceRole)],
    ) -> Result<(), AppError> {
        for &(cap, legacy_role) in checks {
            if self.allows_any_scope(cap, legacy_role) {
                return Ok(());
            }
        }
        Err(AppError::new(
            ErrorCode::Forbidden,
            "missing required IAM capability for this resource",
        ))
    }

    /// Allows `POST /api/v1/approvals` and `GET /api/v1/approvals` for Operators/Admins AND for
    /// `custom_policy_only` members holding at least one non-read-only capability or grant.
    pub fn can_request_approvals(&self) -> Result<(), AppError> {
        let s = &self.inner;
        if s.is_superadmin || (s.base_role == WorkspaceRole::Admin && s.api_key_max_role.is_none())
        {
            return Ok(());
        }
        if s.api_key_max_role == Some(WorkspaceRole::Viewer) {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "API key max_role 'viewer' cannot access approval requests",
            ));
        }
        if !s.custom_policy_only && self.effective_role().satisfies(WorkspaceRole::Operator) {
            return Ok(());
        }
        let has_write_cap = s.role_capabilities.iter().any(|c| !c.is_read_only())
            || s.grants.iter().any(|g| {
                g.effect == GrantEffect::Allow
                    && !g.capability.is_read_only()
                    && !is_grant_shadowed_by_deny(&s.grants, g)
            });
        if has_write_cap {
            Ok(())
        } else {
            Err(AppError::new(
                ErrorCode::Forbidden,
                "requires operator role or an active write capability to access approvals",
            ))
        }
    }

    /// Validates that the caller holds a capability relevant to requesting 4-Eyes approval for `action_kind`.
    pub fn require_approval_action_capability(&self, action_kind: &str) -> Result<(), AppError> {
        if self.is_workspace_admin() {
            return Ok(());
        }
        let check: Option<(Capability, WorkspaceRole)> = match action_kind {
            ACTION_HOST_PTY | ACTION_HOST_SHELL_APPROVAL => {
                Some((Capability::HostShellPty, WorkspaceRole::Admin))
            }
            ACTION_BACKUP_RESTORE | ACTION_BACKUP_ROLLBACK | ACTION_BACKUP_POLICY_DELETE => {
                Some((Capability::BackupsWrite, WorkspaceRole::Admin))
            }
            ACTION_HOST_DRAIN => {
                return self.require_any_of_scopes(&[
                    (Capability::K8sWrite, WorkspaceRole::Operator),
                    (Capability::DockerWrite, WorkspaceRole::Operator),
                ]);
            }
            ACTION_MEMBER_PROMOTE_ADMIN
            | ACTION_MEMBER_DEMOTE_ADMIN
            | ACTION_MEMBER_REMOVE_ADMIN
            | ACTION_MEMBER_INVITE_ADMIN
            | ACTION_MEMBER_ADD_ADMIN
            | ACTION_MEMBER_BIND_TELEGRAM
            | ACTION_APIKEY_CREATE
            | ACTION_APIKEY_ROTATE
            | ACTION_IAM_ROLE_MUTATE
            | ACTION_IAM_ROLE_DELETE
            | ACTION_IAM_MEMBER_POLICY_UPDATE => {
                Some((Capability::IamManage, WorkspaceRole::Admin))
            }
            ACTION_SETTINGS_SECURITY_DOWNGRADE => {
                Some((Capability::SettingsManage, WorkspaceRole::Admin))
            }
            ACTION_PLAYBOOK_TRIGGER => Some((Capability::AutomationWrite, WorkspaceRole::Operator)),
            ACTION_K8S_KUBE_SYSTEM_MUTATE
            | ACTION_CLUSTER_MUTATE
            | ACTION_HELM_ROLLBACK
            | ACTION_HELM_UNINSTALL
            | ACTION_HELM_REPO_MUTATE
            | ACTION_HELM_REPO_DELETE
            | ACTION_HELM_INSTALL
            | ACTION_HELM_UPGRADE => Some((Capability::K8sWrite, WorkspaceRole::Operator)),
            ACTION_K8S_SECRET_MUTATE => Some((Capability::K8sSecretsManage, WorkspaceRole::Admin)),
            ACTION_DOCKER_STACK_BIND_MOUNT
            | ACTION_DOCKER_STACK_REMOVE_VOLUMES
            | ACTION_DOCKER_CONTAINER_BIND_MOUNT
            | ACTION_DOCKER_VOLUME_REMOVE
            | ACTION_DOCKER_VOLUME_PRUNE
            | ACTION_DOCKER_NETWORK_PRUNE
            | ACTION_DOCKER_CONTAINER_REMOVE
            | ACTION_DOCKER_IMAGE_REMOVE
            | ACTION_DOCKER_IMAGE_PRUNE
            | ACTION_REGISTRY_MUTATE
            | ACTION_REGISTRY_DELETE => Some((Capability::DockerWrite, WorkspaceRole::Operator)),
            ACTION_DRIFT_ACCEPT | ACTION_HOST_ROTATE_TOKEN | ACTION_AGENT_TOKEN_ISSUE => {
                Some((Capability::HostsWrite, WorkspaceRole::Admin))
            }
            ACTION_HOST_SYSTEMD_STOP
            | ACTION_K8S_RESCUE_REMEDIATE
            | ACTION_HOST_PROCESS_SIGNAL
            | ACTION_HOST_FIREWALL_MUTATE
            | ACTION_HOST_PACKAGES_MUTATE
            | ACTION_HOST_CRON_MUTATE => Some((Capability::SysopsWrite, WorkspaceRole::Admin)),
            ACTION_HOST_NGINX_MUTATE => Some((Capability::NginxWrite, WorkspaceRole::Admin)),
            ACTION_HOST_FILE_MUTATE => Some((Capability::HostFilesWrite, WorkspaceRole::Admin)),
            ACTION_SCRIPT_RUN => Some((Capability::ScriptsRun, WorkspaceRole::Admin)),
            ACTION_PG_PROMOTE
            | ACTION_DB_CONN_DUMP
            | ACTION_DB_SESSION_SIGNAL
            | ACTION_DB_RESTORE_COMMIT => Some((Capability::PostgresWrite, WorkspaceRole::Admin)),
            ACTION_DB_CONN_MUTATE | ACTION_DB_CONN_DELETE => {
                Some((Capability::DbConnectionsManage, WorkspaceRole::Admin))
            }
            ACTION_REDIS_MUTATE => Some((Capability::RedisWrite, WorkspaceRole::Admin)),
            ACTION_GITOPS_SYNC | ACTION_GITOPS_DELETE_WEBHOOK => {
                Some((Capability::GithubManage, WorkspaceRole::Admin))
            }
            ACTION_GIT_PROVIDER_MUTATE | ACTION_GIT_PROVIDER_DELETE => {
                Some((Capability::GithubManage, WorkspaceRole::Operator))
            }
            ACTION_DEPLOY_APP_MUTATE | ACTION_DEPLOY_APP_DELETE => {
                Some((Capability::DeployWrite, WorkspaceRole::Operator))
            }
            ACTION_DEPLOY_APP_TRIGGER | ACTION_DEPLOY_APP_ROLLBACK => {
                Some((Capability::DeployTrigger, WorkspaceRole::Operator))
            }
            _ => None,
        };
        match check {
            Some((cap, legacy_role)) => self.require_any_scope(cap, legacy_role),
            None => self.can_request_approvals(),
        }
    }

    /// Builds the live `/api/v1/auth/me/permissions` response payload.
    pub fn effective_permissions_dto(&self) -> EffectivePermissionsDto {
        let s = &self.inner;
        let mut role_capabilities: Vec<Capability> = s.role_capabilities.iter().copied().collect();
        role_capabilities.sort_by_key(|c| c.as_str());

        let legacy_caps: BTreeSet<Capability> = if s.custom_policy_only {
            BTreeSet::new()
        } else {
            Capability::legacy_role_capabilities(self.effective_role())
                .into_iter()
                .collect()
        };

        let mut effective_capabilities = Vec::with_capacity(Capability::ALL.len());
        for cap in Capability::ALL {
            let allowed = if s.is_superadmin
                || (s.base_role == WorkspaceRole::Admin && s.api_key_max_role.is_none())
            {
                true
            } else {
                let capped = self.check_api_key_ceiling(cap).is_err();
                let globally_denied = s.grants.iter().any(|g| {
                    g.effect == GrantEffect::Deny
                        && g.capability == cap
                        && g.resource_kind == ResourceKind::Wildcard
                });
                !capped
                    && !globally_denied
                    && (s.role_capabilities.contains(&cap)
                        || legacy_caps.contains(&cap)
                        || s.grants.iter().any(|g| {
                            g.effect == GrantEffect::Allow
                                && g.capability == cap
                                && !is_grant_shadowed_by_deny(&s.grants, g)
                        }))
            };
            if allowed {
                effective_capabilities.push(cap);
            }
        }
        effective_capabilities.sort_by_key(|c| c.as_str());

        EffectivePermissionsDto {
            workspace_id: s.workspace_id,
            user_id: s.user_id,
            base_role: s.base_role,
            is_superadmin: s.is_superadmin,
            api_key_max_role: s.api_key_max_role,
            custom_policy_only: s.custom_policy_only,
            allowed_namespaces: s.allowed_namespaces.clone(),
            allowed_cluster_ids: s.allowed_cluster_ids.clone(),
            role_capabilities,
            assigned_roles: s.assigned_roles.clone(),
            grants: s.grants.clone(),
            effective_capabilities,
        }
    }
}

impl FromRequestParts<AppState> for PolicyEngine {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        if let Some(cached) = parts.extensions.get::<PolicyEngine>() {
            return Ok(cached.clone());
        }
        let auth = AuthUser::from_request_parts(parts, state).await?;
        let ws = WorkspaceContext::from_request_parts(parts, state).await?;
        let api_key_max_role = parts
            .extensions
            .get::<ApiKeyWorkspaceScope>()
            .and_then(|s| s.max_role);
        let engine = PolicyEngine::load(state, ws.workspace_id, &auth, api_key_max_role).await?;
        parts.extensions.insert(engine.clone());
        Ok(engine)
    }
}

/// Shared PG16 member policy row loader used by both `PolicyEngine::load` and `iam_handlers`.
pub(crate) struct LoadedMemberPolicyRows {
    pub base_role: WorkspaceRole,
    pub custom_policy_only: bool,
    pub allowed_namespaces: Option<Vec<String>>,
    pub allowed_cluster_ids: Option<Vec<Uuid>>,
    pub roles: Vec<IamRoleSummaryDto>,
    pub grants: Vec<IamResourceGrantDto>,
}

pub(crate) async fn load_member_policy_rows_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: WorkspaceId,
    user_id: UserId,
) -> Result<Option<LoadedMemberPolicyRows>, AppError> {
    let row = sqlx::query(
        "SELECT \
           wm.role, \
           wm.custom_policy_only, \
           wm.allowed_namespaces, \
           wm.allowed_cluster_ids, \
           COALESCE( \
             (SELECT jsonb_agg( \
                jsonb_build_object( \
                  'id', r.id, \
                  'slug', r.slug, \
                  'name', r.name, \
                  'description', r.description, \
                  'capabilities', to_jsonb(r.capabilities), \
                  'is_builtin', r.is_builtin \
                ) \
                ORDER BY r.name ASC, r.id ASC \
              ) \
              FROM iam_member_roles mr \
              JOIN iam_roles r \
                ON r.workspace_id = mr.workspace_id AND r.id = mr.role_id \
              WHERE mr.workspace_id = wm.workspace_id AND mr.user_id = wm.user_id), \
             '[]'::jsonb \
           ) AS roles_json, \
           COALESCE( \
             (SELECT jsonb_agg( \
                jsonb_build_object( \
                  'id', g.id, \
                  'capability', g.capability, \
                  'resource_kind', g.resource_kind, \
                  'resource_id', g.resource_id, \
                  'effect', g.effect, \
                  'granted_by', g.granted_by, \
                  'created_at', g.created_at \
                ) \
                ORDER BY g.capability ASC, g.resource_kind ASC, COALESCE(g.resource_id, '') ASC, g.id ASC \
              ) \
              FROM iam_resource_grants g \
              WHERE g.workspace_id = wm.workspace_id AND g.user_id = wm.user_id), \
             '[]'::jsonb \
           ) AS grants_json \
         FROM workspace_members wm \
         WHERE wm.workspace_id = $1 AND wm.user_id = $2",
    )
    .bind(workspace_id.as_uuid())
    .bind(user_id.as_uuid())
    .fetch_optional(&mut **tx)
    .await?;

    let Some(row) = row else {
        return Ok(None);
    };
    let base_role = WorkspaceRole::from_db_str(&row.try_get::<String, _>("role")?)?;
    let custom_policy_only: bool = row.try_get("custom_policy_only")?;
    let allowed_namespaces: Option<Vec<String>> = row.try_get("allowed_namespaces")?;
    let allowed_cluster_ids: Option<Vec<Uuid>> = row.try_get("allowed_cluster_ids")?;
    let roles: Vec<IamRoleSummaryDto> = serde_json::from_value(row.try_get("roles_json")?)
        .map_err(|err| {
            tracing::error!(error = %err, "failed to decode iam_member_roles policy JSON");
            AppError::new(ErrorCode::InternalError, "corrupt IAM role assignment data")
        })?;
    let grants: Vec<IamResourceGrantDto> = serde_json::from_value(row.try_get("grants_json")?)
        .map_err(|err| {
            tracing::error!(error = %err, "failed to decode iam_resource_grants policy JSON");
            AppError::new(ErrorCode::InternalError, "corrupt IAM resource grant data")
        })?;
    Ok(Some(LoadedMemberPolicyRows {
        base_role,
        custom_policy_only,
        allowed_namespaces,
        allowed_cluster_ids,
        roles,
        grants,
    }))
}

/// Shared post-commit HA stream fencing helper (`iam_handlers` + `automation/members`).
pub(crate) async fn fence_workspace_users(
    state: &AppState,
    workspace_id: WorkspaceId,
    user_ids: &[UserId],
) {
    let mesh_secret = state
        .config
        .ha
        .internal_mesh_shared_secret
        .as_ref()
        .map(|s| s.expose_secret().as_bytes());
    for &user_id in user_ids {
        state.active_ws.cancel_user_workspace(workspace_id, user_id);
        crate::ha::event_bus::publish_system_event(
            &state.pool,
            &state.event_tx,
            state.replica_id,
            mesh_secret,
            state.config.ha.is_cluster(),
            crate::SystemEvent::UserWorkspaceAccessRevoked {
                workspace_id,
                user_id,
            },
        )
        .await;
    }
}

/// Looks up `nodes.cluster_id` for a single node inside a workspace RLS transaction.
pub async fn lookup_node_cluster_id(
    state: &AppState,
    workspace_id: WorkspaceId,
    node_id: NodeId,
) -> Result<Option<ClusterId>, AppError> {
    lookup_node_cluster_id_pool(&state.pool, workspace_id, node_id).await
}

pub async fn lookup_node_cluster_id_pool(
    pool: &sqlx::PgPool,
    workspace_id: WorkspaceId,
    node_id: NodeId,
) -> Result<Option<ClusterId>, AppError> {
    let mut tx = begin_workspace_tx(pool, workspace_id).await?;
    let cid: Option<Option<Uuid>> =
        sqlx::query_scalar("SELECT cluster_id FROM nodes WHERE workspace_id = $1 AND id = $2")
            .bind(workspace_id.as_uuid())
            .bind(node_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await?;
    tx.commit().await?;
    Ok(cid.flatten().map(ClusterId::from_uuid))
}

fn id_matches(grant_id: Option<&str>, target_id: &str) -> bool {
    grant_id.is_none_or(|gid| gid == target_id)
}

fn node_matches(grant_id: Option<&str>, node_id: NodeId) -> bool {
    grant_id.is_none_or(|gid| gid == node_id.to_string())
}

fn cluster_matches(grant_id: Option<&str>, cluster_id: Option<ClusterId>) -> bool {
    match cluster_id {
        Some(cid) => grant_id.is_none_or(|gid| gid == cid.to_string()),
        None => false,
    }
}

fn grant_matches(grant: &IamResourceGrantDto, target: PolicyResource<'_>) -> bool {
    let gid = grant.resource_id.as_deref();
    if grant.resource_kind == ResourceKind::Wildcard {
        return true;
    }
    match target {
        PolicyResource::Workspace => false,
        PolicyResource::Node {
            node_id,
            cluster_id,
        } => match grant.resource_kind {
            ResourceKind::Node => node_matches(gid, node_id),
            ResourceKind::Cluster => cluster_matches(gid, cluster_id),
            _ => false,
        },
        PolicyResource::Cluster { cluster_id, .. }
        | PolicyResource::K8sClusterScoped { cluster_id } => match grant.resource_kind {
            ResourceKind::Cluster => match (gid, cluster_id) {
                (None, _) => true,
                (Some(g), Some(cid)) => g == cid.to_string(),
                (Some(_), None) => false,
            },
            _ => false,
        },
        PolicyResource::DeployApp {
            app_id,
            node_id,
            cluster_id,
            ..
        } => match grant.resource_kind {
            ResourceKind::DeployApp => id_matches(gid, &app_id.to_string()),
            ResourceKind::Node => node_id.is_some_and(|nid| node_matches(gid, nid)),
            ResourceKind::Cluster => cluster_matches(gid, cluster_id),
            _ => false,
        },
        PolicyResource::DbConnection {
            connection_id,
            node_id,
            cluster_id,
        } => match grant.resource_kind {
            ResourceKind::DbConnection => id_matches(gid, &connection_id.to_string()),
            ResourceKind::Node => node_id.is_some_and(|nid| node_matches(gid, nid)),
            ResourceKind::Cluster => cluster_matches(gid, cluster_id),
            _ => false,
        },
        // SECURITY INVARIANT: InlineDbTarget NEVER matches ResourceKind::DbConnection grants!
        PolicyResource::InlineDbTarget {
            node_id,
            cluster_id,
        } => match grant.resource_kind {
            ResourceKind::Node => node_matches(gid, node_id),
            ResourceKind::Cluster => cluster_matches(gid, cluster_id),
            _ => false,
        },
        PolicyResource::GitProvider { provider_id } => match grant.resource_kind {
            ResourceKind::GitProvider => id_matches(gid, &provider_id.to_string()),
            _ => false,
        },
        PolicyResource::NginxVhost {
            node_id,
            cluster_id,
            vhost,
        } => match grant.resource_kind {
            ResourceKind::Node => node_matches(gid, node_id),
            ResourceKind::Cluster => cluster_matches(gid, cluster_id),
            ResourceKind::NginxVhost => match (gid, vhost) {
                (None, _) => true,
                (Some(g), Some(vh)) => g == format!("{node_id}:{vh}"),
                (Some(_), None) => false,
            },
            _ => false,
        },
        PolicyResource::DockerStack {
            stack_id,
            node_id,
            cluster_id,
        } => match grant.resource_kind {
            ResourceKind::DockerStack => match gid {
                None => true,
                Some(g) => {
                    g == stack_id || node_id.is_some_and(|nid| g == format!("{nid}:{stack_id}"))
                }
            },
            ResourceKind::Node => node_id.is_some_and(|nid| node_matches(gid, nid)),
            ResourceKind::Cluster => cluster_matches(gid, cluster_id),
            _ => false,
        },
    }
}

fn deny_covers_delegation(
    deny: &IamResourceGrantDto,
    kind: ResourceKind,
    resource_id: Option<&str>,
) -> bool {
    if kind == ResourceKind::Wildcard || deny.resource_kind == ResourceKind::Wildcard {
        return true;
    }
    if deny.resource_kind == kind {
        return match (deny.resource_id.as_deref(), resource_id) {
            (None, _) | (_, None) => true,
            (Some(denied), Some(target)) => denied == target,
        };
    }
    match (deny.resource_kind, kind) {
        (ResourceKind::Node, ResourceKind::NginxVhost) => {
            match (deny.resource_id.as_deref(), resource_id) {
                (None, _) | (_, None) => true,
                (Some(denied_node), Some(target_vhost)) => target_vhost
                    .split_once(':')
                    .is_some_and(|(node_part, _)| node_part == denied_node),
            }
        }
        // Fail closed when a Node-level Deny could cover node-attached resources whose node
        // cannot be resolved synchronously inside `allows_delegating_capability`.
        (
            ResourceKind::Node,
            ResourceKind::DeployApp | ResourceKind::DbConnection | ResourceKind::DockerStack,
        ) => true,
        // Fail closed when a Cluster-level Deny could cover cluster-attached targets whose cluster
        // cannot be resolved synchronously inside `allows_delegating_capability`.
        (
            ResourceKind::Cluster,
            ResourceKind::Node
            | ResourceKind::DeployApp
            | ResourceKind::DbConnection
            | ResourceKind::NginxVhost
            | ResourceKind::DockerStack,
        ) => true,
        _ => false,
    }
}

fn allow_covers_delegation(
    allow: &IamResourceGrantDto,
    kind: ResourceKind,
    resource_id: Option<&str>,
) -> bool {
    match (allow.resource_kind, kind) {
        (ResourceKind::Wildcard, _) => true,
        (ak, tk) if ak == tk => match (allow.resource_id.as_deref(), resource_id) {
            (None, _) => true,
            (Some(held), Some(target)) => held == target,
            (Some(_), None) => false,
        },
        (ResourceKind::Node, ResourceKind::NginxVhost) => {
            match (allow.resource_id.as_deref(), resource_id) {
                (None, _) => true,
                (Some(held_node), Some(target_vhost)) => target_vhost
                    .split_once(':')
                    .is_some_and(|(node_part, _)| node_part == held_node),
                (Some(_), None) => false,
            }
        }
        _ => false,
    }
}

fn is_grant_shadowed_by_deny(grants: &[IamResourceGrantDto], allow: &IamResourceGrantDto) -> bool {
    grants.iter().any(|d| {
        d.effect == GrantEffect::Deny
            && d.capability == allow.capability
            && (d.resource_kind == ResourceKind::Wildcard
                || (d.resource_kind == allow.resource_kind
                    && (d.resource_id.is_none() || d.resource_id == allow.resource_id)))
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use chrono::Utc;

    fn mk_grant(
        capability: Capability,
        resource_kind: ResourceKind,
        resource_id: Option<&str>,
        effect: GrantEffect,
    ) -> IamResourceGrantDto {
        IamResourceGrantDto {
            id: Uuid::new_v4(),
            capability,
            resource_kind,
            resource_id: resource_id.map(str::to_owned),
            effect,
            granted_by: None,
            created_at: Utc::now(),
        }
    }

    fn mk_engine(
        base_role: WorkspaceRole,
        custom_policy_only: bool,
        role_caps: &[Capability],
        grants: Vec<IamResourceGrantDto>,
    ) -> PolicyEngine {
        PolicyEngine::from_parts(PolicySnapshot {
            workspace_id: WorkspaceId::new_v4(),
            user_id: UserId::new_v4(),
            base_role,
            is_superadmin: false,
            api_key_max_role: None,
            custom_policy_only,
            allowed_namespaces: None,
            allowed_cluster_ids: None,
            assigned_roles: Vec::new(),
            role_capabilities: role_caps.iter().copied().collect(),
            grants,
        })
    }

    #[test]
    fn six_step_evaluator_enforces_user_c_inline_isolation_deny_and_api_key_caps() {
        let node_a = NodeId::new_v4();
        let tiki_redis = Uuid::new_v4();
        let other_redis = Uuid::new_v4();

        // User C: custom_policy_only = true, RedisRead + RedisWrite ONLY on DbConnection(tiki_redis)
        let user_c = mk_engine(
            WorkspaceRole::Viewer,
            true,
            &[],
            vec![
                mk_grant(
                    Capability::RedisRead,
                    ResourceKind::DbConnection,
                    Some(&tiki_redis.to_string()),
                    GrantEffect::Allow,
                ),
                mk_grant(
                    Capability::RedisWrite,
                    ResourceKind::DbConnection,
                    Some(&tiki_redis.to_string()),
                    GrantEffect::Allow,
                ),
            ],
        );
        assert!(
            user_c
                .require_db_connection(
                    Capability::RedisRead,
                    tiki_redis,
                    Some(node_a),
                    None,
                    WorkspaceRole::Viewer,
                )
                .is_ok()
        );
        assert!(
            user_c
                .require_db_connection(
                    Capability::RedisWrite,
                    tiki_redis,
                    Some(node_a),
                    None,
                    WorkspaceRole::Admin,
                )
                .is_ok()
        );
        assert!(
            user_c
                .require_db_connection(
                    Capability::RedisRead,
                    other_redis,
                    Some(node_a),
                    None,
                    WorkspaceRole::Viewer,
                )
                .is_err()
        );
        assert!(
            user_c
                .require_db_connection(
                    Capability::PostgresRead,
                    tiki_redis,
                    Some(node_a),
                    None,
                    WorkspaceRole::Viewer,
                )
                .is_err()
        );
        assert!(
            user_c
                .require_inline_db_target(
                    Capability::RedisRead,
                    node_a,
                    None,
                    WorkspaceRole::Viewer,
                )
                .is_err()
        );
        assert!(
            user_c
                .require_db_connection(
                    Capability::DbConnectionsManage,
                    tiki_redis,
                    Some(node_a),
                    None,
                    WorkspaceRole::Admin,
                )
                .is_err()
        );
        assert!(user_c.can_request_approvals().is_ok());

        // Explicit Deny beats role & base role unconditionally
        let denied_op = mk_engine(
            WorkspaceRole::Operator,
            false,
            &[Capability::DeployTrigger],
            vec![mk_grant(
                Capability::DeployTrigger,
                ResourceKind::Wildcard,
                None,
                GrantEffect::Deny,
            )],
        );
        assert!(
            denied_op
                .require_workspace(Capability::DeployTrigger, WorkspaceRole::Operator)
                .is_err()
        );

        // API key max_role Viewer blocks writes even with custom role or Admin base_role
        let viewer_key_admin = PolicyEngine::from_parts(PolicySnapshot {
            workspace_id: WorkspaceId::new_v4(),
            user_id: UserId::new_v4(),
            base_role: WorkspaceRole::Admin,
            is_superadmin: false,
            api_key_max_role: Some(WorkspaceRole::Viewer),
            custom_policy_only: false,
            allowed_namespaces: None,
            allowed_cluster_ids: None,
            assigned_roles: Vec::new(),
            role_capabilities: [Capability::SettingsManage].into_iter().collect(),
            grants: Vec::new(),
        });
        assert!(
            viewer_key_admin
                .require_workspace(Capability::SettingsManage, WorkspaceRole::Admin)
                .is_err()
        );
        assert!(
            viewer_key_admin
                .require_workspace(Capability::AuditRead, WorkspaceRole::Admin)
                .is_err()
        );
        assert!(
            viewer_key_admin
                .require_workspace(Capability::HostsRead, WorkspaceRole::Viewer)
                .is_ok()
        );

        // Scoped Admin still obeys allowed_cluster_ids
        let c_a = ClusterId::new_v4();
        let c_b = ClusterId::new_v4();
        let scoped_admin = PolicyEngine::from_parts(PolicySnapshot {
            workspace_id: WorkspaceId::new_v4(),
            user_id: UserId::new_v4(),
            base_role: WorkspaceRole::Admin,
            is_superadmin: false,
            api_key_max_role: None,
            custom_policy_only: false,
            allowed_namespaces: None,
            allowed_cluster_ids: Some(vec![c_a.as_uuid()]),
            assigned_roles: Vec::new(),
            role_capabilities: BTreeSet::new(),
            grants: Vec::new(),
        });
        assert!(
            scoped_admin
                .require_node(
                    Capability::HostShellPty,
                    node_a,
                    Some(c_a),
                    WorkspaceRole::Admin
                )
                .is_ok()
        );
        assert!(
            scoped_admin
                .require_node(
                    Capability::HostShellPty,
                    node_a,
                    Some(c_b),
                    WorkspaceRole::Admin
                )
                .is_err()
        );
        assert!(
            scoped_admin
                .require_node(Capability::HostShellPty, node_a, None, WorkspaceRole::Admin)
                .is_err()
        );
    }

    #[test]
    fn nginx_vhost_and_standalone_custom_allow_override_work_as_specified() {
        let node_a = NodeId::new_v4();
        let node_b = NodeId::new_v4();
        let c_a = ClusterId::new_v4();
        let c_b = ClusterId::new_v4();

        let eng = PolicyEngine::from_parts(PolicySnapshot {
            workspace_id: WorkspaceId::new_v4(),
            user_id: UserId::new_v4(),
            base_role: WorkspaceRole::Viewer,
            is_superadmin: false,
            api_key_max_role: None,
            custom_policy_only: true,
            allowed_namespaces: None,
            allowed_cluster_ids: Some(vec![c_a.as_uuid()]),
            assigned_roles: Vec::new(),
            role_capabilities: BTreeSet::new(),
            grants: vec![mk_grant(
                Capability::NginxRead,
                ResourceKind::NginxVhost,
                Some(&format!("{node_b}:api.conf")),
                GrantEffect::Allow,
            )],
        });

        // Standalone explicit Allow overrides allowed_cluster_ids when custom_policy_only == true
        assert!(eng.require_nginx_list(node_b, Some(c_b)).is_ok());
        assert!(
            eng.require_nginx_vhost(
                Capability::NginxRead,
                node_b,
                Some(c_b),
                "api.conf",
                WorkspaceRole::Viewer,
            )
            .is_ok()
        );
        assert!(
            eng.require_nginx_vhost(
                Capability::NginxRead,
                node_b,
                Some(c_b),
                "other.conf",
                WorkspaceRole::Viewer,
            )
            .is_err()
        );
        assert!(eng.require_nginx_list(node_a, Some(c_a)).is_err());
    }

    #[test]
    fn delegation_blocks_scoped_deny_laundering_and_legacy_cluster_ns_scope_escape() {
        let node_a = NodeId::new_v4();
        let node_b = NodeId::new_v4();
        let c_a = ClusterId::new_v4();
        let c_b = ClusterId::new_v4();

        // 1. Scoped Deny laundering: role grants HostsRead, but Deny(Node(node_a)) must block
        //    delegating Wildcard, kind-wide Node(None), or Node(node_a), while allowing Node(node_b).
        let denied_mgr = mk_engine(
            WorkspaceRole::Viewer,
            true,
            &[Capability::IamManage, Capability::HostsRead],
            vec![mk_grant(
                Capability::HostsRead,
                ResourceKind::Node,
                Some(&node_a.to_string()),
                GrantEffect::Deny,
            )],
        );
        assert!(!denied_mgr.allows_delegating_capability(
            Capability::HostsRead,
            ResourceKind::Wildcard,
            None
        ));
        assert!(!denied_mgr.allows_delegating_capability(
            Capability::HostsRead,
            ResourceKind::Node,
            None
        ));
        assert!(!denied_mgr.allows_delegating_capability(
            Capability::HostsRead,
            ResourceKind::Node,
            Some(&node_a.to_string())
        ));
        assert!(denied_mgr.allows_delegating_capability(
            Capability::HostsRead,
            ResourceKind::Node,
            Some(&node_b.to_string())
        ));

        // 2. Cluster-scoped IAM manager: cannot delegate Wildcard, foreign cluster, or unverified Node;
        //    CAN delegate explicit Cluster(c_a) inside allowed_cluster_ids.
        let cluster_mgr = PolicyEngine::from_parts(PolicySnapshot {
            workspace_id: WorkspaceId::new_v4(),
            user_id: UserId::new_v4(),
            base_role: WorkspaceRole::Operator,
            is_superadmin: false,
            api_key_max_role: None,
            custom_policy_only: false,
            allowed_namespaces: None,
            allowed_cluster_ids: Some(vec![c_a.as_uuid()]),
            assigned_roles: Vec::new(),
            role_capabilities: [Capability::IamManage, Capability::K8sRead]
                .into_iter()
                .collect(),
            grants: Vec::new(),
        });
        assert!(!cluster_mgr.allows_delegating_capability(
            Capability::K8sRead,
            ResourceKind::Wildcard,
            None
        ));
        assert!(!cluster_mgr.allows_delegating_capability(
            Capability::K8sRead,
            ResourceKind::Cluster,
            Some(&c_b.to_string())
        ));
        assert!(!cluster_mgr.allows_delegating_capability(
            Capability::K8sRead,
            ResourceKind::Node,
            Some(&node_a.to_string())
        ));
        assert!(cluster_mgr.allows_delegating_capability(
            Capability::K8sRead,
            ResourceKind::Cluster,
            Some(&c_a.to_string())
        ));
        assert!(
            cluster_mgr
                .require_delegatable_legacy_role(WorkspaceRole::Viewer)
                .is_err()
        );

        // 3. Namespace-scoped IAM manager fails closed on role/grant delegation unless overridden by
        //    custom_policy_only + explicit unshadowed Allow grant.
        let ns_mgr = PolicyEngine::from_parts(PolicySnapshot {
            workspace_id: WorkspaceId::new_v4(),
            user_id: UserId::new_v4(),
            base_role: WorkspaceRole::Operator,
            is_superadmin: false,
            api_key_max_role: None,
            custom_policy_only: false,
            allowed_namespaces: Some(vec!["team-a".to_owned()]),
            allowed_cluster_ids: Some(vec![c_a.as_uuid()]),
            assigned_roles: Vec::new(),
            role_capabilities: [Capability::IamManage, Capability::K8sRead]
                .into_iter()
                .collect(),
            grants: Vec::new(),
        });
        assert!(!ns_mgr.allows_delegating_capability(
            Capability::K8sRead,
            ResourceKind::Cluster,
            Some(&c_a.to_string())
        ));
        assert!(
            !ns_mgr.has_unrestricted_node_access(Capability::ScriptsRun, WorkspaceRole::Operator)
        );

        // 4. Node-level Deny blocks delegating DeployApp / DbConnection / DockerStack capabilities.
        let node_denied_mgr = mk_engine(
            WorkspaceRole::Operator,
            false,
            &[
                Capability::IamManage,
                Capability::DeployWrite,
                Capability::PostgresRead,
                Capability::DockerWrite,
            ],
            vec![
                mk_grant(
                    Capability::DeployWrite,
                    ResourceKind::Node,
                    Some(&node_a.to_string()),
                    GrantEffect::Deny,
                ),
                mk_grant(
                    Capability::PostgresRead,
                    ResourceKind::Node,
                    Some(&node_a.to_string()),
                    GrantEffect::Deny,
                ),
                mk_grant(
                    Capability::DockerWrite,
                    ResourceKind::Node,
                    Some(&node_a.to_string()),
                    GrantEffect::Deny,
                ),
            ],
        );
        let some_id = Uuid::new_v4().to_string();
        assert!(!node_denied_mgr.allows_delegating_capability(
            Capability::DeployWrite,
            ResourceKind::DeployApp,
            Some(&some_id)
        ));
        assert!(!node_denied_mgr.allows_delegating_capability(
            Capability::PostgresRead,
            ResourceKind::DbConnection,
            Some(&some_id)
        ));
        assert!(!node_denied_mgr.allows_delegating_capability(
            Capability::DockerWrite,
            ResourceKind::DockerStack,
            Some("stack-1")
        ));
    }
}
