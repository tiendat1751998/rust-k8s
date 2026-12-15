//! 4-Eyes approval action capability mapping and non-admin IAM delegation guards for [`PolicyEngine`].

use common::{
    Capability, ErrorCode, GrantEffect, IamResourceGrantDto, ResourceKind, WorkspaceRole,
};
use uuid::Uuid;

use crate::approvals::{
    ACTION_AGENT_TOKEN_ISSUE, ACTION_APIKEY_CREATE, ACTION_APIKEY_ROTATE,
    ACTION_BACKUP_ETCD_POLICY_MUTATE, ACTION_BACKUP_POLICY_DELETE, ACTION_BACKUP_RESTORE,
    ACTION_BACKUP_ROLLBACK, ACTION_CLUSTER_MUTATE, ACTION_DB_CONN_DELETE, ACTION_DB_CONN_DUMP,
    ACTION_DB_CONN_MUTATE, ACTION_DB_RESTORE_COMMIT, ACTION_DB_SESSION_SIGNAL,
    ACTION_DEPLOY_APP_DELETE, ACTION_DEPLOY_APP_MUTATE, ACTION_DEPLOY_APP_ROLLBACK,
    ACTION_DEPLOY_APP_TRIGGER, ACTION_DOCKER_CONTAINER_BIND_MOUNT, ACTION_DOCKER_CONTAINER_REMOVE,
    ACTION_DOCKER_IMAGE_PRUNE, ACTION_DOCKER_IMAGE_REMOVE, ACTION_DOCKER_NETWORK_PRUNE,
    ACTION_DOCKER_STACK_BIND_MOUNT, ACTION_DOCKER_STACK_REMOVE_VOLUMES, ACTION_DOCKER_VOLUME_PRUNE,
    ACTION_DOCKER_VOLUME_REMOVE, ACTION_DRIFT_ACCEPT, ACTION_GIT_PROVIDER_DELETE,
    ACTION_GIT_PROVIDER_MUTATE, ACTION_GITOPS_DELETE_WEBHOOK, ACTION_GITOPS_SYNC,
    ACTION_HELM_INSTALL, ACTION_HELM_REPO_DELETE, ACTION_HELM_REPO_MUTATE, ACTION_HELM_ROLLBACK,
    ACTION_HELM_UNINSTALL, ACTION_HELM_UPGRADE, ACTION_HOST_CAPABILITY_LEASE_GRANT,
    ACTION_HOST_CRON_MUTATE, ACTION_HOST_DRAIN, ACTION_HOST_FILE_MUTATE,
    ACTION_HOST_FIREWALL_MUTATE, ACTION_HOST_K8S_ETCD_RECOVER, ACTION_HOST_NGINX_MUTATE,
    ACTION_HOST_PACKAGES_MUTATE, ACTION_HOST_PROCESS_SIGNAL, ACTION_HOST_PTY,
    ACTION_HOST_ROTATE_TOKEN, ACTION_HOST_SECURITY_HARDENING, ACTION_HOST_SHELL_APPROVAL,
    ACTION_HOST_SYSCTL_WRITE, ACTION_HOST_SYSTEMD_STOP, ACTION_IAM_MEMBER_POLICY_UPDATE,
    ACTION_IAM_ROLE_DELETE, ACTION_IAM_ROLE_MUTATE, ACTION_K8S_KUBE_SYSTEM_MUTATE,
    ACTION_K8S_RESCUE_REMEDIATE, ACTION_K8S_SECRET_MUTATE, ACTION_MEMBER_ADD_ADMIN,
    ACTION_MEMBER_BIND_TELEGRAM, ACTION_MEMBER_DEMOTE_ADMIN, ACTION_MEMBER_INVITE_ADMIN,
    ACTION_MEMBER_PROMOTE_ADMIN, ACTION_MEMBER_REMOVE_ADMIN, ACTION_PG_PROMOTE,
    ACTION_PLAYBOOK_TRIGGER, ACTION_REDIS_MUTATE, ACTION_REGISTRY_DELETE, ACTION_REGISTRY_MUTATE,
    ACTION_SCRIPT_RUN, ACTION_SCRIPT_SCHEDULE_MUTATE, ACTION_SETTINGS_SECURITY_DOWNGRADE,
    ACTION_SWARM_NODE_AVAILABILITY,
};
use crate::auth::policy::{PolicyEngine, is_grant_shadowed_by_deny};
use crate::error::AppError;

impl PolicyEngine {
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
            ACTION_BACKUP_RESTORE
            | ACTION_BACKUP_ROLLBACK
            | ACTION_BACKUP_POLICY_DELETE
            | ACTION_BACKUP_ETCD_POLICY_MUTATE => {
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
            ACTION_SWARM_NODE_AVAILABILITY => Some((Capability::DockerWrite, WorkspaceRole::Admin)),
            ACTION_DRIFT_ACCEPT
            | ACTION_HOST_ROTATE_TOKEN
            | ACTION_AGENT_TOKEN_ISSUE
            | ACTION_HOST_CAPABILITY_LEASE_GRANT => {
                Some((Capability::HostsWrite, WorkspaceRole::Admin))
            }
            ACTION_HOST_SYSTEMD_STOP
            | ACTION_K8S_RESCUE_REMEDIATE
            | ACTION_HOST_K8S_ETCD_RECOVER
            | ACTION_HOST_SECURITY_HARDENING
            | ACTION_HOST_PROCESS_SIGNAL
            | ACTION_HOST_FIREWALL_MUTATE
            | ACTION_HOST_PACKAGES_MUTATE
            | ACTION_HOST_CRON_MUTATE
            | ACTION_HOST_SYSCTL_WRITE => Some((Capability::SysopsWrite, WorkspaceRole::Admin)),
            ACTION_HOST_NGINX_MUTATE => Some((Capability::NginxWrite, WorkspaceRole::Admin)),
            ACTION_HOST_FILE_MUTATE => Some((Capability::HostFilesWrite, WorkspaceRole::Admin)),
            ACTION_SCRIPT_RUN | ACTION_SCRIPT_SCHEDULE_MUTATE => {
                Some((Capability::ScriptsRun, WorkspaceRole::Admin))
            }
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::collections::BTreeSet;

    use common::{UserId, WorkspaceId};

    use super::*;
    use crate::auth::policy::PolicySnapshot;

    fn mk_policy_engine(
        base_role: WorkspaceRole,
        custom_policy_only: bool,
        caps: &[Capability],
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
            role_capabilities: caps.iter().copied().collect::<BTreeSet<_>>(),
            grants: Vec::new(),
        })
    }

    #[test]
    fn stage9_approval_actions_enforce_admin_floor_and_custom_policy_only_caps() {
        let actions = [
            (ACTION_HOST_SYSCTL_WRITE, Capability::SysopsWrite),
            (ACTION_SWARM_NODE_AVAILABILITY, Capability::DockerWrite),
            (ACTION_SCRIPT_SCHEDULE_MUTATE, Capability::ScriptsRun),
            (ACTION_BACKUP_ETCD_POLICY_MUTATE, Capability::BackupsWrite),
        ];

        let viewer = mk_policy_engine(WorkspaceRole::Viewer, false, &[]);
        let operator = mk_policy_engine(WorkspaceRole::Operator, false, &[]);
        let admin = mk_policy_engine(WorkspaceRole::Admin, false, &[]);
        let unrelated_custom =
            mk_policy_engine(WorkspaceRole::Viewer, true, &[Capability::LogsRead]);

        for (action, required_cap) in actions {
            assert!(
                viewer.require_approval_action_capability(action).is_err(),
                "legacy viewer must be rejected for {action}"
            );
            assert!(
                operator.require_approval_action_capability(action).is_err(),
                "legacy operator must be rejected for admin-floor action {action}"
            );
            assert!(
                admin.require_approval_action_capability(action).is_ok(),
                "workspace admin must be allowed for {action}"
            );
            assert!(
                unrelated_custom
                    .require_approval_action_capability(action)
                    .is_err(),
                "custom_policy_only principal without {required_cap} must be rejected for {action}"
            );

            let exact_custom = mk_policy_engine(WorkspaceRole::Viewer, true, &[required_cap]);
            assert!(
                exact_custom
                    .require_approval_action_capability(action)
                    .is_ok(),
                "custom_policy_only principal with {required_cap} must be allowed for {action}"
            );
            for (other_action, _) in actions {
                if other_action != action {
                    assert!(
                        exact_custom
                            .require_approval_action_capability(other_action)
                            .is_err(),
                        "custom_policy_only principal with only {required_cap} must be rejected for {other_action}"
                    );
                }
            }
        }
    }
}
