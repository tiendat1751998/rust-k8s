//! 4-Eyes Change Approval workflow (`POST/GET /api/v1/approvals*`) & strict payload-hash enforcement.

pub mod dto;
pub mod governance;
pub mod governed;
pub mod handlers;
pub mod service;
pub mod stage10_payloads;
pub mod stage12_payloads;
pub mod stage9_payloads;

use axum::Router;
use axum::routing::{get, post};

use crate::AppState;

pub use dto::{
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
    ACTION_HOST_FIREWALL_MUTATE, ACTION_HOST_IP_BANLIST_MUTATE, ACTION_HOST_K8S_ETCD_RECOVER,
    ACTION_HOST_NGINX_MUTATE, ACTION_HOST_PACKAGES_MUTATE, ACTION_HOST_PROCESS_SIGNAL,
    ACTION_HOST_PTY, ACTION_HOST_ROTATE_TOKEN, ACTION_HOST_SECURITY_HARDENING,
    ACTION_HOST_SHELL_APPROVAL, ACTION_HOST_SYSCTL_WRITE, ACTION_HOST_SYSTEMD_STOP,
    ACTION_IAM_MEMBER_POLICY_UPDATE, ACTION_IAM_ROLE_DELETE, ACTION_IAM_ROLE_MUTATE,
    ACTION_K8S_KUBE_SYSTEM_MUTATE, ACTION_K8S_RESCUE_REMEDIATE, ACTION_K8S_SECRET_MUTATE,
    ACTION_MEMBER_ADD_ADMIN, ACTION_MEMBER_BIND_TELEGRAM, ACTION_MEMBER_DEMOTE_ADMIN,
    ACTION_MEMBER_INVITE_ADMIN, ACTION_MEMBER_PROMOTE_ADMIN, ACTION_MEMBER_REMOVE_ADMIN,
    ACTION_PG_PROMOTE, ACTION_PLAYBOOK_TRIGGER, ACTION_REDIS_MUTATE, ACTION_REGISTRY_DELETE,
    ACTION_REGISTRY_MUTATE, ACTION_SCRIPT_RUN, ACTION_SCRIPT_SCHEDULE_MUTATE,
    ACTION_SETTINGS_SECURITY_DOWNGRADE, ACTION_SWARM_NODE_AVAILABILITY, ApprovalActionStatus,
    ChangeRequestDto, CreateApprovalRequest, X_APPROVAL_REQUEST_ID_HEADER,
    canonical_payload_sha256, merge_ws_approval_header,
};
pub use governance::{
    GovernanceApprovalAudit, consume_four_eyes_defer_audit_in_tx_with_governance,
    consume_four_eyes_if_enabled_with_governance,
    consume_mandatory_four_eyes_defer_audit_in_tx_with_governance, count_active_workspace_admins,
    count_active_workspace_admins_in_tx, load_workspace_governance_mode,
    load_workspace_governance_mode_in_tx, solo_admin_bypasses_four_eyes,
};
pub use governed::{FourEyesGate, GovernedMutationSpec, GovernedMutationTx};
pub use service::{
    ConsumedApprovalAudit, consume_four_eyes_defer_audit_in_tx, consume_four_eyes_if_enabled,
    consume_mandatory_four_eyes_defer_audit_in_tx, is_four_eyes_enabled,
};
pub use stage9_payloads::{
    build_backup_policy_etcd_upsert_approval_payload, build_host_sysctl_apply_approval_payload,
    build_k8s_secret_create_approval_payload, build_script_schedule_mutate_approval_payload,
    build_swarm_node_availability_approval_payload, compute_k8s_secret_create_entries_sha256,
};
pub use stage10_payloads::{
    build_host_security_hardening_approval_payload, build_k8s_etcd_recover_approval_payload,
    build_node_capability_lease_grant_approval_payload,
};
pub use stage12_payloads::build_host_ip_banlist_approval_payload;

/// Timeout-protected Group 3/9 REST routes for 4-Eyes approvals (`/api/v1/approvals*`).
pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/approvals",
            get(handlers::list_approvals).post(handlers::create_approval),
        )
        .route(
            "/api/v1/approvals/{id}/approve",
            post(handlers::approve_approval),
        )
        .route(
            "/api/v1/approvals/{id}/reject",
            post(handlers::reject_approval),
        )
}
