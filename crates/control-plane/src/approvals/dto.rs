//! DTOs, constants, and canonical payload hashing for 4-Eyes `change_requests`.

use axum::http::{HeaderMap, HeaderName, HeaderValue};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use common::{DomainError, ErrorCode, UserId, WorkspaceId};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::Row;
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::error::AppError;

pub const X_APPROVAL_REQUEST_ID_HEADER: HeaderName =
    HeaderName::from_static("x-approval-request-id");

pub const ACTION_HOST_PTY: &str = "host.pty";
pub const ACTION_HOST_SHELL_APPROVAL: &str = "host.shell_approval";
pub const ACTION_BACKUP_RESTORE: &str = "backup.restore";
pub const ACTION_BACKUP_ROLLBACK: &str = "backup.rollback";
pub const ACTION_HOST_DRAIN: &str = "host.drain";
pub const ACTION_BACKUP_POLICY_DELETE: &str = "backup_policy.delete";
pub const ACTION_MEMBER_PROMOTE_ADMIN: &str = "member.promote_admin";
pub const ACTION_MEMBER_DEMOTE_ADMIN: &str = "member.demote_admin";
pub const ACTION_MEMBER_REMOVE_ADMIN: &str = "member.remove_admin";
pub const ACTION_MEMBER_INVITE_ADMIN: &str = "member.invite_admin";
pub const ACTION_MEMBER_ADD_ADMIN: &str = "member.add_admin";
pub const ACTION_SETTINGS_SECURITY_DOWNGRADE: &str = "settings.security_downgrade";
pub const ACTION_PLAYBOOK_TRIGGER: &str = "automation.playbook.trigger";
pub const ACTION_K8S_KUBE_SYSTEM_MUTATE: &str = "k8s.kube_system.mutate";
pub const ACTION_DOCKER_STACK_BIND_MOUNT: &str = "docker.stack.bind_mount";
pub const ACTION_DOCKER_STACK_REMOVE_VOLUMES: &str = "docker.stack.remove_volumes";
pub const ACTION_DOCKER_CONTAINER_BIND_MOUNT: &str = "docker.container.bind_mount";
pub const ACTION_DOCKER_VOLUME_REMOVE: &str = "docker.volume.remove";
pub const ACTION_DOCKER_VOLUME_PRUNE: &str = "docker.volume.prune";
pub const ACTION_DOCKER_NETWORK_PRUNE: &str = "docker.network.prune";
pub const ACTION_DOCKER_CONTAINER_REMOVE: &str = "docker.container.remove";
pub const ACTION_DOCKER_IMAGE_REMOVE: &str = "docker.image.remove";
pub const ACTION_DOCKER_IMAGE_PRUNE: &str = "docker.image.prune";
pub const ACTION_REGISTRY_MUTATE: &str = "registry.mutate";
pub const ACTION_REGISTRY_DELETE: &str = "registry.delete";
pub const ACTION_CLUSTER_MUTATE: &str = "cluster.mutate";
pub const ACTION_HELM_ROLLBACK: &str = "helm.rollback";
pub const ACTION_HELM_UNINSTALL: &str = "helm.uninstall";
pub const ACTION_DRIFT_ACCEPT: &str = "drift.accept_baseline";
pub const ACTION_HOST_ROTATE_TOKEN: &str = "host.rotate_token";
pub const ACTION_HOST_SYSTEMD_STOP: &str = "host.systemd_stop";
pub const ACTION_K8S_RESCUE_REMEDIATE: &str = "host.k8s_rescue";
pub const ACTION_APIKEY_CREATE: &str = "apikey.create";
pub const ACTION_APIKEY_ROTATE: &str = "apikey.rotate";
pub const ACTION_AGENT_TOKEN_ISSUE: &str = "agent.token.issue";
pub const ACTION_PG_PROMOTE: &str = "pg.promote";
pub const ACTION_GITOPS_SYNC: &str = "gitops.sync";
pub const ACTION_GITOPS_DELETE_WEBHOOK: &str = "gitops.delete_webhook";
pub const ACTION_MEMBER_BIND_TELEGRAM: &str = "member.bind_telegram";
pub const ACTION_HOST_FILE_MUTATE: &str = "host.file_mutate";
pub const ACTION_HOST_PROCESS_SIGNAL: &str = "host.process_signal";
pub const ACTION_HOST_FIREWALL_MUTATE: &str = "host.firewall_mutate";
pub const ACTION_HOST_PACKAGES_MUTATE: &str = "host.packages_mutate";
pub const ACTION_HOST_CRON_MUTATE: &str = "host.cron_mutate";
pub const ACTION_HOST_NGINX_MUTATE: &str = "host.nginx_mutate";
pub const ACTION_SCRIPT_RUN: &str = "automation.script_run";
pub const ACTION_K8S_SECRET_MUTATE: &str = "k8s.secret.mutate";
pub const ACTION_HELM_REPO_MUTATE: &str = "helm.repo.mutate";
pub const ACTION_HELM_REPO_DELETE: &str = "helm.repo.delete";
pub const ACTION_HELM_INSTALL: &str = "helm.install";
pub const ACTION_HELM_UPGRADE: &str = "helm.upgrade";
pub const ACTION_DEPLOY_APP_MUTATE: &str = "deploy.app.mutate";
pub const ACTION_DEPLOY_APP_DELETE: &str = "deploy.app.delete";
pub const ACTION_DEPLOY_APP_TRIGGER: &str = "deploy.app.trigger";
pub const ACTION_DEPLOY_APP_ROLLBACK: &str = "deploy.app.rollback";
pub const ACTION_DB_CONN_MUTATE: &str = "db_ops.conn.mutate";
pub const ACTION_DB_CONN_DELETE: &str = "db_ops.conn.delete";
pub const ACTION_DB_CONN_DUMP: &str = "db_ops.conn.dump";
pub const ACTION_DB_SESSION_SIGNAL: &str = "db_ops.session.signal";
pub const ACTION_DB_RESTORE_COMMIT: &str = "db_ops.restore.commit";
pub const ACTION_REDIS_MUTATE: &str = "db_ops.redis.mutate";
pub const ACTION_IAM_ROLE_MUTATE: &str = "iam.role.mutate";
pub const ACTION_IAM_ROLE_DELETE: &str = "iam.role.delete";
pub const ACTION_IAM_MEMBER_POLICY_UPDATE: &str = "iam.member_policy.update";
pub const ACTION_GIT_PROVIDER_MUTATE: &str = "git_provider.mutate";
pub const ACTION_GIT_PROVIDER_DELETE: &str = "git_provider.delete";
pub const ACTION_HOST_SYSCTL_WRITE: &str = "host.sysctl_mutate";
pub const ACTION_SWARM_NODE_AVAILABILITY: &str = "swarm.node.availability";
pub const ACTION_SCRIPT_SCHEDULE_MUTATE: &str = "automation.script_schedule.mutate";
pub const ACTION_BACKUP_ETCD_POLICY_MUTATE: &str = "backup_policy.etcd_mutate";
pub const ACTION_HOST_CAPABILITY_LEASE_GRANT: &str = "host.capability_lease.grant";
pub const ACTION_HOST_K8S_ETCD_RECOVER: &str = "host.k8s_rescue.etcd_recover";
pub const ACTION_HOST_SECURITY_HARDENING: &str = "host.security_hardening.apply";
pub const ACTION_HOST_IP_BANLIST_MUTATE: &str = "host.secops.ip_banlist.mutate";

const MIN_APPROVAL_TTL_SECS: i64 = 60;
const MAX_APPROVAL_TTL_SECS: i64 = 86_400;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalActionStatus {
    Pending,
    Approved,
    Rejected,
    Consumed,
    Expired,
}

impl ApprovalActionStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::Consumed => "consumed",
            Self::Expired => "expired",
        }
    }
}

impl core::str::FromStr for ApprovalActionStatus {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "pending" => Ok(Self::Pending),
            "approved" => Ok(Self::Approved),
            "rejected" => Ok(Self::Rejected),
            "consumed" => Ok(Self::Consumed),
            "expired" => Ok(Self::Expired),
            other => Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("invalid approval status '{other}'"),
            )),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ChangeRequestDto {
    pub id: Uuid,
    pub workspace_id: WorkspaceId,
    pub action_kind: String,
    pub target_id: String,
    pub payload_sha256: String,
    pub requested_by: UserId,
    pub approved_by: Option<UserId>,
    pub status: ApprovalActionStatus,
    pub reason: Option<String>,
    pub created_at: DateTime<Utc>,
    pub decided_at: Option<DateTime<Utc>>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateApprovalRequest {
    pub action_kind: String,
    pub target_id: String,
    #[serde(default)]
    pub payload_sha256: Option<String>,
    #[serde(default)]
    pub payload: Option<Value>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub ttl_secs: Option<i64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RejectApprovalRequest {
    #[serde(default)]
    pub reason: Option<String>,
}

/// Computes canonical SHA-256 digest of a JSON value (`serde_json` deterministic object key order).
pub fn canonical_payload_sha256(value: &Value) -> [u8; 32] {
    let encoded = serde_json::to_vec(value).unwrap_or_else(|_| b"null".to_vec());
    Sha256::digest(&encoded).into()
}

pub(crate) fn decode_or_compute_payload_sha256(
    req: &CreateApprovalRequest,
) -> Result<[u8; 32], AppError> {
    match (req.payload_sha256.as_deref(), req.payload.as_ref()) {
        (Some(raw_hex), Some(val)) => {
            let decoded = decode_sha256_hex(raw_hex)?;
            let computed = canonical_payload_sha256(val);
            if !bool::from(decoded.ct_eq(&computed)) {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "payload_sha256 does not match provided payload",
                ));
            }
            Ok(decoded)
        }
        (Some(raw_hex), None) => decode_sha256_hex(raw_hex),
        (None, Some(val)) => Ok(canonical_payload_sha256(val)),
        (None, None) => Err(AppError::new(
            ErrorCode::InvalidInput,
            "either payload_sha256 or payload is required",
        )),
    }
}

pub(crate) fn decode_sha256_hex(raw: &str) -> Result<[u8; 32], AppError> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "payload_sha256 must be 64 hexadecimal characters",
        ));
    }
    let mut out = [0_u8; 32];
    hex::decode_to_slice(trimmed, &mut out).map_err(|_| {
        AppError::new(
            ErrorCode::InvalidInput,
            "payload_sha256 must contain valid hexadecimal characters",
        )
    })?;
    Ok(out)
}

pub(crate) fn validate_action_kind(raw: &str) -> Result<String, AppError> {
    let action = raw.trim().to_ascii_lowercase();
    if action.is_empty()
        || action.len() > 64
        || !action.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "invalid approval action_kind",
        ));
    }
    Ok(action)
}

pub(crate) fn validate_target_id(raw: &str) -> Result<String, AppError> {
    let target = raw.trim();
    if target.is_empty() || target.len() > 256 || target.chars().any(char::is_control) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "approval target_id must be 1..=256 printable characters",
        ));
    }
    Ok(target.to_owned())
}

/// Merges optional WebSocket `?approval_request_id=<uuid>` query fallback with `X-Approval-Request-Id`.
/// Rejects conflicting header and query values with `400 INVALID_INPUT`.
pub fn merge_ws_approval_header(
    headers: &HeaderMap,
    query_approval_id: Option<Uuid>,
) -> Result<HeaderMap, AppError> {
    let header_raw = match headers.get(&X_APPROVAL_REQUEST_ID_HEADER) {
        Some(v) => {
            let s = v
                .to_str()
                .map_err(|_| {
                    AppError::new(
                        ErrorCode::InvalidInput,
                        "X-Approval-Request-Id must be a valid ASCII UUID",
                    )
                })?
                .trim();
            if s.is_empty() { None } else { Some(s) }
        }
        None => None,
    };

    match (header_raw, query_approval_id) {
        (Some(raw), Some(query_id)) => {
            let header_id = Uuid::parse_str(raw).map_err(|_| {
                AppError::new(
                    ErrorCode::InvalidInput,
                    "X-Approval-Request-Id must be a valid UUID",
                )
            })?;
            if header_id != query_id {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "X-Approval-Request-Id header and approval_request_id query parameter disagree",
                ));
            }
            Ok(headers.clone())
        }
        (Some(raw), None) => {
            let _ = Uuid::parse_str(raw).map_err(|_| {
                AppError::new(
                    ErrorCode::InvalidInput,
                    "X-Approval-Request-Id must be a valid UUID",
                )
            })?;
            Ok(headers.clone())
        }
        (None, Some(query_id)) => {
            let mut merged = headers.clone();
            let val = HeaderValue::from_str(&query_id.to_string()).map_err(|_| {
                AppError::new(
                    ErrorCode::InternalError,
                    "failed to encode approval_request_id header",
                )
            })?;
            merged.insert(X_APPROVAL_REQUEST_ID_HEADER, val);
            Ok(merged)
        }
        (None, None) => Ok(headers.clone()),
    }
}

pub(crate) fn validate_action_and_target_with_default(
    action_kind: &str,
    target_id: &str,
    reason: Option<&str>,
    ttl_secs: Option<i64>,
    default_ttl_secs: i64,
) -> Result<(String, String, Option<String>, i64), AppError> {
    let action = validate_action_kind(action_kind)?;
    let target = validate_target_id(target_id)?;
    let clean_reason = match reason.map(str::trim).filter(|s| !s.is_empty()) {
        Some(r) if r.len() > 500 || r.chars().any(char::is_control) => {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "approval reason must be <= 500 printable characters",
            ));
        }
        Some(r) => Some(r.to_owned()),
        None => None,
    };
    let ttl = ttl_secs.unwrap_or(default_ttl_secs);
    if !(MIN_APPROVAL_TTL_SECS..=MAX_APPROVAL_TTL_SECS).contains(&ttl) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "ttl_secs must be between 60 and 86400",
        ));
    }
    Ok((action, target, clean_reason, ttl))
}

pub(crate) fn map_change_request_row(
    row: &sqlx::postgres::PgRow,
) -> Result<ChangeRequestDto, AppError> {
    let hash_bytes: Vec<u8> = row.try_get("payload_sha256")?;
    let status: ApprovalActionStatus = row.try_get::<String, _>("status")?.parse()?;
    Ok(ChangeRequestDto {
        id: row.try_get("id")?,
        workspace_id: WorkspaceId::from_uuid(row.try_get("workspace_id")?),
        action_kind: row.try_get("action_kind")?,
        target_id: row.try_get("target_id")?,
        payload_sha256: hex::encode(hash_bytes),
        requested_by: UserId::from_uuid(row.try_get("requested_by")?),
        approved_by: row
            .try_get::<Option<Uuid>, _>("approved_by")?
            .map(UserId::from_uuid),
        status,
        reason: row.try_get("reason")?,
        created_at: row.try_get("created_at")?,
        decided_at: row.try_get("decided_at")?,
        expires_at: row.try_get("expires_at")?,
    })
}

pub(crate) fn compute_expiry(ttl_secs: i64) -> DateTime<Utc> {
    Utc::now() + ChronoDuration::seconds(ttl_secs)
}

pub(crate) fn map_domain_err(err: DomainError) -> AppError {
    AppError::from(err)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn merge_ws_approval_header_injects_query_fallback_and_rejects_mismatch() {
        let id_a = Uuid::new_v4();
        let id_b = Uuid::new_v4();

        let empty = HeaderMap::new();
        let merged = merge_ws_approval_header(&empty, Some(id_a)).unwrap();
        assert_eq!(
            merged
                .get(&X_APPROVAL_REQUEST_ID_HEADER)
                .and_then(|v| v.to_str().ok()),
            Some(id_a.to_string().as_str())
        );

        // Matching header + query succeeds.
        let matched = merge_ws_approval_header(&merged, Some(id_a)).unwrap();
        assert_eq!(
            matched
                .get(&X_APPROVAL_REQUEST_ID_HEADER)
                .and_then(|v| v.to_str().ok()),
            Some(id_a.to_string().as_str())
        );

        // Conflicting header + query fails with 400 INVALID_INPUT.
        let err = merge_ws_approval_header(&merged, Some(id_b)).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidInput);
    }

    #[test]
    fn validate_action_kind_and_target_id_bounds() {
        assert_eq!(validate_action_kind("Host.PTY").unwrap(), "host.pty");
        for sysops_action in [
            ACTION_HOST_PROCESS_SIGNAL,
            ACTION_HOST_FIREWALL_MUTATE,
            ACTION_HOST_PACKAGES_MUTATE,
            ACTION_HOST_CRON_MUTATE,
            ACTION_HOST_NGINX_MUTATE,
            ACTION_DOCKER_CONTAINER_BIND_MOUNT,
            ACTION_DOCKER_STACK_BIND_MOUNT,
            ACTION_DOCKER_STACK_REMOVE_VOLUMES,
            ACTION_K8S_SECRET_MUTATE,
            ACTION_HELM_REPO_MUTATE,
            ACTION_HELM_REPO_DELETE,
            ACTION_HELM_INSTALL,
            ACTION_HELM_UPGRADE,
            ACTION_DEPLOY_APP_MUTATE,
            ACTION_DEPLOY_APP_DELETE,
            ACTION_DEPLOY_APP_TRIGGER,
            ACTION_DEPLOY_APP_ROLLBACK,
            ACTION_DB_CONN_MUTATE,
            ACTION_DB_CONN_DELETE,
            ACTION_DB_CONN_DUMP,
            ACTION_IAM_ROLE_MUTATE,
            ACTION_IAM_ROLE_DELETE,
            ACTION_IAM_MEMBER_POLICY_UPDATE,
            ACTION_GIT_PROVIDER_MUTATE,
            ACTION_GIT_PROVIDER_DELETE,
            ACTION_HOST_CAPABILITY_LEASE_GRANT,
            ACTION_HOST_K8S_ETCD_RECOVER,
            ACTION_HOST_SECURITY_HARDENING,
            ACTION_HOST_IP_BANLIST_MUTATE,
        ] {
            assert_eq!(validate_action_kind(sysops_action).unwrap(), sysops_action);
        }
        assert_eq!(
            validate_action_kind("bad action!").unwrap_err().code(),
            ErrorCode::InvalidInput
        );
        assert_eq!(
            validate_target_id("node\n01").unwrap_err().code(),
            ErrorCode::InvalidInput
        );
    }
}
