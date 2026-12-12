//! Granular IAM domain primitives, 36-capability matrix, resource-scoped grants, and REST DTOs.

#![forbid(unsafe_code)]

use core::fmt;
use core::str::FromStr;
use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::DomainError;
use crate::ids::{UserId, WorkspaceId};

pub const MAX_IAM_ROLES_PER_WORKSPACE: usize = 64;
pub const MAX_IAM_ROLES_PER_MEMBER: usize = 16;
pub const MAX_IAM_GRANTS_PER_MEMBER: usize = 256;
pub const MAX_IAM_RESOURCE_ID_LEN: usize = 256;
pub const MAX_IAM_ROLE_CAPABILITIES: usize = 64;
pub const MAX_IAM_ROLE_SLUG_LEN: usize = 64;
pub const MAX_IAM_ROLE_NAME_LEN: usize = 128;
pub const MAX_IAM_ROLE_DESC_LEN: usize = 512;

/// Ordered workspace base RBAC roles (`Viewer < Operator < Admin`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WorkspaceRole {
    Viewer = 1,
    Operator = 2,
    Admin = 3,
}

impl WorkspaceRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Operator => "operator",
            Self::Admin => "admin",
        }
    }

    pub const fn satisfies(self, min_role: Self) -> bool {
        (self as u8) >= (min_role as u8)
    }

    pub fn from_db_str(raw: &str) -> Result<Self, DomainError> {
        raw.parse()
    }
}

impl fmt::Display for WorkspaceRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for WorkspaceRole {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "admin" => Ok(Self::Admin),
            "operator" => Ok(Self::Operator),
            "viewer" => Ok(Self::Viewer),
            other => Err(DomainError::InvalidInput(format!(
                "invalid workspace role '{other}'"
            ))),
        }
    }
}

/// Closed 36-variant capability taxonomy governing every control-plane domain route family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Capability {
    #[serde(rename = "hosts:read")]
    HostsRead,
    #[serde(rename = "hosts:write")]
    HostsWrite,
    #[serde(rename = "host_shell:pty")]
    HostShellPty,
    #[serde(rename = "host_files:read")]
    HostFilesRead,
    #[serde(rename = "host_files:write")]
    HostFilesWrite,
    #[serde(rename = "nginx:read")]
    NginxRead,
    #[serde(rename = "nginx:write")]
    NginxWrite,
    #[serde(rename = "sysops:read")]
    SysopsRead,
    #[serde(rename = "sysops:write")]
    SysopsWrite,
    #[serde(rename = "scripts:run")]
    ScriptsRun,
    #[serde(rename = "docker:read")]
    DockerRead,
    #[serde(rename = "docker:write")]
    DockerWrite,
    #[serde(rename = "docker:exec")]
    DockerExec,
    #[serde(rename = "k8s:read")]
    K8sRead,
    #[serde(rename = "k8s:write")]
    K8sWrite,
    #[serde(rename = "k8s:exec")]
    K8sExec,
    #[serde(rename = "k8s:secrets_manage")]
    K8sSecretsManage,
    #[serde(rename = "deploy:read")]
    DeployRead,
    #[serde(rename = "deploy:write")]
    DeployWrite,
    #[serde(rename = "deploy:trigger")]
    DeployTrigger,
    #[serde(rename = "github:manage")]
    GithubManage,
    #[serde(rename = "logs:read")]
    LogsRead,
    #[serde(rename = "postgres:read")]
    PostgresRead,
    #[serde(rename = "postgres:write")]
    PostgresWrite,
    #[serde(rename = "redis:read")]
    RedisRead,
    #[serde(rename = "redis:write")]
    RedisWrite,
    #[serde(rename = "db_connections:manage")]
    DbConnectionsManage,
    #[serde(rename = "alerts:read")]
    AlertsRead,
    #[serde(rename = "alerts:write")]
    AlertsWrite,
    #[serde(rename = "backups:read")]
    BackupsRead,
    #[serde(rename = "backups:write")]
    BackupsWrite,
    #[serde(rename = "automation:read")]
    AutomationRead,
    #[serde(rename = "automation:write")]
    AutomationWrite,
    #[serde(rename = "audit:read")]
    AuditRead,
    #[serde(rename = "settings:manage")]
    SettingsManage,
    #[serde(rename = "iam:manage")]
    IamManage,
}

impl Capability {
    pub const ALL: [Self; 36] = [
        Self::HostsRead,
        Self::HostsWrite,
        Self::HostShellPty,
        Self::HostFilesRead,
        Self::HostFilesWrite,
        Self::NginxRead,
        Self::NginxWrite,
        Self::SysopsRead,
        Self::SysopsWrite,
        Self::ScriptsRun,
        Self::DockerRead,
        Self::DockerWrite,
        Self::DockerExec,
        Self::K8sRead,
        Self::K8sWrite,
        Self::K8sExec,
        Self::K8sSecretsManage,
        Self::DeployRead,
        Self::DeployWrite,
        Self::DeployTrigger,
        Self::GithubManage,
        Self::LogsRead,
        Self::PostgresRead,
        Self::PostgresWrite,
        Self::RedisRead,
        Self::RedisWrite,
        Self::DbConnectionsManage,
        Self::AlertsRead,
        Self::AlertsWrite,
        Self::BackupsRead,
        Self::BackupsWrite,
        Self::AutomationRead,
        Self::AutomationWrite,
        Self::AuditRead,
        Self::SettingsManage,
        Self::IamManage,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HostsRead => "hosts:read",
            Self::HostsWrite => "hosts:write",
            Self::HostShellPty => "host_shell:pty",
            Self::HostFilesRead => "host_files:read",
            Self::HostFilesWrite => "host_files:write",
            Self::NginxRead => "nginx:read",
            Self::NginxWrite => "nginx:write",
            Self::SysopsRead => "sysops:read",
            Self::SysopsWrite => "sysops:write",
            Self::ScriptsRun => "scripts:run",
            Self::DockerRead => "docker:read",
            Self::DockerWrite => "docker:write",
            Self::DockerExec => "docker:exec",
            Self::K8sRead => "k8s:read",
            Self::K8sWrite => "k8s:write",
            Self::K8sExec => "k8s:exec",
            Self::K8sSecretsManage => "k8s:secrets_manage",
            Self::DeployRead => "deploy:read",
            Self::DeployWrite => "deploy:write",
            Self::DeployTrigger => "deploy:trigger",
            Self::GithubManage => "github:manage",
            Self::LogsRead => "logs:read",
            Self::PostgresRead => "postgres:read",
            Self::PostgresWrite => "postgres:write",
            Self::RedisRead => "redis:read",
            Self::RedisWrite => "redis:write",
            Self::DbConnectionsManage => "db_connections:manage",
            Self::AlertsRead => "alerts:read",
            Self::AlertsWrite => "alerts:write",
            Self::BackupsRead => "backups:read",
            Self::BackupsWrite => "backups:write",
            Self::AutomationRead => "automation:read",
            Self::AutomationWrite => "automation:write",
            Self::AuditRead => "audit:read",
            Self::SettingsManage => "settings:manage",
            Self::IamManage => "iam:manage",
        }
    }

    /// True for read-only inspection capabilities permitted under a `Viewer`-capped API key.
    pub const fn is_read_only(self) -> bool {
        matches!(
            self,
            Self::HostsRead
                | Self::HostFilesRead
                | Self::NginxRead
                | Self::SysopsRead
                | Self::DockerRead
                | Self::K8sRead
                | Self::DeployRead
                | Self::LogsRead
                | Self::PostgresRead
                | Self::RedisRead
                | Self::AlertsRead
                | Self::BackupsRead
                | Self::AutomationRead
                | Self::AuditRead
        )
    }

    /// True for admin-only governance/privileged mutation capabilities blocked under `Operator`-capped API keys.
    pub const fn is_admin_governance(self) -> bool {
        matches!(
            self,
            Self::IamManage
                | Self::SettingsManage
                | Self::HostShellPty
                | Self::K8sSecretsManage
                | Self::DbConnectionsManage
        )
    }

    /// Legacy base-role capability set when `custom_policy_only == false`.
    pub fn legacy_role_capabilities(role: WorkspaceRole) -> Vec<Self> {
        match role {
            WorkspaceRole::Admin => Self::ALL.to_vec(),
            WorkspaceRole::Operator => vec![
                Self::HostsRead,
                Self::HostsWrite,
                Self::NginxRead,
                Self::SysopsRead,
                Self::SysopsWrite,
                Self::ScriptsRun,
                Self::DockerRead,
                Self::DockerWrite,
                Self::DockerExec,
                Self::K8sRead,
                Self::K8sWrite,
                Self::K8sExec,
                Self::DeployRead,
                Self::DeployWrite,
                Self::DeployTrigger,
                Self::GithubManage,
                Self::LogsRead,
                Self::PostgresRead,
                Self::RedisRead,
                Self::AlertsRead,
                Self::AlertsWrite,
                Self::BackupsRead,
                Self::BackupsWrite,
                Self::AutomationRead,
                Self::AutomationWrite,
            ],
            WorkspaceRole::Viewer => vec![
                Self::HostsRead,
                Self::NginxRead,
                Self::SysopsRead,
                Self::DockerRead,
                Self::K8sRead,
                Self::DeployRead,
                Self::LogsRead,
                Self::PostgresRead,
                Self::RedisRead,
                Self::AlertsRead,
                Self::BackupsRead,
                Self::AutomationRead,
            ],
        }
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Capability {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "hosts:read" => Ok(Self::HostsRead),
            "hosts:write" => Ok(Self::HostsWrite),
            "host_shell:pty" => Ok(Self::HostShellPty),
            "host_files:read" => Ok(Self::HostFilesRead),
            "host_files:write" => Ok(Self::HostFilesWrite),
            "nginx:read" => Ok(Self::NginxRead),
            "nginx:write" => Ok(Self::NginxWrite),
            "sysops:read" => Ok(Self::SysopsRead),
            "sysops:write" => Ok(Self::SysopsWrite),
            "scripts:run" => Ok(Self::ScriptsRun),
            "docker:read" => Ok(Self::DockerRead),
            "docker:write" => Ok(Self::DockerWrite),
            "docker:exec" => Ok(Self::DockerExec),
            "k8s:read" => Ok(Self::K8sRead),
            "k8s:write" => Ok(Self::K8sWrite),
            "k8s:exec" => Ok(Self::K8sExec),
            "k8s:secrets_manage" => Ok(Self::K8sSecretsManage),
            "deploy:read" => Ok(Self::DeployRead),
            "deploy:write" => Ok(Self::DeployWrite),
            "deploy:trigger" => Ok(Self::DeployTrigger),
            "github:manage" => Ok(Self::GithubManage),
            "logs:read" => Ok(Self::LogsRead),
            "postgres:read" => Ok(Self::PostgresRead),
            "postgres:write" => Ok(Self::PostgresWrite),
            "redis:read" => Ok(Self::RedisRead),
            "redis:write" => Ok(Self::RedisWrite),
            "db_connections:manage" => Ok(Self::DbConnectionsManage),
            "alerts:read" => Ok(Self::AlertsRead),
            "alerts:write" => Ok(Self::AlertsWrite),
            "backups:read" => Ok(Self::BackupsRead),
            "backups:write" => Ok(Self::BackupsWrite),
            "automation:read" => Ok(Self::AutomationRead),
            "automation:write" => Ok(Self::AutomationWrite),
            "audit:read" => Ok(Self::AuditRead),
            "settings:manage" => Ok(Self::SettingsManage),
            "iam:manage" => Ok(Self::IamManage),
            other => Err(DomainError::InvalidInput(format!(
                "unknown IAM capability '{other}'"
            ))),
        }
    }
}

/// Closed 8-variant resource scope taxonomy for `iam_resource_grants`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ResourceKind {
    #[serde(rename = "*")]
    Wildcard,
    #[serde(rename = "node")]
    Node,
    #[serde(rename = "cluster")]
    Cluster,
    #[serde(rename = "deploy_app")]
    DeployApp,
    #[serde(rename = "db_connection")]
    DbConnection,
    #[serde(rename = "git_provider")]
    GitProvider,
    #[serde(rename = "nginx_vhost")]
    NginxVhost,
    #[serde(rename = "docker_stack")]
    DockerStack,
}

impl ResourceKind {
    pub const ALL: [Self; 8] = [
        Self::Wildcard,
        Self::Node,
        Self::Cluster,
        Self::DeployApp,
        Self::DbConnection,
        Self::GitProvider,
        Self::NginxVhost,
        Self::DockerStack,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wildcard => "*",
            Self::Node => "node",
            Self::Cluster => "cluster",
            Self::DeployApp => "deploy_app",
            Self::DbConnection => "db_connection",
            Self::GitProvider => "git_provider",
            Self::NginxVhost => "nginx_vhost",
            Self::DockerStack => "docker_stack",
        }
    }
}

impl fmt::Display for ResourceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ResourceKind {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "*" => Ok(Self::Wildcard),
            "node" => Ok(Self::Node),
            "cluster" => Ok(Self::Cluster),
            "deploy_app" => Ok(Self::DeployApp),
            "db_connection" => Ok(Self::DbConnection),
            "git_provider" => Ok(Self::GitProvider),
            "nginx_vhost" => Ok(Self::NginxVhost),
            "docker_stack" => Ok(Self::DockerStack),
            other => Err(DomainError::InvalidInput(format!(
                "unknown IAM resource_kind '{other}'"
            ))),
        }
    }
}

/// Grant evaluation effect (`Deny` always overrides `Allow`).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum GrantEffect {
    #[default]
    Allow,
    Deny,
}

impl GrantEffect {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }
}

impl fmt::Display for GrantEffect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for GrantEffect {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "allow" => Ok(Self::Allow),
            "deny" => Ok(Self::Deny),
            other => Err(DomainError::InvalidInput(format!(
                "unknown IAM grant effect '{other}'"
            ))),
        }
    }
}

/// Compact custom role summary embedded inside member policies and `/auth/me/permissions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IamRoleSummaryDto {
    pub id: Uuid,
    pub slug: String,
    pub name: String,
    pub description: String,
    pub capabilities: Vec<Capability>,
    pub is_builtin: bool,
}

/// Full workspace custom role DTO returned by `/api/v1/iam/roles*`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IamRoleDto {
    pub id: Uuid,
    pub workspace_id: WorkspaceId,
    pub slug: String,
    pub name: String,
    pub description: String,
    pub capabilities: Vec<Capability>,
    pub is_builtin: bool,
    pub member_count: i64,
    pub created_by: Option<UserId>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Persisted resource-scoped Allow/Deny grant DTO.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IamResourceGrantDto {
    pub id: Uuid,
    pub capability: Capability,
    pub resource_kind: ResourceKind,
    pub resource_id: Option<String>,
    pub effect: GrantEffect,
    pub granted_by: Option<UserId>,
    pub created_at: DateTime<Utc>,
}

/// Live effective permissions response for `GET /api/v1/auth/me/permissions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectivePermissionsDto {
    pub workspace_id: WorkspaceId,
    pub user_id: UserId,
    pub base_role: WorkspaceRole,
    pub is_superadmin: bool,
    pub api_key_max_role: Option<WorkspaceRole>,
    pub custom_policy_only: bool,
    pub allowed_namespaces: Option<Vec<String>>,
    pub allowed_cluster_ids: Option<Vec<Uuid>>,
    pub role_capabilities: Vec<Capability>,
    pub assigned_roles: Vec<IamRoleSummaryDto>,
    pub grants: Vec<IamResourceGrantDto>,
    pub effective_capabilities: Vec<Capability>,
}

/// Response for `GET/PUT /api/v1/iam/members/{user_id}/policy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberIamPolicyDto {
    pub workspace_id: WorkspaceId,
    pub user_id: UserId,
    pub base_role: WorkspaceRole,
    pub custom_policy_only: bool,
    pub allowed_namespaces: Option<Vec<String>>,
    pub allowed_cluster_ids: Option<Vec<Uuid>>,
    pub roles: Vec<IamRoleSummaryDto>,
    pub grants: Vec<IamResourceGrantDto>,
}

/// Request payload for `POST /api/v1/iam/roles`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateIamRoleRequest {
    pub slug: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub capabilities: Vec<Capability>,
}

/// Request payload for `PUT /api/v1/iam/roles/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateIamRoleRequest {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub capabilities: Vec<Capability>,
}

/// Response payload for `DELETE /api/v1/iam/roles/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteIamRoleResponse {
    pub deleted: bool,
    pub id: Uuid,
    pub affected_members: usize,
}

/// Single grant input item inside [`UpdateMemberIamPolicyRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IamResourceGrantInput {
    pub capability: Capability,
    pub resource_kind: ResourceKind,
    #[serde(default)]
    pub resource_id: Option<String>,
    #[serde(default)]
    pub effect: GrantEffect,
}

/// Request payload for `PUT /api/v1/iam/members/{user_id}/policy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateMemberIamPolicyRequest {
    pub custom_policy_only: bool,
    #[serde(default)]
    pub role_ids: Vec<Uuid>,
    #[serde(default)]
    pub grants: Vec<IamResourceGrantInput>,
}

/// Validated, normalized grant entry sorted canonically for persistence and 4-Eyes digest binding.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct NormalizedIamGrant {
    pub capability: Capability,
    pub resource_kind: ResourceKind,
    pub resource_id: Option<String>,
    pub effect: GrantEffect,
}

/// Validates role slug strictly matching SQL `^[a-z0-9][a-z0-9_-]{0,62}[a-z0-9]$`.
pub fn validate_iam_role_slug(raw: &str) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() < 2 || bytes.len() > MAX_IAM_ROLE_SLUG_LEN {
        return Err(DomainError::InvalidInput(format!(
            "IAM role slug must be 2..={MAX_IAM_ROLE_SLUG_LEN} ASCII lowercase characters"
        )));
    }
    let is_alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    let is_mid = |b: u8| is_alnum(b) || b == b'_' || b == b'-';
    if !is_alnum(bytes[0]) || !is_alnum(bytes[bytes.len() - 1]) || !bytes.iter().all(|&b| is_mid(b))
    {
        return Err(DomainError::InvalidInput(
            "IAM role slug must match ^[a-z0-9][a-z0-9_-]{0,62}[a-z0-9]$".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Validates role display name (`1..=128` trimmed printable chars, no control characters).
pub fn validate_iam_role_name(raw: &str) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    let len = trimmed.chars().count();
    if len == 0 || len > MAX_IAM_ROLE_NAME_LEN || trimmed.chars().any(char::is_control) {
        return Err(DomainError::InvalidInput(format!(
            "IAM role name must be 1..={MAX_IAM_ROLE_NAME_LEN} printable characters"
        )));
    }
    Ok(trimmed.to_owned())
}

/// Validates role description (`<= 512` printable chars, no control characters).
pub fn validate_iam_role_description(raw: &str) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    if trimmed.chars().count() > MAX_IAM_ROLE_DESC_LEN || trimmed.chars().any(char::is_control) {
        return Err(DomainError::InvalidInput(format!(
            "IAM role description must be <= {MAX_IAM_ROLE_DESC_LEN} printable characters"
        )));
    }
    Ok(trimmed.to_owned())
}

/// Deduplicates, sorts lexicographically by wire string, and bounds a capability list (`<= 64`).
pub fn validate_iam_capabilities(caps: &[Capability]) -> Result<Vec<Capability>, DomainError> {
    if caps.len() > MAX_IAM_ROLE_CAPABILITIES {
        return Err(DomainError::InvalidInput(format!(
            "IAM role capabilities exceed maximum {MAX_IAM_ROLE_CAPABILITIES}"
        )));
    }
    let unique: BTreeSet<Capability> = caps.iter().copied().collect();
    if unique.len() > MAX_IAM_ROLE_CAPABILITIES {
        return Err(DomainError::InvalidInput(format!(
            "IAM role capabilities exceed maximum {MAX_IAM_ROLE_CAPABILITIES}"
        )));
    }
    let mut out: Vec<Capability> = unique.into_iter().collect();
    out.sort_by_key(|c| c.as_str());
    Ok(out)
}

/// Validates and normalizes a single resource grant input matching DB CHECK constraints.
pub fn validate_iam_grant_input(
    input: &IamResourceGrantInput,
) -> Result<NormalizedIamGrant, DomainError> {
    let resource_id = match input
        .resource_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            if input.resource_kind == ResourceKind::Wildcard {
                return Err(DomainError::InvalidInput(
                    "wildcard resource_kind '*' forbids a non-empty resource_id".to_owned(),
                ));
            }
            if raw.chars().count() > MAX_IAM_RESOURCE_ID_LEN || raw.chars().any(char::is_control) {
                return Err(DomainError::InvalidInput(format!(
                    "IAM grant resource_id must be 1..={MAX_IAM_RESOURCE_ID_LEN} printable characters"
                )));
            }
            Some(raw.to_owned())
        }
        None => None,
    };
    Ok(NormalizedIamGrant {
        capability: input.capability,
        resource_kind: input.resource_kind,
        resource_id,
        effect: input.effect,
    })
}

/// Validates, deduplicates, sorts, and enforces bounds & tuple uniqueness on member IAM policy input.
///
/// Rejects duplicate `(capability, resource_kind, resource_id)` tuples (even across `allow`/`deny`) with `InvalidInput`.
pub fn validate_member_policy_inputs(
    role_ids: &[Uuid],
    grants: &[IamResourceGrantInput],
) -> Result<(Vec<Uuid>, Vec<NormalizedIamGrant>), DomainError> {
    if role_ids.len() > MAX_IAM_ROLES_PER_MEMBER {
        return Err(DomainError::InvalidInput(format!(
            "member cannot be assigned more than {MAX_IAM_ROLES_PER_MEMBER} IAM roles"
        )));
    }
    let unique_roles: BTreeSet<Uuid> = role_ids.iter().copied().collect();
    if unique_roles.len() > MAX_IAM_ROLES_PER_MEMBER {
        return Err(DomainError::InvalidInput(format!(
            "member cannot be assigned more than {MAX_IAM_ROLES_PER_MEMBER} IAM roles"
        )));
    }

    if grants.len() > MAX_IAM_GRANTS_PER_MEMBER {
        return Err(DomainError::InvalidInput(format!(
            "member cannot have more than {MAX_IAM_GRANTS_PER_MEMBER} resource grants"
        )));
    }

    let mut seen_tuples: BTreeSet<(Capability, ResourceKind, Option<String>)> = BTreeSet::new();
    let mut normalized = Vec::with_capacity(grants.len());
    for g in grants {
        let norm = validate_iam_grant_input(g)?;
        let key = (
            norm.capability,
            norm.resource_kind,
            norm.resource_id.clone(),
        );
        if !seen_tuples.insert(key) {
            return Err(DomainError::InvalidInput(format!(
                "duplicate IAM grant tuple ({}, {}, {:?})",
                norm.capability, norm.resource_kind, norm.resource_id
            )));
        }
        normalized.push(norm);
    }
    normalized.sort_by(|a, b| {
        (
            a.capability.as_str(),
            a.resource_kind.as_str(),
            a.resource_id.as_deref().unwrap_or(""),
            a.effect.as_str(),
        )
            .cmp(&(
                b.capability.as_str(),
                b.resource_kind.as_str(),
                b.resource_id.as_deref().unwrap_or(""),
                b.effect.as_str(),
            ))
    });
    Ok((unique_roles.into_iter().collect(), normalized))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn capability_36_variants_exact_wire_strings_and_monotonic_api_caps() {
        let expected = [
            "hosts:read",
            "hosts:write",
            "host_shell:pty",
            "host_files:read",
            "host_files:write",
            "nginx:read",
            "nginx:write",
            "sysops:read",
            "sysops:write",
            "scripts:run",
            "docker:read",
            "docker:write",
            "docker:exec",
            "k8s:read",
            "k8s:write",
            "k8s:exec",
            "k8s:secrets_manage",
            "deploy:read",
            "deploy:write",
            "deploy:trigger",
            "github:manage",
            "logs:read",
            "postgres:read",
            "postgres:write",
            "redis:read",
            "redis:write",
            "db_connections:manage",
            "alerts:read",
            "alerts:write",
            "backups:read",
            "backups:write",
            "automation:read",
            "automation:write",
            "audit:read",
            "settings:manage",
            "iam:manage",
        ];
        assert_eq!(Capability::ALL.len(), 36);
        let actual: Vec<&str> = Capability::ALL.iter().map(|c| c.as_str()).collect();
        assert_eq!(actual, expected);

        for cap in Capability::ALL {
            let wire = serde_json::to_string(&cap).unwrap();
            assert_eq!(wire, format!("\"{}\"", cap.as_str()));
            let parsed: Capability = serde_json::from_str(&wire).unwrap();
            assert_eq!(parsed, cap);
            assert_eq!(cap.as_str().parse::<Capability>().unwrap(), cap);
            // Monotonicity: Viewer-allowed capabilities must NEVER be denied by Operator cap.
            assert!(
                !(cap.is_read_only() && cap.is_admin_governance()),
                "capability {cap} cannot be both read_only and admin_governance"
            );
        }
        assert!("bogus:cap".parse::<Capability>().is_err());
    }

    #[test]
    fn resource_kind_8_variants_and_grant_effect_2_variants_wire_contract() {
        let expected_kinds = [
            "*",
            "node",
            "cluster",
            "deploy_app",
            "db_connection",
            "git_provider",
            "nginx_vhost",
            "docker_stack",
        ];
        assert_eq!(ResourceKind::ALL.len(), 8);
        let actual: Vec<&str> = ResourceKind::ALL.iter().map(|k| k.as_str()).collect();
        assert_eq!(actual, expected_kinds);

        for rk in ResourceKind::ALL {
            let wire = serde_json::to_string(&rk).unwrap();
            assert_eq!(wire, format!("\"{}\"", rk.as_str()));
            assert_eq!(serde_json::from_str::<ResourceKind>(&wire).unwrap(), rk);
            assert_eq!(rk.as_str().parse::<ResourceKind>().unwrap(), rk);
        }

        assert_eq!(GrantEffect::default(), GrantEffect::Allow);
        assert_eq!(
            serde_json::to_string(&GrantEffect::Allow).unwrap(),
            "\"allow\""
        );
        assert_eq!(
            serde_json::to_string(&GrantEffect::Deny).unwrap(),
            "\"deny\""
        );
        assert_eq!(
            serde_json::from_str::<GrantEffect>("\"deny\"").unwrap(),
            GrantEffect::Deny
        );
    }

    #[test]
    fn validators_enforce_slug_bounds_wildcard_and_duplicate_grant_rejection() {
        assert_eq!(
            validate_iam_role_slug("nginx-deploy_01").unwrap(),
            "nginx-deploy_01"
        );
        assert_eq!(validate_iam_role_slug("ab").unwrap(), "ab");
        assert!(validate_iam_role_slug("a").is_err());
        assert!(validate_iam_role_slug("-bad").is_err());
        assert!(validate_iam_role_slug("bad-").is_err());
        assert!(validate_iam_role_slug("Upper").is_err());
        assert!(validate_iam_role_slug(&"a".repeat(65)).is_err());

        // Wildcard forbids resource_id
        assert!(
            validate_iam_grant_input(&IamResourceGrantInput {
                capability: Capability::RedisRead,
                resource_kind: ResourceKind::Wildcard,
                resource_id: Some("123".to_owned()),
                effect: GrantEffect::Allow,
            })
            .is_err()
        );

        // Default effect on deserialize is Allow; unknown fields rejected
        let parsed: IamResourceGrantInput = serde_json::from_str(
            r#"{"capability":"redis:read","resource_kind":"db_connection","resource_id":"abc"}"#,
        )
        .unwrap();
        assert_eq!(parsed.effect, GrantEffect::Allow);
        assert!(
            serde_json::from_str::<CreateIamRoleRequest>(
                r#"{"slug":"ab","name":"AB","capabilities":[],"extra":1}"#
            )
            .is_err()
        );

        // Duplicate (capability, resource_kind, resource_id) rejected even with opposite effect
        let dup = validate_member_policy_inputs(
            &[],
            &[
                IamResourceGrantInput {
                    capability: Capability::RedisRead,
                    resource_kind: ResourceKind::DbConnection,
                    resource_id: Some("tiki".to_owned()),
                    effect: GrantEffect::Allow,
                },
                IamResourceGrantInput {
                    capability: Capability::RedisRead,
                    resource_kind: ResourceKind::DbConnection,
                    resource_id: Some("tiki".to_owned()),
                    effect: GrantEffect::Deny,
                },
            ],
        );
        assert!(dup.is_err());
    }
}
