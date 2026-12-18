import { apiClient, type ApiEnvelope, type RequestOptions } from '@/api/client';
import { WORKSPACE_ROLE_KIND } from '@/api/governance';
import type { WorkspaceRole } from '@/stores/authStore';

const enc = encodeURIComponent;

export const CAPABILITY = {
  HOSTS_READ: 'hosts:read',
  HOSTS_WRITE: 'hosts:write',
  HOST_SHELL_PTY: 'host_shell:pty',
  HOST_FILES_READ: 'host_files:read',
  HOST_FILES_WRITE: 'host_files:write',
  NGINX_READ: 'nginx:read',
  NGINX_WRITE: 'nginx:write',
  SYSOPS_READ: 'sysops:read',
  SYSOPS_WRITE: 'sysops:write',
  SCRIPTS_RUN: 'scripts:run',
  DOCKER_READ: 'docker:read',
  DOCKER_WRITE: 'docker:write',
  DOCKER_EXEC: 'docker:exec',
  K8S_READ: 'k8s:read',
  K8S_WRITE: 'k8s:write',
  K8S_EXEC: 'k8s:exec',
  K8S_SECRETS_MANAGE: 'k8s:secrets_manage',
  DEPLOY_READ: 'deploy:read',
  DEPLOY_WRITE: 'deploy:write',
  DEPLOY_TRIGGER: 'deploy:trigger',
  GITHUB_MANAGE: 'github:manage',
  LOGS_READ: 'logs:read',
  POSTGRES_READ: 'postgres:read',
  POSTGRES_WRITE: 'postgres:write',
  REDIS_READ: 'redis:read',
  REDIS_WRITE: 'redis:write',
  DB_CONNECTIONS_MANAGE: 'db_connections:manage',
  ALERTS_READ: 'alerts:read',
  ALERTS_WRITE: 'alerts:write',
  BACKUPS_READ: 'backups:read',
  BACKUPS_WRITE: 'backups:write',
  AUTOMATION_READ: 'automation:read',
  AUTOMATION_WRITE: 'automation:write',
  AUDIT_READ: 'audit:read',
  SETTINGS_MANAGE: 'settings:manage',
  IAM_MANAGE: 'iam:manage',
} as const;

export type Capability = (typeof CAPABILITY)[keyof typeof CAPABILITY];

export const ALL_CAPABILITIES: readonly Capability[] = Object.values(CAPABILITY);

export const PRIVILEGED_CAPABILITIES: readonly Capability[] = [
  CAPABILITY.HOST_SHELL_PTY,
  CAPABILITY.SCRIPTS_RUN,
  CAPABILITY.K8S_SECRETS_MANAGE,
] as const;

const PRIVILEGED_CAPABILITY_SET = new Set<Capability>(PRIVILEGED_CAPABILITIES);

export function isPrivilegedCapability(cap: Capability): boolean {
  return PRIVILEGED_CAPABILITY_SET.has(cap);
}

export const RESOURCE_KIND = {
  WILDCARD: '*',
  NODE: 'node',
  CLUSTER: 'cluster',
  DEPLOY_APP: 'deploy_app',
  DB_CONNECTION: 'db_connection',
  GIT_PROVIDER: 'git_provider',
  NGINX_VHOST: 'nginx_vhost',
  DOCKER_STACK: 'docker_stack',
} as const;

export type ResourceKind = (typeof RESOURCE_KIND)[keyof typeof RESOURCE_KIND];

export const RESOURCE_KIND_OPTIONS: readonly { value: ResourceKind; label: string }[] = [
  { value: RESOURCE_KIND.WILDCARD, label: 'All Resources (*)' },
  { value: RESOURCE_KIND.NODE, label: 'Node / Host' },
  { value: RESOURCE_KIND.CLUSTER, label: 'K8s / Swarm Cluster' },
  { value: RESOURCE_KIND.DEPLOY_APP, label: 'Deploy App' },
  { value: RESOURCE_KIND.DB_CONNECTION, label: 'DB Connection' },
  { value: RESOURCE_KIND.GIT_PROVIDER, label: 'Git Provider' },
  { value: RESOURCE_KIND.NGINX_VHOST, label: 'Nginx Vhost' },
  { value: RESOURCE_KIND.DOCKER_STACK, label: 'Docker Stack' },
] as const;

export const GRANT_EFFECT = {
  ALLOW: 'allow',
  DENY: 'deny',
} as const;

export type GrantEffect = (typeof GRANT_EFFECT)[keyof typeof GRANT_EFFECT];

export const ACTION_IAM_ROLE_MUTATE = 'iam.role.mutate' as const;
export const ACTION_IAM_ROLE_DELETE = 'iam.role.delete' as const;
export const ACTION_IAM_MEMBER_POLICY_UPDATE = 'iam.member_policy.update' as const;

export interface CapabilityMeta {
  value: Capability;
  label: string;
  description: string;
  privileged?: boolean;
}

export interface CapabilityGroupMeta {
  id: string;
  label: string;
  items: readonly CapabilityMeta[];
}

export const CAPABILITY_GROUPS: readonly CapabilityGroupMeta[] = [
  {
    id: 'hosts-shell',
    label: 'Hosts & Shell',
    items: [
      { value: CAPABILITY.HOSTS_READ, label: 'Read Hosts', description: 'Inspect bare-metal nodes, metrics, and health' },
      { value: CAPABILITY.HOSTS_WRITE, label: 'Manage Hosts', description: 'Drain, enroll, rotate tokens, and update hosts' },
      { value: CAPABILITY.HOST_SHELL_PTY, label: 'Host PTY Shell', description: 'Open interactive root/user host terminal sessions', privileged: true },
      { value: CAPABILITY.HOST_FILES_READ, label: 'Read Host Files', description: 'Browse jailed host directories and download files' },
      { value: CAPABILITY.HOST_FILES_WRITE, label: 'Write Host Files', description: 'Edit, upload, archive, or delete jailed host files' },
    ],
  },
  {
    id: 'nginx-sysops',
    label: 'Nginx & SysOps',
    items: [
      { value: CAPABILITY.NGINX_READ, label: 'Read Nginx', description: 'Inspect Nginx vhosts, TLS status, and revisions' },
      { value: CAPABILITY.NGINX_WRITE, label: 'Manage Nginx', description: 'Create/edit Nginx vhosts, Certbot TLS, and rollbacks' },
      { value: CAPABILITY.SYSOPS_READ, label: 'Read SysOps', description: 'Inspect systemd units, firewall, packages, and cron' },
      { value: CAPABILITY.SYSOPS_WRITE, label: 'Manage SysOps', description: 'Control systemd units, firewall rules, and OS packages' },
      { value: CAPABILITY.SCRIPTS_RUN, label: 'Run Multi-Host Scripts', description: 'Execute ad-hoc or templated shell scripts across nodes', privileged: true },
    ],
  },
  {
    id: 'docker-compose',
    label: 'Docker & Compose',
    items: [
      { value: CAPABILITY.DOCKER_READ, label: 'Read Docker', description: 'Inspect containers, images, volumes, networks, and stacks' },
      { value: CAPABILITY.DOCKER_WRITE, label: 'Manage Docker', description: 'Create, recreate, restart, prune, and deploy stacks' },
      { value: CAPABILITY.DOCKER_EXEC, label: 'Docker Exec', description: 'Attach interactive exec shells inside running containers' },
    ],
  },
  {
    id: 'kubernetes',
    label: 'Kubernetes',
    items: [
      { value: CAPABILITY.K8S_READ, label: 'Read Kubernetes', description: 'Inspect clusters, pods, deployments, events, and Helm releases' },
      { value: CAPABILITY.K8S_WRITE, label: 'Manage Kubernetes', description: 'Scale, restart, rollback, apply YAML, and manage Helm charts' },
      { value: CAPABILITY.K8S_EXEC, label: 'Kubernetes Exec', description: 'Open interactive pod exec sessions' },
      { value: CAPABILITY.K8S_SECRETS_MANAGE, label: 'Manage K8s Secrets', description: 'Reveal, edit, and rotate Kubernetes Secret payloads', privileged: true },
    ],
  },
  {
    id: 'deploy-github',
    label: 'Deploy & GitHub',
    items: [
      { value: CAPABILITY.DEPLOY_READ, label: 'Read Deploy Apps', description: 'Inspect Git-to-Deploy apps, releases, and build logs' },
      { value: CAPABILITY.DEPLOY_WRITE, label: 'Manage Deploy Apps', description: 'Create, configure, edit env vars, and delete deploy apps' },
      { value: CAPABILITY.DEPLOY_TRIGGER, label: 'Trigger Deployments', description: 'Start Blue-Green builds, cutovers, and rollbacks' },
      { value: CAPABILITY.GITHUB_MANAGE, label: 'Manage Git Providers', description: 'Configure GitHub/GitOps webhook providers and secrets' },
    ],
  },
  {
    id: 'databases',
    label: 'Databases (PG & Redis)',
    items: [
      { value: CAPABILITY.POSTGRES_READ, label: 'Read PostgreSQL', description: 'Run read-only SQL queries and inspect PG schemas/activity' },
      { value: CAPABILITY.POSTGRES_WRITE, label: 'Write PostgreSQL', description: 'Signal PG sessions, restore dumps, and run PG HA failover' },
      { value: CAPABILITY.REDIS_READ, label: 'Read Redis', description: 'Browse Redis keys, TTLs, INFO metrics, and read commands' },
      { value: CAPABILITY.REDIS_WRITE, label: 'Write Redis', description: 'Mutate, expire, or delete Redis keys' },
      { value: CAPABILITY.DB_CONNECTIONS_MANAGE, label: 'Manage DB Connections', description: 'Create, update, and delete saved database targets' },
    ],
  },
  {
    id: 'logs-alerts',
    label: 'Logs & Alerts',
    items: [
      { value: CAPABILITY.LOGS_READ, label: 'Read Logs & Traces', description: 'Stream live logs, query history, S3 archives, and OTel traces' },
      { value: CAPABILITY.ALERTS_READ, label: 'Read Alerts & SLOs', description: 'Inspect incidents, RCA, alert rules, uptime, and cert radar' },
      { value: CAPABILITY.ALERTS_WRITE, label: 'Manage Alerts & SLOs', description: 'Acknowledge/resolve incidents and mutate alert/uptime rules' },
    ],
  },
  {
    id: 'backups-automation',
    label: 'Backups & Automation',
    items: [
      { value: CAPABILITY.BACKUPS_READ, label: 'Read Backups', description: 'Inspect backup policies, encrypted runs, and S3 storage' },
      { value: CAPABILITY.BACKUPS_WRITE, label: 'Manage Backups', description: 'Create policies, trigger backup jobs, and restore snapshots' },
      { value: CAPABILITY.AUTOMATION_READ, label: 'Read Automation', description: 'Inspect playbooks, script templates, and execution history' },
      { value: CAPABILITY.AUTOMATION_WRITE, label: 'Manage Automation', description: 'Create/edit/trigger playbooks and automation templates' },
    ],
  },
  {
    id: 'admin-iam',
    label: 'Admin & IAM',
    items: [
      { value: CAPABILITY.AUDIT_READ, label: 'Read Audit Ledger', description: 'Inspect hash-chained audit logs and export CSV/JSONL' },
      { value: CAPABILITY.SETTINGS_MANAGE, label: 'Manage Settings', description: 'Configure workspace security, governance, and channels' },
      { value: CAPABILITY.IAM_MANAGE, label: 'Manage IAM & Members', description: 'Manage custom IAM roles, member policies, and API keys' },
    ],
  },
] as const;

export const ROUTE_CAPABILITY_MAP: Record<string, readonly Capability[]> = {
  '/': [CAPABILITY.HOSTS_READ, CAPABILITY.DOCKER_READ, CAPABILITY.K8S_READ, CAPABILITY.ALERTS_READ],
  '/hosts': [
    CAPABILITY.HOSTS_READ,
    CAPABILITY.NGINX_READ,
    CAPABILITY.SYSOPS_READ,
    CAPABILITY.HOST_FILES_READ,
  ],
  '/workloads': [CAPABILITY.DOCKER_READ, CAPABILITY.K8S_READ],
  '/networking': [CAPABILITY.NGINX_READ, CAPABILITY.HOSTS_READ, CAPABILITY.SYSOPS_READ],
  '/databases': [
    CAPABILITY.POSTGRES_READ,
    CAPABILITY.REDIS_READ,
    CAPABILITY.DB_CONNECTIONS_MANAGE,
  ],
  '/logs': [CAPABILITY.LOGS_READ],
  '/github': [CAPABILITY.GITHUB_MANAGE],
  '/cicd': [CAPABILITY.DEPLOY_READ, CAPABILITY.DOCKER_READ],
  '/automation': [
    CAPABILITY.AUTOMATION_READ,
    CAPABILITY.DEPLOY_READ,
    CAPABILITY.GITHUB_MANAGE,
    CAPABILITY.SCRIPTS_RUN,
    CAPABILITY.SYSOPS_READ,
  ],
  '/security': [
    CAPABILITY.HOSTS_READ,
    CAPABILITY.SYSOPS_READ,
    CAPABILITY.ALERTS_READ,
    CAPABILITY.K8S_READ,
  ],
  '/alerts': [CAPABILITY.ALERTS_READ],
  '/backups': [CAPABILITY.BACKUPS_READ],
  '/settings': [CAPABILITY.SETTINGS_MANAGE, CAPABILITY.IAM_MANAGE, CAPABILITY.AUDIT_READ],
};

export interface IamRoleDto {
  id: string;
  workspace_id: string;
  slug: string;
  name: string;
  description: string | null;
  is_builtin: boolean;
  capabilities: Capability[];
  member_count: number;
  created_at: string;
  updated_at: string;
}

export interface IamGrantInput {
  id?: string;
  effect: GrantEffect;
  capability: Capability;
  resource_kind: ResourceKind;
  resource_id: string | null;
}

export interface NormalizedIamGrant {
  capability: Capability;
  effect: GrantEffect;
  resource_id: string | null;
  resource_kind: ResourceKind;
}

export interface IamRoleRefDto {
  id: string;
  slug: string;
  name: string;
  description?: string;
  capabilities: Capability[];
  is_builtin: boolean;
}

export interface MemberIamPolicyDto {
  workspace_id: string;
  user_id: string;
  base_role: WorkspaceRole;
  custom_policy_only: boolean;
  allowed_namespaces: string[] | null;
  allowed_cluster_ids: string[] | null;
  roles: IamRoleRefDto[];
  grants: IamGrantInput[];
}

export interface EffectivePermissionsDto {
  workspace_id: string;
  user_id: string;
  base_role: WorkspaceRole;
  is_superadmin: boolean;
  custom_policy_only: boolean;
  api_key_max_role?: WorkspaceRole | null;
  allowed_cluster_ids?: string[] | null;
  allowed_namespaces?: string[] | null;
  assigned_roles: IamRoleRefDto[];
  role_capabilities?: Capability[];
  grants: IamGrantInput[];
  effective_capabilities: Capability[];
}

export interface DeleteIamRoleResponse {
  deleted: boolean;
  id: string;
  affected_members: number;
}

export interface PermissionTarget {
  resourceKind?: ResourceKind;
  resourceId?: string | null;
  nodeId?: string | null;
  clusterId?: string | null;
  namespace?: string | null;
  isInlineDbTarget?: boolean;
}

export interface IamCallOptions {
  stepUpToken?: string;
  approvalRequestId?: string;
  signal?: AbortSignal;
}

export interface CreateIamRoleRequest {
  slug: string;
  name: string;
  description?: string | null;
  capabilities: readonly Capability[];
}

export interface UpdateIamRoleRequest {
  name: string;
  description?: string | null;
  capabilities: readonly Capability[];
}

export interface UpdateMemberIamPolicyRequest {
  custom_policy_only: boolean;
  role_ids: readonly string[];
  grants: readonly IamGrantInput[];
}

function cmpAscii(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function normalizeSortedCapabilities(capabilities: readonly Capability[]): Capability[] {
  return Array.from(new Set(capabilities)).sort(cmpAscii);
}

export function normalizeSortedIds(ids: readonly string[]): string[] {
  return Array.from(
    new Set(ids.map((id) => id.trim()).filter((id) => id.length > 0)),
  ).sort(cmpAscii);
}

export function normalizeSortedGrants(grants: readonly IamGrantInput[]): NormalizedIamGrant[] {
  const deduped = new Map<string, NormalizedIamGrant>();
  for (const grant of grants) {
    const cleanResourceId =
      grant.resource_kind === RESOURCE_KIND.WILDCARD
        ? null
        : grant.resource_id?.trim() || null;
    const normalized: NormalizedIamGrant = {
      capability: grant.capability,
      effect: grant.effect,
      resource_id: cleanResourceId,
      resource_kind: grant.resource_kind,
    };
    // Deduplicate/replace by (capability, resource_kind, resource_id) matching backend uniqueness invariant.
    const key = `${normalized.capability}|${normalized.resource_kind}|${normalized.resource_id ?? ''}`;
    deduped.set(key, normalized);
  }
  return Array.from(deduped.values()).sort((a, b) => {
    const capCmp = cmpAscii(a.capability, b.capability);
    if (capCmp !== 0) return capCmp;
    const kindCmp = cmpAscii(a.resource_kind, b.resource_kind);
    if (kindCmp !== 0) return kindCmp;
    const idCmp = cmpAscii(a.resource_id ?? '', b.resource_id ?? '');
    if (idCmp !== 0) return idCmp;
    return cmpAscii(a.effect, b.effect);
  });
}

export function buildIamRoleCreateApprovalPayload(input: {
  slug: string;
  name: string;
  description?: string | null;
  capabilities: readonly Capability[];
}): {
  capabilities: Capability[];
  description: string;
  name: string;
  slug: string;
} {
  return {
    capabilities: normalizeSortedCapabilities(input.capabilities),
    description: (input.description ?? '').trim(),
    name: input.name.trim(),
    slug: input.slug.trim(),
  };
}

export function buildIamRoleUpdateApprovalPayload(input: {
  role_id: string;
  name: string;
  description?: string | null;
  capabilities: readonly Capability[];
}): {
  capabilities: Capability[];
  description: string;
  name: string;
  role_id: string;
} {
  return {
    capabilities: normalizeSortedCapabilities(input.capabilities),
    description: (input.description ?? '').trim(),
    name: input.name.trim(),
    role_id: input.role_id.trim(),
  };
}

export function buildIamRoleDeleteApprovalPayload(input: {
  role_id: string;
  slug: string;
}): {
  role_id: string;
  slug: string;
} {
  return {
    role_id: input.role_id.trim(),
    slug: input.slug.trim(),
  };
}

export function buildIamMemberPolicyApprovalPayload(input: {
  user_id: string;
  custom_policy_only: boolean;
  role_ids: readonly string[];
  grants: readonly IamGrantInput[];
}): {
  custom_policy_only: boolean;
  grants: NormalizedIamGrant[];
  role_ids: string[];
  user_id: string;
} {
  return {
    custom_policy_only: Boolean(input.custom_policy_only),
    grants: normalizeSortedGrants(input.grants),
    role_ids: normalizeSortedIds(input.role_ids),
    user_id: input.user_id.trim(),
  };
}

const READ_ONLY_CAPABILITIES = new Set<Capability>([
  CAPABILITY.HOSTS_READ,
  CAPABILITY.HOST_FILES_READ,
  CAPABILITY.NGINX_READ,
  CAPABILITY.SYSOPS_READ,
  CAPABILITY.DOCKER_READ,
  CAPABILITY.K8S_READ,
  CAPABILITY.DEPLOY_READ,
  CAPABILITY.LOGS_READ,
  CAPABILITY.POSTGRES_READ,
  CAPABILITY.REDIS_READ,
  CAPABILITY.ALERTS_READ,
  CAPABILITY.BACKUPS_READ,
  CAPABILITY.AUTOMATION_READ,
  CAPABILITY.AUDIT_READ,
]);

const ADMIN_GOVERNANCE_CAPABILITIES = new Set<Capability>([
  CAPABILITY.IAM_MANAGE,
  CAPABILITY.SETTINGS_MANAGE,
  CAPABILITY.HOST_SHELL_PTY,
  CAPABILITY.K8S_SECRETS_MANAGE,
  CAPABILITY.DB_CONNECTIONS_MANAGE,
]);

export function isReadOnlyCapability(capability: Capability): boolean {
  return READ_ONLY_CAPABILITIES.has(capability);
}

export function isAdminGovernanceCapability(capability: Capability): boolean {
  return ADMIN_GOVERNANCE_CAPABILITIES.has(capability);
}

const VIEWER_DEFAULT_CAPABILITIES = new Set<Capability>([
  CAPABILITY.HOSTS_READ,
  CAPABILITY.NGINX_READ,
  CAPABILITY.SYSOPS_READ,
  CAPABILITY.DOCKER_READ,
  CAPABILITY.K8S_READ,
  CAPABILITY.DEPLOY_READ,
  CAPABILITY.LOGS_READ,
  CAPABILITY.POSTGRES_READ,
  CAPABILITY.REDIS_READ,
  CAPABILITY.ALERTS_READ,
  CAPABILITY.BACKUPS_READ,
  CAPABILITY.AUTOMATION_READ,
]);

const OPERATOR_DEFAULT_CAPABILITIES = new Set<Capability>([
  ...VIEWER_DEFAULT_CAPABILITIES,
  CAPABILITY.HOSTS_WRITE,
  CAPABILITY.SYSOPS_WRITE,
  CAPABILITY.SCRIPTS_RUN,
  CAPABILITY.DOCKER_WRITE,
  CAPABILITY.DOCKER_EXEC,
  CAPABILITY.K8S_WRITE,
  CAPABILITY.K8S_EXEC,
  CAPABILITY.DEPLOY_WRITE,
  CAPABILITY.DEPLOY_TRIGGER,
  CAPABILITY.GITHUB_MANAGE,
  CAPABILITY.ALERTS_WRITE,
  CAPABILITY.BACKUPS_WRITE,
  CAPABILITY.AUTOMATION_WRITE,
]);

const ROLE_RANK: Record<WorkspaceRole, number> = {
  [WORKSPACE_ROLE_KIND.VIEWER]: 1,
  [WORKSPACE_ROLE_KIND.OPERATOR]: 2,
  [WORKSPACE_ROLE_KIND.ADMIN]: 3,
};

function minWorkspaceRole(a: WorkspaceRole, b: WorkspaceRole): WorkspaceRole {
  return ROLE_RANK[a] <= ROLE_RANK[b] ? a : b;
}

export function legacyRoleHasCapability(
  workspaceRole: WorkspaceRole,
  capability: Capability,
): boolean {
  if (workspaceRole === WORKSPACE_ROLE_KIND.ADMIN) {
    return true;
  }
  if (workspaceRole === WORKSPACE_ROLE_KIND.OPERATOR) {
    return OPERATOR_DEFAULT_CAPABILITIES.has(capability);
  }
  return VIEWER_DEFAULT_CAPABILITIES.has(capability);
}

function hasSpecificTarget(target?: PermissionTarget): boolean {
  if (!target) return false;
  return Boolean(
    target.resourceKind ||
      target.resourceId ||
      target.nodeId ||
      target.clusterId ||
      target.namespace ||
      target.isInlineDbTarget,
  );
}

function grantMatchesSpecificTarget(
  grant: IamGrantInput,
  capability: Capability,
  target: PermissionTarget,
): boolean {
  if (grant.capability !== capability) return false;
  const grantResourceId = grant.resource_id?.trim() || null;

  if (grant.resource_kind === RESOURCE_KIND.WILDCARD) {
    return grantResourceId === null || target.resourceId === grantResourceId;
  }

  // Inline ad-hoc host DB queries NEVER match db_connection-only grants (fail closed).
  if (target.isInlineDbTarget && grant.resource_kind === RESOURCE_KIND.DB_CONNECTION) {
    return false;
  }

  if (grant.resource_kind === RESOURCE_KIND.NODE) {
    const isNodeTarget =
      target.resourceKind === RESOURCE_KIND.NODE || Boolean(target.nodeId?.trim());
    if (!isNodeTarget) {
      return false;
    }
    const targetNodeId =
      target.resourceKind === RESOURCE_KIND.NODE
        ? (target.resourceId?.trim() || target.nodeId?.trim() || null)
        : (target.nodeId?.trim() || null);
    return grantResourceId === null || (targetNodeId !== null && grantResourceId === targetNodeId);
  }

  if (grant.resource_kind === RESOURCE_KIND.CLUSTER) {
    const isClusterTarget =
      target.resourceKind === RESOURCE_KIND.CLUSTER || Boolean(target.clusterId?.trim());
    if (!isClusterTarget) {
      return false;
    }
    const targetClusterId =
      target.resourceKind === RESOURCE_KIND.CLUSTER
        ? (target.resourceId?.trim() || target.clusterId?.trim() || null)
        : (target.clusterId?.trim() || null);
    return (
      grantResourceId === null ||
      (targetClusterId !== null && grantResourceId === targetClusterId)
    );
  }

  if (target.resourceKind !== grant.resource_kind) {
    return false;
  }
  if (grantResourceId === null) {
    return true;
  }
  const targetRid = target.resourceId?.trim() || '';
  if (!targetRid) {
    return false;
  }
  if (
    grant.resource_kind === RESOURCE_KIND.NGINX_VHOST ||
    grant.resource_kind === RESOURCE_KIND.DOCKER_STACK
  ) {
    const targetNodeId = target.nodeId?.trim() || null;
    return (
      grantResourceId === targetRid ||
      (targetNodeId !== null && grantResourceId === `${targetNodeId}:${targetRid}`)
    );
  }
  return targetRid === grantResourceId;
}

function denyCoversGrant(deny: IamGrantInput, allow: IamGrantInput): boolean {
  if (deny.capability !== allow.capability) return false;
  const denyId = deny.resource_id?.trim() || null;
  const allowId = allow.resource_id?.trim() || null;
  if (deny.resource_kind === RESOURCE_KIND.WILDCARD && denyId === null) {
    return true;
  }
  if (deny.resource_kind !== allow.resource_kind) return false;
  return denyId === null || denyId === allowId;
}

function isWildcardDeny(grant: IamGrantInput, capability: Capability): boolean {
  return (
    grant.effect === GRANT_EFFECT.DENY &&
    grant.capability === capability &&
    grant.resource_kind === RESOURCE_KIND.WILDCARD &&
    !(grant.resource_id?.trim())
  );
}

function requiresClusterMembershipWhenScoped(target: PermissionTarget): boolean {
  if (target.isInlineDbTarget || Boolean(target.nodeId?.trim())) {
    return true;
  }
  return (
    target.resourceKind === RESOURCE_KIND.NODE ||
    target.resourceKind === RESOURCE_KIND.NGINX_VHOST
  );
}

function violatesClusterScope(
  perms: EffectivePermissionsDto,
  target?: PermissionTarget,
): boolean {
  if (!target) return false;
  const allowedClusters = perms.allowed_cluster_ids ?? null;
  if (!Array.isArray(allowedClusters)) return false;

  const targetClusterId =
    target.clusterId?.trim() ||
    (target.resourceKind === RESOURCE_KIND.CLUSTER ? target.resourceId?.trim() : '') ||
    '';
  if (targetClusterId) {
    return !allowedClusters.includes(targetClusterId);
  }
  return requiresClusterMembershipWhenScoped(target);
}

function violatesNamespaceScope(
  perms: EffectivePermissionsDto,
  target?: PermissionTarget,
): boolean {
  if (!target) return false;
  const allowedNamespaces = perms.allowed_namespaces ?? null;
  if (!Array.isArray(allowedNamespaces)) return false;
  const targetNamespace = target.namespace?.trim() || '';
  return Boolean(targetNamespace && !allowedNamespaces.includes(targetNamespace));
}

function apiKeyCeilingAllows(maxRole: WorkspaceRole, capability: Capability): boolean {
  if (maxRole === WORKSPACE_ROLE_KIND.VIEWER) {
    return isReadOnlyCapability(capability);
  }
  if (maxRole === WORKSPACE_ROLE_KIND.OPERATOR) {
    return OPERATOR_DEFAULT_CAPABILITIES.has(capability);
  }
  return true;
}

/**
 * Mirrors Wave 8.1A Rust `PolicyEngine` 6-step evaluation order 1:1:
 * 1. Superadmin
 * 2. Uncapped Admin + Cluster/Namespace Scope
 * 3. API key max_role ceiling (14 read-only caps for viewer; legacy Operator default caps for operator)
 * 4. Explicit Deny grants (always win)
 * 5. Cluster / Namespace scope (skipped when custom_policy_only has any matching Allow grant)
 * 6. custom_policy_only strict Deny-by-Default vs legacy role defaults
 */
export function evaluateCapability(
  perms: EffectivePermissionsDto,
  capability: Capability,
  target?: PermissionTarget,
): boolean {
  // Step 1: Superadmin bypass
  if (perms.is_superadmin) {
    return true;
  }

  // Step 2: Uncapped Admin + Scope
  if (perms.base_role === WORKSPACE_ROLE_KIND.ADMIN && !perms.api_key_max_role) {
    return !violatesClusterScope(perms, target) && !violatesNamespaceScope(perms, target);
  }

  // Step 3: API key max_role ceiling
  if (perms.api_key_max_role && !apiKeyCeilingAllows(perms.api_key_max_role, capability)) {
    return false;
  }

  const effectiveRole = perms.api_key_max_role
    ? minWorkspaceRole(perms.base_role, perms.api_key_max_role)
    : perms.base_role;

  const grants = Array.isArray(perms.grants) ? perms.grants : [];
  const denyGrants = grants.filter((g) => g.effect === GRANT_EFFECT.DENY);
  const allowGrants = grants.filter((g) => g.effect === GRANT_EFFECT.ALLOW);
  const targeted = hasSpecificTarget(target);

  // Step 4: Explicit Deny always wins
  if (targeted && target) {
    if (denyGrants.some((g) => grantMatchesSpecificTarget(g, capability, target))) {
      return false;
    }
  } else if (denyGrants.some((g) => isWildcardDeny(g, capability))) {
    return false;
  }

  const hasMatchingAllowGrant =
    targeted && target
      ? allowGrants.some((g) => grantMatchesSpecificTarget(g, capability, target))
      : allowGrants.some(
          (g) =>
            g.capability === capability &&
            !denyGrants.some((deny) => denyCoversGrant(deny, g)),
        );

  // Step 5: Cluster / Namespace scope (skipped when custom_policy_only has any matching Allow grant, matching Rust policy.rs:327)
  const skipScopeByAllowGrant = perms.custom_policy_only && targeted && hasMatchingAllowGrant;
  if (!skipScopeByAllowGrant) {
    if (violatesNamespaceScope(perms, target) || violatesClusterScope(perms, target)) {
      return false;
    }
  }

  // Step 6: Role capabilities + explicit Allow grants; strict Deny-by-Default when custom_policy_only
  if (hasMatchingAllowGrant) {
    return true;
  }

  const roleCapabilities = new Set<Capability>([
    ...(Array.isArray(perms.role_capabilities) ? perms.role_capabilities : []),
    ...(Array.isArray(perms.assigned_roles) ? perms.assigned_roles : []).flatMap(
      (r) => r.capabilities ?? [],
    ),
  ]);
  if (roleCapabilities.has(capability)) {
    return true;
  }

  if (perms.custom_policy_only) {
    return false;
  }

  return legacyRoleHasCapability(effectiveRole, capability);
}

export function evaluateAnyCapability(
  perms: EffectivePermissionsDto,
  capabilities: readonly Capability[],
  target?: PermissionTarget,
): boolean {
  if (capabilities.length === 0) return true;
  return capabilities.some((cap) => evaluateCapability(perms, cap, target));
}

export function canRequestApprovals(perms: EffectivePermissionsDto): boolean {
  if (
    perms.is_superadmin ||
    (perms.base_role === WORKSPACE_ROLE_KIND.ADMIN && !perms.api_key_max_role)
  ) {
    return true;
  }
  if (perms.api_key_max_role === WORKSPACE_ROLE_KIND.VIEWER) {
    return false;
  }
  if (
    !perms.custom_policy_only &&
    (perms.base_role === WORKSPACE_ROLE_KIND.OPERATOR ||
      perms.base_role === WORKSPACE_ROLE_KIND.ADMIN)
  ) {
    return true;
  }
  return ALL_CAPABILITIES.some(
    (cap) => !isReadOnlyCapability(cap) && evaluateCapability(perms, cap),
  );
}

export function isValidEffectivePermissionsDto(raw: unknown): raw is EffectivePermissionsDto {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return false;
  const obj = raw as Record<string, unknown>;
  return (
    typeof obj.base_role === 'string' &&
    typeof obj.custom_policy_only === 'boolean' &&
    Array.isArray(obj.grants) &&
    Array.isArray(obj.assigned_roles) &&
    Array.isArray(obj.effective_capabilities)
  );
}

function buildGovernanceOpts(
  method: 'POST' | 'PUT' | 'DELETE',
  body: unknown,
  opts: IamCallOptions | undefined,
  stepUpMeta: { action: string; targetId: string; summary: string },
): RequestOptions {
  return {
    method,
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    signal: opts?.signal,
    stepUpToken: opts?.stepUpToken,
    approvalRequestId: opts?.approvalRequestId?.trim() || undefined,
    stepUpAction: stepUpMeta.action,
    stepUpTargetId: stepUpMeta.targetId,
    stepUpSummary: stepUpMeta.summary,
  };
}

export async function fetchMyPermissions(
  signal?: AbortSignal,
): Promise<ApiEnvelope<EffectivePermissionsDto>> {
  return apiClient.request<EffectivePermissionsDto>('/api/v1/auth/me/permissions', {
    method: 'GET',
    signal,
    skipStepUp: true,
  });
}

export async function listIamRoles(signal?: AbortSignal): Promise<ApiEnvelope<IamRoleDto[]>> {
  return apiClient.request<IamRoleDto[]>('/api/v1/iam/roles', {
    method: 'GET',
    signal,
  });
}

export async function createIamRole(
  payload: CreateIamRoleRequest,
  opts?: IamCallOptions,
): Promise<ApiEnvelope<IamRoleDto>> {
  const normalized = buildIamRoleCreateApprovalPayload(payload);
  return apiClient.request<IamRoleDto>(
    '/api/v1/iam/roles',
    buildGovernanceOpts('POST', normalized, opts, {
      action: ACTION_IAM_ROLE_MUTATE,
      targetId: normalized.slug,
      summary: `Create IAM Role (${normalized.name})`,
    }),
  );
}

export async function updateIamRole(
  roleId: string,
  payload: UpdateIamRoleRequest,
  opts?: IamCallOptions,
): Promise<ApiEnvelope<IamRoleDto>> {
  const cleanId = roleId.trim();
  const body = {
    name: payload.name.trim(),
    description: (payload.description ?? '').trim(),
    capabilities: normalizeSortedCapabilities(payload.capabilities),
  };
  return apiClient.request<IamRoleDto>(
    `/api/v1/iam/roles/${enc(cleanId)}`,
    buildGovernanceOpts('PUT', body, opts, {
      action: ACTION_IAM_ROLE_MUTATE,
      targetId: cleanId,
      summary: `Update IAM Role (${body.name})`,
    }),
  );
}

export async function deleteIamRole(
  roleId: string,
  opts?: IamCallOptions,
): Promise<ApiEnvelope<DeleteIamRoleResponse>> {
  const cleanId = roleId.trim();
  return apiClient.request<DeleteIamRoleResponse>(
    `/api/v1/iam/roles/${enc(cleanId)}`,
    buildGovernanceOpts('DELETE', undefined, opts, {
      action: ACTION_IAM_ROLE_DELETE,
      targetId: cleanId,
      summary: `Delete IAM Role (${cleanId})`,
    }),
  );
}

export async function getMemberIamPolicy(
  userId: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<MemberIamPolicyDto>> {
  return apiClient.request<MemberIamPolicyDto>(
    `/api/v1/iam/members/${enc(userId.trim())}/policy`,
    {
      method: 'GET',
      signal,
    },
  );
}

export async function updateMemberIamPolicy(
  userId: string,
  payload: UpdateMemberIamPolicyRequest,
  opts?: IamCallOptions,
): Promise<ApiEnvelope<MemberIamPolicyDto>> {
  const cleanUserId = userId.trim();
  const body = {
    custom_policy_only: Boolean(payload.custom_policy_only),
    role_ids: normalizeSortedIds(payload.role_ids),
    grants: normalizeSortedGrants(payload.grants),
  };
  return apiClient.request<MemberIamPolicyDto>(
    `/api/v1/iam/members/${enc(cleanUserId)}/policy`,
    buildGovernanceOpts('PUT', body, opts, {
      action: ACTION_IAM_MEMBER_POLICY_UPDATE,
      targetId: cleanUserId,
      summary: `Update Member IAM Policy (${cleanUserId})`,
    }),
  );
}
