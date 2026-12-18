import { defineComponent, h, nextTick, ref } from 'vue';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import ui from '@nuxt/ui/vue-plugin';
import { canonicalJsonStringify, computeCanonicalSha256Hex } from '@/api/approvals';
import {
  ACTION_IAM_MEMBER_POLICY_UPDATE,
  ACTION_IAM_ROLE_DELETE,
  ACTION_IAM_ROLE_MUTATE,
  ALL_CAPABILITIES,
  CAPABILITY,
  CAPABILITY_GROUPS,
  GRANT_EFFECT,
  PRIVILEGED_CAPABILITIES,
  RESOURCE_KIND,
  buildIamMemberPolicyApprovalPayload,
  buildIamRoleCreateApprovalPayload,
  buildIamRoleDeleteApprovalPayload,
  buildIamRoleUpdateApprovalPayload,
  isAdminGovernanceCapability,
  isReadOnlyCapability,
  legacyRoleHasCapability,
  normalizeSortedGrants,
  type EffectivePermissionsDto,
  type IamRoleDto,
  type MemberIamPolicyDto,
} from '@/api/iam';
import {
  DEFAULT_SWR_STALE_TIME_MS,
  MAX_SWR_CACHE_ENTRIES,
  clearAllSwrCache,
  invalidateSwrKey,
  useSwrQuery,
} from '@/composables/useSwrQuery';
import AppSidebar from '@/components/layout/AppSidebar.vue';
import MobileBottomBar from '@/components/layout/MobileBottomBar.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import IamRolesPanel from '@/components/settings/IamRolesPanel.vue';
import MemberIamPolicyDrawer from '@/components/settings/MemberIamPolicyDrawer.vue';
import RbacAccessTab from '@/components/settings/RbacAccessTab.vue';
import SettingsView from '@/views/SettingsView.vue';
import { createAppRouter } from '@/router';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore, type WorkspaceRole } from '@/stores/authStore';

const WS_A = '11111111-2222-4333-8444-555555555551';
const WS_B = '11111111-2222-4333-8444-555555555552';
const ADMIN_ID = 'aaaa1111-2222-4333-8444-555555555501';
const USER_A_ID = 'aaaa1111-2222-4333-8444-555555555502';
const USER_B_ID = 'aaaa1111-2222-4333-8444-555555555503';
const USER_C_ID = 'aaaa1111-2222-4333-8444-555555555504';
const NODE_1_ID = 'bbbb1111-2222-4333-8444-555555555501';
const NODE_2_ID = 'bbbb1111-2222-4333-8444-555555555502';
const CLUSTER_1_ID = 'cccc1111-2222-4333-8444-555555555501';
const CLUSTER_2_ID = 'cccc1111-2222-4333-8444-555555555502';
const APP_1_ID = 'dddd1111-2222-4333-8444-555555555501';
const APP_2_ID = 'dddd1111-2222-4333-8444-555555555502';
const CONN_PG_1_ID = 'eeee1111-2222-4333-8444-555555555501';
const CONN_PG_2_ID = 'eeee1111-2222-4333-8444-555555555502';
const CONN_REDIS_1_ID = 'eeee1111-2222-4333-8444-555555555503';
const ROLE_DEPLOY_ID = 'ffff1111-2222-4333-8444-555555555501';
const ROLE_NGINX_ID = 'ffff1111-2222-4333-8444-555555555502';
const APPROVAL_ID = '99991111-2222-4333-8444-555555555599';

function jsonRes(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function seedSession(opts: {
  id: string;
  role: WorkspaceRole;
  isSuperadmin?: boolean;
  workspaceId?: string;
  governanceMode?: 'solo_devops' | 'team_four_eyes';
  permissions?: EffectivePermissionsDto | null;
}): void {
  const auth = useAuthStore();
  const wsId = opts.workspaceId ?? WS_A;
  auth.setSession('tok-stage8-test', {
    id: opts.id,
    email: `${opts.role}@local`,
    display_name: opts.role.toUpperCase(),
    role: opts.role,
    workspace_id: wsId,
    totp_enabled: true,
    is_superadmin: opts.isSuperadmin ?? false,
    governance_mode: opts.governanceMode ?? 'team_four_eyes',
    workspaces: [
      {
        id: wsId,
        name: 'Ops Core',
        role: opts.role,
        governance_mode: opts.governanceMode ?? 'team_four_eyes',
      },
    ],
  });
  if (opts.permissions !== undefined) {
    auth.setPermissions(opts.permissions);
  }
}

function makePersonaUserA(): EffectivePermissionsDto {
  return {
    workspace_id: WS_A,
    user_id: USER_A_ID,
    base_role: 'operator',
    is_superadmin: false,
    custom_policy_only: true,
    allowed_cluster_ids: null,
    allowed_namespaces: null,
    assigned_roles: [],
    effective_capabilities: [
      CAPABILITY.DEPLOY_READ,
      CAPABILITY.DEPLOY_TRIGGER,
      CAPABILITY.DEPLOY_WRITE,
      CAPABILITY.LOGS_READ,
    ],
    grants: [
      {
        effect: GRANT_EFFECT.ALLOW,
        capability: CAPABILITY.DEPLOY_READ,
        resource_kind: RESOURCE_KIND.DEPLOY_APP,
        resource_id: APP_1_ID,
      },
      {
        effect: GRANT_EFFECT.ALLOW,
        capability: CAPABILITY.DEPLOY_WRITE,
        resource_kind: RESOURCE_KIND.DEPLOY_APP,
        resource_id: APP_1_ID,
      },
      {
        effect: GRANT_EFFECT.ALLOW,
        capability: CAPABILITY.DEPLOY_TRIGGER,
        resource_kind: RESOURCE_KIND.DEPLOY_APP,
        resource_id: APP_1_ID,
      },
      {
        effect: GRANT_EFFECT.ALLOW,
        capability: CAPABILITY.LOGS_READ,
        resource_kind: RESOURCE_KIND.NODE,
        resource_id: NODE_1_ID,
      },
    ],
  };
}

function makePersonaUserB(): EffectivePermissionsDto {
  return {
    workspace_id: WS_A,
    user_id: USER_B_ID,
    base_role: 'viewer',
    is_superadmin: false,
    custom_policy_only: true,
    allowed_cluster_ids: null,
    allowed_namespaces: null,
    assigned_roles: [],
    effective_capabilities: [CAPABILITY.POSTGRES_READ, CAPABILITY.REDIS_READ],
    grants: [
      {
        effect: GRANT_EFFECT.ALLOW,
        capability: CAPABILITY.POSTGRES_READ,
        resource_kind: RESOURCE_KIND.DB_CONNECTION,
        resource_id: CONN_PG_1_ID,
      },
      {
        effect: GRANT_EFFECT.ALLOW,
        capability: CAPABILITY.REDIS_READ,
        resource_kind: RESOURCE_KIND.DB_CONNECTION,
        resource_id: CONN_REDIS_1_ID,
      },
    ],
  };
}

function makePersonaUserC(): EffectivePermissionsDto {
  return {
    workspace_id: WS_A,
    user_id: USER_C_ID,
    base_role: 'operator',
    is_superadmin: false,
    custom_policy_only: true,
    allowed_cluster_ids: null,
    allowed_namespaces: null,
    assigned_roles: [
      {
        id: ROLE_NGINX_ID,
        slug: 'nginx-sysops',
        name: 'Nginx & SysOps',
        is_builtin: false,
        capabilities: [
          CAPABILITY.HOSTS_READ,
          CAPABILITY.NGINX_READ,
          CAPABILITY.NGINX_WRITE,
          CAPABILITY.SYSOPS_READ,
          CAPABILITY.HOST_FILES_READ,
        ],
      },
    ],
    effective_capabilities: [
      CAPABILITY.HOST_FILES_READ,
      CAPABILITY.HOSTS_READ,
      CAPABILITY.NGINX_READ,
      CAPABILITY.NGINX_WRITE,
      CAPABILITY.SYSOPS_READ,
    ],
    grants: [
      {
        effect: GRANT_EFFECT.DENY,
        capability: CAPABILITY.NGINX_WRITE,
        resource_kind: RESOURCE_KIND.NGINX_VHOST,
        resource_id: 'prod-gateway.conf',
      },
      {
        effect: GRANT_EFFECT.DENY,
        capability: CAPABILITY.HOST_SHELL_PTY,
        resource_kind: RESOURCE_KIND.WILDCARD,
        resource_id: null,
      },
    ],
  };
}

describe('Stage 8 M8.1B — Granular IAM Contracts, 4 Personas, UI & useSwrQuery', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    clearAllSwrCache();
    localStorage.clear();
    sessionStorage.clear();
    document.body.innerHTML = '';
  });

  afterEach(() => {
    clearAllSwrCache();
    vi.restoreAllMocks();
    vi.useRealTimers();
    document.body.innerHTML = '';
  });

  it('Class 1: locks exact 36 capabilities, 8 resource kinds, 2 effects, 9 groups, and deterministic canonical approval payloads', async () => {
    expect(ALL_CAPABILITIES).toHaveLength(36);
    expect(new Set(ALL_CAPABILITIES).size).toBe(36);
    expect(Object.values(RESOURCE_KIND)).toEqual([
      '*',
      'node',
      'cluster',
      'deploy_app',
      'db_connection',
      'git_provider',
      'nginx_vhost',
      'docker_stack',
    ]);
    expect(Object.values(GRANT_EFFECT)).toEqual(['allow', 'deny']);
    expect(ACTION_IAM_ROLE_MUTATE).toBe('iam.role.mutate');
    expect(ACTION_IAM_ROLE_DELETE).toBe('iam.role.delete');
    expect(ACTION_IAM_MEMBER_POLICY_UPDATE).toBe('iam.member_policy.update');

    const groupedCaps = CAPABILITY_GROUPS.flatMap((g) => g.items.map((item) => item.value));
    expect(CAPABILITY_GROUPS).toHaveLength(9);
    expect(new Set(groupedCaps).size).toBe(36);
    expect([...groupedCaps].sort()).toEqual([...ALL_CAPABILITIES].sort());
    expect(PRIVILEGED_CAPABILITIES).toEqual(
      expect.arrayContaining([
        CAPABILITY.HOST_SHELL_PTY,
        CAPABILITY.SCRIPTS_RUN,
        CAPABILITY.K8S_SECRETS_MANAGE,
      ]),
    );

    const createPayloadA = buildIamRoleCreateApprovalPayload({
      slug: '  db-analyst  ',
      name: '  DB Analyst  ',
      description: '  Read-only Postgres & Redis  ',
      capabilities: [CAPABILITY.REDIS_READ, CAPABILITY.POSTGRES_READ, CAPABILITY.REDIS_READ],
    });
    expect(createPayloadA).toEqual({
      capabilities: ['postgres:read', 'redis:read'],
      description: 'Read-only Postgres & Redis',
      name: 'DB Analyst',
      slug: 'db-analyst',
    });

    const updatePayload = buildIamRoleUpdateApprovalPayload({
      role_id: ROLE_DEPLOY_ID,
      name: ' Deploy Lead ',
      description: ' Triggers apps ',
      capabilities: [CAPABILITY.DEPLOY_TRIGGER, CAPABILITY.DEPLOY_READ],
    });
    expect(updatePayload).toEqual({
      capabilities: ['deploy:read', 'deploy:trigger'],
      description: 'Triggers apps',
      name: 'Deploy Lead',
      role_id: ROLE_DEPLOY_ID,
    });

    expect(
      buildIamRoleDeleteApprovalPayload({ role_id: ROLE_DEPLOY_ID, slug: 'deploy-lead' }),
    ).toEqual({
      role_id: ROLE_DEPLOY_ID,
      slug: 'deploy-lead',
    });

    const memberPayload1 = buildIamMemberPolicyApprovalPayload({
      user_id: USER_B_ID,
      custom_policy_only: true,
      role_ids: [ROLE_NGINX_ID, ROLE_DEPLOY_ID, ROLE_NGINX_ID],
      grants: [
        {
          effect: GRANT_EFFECT.DENY,
          capability: CAPABILITY.HOST_SHELL_PTY,
          resource_kind: RESOURCE_KIND.WILDCARD,
          resource_id: 'ignored-for-wildcard',
        },
        {
          effect: GRANT_EFFECT.ALLOW,
          capability: CAPABILITY.POSTGRES_READ,
          resource_kind: RESOURCE_KIND.DB_CONNECTION,
          resource_id: `  ${CONN_PG_1_ID}  `,
        },
      ],
    });
    const memberPayload2 = buildIamMemberPolicyApprovalPayload({
      user_id: USER_B_ID,
      custom_policy_only: true,
      role_ids: [ROLE_DEPLOY_ID, ROLE_NGINX_ID],
      grants: [
        {
          effect: GRANT_EFFECT.ALLOW,
          capability: CAPABILITY.POSTGRES_READ,
          resource_kind: RESOURCE_KIND.DB_CONNECTION,
          resource_id: CONN_PG_1_ID,
        },
        {
          effect: GRANT_EFFECT.DENY,
          capability: CAPABILITY.HOST_SHELL_PTY,
          resource_kind: RESOURCE_KIND.WILDCARD,
          resource_id: null,
        },
      ],
    });

    expect(canonicalJsonStringify(memberPayload1)).toBe(canonicalJsonStringify(memberPayload2));
    expect(await computeCanonicalSha256Hex(memberPayload1)).toBe(
      await computeCanonicalSha256Hex(memberPayload2),
    );
    // Rust canonical grant sort order: (capability, resource_kind, resource_id ?? '', effect)
    expect(memberPayload1.grants[0]).toEqual({
      capability: 'host_shell:pty',
      effect: 'deny',
      resource_id: null,
      resource_kind: '*',
    });
    expect(memberPayload1.grants[1]).toEqual({
      capability: 'postgres:read',
      effect: 'allow',
      resource_id: CONN_PG_1_ID,
      resource_kind: 'db_connection',
    });

    // Deduplicates/replaces duplicate (capability, resource_kind, resource_id) tuples even across opposite effects
    const replaced = normalizeSortedGrants([
      {
        effect: GRANT_EFFECT.ALLOW,
        capability: CAPABILITY.NGINX_WRITE,
        resource_kind: RESOURCE_KIND.NGINX_VHOST,
        resource_id: `${NODE_1_ID}:prod.conf`,
      },
      {
        effect: GRANT_EFFECT.DENY,
        capability: CAPABILITY.NGINX_WRITE,
        resource_kind: RESOURCE_KIND.NGINX_VHOST,
        resource_id: `${NODE_1_ID}:prod.conf`,
      },
    ]);
    expect(replaced).toEqual([
      {
        capability: 'nginx:write',
        effect: 'deny',
        resource_id: `${NODE_1_ID}:prod.conf`,
        resource_kind: 'nginx_vhost',
      },
    ]);
  });

  it('Class 1 & 2: evaluates all 4 Personas, explicit Deny override, InlineDbTarget fail-closed, API key ceiling, and cluster scope overrides', () => {
    const auth = useAuthStore();

    // Legacy Operator defaults include all 5 Wave 8.1A operator capabilities
    for (const opCap of [
      CAPABILITY.SYSOPS_WRITE,
      CAPABILITY.SCRIPTS_RUN,
      CAPABILITY.GITHUB_MANAGE,
      CAPABILITY.BACKUPS_WRITE,
      CAPABILITY.AUTOMATION_WRITE,
    ]) {
      expect(legacyRoleHasCapability('operator', opCap)).toBe(true);
    }
    expect(ALL_CAPABILITIES.filter((c) => isReadOnlyCapability(c))).toHaveLength(14);
    expect(ALL_CAPABILITIES.filter((c) => isAdminGovernanceCapability(c))).toHaveLength(5);

    // Persona 1: Admin (uncapped)
    seedSession({
      id: ADMIN_ID,
      role: 'admin',
      permissions: {
        workspace_id: WS_A,
        user_id: ADMIN_ID,
        base_role: 'admin',
        is_superadmin: false,
        custom_policy_only: false,
        allowed_cluster_ids: null,
        allowed_namespaces: null,
        assigned_roles: [],
        grants: [],
        effective_capabilities: [...ALL_CAPABILITIES],
      },
    });
    expect(ALL_CAPABILITIES.every((cap) => auth.can(cap))).toBe(true);

    // Step 2 & 3 (Security P1-6): API-key-capped Admin/Operator (max_role: 'operator') restricts to legacy Operator defaults;
    // the 6 Admin-only non-Operator caps (audit:read, host_files:read/write, nginx:write, postgres:write, redis:write) + 5 admin-gov caps fail closed.
    const adminOnlyNonOperatorCaps = [
      CAPABILITY.AUDIT_READ,
      CAPABILITY.HOST_FILES_READ,
      CAPABILITY.HOST_FILES_WRITE,
      CAPABILITY.NGINX_WRITE,
      CAPABILITY.POSTGRES_WRITE,
      CAPABILITY.REDIS_WRITE,
    ] as const;
    seedSession({
      id: ADMIN_ID,
      role: 'admin',
      permissions: {
        workspace_id: WS_A,
        user_id: ADMIN_ID,
        base_role: 'admin',
        is_superadmin: false,
        custom_policy_only: false,
        api_key_max_role: 'operator',
        allowed_cluster_ids: null,
        allowed_namespaces: null,
        assigned_roles: [
          {
            id: 'role-elevated-custom',
            slug: 'elevated-custom',
            name: 'Elevated Custom',
            is_builtin: false,
            capabilities: [...adminOnlyNonOperatorCaps, CAPABILITY.IAM_MANAGE, CAPABILITY.DEPLOY_TRIGGER],
          },
        ],
        grants: adminOnlyNonOperatorCaps.map((capability) => ({
          effect: GRANT_EFFECT.ALLOW,
          capability,
          resource_kind: RESOURCE_KIND.WILDCARD,
          resource_id: null,
        })),
        effective_capabilities: [CAPABILITY.DEPLOY_TRIGGER],
      },
    });
    expect(auth.can(CAPABILITY.DEPLOY_TRIGGER)).toBe(true);
    expect(auth.can(CAPABILITY.HOSTS_WRITE)).toBe(true);
    for (const blockedCap of adminOnlyNonOperatorCaps) {
      expect(auth.can(blockedCap)).toBe(false);
    }
    expect(auth.can(CAPABILITY.IAM_MANAGE)).toBe(false);
    expect(auth.can(CAPABILITY.SETTINGS_MANAGE)).toBe(false);
    expect(auth.can(CAPABILITY.HOST_SHELL_PTY)).toBe(false);
    expect(auth.can(CAPABILITY.K8S_SECRETS_MANAGE)).toBe(false);
    expect(auth.can(CAPABILITY.DB_CONNECTIONS_MANAGE)).toBe(false);

    // Non-admin user with custom Allow grants for audit:read / host_files:read / nginx:write / postgres:write / redis:write under operator-capped API key
    seedSession({
      id: USER_C_ID,
      role: 'operator',
      permissions: {
        workspace_id: WS_A,
        user_id: USER_C_ID,
        base_role: 'operator',
        is_superadmin: false,
        custom_policy_only: true,
        api_key_max_role: 'operator',
        allowed_cluster_ids: null,
        allowed_namespaces: null,
        assigned_roles: [],
        grants: [
          ...adminOnlyNonOperatorCaps.map((capability) => ({
            effect: GRANT_EFFECT.ALLOW,
            capability,
            resource_kind: RESOURCE_KIND.WILDCARD,
            resource_id: null,
          })),
          {
            effect: GRANT_EFFECT.ALLOW,
            capability: CAPABILITY.SCRIPTS_RUN,
            resource_kind: RESOURCE_KIND.WILDCARD,
            resource_id: null,
          },
        ],
        effective_capabilities: [CAPABILITY.SCRIPTS_RUN],
      },
    });
    expect(auth.can(CAPABILITY.SCRIPTS_RUN)).toBe(true);
    for (const blockedCap of adminOnlyNonOperatorCaps) {
      expect(auth.can(blockedCap)).toBe(false);
    }

    // Persona 2: User A (App Deployer — custom_policy_only: true)
    seedSession({ id: USER_A_ID, role: 'operator', permissions: makePersonaUserA() });
    expect(auth.can(CAPABILITY.DEPLOY_READ, { resourceKind: RESOURCE_KIND.DEPLOY_APP, resourceId: APP_1_ID })).toBe(true);
    expect(auth.can(CAPABILITY.DEPLOY_TRIGGER, { resourceKind: RESOURCE_KIND.DEPLOY_APP, resourceId: APP_1_ID })).toBe(true);
    expect(auth.can(CAPABILITY.DEPLOY_READ, { resourceKind: RESOURCE_KIND.DEPLOY_APP, resourceId: APP_2_ID })).toBe(false);
    expect(auth.can(CAPABILITY.LOGS_READ, { resourceKind: RESOURCE_KIND.NODE, resourceId: NODE_1_ID })).toBe(true);
    expect(auth.can(CAPABILITY.HOSTS_READ)).toBe(false);
    expect(auth.can(CAPABILITY.HOST_SHELL_PTY)).toBe(false);
    expect(auth.can(CAPABILITY.SETTINGS_MANAGE)).toBe(false);

    // Persona 3: User B (DB Analyst — InlineDbTarget MUST fail closed even for wildcard db_connection grant)
    seedSession({
      id: USER_B_ID,
      role: 'viewer',
      permissions: {
        ...makePersonaUserB(),
        grants: [
          ...makePersonaUserB().grants,
          {
            effect: GRANT_EFFECT.ALLOW,
            capability: CAPABILITY.POSTGRES_READ,
            resource_kind: RESOURCE_KIND.DB_CONNECTION,
            resource_id: null,
          },
        ],
      },
    });
    expect(auth.can(CAPABILITY.POSTGRES_READ, { resourceKind: RESOURCE_KIND.DB_CONNECTION, resourceId: CONN_PG_1_ID })).toBe(true);
    expect(auth.can(CAPABILITY.POSTGRES_READ, { resourceKind: RESOURCE_KIND.DB_CONNECTION, resourceId: CONN_PG_2_ID })).toBe(true);
    expect(auth.can(CAPABILITY.POSTGRES_READ, { isInlineDbTarget: true, nodeId: NODE_1_ID })).toBe(false);
    expect(auth.can(CAPABILITY.POSTGRES_WRITE, { resourceKind: RESOURCE_KIND.DB_CONNECTION, resourceId: CONN_PG_1_ID })).toBe(false);
    expect(auth.can(CAPABILITY.BACKUPS_READ)).toBe(false);
    expect(auth.canAny([CAPABILITY.BACKUPS_READ, CAPABILITY.POSTGRES_READ, CAPABILITY.REDIS_READ])).toBe(true);

    // Persona 4: User C (Nginx / SysOps — explicit Deny beats role Allow; unlisted operator defaults denied)
    seedSession({ id: USER_C_ID, role: 'operator', permissions: makePersonaUserC() });
    expect(auth.can(CAPABILITY.HOSTS_READ, { resourceKind: RESOURCE_KIND.NODE, resourceId: NODE_1_ID })).toBe(true);
    expect(auth.can(CAPABILITY.NGINX_WRITE, { resourceKind: RESOURCE_KIND.NGINX_VHOST, resourceId: 'staging.conf' })).toBe(true);
    expect(auth.can(CAPABILITY.NGINX_WRITE, { resourceKind: RESOURCE_KIND.NGINX_VHOST, resourceId: 'prod-gateway.conf' })).toBe(false);
    expect(auth.can(CAPABILITY.HOST_SHELL_PTY)).toBe(false);
    expect(auth.can(CAPABILITY.DOCKER_WRITE)).toBe(false);

    // Adversarial Step 3: API key max_role='viewer' allows 14 read caps (incl. host_files:read & audit:read) and blocks writes
    seedSession({
      id: USER_C_ID,
      role: 'operator',
      permissions: {
        ...makePersonaUserC(),
        api_key_max_role: 'viewer',
        grants: [
          ...makePersonaUserC().grants,
          {
            effect: GRANT_EFFECT.ALLOW,
            capability: CAPABILITY.AUDIT_READ,
            resource_kind: RESOURCE_KIND.WILDCARD,
            resource_id: null,
          },
        ],
      },
    });
    expect(auth.can(CAPABILITY.HOSTS_READ)).toBe(true);
    expect(auth.can(CAPABILITY.HOST_FILES_READ)).toBe(true);
    expect(auth.can(CAPABILITY.AUDIT_READ)).toBe(true);
    expect(auth.can(CAPABILITY.NGINX_WRITE, { resourceKind: RESOURCE_KIND.NGINX_VHOST, resourceId: 'staging.conf' })).toBe(false);

    // Adversarial Step 2 & Step 5: allowed_cluster_ids fails closed on standalone/unclustered nodes unless custom_policy_only has explicit standalone grant
    seedSession({
      id: ADMIN_ID,
      role: 'admin',
      permissions: {
        workspace_id: WS_A,
        user_id: ADMIN_ID,
        base_role: 'admin',
        is_superadmin: false,
        custom_policy_only: false,
        allowed_cluster_ids: [CLUSTER_1_ID],
        allowed_namespaces: null,
        assigned_roles: [],
        grants: [],
        effective_capabilities: [...ALL_CAPABILITIES],
      },
    });
    expect(auth.can(CAPABILITY.HOSTS_READ, { resourceKind: RESOURCE_KIND.NODE, resourceId: NODE_1_ID, clusterId: null })).toBe(false);
    expect(auth.can(CAPABILITY.POSTGRES_READ, { isInlineDbTarget: true, nodeId: NODE_1_ID, clusterId: null })).toBe(false);
    expect(auth.can(CAPABILITY.K8S_READ, { resourceKind: RESOURCE_KIND.CLUSTER, clusterId: CLUSTER_1_ID })).toBe(true);

    seedSession({
      id: USER_A_ID,
      role: 'operator',
      permissions: {
        workspace_id: WS_A,
        user_id: USER_A_ID,
        base_role: 'operator',
        is_superadmin: false,
        custom_policy_only: true,
        allowed_cluster_ids: [CLUSTER_1_ID],
        allowed_namespaces: ['prod'],
        assigned_roles: [
          {
            id: ROLE_DEPLOY_ID,
            slug: 'k8s-reader',
            name: 'K8s Reader',
            is_builtin: false,
            capabilities: [CAPABILITY.K8S_READ, CAPABILITY.HOSTS_READ],
          },
        ],
        effective_capabilities: [CAPABILITY.K8S_READ, CAPABILITY.HOSTS_READ],
        grants: [
          {
            effect: GRANT_EFFECT.ALLOW,
            capability: CAPABILITY.K8S_READ,
            resource_kind: RESOURCE_KIND.CLUSTER,
            resource_id: CLUSTER_2_ID,
          },
          {
            effect: GRANT_EFFECT.ALLOW,
            capability: CAPABILITY.HOSTS_READ,
            resource_kind: RESOURCE_KIND.NODE,
            resource_id: NODE_1_ID,
          },
        ],
      },
    });
    expect(auth.can(CAPABILITY.K8S_READ, { resourceKind: RESOURCE_KIND.CLUSTER, clusterId: CLUSTER_1_ID })).toBe(true);
    expect(auth.can(CAPABILITY.K8S_READ, { resourceKind: RESOURCE_KIND.CLUSTER, clusterId: CLUSTER_2_ID })).toBe(true);
    expect(auth.can(CAPABILITY.K8S_READ, { resourceKind: RESOURCE_KIND.CLUSTER, clusterId: 'other-cluster' })).toBe(false);
    expect(auth.can(CAPABILITY.HOSTS_READ, { resourceKind: RESOURCE_KIND.NODE, resourceId: NODE_1_ID, clusterId: null })).toBe(true);
    expect(auth.can(CAPABILITY.HOSTS_READ, { resourceKind: RESOURCE_KIND.NODE, resourceId: 'other-standalone-node', clusterId: null })).toBe(false);

    // Wildcard node/cluster grants MUST NOT match targets lacking node/cluster context
    seedSession({
      id: USER_B_ID,
      role: 'viewer',
      permissions: {
        workspace_id: WS_A,
        user_id: USER_B_ID,
        base_role: 'viewer',
        is_superadmin: false,
        custom_policy_only: true,
        allowed_cluster_ids: null,
        allowed_namespaces: null,
        assigned_roles: [],
        effective_capabilities: [CAPABILITY.K8S_READ, CAPABILITY.HOSTS_READ],
        grants: [
          {
            effect: GRANT_EFFECT.ALLOW,
            capability: CAPABILITY.HOSTS_READ,
            resource_kind: RESOURCE_KIND.NODE,
            resource_id: null,
          },
          {
            effect: GRANT_EFFECT.ALLOW,
            capability: CAPABILITY.K8S_READ,
            resource_kind: RESOURCE_KIND.CLUSTER,
            resource_id: null,
          },
        ],
      },
    });
    expect(auth.can(CAPABILITY.HOSTS_READ, { namespace: 'prod' })).toBe(false);
    expect(auth.can(CAPABILITY.K8S_READ, { nodeId: NODE_1_ID, clusterId: null })).toBe(false);
    expect(auth.can(CAPABILITY.HOSTS_READ, { nodeId: NODE_1_ID })).toBe(true);
    expect(auth.can(CAPABILITY.K8S_READ, { clusterId: CLUSTER_1_ID })).toBe(true);

    // Round-2 P1 #2a: cluster-scoped member accesses non-node-bound db_connection & unspecified cluster,
    // while node-bound db_connection or nginx_vhost without allowed cluster fails closed.
    seedSession({
      id: ADMIN_ID,
      role: 'admin',
      permissions: {
        workspace_id: WS_A,
        user_id: ADMIN_ID,
        base_role: 'admin',
        is_superadmin: false,
        custom_policy_only: false,
        allowed_cluster_ids: [CLUSTER_1_ID],
        allowed_namespaces: null,
        assigned_roles: [],
        grants: [],
        effective_capabilities: [...ALL_CAPABILITIES],
      },
    });
    expect(
      auth.can(CAPABILITY.POSTGRES_READ, {
        resourceKind: RESOURCE_KIND.DB_CONNECTION,
        resourceId: CONN_PG_1_ID,
      }),
    ).toBe(true);
    expect(
      auth.can(CAPABILITY.POSTGRES_READ, {
        resourceKind: RESOURCE_KIND.DB_CONNECTION,
        resourceId: CONN_PG_1_ID,
        nodeId: NODE_1_ID,
        clusterId: null,
      }),
    ).toBe(false);
    expect(auth.can(CAPABILITY.K8S_READ, { resourceKind: RESOURCE_KIND.CLUSTER })).toBe(true);
    expect(
      auth.can(CAPABILITY.NGINX_READ, {
        resourceKind: RESOURCE_KIND.NGINX_VHOST,
        resourceId: 'prod.conf',
        clusterId: null,
      }),
    ).toBe(false);

    // Round-2 P1 #2b: composite <node_uuid>:<resource_id> grant matching for nginx_vhost & docker_stack
    seedSession({
      id: USER_C_ID,
      role: 'operator',
      permissions: {
        workspace_id: WS_A,
        user_id: USER_C_ID,
        base_role: 'operator',
        is_superadmin: false,
        custom_policy_only: true,
        allowed_cluster_ids: null,
        allowed_namespaces: null,
        assigned_roles: [],
        effective_capabilities: [CAPABILITY.NGINX_WRITE, CAPABILITY.DOCKER_WRITE],
        grants: [
          {
            effect: GRANT_EFFECT.ALLOW,
            capability: CAPABILITY.NGINX_WRITE,
            resource_kind: RESOURCE_KIND.NGINX_VHOST,
            resource_id: `${NODE_1_ID}:prod.conf`,
          },
          {
            effect: GRANT_EFFECT.ALLOW,
            capability: CAPABILITY.DOCKER_WRITE,
            resource_kind: RESOURCE_KIND.DOCKER_STACK,
            resource_id: `${NODE_1_ID}:web-stack`,
          },
        ],
      },
    });
    expect(
      auth.can(CAPABILITY.NGINX_WRITE, {
        resourceKind: RESOURCE_KIND.NGINX_VHOST,
        resourceId: 'prod.conf',
        nodeId: NODE_1_ID,
      }),
    ).toBe(true);
    expect(
      auth.can(CAPABILITY.NGINX_WRITE, {
        resourceKind: RESOURCE_KIND.NGINX_VHOST,
        resourceId: 'prod.conf',
        nodeId: NODE_2_ID,
      }),
    ).toBe(false);
    expect(
      auth.can(CAPABILITY.NGINX_WRITE, {
        resourceKind: RESOURCE_KIND.NGINX_VHOST,
        resourceId: '',
        nodeId: NODE_1_ID,
      }),
    ).toBe(false);
    expect(
      auth.can(CAPABILITY.DOCKER_WRITE, {
        resourceKind: RESOURCE_KIND.DOCKER_STACK,
        resourceId: 'web-stack',
        nodeId: NODE_1_ID,
      }),
    ).toBe(true);
    expect(
      auth.can(CAPABILITY.DOCKER_WRITE, {
        resourceKind: RESOURCE_KIND.DOCKER_STACK,
        resourceId: 'web-stack',
        nodeId: NODE_2_ID,
      }),
    ).toBe(false);

    // Round-2 P1 #2c & P2 #5: custom_policy_only Step 5 skips BOTH namespace & cluster scope for any matching Allow grant (incl. '*')
    seedSession({
      id: USER_A_ID,
      role: 'operator',
      permissions: {
        workspace_id: WS_A,
        user_id: USER_A_ID,
        base_role: 'operator',
        is_superadmin: false,
        custom_policy_only: true,
        allowed_cluster_ids: [CLUSTER_1_ID],
        allowed_namespaces: ['prod'],
        assigned_roles: [
          {
            id: ROLE_DEPLOY_ID,
            slug: 'logs-only',
            name: 'Logs Only',
            description: 'Role-derived log access',
            is_builtin: false,
            capabilities: [CAPABILITY.LOGS_READ],
          },
        ],
        role_capabilities: [CAPABILITY.LOGS_READ],
        effective_capabilities: [CAPABILITY.K8S_READ, CAPABILITY.LOGS_READ],
        grants: [
          {
            effect: GRANT_EFFECT.ALLOW,
            capability: CAPABILITY.K8S_READ,
            resource_kind: RESOURCE_KIND.WILDCARD,
            resource_id: null,
          },
        ],
      },
    });
    expect(
      auth.can(CAPABILITY.K8S_READ, {
        resourceKind: RESOURCE_KIND.CLUSTER,
        clusterId: CLUSTER_2_ID,
        namespace: 'staging',
      }),
    ).toBe(true);
    expect(
      auth.can(CAPABILITY.LOGS_READ, {
        resourceKind: RESOURCE_KIND.CLUSTER,
        clusterId: CLUSTER_2_ID,
        namespace: 'staging',
      }),
    ).toBe(false);
    expect(
      auth.can(CAPABILITY.LOGS_READ, {
        resourceKind: RESOURCE_KIND.CLUSTER,
        clusterId: CLUSTER_1_ID,
        namespace: 'prod',
      }),
    ).toBe(true);
  });

  it('Class 1 & 2: filters AppSidebar & MobileBottomBar adaptively and enforces non-looping router guards for custom_policy_only users', async () => {
    // User A holds deploy:read + logs:read -> redirects to /logs (before /cicd), sees /logs, /cicd and /automation (NOT /workloads or /github)
    seedSession({ id: USER_A_ID, role: 'operator', permissions: makePersonaUserA() });
    const routerA = createAppRouter(createMemoryHistory());
    await routerA.push('/hosts');
    await routerA.isReady();
    expect(routerA.currentRoute.value.path).toBe('/logs');

    const sidebarA = mount(AppSidebar, { global: { plugins: [routerA, ui] } });
    const hrefsA = sidebarA.findAll('.sidebar-link').map((el) => el.attributes('href'));
    expect(hrefsA).toEqual(['/logs', '/cicd', '/automation']);
    expect(sidebarA.findAll('.sidebar-group')).toHaveLength(2);
    sidebarA.unmount();

    const mobileA = mount(MobileBottomBar, { global: { plugins: [routerA, ui] } });
    const mobileHrefsA = mobileA.findAll('a.mobile-bottom-link').map((el) => el.attributes('href'));
    expect(mobileHrefsA).toEqual([]);
    mobileA.unmount();

    // User B (postgres:read + redis:read) sees ONLY /databases and redirects cleanly from /, /backups and /settings -> /databases
    seedSession({ id: USER_B_ID, role: 'viewer', permissions: makePersonaUserB() });
    const routerB = createAppRouter(createMemoryHistory());
    await routerB.push('/');
    await routerB.isReady();
    expect(routerB.currentRoute.value.path).toBe('/databases');
    await routerB.push('/settings');
    expect(routerB.currentRoute.value.path).toBe('/databases');

    const sidebarB = mount(AppSidebar, { global: { plugins: [routerB, ui] } });
    expect(sidebarB.findAll('.sidebar-link').map((el) => el.attributes('href'))).toEqual(['/databases']);
    sidebarB.unmount();

    // User C (hosts:read + nginx + sysops:read + host_files:read) sees /, /hosts, /networking, /automation, /security
    seedSession({ id: USER_C_ID, role: 'operator', permissions: makePersonaUserC() });
    const routerC = createAppRouter(createMemoryHistory());
    await routerC.push('/workloads');
    await routerC.isReady();
    expect(routerC.currentRoute.value.path).toBe('/');
    const sidebarC = mount(AppSidebar, { global: { plugins: [routerC, ui] } });
    expect(sidebarC.findAll('.sidebar-link').map((el) => el.attributes('href'))).toEqual([
      '/',
      '/hosts',
      '/networking',
      '/automation',
      '/security',
    ]);
    sidebarC.unmount();

    // Adversarial: Zero-capability custom_policy_only user MUST NOT infinite-loop on router guard
    seedSession({
      id: USER_B_ID,
      role: 'viewer',
      permissions: {
        workspace_id: WS_A,
        user_id: USER_B_ID,
        base_role: 'viewer',
        is_superadmin: false,
        custom_policy_only: true,
        allowed_cluster_ids: null,
        allowed_namespaces: null,
        assigned_roles: [],
        grants: [],
        effective_capabilities: [],
      },
    });
    const routerZero = createAppRouter(createMemoryHistory());
    await routerZero.push('/hosts');
    await routerZero.isReady();
    expect(routerZero.currentRoute.value.path).toBe('/settings');
    expect(routerZero.currentRoute.value.query.tab).toBe('security');

    // Brand link falls back to /settings?tab=security when visibleNavGroups is empty
    const sidebarZero = mount(AppSidebar, { global: { plugins: [routerZero, ui] } });
    expect(sidebarZero.find('.brand-wordmark').attributes('href')).toBe('/settings?tab=security');
    sidebarZero.unmount();

    // P1 #4: Non-admin custom_policy_only user with ONLY audit:read lands cleanly on SettingsView Audit tab without bouncing
    seedSession({
      id: USER_B_ID,
      role: 'viewer',
      permissions: {
        workspace_id: WS_A,
        user_id: USER_B_ID,
        base_role: 'viewer',
        is_superadmin: false,
        custom_policy_only: true,
        allowed_cluster_ids: null,
        allowed_namespaces: null,
        assigned_roles: [],
        effective_capabilities: [CAPABILITY.AUDIT_READ],
        grants: [
          {
            effect: GRANT_EFFECT.ALLOW,
            capability: CAPABILITY.AUDIT_READ,
            resource_kind: RESOURCE_KIND.WILDCARD,
            resource_id: null,
          },
        ],
      },
    });
    const seenSettingsUrls: string[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      seenSettingsUrls.push(url);
      return jsonRes({ data: [], meta: { request_id: 'r-aud', has_more: false } });
    });
    const routerAudit = createAppRouter(createMemoryHistory());
    await routerAudit.push('/settings');
    await routerAudit.isReady();
    const auditSettingsWrap = mount(SettingsView, { global: { plugins: [routerAudit, ui] } });
    await flushPromises();
    await nextTick();
    expect(routerAudit.currentRoute.value.path).toBe('/settings');
    expect(routerAudit.currentRoute.value.query.tab).toBe('audit');
    expect(auditSettingsWrap.find('[data-testid="settings-unified-layout"]').exists()).toBe(true);
    expect(auditSettingsWrap.findAll('[role="tab"]').map((t) => t.text().trim())).toEqual(['Audit Ledger']);
    expect(seenSettingsUrls.some((u) => u.includes('/api/v1/audit'))).toBe(true);
    expect(seenSettingsUrls.some((u) => u.includes('/api/v1/settings'))).toBe(false);
    auditSettingsWrap.unmount();

    // Round-2 P1 #1 & P2 #3: Additive-mode (custom_policy_only: false) operator + audit:read routes to /settings?tab=audit,
    // and in-place switch from /settings?tab=security -> /settings?tab=audit triggers loadAdminData(); plain operator still blocked.
    seedSession({ id: USER_A_ID, role: 'operator', permissions: null });
    const routerPlainOp = createAppRouter(createMemoryHistory());
    await routerPlainOp.push('/settings?tab=audit');
    await routerPlainOp.isReady();
    expect(routerPlainOp.currentRoute.value.path).toBe('/');

    seedSession({
      id: USER_A_ID,
      role: 'operator',
      permissions: {
        workspace_id: WS_A,
        user_id: USER_A_ID,
        base_role: 'operator',
        is_superadmin: false,
        custom_policy_only: false,
        allowed_cluster_ids: null,
        allowed_namespaces: null,
        assigned_roles: [],
        effective_capabilities: [CAPABILITY.AUDIT_READ],
        grants: [
          {
            effect: GRANT_EFFECT.ALLOW,
            capability: CAPABILITY.AUDIT_READ,
            resource_kind: RESOURCE_KIND.WILDCARD,
            resource_id: null,
          },
        ],
      },
    });
    const additiveUrls: string[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      additiveUrls.push(url);
      return jsonRes({ data: [], meta: { request_id: 'r-add', has_more: false } });
    });
    const routerAdditive = createAppRouter(createMemoryHistory());
    await routerAdditive.push('/settings?tab=security');
    await routerAdditive.isReady();
    expect(routerAdditive.currentRoute.value.path).toBe('/settings');
    expect(routerAdditive.currentRoute.value.query.tab).toBe('security');

    const additiveSettingsWrap = mount(SettingsView, { global: { plugins: [routerAdditive, ui] } });
    await flushPromises();
    expect(additiveUrls.some((u) => u.includes('/api/v1/audit'))).toBe(false);

    await routerAdditive.push('/settings?tab=audit');
    await flushPromises();
    await nextTick();
    expect(routerAdditive.currentRoute.value.path).toBe('/settings');
    expect(routerAdditive.currentRoute.value.query.tab).toBe('audit');
    expect(additiveSettingsWrap.find('[data-testid="settings-unified-layout"]').exists()).toBe(true);
    expect(additiveUrls.some((u) => u.includes('/api/v1/audit'))).toBe(true);
    additiveSettingsWrap.unmount();
  });

  it('Class 1 & 2: IamRolesPanel creates & deletes custom roles with privileged warnings, Step-Up, and canonical 4-Eyes approval payloads', async () => {
    seedSession({ id: ADMIN_ID, role: 'admin', governanceMode: 'team_four_eyes' });
    const app = useAppStore();
    vi.spyOn(app, 'requestStepUp').mockResolvedValue('stepup-iam-tok-1');

    const initialRoles: IamRoleDto[] = [
      {
        id: ROLE_NGINX_ID,
        workspace_id: WS_A,
        slug: 'nginx-sysops',
        name: 'Nginx & SysOps',
        description: 'Manages vhosts and read-only sysops',
        is_builtin: false,
        capabilities: [CAPABILITY.HOSTS_READ, CAPABILITY.NGINX_READ, CAPABILITY.NGINX_WRITE],
        member_count: 2,
        created_at: '2026-12-10T00:00:00Z',
        updated_at: '2026-12-10T00:00:00Z',
      },
      {
        id: 'role-builtin-1',
        workspace_id: WS_A,
        slug: 'deploy-viewer',
        name: 'Deploy Viewer',
        description: 'Built-in preset',
        is_builtin: true,
        capabilities: [CAPABILITY.DEPLOY_READ],
        member_count: 1,
        created_at: '2026-12-10T00:00:00Z',
        updated_at: '2026-12-10T00:00:00Z',
      },
    ];

    const createCalls: { body: Record<string, unknown>; stepUp: string | null; approval: string | null }[] = [];
    const deleteCalls: { url: string; stepUp: string | null; approval: string | null }[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const headers = new Headers(init?.headers);

      if (url.includes('/api/v1/iam/roles') && method === 'GET') {
        return jsonRes({ data: initialRoles, meta: { request_id: 'r-roles' } });
      }
      if (url.includes('/api/v1/approvals') && method === 'GET') {
        return jsonRes({
          data: [
            {
              id: APPROVAL_ID,
              workspace_id: WS_A,
              action_kind: ACTION_IAM_ROLE_MUTATE,
              target_id: 'db-reader',
              payload_sha256: '',
              requested_by: 'u-other',
              approved_by: 'u-peer-admin',
              status: 'approved',
              reason: 'Approved DB reader role',
              created_at: '2026-12-10T09:50:00Z',
              decided_at: '2026-12-10T09:55:00Z',
              expires_at: '2099-01-01T00:00:00Z',
            },
          ],
          meta: { request_id: 'r-apr' },
        });
      }
      if (url.endsWith('/api/v1/iam/roles') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        createCalls.push({
          body,
          stepUp: headers.get('X-Step-Up-Token'),
          approval: headers.get('X-Approval-Request-Id'),
        });
        return jsonRes(
          {
            data: {
              id: 'role-created-1',
              workspace_id: WS_A,
              slug: body.slug,
              name: body.name,
              description: body.description ?? '',
              is_builtin: false,
              capabilities: body.capabilities,
              member_count: 0,
              created_at: '2026-12-11T00:00:00Z',
              updated_at: '2026-12-11T00:00:00Z',
            },
            meta: { request_id: 'r-create' },
          },
          201,
        );
      }
      if (url.includes(`/api/v1/iam/roles/${ROLE_NGINX_ID}`) && method === 'DELETE') {
        deleteCalls.push({
          url,
          stepUp: headers.get('X-Step-Up-Token'),
          approval: headers.get('X-Approval-Request-Id'),
        });
        return jsonRes({
          data: { deleted: true, id: ROLE_NGINX_ID, affected_members: 2 },
          meta: { request_id: 'r-del' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-default' } });
    });

    const wrapper = mount(IamRolesPanel, {
      props: { requireFourEyes: true },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    expect(wrapper.text()).toContain('Nginx & SysOps');
    expect(wrapper.text()).toContain('Built-in');
    expect(wrapper.text()).toContain('3 capabilities');

    // Open Create Role modal
    await wrapper.find('[data-testid="iam-create-role-btn"]').trigger('click');
    await nextTick();

    const modal = document.body.querySelector('[data-testid="iam-role-modal"]');
    expect(modal).not.toBeNull();
    // Privileged warning badges visible for host_shell:pty, scripts:run, k8s:secrets_manage
    expect(document.body.querySelectorAll('[data-testid="iam-privileged-badge"]').length).toBeGreaterThanOrEqual(3);

    const nameInput = document.body.querySelector<HTMLInputElement>('[data-testid="iam-role-name-input"]');
    const slugInput = document.body.querySelector<HTMLInputElement>('[data-testid="iam-role-slug-input"]');
    const descInput = document.body.querySelector<HTMLInputElement>('[data-testid="iam-role-desc-input"]');
    if (nameInput && slugInput && descInput) {
      nameInput.value = 'DB Reader';
      nameInput.dispatchEvent(new Event('input'));
      slugInput.value = 'db-reader';
      slugInput.dispatchEvent(new Event('input'));
      descInput.value = 'Read Postgres and Redis';
      descInput.dispatchEvent(new Event('input'));
    }

    const pgCheck = document.body.querySelector<HTMLInputElement>('[data-testid="iam-cap-checkbox-postgres:read"]');
    const redisCheck = document.body.querySelector<HTMLInputElement>('[data-testid="iam-cap-checkbox-redis:read"]');
    if (pgCheck) {
      pgCheck.checked = true;
      pgCheck.dispatchEvent(new Event('change'));
    }
    if (redisCheck) {
      redisCheck.checked = true;
      redisCheck.dispatchEvent(new Event('change'));
    }
    await flushPromises();

    const feBar = wrapper.findComponent(FourEyesApprovalBar);
    expect(feBar.props('actionKind')).toBe(ACTION_IAM_ROLE_MUTATE);
    expect(feBar.props('payload')).toEqual({
      capabilities: ['postgres:read', 'redis:read'],
      description: 'Read Postgres and Redis',
      name: 'DB Reader',
      slug: 'db-reader',
    });

    modal?.querySelector('form')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();

    expect(createCalls).toHaveLength(1);
    expect(createCalls[0]).toEqual({
      body: {
        slug: 'db-reader',
        name: 'DB Reader',
        description: 'Read Postgres and Redis',
        capabilities: ['postgres:read', 'redis:read'],
      },
      stepUp: 'stepup-iam-tok-1',
      approval: APPROVAL_ID,
    });

    // Built-in role delete button is disabled; custom role delete opens confirmation and submits
    const customDeleteBtn = wrapper.find(`[data-testid="iam-delete-role-btn-${ROLE_NGINX_ID}"]`);
    expect(customDeleteBtn.exists()).toBe(true);
    await customDeleteBtn.trigger('click');
    await nextTick();
    const confirmDeleteBtn = document.body.querySelector<HTMLButtonElement>('[data-testid="iam-confirm-delete-role-btn"]');
    expect(confirmDeleteBtn).not.toBeNull();
    confirmDeleteBtn?.click();
    await flushPromises();
    expect(deleteCalls).toHaveLength(1);
    expect(deleteCalls[0]?.stepUp).toBe('stepup-iam-tok-1');

    wrapper.unmount();
  });

  it('Class 1 & 2: RbacAccessTab + MemberIamPolicyDrawer edits Zero-Trust mode, roles, and live resource-scoped grants', async () => {
    seedSession({ id: ADMIN_ID, role: 'admin', governanceMode: 'solo_devops' });
    const app = useAppStore();
    vi.spyOn(app, 'requestStepUp').mockResolvedValue('stepup-policy-tok-2');

    const policySaves: { body: Record<string, unknown>; stepUp: string | null }[] = [];

    const existingPolicy: MemberIamPolicyDto = {
      user_id: USER_B_ID,
      workspace_id: WS_A,
      base_role: 'viewer',
      custom_policy_only: false,
      allowed_namespaces: null,
      allowed_cluster_ids: null,
      roles: [
        {
          id: ROLE_NGINX_ID,
          slug: 'nginx-sysops',
          name: 'Nginx & SysOps',
          capabilities: [CAPABILITY.HOSTS_READ, CAPABILITY.NGINX_READ],
          is_builtin: false,
        },
      ],
      grants: [],
    };

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const headers = new Headers(init?.headers);

      if (url.includes(`/api/v1/iam/members/${USER_B_ID}/policy`) && method === 'GET') {
        return jsonRes({ data: existingPolicy, meta: { request_id: 'r-pol' } });
      }
      if (url.includes(`/api/v1/iam/members/${USER_B_ID}/policy`) && method === 'PUT') {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        policySaves.push({ body, stepUp: headers.get('X-Step-Up-Token') });
        return jsonRes({
          data: {
            ...existingPolicy,
            custom_policy_only: Boolean(body.custom_policy_only),
            roles: existingPolicy.roles,
            grants: (body.grants as MemberIamPolicyDto['grants']) ?? [],
          },
          meta: { request_id: 'r-pol-save' },
        });
      }
      if (url.includes('/api/v1/iam/roles') && method === 'GET') {
        return jsonRes({
          data: [
            {
              id: ROLE_DEPLOY_ID,
              workspace_id: WS_A,
              slug: 'deploy-ops',
              name: 'Deploy Ops',
              description: 'App deployments',
              is_builtin: false,
              capabilities: [CAPABILITY.DEPLOY_READ, CAPABILITY.DEPLOY_TRIGGER],
              member_count: 1,
              created_at: '2026-12-10T00:00:00Z',
              updated_at: '2026-12-10T00:00:00Z',
            },
            {
              id: ROLE_NGINX_ID,
              workspace_id: WS_A,
              slug: 'nginx-sysops',
              name: 'Nginx & SysOps',
              description: 'Vhosts',
              is_builtin: false,
              capabilities: [CAPABILITY.HOSTS_READ, CAPABILITY.NGINX_READ],
              member_count: 1,
              created_at: '2026-12-10T00:00:00Z',
              updated_at: '2026-12-10T00:00:00Z',
            },
          ],
          meta: { request_id: 'r-roles' },
        });
      }
      if (url.includes('/api/v1/hosts')) {
        return jsonRes({
          data: [{ id: NODE_1_ID, hostname: 'edge-node-01', runtime_kind: 'bare_metal', status: 'online' }],
          meta: { request_id: 'r-hosts' },
        });
      }
      if (url.includes('/api/v1/clusters')) {
        return jsonRes({
          data: [{ id: CLUSTER_1_ID, name: 'prod-eks', kind: 'kubernetes', status: 'healthy' }],
          meta: { request_id: 'r-cls' },
        });
      }
      if (url.includes('/api/v1/deploy/apps')) {
        return jsonRes({
          data: [{ id: APP_1_ID, name: 'Checkout API', slug: 'checkout-api' }],
          meta: { request_id: 'r-apps' },
        });
      }
      if (url.includes('/api/v1/db-ops/connections')) {
        return jsonRes({
          data: [{ id: CONN_PG_1_ID, name: 'prod-orders-pg', db_engine: 'postgres' }],
          meta: { request_id: 'r-dbs' },
        });
      }
      if (url.includes('/api/v1/workloads/docker/stacks')) {
        return jsonRes({
          data: [{ id: 'stk-1', name: 'observability-stack', status: 'deployed' }],
          meta: { request_id: 'r-stk' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-empty' } });
    });

    const rbac = mount(RbacAccessTab, {
      props: {
        members: [
          {
            workspace_id: WS_A,
            user_id: ADMIN_ID,
            email: 'admin@local',
            display_name: 'Platform Admin',
            role: 'admin',
            totp_enabled: true,
            is_active: true,
            created_at: '2026-12-01T00:00:00Z',
          },
          {
            workspace_id: WS_A,
            user_id: USER_B_ID,
            email: 'analyst@local',
            display_name: 'DB Analyst',
            role: 'viewer',
            totp_enabled: true,
            is_active: true,
            created_at: '2026-12-01T00:00:00Z',
          },
        ],
        telegramMembers: [],
        apiKeys: [],
        loading: false,
        error: null,
        requireFourEyes: false,
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // Admin shows info badge instead of IAM edit button; non-Admin shows Permissions / IAM button
    expect(rbac.find(`[data-testid="member-iam-admin-badge-${ADMIN_ID}"]`).exists()).toBe(true);
    expect(rbac.find(`[data-testid="member-iam-btn-${ADMIN_ID}"]`).exists()).toBe(false);
    const openBtn = rbac.find(`[data-testid="member-iam-btn-${USER_B_ID}"]`);
    expect(openBtn.exists()).toBe(true);

    await openBtn.trigger('click');
    await flushPromises();
    await nextTick();

    const drawer = rbac.findComponent(MemberIamPolicyDrawer);
    expect(drawer.props('open')).toBe(true);

    // Toggle Strict Custom Policy (Zero-Trust Deny-by-Default)
    const zeroTrustToggle = document.body.querySelector<HTMLInputElement>(
      '[data-testid="iam-custom-policy-only-toggle"]',
    );
    expect(zeroTrustToggle).not.toBeNull();
    if (zeroTrustToggle) {
      zeroTrustToggle.checked = true;
      zeroTrustToggle.dispatchEvent(new Event('change'));
    }

    // Pre-assigned role from policyRes.data.roles hydrates as checked on open
    const preAssignedCheck = document.body.querySelector<HTMLInputElement>(
      '[data-testid="iam-role-checkbox-nginx-sysops"]',
    );
    expect(preAssignedCheck?.checked).toBe(true);

    // Assign custom role deploy-ops in addition to pre-assigned nginx-sysops
    const roleCheck = document.body.querySelector<HTMLInputElement>(
      '[data-testid="iam-role-checkbox-deploy-ops"]',
    );
    expect(roleCheck).not.toBeNull();
    if (roleCheck) {
      roleCheck.checked = true;
      roleCheck.dispatchEvent(new Event('change'));
    }

    // Add default grant via builder button (Allow hosts:read * -> verify added to table)
    const addGrantBtn = document.body.querySelector<HTMLButtonElement>('[data-testid="iam-add-grant-btn"]');
    expect(addGrantBtn).not.toBeNull();
    addGrantBtn?.click();
    await nextTick();
    expect(document.body.querySelector('[data-testid="iam-grants-list"]')?.textContent).toContain('Allow');

    // Save policy
    const saveBtn = document.body.querySelector<HTMLButtonElement>('[data-testid="iam-save-policy-btn"]');
    expect(saveBtn).not.toBeNull();
    saveBtn?.click();
    await flushPromises();

    expect(policySaves).toHaveLength(1);
    expect(policySaves[0]?.stepUp).toBe('stepup-policy-tok-2');
    expect(policySaves[0]?.body.custom_policy_only).toBe(true);
    expect(policySaves[0]?.body.role_ids).toEqual([ROLE_DEPLOY_ID, ROLE_NGINX_ID]);
    expect(Array.isArray(policySaves[0]?.body.grants)).toBe(true);
    expect((policySaves[0]?.body.grants as unknown[]).length).toBe(1);

    rbac.unmount();
  });

  it('Class 3: useSwrQuery deduplicates concurrent fetches, preserves data without flicker, aborts on workspace switch/unmount, skips hidden ticks, and bounds LRU at 64', async () => {
    expect(MAX_SWR_CACHE_ENTRIES).toBe(64);
    expect(DEFAULT_SWR_STALE_TIME_MS).toBe(15_000);

    seedSession({ id: ADMIN_ID, role: 'admin', workspaceId: WS_A });

    // 1. Concurrent deduplication + partial unmount preserves shared in-flight request
    let fetchCalls = 0;
    const inflightState: {
      signal: AbortSignal | null;
      resolve: ((val: string[]) => void) | null;
    } = { signal: null, resolve: null };

    const fetcher = (signal: AbortSignal): Promise<string[]> => {
      fetchCalls += 1;
      inflightState.signal = signal;
      return new Promise<string[]>((resolve, reject) => {
        signal.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')));
        inflightState.resolve = resolve;
      });
    };

    const Harness = defineComponent({
      props: { queryKey: { type: String, required: true } },
      setup(props) {
        const swr = useSwrQuery(() => props.queryKey, fetcher, { staleTimeMs: 1_000 });
        return { swr };
      },
      render() {
        return h('div', JSON.stringify(this.swr.data ?? null));
      },
    });

    const w1 = mount(Harness, { props: { queryKey: 'hosts:list' } });
    const w2 = mount(Harness, { props: { queryKey: 'hosts:list' } });
    await nextTick();

    expect(fetchCalls).toBe(1);
    expect(w1.vm.swr.isLoading.value).toBe(true);
    expect(w1.vm.swr.isValidating.value).toBe(true);

    // Unmount w1 while w2 still needs the in-flight request
    w1.unmount();
    expect(inflightState.signal?.aborted).toBe(false);

    inflightState.resolve?.(['node-1', 'node-2']);
    await flushPromises();

    expect(w2.vm.swr.data.value).toEqual(['node-1', 'node-2']);
    expect(w2.vm.swr.isLoading.value).toBe(false);
    expect(w2.vm.swr.isValidating.value).toBe(false);

    // 2. Zero-flicker background refresh + keep last good data on background error
    let failNext = true;
    const w3 = mount(
      defineComponent({
        setup() {
          const swr = useSwrQuery(
            'hosts:list',
            async () => {
              if (failNext) throw new Error('Transient 503');
              return ['node-1', 'node-2', 'node-3'];
            },
            { staleTimeMs: 100 },
          );
          return { swr };
        },
        render: () => h('div'),
      }),
    );
    // Immediately hydrated from workspace-scoped SWR cache with isLoading === false!
    expect(w3.vm.swr.data.value).toEqual(['node-1', 'node-2']);
    expect(w3.vm.swr.isLoading.value).toBe(false);

    await w3.vm.swr.refresh();
    expect(w3.vm.swr.error.value?.message).toContain('Transient 503');
    // Previous good data preserved!
    expect(w3.vm.swr.data.value).toEqual(['node-1', 'node-2']);

    failNext = false;
    await w3.vm.swr.refresh();
    expect(w3.vm.swr.error.value).toBeNull();
    expect(w3.vm.swr.data.value).toEqual(['node-1', 'node-2', 'node-3']);
    w2.unmount();
    w3.unmount();

    // 3. Workspace switch aborts previous in-flight request & prevents cross-tenant data leakage
    const auth = useAuthStore();
    const signals: AbortSignal[] = [];
    const wsKey = ref('clusters:list');
    const wsWrap = mount(
      defineComponent({
        setup() {
          const swr = useSwrQuery(
            wsKey,
            (signal) => {
              signals.push(signal);
              return new Promise<string[]>((resolve, reject) => {
                signal.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')));
                if (auth.workspaceId === WS_B) {
                  resolve(['ws-b-cluster']);
                }
              });
            },
            { staleTimeMs: 10_000 },
          );
          return { swr };
        },
        render: () => h('div'),
      }),
    );
    await nextTick();
    expect(signals).toHaveLength(1);
    expect(signals[0]?.aborted).toBe(false);

    auth.setWorkspaceId(WS_B);
    await flushPromises();
    expect(signals[0]?.aborted).toBe(true);
    expect(wsWrap.vm.swr.data.value).toEqual(['ws-b-cluster']);

    // clearSession purges SWR cache cleanly
    auth.clearSession();
    wsWrap.unmount();

    // 4. document.hidden pauses periodic refreshIntervalMs
    vi.useFakeTimers();
    seedSession({ id: ADMIN_ID, role: 'admin', workspaceId: WS_A });
    let hiddenValue = false;
    Object.defineProperty(document, 'hidden', {
      configurable: true,
      get: () => hiddenValue,
    });
    let pollCount = 0;
    const pollWrap = mount(
      defineComponent({
        setup() {
          const swr = useSwrQuery(
            'poll:metrics',
            async () => {
              pollCount += 1;
              return pollCount;
            },
            { staleTimeMs: 0, refreshIntervalMs: 1_000, revalidateOnFocus: false },
          );
          return { swr };
        },
        render: () => h('div'),
      }),
    );
    await flushPromises();
    expect(pollCount).toBe(1);

    hiddenValue = true;
    vi.advanceTimersByTime(3_000);
    await flushPromises();
    expect(pollCount).toBe(1);

    hiddenValue = false;
    vi.advanceTimersByTime(1_000);
    await flushPromises();
    expect(pollCount).toBe(2);
    pollWrap.unmount();

    // 5. Bounded 64-entry LRU eviction + invalidateSwrKey prefix
    vi.useRealTimers();
    clearAllSwrCache();
    let evictedRefetchCount = 0;
    const keyRef = ref('lru:item-0');
    const lruWrap = mount(
      defineComponent({
        setup() {
          const swr = useSwrQuery(
            keyRef,
            async () => {
              if (keyRef.value === 'lru:item-0') evictedRefetchCount += 1;
              return keyRef.value;
            },
            { staleTimeMs: 60_000 },
          );
          return { swr };
        },
        render: () => h('div'),
      }),
    );
    await flushPromises();
    expect(evictedRefetchCount).toBe(1);

    for (let i = 1; i <= MAX_SWR_CACHE_ENTRIES; i += 1) {
      keyRef.value = `lru:item-${i}`;
      await flushPromises();
    }
    // lru:item-0 should have been evicted from the 64-entry LRU cache!
    keyRef.value = 'lru:item-0';
    await flushPromises();
    expect(evictedRefetchCount).toBe(2);

    invalidateSwrKey('lru:');
    await lruWrap.vm.swr.invalidate();
    expect(evictedRefetchCount).toBe(3);
    lruWrap.unmount();

    // 6. P1 #5: Superseding refresh keeps isValidating=true after Call 1 aborts; sync throw clears loading/validating
    clearAllSwrCache();
    let callSeq = 0;
    const raceResolvers: Array<(val: string) => void> = [];
    const raceWrap = mount(
      defineComponent({
        setup() {
          const swr = useSwrQuery(
            'race:supersede',
            (signal) => {
              callSeq += 1;
              return new Promise<string>((resolve, reject) => {
                signal.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')));
                raceResolvers.push(resolve);
              });
            },
            { staleTimeMs: 0, revalidateOnFocus: false },
          );
          return { swr };
        },
        render: () => h('div'),
      }),
    );
    await nextTick();
    expect(callSeq).toBe(1);
    expect(raceWrap.vm.swr.isValidating.value).toBe(true);

    const refreshPromise = raceWrap.vm.swr.refresh();
    await nextTick();
    await Promise.resolve();
    // Call 1 aborted & entered finally, but Call 2 is still active so isValidating MUST remain true!
    expect(callSeq).toBe(2);
    expect(raceWrap.vm.swr.isValidating.value).toBe(true);
    expect(raceWrap.vm.swr.isLoading.value).toBe(true);

    raceResolvers[1]?.('call-2-fresh');
    await refreshPromise;
    await flushPromises();
    expect(raceWrap.vm.swr.data.value).toBe('call-2-fresh');
    expect(raceWrap.vm.swr.isValidating.value).toBe(false);
    expect(raceWrap.vm.swr.isLoading.value).toBe(false);
    raceWrap.unmount();

    // Sync throw inside fetcher does NOT strand isLoading/isValidating at true
    const syncThrowWrap = mount(
      defineComponent({
        setup() {
          const swr = useSwrQuery(
            'race:sync-throw',
            () => {
              throw new Error('sync boom');
            },
            { revalidateOnFocus: false },
          );
          return { swr };
        },
        render: () => h('div'),
      }),
    );
    await flushPromises();
    expect(syncThrowWrap.vm.swr.error.value?.message).toBe('sync boom');
    expect(syncThrowWrap.vm.swr.isLoading.value).toBe(false);
    expect(syncThrowWrap.vm.swr.isValidating.value).toBe(false);
    syncThrowWrap.unmount();

    // 7. Round-2 P2 #4: mutate(..., { revalidate: false }) aborts & discards an older in-flight fetch response
    clearAllSwrCache();
    const mutateRaceState: {
      signal: AbortSignal | null;
      resolve: ((val: string) => void) | null;
    } = { signal: null, resolve: null };
    const mutateRaceWrap = mount(
      defineComponent({
        setup() {
          const swr = useSwrQuery(
            'race:mutate-cancel',
            (signal) => {
              mutateRaceState.signal = signal;
              return new Promise<string>((resolve) => {
                // Intentionally ignore AbortSignal to verify stale settlement STILL cannot overwrite cache!
                mutateRaceState.resolve = resolve;
              });
            },
            { staleTimeMs: 60_000, revalidateOnFocus: false },
          );
          return { swr };
        },
        render: () => h('div'),
      }),
    );
    await nextTick();
    expect(mutateRaceWrap.vm.swr.isValidating.value).toBe(true);
    expect(mutateRaceState.signal?.aborted).toBe(false);

    await mutateRaceWrap.vm.swr.mutate('optimistic-val', { revalidate: false });
    expect(mutateRaceState.signal?.aborted).toBe(true);
    expect(mutateRaceWrap.vm.swr.data.value).toBe('optimistic-val');
    expect(mutateRaceWrap.vm.swr.isLoading.value).toBe(false);
    expect(mutateRaceWrap.vm.swr.isValidating.value).toBe(false);

    // Late resolution of the superseded in-flight promise MUST NOT overwrite optimistic data or cache
    mutateRaceState.resolve?.('stale-late-response');
    await flushPromises();
    expect(mutateRaceWrap.vm.swr.data.value).toBe('optimistic-val');
    mutateRaceWrap.unmount();

    const mutateCheckWrap = mount(
      defineComponent({
        setup() {
          const swr = useSwrQuery(
            'race:mutate-cancel',
            async () => 'should-not-refetch',
            { staleTimeMs: 60_000, revalidateOnFocus: false },
          );
          return { swr };
        },
        render: () => h('div'),
      }),
    );
    await flushPromises();
    expect(mutateCheckWrap.vm.swr.data.value).toBe('optimistic-val');
    mutateCheckWrap.unmount();
  });

  it('Class 2: handles fetchPermissions graceful fallback, IamRolesPanel group select-all/clear + 403 APPROVAL_REQUIRED input retention, and Admin drawer notice', async () => {
    const auth = useAuthStore();
    seedSession({ id: USER_A_ID, role: 'operator', workspaceId: WS_A });

    // Legacy mock returning array [] degrades cleanly without corrupting permissions
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/api/v1/auth/me/permissions')) {
        return jsonRes({ data: [], meta: { request_id: 'r-legacy' } });
      }
      return jsonRes({ data: {}, meta: { request_id: 'r-x' } });
    });
    expect(await auth.fetchPermissions()).toBeNull();
    expect(auth.permissions).toBeNull();
    expect(auth.can(CAPABILITY.HOSTS_READ)).toBe(true);
    expect(auth.can(CAPABILITY.IAM_MANAGE)).toBe(false);

    // Real EffectivePermissionsDto hydrates cleanly
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/api/v1/auth/me/permissions')) {
        return jsonRes({ data: makePersonaUserB(), meta: { request_id: 'r-perms' } });
      }
      return jsonRes({ data: {}, meta: { request_id: 'r-x' } });
    });
    const hydrated = await auth.fetchPermissions();
    expect(hydrated?.custom_policy_only).toBe(true);
    expect(auth.can(CAPABILITY.HOSTS_READ)).toBe(false);
    expect(auth.can(CAPABILITY.POSTGRES_READ, { resourceKind: RESOURCE_KIND.DB_CONNECTION, resourceId: CONN_PG_1_ID })).toBe(true);

    // IamRolesPanel group Select all / Clear + 403 APPROVAL_REQUIRED preserves inputs
    seedSession({ id: ADMIN_ID, role: 'admin', governanceMode: 'team_four_eyes' });
    const app = useAppStore();
    vi.spyOn(app, 'requestStepUp').mockResolvedValue('stepup-403-test');
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.endsWith('/api/v1/iam/roles') && method === 'POST') {
        return jsonRes(
          {
            error: {
              code: 'APPROVAL_REQUIRED',
              message: '4-Eyes approval X-Approval-Request-Id required for iam.role.mutate',
              request_id: 'r-403',
            },
          },
          403,
        );
      }
      return jsonRes({ data: [], meta: { request_id: 'r-empty' } });
    });

    const rolesWrap = mount(IamRolesPanel, {
      props: { requireFourEyes: false },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    await rolesWrap.find('[data-testid="iam-create-role-btn"]').trigger('click');
    await nextTick();

    const nameInput = document.body.querySelector<HTMLInputElement>('[data-testid="iam-role-name-input"]');
    const slugInput = document.body.querySelector<HTMLInputElement>('[data-testid="iam-role-slug-input"]');
    if (nameInput && slugInput) {
      // P1 #6: trailing hyphen/underscore stripped on derivation & rejected on manual slug input
      nameInput.value = 'Nginx Guard---';
      nameInput.dispatchEvent(new Event('input'));
      await nextTick();
      expect(slugInput.value).toBe('nginx-guard');

      slugInput.value = 'bad-slug-';
      slugInput.dispatchEvent(new Event('input'));
      await nextTick();
      expect(slugInput.getAttribute('aria-invalid')).toBe('true');

      nameInput.value = 'Nginx Guard';
      nameInput.dispatchEvent(new Event('input'));
      slugInput.value = 'nginx-guard';
      slugInput.dispatchEvent(new Event('input'));
    }
    const selectAllBtn = document.body.querySelector<HTMLButtonElement>('[data-testid="iam-group-select-all-docker-compose"]');
    const clearBtn = document.body.querySelector<HTMLButtonElement>('[data-testid="iam-group-clear-docker-compose"]');
    selectAllBtn?.click();
    await nextTick();
    expect(document.body.querySelector<HTMLInputElement>('[data-testid="iam-cap-checkbox-docker:exec"]')?.checked).toBe(true);
    clearBtn?.click();
    await nextTick();
    expect(document.body.querySelector<HTMLInputElement>('[data-testid="iam-cap-checkbox-docker:exec"]')?.checked).toBe(false);

    // Select a capability and submit -> 403 APPROVAL_REQUIRED reveals FourEyesApprovalBar while keeping nameInput value
    const selectDbBtn = document.body.querySelector<HTMLButtonElement>('[data-testid="iam-group-select-all-databases"]');
    selectDbBtn?.click();
    await nextTick();
    document.body.querySelector('[data-testid="iam-role-modal"] form')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();

    expect(document.body.querySelector('[data-testid="four-eyes-approval-bar"]')).not.toBeNull();
    expect(document.body.querySelector<HTMLInputElement>('[data-testid="iam-role-name-input"]')?.value).toBe('Nginx Guard');
    rolesWrap.unmount();

    // MemberIamPolicyDrawer opened directly for an Admin shows full-access notice and hides Save button
    const adminDrawer = mount(MemberIamPolicyDrawer, {
      props: {
        open: true,
        member: {
          workspace_id: WS_A,
          user_id: ADMIN_ID,
          email: 'admin@local',
          display_name: 'Admin',
          role: 'admin',
          totp_enabled: true,
          is_active: true,
          created_at: '2026-12-01T00:00:00Z',
        },
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await nextTick();
    expect(document.body.querySelector('[data-testid="iam-admin-full-access-notice"]')).not.toBeNull();
    expect(document.body.querySelector('[data-testid="iam-save-policy-btn"]')).toBeNull();
    adminDrawer.unmount();
  });
});
