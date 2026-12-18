import { nextTick } from 'vue';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import ui from '@nuxt/ui/vue-plugin';
import {
  ACTION_HOST_IP_BANLIST_MUTATE,
  canonicalJsonStringify,
  computeCanonicalSha256Hex,
  formatApprovalActionLabel,
} from '@/api/approvals';
import {
  ACTION_DB_SESSION_SIGNAL,
  DB_ACCESS_MODE,
  DB_CONN_STATUS,
  DB_ENGINE,
  DB_TLS_MODE,
  type DbConnectionDto,
} from '@/api/dbOps';
import {
  FLEET_PACKAGES_OP_KIND,
  REGISTRY_AUTH_KIND,
  REGISTRY_V2_RESULT_KIND,
  REGISTRY_V2_SOURCE_KIND,
  SYSTEMD_ACTION,
} from '@/api/cicd';
import { GOVERNANCE_MODE } from '@/api/governance';
import { NET_PROBE_KIND, TCP_SOCKET_STATE } from '@/api/hostDiagnostics';
import {
  HOSTS_PAGE_MAX_LIMIT,
  listAllWorkspaceHosts,
  listHosts,
  type HostSummaryDto,
} from '@/api/hosts';
import {
  CAPABILITY,
  GRANT_EFFECT,
  RESOURCE_KIND,
  ROUTE_CAPABILITY_MAP,
  type EffectivePermissionsDto,
} from '@/api/iam';
import {
  IP_BAN_ACTION,
  SECOPS_CATEGORY,
  SECOPS_SEVERITY,
  buildHostIpBanlistApprovalPayload,
  normalizeIpAddrClient,
  validateBanlistIpClient,
  type AuthIntrusionRadarSnapshot,
  type SecOpsOverviewDto,
} from '@/api/secops';
import { clearAllSwrCache } from '@/composables/useSwrQuery';
import BaseIcon from '@/components/common/BaseIcon.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import AppSidebar from '@/components/layout/AppSidebar.vue';
import CommandPaletteModal from '@/components/layout/CommandPaletteModal.vue';
import MobileBottomBar from '@/components/layout/MobileBottomBar.vue';
import FleetSysOpsTab from '@/components/automation/FleetSysOpsTab.vue';
import AutomationView from '@/views/AutomationView.vue';
import BackupsView from '@/views/BackupsView.vue';
import CicdCenterView from '@/views/CicdCenterView.vue';
import DatabasesCenterView from '@/views/DatabasesCenterView.vue';
import NetworkingCenterView from '@/views/NetworkingCenterView.vue';
import SecurityCenterView from '@/views/SecurityCenterView.vue';
import { CANONICAL_ROUTES, createAppRouter, findFirstPermittedRoute } from '@/router';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore, type WorkspaceRole } from '@/stores/authStore';

const WS_ID = '12121212-aaaa-4bbb-8ccc-000000000001';
const NODE_1 = '11111111-1111-4111-8111-111111111101';
const NODE_2 = '11111111-1111-4111-8111-111111111102';
const NODE_3 = '11111111-1111-4111-8111-111111111103';
const CLUSTER_1 = '22222222-2222-4222-8222-222222222201';
const PG_CONN_ID = '33333333-3333-4333-8333-333333333301';
const REDIS_CONN_ID = '33333333-3333-4333-8333-333333333302';
const APPROVAL_UUID = '44444444-4444-4444-8444-444444444401';
const ADMIN_ID = '55555555-5555-4555-8555-555555555501';
const USER_A_ID = '55555555-5555-4555-8555-555555555502';
const USER_B_ID = '55555555-5555-4555-8555-555555555503';
const USER_C_ID = '55555555-5555-4555-8555-555555555504';
const USER_D_ID = '55555555-5555-4555-8555-555555555505';

const SYNTH_JWT = ['jwt', 'stage12', 'command', 'suite'].join('-');
const SYNTH_STEPUP = ['totp', 'stage12', 'stepup', 'valid'].join('-');
const SYNTH_REG_ENDPOINT = ['http', '://', '192.168.100.133', ':5000'].join('');
const SYNTH_OFFENDER_IP = ['198', '51', '100', '77'].join('.');

function jsonRes(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function seedSession(opts: {
  id?: string;
  role?: WorkspaceRole;
  governanceMode?: 'solo_devops' | 'team_four_eyes';
  permissions?: EffectivePermissionsDto | null;
} = {}): void {
  const role = opts.role ?? 'admin';
  const govMode = opts.governanceMode ?? GOVERNANCE_MODE.SOLO_DEVOPS;
  const auth = useAuthStore();
  auth.setSession(SYNTH_JWT, {
    id: opts.id ?? ADMIN_ID,
    email: `${role}@local`,
    display_name: role === 'admin' ? 'Platform Admin' : 'Scoped Operator',
    role,
    workspace_id: WS_ID,
    totp_enabled: true,
    is_superadmin: false,
    governance_mode: govMode,
    active_admin_count: govMode === GOVERNANCE_MODE.TEAM_FOUR_EYES ? 2 : 1,
    workspaces: [
      {
        id: WS_ID,
        name: 'Primary Ops',
        role,
        governance_mode: govMode,
        active_admin_count: govMode === GOVERNANCE_MODE.TEAM_FOUR_EYES ? 2 : 1,
      },
    ],
  });
  auth.setPermissions(opts.permissions ?? null);
}

function makeCustomPerms(
  userId: string,
  capabilities: readonly (typeof CAPABILITY)[keyof typeof CAPABILITY][],
  baseRole: WorkspaceRole = 'operator',
): EffectivePermissionsDto {
  return {
    workspace_id: WS_ID,
    user_id: userId,
    base_role: baseRole,
    is_superadmin: false,
    custom_policy_only: true,
    allowed_cluster_ids: null,
    allowed_namespaces: null,
    assigned_roles: [],
    effective_capabilities: [...capabilities],
    grants: capabilities.map((capability) => ({
      effect: GRANT_EFFECT.ALLOW,
      capability,
      resource_kind: RESOURCE_KIND.WILDCARD,
      resource_id: null,
    })),
  };
}

function makeHost(id: string, hostname: string, ipAddress = '10.10.10.10'): HostSummaryDto {
  return {
    id,
    workspace_id: WS_ID,
    cluster_id: null,
    hostname,
    runtime_kind: 'kubernetes',
    status: 'online',
    agent_version: '0.12.0',
    os_arch: 'linux/amd64',
    host_shell_enabled: false,
    sysops_enabled: true,
    last_heartbeat_at: '2026-12-18T10:00:00Z',
    checked_at: '2026-12-18T10:00:00Z',
    metadata: { ip_address: ipAddress },
    tunnel_connected: true,
    tunnel_rtt_ms: 3,
    dropped_logs_total: 0,
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-18T10:00:00Z',
  };
}

function makePgConn(): DbConnectionDto {
  return {
    id: PG_CONN_ID,
    workspace_id: WS_ID,
    node_id: NODE_1,
    name: 'prod-pg16',
    db_engine: DB_ENGINE.POSTGRES,
    access_mode: DB_ACCESS_MODE.DOCKER_CONTAINER,
    container_name: 'postgres-prod-01',
    host: '127.0.0.1',
    port: 5432,
    database_name: 'app_prod',
    username: 'postgres',
    has_password: true,
    password_key_version: 1,
    tls_mode: DB_TLS_MODE.PREFER,
    read_only_only: false,
    last_inspected_at: '2026-12-18T10:00:00Z',
    last_status: DB_CONN_STATUS.HEALTHY,
    last_error: null,
    created_by: ADMIN_ID,
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-18T10:00:00Z',
  };
}

function makeRedisConn(): DbConnectionDto {
  return {
    id: REDIS_CONN_ID,
    workspace_id: WS_ID,
    node_id: NODE_1,
    name: 'prod-redis8',
    db_engine: DB_ENGINE.REDIS,
    access_mode: DB_ACCESS_MODE.DOCKER_CONTAINER,
    container_name: 'redis-cache-01',
    host: '127.0.0.1',
    port: 6379,
    database_name: '0',
    username: null,
    has_password: true,
    password_key_version: 1,
    tls_mode: DB_TLS_MODE.DISABLE,
    read_only_only: false,
    last_inspected_at: '2026-12-18T10:00:00Z',
    last_status: DB_CONN_STATUS.HEALTHY,
    last_error: null,
    created_by: ADMIN_ID,
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-18T10:00:00Z',
  };
}

function makeSecOpsOverview(): SecOpsOverviewDto {
  return {
    score: 82,
    grade: 'B',
    nodes: [
      {
        node_id: NODE_1,
        hostname: 'k8smater',
        status: 'online',
        score: 88,
        grade: 'B',
        hardening_persisted: true,
        active_ip_bans: 1,
        security_upgradable: 3,
        reboot_required: false,
        privileged_containers: [],
        cis_checks: [
          {
            check_id: 'CIS-5.2.8',
            category: SECOPS_CATEGORY.LINUX_SSH,
            severity: SECOPS_SEVERITY.WARNING,
            title: 'PermitRootLogin should be prohibit-password or no',
            detail: 'Detected PermitRootLogin prohibit-password with 3 pending security patches.',
            remediation_hint: 'Run Fleet Security Patch in Automation -> Fleet SysOps.',
          },
          {
            check_id: 'CIS-3.5.1',
            category: SECOPS_CATEGORY.FIREWALL_PERSISTENCE,
            severity: SECOPS_SEVERITY.PASS,
            title: 'Netfilter hardening policy persisted at 0600',
            detail: 'K8SAGENTS chains verified active across IPv4 and IPv6.',
            remediation_hint: 'No action required.',
          },
        ],
      },
      {
        node_id: NODE_2,
        hostname: 'swarm-edge-02',
        status: 'online',
        score: 76,
        grade: 'C',
        hardening_persisted: false,
        active_ip_bans: 0,
        security_upgradable: 5,
        reboot_required: true,
        privileged_containers: ['debug-netshoot'],
        cis_checks: [
          {
            check_id: 'CIS-5.4.1',
            category: SECOPS_CATEGORY.DOCKER_RUNTIME,
            severity: SECOPS_SEVERITY.CRITICAL,
            title: 'Privileged container running on host',
            detail: 'Container debug-netshoot runs with --privileged.',
            remediation_hint: 'Recreate container with dropped Linux capabilities.',
          },
        ],
      },
    ],
    k8s_findings: [
      {
        cluster_id: CLUSTER_1,
        cluster_name: 'prod-k8s-primary',
        status: 'healthy',
        privileged_pods_count: 1,
        pods_missing_limits_count: 2,
        dangerous_rbac_bindings_count: 1,
        findings: [
          {
            check_id: 'K8S-PSS-001',
            category: SECOPS_CATEGORY.KUBERNETES_PSS,
            severity: SECOPS_SEVERITY.CRITICAL,
            title: 'Privileged Pod detected in app-prod',
            detail: 'Pod legacy-exporter mounts hostPath / and sets privileged: true.',
            remediation_hint: 'Enforce Pod Security Standards restricted profile on namespace.',
          },
          {
            check_id: 'K8S-RBAC-002',
            category: SECOPS_CATEGORY.KUBERNETES_RBAC,
            severity: SECOPS_SEVERITY.WARNING,
            title: 'Wildcard ClusterRoleBinding to default ServiceAccount',
            detail: 'Binding ops-legacy grants cluster-admin to default SA.',
            remediation_hint: 'Replace with namespace-scoped least-privilege RoleBinding.',
          },
        ],
      },
    ],
    open_critical_incidents: 1,
    drifted_baselines: 0,
    expiring_certs: 0,
    warnings: ['node offline-standby-03 timed out during live CIS posture RPC (2000ms)'],
    scanned_at: '2026-12-18T10:00:00Z',
  };
}

function makeIntrusionRadar(): AuthIntrusionRadarSnapshot {
  return {
    failed_attempts_total: 412,
    accepted_logins_total: 18,
    offenders: [
      {
        source_ip: SYNTH_OFFENDER_IP,
        failed_count: 194,
        targeted_users_redacted: ['root', 'admin'],
        last_seen: '2026-12-18T09:58:00Z',
        currently_banned: false,
      },
    ],
    active_bans: [
      {
        ip: '203.0.113.99',
        reason: 'Credential stuffing',
        created_at: '2026-12-18T08:00:00Z',
        expires_at: '2026-12-19T08:00:00Z',
      },
    ],
    sources_scanned: ['journald:sshd', '/var/log/auth.log'],
    truncated: false,
  };
}

describe('Stage 12 — Full DevSecOps & DevOps Command Suite UI (3-Class Real-Mounted Vitest Matrix)', () => {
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
    document.body.innerHTML = '';
  });

  // =========================================================================
  // 1. Router (14 Canonical Routes), 3-Group AppSidebar, MobileBottomBar,
  //    BaseIcon ('backups' -> hard-drive) & CommandPaletteModal IAM Filtering
  // =========================================================================

  it('Class 1 & 2 (Navigation Shell & 4-Persona Isolation): locks 14 canonical routes, 3 sidebar groups, distinct icons, dynamic MobileBottomBar, and zero-leak Cmd+K filtering', async () => {
    expect(CANONICAL_ROUTES).toHaveLength(14);
    expect(CANONICAL_ROUTES).toEqual([
      '/login',
      '/',
      '/hosts',
      '/workloads',
      '/networking',
      '/databases',
      '/logs',
      '/github',
      '/cicd',
      '/automation',
      '/security',
      '/alerts',
      '/backups',
      '/settings',
    ]);
    expect(ROUTE_CAPABILITY_MAP['/github']).toEqual([CAPABILITY.GITHUB_MANAGE]);
    expect(ROUTE_CAPABILITY_MAP['/backups']).toEqual([CAPABILITY.BACKUPS_READ]);
    expect(ROUTE_CAPABILITY_MAP['/databases']).toEqual([
      CAPABILITY.POSTGRES_READ,
      CAPABILITY.REDIS_READ,
      CAPABILITY.DB_CONNECTIONS_MANAGE,
    ]);
    expect(ROUTE_CAPABILITY_MAP['/networking']).toEqual([
      CAPABILITY.NGINX_READ,
      CAPABILITY.HOSTS_READ,
      CAPABILITY.SYSOPS_READ,
    ]);
    expect(ROUTE_CAPABILITY_MAP['/cicd']).toEqual([
      CAPABILITY.DEPLOY_READ,
      CAPABILITY.DOCKER_READ,
    ]);
    expect(ROUTE_CAPABILITY_MAP['/security']).toEqual([
      CAPABILITY.HOSTS_READ,
      CAPABILITY.SYSOPS_READ,
      CAPABILITY.ALERTS_READ,
      CAPABILITY.K8S_READ,
    ]);
    expect(ROUTE_CAPABILITY_MAP['/automation']).toContain(CAPABILITY.SYSOPS_READ);
    expect(formatApprovalActionLabel(ACTION_HOST_IP_BANLIST_MUTATE)).toBe('Mutate Host IP Banlist');
    expect(formatApprovalActionLabel(ACTION_DB_SESSION_SIGNAL)).toBe('Signal PostgreSQL Session');

    // Distinct offline icons for 'backups' (hard-drive) vs 'database' (database) with zero network fetches
    const iconFetchSpy = vi.spyOn(globalThis, 'fetch');
    const backupsIcon = mount(BaseIcon, { props: { name: 'backups', size: 16 } });
    const dbIcon = mount(BaseIcon, { props: { name: 'database', size: 16 } });
    expect(backupsIcon.find('svg').exists()).toBe(true);
    expect(dbIcon.find('svg').exists()).toBe(true);
    expect(backupsIcon.html()).not.toBe(dbIcon.html());
    backupsIcon.unmount();
    dbIcon.unmount();
    expect(iconFetchSpy).not.toHaveBeenCalled();

    // Admin sees 3 clear sidebar groups & all 13 operational routes
    seedSession({ id: ADMIN_ID, role: 'admin' });
    const routerAdmin = createAppRouter(createMemoryHistory());
    await routerAdmin.push('/security');
    await routerAdmin.isReady();

    const sidebarAdmin = mount(AppSidebar, { global: { plugins: [routerAdmin, ui] } });
    expect(sidebarAdmin.findAll('.sidebar-group-label').map((el) => el.text().trim())).toEqual([
      'Operations',
      'DevOps & Delivery',
      'DevSecOps & Governance',
    ]);
    expect(sidebarAdmin.findAll('.sidebar-link').map((el) => el.attributes('href'))).toEqual([
      '/',
      '/hosts',
      '/workloads',
      '/networking',
      '/databases',
      '/logs',
      '/github',
      '/cicd',
      '/automation',
      '/security',
      '/alerts',
      '/backups',
      '/settings',
    ]);
    sidebarAdmin.unmount();

    // MobileBottomBar dynamically highlights More on non-pinned operational screens (e.g. /security, /networking, /databases, /cicd)
    const mobileBar = mount(MobileBottomBar, { global: { plugins: [routerAdmin, ui] } });
    for (const nonPinned of ['/security', '/networking', '/databases', '/cicd']) {
      await routerAdmin.push(nonPinned);
      await nextTick();
      expect(mobileBar.find('button[aria-label="More navigation"]').classes()).toContain('is-active');
    }
    await routerAdmin.push('/hosts');
    await nextTick();
    expect(mobileBar.find('button[aria-label="More navigation"]').classes()).not.toContain('is-active');
    mobileBar.unmount();

    // Persona A (deploy:* + logs:read): redirects /hosts -> /logs (keeping /logs BEFORE /cicd), zero leaked links in Sidebar & Cmd+K
    const cmdFetchUrls: string[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      cmdFetchUrls.push(String(input));
      return jsonRes({ data: [], meta: { request_id: 'r-cmd' } });
    });

    seedSession({
      id: USER_A_ID,
      role: 'operator',
      permissions: makeCustomPerms(USER_A_ID, [
        CAPABILITY.DEPLOY_READ,
        CAPABILITY.DEPLOY_WRITE,
        CAPABILITY.DEPLOY_TRIGGER,
        CAPABILITY.LOGS_READ,
      ]),
    });
    const authA = useAuthStore();
    expect(findFirstPermittedRoute((caps) => authA.canAny(caps))).toBe('/logs');
    const routerA = createAppRouter(createMemoryHistory());
    await routerA.push('/hosts');
    await routerA.isReady();
    expect(routerA.currentRoute.value.path).toBe('/logs');

    const sidebarA = mount(AppSidebar, { global: { plugins: [routerA, ui] } });
    expect(sidebarA.findAll('.sidebar-link').map((el) => el.attributes('href'))).toEqual([
      '/logs',
      '/cicd',
      '/automation',
    ]);
    sidebarA.unmount();

    const paletteA = mount(CommandPaletteModal, {
      props: { open: true },
      global: { plugins: [routerA, ui] },
      attachTo: document.body,
    });
    await flushPromises();
    await nextTick();
    const paletteTextA = document.body.textContent ?? '';
    expect(paletteTextA).toContain('Logs & Traces');
    expect(paletteTextA).toContain('CI/CD & Registries');
    expect(paletteTextA).toContain('Automation & Fleet');
    expect(paletteTextA).not.toContain('Security & Threat');
    expect(paletteTextA).not.toContain('Ingress & Network');
    expect(paletteTextA).not.toContain('Databases & Cache');
    expect(paletteTextA).not.toContain('GitHub & GitOps');
    expect(paletteTextA).not.toContain('Backups & DR');
    expect(paletteTextA).not.toContain('Settings & IAM');
    expect(cmdFetchUrls).toEqual([]);
    paletteA.unmount();

    // Persona B (postgres:read + redis:read): sees ONLY /databases in Sidebar & Cmd+K; /backups & /security redirect to /databases
    seedSession({
      id: USER_B_ID,
      role: 'viewer',
      permissions: makeCustomPerms(USER_B_ID, [CAPABILITY.POSTGRES_READ, CAPABILITY.REDIS_READ], 'viewer'),
    });
    const routerB = createAppRouter(createMemoryHistory());
    await routerB.push('/backups');
    await routerB.isReady();
    expect(routerB.currentRoute.value.path).toBe('/databases');
    await routerB.push('/security');
    expect(routerB.currentRoute.value.path).toBe('/databases');

    const sidebarB = mount(AppSidebar, { global: { plugins: [routerB, ui] } });
    expect(sidebarB.findAll('.sidebar-link').map((el) => el.attributes('href'))).toEqual(['/databases']);
    sidebarB.unmount();

    // Persona C (github:manage + deploy:read): lands on /github, sees strictly /github, /cicd, /automation
    seedSession({
      id: USER_C_ID,
      role: 'operator',
      permissions: makeCustomPerms(USER_C_ID, [CAPABILITY.GITHUB_MANAGE, CAPABILITY.DEPLOY_READ]),
    });
    const routerC = createAppRouter(createMemoryHistory());
    await routerC.push('/networking');
    await routerC.isReady();
    expect(routerC.currentRoute.value.path).toBe('/github');

    const sidebarC = mount(AppSidebar, { global: { plugins: [routerC, ui] } });
    expect(sidebarC.findAll('.sidebar-link').map((el) => el.attributes('href'))).toEqual([
      '/github',
      '/cicd',
      '/automation',
    ]);
    sidebarC.unmount();

    // Persona D (sysops:read only): sees /hosts, /networking, /automation, /security (zero DB/Backup/GitHub/CI/CD/Settings leaks)
    seedSession({
      id: USER_D_ID,
      role: 'operator',
      permissions: makeCustomPerms(USER_D_ID, [CAPABILITY.SYSOPS_READ]),
    });
    const routerD = createAppRouter(createMemoryHistory());
    await routerD.push('/security');
    await routerD.isReady();
    expect(routerD.currentRoute.value.path).toBe('/security');

    const sidebarD = mount(AppSidebar, { global: { plugins: [routerD, ui] } });
    expect(sidebarD.findAll('.sidebar-link').map((el) => el.attributes('href'))).toEqual([
      '/hosts',
      '/networking',
      '/automation',
      '/security',
    ]);
    sidebarD.unmount();
  });

  // =========================================================================
  // 2. SecurityCenterView: CIS Posture + Intrusion Radar (v22 & LES-030) +
  //    K8s PSS/RBAC + Partial-Failure warnings[]
  // =========================================================================

  it('Class 1, 2 & 3 (SecurityCenterView): mounts CIS Posture, partial warnings[], v22 Intrusion Ban/Unban with LES-030 sync nulling, and K8s PSS/RBAC tab', async () => {
    seedSession({
      id: ADMIN_ID,
      role: 'admin',
      governanceMode: GOVERNANCE_MODE.TEAM_FOUR_EYES,
    });
    const app = useAppStore();
    vi.spyOn(app, 'requestStepUp').mockResolvedValue(SYNTH_STEPUP);

    const banRequests: Array<{ body: Record<string, unknown>; stepUp: string | null; approval: string | null }> = [];
    const seenSignals: AbortSignal[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      if (init?.signal) seenSignals.push(init.signal);
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();

      if (url.includes('/api/v1/secops/overview')) {
        return jsonRes({ data: makeSecOpsOverview(), meta: { request_id: 'r-sec-ov' } });
      }
      if (url.includes('/api/v1/hosts') && url.includes('/secops/intrusion-radar')) {
        return jsonRes({ data: makeIntrusionRadar(), meta: { request_id: 'r-radar' } });
      }
      if (url.includes('/api/v1/hosts') && url.includes('/secops/ip-banlist') && method === 'POST') {
        const headers = new Headers(init?.headers);
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        banRequests.push({
          body,
          stepUp: headers.get('X-Step-Up-Token'),
          approval: headers.get('X-Approval-Request-Id'),
        });
        const isBan = body.action === IP_BAN_ACTION.BAN;
        return jsonRes({
          data: {
            action: body.action,
            ip: body.ip,
            chain_synced: true,
            persisted: true,
            active_bans: isBan
              ? [
                  ...makeIntrusionRadar().active_bans,
                  {
                    ip: String(body.ip),
                    reason: (body.reason as string | null) ?? null,
                    created_at: '2026-12-18T10:02:00Z',
                    expires_at: '2026-12-19T10:02:00Z',
                  },
                ]
              : [],
          },
          meta: { request_id: 'r-ban' },
        });
      }
      if (url.includes('/capability-leases')) {
        return jsonRes({ data: [], meta: { request_id: 'r-leases' } });
      }
      if (url.includes('/api/v1/approvals')) {
        return jsonRes({ data: [], meta: { request_id: 'r-apr' } });
      }
      if (url.includes('/api/v1/hosts')) {
        return jsonRes({ data: [makeHost(NODE_1, 'k8smater'), makeHost(NODE_2, 'swarm-edge-02')], meta: { request_id: 'r-h' } });
      }
      if (url.includes('/api/v1/clusters')) {
        return jsonRes({ data: [], meta: { request_id: 'r-c' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-def' } });
    });

    const router = createAppRouter(createMemoryHistory());
    await router.push('/security');
    await router.isReady();

    const wrapper = mount(SecurityCenterView, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();
    await nextTick();

    // Posture KPIs, partial warning isolation, node cards, and Zero-SSH Fleet Patch shortcut
    expect(wrapper.find('[data-testid="security-center-view"]').exists()).toBe(true);
    expect(wrapper.text()).toContain('82/100 (B)');
    expect(wrapper.find('[data-testid="secops-warnings-banner"]').text()).toContain('offline-standby-03');
    expect(wrapper.find('[data-testid="secops-node-card-k8smater"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="secops-node-card-swarm-edge-02"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="secops-shortcut-fleet-patch"]').attributes('href')).toBe(
      '/automation?tab=fleet-sysops',
    );

    // Switch to Intrusion Radar & IP Quarantine tab
    const tabs = wrapper.findAll('.underline-tabs [role="tab"]');
    const intrusionTab = tabs.find((t) => t.text().includes('Intrusion Radar'))!;
    await intrusionTab.trigger('click');
    await flushPromises();
    await nextTick();

    expect(wrapper.find('[data-testid="intrusion-offenders-table"]').text()).toContain(SYNTH_OFFENDER_IP);

    // Fill exact v22 vector inputs and verify canonical SHA-256 parity
    const ipInput = wrapper.find<HTMLInputElement>('[data-testid="ban-ip-input"]');
    const reasonInput = wrapper.find<HTMLInputElement>('[data-testid="ban-reason-input"]');
    await ipInput.setValue(SYNTH_OFFENDER_IP);
    await reasonInput.setValue('SSH brute-force threshold exceeded');
    await flushPromises();
    await nextTick();

    const banBar = wrapper.findComponent(FourEyesApprovalBar);
    const v22Payload = banBar.props('payload') as Record<string, unknown>;
    expect(canonicalJsonStringify(v22Payload)).toBe(
      `{"action":"ban","ip":"${SYNTH_OFFENDER_IP}","node_id":"${NODE_1}","reason":"SSH brute-force threshold exceeded","ttl_secs":86400}`,
    );
    expect(await computeCanonicalSha256Hex(v22Payload)).toBe(
      '8103fa6dab3acf06ba9c9cd92c6f99d1e550245c903c738b79c29d50a6162a1c',
    );
    expect(banBar.props('payloadSha256')).toBe(
      '8103fa6dab3acf06ba9c9cd92c6f99d1e550245c903c738b79c29d50a6162a1c',
    );

    // Class 3 (LES-030): synchronous nulling before deferred WebCrypto digest resolves
    const digestBox: { resolve: ((buf: ArrayBuffer) => void) | null } = { resolve: null };
    const origDigest = globalThis.crypto.subtle.digest.bind(globalThis.crypto.subtle);
    const digestSpy = vi.spyOn(globalThis.crypto.subtle, 'digest').mockImplementation(
      () => new Promise<ArrayBuffer>((resolve) => { digestBox.resolve = resolve; }),
    );
    await reasonInput.setValue('Updated audit reason');
    // Immediately after synchronous input change, stale payload & sha256 MUST be null!
    expect(banBar.props('payload')).toBeNull();
    expect(banBar.props('payloadSha256')).toBeNull();
    digestSpy.mockImplementation(origDigest);
    digestBox.resolve?.(new Uint8Array(32).buffer);
    await reasonInput.setValue('SSH brute-force threshold exceeded');
    await flushPromises();
    await nextTick();

    // Adversarial: invalid IP shows validation error and disables submit
    await ipInput.setValue('999.999.1.1');
    await flushPromises();
    expect(wrapper.find('[data-testid="ban-submit-btn"]').attributes('disabled')).toBeDefined();

    // Valid IP + 4-Eyes UUID -> submit Ban
    await ipInput.setValue(SYNTH_OFFENDER_IP);
    await flushPromises();
    const banAprInput = wrapper.find<HTMLInputElement>('[data-testid="ban-approval-input"]');
    await banAprInput.setValue(APPROVAL_UUID);
    await nextTick();
    await wrapper.find('[data-testid="ban-submit-btn"]').trigger('click');
    await flushPromises();

    expect(banRequests).toHaveLength(1);
    expect(banRequests[0]).toEqual({
      body: {
        action: IP_BAN_ACTION.BAN,
        ip: SYNTH_OFFENDER_IP,
        ttl_secs: 86400,
        reason: 'SSH brute-force threshold exceeded',
      },
      stepUp: SYNTH_STEPUP,
      approval: APPROVAL_UUID,
    });

    // Unban flow (Team 4-Eyes 2-step confirm)
    const unbanRowBtn = wrapper
      .find('[data-testid="active-ip-bans-table"]')
      .findAll('button')
      .find((b) => b.text().includes('Unban'))!;
    await unbanRowBtn.trigger('click');
    await flushPromises();
    await nextTick();
    await wrapper.find<HTMLInputElement>('[data-testid="unban-approval-input"]').setValue(APPROVAL_UUID);
    await nextTick();
    await wrapper.find('[data-testid="unban-confirm-btn"]').trigger('click');
    await flushPromises();
    expect(banRequests).toHaveLength(2);
    expect(banRequests[1]?.body).toEqual({
      action: IP_BAN_ACTION.UNBAN,
      ip: '203.0.113.99',
    });

    // Switch to K8s Pod Security & RBAC tab
    const k8sTab = wrapper.findAll('.underline-tabs [role="tab"]').find((t) => t.text().includes('K8s Pod Security'))!;
    await k8sTab.trigger('click');
    await nextTick();
    const k8sSection = wrapper.find('[data-testid="secops-k8s-tab"]');
    expect(k8sSection.exists()).toBe(true);
    expect(k8sSection.text()).toContain('prod-k8s-primary');
    expect(k8sSection.text()).toContain('K8S-PSS-001');
    expect(k8sSection.text()).toContain('K8S-RBAC-002');
    expect(k8sSection.text()).toContain('1 privileged pods');
    expect(k8sSection.text()).toContain('1 dangerous RBAC');

    wrapper.unmount();
    expect(seenSignals.length).toBeGreaterThan(0);
  });

  // =========================================================================
  // 3. NetworkingCenterView: Fleet Ingress Overview & Multi-Node Mesh Probe
  // =========================================================================

  it('Class 1, 2 & 3 (NetworkingCenterView): renders Fleet Ingress overview + warnings and dispatches Multi-Node Mesh Probe batch', async () => {
    seedSession({ id: ADMIN_ID, role: 'admin' });

    const meshProbeBodies: Array<Record<string, unknown>> = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();

      if (url.includes('/api/v1/networking/overview')) {
        return jsonRes({
          data: {
            window_secs: 900,
            nodes: [
              {
                node_id: NODE_1,
                hostname: 'k8smater',
                status: 'online',
                vhosts: [
                  {
                    vhost_name: 'edge-api.conf',
                    server_names: ['api.ops.local'],
                    rps: 142.5,
                    requests_total: 128250,
                    status_2xx: 127000,
                    status_3xx: 800,
                    status_4xx: 400,
                    status_5xx: 50,
                    error_rate_pct: 0.35,
                    server_error_rate_pct: 0.04,
                    bytes_sent_total: 104_857_600,
                    p50_ms: 12,
                    p95_ms: 48,
                    p99_ms: 92,
                    min_cert_days_remaining: 42,
                    upstreams: [{ target: '127.0.0.1:8080', reachable: true, rtt_ms: 2 }],
                    top_paths: [],
                  },
                ],
                total_rps: 142.5,
                error_5xx_rate_pct: 0.04,
                total_bytes_sent: 104_857_600,
                min_ssl_expiry_days: 42,
                socket_summary: {
                  states: {
                    [TCP_SOCKET_STATE.ESTABLISHED]: 64,
                    [TCP_SOCKET_STATE.LISTEN]: 12,
                  },
                  total: 76,
                },
                ufw_active: true,
                hardening_policy_persisted: true,
                listening_tcp_ports: [80, 443, 5000, 6443],
              },
            ],
            total_vhosts: 1,
            total_rps: 142.5,
            avg_5xx_rate_pct: 0.04,
            total_established_sockets: 64,
            total_listening_sockets: 12,
            warnings: ['edge-02 nginx log tail skipped (no vhosts)'],
            collected_at: '2026-12-18T10:00:00Z',
          },
          meta: { request_id: 'r-net-ov' },
        });
      }
      if (url.includes('/api/v1/networking/mesh-probe') && method === 'POST') {
        meshProbeBodies.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>);
        return jsonRes({
          data: {
            results: [
              {
                source_node_id: NODE_1,
                source_hostname: 'k8smater',
                probe_kind: NET_PROBE_KIND.TCP,
                target: '10.10.10.10',
                port: 5000,
                ok: true,
                result: { ok: true, latency_ms: 4, resolved_ips: ['10.10.10.10'], detail: 'connected' },
                error: null,
              },
            ],
            warnings: [],
          },
          meta: { request_id: 'r-mesh' },
        });
      }
      if (url.includes('/nginx/traffic')) {
        return jsonRes({
          data: {
            checked_at: '2026-12-18T10:00:00Z',
            installed: true,
            active: true,
            window_secs: 900,
            summary: {
              total_requests: 0,
              total_rps: 0,
              error_rate_pct: 0,
              server_error_rate_pct: 0,
              total_bandwidth_bytes_sec: 0,
              upstreams_total: 0,
              upstreams_healthy: 0,
              vhosts_total: 0,
            },
            vhosts: [],
            default_unmatched: null,
            lines_parsed: 0,
            bytes_scanned: 0,
            truncated: false,
            upstreams_truncated: false,
          },
          meta: { request_id: 'r-nt' },
        });
      }
      if (url.includes('/api/v1/hosts')) {
        return jsonRes({ data: [makeHost(NODE_1, 'k8smater', '10.10.10.10')], meta: { request_id: 'r-h' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-def' } });
    });

    const router = createAppRouter(createMemoryHistory());
    await router.push('/networking');
    await router.isReady();

    const wrapper = mount(NetworkingCenterView, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();
    await nextTick();

    expect(wrapper.find('[data-testid="networking-center-view"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="net-warnings-banner"]').text()).toContain('edge-02');
    expect(wrapper.find('[data-testid="net-ingress-tab"]').text()).toContain('edge-api.conf');
    expect(wrapper.text()).toContain('142.50');

    // Switch to Multi-Node Mesh Probe tab and dispatch Registry :5000 preset
    const meshTab = wrapper.findAll('.underline-tabs [role="tab"]').find((t) => t.text().includes('Mesh Probe'))!;
    await meshTab.trigger('click');
    await nextTick();

    // Adversarial: invalid port fails client-side validation with zero API calls
    await wrapper.find<HTMLInputElement>('[data-testid="mesh-target-input"]').setValue('10.10.10.10');
    await wrapper.find<HTMLInputElement>('[data-testid="mesh-port-input"]').setValue('70000');
    await wrapper.find('[data-testid="mesh-probe-run-btn"]').trigger('click');
    await nextTick();
    expect(meshProbeBodies).toHaveLength(0);
    expect(wrapper.text()).toContain('1 and 65535');

    // Apply preset Registry :5000 & run probe
    await wrapper.find('[data-testid="mesh-preset-registry"]').trigger('click');
    await nextTick();
    await wrapper.find('[data-testid="mesh-probe-run-btn"]').trigger('click');
    await flushPromises();

    expect(meshProbeBodies).toHaveLength(1);
    expect(meshProbeBodies[0]).toEqual({
      probes: [
        {
          source_node_id: NODE_1,
          probe_kind: NET_PROBE_KIND.TCP,
          target: '10.10.10.10',
          port: 5000,
          allow_private_targets: true,
        },
      ],
    });
    expect(wrapper.find('[data-testid="mesh-probe-results"]').text()).toContain('Reachable');
    expect(wrapper.find('[data-testid="mesh-probe-results"]').text()).toContain('4 ms');

    wrapper.unmount();
  });

  // =========================================================================
  // 4. DatabasesCenterView (Full-Width Studio + PgActivityPanel db_stats) &
  //    BackupsView (?tab=db-ops Redirect + Header Shortcut)
  // =========================================================================

  it('Class 1 & 2 (DatabasesCenterView & BackupsView): renders full-width Studio Workbench with PgActivityPanel db_stats KPI strip and cleanly redirects /backups?tab=db-ops to /databases', async () => {
    seedSession({ id: ADMIN_ID, role: 'admin' });

    const seenUrls: string[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      seenUrls.push(url);
      if (url.includes('/api/v1/db-ops/connections')) {
        return jsonRes({ data: [makePgConn(), makeRedisConn()], meta: { request_id: 'r-dbc' } });
      }
      if (url.includes(`/api/v1/hosts/${NODE_1}/db/activity`)) {
        return jsonRes({
          data: {
            sessions: [
              {
                pid: 42819,
                username: 'app_writer',
                database: 'app_prod',
                application_name: 'api-server',
                client_addr: '10.0.0.21',
                state: 'active',
                wait_event_type: null,
                wait_event: null,
                duration_ms: 120,
                query_preview: 'SELECT count(*) FROM orders',
                is_current_backend: false,
              },
            ],
            truncated: false,
            captured_at: '2026-12-18T10:00:00Z',
            duration_ms: 9,
            db_stats: {
              database_size_bytes: 536_870_912,
              cache_hit_ratio_pct: 99.4,
              xact_commit: 48200,
              xact_rollback: 12,
              deadlocks: 0,
              temp_bytes: 0,
              active_connections: 6,
              idle_connections: 14,
              idle_in_tx_connections: 0,
              max_connections: 100,
            },
          },
          meta: { request_id: 'r-act' },
        });
      }
      if (url.includes(`/api/v1/hosts/${NODE_1}/db/redis/keys`)) {
        return jsonRes({
          data: {
            cursor: 0,
            next_cursor: 0,
            pattern: '*',
            keys: [{ key: 'session:live:1', key_type: 'string', ttl_secs: 120 }],
            truncated: false,
            duration_ms: 3,
          },
          meta: { request_id: 'r-rk' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-def' } });
    });

    // DatabasesCenterView full-width Studio Workbench + PgActivityPanel live db_stats strip
    const dbRouter = createAppRouter(createMemoryHistory());
    await dbRouter.push('/databases');
    await dbRouter.isReady();

    const dbWrap = mount(DatabasesCenterView, {
      global: { plugins: [dbRouter, ui] },
      attachTo: document.body,
    });
    await flushPromises();
    await nextTick();

    expect(dbWrap.find('[data-testid="databases-center-view"]').exists()).toBe(true);
    expect(dbWrap.find('[data-testid="db-rail-conn-prod-pg16"]').exists()).toBe(true);
    expect(dbWrap.find('[data-testid="db-rail-conn-prod-redis8"]').exists()).toBe(true);

    // Switch to Live Stats & Activity -> PgActivityPanel renders live db_stats KPI ribbon
    await dbWrap.find('[data-testid="db-pg-tab-activity"]').trigger('click');
    await flushPromises();
    await nextTick();

    const statsStrip = dbWrap.find('[data-testid="pg-live-stats-strip"]');
    expect(statsStrip.exists()).toBe(true);
    expect(statsStrip.text()).toContain('99.4%');
    expect(statsStrip.text()).toContain('6 / 100');
    expect(statsStrip.text()).toContain('Deadlocks');
    expect(dbWrap.text()).toContain('42819');

    // Switch connection rail to Redis 8 -> inline Key Studio renders
    await dbWrap.find('[data-testid="db-rail-conn-prod-redis8"]').trigger('click');
    await flushPromises();
    await nextTick();
    expect(dbWrap.find('[data-testid="db-redis-tab-keys"]').exists()).toBe(true);
    expect(dbWrap.text()).toContain('session:live:1');
    dbWrap.unmount();

    // BackupsView: strictly 3 tabs + header shortcut link to /databases + ?tab=db-ops redirect
    seenUrls.length = 0;
    const backupRouter = createAppRouter(createMemoryHistory());
    await backupRouter.push('/backups?tab=db-ops');
    await backupRouter.isReady();

    const redirectWrap = mount(BackupsView, {
      global: { plugins: [backupRouter, ui] },
    });
    await flushPromises();
    await nextTick();
    expect(backupRouter.currentRoute.value.path).toBe('/databases');
    expect(seenUrls.some((u) => u.includes('/api/v1/backups/runs'))).toBe(false);
    redirectWrap.unmount();

    // Normal /backups route shows 3 tabs strictly + Open Databases & Cache Studio header link
    await backupRouter.push('/backups?tab=snapshots');
    await nextTick();
    const normalBackupWrap = mount(BackupsView, {
      global: { plugins: [backupRouter, ui] },
    });
    await flushPromises();
    await nextTick();

    const backupTabs = normalBackupWrap
      .findAll('.underline-tabs [role="tab"]')
      .map((el) => el.text().replace(/\s*\(\d+\)\s*$/, '').trim());
    expect(backupTabs).toEqual(['Snapshots', 'Policies', 'Storage & X25519 Keys']);
    const dbShortcut = normalBackupWrap.find('[data-testid="backups-open-databases-link"]');
    expect(dbShortcut.exists()).toBe(true);
    expect(dbShortcut.attributes('href')).toBe('/databases');

    // Reactive query watch redirect: navigating to /backups?tab=db-ops while mounted redirects to /databases
    await backupRouter.push('/backups?tab=db-ops');
    await flushPromises();
    expect(backupRouter.currentRoute.value.path).toBe('/databases');
    normalBackupWrap.unmount();

    // Persona with backups:read ONLY (no DB capabilities) MUST NOT see Open Databases & Cache Studio shortcut
    seedSession({
      id: USER_B_ID,
      role: 'viewer',
      permissions: makeCustomPerms(USER_B_ID, [CAPABILITY.BACKUPS_READ], 'viewer'),
    });
    const backupsOnlyRouter = createAppRouter(createMemoryHistory());
    await backupsOnlyRouter.push('/backups');
    await backupsOnlyRouter.isReady();
    const backupsOnlyWrap = mount(BackupsView, {
      global: { plugins: [backupsOnlyRouter, ui] },
    });
    await flushPromises();
    expect(backupsOnlyWrap.find('[data-testid="backups-open-databases-link"]').exists()).toBe(false);
    backupsOnlyWrap.unmount();
  });

  // =========================================================================
  // 5. CicdCenterView (3-Pane Container Registry v2 Explorer .133:5000) &
  //    AutomationView (?tab=fleet-sysops -> FleetSysOpsTab)
  // =========================================================================

  it('Class 1, 2 & 3 (CicdCenterView & AutomationView FleetSysOpsTab): browses node_local .133:5000 catalog->tags->manifest and runs batch systemd & OS security patching', async () => {
    seedSession({
      id: ADMIN_ID,
      role: 'admin',
      governanceMode: GOVERNANCE_MODE.TEAM_FOUR_EYES,
    });
    const app = useAppStore();
    vi.spyOn(app, 'requestStepUp').mockResolvedValue(SYNTH_STEPUP);

    const registryBodies: Array<{ path: string; body: Record<string, unknown> }> = [];
    const fleetBodies: Array<{ path: string; body: Record<string, unknown>; approval: string | null }> = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      const headers = new Headers(init?.headers);

      if (url.includes('/api/v1/cicd/registries/sources')) {
        return jsonRes({
          data: {
            workspace_registries: [
              {
                id: 'reg-ws-1',
                name: 'GHCR Mirror',
                registry_url: 'https://ghcr.io',
                auth_kind: REGISTRY_AUTH_KIND.TOKEN,
                tls_verify: true,
              },
            ],
            node_local_sources: [
              {
                node_id: NODE_1,
                hostname: 'k8smater',
                local_registry_5000: true,
                default_endpoint_url: SYNTH_REG_ENDPOINT,
              },
            ],
          },
          meta: { request_id: 'r-srcs' },
        });
      }
      if (url.includes('/api/v1/cicd/registries/catalog') && method === 'POST') {
        registryBodies.push({ path: 'catalog', body: JSON.parse(String(init?.body ?? '{}')) });
        return jsonRes({
          data: {
            kind: REGISTRY_V2_RESULT_KIND.CATALOG,
            repositories: ['k8sagents/api', 'k8sagents/worker'],
            truncated: false,
          },
          meta: { request_id: 'r-cat' },
        });
      }
      if (url.includes('/api/v1/cicd/registries/tags') && method === 'POST') {
        registryBodies.push({ path: 'tags', body: JSON.parse(String(init?.body ?? '{}')) });
        return jsonRes({
          data: {
            kind: REGISTRY_V2_RESULT_KIND.TAGS,
            repository: 'k8sagents/api',
            tags: ['v1.12.0', 'latest'],
            truncated: false,
          },
          meta: { request_id: 'r-tags' },
        });
      }
      if (url.includes('/api/v1/cicd/registries/manifest') && method === 'POST') {
        registryBodies.push({ path: 'manifest', body: JSON.parse(String(init?.body ?? '{}')) });
        return jsonRes({
          data: {
            kind: REGISTRY_V2_RESULT_KIND.MANIFEST,
            repository: 'k8sagents/api',
            reference: 'v1.12.0',
            digest: 'sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789',
            media_type: 'application/vnd.oci.image.manifest.v1+json',
            schema_version: 2,
            architecture: 'amd64',
            os: 'linux',
            total_size_bytes: 18_874_368,
            layer_count: 2,
            layers: [
              {
                digest: 'sha256:1111111111111111111111111111111111111111111111111111111111111111',
                media_type: 'application/vnd.oci.image.layer.v1.tar+gzip',
                size_bytes: 12_582_912,
              },
              {
                digest: 'sha256:2222222222222222222222222222222222222222222222222222222222222222',
                media_type: 'application/vnd.oci.image.layer.v1.tar+gzip',
                size_bytes: 6_291_456,
              },
            ],
          },
          meta: { request_id: 'r-man' },
        });
      }
      if (url.includes('/api/v1/sysops/fleet/systemd') && method === 'POST') {
        fleetBodies.push({
          path: 'systemd',
          body: JSON.parse(String(init?.body ?? '{}')),
          approval: headers.get('X-Approval-Request-Id'),
        });
        return jsonRes({
          data: {
            unit: 'nginx.service',
            action: SYSTEMD_ACTION.STATUS,
            total_nodes: 2,
            succeeded_count: 2,
            failed_count: 0,
            results: [
              { node_id: NODE_1, hostname: 'k8smater', ok: true, output: 'active (running)' },
              { node_id: NODE_2, hostname: 'swarm-edge-02', ok: true, output: 'active (running)' },
            ],
            warnings: [],
          },
          meta: { request_id: 'r-fsys' },
        });
      }
      if (url.includes('/api/v1/sysops/fleet/packages') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}')) as { op?: { kind?: string } };
        fleetBodies.push({
          path: 'packages',
          body,
          approval: headers.get('X-Approval-Request-Id'),
        });
        return jsonRes({
          data: {
            op: body.op?.kind ?? FLEET_PACKAGES_OP_KIND.INSPECT,
            total_nodes: 2,
            succeeded_count: 2,
            failed_count: 0,
            total_upgradable: 8,
            security_upgradable: 3,
            reboot_required_nodes: 1,
            results: [
              {
                node_id: NODE_1,
                hostname: 'k8smater',
                ok: true,
                snapshot: {
                  checked_at: '2026-12-18T10:00:00Z',
                  manager: 'apt',
                  total_upgradable: 3,
                  security_upgradable: 2,
                  reboot_required: false,
                  upgradable: [{ name: 'openssl', current_version: '3.0.13', candidate_version: '3.0.14', is_security: true }],
                  truncated: false,
                },
                op_result: { output: 'upgraded 2 security packages' },
              },
            ],
            warnings: [],
          },
          meta: { request_id: 'r-fpkg' },
        });
      }
      if (url.includes('/api/v1/git-hub/traceability')) {
        return jsonRes({ data: { items: [], next_cursor: null }, meta: { request_id: 'r-tr' } });
      }
      if (url.includes('/api/v1/hosts')) {
        return jsonRes({
          data: [makeHost(NODE_1, 'k8smater'), makeHost(NODE_2, 'swarm-edge-02')],
          meta: { request_id: 'r-hosts' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-def' } });
    });

    // 1. CicdCenterView -> 3-pane Container Registry v2 Explorer (auto-selects node_local .133:5000)
    const cicdRouter = createAppRouter(createMemoryHistory());
    await cicdRouter.push('/cicd?tab=registries');
    await cicdRouter.isReady();

    const cicdWrap = mount(CicdCenterView, {
      global: { plugins: [cicdRouter, ui] },
      attachTo: document.body,
    });
    await flushPromises();
    await nextTick();

    expect(cicdWrap.find('[data-testid="cicd-center-view"]').exists()).toBe(true);
    expect(cicdWrap.find('[data-testid="cicd-registries-tab"]').exists()).toBe(true);
    expect(
      cicdWrap.find<HTMLSelectElement>('[data-testid="registry-source-select"]').element.value,
    ).toBe(`node:${NODE_1}`);

    await cicdWrap.find('[data-testid="registry-load-catalog-btn"]').trigger('click');
    await flushPromises();
    await nextTick();
    expect(cicdWrap.find('[data-testid="registry-repo-k8sagents/api"]').exists()).toBe(true);

    await cicdWrap.find('[data-testid="registry-repo-k8sagents/api"]').trigger('click');
    await flushPromises();
    await nextTick();
    expect(cicdWrap.find('[data-testid="registry-tag-v1.12.0"]').exists()).toBe(true);

    await cicdWrap.find('[data-testid="registry-tag-v1.12.0"]').trigger('click');
    await flushPromises();
    await nextTick();

    const manifestPane = cicdWrap.find('[data-testid="registry-manifest-pane"]');
    expect(manifestPane.text()).toContain('linux / amd64');
    expect(manifestPane.text()).toContain('2 (v2)');
    expect(manifestPane.text()).toContain('application/vnd.oci.image.manifest.v1+json');
    expect(registryBodies.map((r) => r.path)).toEqual(['catalog', 'tags', 'manifest']);
    expect(registryBodies[0]?.body).toMatchObject({
      source_kind: REGISTRY_V2_SOURCE_KIND.NODE_LOCAL,
      node_id: NODE_1,
    });
    cicdWrap.unmount();

    // 2. AutomationView -> ?tab=fleet-sysops mounts FleetSysOpsTab (batch systemd + security packages)
    const autoRouter = createAppRouter(createMemoryHistory());
    await autoRouter.push('/automation?tab=fleet-sysops');
    await autoRouter.isReady();

    const autoWrap = mount(AutomationView, {
      global: { plugins: [autoRouter, ui] },
      attachTo: document.body,
    });
    await flushPromises();
    await nextTick();

    expect(autoWrap.find('[data-testid="fleet-sysops-tab"]').exists()).toBe(true);
    expect(autoWrap.find('[data-testid="fleet-node-chip-k8smater"]').classes()).toContain('is-selected');
    expect(autoWrap.find('[data-testid="fleet-node-chip-swarm-edge-02"]').classes()).toContain('is-selected');

    // Batch systemd status (read-only, no step-up)
    await autoWrap.find('[data-testid="fleet-systemd-run-btn"]').trigger('click');
    await flushPromises();
    expect(autoWrap.find('[data-testid="fleet-systemd-results"]').text()).toContain('active (running)');

    // Fleet packages inspect + Team 4-Eyes upgrade_security
    await autoWrap.find('[data-testid="fleet-pkg-inspect-btn"]').trigger('click');
    await flushPromises();
    expect(autoWrap.find('[data-testid="fleet-packages-results"]').text()).toContain('2 sec');

    await autoWrap.find<HTMLInputElement>('[data-testid="fleet-pkg-approval-input"]').setValue(APPROVAL_UUID);
    await nextTick();
    await autoWrap.find('[data-testid="fleet-pkg-mutate-btn"]').trigger('click');
    await flushPromises();

    expect(fleetBodies).toHaveLength(3);
    expect(fleetBodies[2]).toEqual({
      path: 'packages',
      body: {
        node_ids: [NODE_1, NODE_2],
        op: { kind: FLEET_PACKAGES_OP_KIND.UPGRADE_SECURITY },
      },
      approval: APPROVAL_UUID,
    });
    autoWrap.unmount();

    // Adversarial RBAC: user without sysops:read visiting /automation?tab=fleet-sysops MUST NOT see Fleet SysOps tab
    seedSession({
      id: USER_A_ID,
      role: 'operator',
      permissions: makeCustomPerms(USER_A_ID, [CAPABILITY.DEPLOY_READ]),
    });
    const noSysopsRouter = createAppRouter(createMemoryHistory());
    await noSysopsRouter.push('/automation?tab=fleet-sysops');
    await noSysopsRouter.isReady();

    const noSysopsWrap = mount(AutomationView, {
      global: { plugins: [noSysopsRouter, ui] },
    });
    await flushPromises();
    await nextTick();
    expect(noSysopsWrap.find('[data-testid="fleet-sysops-tab"]').exists()).toBe(false);
    expect(noSysopsWrap.text()).not.toContain('Fleet SysOps');
    noSysopsWrap.unmount();
  });

  // =========================================================================
  // 6. Stage 12 Audit Regressions (IAM /cicd, RFC 5952 IPv6, Action Epoch
  //    Isolation, Backups ?tab=db-ops Guard & SecOpsPostureTab Button Gating)
  // =========================================================================

  it('Audit Regression 1 (LES-029 /cicd IAM): github:manage-only persona hides /cicd in AppSidebar & CommandPalette and redirects /cicd -> /github', async () => {
    seedSession({
      id: USER_D_ID,
      role: 'operator',
      permissions: makeCustomPerms(USER_D_ID, [CAPABILITY.GITHUB_MANAGE]),
    });

    const router = createAppRouter(createMemoryHistory());
    await router.push('/cicd');
    await router.isReady();
    expect(router.currentRoute.value.path).toBe('/github');

    const sidebar = mount(AppSidebar, { global: { plugins: [router, ui] } });
    const hrefs = sidebar.findAll('.sidebar-link').map((el) => el.attributes('href'));
    expect(hrefs).toEqual(['/github', '/automation']);
    expect(hrefs).not.toContain('/cicd');
    sidebar.unmount();

    const palette = mount(CommandPaletteModal, {
      props: { open: true },
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();
    await nextTick();
    expect(document.body.textContent ?? '').not.toContain('CI/CD & Registries');
    palette.unmount();
  });

  it('Audit Regression 2 (RFC 5952 IPv6 Parity): normalizeIpAddrClient & buildHostIpBanlistApprovalPayload match Rust IpAddr::to_string()', async () => {
    expect(normalizeIpAddrClient('2001:0db8:0000:0000:0000:0000:0000:0001')).toBe('2001:db8::1');
    expect(normalizeIpAddrClient('2001:0DB8:0000:0000:0000:0000:0000:0001')).toBe('2001:db8::1');
    expect(normalizeIpAddrClient(`::ffff:${SYNTH_OFFENDER_IP}`)).toBe(SYNTH_OFFENDER_IP);
    expect(normalizeIpAddrClient(`0000:0000:0000:0000:0000:FFFF:${SYNTH_OFFENDER_IP}`)).toBe(
      SYNTH_OFFENDER_IP,
    );
    expect(normalizeIpAddrClient('0000:0000:0000:0000:0000:ffff:c633:644d')).toBe(
      SYNTH_OFFENDER_IP,
    );
    expect(normalizeIpAddrClient('2001:0db8:0000:0001:0001:0001:0001:0001')).toBe(
      '2001:db8:0:1:1:1:1:1',
    );
    expect(normalizeIpAddrClient('2001:db8:0:0:1:0:0:1')).toBe('2001:db8::1:0:0:1');
    expect(normalizeIpAddrClient('2001:0:0:1:0:0:0:1')).toBe('2001:0:0:1::1');
    expect(normalizeIpAddrClient('0000:0000:0000:0000:0000:0000:0000:0001')).toBe('::1');
    expect(normalizeIpAddrClient('0000:0000:0000:0000:0000:0000:0000:0000')).toBe('::');
    expect(normalizeIpAddrClient('fe80:0000:0000:0000:0000:0000:0000:0000')).toBe('fe80::');

    expect(validateBanlistIpClient(':1:2:3:4:5:6:7:8')).not.toBeNull();
    expect(validateBanlistIpClient('1::2:')).not.toBeNull();
    expect(validateBanlistIpClient('2001::db8::1')).not.toBeNull();
    expect(validateBanlistIpClient('1:2:3:4::5:6:7:8')).not.toBeNull();

    const pVerbose = buildHostIpBanlistApprovalPayload({
      node_id: NODE_1,
      action: IP_BAN_ACTION.BAN,
      ip: '2001:0db8:0000:0000:0000:0000:0000:0001',
      ttl_secs: 3600,
      reason: 'IPv6 brute force',
    });
    const pCanonical = buildHostIpBanlistApprovalPayload({
      node_id: NODE_1,
      action: IP_BAN_ACTION.BAN,
      ip: '2001:db8::1',
      ttl_secs: 3600,
      reason: 'IPv6 brute force',
    });
    expect(pVerbose.ip).toBe('2001:db8::1');
    expect(canonicalJsonStringify(pVerbose)).toBe(canonicalJsonStringify(pCanonical));
    expect(await computeCanonicalSha256Hex(pVerbose)).toBe(
      await computeCanonicalSha256Hex(pCanonical),
    );
  });

  it('Audit Regression 3 (Class 3 Concurrency): concurrent overview refreshes do NOT stall action spinners in Networking, SecOps Intrusion, CI/CD Registry, or PG HA', async () => {
    seedSession({ id: ADMIN_ID, role: 'admin' });
    const app = useAppStore();
    vi.spyOn(app, 'requestStepUp').mockResolvedValue(SYNTH_STEPUP);

    // 3a. NetworkingCenterView: concurrent loadOverview during in-flight mesh probe must NOT leave meshRunning stuck true
    const probeBox: { resolve: ((res: Response) => void) | null } = { resolve: null };
    const probeSignals: AbortSignal[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes('/api/v1/networking/overview')) {
        return jsonRes({
          data: {
            window_secs: 900,
            nodes: [
              {
                node_id: NODE_1,
                hostname: 'k8smater',
                status: 'online',
                vhosts: [],
                total_rps: 0,
                error_5xx_rate_pct: 0,
                total_bytes_sent: 0,
                min_ssl_expiry_days: null,
                socket_summary: { states: {}, total: 0 },
                ufw_active: true,
                hardening_policy_persisted: true,
                listening_tcp_ports: [6443],
              },
            ],
            total_vhosts: 0,
            total_rps: 0,
            avg_5xx_rate_pct: 0,
            total_established_sockets: 0,
            total_listening_sockets: 0,
            warnings: [],
            collected_at: '2026-12-18T10:00:00Z',
          },
          meta: { request_id: 'r-net-ov' },
        });
      }
      if (url.includes('/api/v1/networking/mesh-probe') && method === 'POST') {
        if (init?.signal) probeSignals.push(init.signal);
        return new Promise<Response>((resolve) => {
          probeBox.resolve = resolve;
        });
      }
      if (url.includes('/api/v1/hosts')) {
        return jsonRes({ data: [makeHost(NODE_1, 'k8smater', '10.10.10.10')], meta: { request_id: 'r-h' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-def' } });
    });

    const netRouter = createAppRouter(createMemoryHistory());
    await netRouter.push('/networking?tab=mesh-probe');
    await netRouter.isReady();
    const netWrap = mount(NetworkingCenterView, {
      global: { plugins: [netRouter, ui] },
      attachTo: document.body,
    });
    await flushPromises();
    await nextTick();

    await netWrap.find<HTMLInputElement>('[data-testid="mesh-target-input"]').setValue('10.10.10.10');
    await netWrap.find('[data-testid="mesh-probe-run-btn"]').trigger('click');
    await nextTick();
    expect(netWrap.find('[data-testid="mesh-probe-run-btn"]').text()).toContain('Probing Fleet...');

    // Trigger concurrent overview refresh while mesh probe is in flight (bumps loadEpoch)
    await netWrap.find('[data-testid="net-refresh-btn"]').trigger('click');
    await flushPromises();
    await nextTick();

    // Now finish the deferred mesh probe — meshRunning MUST clear and results MUST render
    probeBox.resolve?.(
      jsonRes({
        data: {
          results: [
            {
              source_node_id: NODE_1,
              source_hostname: 'k8smater',
              probe_kind: NET_PROBE_KIND.TCP,
              target: '10.10.10.10',
              port: 6443,
              ok: true,
              result: { ok: true, latency_ms: 2, resolved_ips: ['10.10.10.10'], detail: 'ok' },
              error: null,
            },
          ],
          warnings: [],
        },
        meta: { request_id: 'r-mesh-1' },
      }),
    );
    await flushPromises();
    await nextTick();

    const runBtn = netWrap.find('[data-testid="mesh-probe-run-btn"]');
    expect(runBtn.text()).toContain('Run Mesh Probe');
    expect(runBtn.attributes('disabled')).toBeUndefined();
    expect(netWrap.find('[data-testid="mesh-probe-results"]').text()).toContain('Reachable');

    // Start a second probe and switch workspace while in flight -> must abort signal & reset meshRunning
    probeBox.resolve = null;
    await runBtn.trigger('click');
    await nextTick();
    expect(runBtn.text()).toContain('Probing Fleet...');
    const auth = useAuthStore();
    auth.setWorkspaceId('12121212-aaaa-4bbb-8ccc-000000000002');
    await nextTick();
    expect(probeSignals[probeSignals.length - 1]?.aborted).toBe(true);
    expect(netWrap.find('[data-testid="mesh-probe-run-btn"]').text()).toContain('Run Mesh Probe');
    netWrap.unmount();

    // 3b. CicdCenterView: concurrent loadAll refresh during in-flight /catalog must NOT stall loadingCatalog
    seedSession({ id: ADMIN_ID, role: 'admin' });
    const catalogBox: { resolve: ((res: Response) => void) | null } = { resolve: null };
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes('/api/v1/cicd/registries/sources')) {
        return jsonRes({
          data: {
            workspace_registries: [],
            node_local_sources: [
              {
                node_id: NODE_1,
                hostname: 'k8smater',
                local_registry_5000: true,
                default_endpoint_url: SYNTH_REG_ENDPOINT,
              },
            ],
          },
          meta: { request_id: 'r-src' },
        });
      }
      if (url.includes('/api/v1/cicd/registries/catalog') && method === 'POST') {
        return new Promise<Response>((resolve) => {
          catalogBox.resolve = resolve;
        });
      }
      if (url.includes('/api/v1/git-hub/traceability')) {
        return jsonRes({ data: { items: [], next_cursor: null }, meta: { request_id: 'r-tr' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-def' } });
    });

    const cicdRouter = createAppRouter(createMemoryHistory());
    await cicdRouter.push('/cicd?tab=registries');
    await cicdRouter.isReady();
    const cicdWrap = mount(CicdCenterView, {
      global: { plugins: [cicdRouter, ui] },
      attachTo: document.body,
    });
    await flushPromises();
    await nextTick();

    await cicdWrap.find('[data-testid="registry-load-catalog-btn"]').trigger('click');
    await nextTick();
    expect(cicdWrap.find('[data-testid="registry-load-catalog-btn"]').text()).toContain('Loading Catalog...');

    await cicdWrap.find('[data-testid="cicd-refresh-btn"]').trigger('click');
    await flushPromises();
    await nextTick();

    catalogBox.resolve?.(
      jsonRes({
        data: {
          kind: REGISTRY_V2_RESULT_KIND.CATALOG,
          repositories: ['k8sagents/api'],
          truncated: false,
        },
        meta: { request_id: 'r-cat' },
      }),
    );
    await flushPromises();
    await nextTick();
    expect(cicdWrap.find('[data-testid="registry-load-catalog-btn"]').text()).toContain('Browse Catalog');
    expect(cicdWrap.find('[data-testid="registry-load-catalog-btn"]').attributes('disabled')).toBeUndefined();
    expect(cicdWrap.find('[data-testid="registry-repo-k8sagents/api"]').exists()).toBe(true);
    cicdWrap.unmount();

    // 3c. SecOpsIntrusionTab: concurrent loadRadar refresh during in-flight IP ban must NOT stall banSubmitting
    const banBox: { resolve: ((res: Response) => void) | null } = { resolve: null };
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes('/api/v1/secops/overview')) {
        return jsonRes({ data: makeSecOpsOverview(), meta: { request_id: 'r-ov' } });
      }
      if (url.includes('/secops/intrusion-radar')) {
        return jsonRes({ data: makeIntrusionRadar(), meta: { request_id: 'r-rad' } });
      }
      if (url.includes('/secops/ip-banlist') && method === 'POST') {
        return new Promise<Response>((resolve) => {
          banBox.resolve = resolve;
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-def' } });
    });

    const secRouter = createAppRouter(createMemoryHistory());
    await secRouter.push('/security?tab=intrusion');
    await secRouter.isReady();
    const secWrap = mount(SecurityCenterView, {
      global: { plugins: [secRouter, ui] },
      attachTo: document.body,
    });
    await flushPromises();
    await nextTick();

    await secWrap.find<HTMLInputElement>('[data-testid="ban-ip-input"]').setValue(SYNTH_OFFENDER_IP);
    await flushPromises();
    await nextTick();
    await secWrap.find('[data-testid="ban-submit-btn"]').trigger('click');
    await flushPromises();
    await nextTick();
    expect(secWrap.find('[data-testid="ban-submit-btn"]').text()).toContain('Quarantining...');

    await secWrap.find('[data-testid="intrusion-refresh-btn"]').trigger('click');
    await flushPromises();
    await nextTick();

    banBox.resolve?.(
      jsonRes({
        data: {
          action: IP_BAN_ACTION.BAN,
          ip: SYNTH_OFFENDER_IP,
          chain_synced: true,
          persisted: true,
          active_bans: [],
        },
        meta: { request_id: 'r-ban-ok' },
      }),
    );
    await flushPromises();
    await nextTick();
    expect(secWrap.find('[data-testid="ban-submit-btn"]').text()).toContain('Quarantine IP');
    secWrap.unmount();

    // 3d. DatabasesCenterView: concurrent loadAll refresh during in-flight PG HA inspect must NOT stall pgHaBusyId
    const inspectBox: { resolve: ((res: Response) => void) | null } = { resolve: null };
    const samplePgHa = {
      id: CLUSTER_1,
      workspace_id: WS_ID,
      name: 'prod-pg-ha',
      primary_node_id: NODE_1,
      primary_hostname: 'k8smater',
      standby_node_ids: [NODE_2],
      dsn_secret_ref: 'env:PG_HA_DSN',
      pg_data_dir: '/var/lib/postgresql/16/main',
      max_lag_bytes: 16_777_216,
      status: 'healthy',
      last_telemetry: null,
      last_error: null,
      locked_until: null,
      checked_at: '2026-12-18T10:00:00Z',
      created_at: '2026-12-01T00:00:00Z',
      updated_at: '2026-12-18T10:00:00Z',
    };
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes(`/api/v1/hosts/pg-ha/${CLUSTER_1}/inspect`) && method === 'POST') {
        return new Promise<Response>((resolve) => {
          inspectBox.resolve = resolve;
        });
      }
      if (url.includes('/api/v1/hosts/pg-ha')) {
        return jsonRes({ data: [samplePgHa], meta: { request_id: 'r-pgha' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-def' } });
    });

    const dbRouter = createAppRouter(createMemoryHistory());
    await dbRouter.push('/databases?tab=pg-ha');
    await dbRouter.isReady();
    const dbWrap = mount(DatabasesCenterView, {
      global: { plugins: [dbRouter, ui] },
      attachTo: document.body,
    });
    await flushPromises();
    await nextTick();

    const inspectBtn = dbWrap.findAll('button').find((b) => b.text().includes('Inspect'))!;
    expect(inspectBtn).toBeDefined();
    await inspectBtn.trigger('click');
    await nextTick();
    expect(inspectBtn.attributes('disabled')).toBeDefined();

    await dbWrap.find('[data-testid="db-center-refresh-btn"]').trigger('click');
    await flushPromises();
    await nextTick();

    inspectBox.resolve?.(jsonRes({ data: samplePgHa, meta: { request_id: 'r-insp' } }));
    await flushPromises();
    await nextTick();
    expect(inspectBtn.attributes('disabled')).toBeUndefined();
    dbWrap.unmount();
  });

  it('Audit Regression 4 (Backups ?tab=db-ops Guard & SecOpsPostureTab IAM Visibility): backup-only persona stays on /backups Snapshots and hosts:read-only persona hides Intrusion Radar button', async () => {
    const seenBackupUrls: string[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      seenBackupUrls.push(url);
      if (url.includes('/api/v1/secops/overview')) {
        return jsonRes({ data: makeSecOpsOverview(), meta: { request_id: 'r-sec' } });
      }
      if (url.includes('/api/v1/backups/runs')) {
        return jsonRes({ data: [], meta: { request_id: 'r-runs', next_cursor: null, has_more: false } });
      }
      if (url.includes('/api/v1/backups/policies')) {
        return jsonRes({ data: [], meta: { request_id: 'r-pols' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-def' } });
    });

    // Backup + hosts:read persona (NO database caps): visiting /backups?tab=db-ops MUST stay on /backups Snapshots, NOT bounce to /
    seedSession({
      id: USER_B_ID,
      role: 'viewer',
      permissions: makeCustomPerms(USER_B_ID, [CAPABILITY.BACKUPS_READ, CAPABILITY.HOSTS_READ], 'viewer'),
    });
    const backupRouter = createAppRouter(createMemoryHistory());
    await backupRouter.push('/backups?tab=db-ops');
    await backupRouter.isReady();
    expect(backupRouter.currentRoute.value.path).toBe('/backups');

    const backupWrap = mount(BackupsView, {
      global: { plugins: [backupRouter, ui] },
    });
    await flushPromises();
    await nextTick();

    expect(backupRouter.currentRoute.value.path).toBe('/backups');
    expect(seenBackupUrls.some((u) => u.includes('/api/v1/backups/runs'))).toBe(true);
    const activeBackupTab = backupWrap.find('.underline-tabs [role="tab"][aria-selected="true"]');
    expect(activeBackupTab.text()).toContain('Snapshots');
    backupWrap.unmount();

    // hosts:read-only persona on /security MUST NOT see the dead Intrusion Radar button on posture host cards
    seedSession({
      id: USER_C_ID,
      role: 'viewer',
      permissions: makeCustomPerms(USER_C_ID, [CAPABILITY.HOSTS_READ], 'viewer'),
    });
    const secHostsOnlyRouter = createAppRouter(createMemoryHistory());
    await secHostsOnlyRouter.push('/security');
    await secHostsOnlyRouter.isReady();
    const secHostsOnlyWrap = mount(SecurityCenterView, {
      global: { plugins: [secHostsOnlyRouter, ui] },
    });
    await flushPromises();
    await nextTick();

    const k8sCardNoSysops = secHostsOnlyWrap.find('[data-testid="secops-node-card-k8smater"]');
    expect(k8sCardNoSysops.exists()).toBe(true);
    expect(k8sCardNoSysops.text()).toContain('Rescan');
    expect(k8sCardNoSysops.text()).not.toContain('Intrusion Radar');
    secHostsOnlyWrap.unmount();

    // sysops:read persona on /security DOES see the Intrusion Radar button on posture host cards
    seedSession({
      id: USER_D_ID,
      role: 'operator',
      permissions: makeCustomPerms(USER_D_ID, [CAPABILITY.SYSOPS_READ]),
    });
    const secSysopsRouter = createAppRouter(createMemoryHistory());
    await secSysopsRouter.push('/security');
    await secSysopsRouter.isReady();
    const secSysopsWrap = mount(SecurityCenterView, {
      global: { plugins: [secSysopsRouter, ui] },
    });
    await flushPromises();
    await nextTick();

    const k8sCardWithSysops = secSysopsWrap.find('[data-testid="secops-node-card-k8smater"]');
    expect(k8sCardWithSysops.exists()).toBe(true);
    expect(k8sCardWithSysops.text()).toContain('Intrusion Radar');
    secSysopsWrap.unmount();
  });

  // =========================================================================
  // 7. DEFECT-1 Regressions: HOSTS_PAGE_MAX_LIMIT Clamping, Cursor Pagination
  //    (listAllWorkspaceHosts), & All 5 Stage 12 Views (Zero limit=200 Calls)
  // =========================================================================

  it('DEFECT-1 Regression (Class 1 & 2): listHosts clamps limit into 1..=100 and omits non-finite values', async () => {
    seedSession({ id: ADMIN_ID, role: 'admin' });
    expect(HOSTS_PAGE_MAX_LIMIT).toBe(100);

    const requestedUrls: string[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      requestedUrls.push(String(input));
      return jsonRes({ data: [], meta: { request_id: 'r-clamp', next_cursor: null, has_more: false } });
    });

    await listHosts({ limit: 200 });
    await listHosts({ limit: 0 });
    await listHosts({ limit: -15 });
    await listHosts({ limit: 42.9 });
    await listHosts({ limit: Number.NaN });
    await listHosts({ limit: Number.POSITIVE_INFINITY });

    expect(requestedUrls).toEqual([
      '/api/v1/hosts?limit=100',
      '/api/v1/hosts?limit=1',
      '/api/v1/hosts?limit=1',
      '/api/v1/hosts?limit=42',
      '/api/v1/hosts',
      '/api/v1/hosts',
    ]);
  });

  it('DEFECT-1 Regression (Class 1 & 3): listAllWorkspaceHosts fetches 1 page when next_cursor is null, follows 2 cursor pages with ID dedup, clamps maxPages 1..=5, and honors AbortSignal', async () => {
    seedSession({ id: ADMIN_ID, role: 'admin' });

    // (a) Single-page fleet (next_cursor: null) -> exactly 1 HTTP request
    const singleUrls: string[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      singleUrls.push(String(input));
      return jsonRes({
        data: [makeHost(NODE_1, 'k8smater')],
        meta: { request_id: 'r-single', next_cursor: null, has_more: false },
      });
    });

    const singleRes = await listAllWorkspaceHosts();
    expect(singleUrls).toEqual(['/api/v1/hosts?limit=100']);
    expect(singleRes.data.map((h) => h.id)).toEqual([NODE_1]);
    expect(singleRes.meta.request_id).toBe('r-single');

    // (b) Multi-page fleet -> follows next_cursor across 2 pages, deduplicates overlapping NODE_2, stops at default maxPages=2
    const pagedUrls: string[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      pagedUrls.push(url);
      const params = new URLSearchParams(url.split('?')[1] ?? '');
      const cursor = params.get('cursor');
      if (!cursor) {
        return jsonRes({
          data: [makeHost(NODE_1, 'k8smater'), makeHost(NODE_2, 'swarm-edge-02')],
          meta: { request_id: 'r-p1', next_cursor: 'cur-page-2', has_more: true },
        });
      }
      if (cursor === 'cur-page-2') {
        return jsonRes({
          data: [makeHost(NODE_2, 'swarm-edge-02'), makeHost(NODE_3, 'worker-node-03')],
          meta: { request_id: 'r-p2', next_cursor: 'cur-page-3', has_more: true },
        });
      }
      return jsonRes({
        data: [],
        meta: { request_id: 'r-p3', next_cursor: null, has_more: false },
      });
    });

    const pagedRes = await listAllWorkspaceHosts();
    expect(pagedUrls).toEqual([
      '/api/v1/hosts?limit=100',
      '/api/v1/hosts?cursor=cur-page-2&limit=100',
    ]);
    expect(pagedRes.data.map((h) => h.id)).toEqual([NODE_1, NODE_2, NODE_3]);
    expect(pagedRes.meta.request_id).toBe('r-p2');
    expect(pagedRes.meta.next_cursor).toBe('cur-page-3');

    // (c) maxPages clamping: maxPages=99 clamps to 5 pages max; maxPages=0 clamps to 1 page
    let pageCounter = 0;
    const boundedUrls: string[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      boundedUrls.push(String(input));
      pageCounter += 1;
      return jsonRes({
        data: [],
        meta: { request_id: `r-b${pageCounter}`, next_cursor: `cur-${pageCounter + 1}`, has_more: true },
      });
    });

    await listAllWorkspaceHosts(undefined, 99);
    expect(boundedUrls).toHaveLength(5);

    boundedUrls.length = 0;
    pageCounter = 0;
    await listAllWorkspaceHosts(undefined, 0);
    expect(boundedUrls).toHaveLength(1);

    // (d) AbortSignal short-circuiting: pre-aborted fires 0 fetches; aborted after page 1 skips page 2
    const abortUrls: string[] = [];
    const preAborted = new AbortController();
    preAborted.abort();
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      abortUrls.push(String(input));
      return jsonRes({ data: [makeHost(NODE_1, 'k8smater')], meta: { request_id: 'r-ab', next_cursor: 'cur-next' } });
    });

    const preAbortedRes = await listAllWorkspaceHosts(preAborted.signal);
    expect(abortUrls).toEqual([]);
    expect(preAbortedRes.data).toEqual([]);

    const midAbort = new AbortController();
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      abortUrls.push(String(input));
      midAbort.abort();
      return jsonRes({
        data: [makeHost(NODE_1, 'k8smater')],
        meta: { request_id: 'r-mid', next_cursor: 'cur-should-not-follow', has_more: true },
      });
    });

    const midAbortedRes = await listAllWorkspaceHosts(midAbort.signal);
    expect(abortUrls).toEqual(['/api/v1/hosts?limit=100']);
    expect(midAbortedRes.data.map((h) => h.id)).toEqual([NODE_1]);
  });

  it('DEFECT-1 Regression (Class 2 Adversarial Mount): all 5 Stage 12 views issue strictly limit=100 (0 limit=200) and /databases + Add DB Connection populates host selector', async () => {
    seedSession({ id: ADMIN_ID, role: 'admin' });

    const allHostListUrls: string[] = [];
    const fleetHosts = [makeHost(NODE_1, 'k8smater'), makeHost(NODE_2, 'swarm-edge-02')];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      const [pathname, rawQs = ''] = url.split('?');
      if (pathname === '/api/v1/hosts') {
        allHostListUrls.push(url);
        const params = new URLSearchParams(rawQs);
        const rawLimit = params.get('limit');
        const parsedLimit = rawLimit === null ? 50 : Number(rawLimit);
        if (!Number.isInteger(parsedLimit) || parsedLimit < 1 || parsedLimit > 100) {
          return jsonRes(
            {
              error: {
                code: 'INVALID_INPUT',
                message: 'limit must be between 1 and 100',
                request_id: 'r-bad-limit',
              },
            },
            400,
          );
        }
        return jsonRes({
          data: fleetHosts,
          meta: { request_id: 'r-hosts-ok', next_cursor: null, has_more: false, limit: parsedLimit },
        });
      }
      if (url.includes('/api/v1/secops/overview')) {
        return jsonRes({ data: makeSecOpsOverview(), meta: { request_id: 'r-sec-ov' } });
      }
      if (url.includes('/api/v1/networking/overview')) {
        return jsonRes({
          data: {
            window_secs: 900,
            nodes: [],
            total_vhosts: 0,
            total_rps: 0,
            avg_5xx_rate_pct: 0,
            total_established_sockets: 0,
            total_listening_sockets: 0,
            warnings: [],
            collected_at: '2026-12-18T10:00:00Z',
          },
          meta: { request_id: 'r-net-ov' },
        });
      }
      if (url.includes('/nginx/traffic')) {
        return jsonRes({
          data: {
            checked_at: '2026-12-18T10:00:00Z',
            installed: true,
            active: true,
            window_secs: 900,
            summary: {
              total_requests: 0,
              total_rps: 0,
              error_rate_pct: 0,
              server_error_rate_pct: 0,
              total_bandwidth_bytes_sec: 0,
              upstreams_total: 0,
              upstreams_healthy: 0,
              vhosts_total: 0,
            },
            vhosts: [],
            default_unmatched: null,
            lines_parsed: 0,
            bytes_scanned: 0,
            truncated: false,
            upstreams_truncated: false,
          },
          meta: { request_id: 'r-nt' },
        });
      }
      if (url.includes('/api/v1/db-ops/connections')) {
        return jsonRes({ data: [makePgConn()], meta: { request_id: 'r-dbc' } });
      }
      if (url.includes('/api/v1/cicd/registries/sources')) {
        return jsonRes({
          data: { workspace_registries: [], node_local_sources: [] },
          meta: { request_id: 'r-reg-src' },
        });
      }
      if (url.includes('/api/v1/git-hub/traceability')) {
        return jsonRes({ data: { items: [], next_cursor: null }, meta: { request_id: 'r-tr' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-def' } });
    });

    // 1. SecurityCenterView
    const secRouter = createAppRouter(createMemoryHistory());
    await secRouter.push('/security');
    await secRouter.isReady();
    const secWrap = mount(SecurityCenterView, { global: { plugins: [secRouter, ui] } });
    await flushPromises();
    await nextTick();
    expect(secWrap.text()).not.toContain('Host inventory could not be loaded');
    secWrap.unmount();

    // 2. NetworkingCenterView
    const netRouter = createAppRouter(createMemoryHistory());
    await netRouter.push('/networking');
    await netRouter.isReady();
    const netWrap = mount(NetworkingCenterView, { global: { plugins: [netRouter, ui] } });
    await flushPromises();
    await nextTick();
    expect(netWrap.text()).not.toContain('Host inventory could not be loaded');
    netWrap.unmount();

    // 3. DatabasesCenterView (+ Add DB Connection modal host selector populated from returned hosts)
    const dbRouter = createAppRouter(createMemoryHistory());
    await dbRouter.push('/databases?tab=connections');
    await dbRouter.isReady();
    const dbWrap = mount(DatabasesCenterView, {
      global: { plugins: [dbRouter, ui] },
      attachTo: document.body,
    });
    await flushPromises();
    await nextTick();
    expect(dbWrap.text()).not.toContain('Host inventory could not be loaded');

    const addDbBtn = dbWrap.find('[data-testid="add-db-conn-btn"]');
    expect(addDbBtn.exists()).toBe(true);
    await addDbBtn.trigger('click');
    await flushPromises();
    await nextTick();

    const nodeSelect = document.body.querySelector<HTMLSelectElement>('[data-testid="db-conn-node-select"]');
    expect(nodeSelect).not.toBeNull();
    const optionValues = Array.from(nodeSelect?.options ?? []).map((opt) => opt.value);
    const optionLabels = Array.from(nodeSelect?.options ?? []).map((opt) => opt.textContent?.trim() ?? '');
    expect(optionValues).toContain(NODE_1);
    expect(optionValues).toContain(NODE_2);
    expect(optionLabels).toContain('k8smater (online)');
    expect(optionLabels).toContain('swarm-edge-02 (online)');
    dbWrap.unmount();

    // 4. CicdCenterView
    const cicdRouter = createAppRouter(createMemoryHistory());
    await cicdRouter.push('/cicd');
    await cicdRouter.isReady();
    const cicdWrap = mount(CicdCenterView, { global: { plugins: [cicdRouter, ui] } });
    await flushPromises();
    await nextTick();
    expect(cicdWrap.text()).not.toContain('Host inventory could not be loaded');
    cicdWrap.unmount();

    // 5. Standalone FleetSysOpsTab (no hosts prop -> triggers fallback host fetch)
    const sysopsWrap = mount(FleetSysOpsTab, { global: { plugins: [ui] } });
    await flushPromises();
    await nextTick();
    expect(sysopsWrap.find('[data-testid="fleet-node-chip-k8smater"]').exists()).toBe(true);
    expect(sysopsWrap.find('[data-testid="fleet-node-chip-swarm-edge-02"]').exists()).toBe(true);
    sysopsWrap.unmount();

    // Strict wire contract assertions across all 5 Stage 12 callers
    expect(allHostListUrls).toHaveLength(5);
    expect(allHostListUrls.filter((u) => u.includes('limit=200'))).toEqual([]);
    for (const url of allHostListUrls) {
      const params = new URLSearchParams(url.split('?')[1] ?? '');
      expect(params.get('limit')).toBe('100');
    }
  });
});
