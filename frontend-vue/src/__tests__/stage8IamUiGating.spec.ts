import { nextTick } from 'vue';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import ui from '@nuxt/ui/vue-plugin';
import {
  DEPLOY_APP_STATUS,
  DEPLOY_BUILD_KIND,
  DEPLOY_RELEASE_STATUS,
  DEPLOY_TRIGGER_KIND,
  type DeployAppDto,
  type DeployEnvVarDto,
  type DeployReleaseDto,
} from '@/api/deployApps';
import type { HostSummaryDto } from '@/api/hosts';
import {
  CAPABILITY,
  GRANT_EFFECT,
  RESOURCE_KIND,
  ROUTE_CAPABILITY_MAP,
  type EffectivePermissionsDto,
} from '@/api/iam';
import { clearAllSwrCache } from '@/composables/useSwrQuery';
import AppShell from '@/components/layout/AppShell.vue';
import AppSidebar from '@/components/layout/AppSidebar.vue';
import NotificationCenterPopover from '@/components/layout/NotificationCenterPopover.vue';
import HostSysOpsPanel from '@/components/hosts/sysops/HostSysOpsPanel.vue';
import HostsView from '@/views/HostsView.vue';
import OverviewView from '@/views/OverviewView.vue';
import AutomationView from '@/views/AutomationView.vue';
import GitHubHubView from '@/views/GitHubHubView.vue';
import { createAppRouter, findFirstPermittedRoute } from '@/router';
import { useAuthStore, type WorkspaceRole } from '@/stores/authStore';

const WS_ID = '11111111-aaaa-4bbb-8ccc-000000000001';
const NODE_MASTER = '22222222-aaaa-4bbb-8ccc-000000000001';
const APP_A_ID = '33333333-aaaa-4bbb-8ccc-000000000001';
const APP_B_ID = '33333333-aaaa-4bbb-8ccc-000000000002';
const REL_1_ID = '44444444-aaaa-4bbb-8ccc-000000000001';
const ADMIN_ID = '55555555-aaaa-4bbb-8ccc-000000000001';
const USER_A_ID = '55555555-aaaa-4bbb-8ccc-000000000002';
const USER_B_ID = '55555555-aaaa-4bbb-8ccc-000000000003';
const USER_C_ID = '55555555-aaaa-4bbb-8ccc-000000000004';

const TEST_SESSION_TOKEN = ['tok', 'stage8', 'iam', 'gating'].join('-');

function jsonRes(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function forbiddenRes(path: string): Response {
  return jsonRes(
    { error: { code: 'FORBIDDEN', message: `Forbidden: ${path}`, request_id: 'r-403' } },
    403,
  );
}

function seedSession(opts: {
  id: string;
  role: WorkspaceRole;
  permissions?: EffectivePermissionsDto | null;
}): void {
  const auth = useAuthStore();
  auth.setSession(TEST_SESSION_TOKEN, {
    id: opts.id,
    email: `${opts.id}@local`,
    display_name: opts.role.toUpperCase(),
    role: opts.role,
    workspace_id: WS_ID,
    totp_enabled: true,
    is_superadmin: false,
    governance_mode: 'solo_devops',
    workspaces: [
      {
        id: WS_ID,
        name: 'Primary Ops',
        role: opts.role,
        governance_mode: 'solo_devops',
      },
    ],
  });
  auth.setPermissions(opts.permissions ?? null);
}

function makeUserA(): EffectivePermissionsDto {
  return {
    workspace_id: WS_ID,
    user_id: USER_A_ID,
    base_role: 'operator',
    is_superadmin: false,
    custom_policy_only: true,
    allowed_cluster_ids: null,
    allowed_namespaces: null,
    assigned_roles: [],
    effective_capabilities: [
      CAPABILITY.HOSTS_READ,
      CAPABILITY.NGINX_READ,
      CAPABILITY.NGINX_WRITE,
      CAPABILITY.DEPLOY_READ,
      CAPABILITY.DEPLOY_WRITE,
      CAPABILITY.DEPLOY_TRIGGER,
      CAPABILITY.LOGS_READ,
    ],
    grants: [
      {
        effect: GRANT_EFFECT.ALLOW,
        capability: CAPABILITY.HOSTS_READ,
        resource_kind: RESOURCE_KIND.NODE,
        resource_id: NODE_MASTER,
      },
      {
        effect: GRANT_EFFECT.ALLOW,
        capability: CAPABILITY.NGINX_READ,
        resource_kind: RESOURCE_KIND.NODE,
        resource_id: NODE_MASTER,
      },
      {
        effect: GRANT_EFFECT.ALLOW,
        capability: CAPABILITY.NGINX_WRITE,
        resource_kind: RESOURCE_KIND.NODE,
        resource_id: NODE_MASTER,
      },
      {
        effect: GRANT_EFFECT.ALLOW,
        capability: CAPABILITY.DEPLOY_READ,
        resource_kind: RESOURCE_KIND.DEPLOY_APP,
        resource_id: APP_A_ID,
      },
      {
        effect: GRANT_EFFECT.ALLOW,
        capability: CAPABILITY.DEPLOY_WRITE,
        resource_kind: RESOURCE_KIND.DEPLOY_APP,
        resource_id: APP_A_ID,
      },
      {
        effect: GRANT_EFFECT.ALLOW,
        capability: CAPABILITY.DEPLOY_TRIGGER,
        resource_kind: RESOURCE_KIND.DEPLOY_APP,
        resource_id: APP_A_ID,
      },
      {
        effect: GRANT_EFFECT.ALLOW,
        capability: CAPABILITY.LOGS_READ,
        resource_kind: RESOURCE_KIND.NODE,
        resource_id: NODE_MASTER,
      },
    ],
  };
}

function makeUserB(): EffectivePermissionsDto {
  return {
    workspace_id: WS_ID,
    user_id: USER_B_ID,
    base_role: 'operator',
    is_superadmin: false,
    custom_policy_only: true,
    allowed_cluster_ids: null,
    allowed_namespaces: null,
    assigned_roles: [],
    effective_capabilities: [CAPABILITY.DEPLOY_READ, CAPABILITY.GITHUB_MANAGE],
    grants: [
      {
        effect: GRANT_EFFECT.ALLOW,
        capability: CAPABILITY.DEPLOY_READ,
        resource_kind: RESOURCE_KIND.WILDCARD,
        resource_id: null,
      },
      {
        effect: GRANT_EFFECT.ALLOW,
        capability: CAPABILITY.GITHUB_MANAGE,
        resource_kind: RESOURCE_KIND.WILDCARD,
        resource_id: null,
      },
    ],
  };
}

function makeUserC(): EffectivePermissionsDto {
  return {
    workspace_id: WS_ID,
    user_id: USER_C_ID,
    base_role: 'operator',
    is_superadmin: false,
    custom_policy_only: true,
    allowed_cluster_ids: null,
    allowed_namespaces: null,
    assigned_roles: [],
    effective_capabilities: [
      CAPABILITY.HOSTS_READ,
      CAPABILITY.REDIS_READ,
      CAPABILITY.REDIS_WRITE,
    ],
    grants: [
      {
        effect: GRANT_EFFECT.ALLOW,
        capability: CAPABILITY.HOSTS_READ,
        resource_kind: RESOURCE_KIND.NODE,
        resource_id: NODE_MASTER,
      },
      {
        effect: GRANT_EFFECT.ALLOW,
        capability: CAPABILITY.REDIS_READ,
        resource_kind: RESOURCE_KIND.WILDCARD,
        resource_id: null,
      },
      {
        effect: GRANT_EFFECT.ALLOW,
        capability: CAPABILITY.REDIS_WRITE,
        resource_kind: RESOURCE_KIND.WILDCARD,
        resource_id: null,
      },
    ],
  };
}

function makeHostMaster(): HostSummaryDto {
  return {
    id: NODE_MASTER,
    workspace_id: WS_ID,
    cluster_id: null,
    hostname: 'k8smater',
    runtime_kind: 'kubernetes',
    status: 'online',
    agent_version: '0.8.5',
    os_arch: 'linux/amd64',
    host_shell_enabled: false,
    sysops_enabled: true,
    last_heartbeat_at: '2026-12-12T12:00:00Z',
    checked_at: '2026-12-12T12:00:00Z',
    metadata: {},
    tunnel_connected: true,
    tunnel_rtt_ms: 4,
    dropped_logs_total: 0,
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-12T12:00:00Z',
  };
}

function makeDeployApp(overrides: Partial<DeployAppDto> = {}): DeployAppDto {
  return {
    id: APP_A_ID,
    workspace_id: WS_ID,
    name: 'App A Stage8',
    slug: 'app-a-stage8',
    build_kind: DEPLOY_BUILD_KIND.DOCKERFILE,
    node_id: NODE_MASTER,
    cluster_id: null,
    k8s_namespace: null,
    repo_url: 'https://example.com/org/app-a-stage8.git',
    branch: 'main',
    git_username: null,
    dockerfile_path: 'Dockerfile',
    compose_path: null,
    manifest_path: null,
    build_context_dir: '.',
    target_port: 8080,
    host_port: 8081,
    public_domain: 'app-a.example.com',
    allow_bind_mounts: false,
    auto_deploy: true,
    require_approval: false,
    has_deploy_token: false,
    deploy_token_key_version: 1,
    webhook_secret_key_version: 1,
    webhook_url_path: `/api/v1/deploy/webhooks/${WS_ID}/${APP_A_ID}`,
    active_release_id: REL_1_ID,
    last_status: DEPLOY_APP_STATUS.SUCCEEDED,
    last_commit_sha: '11223344556677889900aabbccddeeff00112233',
    last_deployed_at: '2026-12-12T11:00:00Z',
    last_webhook_at: null,
    created_by: ADMIN_ID,
    created_at: '2026-12-10T00:00:00Z',
    updated_at: '2026-12-12T11:00:00Z',
    ...overrides,
  };
}

function makeRelease(appId = APP_A_ID): DeployReleaseDto {
  return {
    id: REL_1_ID,
    workspace_id: WS_ID,
    app_id: appId,
    release_number: 1,
    trigger_kind: DEPLOY_TRIGGER_KIND.MANUAL,
    status: DEPLOY_RELEASE_STATUS.SUCCEEDED,
    branch: 'main',
    commit_sha: '11223344556677889900aabbccddeeff00112233',
    image_tag: 'k8sagents-app-a:11223344',
    rollback_from_release_id: null,
    has_log: true,
    log_truncated: false,
    error_message: null,
    duration_ms: 1200,
    triggered_by: USER_A_ID,
    started_at: '2026-12-12T11:00:00Z',
    finished_at: '2026-12-12T11:00:01Z',
  };
}

function makeEnvVar(appId = APP_A_ID): DeployEnvVarDto {
  return {
    id: 'env-stage8-1',
    app_id: appId,
    env_key: 'APP_ENV',
    value: 'production',
    has_value: true,
    is_secret: false,
    is_build_arg: false,
    key_version: 1,
    created_at: '2026-12-10T00:00:00Z',
    updated_at: '2026-12-12T11:00:00Z',
  };
}

describe('Stage 8 Live 4-Persona IAM Gating Regression Matrix (Zero Unexpected 403s)', () => {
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

  it('P1-2: locks ROUTE_CAPABILITY_MAP so User A hides /workloads & /github, User B lands on /github, and User C hides /automation', async () => {
    expect(ROUTE_CAPABILITY_MAP['/workloads']).toEqual([
      CAPABILITY.DOCKER_READ,
      CAPABILITY.K8S_READ,
    ]);
    expect(ROUTE_CAPABILITY_MAP['/github']).toEqual([CAPABILITY.GITHUB_MANAGE]);
    expect(ROUTE_CAPABILITY_MAP['/automation']).toEqual([
      CAPABILITY.AUTOMATION_READ,
      CAPABILITY.DEPLOY_READ,
      CAPABILITY.GITHUB_MANAGE,
      CAPABILITY.SCRIPTS_RUN,
    ]);

    // User A: sees /, /hosts, /logs, /automation (NO /workloads, NO /github)
    seedSession({ id: USER_A_ID, role: 'operator', permissions: makeUserA() });
    const routerA = createAppRouter(createMemoryHistory());
    await routerA.push('/hosts');
    await routerA.isReady();
    const sidebarA = mount(AppSidebar, { global: { plugins: [routerA, ui] } });
    expect(sidebarA.findAll('.sidebar-link').map((el) => el.attributes('href'))).toEqual([
      '/',
      '/hosts',
      '/logs',
      '/automation',
    ]);
    sidebarA.unmount();

    // User B: findFirstPermittedRoute lands on /github (NOT /workloads!), sees /github & /automation
    seedSession({ id: USER_B_ID, role: 'operator', permissions: makeUserB() });
    const authB = useAuthStore();
    expect(findFirstPermittedRoute((caps) => authB.canAny(caps))).toBe('/github');

    const routerB = createAppRouter(createMemoryHistory());
    await routerB.push('/');
    await routerB.isReady();
    expect(routerB.currentRoute.value.path).toBe('/github');
    await routerB.push('/workloads');
    expect(routerB.currentRoute.value.path).toBe('/github');

    const sidebarB = mount(AppSidebar, { global: { plugins: [routerB, ui] } });
    expect(sidebarB.findAll('.sidebar-link').map((el) => el.attributes('href'))).toEqual([
      '/github',
      '/automation',
    ]);
    sidebarB.unmount();

    // User C: sees /, /hosts, /backups ONLY (NO /automation!)
    seedSession({ id: USER_C_ID, role: 'operator', permissions: makeUserC() });
    const routerC = createAppRouter(createMemoryHistory());
    await routerC.push('/automation');
    await routerC.isReady();
    expect(routerC.currentRoute.value.path).toBe('/');

    const sidebarC = mount(AppSidebar, { global: { plugins: [routerC, ui] } });
    expect(sidebarC.findAll('.sidebar-link').map((el) => el.attributes('href'))).toEqual([
      '/',
      '/hosts',
      '/backups',
    ]);
    sidebarC.unmount();
  });

  it('P1-1 & P1-5 (User A on /hosts & HostSysOpsPanel): skips listClusters, hides K8s/PG/Files tabs, renders k8smater, opens Nginx subtab with write UI unlocked', async () => {
    seedSession({ id: USER_A_ID, role: 'operator', permissions: makeUserA() });

    const seenUrls: string[] = [];
    const forbiddenHits: string[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      seenUrls.push(url);
      if (
        url.includes('/api/v1/clusters') ||
        url.includes('/api/v1/settings') ||
        url.includes('/pg-ha') ||
        url.includes('/firewall') ||
        url.includes('/packages') ||
        url.includes('/schedules')
      ) {
        forbiddenHits.push(url);
        return forbiddenRes(url);
      }
      if (url.includes('/api/v1/metrics/overview')) {
        return jsonRes({
          data: {
            total_nodes: 1,
            online_nodes: 1,
            degraded_nodes: 0,
            offline_nodes: 0,
            avg_cpu_pct: 18.5,
            total_mem_used_bytes: 2 * 1024 ** 3,
            total_mem_total_bytes: 8 * 1024 ** 3,
            checked_at: '2026-12-12T12:00:00Z',
            nodes: [],
          },
          meta: { request_id: 'r-ov' },
        });
      }
      if (url.includes('/nginx/revisions')) {
        return jsonRes({ data: [], meta: { request_id: 'r-rev' } });
      }
      if (url.includes('/nginx')) {
        return jsonRes({
          data: {
            checked_at: '2026-12-12T12:00:00Z',
            installed: true,
            active: true,
            version: 'nginx/1.24.0',
            layout: 'conf_d',
            vhosts: [
              {
                name: 'app-a.conf',
                layout: 'conf_d',
                path: '/etc/nginx/conf.d/app-a.conf',
                enabled: true,
                sha256: 'a'.repeat(64),
                size_bytes: 120,
                server_names: ['app-a.example.com'],
                listens: ['80'],
                proxy_passes: ['http://127.0.0.1:8081'],
                ssl_certs: [],
              },
            ],
            truncated: false,
          },
          meta: { request_id: 'r-ngx' },
        });
      }
      if (url.includes('/api/v1/hosts')) {
        return jsonRes({ data: [makeHostMaster()], meta: { request_id: 'r-hosts' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-default' } });
    });

    const router = createAppRouter(createMemoryHistory());
    await router.push('/hosts');
    await router.isReady();

    const wrap = mount(HostsView, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();
    await nextTick();

    expect(forbiddenHits).toEqual([]);
    expect(seenUrls.some((u) => u.includes('/api/v1/clusters'))).toBe(false);
    expect(wrap.find('.alert-banner').exists()).toBe(false);
    expect(wrap.text()).toContain('k8smater');
    expect(wrap.text()).toContain('1 / 1');

    // Only permitted tabs shown: Hosts, Baseline Drift, System Ops (NO Clusters, PG HA, Cluster Doctor, Files)
    const tabLabels = wrap.findAll('.underline-tabs [role="tab"]').map((el) => el.text().trim());
    expect(tabLabels.some((t) => t.includes('Linux & Agent Nodes'))).toBe(true);
    expect(tabLabels.some((t) => t.includes('Baseline Drift'))).toBe(true);
    expect(tabLabels.some((t) => t.includes('System Ops'))).toBe(true);
    expect(tabLabels.some((t) => t.includes('Kubernetes & Swarm Clusters'))).toBe(false);
    expect(tabLabels.some((t) => t.includes('PG HA'))).toBe(false);
    expect(tabLabels.some((t) => t.includes('Cluster Doctor'))).toBe(false);
    expect(tabLabels.some((t) => t === 'Files')).toBe(false);

    // Direct navigation to unauthorized ?tab=clusters falls back to hosts without calling listClusters
    await router.push('/hosts?tab=clusters');
    await flushPromises();
    await nextTick();
    expect(router.currentRoute.value.query.tab).toBe('hosts');
    expect(forbiddenHits).toEqual([]);

    // Navigate to System Ops -> auto-selects Nginx Proxy directly, hides Firewall/Packages/Cron, unlocks Nginx write buttons
    await router.push('/hosts?tab=sysops');
    await flushPromises();
    await nextTick();

    expect(forbiddenHits).toEqual([]);
    expect(wrap.find('[data-testid="sysops-subtab-nginx"]').exists()).toBe(true);
    expect(wrap.find('[data-testid="sysops-subtab-firewall"]').exists()).toBe(false);
    expect(wrap.find('[data-testid="sysops-subtab-packages"]').exists()).toBe(false);
    expect(wrap.find('[data-testid="sysops-subtab-schedules"]').exists()).toBe(false);
    expect(wrap.find('[data-testid="host-nginx-panel"]').exists()).toBe(true);
    expect(wrap.find('[data-testid="sysops-readonly-banner"]').exists()).toBe(false);
    expect(wrap.find('[data-testid="nginx-new-vhost-btn"]').exists()).toBe(true);
    expect(wrap.find('[data-testid="nginx-certbot-btn"]').exists()).toBe(true);
    expect(wrap.find('[data-testid="nginx-edit-app-a.conf"]').exists()).toBe(true);
    expect(wrap.find('[data-testid="nginx-delete-app-a.conf"]').exists()).toBe(true);
    expect(wrap.find('[data-testid="nginx-mode-traffic"]').exists()).toBe(true);

    // Adversarial: read-only nginx:read (no nginx:write) sees read-only banner & NO write buttons
    seedSession({
      id: USER_A_ID,
      role: 'operator',
      permissions: {
        ...makeUserA(),
        effective_capabilities: [CAPABILITY.HOSTS_READ, CAPABILITY.NGINX_READ],
        grants: [
          {
            effect: GRANT_EFFECT.ALLOW,
            capability: CAPABILITY.HOSTS_READ,
            resource_kind: RESOURCE_KIND.NODE,
            resource_id: NODE_MASTER,
          },
          {
            effect: GRANT_EFFECT.ALLOW,
            capability: CAPABILITY.NGINX_READ,
            resource_kind: RESOURCE_KIND.NODE,
            resource_id: NODE_MASTER,
          },
        ],
      },
    });
    const roSysops = mount(HostSysOpsPanel, {
      props: { hosts: [makeHostMaster()], isAdmin: false, workspaceId: WS_ID },
      global: { plugins: [router, ui] },
    });
    await flushPromises();
    await nextTick();
    expect(roSysops.find('[data-testid="sysops-readonly-banner"]').exists()).toBe(true);
    expect(roSysops.find('[data-testid="nginx-new-vhost-btn"]').exists()).toBe(false);
    expect(roSysops.find('[data-testid="nginx-edit-app-a.conf"]').exists()).toBe(false);
    roSysops.unmount();

    wrap.unmount();
  });

  it('P1-4 & P1-5 (User A & User B on /automation & GitDeployAppsPanel): auto-selects permitted tab, makes zero unauthorized fetches, unlocks write/trigger for User A and enforces read-only for User B', async () => {
    const appA = makeDeployApp({ id: APP_A_ID, name: 'App A Stage8', slug: 'app-a-stage8' });
    const appB = makeDeployApp({ id: APP_B_ID, name: 'App B ReadOnly', slug: 'app-b-readonly' });

    const forbiddenA: string[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (
        url.includes('/api/v1/automation/playbooks') ||
        url.includes('/api/v1/backups/policies') ||
        url.includes('/api/v1/audit') ||
        url.includes('/api/v1/clusters') ||
        url.includes('/api/v1/automation/schedules/matrix')
      ) {
        forbiddenA.push(url);
        return forbiddenRes(url);
      }
      if (url.includes('/api/v1/hosts')) {
        return jsonRes({ data: [makeHostMaster()], meta: { request_id: 'r-h' } });
      }
      if (url.includes(`/api/v1/deploy/apps/${APP_A_ID}/releases`)) {
        return jsonRes({ data: [makeRelease(APP_A_ID)], meta: { request_id: 'r-rel' } });
      }
      if (url.includes(`/api/v1/deploy/apps/${APP_A_ID}/env`)) {
        return jsonRes({ data: [makeEnvVar(APP_A_ID)], meta: { request_id: 'r-env' } });
      }
      if (url.includes('/api/v1/deploy/apps')) {
        return jsonRes({ data: [appA, appB], meta: { request_id: 'r-apps' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-def' } });
    });

    // User A: lands on /automation -> auto-selects Git Deploy Apps with zero 403s
    seedSession({
      id: USER_A_ID,
      role: 'operator',
      permissions: {
        ...makeUserA(),
        grants: [
          ...makeUserA().grants,
          {
            effect: GRANT_EFFECT.ALLOW,
            capability: CAPABILITY.DEPLOY_READ,
            resource_kind: RESOURCE_KIND.DEPLOY_APP,
            resource_id: APP_B_ID,
          },
        ],
      },
    });

    const routerA = createAppRouter(createMemoryHistory());
    await routerA.push('/automation');
    await routerA.isReady();

    const wrapA = mount(AutomationView, {
      global: { plugins: [routerA, ui] },
      attachTo: document.body,
    });
    await flushPromises();
    await nextTick();

    expect(forbiddenA).toEqual([]);
    expect(wrapA.findAll('[role="tab"]').map((el) => el.text().trim())).toEqual([
      'Git Deploy Apps',
    ]);
    expect(wrapA.find('[data-testid="new-deploy-app-btn"]').exists()).toBe(true);

    // Scoped per-app: non-Admin User A sees Deploy/Edit (NO Delete — backend delete_app requires Admin!) on App A,
    // and ONLY Inspect / Logs on App B (deploy:read only)
    const rowsA = wrapA.findAll('table.operational-table tbody tr');
    expect(rowsA).toHaveLength(2);
    const rowAppA = rowsA.find((r) => r.text().includes('app-a-stage8'))!;
    const rowAppB = rowsA.find((r) => r.text().includes('app-b-readonly'))!;
    expect(rowAppA.findAll('button').map((b) => b.text().trim())).toEqual([
      'Deploy',
      'Inspect / Logs',
      'Edit',
    ]);
    expect(rowAppB.findAll('button').map((b) => b.text().trim())).toEqual(['Inspect / Logs']);

    // Open App A drawer -> Deploy Now, Rollback enabled, Env Vault writable!
    await wrapA.find(`[data-testid="inspect-deploy-app-${APP_A_ID}"]`).trigger('click');
    await flushPromises();
    await nextTick();
    expect(document.body.querySelector('[data-testid="drawer-deploy-now-btn"]')).not.toBeNull();
    const rbBtnA = document.body.querySelector<HTMLButtonElement>(`[data-testid="rollback-release-${REL_1_ID}"]`);
    expect(rbBtnA?.disabled).toBe(false);
    document.body.querySelector<HTMLButtonElement>('[data-testid="deploy-subtab-env"]')?.click();
    await nextTick();
    expect(document.body.querySelector('[data-testid="env-save-btn"]')).not.toBeNull();
    expect(document.body.querySelector('[data-testid="delete-env-APP_ENV"]')).not.toBeNull();
    wrapA.unmount();

    // User B: deploy:read + github:manage -> ZERO /playbooks, /hosts, /backups/policies, /clusters calls; strictly read-only Deploy UI
    document.body.innerHTML = '';
    const forbiddenB: string[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (
        url.includes('/api/v1/automation/playbooks') ||
        url.includes('/api/v1/hosts') ||
        url.includes('/api/v1/backups/policies') ||
        url.includes('/api/v1/audit') ||
        url.includes('/api/v1/clusters')
      ) {
        forbiddenB.push(url);
        return forbiddenRes(url);
      }
      if (url.includes('/api/v1/automation/gitops/webhooks')) {
        return jsonRes({ data: [], meta: { request_id: 'r-go' } });
      }
      if (url.includes(`/api/v1/deploy/apps/${APP_A_ID}/releases`)) {
        return jsonRes({ data: [makeRelease(APP_A_ID)], meta: { request_id: 'r-rel' } });
      }
      if (url.includes(`/api/v1/deploy/apps/${APP_A_ID}/env`)) {
        return jsonRes({ data: [makeEnvVar(APP_A_ID)], meta: { request_id: 'r-env' } });
      }
      if (url.includes('/api/v1/deploy/apps')) {
        return jsonRes({ data: [appA], meta: { request_id: 'r-apps' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-def' } });
    });

    seedSession({ id: USER_B_ID, role: 'operator', permissions: makeUserB() });
    const routerB = createAppRouter(createMemoryHistory());
    await routerB.push('/automation?tab=deploy');
    await routerB.isReady();

    const wrapB = mount(AutomationView, {
      global: { plugins: [routerB, ui] },
      attachTo: document.body,
    });
    await flushPromises();
    await nextTick();

    expect(forbiddenB).toEqual([]);
    expect(wrapB.findAll('[role="tab"]').map((el) => el.text().trim())).toEqual([
      'GitOps Webhooks',
      'Git Deploy Apps',
    ]);
    expect(wrapB.find('[data-testid="new-deploy-app-btn"]').exists()).toBe(false);
    const rowB = wrapB.find('table.operational-table tbody tr');
    expect(rowB.findAll('button').map((b) => b.text().trim())).toEqual(['Inspect / Logs']);

    // Open App A drawer as User B -> strictly read-only audit mode
    await wrapB.find(`[data-testid="inspect-deploy-app-${APP_A_ID}"]`).trigger('click');
    await flushPromises();
    await nextTick();
    expect(document.body.querySelector('[data-testid="drawer-deploy-now-btn"]')).toBeNull();
    const rbBtnB = document.body.querySelector<HTMLButtonElement>(`[data-testid="rollback-release-${REL_1_ID}"]`);
    expect(rbBtnB?.disabled).toBe(true);
    document.body.querySelector<HTMLButtonElement>('[data-testid="deploy-subtab-env"]')?.click();
    await nextTick();
    expect(document.body.querySelector('[data-testid="env-save-btn"]')).toBeNull();
    expect(document.body.querySelector('[data-testid="delete-env-APP_ENV"]')).toBeNull();
    wrapB.unmount();

    // Reviewer P1-2: custom_policy_only user with ONLY AUTOMATION_READ MUST NOT see GitOps Webhooks or Script Runner
    document.body.innerHTML = '';
    const autoReadForbidden: string[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (
        url.includes('/api/v1/automation/gitops/webhooks') ||
        url.includes('/api/v1/automation/scripts/')
      ) {
        autoReadForbidden.push(url);
        return forbiddenRes(url);
      }
      return jsonRes({ data: [], meta: { request_id: 'r-auto-ro' } });
    });
    seedSession({
      id: USER_A_ID,
      role: 'operator',
      permissions: {
        workspace_id: WS_ID,
        user_id: USER_A_ID,
        base_role: 'operator',
        is_superadmin: false,
        custom_policy_only: true,
        allowed_cluster_ids: null,
        allowed_namespaces: null,
        assigned_roles: [],
        effective_capabilities: [CAPABILITY.AUTOMATION_READ],
        grants: [
          {
            effect: GRANT_EFFECT.ALLOW,
            capability: CAPABILITY.AUTOMATION_READ,
            resource_kind: RESOURCE_KIND.WILDCARD,
            resource_id: null,
          },
        ],
      },
    });
    const routerAutoRo = createAppRouter(createMemoryHistory());
    await routerAutoRo.push('/automation?tab=scripts');
    await routerAutoRo.isReady();
    const wrapAutoRo = mount(AutomationView, {
      global: { plugins: [routerAutoRo, ui] },
    });
    await flushPromises();
    await nextTick();
    const autoRoTabs = wrapAutoRo
      .findAll('[role="tab"]')
      .map((el) => el.text().replace(/\s*\(\d+\)\s*$/, '').trim());
    expect(autoRoTabs).toEqual(['Playbooks', 'Execution History', 'Schedule Matrix']);
    expect(autoRoTabs).not.toContain('GitOps Webhooks');
    expect(autoRoTabs).not.toContain('Script Runner');
    expect(autoReadForbidden).toEqual([]);
    wrapAutoRo.unmount();
  });

  it('P1-3 (User C on OverviewView & NotificationCenterPopover): makes zero workloads/incidents/alert-rules/backup-policies/settings calls', async () => {
    seedSession({ id: USER_C_ID, role: 'operator', permissions: makeUserC() });

    const forbiddenUrls: string[] = [];
    const seenUrls: string[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      seenUrls.push(url);
      if (
        url.includes('/api/v1/workloads') ||
        url.includes('/api/v1/incidents') ||
        url.includes('/api/v1/alerts/rules') ||
        url.includes('/api/v1/backups/policies') ||
        url.includes('/api/v1/settings')
      ) {
        forbiddenUrls.push(url);
        return forbiddenRes(url);
      }
      if (url.includes('/api/v1/metrics/overview')) {
        return jsonRes({
          data: {
            total_nodes: 1,
            online_nodes: 1,
            degraded_nodes: 0,
            offline_nodes: 0,
            avg_cpu_pct: 22.0,
            total_mem_used_bytes: 2 * 1024 ** 3,
            total_mem_total_bytes: 8 * 1024 ** 3,
            checked_at: '2026-12-12T12:00:00Z',
            nodes: [
              {
                node_id: NODE_MASTER,
                hostname: 'k8smater',
                runtime_kind: 'kubernetes',
                status: 'online',
                cpu_pct: 22.0,
                mem_used_bytes: 2 * 1024 ** 3,
                mem_total_bytes: 8 * 1024 ** 3,
                disk_used_bytes: 20 * 1024 ** 3,
                disk_total_bytes: 100 * 1024 ** 3,
                net_rx_bytes_sec: 1000,
                net_tx_bytes_sec: 500,
                load_1m: 0.4,
                tunnel_rtt_ms: 4,
                checked_at: '2026-12-12T12:00:00Z',
              },
            ],
          },
          meta: { request_id: 'r-ov' },
        });
      }
      if (url.includes('/api/v1/metrics/fleet')) {
        return jsonRes({ data: { points: [], top_nodes: null }, meta: { request_id: 'r-fl' } });
      }
      if (url.endsWith('/readyz')) {
        return jsonRes({ status: 'ready', checks: { postgres: 'ok', tunnel_hub: 'ok' }, stale: false });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-def' } });
    });

    const router = createAppRouter(createMemoryHistory());
    await router.push('/');
    await router.isReady();

    const overviewWrap = mount(OverviewView, {
      global: { plugins: [router, ui] },
    });
    await flushPromises();
    await nextTick();

    expect(forbiddenUrls).toEqual([]);
    expect(overviewWrap.find('.alert-banner').exists()).toBe(false);
    expect(overviewWrap.text()).toContain('k8smater');
    overviewWrap.unmount();

    // NotificationCenterPopover for User C (no alerts:read): zero /api/v1/incidents calls on mount OR click!
    const notifWrap = mount(NotificationCenterPopover, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();
    await notifWrap.find('button[aria-label="Open notifications"]').trigger('click');
    await flushPromises();
    expect(forbiddenUrls).toEqual([]);
    expect(seenUrls.some((u) => u.includes('/api/v1/incidents'))).toBe(false);
    notifWrap.unmount();

    // Read-only custom_policy_only operator (hosts:read ONLY): zero /incidents AND zero /approvals calls
    const roOperatorUrls: string[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      roOperatorUrls.push(String(input));
      return forbiddenRes(String(input));
    });
    seedSession({
      id: USER_C_ID,
      role: 'operator',
      permissions: {
        workspace_id: WS_ID,
        user_id: USER_C_ID,
        base_role: 'operator',
        is_superadmin: false,
        custom_policy_only: true,
        allowed_cluster_ids: null,
        allowed_namespaces: null,
        assigned_roles: [],
        effective_capabilities: [CAPABILITY.HOSTS_READ],
        grants: [
          {
            effect: GRANT_EFFECT.ALLOW,
            capability: CAPABILITY.HOSTS_READ,
            resource_kind: RESOURCE_KIND.NODE,
            resource_id: NODE_MASTER,
          },
        ],
      },
    });
    const roNotifWrap = mount(NotificationCenterPopover, {
      global: { plugins: [router, ui] },
    });
    await flushPromises();
    expect(roOperatorUrls).toEqual([]);
    roNotifWrap.unmount();
  });

  it('P2: GitHubHubView renders root <div> (no nested <main> inside AppShell) and HostsView preserves Table/Cards toggle without SWR tab snap-back', async () => {
    seedSession({ id: USER_B_ID, role: 'operator', permissions: makeUserB() });
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/api/v1/git-hub/')) {
        return jsonRes({ data: { items: [], next_cursor: null }, meta: { request_id: 'r-gh' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-def' } });
    });

    const router = createAppRouter(createMemoryHistory());
    await router.push('/github');
    await router.isReady();

    const ghWrap = mount(GitHubHubView, { global: { plugins: [router, ui] } });
    await flushPromises();
    expect(ghWrap.element.tagName).toBe('DIV');
    ghWrap.unmount();

    const shellWrap = mount(AppShell, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();
    await nextTick();
    expect(shellWrap.findAll('main')).toHaveLength(1);
    shellWrap.unmount();
  });

  it('Class 3 (Concurrency, SWR Refresh Tab Stability & Admin Wildcard Parity): preserves active tab across SWR count changes, toggles Table/Cards, aborts on unmount, and preserves full Admin access', async () => {
    seedSession({ id: ADMIN_ID, role: 'admin', permissions: null });
    let hostsCallCount = 0;
    const pendingSignals: AbortSignal[] = [];
    let holdNextOverview = false;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (holdNextOverview && url.includes('/api/v1/metrics/overview') && init?.signal) {
        pendingSignals.push(init.signal);
        return new Promise<Response>((_resolve, reject) => {
          init.signal?.addEventListener('abort', () =>
            reject(new DOMException('Aborted', 'AbortError')),
          );
        });
      }
      if (url.includes('/api/v1/hosts') && !url.includes('/nginx') && !url.includes('/firewall')) {
        hostsCallCount += 1;
        const list =
          hostsCallCount >= 2
            ? [makeHostMaster(), { ...makeHostMaster(), id: '22222222-aaaa-4bbb-8ccc-000000000002', hostname: 'k8sworker01' }]
            : [makeHostMaster()];
        return jsonRes({ data: list, meta: { request_id: 'r-h' } });
      }
      if (url.includes('/api/v1/clusters')) {
        return jsonRes({ data: [], meta: { request_id: 'r-c' } });
      }
      if (url.includes('/api/v1/metrics/overview')) {
        return jsonRes({
          data: {
            total_nodes: 1,
            online_nodes: 1,
            degraded_nodes: 0,
            offline_nodes: 0,
            avg_cpu_pct: 12.0,
            total_mem_used_bytes: 2 * 1024 ** 3,
            total_mem_total_bytes: 8 * 1024 ** 3,
            checked_at: '2026-12-12T12:00:00Z',
            nodes: [],
          },
          meta: { request_id: 'r-ov' },
        });
      }
      if (url.includes('/api/v1/workloads')) {
        return jsonRes({ data: { items: [], k8s_configured: false }, meta: { request_id: 'r-wl' } });
      }
      if (url.includes('/api/v1/incidents')) {
        return jsonRes({ data: [], meta: { request_id: 'r-inc' } });
      }
      if (url.includes('/firewall')) {
        return jsonRes({
          data: {
            checked_at: '2026-12-12T12:00:00Z',
            backend: 'ufw',
            active: true,
            writable: true,
            protected_tcp_ports: [22, 443],
            rules: [],
            truncated: false,
          },
          meta: { request_id: 'r-fw' },
        });
      }
      if (url.endsWith('/readyz')) {
        return jsonRes({ status: 'ready', checks: { postgres: 'ok', tunnel_hub: 'ok' }, stale: false });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-def' } });
    });

    const router = createAppRouter(createMemoryHistory());
    await router.push('/hosts');
    await router.isReady();

    const hostsWrap = mount(HostsView, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();
    await nextTick();

    // Admin wildcard sees ALL 7 tabs in HostsView
    expect(hostsWrap.findAll('.underline-tabs [role="tab"]')).toHaveLength(7);

    // Table / Cards segmented toggle switches viewMode cleanly
    const modeBtns = hostsWrap.findAll('.filter-toolbar .segmented-btn');
    expect(modeBtns.map((b) => b.text().trim())).toEqual(['Table', 'Cards']);
    await modeBtns[1].trigger('click');
    await nextTick();
    expect(modeBtns[1].classes()).toContain('is-active');

    // Switch to System Ops tab; triggering window focus SWR revalidation (changing host count 1 -> 2) MUST NOT snap tab back
    const sysopsTab = hostsWrap
      .findAll('.underline-tabs [role="tab"]')
      .find((b) => b.text().includes('System Ops'))!;
    await sysopsTab.trigger('click');
    await flushPromises();
    await nextTick();
    expect(hostsWrap.find('[data-testid="host-sysops-panel"]').exists()).toBe(true);

    window.dispatchEvent(new Event('focus'));
    await flushPromises();
    await nextTick();
    expect(hostsWrap.find('[data-testid="host-sysops-panel"]').exists()).toBe(true);
    expect(hostsWrap.find('[data-testid="sysops-subtab-firewall"]').exists()).toBe(true);
    expect(hostsWrap.find('[data-testid="sysops-subtab-nginx"]').exists()).toBe(true);
    hostsWrap.unmount();

    // Unmount aborts in-flight OverviewView query cleanly
    clearAllSwrCache();
    holdNextOverview = true;
    await router.push('/');
    await router.isReady();
    const ovWrap = mount(OverviewView, { global: { plugins: [router, ui] } });
    await nextTick();
    expect(pendingSignals.length).toBeGreaterThanOrEqual(1);
    expect(pendingSignals[0]?.aborted).toBe(false);
    ovWrap.unmount();
    expect(pendingSignals[0]?.aborted).toBe(true);
  });
});
