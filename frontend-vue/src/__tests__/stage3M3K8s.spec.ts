import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { nextTick } from 'vue';
import ui from '@nuxt/ui/vue-plugin';
import { CANONICAL_ROUTES, createAppRouter } from '@/router';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import AppShell from '@/components/layout/AppShell.vue';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import ClusterModal from '@/components/hosts/ClusterModal.vue';
import HostsView from '@/views/HostsView.vue';
import WorkloadsView from '@/views/WorkloadsView.vue';
import K8sApplyYamlModal from '@/components/workloads/K8sApplyYamlModal.vue';
import HelmReleasesTab from '@/components/workloads/HelmReleasesTab.vue';
import K8sTopologyTab from '@/components/workloads/K8sTopologyTab.vue';
import K8sRbacTab from '@/components/workloads/K8sRbacTab.vue';
import {
  buildClusterMutateApprovalHelper,
  type ClusterSummaryDto,
  type HostSummaryDto,
} from '@/api/hosts';
import {
  buildHelmRollbackApprovalHelper,
  buildHelmUninstallApprovalHelper,
  buildK8sApplyApprovalHelper,
  detectPrivilegedK8sYaml,
} from '@/api/k8sExtended';
import {
  clusterAuthModeLabel,
  clusterConnectionModeLabel,
  helmStatusLabel,
  k8sDiffActionLabel,
} from '@/utils/format';

const WS_A = '11111111-2222-4333-8444-555555555555';
const WS_B = '99999999-8888-4777-8666-555555555555';
const NODE_RELAY = 'aaaa1111-2222-4333-8444-555555555555';
const CLUSTER_1 = 'cccc1111-2222-4333-8444-555555555555';
const APPROVAL_UUID = '01935a7b-4f10-7000-8000-000000000088';

const jsonRes = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

const makeUser = (role: 'admin' | 'operator' | 'viewer' = 'admin') => ({
  id: `u-${role}`,
  email: `${role}@local`,
  display_name: role,
  role,
  workspace_id: WS_A,
  totp_enabled: true,
  workspaces: [
    { id: WS_A, name: 'Workspace Alpha', role },
    { id: WS_B, name: 'Workspace Beta', role },
  ],
});

const makeHost = (overrides: Partial<HostSummaryDto> = {}): HostSummaryDto => ({
  id: NODE_RELAY,
  workspace_id: WS_A,
  cluster_id: null,
  hostname: 'edge-relay-01',
  runtime_kind: 'kubernetes',
  status: 'online',
  agent_version: '0.3.0',
  os_arch: 'linux/amd64',
  host_shell_enabled: false,
  last_heartbeat_at: '2026-12-01T12:00:00Z',
  checked_at: '2026-12-01T12:00:00Z',
  metadata: {},
  tunnel_connected: true,
  tunnel_rtt_ms: 4,
  dropped_logs_total: 0,
  created_at: '2026-12-01T00:00:00Z',
  updated_at: '2026-12-01T12:00:00Z',
  ...overrides,
});

const makeCluster = (overrides: Partial<ClusterSummaryDto> = {}): ClusterSummaryDto => ({
  id: CLUSTER_1,
  name: 'nat-eks-edge',
  kind: 'kubernetes',
  auth_mode: 'in_cluster_sa',
  connection_mode: 'agent_tunnel',
  relay_node_id: NODE_RELAY,
  eks_cluster_name: null,
  aws_region: null,
  api_endpoint: 'https://kubernetes.default.svc:443',
  has_credentials: true,
  status: 'healthy',
  checked_at: '2026-12-01T12:05:00Z',
  last_error: null,
  created_at: '2026-12-01T10:00:00Z',
  updated_at: '2026-12-01T12:05:00Z',
  ...overrides,
});

async function submitStepUpOtp(code: string): Promise<void> {
  await nextTick();
  const input = document.body.querySelector<HTMLInputElement>('#step-up-totp-code');
  expect(input).not.toBeNull();
  if (input) {
    input.value = code;
    input.dispatchEvent(new Event('input'));
  }
  await nextTick();
  input?.closest('form')?.dispatchEvent(new Event('submit', { cancelable: true }));
  await flushPromises();
}

function setField(selector: string, value: string): void {
  const el = document.body.querySelector<
    HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement
  >(selector);
  expect(el).not.toBeNull();
  if (el) {
    el.value = value;
    el.dispatchEvent(new Event(el.tagName === 'SELECT' ? 'change' : 'input'));
  }
}

function setCheck(selector: string, checked: boolean): void {
  const el = document.body.querySelector<HTMLInputElement>(selector);
  expect(el).not.toBeNull();
  if (el) {
    el.checked = checked;
    el.dispatchEvent(new Event('change'));
  }
}

describe('Stage 3 M3-C K8s Multi-Doc Diff/SSA, Helm v3, Topology DAG, RBAC & Tunnel Relay UI', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    localStorage.clear();
    sessionStorage.clear();
    document.body.innerHTML = '';
  });

  afterEach(() => {
    vi.restoreAllMocks();
    document.body.innerHTML = '';
  });

  it('Class 1: preserves 14 canonical routes and matches M3-A 4-Eyes JSON contracts & YAML privilege detection', () => {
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

    expect(clusterConnectionModeLabel('agent_tunnel')).toBe('Tunnel Relay');
    expect(clusterConnectionModeLabel('direct')).toBe('Direct API');
    expect(clusterAuthModeLabel('in_cluster_sa')).toBe('In-Cluster SA');
    expect(k8sDiffActionLabel('create')).toBe('Create');
    expect(k8sDiffActionLabel('update')).toBe('Configure');
    expect(k8sDiffActionLabel('unchanged')).toBe('Unchanged');
    expect(helmStatusLabel('deployed')).toBe('Deployed');

    const createClusterHelper = buildClusterMutateApprovalHelper({
      mode: 'create',
      name: 'relay-cluster-01',
      connection_mode: 'agent_tunnel',
      relay_node_id: NODE_RELAY,
      auth_mode: 'in_cluster_sa',
      api_endpoint: 'https://kubernetes.default.svc:443',
    });
    expect(createClusterHelper.action_kind).toBe('cluster.mutate');
    expect(createClusterHelper.target_id).toBe('relay-cluster-01');
    expect(createClusterHelper.canonical_json).toBe(
      `{"api_endpoint":"https://kubernetes.default.svc:443","auth_mode":"in_cluster_sa","connection_mode":"agent_tunnel","name":"relay-cluster-01","relay_node_id":"${NODE_RELAY}"}`,
    );

    const updateClusterHelper = buildClusterMutateApprovalHelper({
      mode: 'update',
      cluster_id: CLUSTER_1,
      name: 'relay-cluster-01',
      connection_mode: 'agent_tunnel',
      relay_node_id: NODE_RELAY,
      auth_mode: 'kubeconfig',
      api_endpoint: 'https://10.0.0.15:6443',
    });
    expect(updateClusterHelper.target_id).toBe(CLUSTER_1);
    expect(updateClusterHelper.canonical_json).toBe(
      `{"api_endpoint":"https://10.0.0.15:6443","auth_mode":"kubeconfig","cluster_id":"${CLUSTER_1}","connection_mode":"agent_tunnel","name":"relay-cluster-01","relay_node_id":"${NODE_RELAY}"}`,
    );

    const k8sWithNs = buildK8sApplyApprovalHelper({
      cluster_id: CLUSTER_1,
      manifest: 'kind: ClusterRole\nmetadata:\n  name: auditor\n',
      namespace: 'kube-system',
    });
    expect(k8sWithNs.action_kind).toBe('k8s.kube_system.mutate');
    expect(k8sWithNs.target_id).toBe(CLUSTER_1);
    expect(k8sWithNs.canonical_json).toBe(
      `{"action":"apply","cluster_id":"${CLUSTER_1}","manifest":"kind: ClusterRole\\nmetadata:\\n  name: auditor\\n","namespace":"kube-system"}`,
    );

    const k8sNoNs = buildK8sApplyApprovalHelper({
      cluster_id: CLUSTER_1,
      manifest: 'kind: ClusterRole\nmetadata:\n  name: auditor\n',
    });
    expect(k8sNoNs.canonical_json).toBe(
      `{"action":"apply","cluster_id":"${CLUSTER_1}","manifest":"kind: ClusterRole\\nmetadata:\\n  name: auditor\\n"}`,
    );

    const helmRb = buildHelmRollbackApprovalHelper({
      cluster_id: CLUSTER_1,
      namespace: 'apps',
      name: 'demo-app',
      target_revision: 1,
    });
    expect(helmRb.action_kind).toBe('helm.rollback');
    expect(helmRb.target_id).toBe(`${CLUSTER_1}:apps:demo-app`);
    expect(helmRb.canonical_json).toBe(
      `{"cluster_id":"${CLUSTER_1}","name":"demo-app","namespace":"apps","target_revision":1}`,
    );

    const helmUn = buildHelmUninstallApprovalHelper({
      cluster_id: CLUSTER_1,
      namespace: 'apps',
      name: 'demo-app',
      keep_history: false,
    });
    expect(helmUn.action_kind).toBe('helm.uninstall');
    expect(helmUn.target_id).toBe(`${CLUSTER_1}:apps:demo-app`);
    expect(helmUn.canonical_json).toBe(
      `{"cluster_id":"${CLUSTER_1}","keep_history":false,"name":"demo-app","namespace":"apps"}`,
    );

    expect(detectPrivilegedK8sYaml('kind: ConfigMap\nmetadata:\n  name: cm1\n', 'default')).toBe(false);
    expect(detectPrivilegedK8sYaml('kind: ConfigMap\nmetadata:\n  name: cm1\n', 'kube-system')).toBe(true);
    expect(detectPrivilegedK8sYaml('kind: ConfigMap\nmetadata:\n  name: cm1\n  namespace: kube-system\n', 'default')).toBe(true);
    expect(detectPrivilegedK8sYaml('kind: ConfigMap\nmetadata:\n  name: cm1\n---\nkind: ClusterRole\nmetadata:\n  name: r1\n', 'apps')).toBe(true);
  });

  it('Class 2 & 3: /hosts renders Tunnel Relay badge, registers agent_tunnel cluster with in_cluster_sa, edits via PUT with Step-Up + 4-Eyes, and cleans up cancelled Step-Up', async () => {
    useAuthStore().setSession('jwt-adm', makeUser('admin'));
    const router = createAppRouter(createMemoryHistory());
    await router.push('/hosts?tab=clusters');
    await router.isReady();

    let clusters: ClusterSummaryDto[] = [makeCluster()];
    const stepUpPayloads: Record<string, unknown>[] = [];
    const postCalls: { headers: Headers; body: Record<string, unknown> }[] = [];
    const putCalls: { headers: Headers; body: Record<string, unknown> }[] = [];
    let failPutOnce = false;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const headers = new Headers(init?.headers);
      if (url.includes('/api/v1/auth/step-up') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        stepUpPayloads.push(body);
        return jsonRes({ data: { step_up_token: `sup-${body.target_id}` }, meta: { request_id: 'r-su' } });
      }
      if (url.includes(`/api/v1/clusters/${CLUSTER_1}`) && method === 'PUT') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        putCalls.push({ headers, body });
        if (failPutOnce) {
          failPutOnce = false;
          return jsonRes({ error: { code: 'CONFLICT', message: 'approval request rejected', request_id: 'r-409' } }, 409);
        }
        clusters = clusters.map((c) => (c.id === CLUSTER_1 ? { ...c, name: body.name ?? c.name, connection_mode: body.connection_mode ?? c.connection_mode, relay_node_id: body.relay_node_id ?? null } : c));
        return jsonRes({ data: clusters[0], meta: { request_id: 'r-put' } });
      }
      if (url.endsWith('/api/v1/clusters') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        postCalls.push({ headers, body });
        const created = makeCluster({
          id: 'cccc2222-2222-4333-8444-555555555555',
          name: body.name,
          connection_mode: body.connection_mode,
          relay_node_id: body.relay_node_id ?? null,
          auth_mode: body.auth_mode,
          api_endpoint: body.api_endpoint ?? null,
        });
        clusters = [...clusters, created];
        return jsonRes({ data: created, meta: { request_id: 'r-post' } }, 201);
      }
      if (url.includes('/api/v1/clusters')) {
        return jsonRes({ data: clusters, meta: { request_id: 'r-cl', has_more: false } });
      }
      if (url.includes('/api/v1/hosts')) {
        return jsonRes({ data: [makeHost()], meta: { request_id: 'r-h', has_more: false } });
      }
      if (url.includes('/api/v1/settings')) {
        return jsonRes({ data: { workspace_id: WS_A, name: 'Alpha', require_four_eyes: true, retention: { raw_metrics_days: 7, metrics_1m_days: 90, audit_events_days: 365 } }, meta: { request_id: 'r-s' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const shell = mount(AppShell, { global: { plugins: [router, ui] }, attachTo: document.body });
    await flushPromises();

    // Cluster row shows Tunnel Relay badge + relay node hostname
    const hostsView = shell.findComponent(HostsView);
    expect(hostsView.text()).toContain('Tunnel Relay');
    expect(hostsView.text()).toContain('edge-relay-01');

    // Register Cluster with agent_tunnel + in_cluster_sa -> auto-fills endpoint + requires Step-Up cluster.mutate
    await hostsView.find('[data-testid="open-register-cluster-btn"]').trigger('click');
    await nextTick();
    setField('[data-testid="cluster-name-input"]', 'private-eks-02');
    document.body.querySelector<HTMLButtonElement>('[data-testid="cluster-mode-agent_tunnel"]')?.click();
    await nextTick();
    document.body.querySelector<HTMLElement>('[data-testid="cluster-relay-select"]')?.click();
    await flushPromises();
    Array.from(document.body.querySelectorAll<HTMLElement>('[role="option"]'))
      .find((o) => o.textContent?.includes('edge-relay-01'))
      ?.click();
    await flushPromises();
    document.body.querySelector<HTMLButtonElement>('[data-testid="cluster-auth-in_cluster_sa"]')?.click();
    await nextTick();

    const epInput = document.body.querySelector<HTMLInputElement>('[data-testid="cluster-endpoint-input"]');
    expect(epInput?.value).toBe('https://kubernetes.default.svc:443');

    setField('[data-testid="cluster-approval-id-input"]', APPROVAL_UUID);
    await nextTick();

    document.body.querySelector<HTMLFormElement>('[data-testid="cluster-form"]')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    await submitStepUpOtp('123456');

    expect(stepUpPayloads[0]).toEqual({ totp_code: '123456', action: 'cluster.mutate', target_id: 'private-eks-02' });
    expect(postCalls).toHaveLength(1);
    expect(postCalls[0].headers.get('X-Step-Up-Token')).toBe('sup-private-eks-02');
    expect(postCalls[0].headers.get('X-Approval-Request-Id')).toBe(APPROVAL_UUID);
    expect(postCalls[0].body).toMatchObject({
      name: 'private-eks-02',
      kind: 'kubernetes',
      connection_mode: 'agent_tunnel',
      relay_node_id: NODE_RELAY,
      auth_mode: 'in_cluster_sa',
      api_endpoint: 'https://kubernetes.default.svc:443',
    });

    // Edit existing cluster -> fails once preserving dirty name, then succeeds via PUT
    await hostsView
      .find('[data-testid^="cluster-actions-menu-"]')
      .trigger('keydown', { key: 'Enter' });
    await flushPromises();
    Array.from(document.body.querySelectorAll<HTMLElement>('[role="menuitem"]'))
      .find((m) => m.textContent?.includes('Edit Cluster'))
      ?.click();
    await flushPromises();
    setField('[data-testid="cluster-name-input"]', 'nat-eks-renamed');
    await nextTick();

    failPutOnce = true;
    document.body.querySelector<HTMLFormElement>('[data-testid="cluster-form"]')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    await submitStepUpOtp('654321');

    expect(document.body.querySelector('[role="alert"]')?.textContent).toContain('rejected');
    expect(document.body.querySelector<HTMLInputElement>('[data-testid="cluster-name-input"]')?.value).toBe('nat-eks-renamed');

    document.body.querySelector<HTMLFormElement>('[data-testid="cluster-form"]')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    await submitStepUpOtp('987654');

    expect(stepUpPayloads[1]).toEqual({ totp_code: '654321', action: 'cluster.mutate', target_id: CLUSTER_1 });
    expect(putCalls[1].headers.get('X-Step-Up-Token')).toBe(`sup-${CLUSTER_1}`);
    expect(putCalls[1].body.name).toBe('nat-eks-renamed');
    expect(hostsView.text()).toContain('nat-eks-renamed');

    shell.unmount();
  });

  it('Class 2 & 3: K8sApplyYamlModal previews multi-doc dry-run diff, gates ClusterRole/kube-system with Admin Step-Up + 4-Eyes namespace binding, and cancels Step-Up on close', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-adm', makeUser('admin'));
    const router = createAppRouter(createMemoryHistory());
    await router.push('/workloads');
    await router.isReady();

    const diffCalls: Record<string, unknown>[] = [];
    const applyCalls: { headers: Headers; body: Record<string, unknown> }[] = [];
    const stepUpPayloads: Record<string, unknown>[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const headers = new Headers(init?.headers);
      if (url.includes('/api/v1/auth/step-up') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        stepUpPayloads.push(body);
        return jsonRes({ data: { step_up_token: `sup-${body.action}` }, meta: { request_id: 'r-su' } });
      }
      if (url.includes('/api/v1/workloads/k8s/diff') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        diffCalls.push(body);
        return jsonRes({
          data: {
            has_privileged_namespace_or_cluster_scope: true,
            documents: [
              {
                kind: 'ConfigMap',
                api_version: 'v1',
                namespace: 'kube-system',
                name: 'sys-cfg',
                cluster_scoped: false,
                action: 'create',
                changed: true,
                before: null,
                after: { kind: 'ConfigMap', metadata: { name: 'sys-cfg', namespace: 'kube-system' }, data: { key: 'v1' } },
              },
              {
                kind: 'ClusterRole',
                api_version: 'rbac.authorization.k8s.io/v1',
                namespace: null,
                name: 'ops-reader',
                cluster_scoped: true,
                action: 'update',
                changed: true,
                before: { kind: 'ClusterRole', metadata: { name: 'ops-reader' } },
                after: { kind: 'ClusterRole', metadata: { name: 'ops-reader' }, rules: [] },
              },
            ],
          },
          meta: { request_id: 'r-diff' },
        });
      }
      if (url.includes('/api/v1/workloads/k8s/apply') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        applyCalls.push({ headers, body });
        return jsonRes({
          data: {
            applied: true,
            applied_count: 2,
            has_privileged_namespace_or_cluster_scope: true,
            results: [],
          },
          meta: { request_id: 'r-app' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const shell = mount(AppShell, { global: { plugins: [router] }, attachTo: document.body });
    await flushPromises();

    const modal = mount(K8sApplyYamlModal, {
      props: {
        open: true,
        defaultNamespace: 'kube-system',
        clusterId: CLUSTER_1,
        clusters: [makeCluster()],
        requireFourEyes: true,
      },
      attachTo: document.body,
    });
    await nextTick();

    const multiDoc = [
      'apiVersion: v1',
      'kind: ConfigMap',
      'metadata:',
      '  name: sys-cfg',
      '---',
      'apiVersion: rbac.authorization.k8s.io/v1',
      'kind: ClusterRole',
      'metadata:',
      '  name: ops-reader',
    ].join('\n');

    setField('[data-testid="k8s-apply-ns-input"]', 'kube-system');
    setField('[data-testid="k8s-apply-yaml-input"]', multiDoc);
    await nextTick();

    document.body.querySelector<HTMLButtonElement>('[data-testid="k8s-diff-btn"]')?.click();
    await flushPromises();

    expect(diffCalls).toHaveLength(1);
    expect(document.body.textContent).toContain('Create');
    expect(document.body.textContent).toContain('Configure');
    expect(document.body.querySelector('[data-testid="k8s-privileged-warning"]')).not.toBeNull();
    expect(document.body.textContent).toContain('k8s.kube_system.mutate');

    setField('[data-testid="k8s-apply-approval-input"]', APPROVAL_UUID);
    await nextTick();

    document.body.querySelector<HTMLFormElement>('[data-testid="k8s-apply-form"]')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    await submitStepUpOtp('112233');

    expect(stepUpPayloads[0]).toEqual({
      totp_code: '112233',
      action: 'k8s.kube_system_mutate',
      target_id: CLUSTER_1,
    });
    expect(applyCalls).toHaveLength(1);
    expect(applyCalls[0].headers.get('X-Step-Up-Token')).toBe('sup-k8s.kube_system_mutate');
    expect(applyCalls[0].headers.get('X-Approval-Request-Id')).toBe(APPROVAL_UUID);
    expect(applyCalls[0].body).toEqual({
      manifest: multiDoc,
      namespace: 'kube-system',
      cluster_id: CLUSTER_1,
    });

    // Re-open and close while awaiting Step-Up cancels prompt cleanly
    await modal.setProps({ open: false });
    await nextTick();
    await modal.setProps({ open: true });
    await nextTick();
    setField('[data-testid="k8s-apply-ns-input"]', 'kube-system');
    setField('[data-testid="k8s-apply-yaml-input"]', multiDoc);
    await nextTick();
    document.body.querySelector<HTMLFormElement>('[data-testid="k8s-apply-form"]')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await nextTick();
    const appStore = useAppStore();
    expect(appStore.stepUpPrompt).not.toBeNull();
    await modal.setProps({ open: false });
    await flushPromises();
    expect(appStore.stepUpPrompt).toBeNull();

    modal.unmount();
    shell.unmount();
  });

  it('Class 2 & 3: WorkloadsView preserves 4 sections & 3 tabs while integrating Helm v3 list/inspect/diff/rollback/uninstall with Step-Up + 4-Eyes', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-adm', makeUser('admin'));
    const router = createAppRouter(createMemoryHistory());
    await router.push('/workloads?tab=deployments');
    await router.isReady();

    const stepUpPayloads: Record<string, unknown>[] = [];
    let rollbackHeaders: Headers | null = null;
    let rollbackBody: Record<string, unknown> | null = null;
    let uninstallUrl = '';
    let uninstallHeaders: Headers | null = null;
    let diffBody: Record<string, unknown> | null = null;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const headers = new Headers(init?.headers);
      if (url.includes('/api/v1/auth/step-up') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        stepUpPayloads.push(body);
        return jsonRes({ data: { step_up_token: `sup-${body.action}` }, meta: { request_id: 'r-su' } });
      }
      if (url.includes('/api/v1/clusters')) {
        return jsonRes({ data: [makeCluster()], meta: { request_id: 'r-cl' } });
      }
      if (url.includes('/api/v1/workloads/helm/releases/apps/demo-app/diff') && method === 'POST') {
        diffBody = JSON.parse(String(init?.body ?? '{}'));
        return jsonRes({
          data: {
            namespace: 'apps',
            name: 'demo-app',
            current_revision: 2,
            target_revision: 1,
            changed: true,
            current_manifest: 'kind: Deployment\nmetadata:\n  name: demo-v2',
            target_manifest: 'kind: Deployment\nmetadata:\n  name: demo-v1',
            current_values: { replicas: 3 },
            target_values: { replicas: 1 },
          },
          meta: { request_id: 'r-hdiff' },
        });
      }
      if (url.includes('/api/v1/workloads/helm/releases/apps/demo-app/rollback') && method === 'POST') {
        rollbackHeaders = headers;
        rollbackBody = JSON.parse(String(init?.body ?? '{}'));
        return jsonRes({
          data: { rolled_back: true, namespace: 'apps', name: 'demo-app', target_revision: 1, new_revision: 3, applied_resources: 2 },
          meta: { request_id: 'r-hrb' },
        });
      }
      if (url.includes('/api/v1/workloads/helm/releases/apps/demo-app') && method === 'DELETE') {
        uninstallUrl = url;
        uninstallHeaders = headers;
        return jsonRes({
          data: { uninstalled: true, namespace: 'apps', name: 'demo-app', keep_history: true, deleted_resources: 2 },
          meta: { request_id: 'r-hun' },
        });
      }
      if (url.includes('/api/v1/workloads/helm/releases/apps/demo-app') && method === 'GET') {
        return jsonRes({
          data: {
            release: { name: 'demo-app', namespace: 'apps', revision: 2, status: 'deployed', chart: 'demo-chart', chart_version: '1.2.0', app_version: '2.0.0', updated_at: '2026-12-01T12:00:00Z', description: 'Upgrade complete' },
            notes: 'Visit http://demo.apps.svc',
            values: { dbPassword: '***', replicaCount: 3 },
            resources: [{ kind: 'Deployment', api_version: 'apps/v1', namespace: 'apps', name: 'demo-app' }],
            manifest: '{\n  "kind": "Deployment",\n  "metadata": { "name": "demo-app" }\n}',
            history: [
              { revision: 2, status: 'deployed', chart_version: '1.2.0', app_version: '2.0.0', updated_at: '2026-12-01T12:00:00Z', description: 'Upgrade complete' },
              { revision: 1, status: 'superseded', chart_version: '1.1.0', app_version: '1.9.0', updated_at: '2026-11-30T12:00:00Z', description: 'Install complete' },
            ],
          },
          meta: { request_id: 'r-hd' },
        });
      }
      if (url.includes('/api/v1/workloads/helm/releases')) {
        return jsonRes({
          data: {
            releases: [
              { name: 'demo-app', namespace: 'apps', revision: 2, status: 'deployed', chart: 'demo-chart', chart_version: '1.2.0', app_version: '2.0.0', updated_at: '2026-12-01T12:00:00Z', description: 'Upgrade complete' },
            ],
          },
          meta: { request_id: 'r-hl' },
        });
      }
      if (url.includes('/api/v1/workloads/docker/stacks')) {
        return jsonRes({ data: [], meta: { request_id: 'r-stk', has_more: false } });
      }
      if (url.includes('/api/v1/workloads/registries')) {
        return jsonRes({ data: [], meta: { request_id: 'r-reg', has_more: false } });
      }
      if (url.includes('/api/v1/workloads')) {
        return jsonRes({ data: { k8s_configured: true, items: [] }, meta: { request_id: 'r-w' } });
      }
      if (url.includes('/api/v1/settings')) {
        return jsonRes({ data: { workspace_id: WS_A, name: 'Alpha', require_four_eyes: true, retention: { raw_metrics_days: 7, metrics_1m_days: 90, audit_events_days: 365 } }, meta: { request_id: 'r-s' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const shell = mount(AppShell, { global: { plugins: [router] }, attachTo: document.body });
    await flushPromises();

    // UI v6 flattened 1-bar runtime switcher (4 runtime tabs) + Helm v3 under Registries & Helm
    const view = shell.findComponent(WorkloadsView);
    expect(view.findAll('[data-testid^="wl-runtime-"]').map((b) => b.text().replace(/\d+$/, '').trim())).toEqual([
      'Kubernetes',
      'Docker & Compose',
      'Swarm',
      'Registries & Helm',
    ]);
    expect(view.findAll('[role="tab"]')).toHaveLength(4);

    // Switch to Registries & Helm -> Helm Releases sub-view
    await view.find('[data-testid="wl-runtime-registries"]').trigger('click');
    await flushPromises();
    await view.find('[data-testid="k8s-subview-helm"]').trigger('click');
    await flushPromises();
    expect(view.text()).toContain('demo-app');
    expect(view.text()).toContain('demo-chart');
    expect(view.findAll('.btn-primary').length).toBeLessThanOrEqual(1);

    // Inspect release
    await view.find('[data-testid="helm-inspect-apps-demo-app"]').trigger('click');
    await flushPromises();
    expect(document.body.querySelector('.drawer-panel')?.textContent).toContain('demo-app');

    // Sanitized values
    document.body.querySelector<HTMLButtonElement>('[data-testid="helm-tab-values"]')?.click();
    await nextTick();
    expect(document.body.querySelector('.drawer-panel')?.textContent).toContain('***');

    // Revision history + Diff + Rollback
    document.body.querySelector<HTMLButtonElement>('[data-testid="helm-tab-revisions"]')?.click();
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="helm-diff-rev-1"]')?.click();
    await flushPromises();
    expect(diffBody).toEqual({ cluster_id: CLUSTER_1, revision: 1 });
    expect(document.body.querySelector('[data-testid="helm-diff-result"]')?.textContent).toContain('demo-v1');

    document.body.querySelector<HTMLButtonElement>('[data-testid="helm-rollback-rev-1"]')?.click();
    await nextTick();
    setField('[data-testid="helm-rollback-approval-input"]', APPROVAL_UUID);
    await nextTick();
    document.body.querySelector<HTMLFormElement>('[data-testid="helm-rollback-form"]')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    await submitStepUpOtp('334455');

    expect(stepUpPayloads[0]).toEqual({ totp_code: '334455', action: 'helm.rollback', target_id: `${CLUSTER_1}:apps:demo-app` });
    expect((rollbackHeaders as Headers | null)?.get('X-Step-Up-Token')).toBe('sup-helm.rollback');
    expect((rollbackHeaders as Headers | null)?.get('X-Approval-Request-Id')).toBe(APPROVAL_UUID);
    expect(rollbackBody).toEqual({ cluster_id: CLUSTER_1, target_revision: 1 });

    // Uninstall release with keep_history=true
    document.body.querySelector<HTMLButtonElement>('[data-testid="helm-open-uninstall-btn"]')?.click();
    await nextTick();
    setCheck('[data-testid="helm-uninstall-keep-history"]', true);
    setField('[data-testid="helm-uninstall-approval-input"]', APPROVAL_UUID);
    await nextTick();
    document.body.querySelector<HTMLFormElement>('[data-testid="helm-uninstall-form"]')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    await submitStepUpOtp('556677');

    expect(stepUpPayloads[1]).toEqual({ totp_code: '556677', action: 'helm.uninstall', target_id: `${CLUSTER_1}:apps:demo-app` });
    expect(uninstallUrl).toContain('keep_history=true');
    expect((uninstallHeaders as Headers | null)?.get('X-Step-Up-Token')).toBe('sup-helm.uninstall');
    expect((uninstallHeaders as Headers | null)?.get('X-Approval-Request-Id')).toBe(APPROVAL_UUID);

    shell.unmount();

    // Honest empty state when no cluster is configured
    const emptyHelm = mount(HelmReleasesTab, {
      props: {
        clusters: [],
        selectedClusterId: 'all',
        selectedNamespace: 'all',
        isAdmin: true,
        isOperatorOrHigher: true,
        workspaceId: WS_A,
      },
      global: { plugins: [router] },
    });
    expect(emptyHelm.text()).toContain('No Kubernetes Cluster Configured');
    emptyHelm.unmount();
  });

  it('Class 2 & 3: K8sTopologyTab renders layered DAG + node drawer and K8sRbacTab renders Roles/Bindings, SAR Allowed/Denied verdicts & workspace reset', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-op', makeUser('operator'));
    const router = createAppRouter(createMemoryHistory());
    await router.push('/workloads');
    await router.isReady();

    const sarPayloads: Record<string, unknown>[] = [];
    let abortSignalSeen: AbortSignal | undefined;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const ws = new Headers(init?.headers).get('X-Workspace-Id');
      if (url.includes('/api/v1/workloads/k8s/topology')) {
        abortSignalSeen = init?.signal ?? undefined;
        if (ws === WS_B) {
          return jsonRes({ data: { nodes: [], edges: [] }, meta: { request_id: 'r-tb' } });
        }
        return jsonRes({
          data: {
            nodes: [
              { id: 'Ingress/apps/web-ing', kind: 'Ingress', name: 'web-ing', namespace: 'apps', status: 'active', labels: { tier: 'edge' } },
              { id: 'Service/apps/web-svc', kind: 'Service', name: 'web-svc', namespace: 'apps', status: 'ClusterIP', labels: { app: 'web' } },
              { id: 'Deployment/apps/web-dep', kind: 'Deployment', name: 'web-dep', namespace: 'apps', status: 'healthy', labels: { app: 'web' } },
              { id: 'Pod/apps/web-pod-1', kind: 'Pod', name: 'web-pod-1', namespace: 'apps', status: 'Running', labels: { app: 'web' } },
            ],
            edges: [
              { source: 'Ingress/apps/web-ing', target: 'Service/apps/web-svc', kind: 'routes_to', label: 'api.local/' },
              { source: 'Service/apps/web-svc', target: 'Deployment/apps/web-dep', kind: 'selects', label: null },
              { source: 'Deployment/apps/web-dep', target: 'Pod/apps/web-pod-1', kind: 'owns', label: null },
            ],
          },
          meta: { request_id: 'r-top' },
        });
      }
      if (url.includes('/api/v1/workloads/k8s/rbac/check') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        sarPayloads.push(body);
        if (body.verb === 'delete') {
          return jsonRes({
            data: { allowed: false, denied: true, reason: 'RBAC: no matching delete rule', evaluation_error: null, subject: `system:serviceaccount:${body.namespace}:${body.service_account}` },
            meta: { request_id: 'r-sar-deny' },
          });
        }
        return jsonRes({
          data: { allowed: true, denied: false, reason: 'Allowed by RoleBinding read-cm', evaluation_error: null, subject: `system:serviceaccount:${body.namespace}:${body.service_account}` },
          meta: { request_id: 'r-sar-ok' },
        });
      }
      if (url.includes('/api/v1/workloads/k8s/rbac')) {
        if (ws === WS_B) {
          return jsonRes({
            data: { service_accounts: [], roles: [], role_bindings: [], cluster_roles: [], cluster_role_bindings: [] },
            meta: { request_id: 'r-rb-b' },
          });
        }
        return jsonRes({
          data: {
            service_accounts: [{ name: 'web-sa', namespace: 'apps' }],
            roles: [{ kind: 'Role', name: 'cm-reader', namespace: 'apps', rules_count: 1, rules: [{ apiGroups: [''], resources: ['configmaps'], verbs: ['get', 'list'] }] }],
            role_bindings: [{ kind: 'RoleBinding', name: 'read-cm', namespace: 'apps', role_ref: { kind: 'Role', name: 'cm-reader' }, subjects: [{ kind: 'ServiceAccount', name: 'web-sa', namespace: 'apps' }] }],
            cluster_roles: [],
            cluster_role_bindings: [],
          },
          meta: { request_id: 'r-rbac' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    // 1. Topology DAG renders 4 layers + node click drawer + abort on unmount
    const topoWrap = mount(K8sTopologyTab, {
      props: {
        clusters: [makeCluster()],
        selectedClusterId: CLUSTER_1,
        selectedNamespace: 'apps',
        workspaceId: WS_A,
      },
      global: { plugins: [router] },
      attachTo: document.body,
    });
    await flushPromises();

    expect(topoWrap.text()).toContain('web-ing');
    expect(topoWrap.text()).toContain('web-svc');
    expect(topoWrap.text()).toContain('web-dep');
    expect(topoWrap.text()).toContain('web-pod-1');
    expect(topoWrap.text()).toContain('api.local/');

    await topoWrap.find('[data-testid="topo-node-Service/apps/web-svc"]').trigger('click');
    await nextTick();
    const topoDrawer = document.body.querySelector('.drawer-panel')?.textContent ?? '';
    expect(topoDrawer).toContain('web-svc');
    expect(topoDrawer).toContain('web-ing');
    expect(topoDrawer).toContain('web-dep');

    // Workspace switch resets Topology DAG & aborts in-flight fetch on unmount
    auth.setWorkspaceId(WS_B);
    await topoWrap.setProps({ workspaceId: WS_B });
    await flushPromises();
    expect(topoWrap.text()).not.toContain('web-ing');
    topoWrap.unmount();
    expect(abortSignalSeen?.aborted).toBe(true);

    // 2. RBAC Inspector & SAR Check
    auth.setWorkspaceId(WS_A);
    const rbacWrap = mount(K8sRbacTab, {
      props: {
        clusters: [makeCluster()],
        selectedClusterId: CLUSTER_1,
        selectedNamespace: 'apps',
        workspaceId: WS_A,
      },
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();

    expect(rbacWrap.text()).toContain('cm-reader');
    expect(rbacWrap.text()).toContain('read-cm');
    expect(rbacWrap.text()).toContain('Cluster-scoped');

    await rbacWrap.find('[data-testid="rbac-mode-sar"]').trigger('click');
    await nextTick();
    await rbacWrap.find('[data-testid="rbac-sar-ns-input"]').setValue('apps');
    await rbacWrap.find('[data-testid="rbac-sar-verb-select"]').trigger('click');
    await flushPromises();
    Array.from(document.body.querySelectorAll<HTMLElement>('[role="option"]'))
      .find((o) => o.textContent?.trim() === 'get')
      ?.click();
    await flushPromises();
    await rbacWrap.find('[data-testid="rbac-sar-resource-input"]').setValue('configmaps');
    await rbacWrap.find('[data-testid="rbac-sar-sa-input"]').setValue('web-sa');
    await rbacWrap.find('[data-testid="rbac-sar-form"]').trigger('submit');
    await flushPromises();

    expect(sarPayloads[0]).toEqual({
      cluster_id: CLUSTER_1,
      namespace: 'apps',
      verb: 'get',
      resource: 'configmaps',
      service_account: 'web-sa',
    });
    expect(rbacWrap.find('[data-testid="rbac-sar-verdict"]').text()).toContain('Allowed');
    expect(rbacWrap.find('[data-testid="rbac-sar-verdict"]').text()).toContain('Allowed by RoleBinding read-cm');

    // Denied SAR
    await rbacWrap.find('[data-testid="rbac-sar-verb-select"]').trigger('click');
    await flushPromises();
    Array.from(document.body.querySelectorAll<HTMLElement>('[role="option"]'))
      .find((o) => o.textContent?.trim() === 'delete')
      ?.click();
    await flushPromises();
    await rbacWrap.find('[data-testid="rbac-sar-form"]').trigger('submit');
    await flushPromises();
    expect(rbacWrap.find('[data-testid="rbac-sar-verdict"]').text()).toContain('Denied');

    // Workspace switch clears RBAC data & SAR verdict
    auth.setWorkspaceId(WS_B);
    await rbacWrap.setProps({ workspaceId: WS_B });
    await flushPromises();
    expect(rbacWrap.find('[data-testid="rbac-sar-verdict"]').exists()).toBe(false);

    rbacWrap.unmount();
  });

  it('Class 1 & 2: SlideOverDrawer ignores Escape above modal-backdrop, kubeconfig server & docker_swarm endpoint helpers match backend, and ClusterModal resets on workspace switch', async () => {
    const yamlKcHelper = buildClusterMutateApprovalHelper({
      mode: 'create',
      name: 'kc-relay',
      kind: 'kubernetes',
      kubeconfig: 'apiVersion: v1\nclusters:\n- cluster:\n    server: https://10.88.0.10 # corp\n  name: private\n',
      connection_mode: 'agent_tunnel',
      relay_node_id: NODE_RELAY,
      auth_mode: 'kubeconfig',
      api_endpoint: null,
    });
    expect(yamlKcHelper.canonical_json).toBe(
      `{"api_endpoint":"https://10.88.0.10:6443","auth_mode":"kubeconfig","connection_mode":"agent_tunnel","name":"kc-relay","relay_node_id":"${NODE_RELAY}"}`,
    );

    const jsonKcHelper = buildClusterMutateApprovalHelper({
      mode: 'create',
      name: 'kc-json',
      kind: 'kubernetes',
      kubeconfig: '{"clusters":[{"cluster":{"server":"https://10.88.0.11:8443"}}]}',
      connection_mode: 'agent_tunnel',
      relay_node_id: NODE_RELAY,
      auth_mode: 'kubeconfig',
      api_endpoint: null,
    });
    expect(jsonKcHelper.canonical_json).toBe(
      `{"api_endpoint":"https://10.88.0.11:8443","auth_mode":"kubeconfig","connection_mode":"agent_tunnel","name":"kc-json","relay_node_id":"${NODE_RELAY}"}`,
    );

    const swarmHelper = buildClusterMutateApprovalHelper({
      mode: 'update',
      cluster_id: CLUSTER_1,
      name: 'swarm-edge',
      kind: 'docker_swarm',
      connection_mode: 'direct',
      relay_node_id: null,
      auth_mode: 'kubeconfig',
      api_endpoint: 'https://swarm-mgr.internal',
    });
    expect(swarmHelper.canonical_json).toBe(
      `{"api_endpoint":"https://swarm-mgr.internal","auth_mode":"kubeconfig","cluster_id":"${CLUSTER_1}","connection_mode":"direct","name":"swarm-edge","relay_node_id":null}`,
    );

    // SlideOverDrawer ignores Escape when a modal-backdrop sits above it
    const drawerWrap = mount(SlideOverDrawer, {
      props: { open: true, title: 'Helm Inspector' },
      attachTo: document.body,
    });
    await nextTick();
    const backdrop = document.createElement('div');
    backdrop.className = 'modal-backdrop';
    document.body.appendChild(backdrop);

    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    await nextTick();
    expect(drawerWrap.emitted('close')).toBeUndefined();
    expect(drawerWrap.emitted('update:open')).toBeUndefined();

    backdrop.remove();
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    await nextTick();
    expect(drawerWrap.emitted('close')).toHaveLength(1);
    expect(drawerWrap.emitted('update:open')).toEqual([[false]]);
    drawerWrap.unmount();

    // ClusterModal resets form state when workspace changes
    const auth = useAuthStore();
    auth.setSession('jwt-adm', makeUser('admin'));
    const clusterModalWrap = mount(ClusterModal, {
      props: { open: true, hosts: [makeHost()], requireFourEyes: true },
      attachTo: document.body,
    });
    await nextTick();

    setField('[data-testid="cluster-name-input"]', 'dirty-ws-a');
    setField('[data-testid="cluster-endpoint-input"]', 'https://dirty.local');
    await nextTick();
    expect(document.body.querySelector<HTMLInputElement>('[data-testid="cluster-name-input"]')?.value).toBe('dirty-ws-a');
    expect(document.body.querySelector<HTMLInputElement>('[data-testid="cluster-endpoint-input"]')?.value).toBe('https://dirty.local');

    auth.setWorkspaceId(WS_B);
    await nextTick();
    expect(document.body.querySelector<HTMLInputElement>('[data-testid="cluster-name-input"]')?.value).toBe('');
    expect(document.body.querySelector<HTMLInputElement>('[data-testid="cluster-endpoint-input"]')?.value).toBe('');
    clusterModalWrap.unmount();
  });
});
