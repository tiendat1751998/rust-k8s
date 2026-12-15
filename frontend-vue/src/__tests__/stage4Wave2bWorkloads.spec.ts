import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { nextTick } from 'vue';
import ui from '@nuxt/ui/vue-plugin';
import { createAppRouter } from '@/router';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import { useTerminalStore } from '@/stores/terminalStore';
import {
  fetchDockerContainerLogs,
  K8S_EXPLORER_KIND,
  k8sExplorerCanonicalKind,
  listK8sExplorerResources,
  stopDockerContainer,
  type DockerStackDto,
  type WorkloadSummary,
} from '@/api/workloads';
import type { ContainerRegistryDto } from '@/api/registries';
import type { HostSummaryDto } from '@/api/hosts';
import K8sResourceExplorerPanel from '@/components/workloads/K8sResourceExplorerPanel.vue';
import K8sExplorerGuardModal from '@/components/workloads/K8sExplorerGuardModal.vue';
import ContainerLogsModal from '@/components/workloads/ContainerLogsModal.vue';
import DockerContainerRemoveModal from '@/components/workloads/DockerContainerRemoveModal.vue';
import KubeSystemExecApprovalModal from '@/components/workloads/KubeSystemExecApprovalModal.vue';
import WorkloadInspectorDrawer from '@/components/workloads/WorkloadInspectorDrawer.vue';
import K8sApplyYamlModal from '@/components/workloads/K8sApplyYamlModal.vue';
import HelmReleaseDrawer from '@/components/workloads/HelmReleaseDrawer.vue';
import StackDeployModal from '@/components/workloads/StackDeployModal.vue';
import StacksTab from '@/components/workloads/StacksTab.vue';
import VolumesNetworksTab from '@/components/workloads/VolumesNetworksTab.vue';
import ImagesRegistriesTab from '@/components/workloads/ImagesRegistriesTab.vue';
import WorkloadsView from '@/views/WorkloadsView.vue';

const WS_ID = 'aaaaaaaa-1111-4222-8333-444444444444';
const WS_ID_2 = 'bbbbbbbb-1111-4222-8333-444444444444';
const CLUSTER_ID = '22222222-1111-4222-8333-444444444401';
const NODE_DOCKER = '11111111-1111-4222-8333-444444444401';
const USER_ADMIN = 'aaaa1111-1111-4222-8333-444444444401';
const APR_TICKET = '99999999-aaaa-4bbb-8ccc-ddddddddddd1';
const STACK_ID = '55555555-1111-4222-8333-444444444401';
const REG_ID = '66666666-1111-4222-8333-444444444401';

const jsonRes = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });

const makeUser = (role: 'admin' | 'operator' | 'viewer' = 'admin') => ({
  id: USER_ADMIN,
  email: 'admin@local',
  display_name: 'Admin',
  role,
  workspace_id: WS_ID,
  totp_enabled: true,
  workspaces: [
    { id: WS_ID, name: 'Primary Ops', role },
    { id: WS_ID_2, name: 'Secondary Ops', role },
  ],
});

const makeDockerHost = (): HostSummaryDto => ({
  id: NODE_DOCKER,
  workspace_id: WS_ID,
  cluster_id: null,
  hostname: 'docker-node-1',
  runtime_kind: 'docker',
  status: 'online',
  agent_version: '0.8.0',
  os_arch: 'linux/amd64',
  agent_shell_enabled: false,
  host_shell_approved: false,
  host_shell_enabled: false,
  last_heartbeat_at: '2026-12-09T12:00:00Z',
  checked_at: '2026-12-09T12:00:00Z',
  metadata: {},
  tunnel_connected: true,
  tunnel_rtt_ms: 4,
  dropped_logs_total: 0,
  created_at: '2026-12-01T00:00:00Z',
  updated_at: '2026-12-09T12:00:00Z',
});

const makeDockerWorkload = (idSuffix = 'web-1'): WorkloadSummary => ({
  id: `container:${NODE_DOCKER}:${idSuffix}`,
  runtime: 'docker',
  kind: 'container',
  name: 'edge-proxy',
  namespace: null,
  node_id: NODE_DOCKER,
  node_name: 'docker-node-1',
  image: 'nginx:1.27',
  status: 'running',
  replicas_desired: null,
  replicas_ready: null,
  created_at: '2026-12-09T10:00:00Z',
});

const makePodWorkload = (ns = 'default', name = 'api-0'): WorkloadSummary => ({
  id: `pod:${ns}:${name}`,
  runtime: 'k8s',
  kind: 'pod',
  name,
  namespace: ns,
  node_id: null,
  node_name: 'k8s-worker-01',
  image: 'ghcr.io/acme/api:1.4',
  status: 'Running',
  replicas_desired: null,
  replicas_ready: null,
  created_at: '2026-12-09T10:00:00Z',
});

const makeStack = (withBindMount = true): DockerStackDto => ({
  id: STACK_ID,
  workspace_id: WS_ID,
  node_id: NODE_DOCKER,
  name: 'edge-stack',
  compose_yaml: 'services:\n  web:\n    image: nginx:1.27\n',
  normalized_spec: {
    services: {
      web: {
        image: 'nginx:1.27',
        command: [],
        environment: {},
        ports: [],
        volumes: withBindMount
          ? [{ kind: 'bind', source: '/srv/data', target: '/data', read_only: false }]
          : [],
        networks: [],
        replicas: 1,
        labels: {},
      },
    },
    volumes: {},
    networks: {},
  },
  spec_sha256: 'a'.repeat(64),
  status: 'running',
  services_count: 1,
  last_error: null,
  last_reconciled_at: '2026-12-09T11:00:00Z',
  locked_until: null,
  created_at: '2026-12-01T00:00:00Z',
  updated_at: '2026-12-09T11:00:00Z',
});

const makeRegistry = (): ContainerRegistryDto => ({
  id: REG_ID,
  workspace_id: WS_ID,
  name: 'corp-harbor',
  server_address: 'registry.internal:5000',
  username: 'robot',
  has_credentials: true,
  credentials_key_version: 1,
  tls_verify: false,
  created_at: '2026-12-01T00:00:00Z',
  updated_at: '2026-12-09T11:00:00Z',
});

describe('Stage 4 Wave 2B — 13-Kind K8s Explorer, Docker Lifecycle, 2FA Exec & 4-Eyes Rollout', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    const auth = useAuthStore();
    auth.setSession('tok-w2b', makeUser('admin'));
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('K8sResourceExplorerPanel renders 13 kinds (0 role=tab), switches kinds, shows redacted Events, cordons Node, deletes kube-system with 4-Eyes, and selects Pod containers', async () => {
    const fetchCalls: { url: string; method: string; headers: Headers; body?: string }[] = [];
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      const headers = new Headers(init?.headers);
      fetchCalls.push({ url, method, headers, body: typeof init?.body === 'string' ? init.body : undefined });

      if (url.includes('/api/v1/approvals')) {
        return jsonRes({ data: [], meta: { request_id: 'r-apr' } });
      }
      if (url.includes('/api/v1/workloads/k8s/events')) {
        return jsonRes({
          data: {
            cluster_id: CLUSTER_ID,
            items: [
              {
                cluster_id: CLUSTER_ID,
                kind: 'event',
                namespace: 'default',
                name: 'api-0.ev1',
                status: 'Warning',
                summary: 'BackOff (x4)',
                created_at: '2026-12-09T12:00:00Z',
                unschedulable: null,
                containers: [],
                node_name: null,
                reason: 'BackOff',
                message: 'Back-off restarting container secret=[REDACTED]',
                event_type: 'Warning',
                count: 4,
                involved_object: 'Pod/api-0',
              },
            ],
          },
          meta: { request_id: 'r-ev' },
        });
      }
      if (url.includes('/api/v1/workloads/k8s/resources?')) {
        const parsed = new URL(url, 'http://localhost');
        const kind = parsed.searchParams.get('kind');
        if (kind === 'node') {
          return jsonRes({
            data: {
              cluster_id: CLUSTER_ID,
              kind: 'node',
              items: [
                {
                  cluster_id: CLUSTER_ID,
                  kind: 'node',
                  namespace: null,
                  name: 'worker-01',
                  status: 'Ready',
                  summary: 'v1.31.2 · linux/amd64',
                  created_at: '2026-12-01T00:00:00Z',
                  unschedulable: false,
                  containers: [],
                  node_name: 'worker-01',
                  reason: null,
                  message: null,
                  event_type: null,
                  count: null,
                  involved_object: null,
                },
              ],
            },
            meta: { request_id: 'r-node' },
          });
        }
        if (kind === 'stateful_set' || kind === 'statefulset') {
          return jsonRes({
            data: {
              cluster_id: CLUSTER_ID,
              kind: 'stateful_set',
              items: [
                {
                  cluster_id: CLUSTER_ID,
                  kind: 'stateful_set',
                  namespace: 'kube-system',
                  name: 'etcd-stateful',
                  status: 'Ready',
                  summary: '3/3 ready',
                  created_at: '2026-12-01T00:00:00Z',
                  unschedulable: null,
                  containers: [],
                  node_name: null,
                  reason: null,
                  message: null,
                  event_type: null,
                  count: null,
                  involved_object: null,
                },
              ],
            },
            meta: { request_id: 'r-sts' },
          });
        }
        return jsonRes({
          data: {
            cluster_id: CLUSTER_ID,
            kind: 'pod',
            items: [
              {
                cluster_id: CLUSTER_ID,
                kind: 'pod',
                namespace: 'default',
                name: 'api-0',
                status: 'Running',
                summary: '2/2 ready',
                created_at: '2026-12-09T10:00:00Z',
                unschedulable: null,
                containers: ['api', 'envoy-sidecar'],
                node_name: 'worker-01',
                reason: null,
                message: null,
                event_type: null,
                count: null,
                involved_object: null,
              },
            ],
          },
          meta: { request_id: 'r-pod' },
        });
      }
      if (url.includes('/api/v1/workloads/k8s/nodes/worker-01/cordon') && method === 'POST') {
        return jsonRes({
          data: { cluster_id: CLUSTER_ID, node: 'worker-01', unschedulable: true },
          meta: { request_id: 'r-cordon' },
        });
      }
      if (url.includes('/api/v1/workloads/k8s/resources/stateful_set/kube-system/etcd-stateful') && method === 'DELETE') {
        return jsonRes({ data: { deleted: true }, meta: { request_id: 'r-del' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-other' } });
    });

    const app = useAppStore();
    vi.spyOn(app, 'requestStepUp').mockResolvedValue('stepup-tok-explorer');

    const wrapper = mount(K8sResourceExplorerPanel, {
      props: {
        clusterId: CLUSTER_ID,
        namespace: 'all',
        search: '',
        isAdmin: true,
        isOperatorOrHigher: true,
        requireFourEyes: true,
      },
      global: { plugins: [ui], stubs: { teleport: true } },
    });

    await flushPromises();

    // Must expose all 14 kinds (incl. Secret) without adding role="tab" elements
    expect(wrapper.findAll('[role="tab"]').length).toBe(0);
    expect(wrapper.findAll('[data-testid^="k8s-kind-pill-"]').length).toBe(14);
    expect(k8sExplorerCanonicalKind(K8S_EXPLORER_KIND.STATEFULSET)).toBe('stateful_set');

    // Multi-container Pod selector passes chosen container on exec & logs emits
    const ctrSelect = wrapper.find('[data-testid="k8s-pod-container-select-default-api-0"]');
    expect(ctrSelect.exists()).toBe(true);
    await ctrSelect.setValue('envoy-sidecar');
    await wrapper.find('[data-testid="k8s-pod-exec-btn-default-api-0"]').trigger('click');
    const execEmits = wrapper.emitted('open-exec');
    expect(execEmits?.[0]?.[1]).toBe('envoy-sidecar');

    // Switch to Events and verify redacted chip + warning pill
    await wrapper.find('[data-testid="k8s-kind-pill-event"]').trigger('click');
    await flushPromises();
    expect(wrapper.text()).toContain('BackOff');
    expect(wrapper.text()).toContain('Pod/api-0');
    expect(wrapper.find('[data-testid="redacted-chip"]').exists()).toBe(true);

    // Switch to Nodes and Cordon with Step-Up + 4-Eyes
    await wrapper.find('[data-testid="k8s-kind-pill-node"]').trigger('click');
    await flushPromises();
    await wrapper.find('[data-testid="k8s-node-cordon-btn-worker-01"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="four-eyes-approval-bar"]').exists()).toBe(true);
    await wrapper.find('[data-testid="k8s-cordon-approval-input"]').setValue(APR_TICKET);
    await wrapper.find('[data-testid="k8s-cordon-confirm-btn"]').trigger('click');
    await flushPromises();
    const cordonCall = fetchCalls.find((c) => c.url.includes('/nodes/worker-01/cordon'));
    expect(cordonCall?.headers.get('X-Step-Up-Token')).toBe('stepup-tok-explorer');
    expect(cordonCall?.headers.get('X-Approval-Request-Id')).toBe(APR_TICKET);

    // Switch to StatefulSets (kube-system) and Delete with mandatory 4-Eyes
    await wrapper.find('[data-testid="k8s-kind-pill-statefulset"]').trigger('click');
    await flushPromises();
    await wrapper.find('[data-testid="k8s-delete-btn-kube-system-etcd-stateful"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="four-eyes-approval-bar"]').exists()).toBe(true);
    await wrapper.find('[data-testid="k8s-delete-approval-input"]').setValue(APR_TICKET);
    await wrapper.find('[data-testid="k8s-delete-confirm-btn"]').trigger('click');
    await flushPromises();
    const delCall = fetchCalls.find((c) => c.method === 'DELETE' && c.url.includes('/stateful_set/kube-system/etcd-stateful'));
    expect(delCall?.headers.get('X-Step-Up-Token')).toBe('stepup-tok-explorer');
    expect(delCall?.headers.get('X-Approval-Request-Id')).toBe(APR_TICKET);
    expect(fetchMock).toHaveBeenCalled();
    wrapper.unmount();
  });

  it('ContainerLogsModal fetches scrubbed logs, renders [REDACTED] chips, and aborts superseded & closing in-flight requests', async () => {
    const signals: AbortSignal[] = [];
    const urls: string[] = [];
    let pendingTail200Resolve: ((res: Response) => void) | null = null;
    let pendingTail50Resolve: ((res: Response) => void) | null = null;

    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = String(input);
      urls.push(url);
      if (init?.signal) signals.push(init.signal);
      if (url.includes('tail=200')) {
        return new Promise<Response>((resolve) => {
          pendingTail200Resolve = resolve;
        });
      }
      if (url.includes('tail=500')) {
        return Promise.resolve(
          jsonRes({
            data: {
              container_id: 'web-1',
              lines: ['2026-12-09T12:00:00Z boot ok', 'token=[REDACTED] ready'],
              truncated: true,
            },
            meta: { request_id: 'r-500' },
          }),
        );
      }
      return new Promise<Response>((resolve) => {
        pendingTail50Resolve = resolve;
      });
    });

    const wrapper = mount(ContainerLogsModal, {
      props: { open: true, workload: makeDockerWorkload('web-1') },
      global: { plugins: [ui], stubs: { teleport: true } },
    });

    await nextTick();
    const modalHead = wrapper.find('header.modal-head');
    expect(modalHead.exists()).toBe(true);
    const headChildren = Array.from(modalHead.element.children);
    expect(headChildren.length).toBe(2);
    expect(headChildren[0]?.classList.contains('head-meta')).toBe(true);
    expect(headChildren[0]?.querySelector('.modal-title')?.textContent).toContain('edge-proxy');
    expect(headChildren[1]?.tagName).toBe('BUTTON');
    expect(headChildren[1]?.getAttribute('aria-label')).toBe('Close container logs');
    expect(urls[0]).toContain(`/api/v1/workloads/docker/containers/${encodeURIComponent(`${NODE_DOCKER}:web-1`)}/logs?tail=200`);
    expect(signals[0]?.aborted).toBe(false);

    // Supersede pending tail=200 request by switching to tail=500 -> signals[0] MUST abort immediately
    await wrapper.find('[data-testid="container-logs-tail-500"]').trigger('click');
    await flushPromises();
    expect(signals[0]?.aborted).toBe(true);
    expect(pendingTail200Resolve).not.toBeNull();
    expect(urls.some((u) => u.includes('tail=500'))).toBe(true);
    expect(wrapper.find('[data-testid="redacted-chip"]').exists()).toBe(true);
    expect(wrapper.text()).toContain('truncated');

    // Start a pending tail=50 request and close the modal -> latest signal MUST abort immediately
    await wrapper.find('[data-testid="container-logs-tail-50"]').trigger('click');
    await nextTick();
    const tail50Signal = signals[signals.length - 1];
    expect(tail50Signal?.aborted).toBe(false);
    expect(pendingTail50Resolve).not.toBeNull();

    await wrapper.setProps({ open: false });
    await nextTick();
    expect(tail50Signal?.aborted).toBe(true);
    wrapper.unmount();
  });

  it('WorkloadInspectorDrawer shows Open Terminal (Exec) for Docker & K8s Pods (with container select) but hides it for Deployments', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      jsonRes({
        data: {
          id: 'pod:default:api-0',
          runtime: 'k8s',
          kind: 'pod',
          name: 'api-0',
          namespace: 'default',
          status: 'Running',
          env: [],
          events: [],
          masked_manifest: {
            spec: { containers: [{ name: 'api' }, { name: 'envoy' }] },
          },
        },
        meta: { request_id: 'r-insp' },
      }),
    );

    const podDrawer = mount(WorkloadInspectorDrawer, {
      props: { open: true, workload: makePodWorkload('default', 'api-0'), clusterId: CLUSTER_ID },
      global: { stubs: { teleport: true, RouterLink: { template: '<a class="btn btn-primary"><slot /></a>' } } },
    });
    await flushPromises();
    expect(podDrawer.find('[data-testid="inspector-open-exec-btn"]').exists()).toBe(true);
    const select = podDrawer.find('[data-testid="inspector-pod-container-select"]');
    expect(select.exists()).toBe(true);
    await select.setValue('envoy');
    await podDrawer.find('[data-testid="inspector-open-exec-btn"]').trigger('click');
    expect(podDrawer.emitted('open-exec')?.[0]?.[1]).toBe('envoy');
    podDrawer.unmount();

    const deployDrawer = mount(WorkloadInspectorDrawer, {
      props: {
        open: true,
        workload: { ...makePodWorkload('default', 'web-deploy'), id: 'deploy:default:web-deploy', kind: 'deployment' },
        clusterId: CLUSTER_ID,
      },
      global: { stubs: { teleport: true, RouterLink: { template: '<a class="btn btn-primary"><slot /></a>' } } },
    });
    await flushPromises();
    expect(deployDrawer.find('[data-testid="inspector-open-exec-btn"]').exists()).toBe(false);
    deployDrawer.unmount();
  });

  it('WorkloadsView wires Docker start/stop/remove (4-Eyes + Step-Up) and prompts Step-Up workload.exec BEFORE getWsTicket', async () => {
    const fetchCalls: { url: string; method: string; headers: Headers; body?: string }[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      const headers = new Headers(init?.headers);
      const body = typeof init?.body === 'string' ? init.body : undefined;
      fetchCalls.push({ url, method, headers, body });

      if (url.startsWith('/api/v1/workloads?') || url === '/api/v1/workloads') {
        return jsonRes({
          data: {
            k8s_configured: true,
            items: [
              makeDockerWorkload('web-1'),
              { ...makeDockerWorkload('web-2'), name: 'edge-stopped', status: 'exited' },
              makePodWorkload('default', 'api-0'),
            ],
          },
          meta: { request_id: 'r-wl' },
        });
      }
      if (url.includes('/api/v1/settings')) {
        return jsonRes({ data: { require_four_eyes: true }, meta: { request_id: 'r-set' } });
      }
      if (url.includes('/api/v1/workloads/docker/containers/') && url.endsWith('/start')) {
        return jsonRes({ data: { ok: true, message: 'started', detail: null }, meta: { request_id: 'r-start' } });
      }
      if (url.includes('/api/v1/workloads/docker/containers/') && url.includes('/stop')) {
        return jsonRes({ data: { ok: true, message: 'stopped', detail: null }, meta: { request_id: 'r-stop' } });
      }
      if (url.includes('/api/v1/workloads/docker/containers/') && method === 'DELETE') {
        return jsonRes({ data: { ok: true, message: 'removed', detail: null }, meta: { request_id: 'r-rm' } });
      }
      if (url === '/api/v1/auth/ws-ticket') {
        return jsonRes({ data: { ticket: 'wst-exec-2fa' }, meta: { request_id: 'r-ws' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-empty' } });
    });

    const app = useAppStore();
    const stepUpSpy = vi.spyOn(app, 'requestStepUp').mockResolvedValue('stepup-tok-exec');
    const termStore = useTerminalStore();

    const router = createAppRouter(createMemoryHistory());
    await router.push('/workloads?tab=containers');
    await router.isReady();

    const wrapper = mount(WorkloadsView, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // UI v6 flattened 1-bar runtime switcher (4 runtime tabs)
    expect(wrapper.findAll('[role="tab"]').length).toBe(4);

    // Contextual Docker Start (on stopped web-2) & Stop (on running web-1) quick controls
    await wrapper.find('[data-testid="docker-start-btn-web-2"]').trigger('click');
    await flushPromises();
    expect(fetchCalls.some((c) => c.method === 'POST' && c.url.includes('/containers/') && c.url.endsWith('/start'))).toBe(true);

    await wrapper.find('[data-testid="docker-stop-btn-web-1"]').trigger('click');
    await flushPromises();
    expect(fetchCalls.some((c) => c.method === 'POST' && c.url.includes('/containers/') && c.url.includes('/stop'))).toBe(true);

    // Open Exec on Docker container via mobile/quick button or inspector -> MUST request Step-Up workload.exec FIRST!
    await wrapper.find('[data-testid="docker-exec-btn-web-1"]').trigger('click');
    await flushPromises();
    expect(stepUpSpy).toHaveBeenCalledWith(
      expect.objectContaining({ action: 'workload.exec', targetId: 'web-1' }),
    );
    const wsTicketCall = fetchCalls.find((c) => c.url === '/api/v1/auth/ws-ticket');
    expect(wsTicketCall?.headers.get('X-Step-Up-Token')).toBe('stepup-tok-exec');
    expect(termStore.tabs.length).toBeGreaterThan(0);

    // Docker Remove via compact actions ⋮ menu -> confirmation modal with 4-Eyes + Step-Up
    const menuTrigger = wrapper.find(`[data-testid="wl-actions-menu-container:${NODE_DOCKER}:web-1"]`).element;
    menuTrigger.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    await flushPromises();
    await nextTick();
    const removeMenuItem = Array.from(document.body.querySelectorAll<HTMLElement>('[role="menuitem"]')).find((el) =>
      el.textContent?.includes('Remove'),
    );
    expect(removeMenuItem).toBeDefined();
    removeMenuItem?.click();
    await flushPromises();
    expect(document.body.querySelector('[data-testid="four-eyes-approval-bar"]')).not.toBeNull();
    const aprInput = document.body.querySelector<HTMLInputElement>('[data-testid="docker-remove-approval-input"]')!;
    aprInput.value = APR_TICKET;
    aprInput.dispatchEvent(new Event('input'));
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="docker-remove-confirm-btn"]')?.click();
    await flushPromises();
    const rmCall = fetchCalls.find((c) => c.method === 'DELETE' && c.url.includes('/docker/containers/'));
    expect(rmCall?.headers.get('X-Step-Up-Token')).toBe('stepup-tok-exec');
    expect(rmCall?.headers.get('X-Approval-Request-Id')).toBe(APR_TICKET);

    wrapper.unmount();
  });

  it('Mounts <FourEyesApprovalBar> across all 6 workloads components while preserving legacy data-testid inputs', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/api/v1/workloads/k8s/diff')) {
        return jsonRes({
          data: {
            cluster_id: CLUSTER_ID,
            documents: [
              {
                kind: 'ConfigMap',
                namespace: 'kube-system',
                name: 'coredns',
                action: 'configure',
                cluster_scoped: false,
                before: null,
                after: { kind: 'ConfigMap' },
              },
            ],
            has_privileged_namespace_or_cluster_scope: true,
          },
          meta: { request_id: 'r-diff' },
        });
      }
      if (url.includes('/api/v1/workloads/helm/releases/')) {
        return jsonRes({
          data: {
            cluster_id: CLUSTER_ID,
            release: {
              name: 'ingress-nginx',
              namespace: 'ingress',
              revision: 3,
              status: 'deployed',
              chart: 'ingress-nginx',
              chart_version: '4.10.0',
              app_version: '1.10.0',
              updated_at: '2026-12-09T11:00:00Z',
              description: 'Upgrade complete',
            },
            values_masked: {},
            manifest_resources: [],
            history: [
              { revision: 2, status: 'superseded', chart: 'ingress-nginx', chart_version: '4.9.0', app_version: '1.9.0', updated_at: null, description: null },
            ],
          },
          meta: { request_id: 'r-helm' },
        });
      }
      if (url.includes('/api/v1/workloads/docker/stacks/preview')) {
        return jsonRes({
          data: {
            node_id: NODE_DOCKER,
            name: 'edge-stack',
            spec: makeStack(true).normalized_spec,
            spec_sha256: 'c'.repeat(64),
            has_bind_mounts: true,
            services_count: 1,
            existing_stack_id: null,
            existing_spec_sha256: null,
            diff: { added: ['web'], removed: [], changed: [], unchanged: [] },
          },
          meta: { request_id: 'r-prev' },
        });
      }
      if (url.includes('/api/v1/workloads/docker/volumes')) {
        return jsonRes({
          data: { node_id: NODE_DOCKER, items: [{ name: 'pg-data', driver: 'local', mountpoint: '/var/lib/docker', labels: {}, scope: 'local' }] },
          meta: { request_id: 'r-vol' },
        });
      }
      if (url.includes('/api/v1/workloads/docker/images')) {
        return jsonRes({
          data: { node_id: NODE_DOCKER, items: [{ id: 'sha256:1234567890abcdef', repo_tags: ['nginx:1.27'], size_bytes: 1024, created_at: 1700000000 }] },
          meta: { request_id: 'r-img' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-ok' } });
    });

    // 1. K8sApplyYamlModal
    const applyW = mount(K8sApplyYamlModal, {
      props: { open: true, clusterId: CLUSTER_ID, defaultNamespace: 'kube-system', requireFourEyes: true },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await applyW.find('[data-testid="k8s-apply-yaml-input"]').setValue('apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: coredns\n  namespace: kube-system\n');
    await applyW.find('[data-testid="k8s-diff-btn"]').trigger('click');
    await flushPromises();
    expect(applyW.find('[data-testid="four-eyes-approval-bar"]').exists()).toBe(true);
    expect(applyW.find('[data-testid="k8s-apply-approval-input"]').exists()).toBe(true);
    applyW.unmount();

    // 2. HelmReleaseDrawer
    const helmW = mount(HelmReleaseDrawer, {
      props: {
        open: true,
        release: {
          name: 'ingress-nginx',
          namespace: 'ingress',
          revision: 3,
          status: 'deployed',
          chart: 'ingress-nginx',
          chart_version: '4.10.0',
          app_version: '1.10.0',
          updated_at: '2026-12-09T11:00:00Z',
          description: 'Upgrade complete',
        },
        clusterId: CLUSTER_ID,
        isAdmin: true,
        isOperatorOrHigher: true,
        requireFourEyes: true,
      },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await flushPromises();
    await helmW.find('[data-testid="helm-open-uninstall-btn"]').trigger('click');
    await flushPromises();
    expect(helmW.find('[data-testid="four-eyes-approval-bar"]').exists()).toBe(true);
    expect(helmW.find('[data-testid="helm-uninstall-approval-input"]').exists()).toBe(true);
    helmW.unmount();

    // 3. StackDeployModal
    const deployW = mount(StackDeployModal, {
      props: { open: true, dockerNodes: [makeDockerHost()], registries: [], requireFourEyes: true },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await deployW.find('[data-testid="stack-name-input"]').setValue('edge-stack');
    await deployW.find('[data-testid="stack-yaml-input"]').setValue('services:\n  web:\n    image: nginx:1.27\n');
    await deployW.find('[data-testid="stack-preview-btn"]').trigger('click');
    await flushPromises();
    expect(deployW.find('[data-testid="four-eyes-approval-bar"]').exists()).toBe(true);
    expect(deployW.find('[data-testid="stack-approval-id-input"]').exists()).toBe(true);
    deployW.unmount();

    // 4. StacksTab
    const stacksW = mount(StacksTab, {
      props: {
        stacks: [makeStack(true)],
        dockerNodes: [makeDockerHost()],
        registries: [],
        hostNames: new Map([[NODE_DOCKER, 'docker-node-1']]),
        loading: false,
        error: null,
        isAdmin: true,
        isOperatorOrHigher: true,
        requireFourEyes: true,
        workspaceId: WS_ID,
      },
      global: { plugins: [ui], stubs: { teleport: true, RouterLink: { template: '<a><slot /></a>' } } },
    });
    await stacksW.find('[data-testid="stack-reconcile-btn"]').trigger('click');
    await flushPromises();
    expect(stacksW.find('[data-testid="four-eyes-approval-bar"]').exists()).toBe(true);
    expect(stacksW.find('[data-testid="reconcile-approval-id-input"]').exists()).toBe(true);
    stacksW.unmount();

    // 5. VolumesNetworksTab
    const volW = mount(VolumesNetworksTab, {
      props: {
        dockerNodes: [makeDockerHost()],
        isAdmin: true,
        isOperatorOrHigher: true,
        requireFourEyes: true,
        workspaceId: WS_ID,
      },
      global: { plugins: [ui], stubs: { teleport: true, RouterLink: { template: '<a><slot /></a>' } } },
    });
    await flushPromises();
    await volW.find('[data-testid="volume-delete-pg-data"]').trigger('click');
    await flushPromises();
    expect(volW.find('[data-testid="four-eyes-approval-bar"]').exists()).toBe(true);
    expect(volW.find('[data-testid="resource-approval-id-input"]').exists()).toBe(true);
    volW.unmount();

    // 6. ImagesRegistriesTab
    const imgW = mount(ImagesRegistriesTab, {
      props: {
        dockerNodes: [makeDockerHost()],
        registries: [makeRegistry()],
        registriesLoading: false,
        registriesError: null,
        isAdmin: true,
        isOperatorOrHigher: true,
        requireFourEyes: true,
        workspaceId: WS_ID,
      },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await flushPromises();
    await imgW.find(`[data-testid="registry-delete-${REG_ID}"]`).trigger('click');
    await flushPromises();
    expect(imgW.find('[data-testid="four-eyes-approval-bar"]').exists()).toBe(true);
    expect(imgW.find('[data-testid="registry-delete-approval-id-input"]').exists()).toBe(true);
    imgW.unmount();
  });

  it('Adversarial & concurrency checks: ContainerLogsModal 502 error, kube-system Pod Exec 4-Eyes + container query, and workspace switch resets modals', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/docker/containers/') && url.includes('/logs')) {
        return jsonRes({ error: { code: 'AGENT_UNREACHABLE', message: 'Agent tunnel offline', request_id: 'r-502' } }, 502);
      }
      if (url.startsWith('/api/v1/workloads?') || url === '/api/v1/workloads') {
        return jsonRes({
          data: { k8s_configured: true, items: [makePodWorkload('kube-system', 'coredns-0')] },
          meta: { request_id: 'r-wl2' },
        });
      }
      if (url.includes('/api/v1/settings')) {
        return jsonRes({ data: { require_four_eyes: true }, meta: { request_id: 'r-s2' } });
      }
      if (url.includes('/api/v1/workloads/k8s/resources')) {
        return jsonRes({
          data: {
            cluster_id: CLUSTER_ID,
            kind: 'pod',
            items: [
              {
                cluster_id: CLUSTER_ID,
                kind: 'pod',
                namespace: 'kube-system',
                name: 'coredns-0',
                status: 'Running',
                summary: '1/1 ready',
                created_at: '2026-12-09T10:00:00Z',
                unschedulable: null,
                containers: ['coredns', 'metrics-proxy'],
                node_name: 'cp-01',
                reason: null,
                message: null,
                event_type: null,
                count: null,
                involved_object: null,
              },
            ],
          },
          meta: { request_id: 'r-ks' },
        });
      }
      if (url === '/api/v1/auth/ws-ticket') {
        return jsonRes({ data: { ticket: 'wst-ks-exec' }, meta: { request_id: 'r-ks-ws' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-ok' } });
    });

    // 1. ContainerLogsModal surfaces actionable 502 error
    const logsErrW = mount(ContainerLogsModal, {
      props: { open: true, workload: makeDockerWorkload('web-err') },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await flushPromises();
    expect(logsErrW.find('[role="alert"]').text()).toContain('Agent tunnel offline');
    logsErrW.unmount();

    // 2. kube-system Pod Exec resolves concrete cluster_id even when selectedClusterId === 'all',
    // passes matching cluster_id to BOTH 4-Eyes and WS URL, and refuses to replay consumed ticket on reconnect
    const app = useAppStore();
    app.selectedClusterId = 'all';
    vi.spyOn(app, 'requestStepUp').mockResolvedValue('sup-ks-exec');
    const termStore = useTerminalStore();

    const router = createAppRouter(createMemoryHistory());
    await router.push('/workloads?tab=explorer');
    await router.isReady();

    const view = mount(WorkloadsView, {
      global: { plugins: [router, ui], stubs: { teleport: true } },
    });
    await flushPromises();

    await view.find('[data-testid="k8s-pod-container-select-kube-system-coredns-0"]').setValue('metrics-proxy');
    await view.find('[data-testid="k8s-pod-exec-btn-kube-system-coredns-0"]').trigger('click');
    await flushPromises();
    expect(view.find('[data-testid="k8s-exec-approval-input"]').exists()).toBe(true);
    await view.find('[data-testid="k8s-exec-approval-input"]').setValue(APR_TICKET);
    await view.find('[data-testid="k8s-exec-continue-btn"]').trigger('click');
    await flushPromises();

    const ksTab = termStore.tabs.find((t) => t.id.includes('coredns-0'));
    expect(ksTab?.wsUrl).toContain(`cluster_id=${CLUSTER_ID}`);
    expect(ksTab?.wsUrl).not.toContain('00000000-0000-0000-0000-000000000000');
    expect(ksTab?.wsUrl).toContain('container=metrics-proxy');
    expect(ksTab?.wsUrl).toContain(`approval_request_id=${APR_TICKET}`);
    await expect(ksTab?.onReconnect?.()).rejects.toThrow(/single-use/i);

    // 3. Workspace switch clears open state cleanly
    const auth = useAuthStore();
    auth.setWorkspaceId(WS_ID_2);
    await flushPromises();
    expect(view.find('[data-testid="k8s-exec-approval-input"]').exists()).toBe(false);
    view.unmount();
  });

  it('Review regressions: kube-system fail-closed cluster_id, INSPECTABLE_K8S_KINDS gating, Step-Up cancel/close guards, 4-Eyes reveal on 403, and backend clamp bounds', async () => {
    const capturedUrls: string[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      capturedUrls.push(url);
      if (url.includes('/api/v1/workloads/k8s/resources?')) {
        const kind = new URL(url, 'http://localhost').searchParams.get('kind');
        if (kind === 'config_map') {
          return jsonRes({
            data: {
              cluster_id: CLUSTER_ID,
              kind: 'config_map',
              items: [{ cluster_id: CLUSTER_ID, kind: 'config_map', namespace: 'default', name: 'app-cfg', status: 'Active', summary: '2 keys', created_at: '2026-12-09T10:00:00Z', unschedulable: null, containers: [], node_name: null, reason: null, message: null, event_type: null, count: null, involved_object: null }],
            },
            meta: { request_id: 'r-cm' },
          });
        }
        if (kind === 'stateful_set') {
          return jsonRes({
            data: {
              cluster_id: CLUSTER_ID,
              kind: 'stateful_set',
              items: [{ cluster_id: CLUSTER_ID, kind: 'stateful_set', namespace: 'default', name: 'pg-sts', status: 'Ready', summary: '1/1', created_at: '2026-12-09T10:00:00Z', unschedulable: null, containers: [], node_name: null, reason: null, message: null, event_type: null, count: null, involved_object: null }],
            },
            meta: { request_id: 'r-sts' },
          });
        }
        return jsonRes({ data: { cluster_id: CLUSTER_ID, kind: kind ?? 'pod', items: [] }, meta: { request_id: 'r-k' } });
      }
      if (url.includes('/docker/containers/') && url.includes('/stop')) {
        return jsonRes({ data: { ok: true, message: 'stopped', detail: null }, meta: { request_id: 'r-st' } });
      }
      if (url.includes('/docker/containers/') && url.includes('/logs')) {
        return jsonRes({ data: { container_id: 'c1', lines: [], truncated: false }, meta: { request_id: 'r-lg' } });
      }
      if (url.includes('/docker/containers/') && !url.includes('/logs')) {
        return jsonRes({ error: { code: 'APPROVAL_REQUIRED', message: '4-Eyes approval required', request_id: 'r-403' } }, 403);
      }
      if (url.includes('/nodes/worker-9/cordon')) {
        return jsonRes({ error: { code: 'APPROVAL_REQUIRED', message: '4-Eyes approval required', request_id: 'r-403-n' } }, 403);
      }
      return jsonRes({ data: [], meta: { request_id: 'r-ok' } });
    });

    // 1. P2 #1: Client clamp bounds align strictly with backend caps (200 / 120 / 500)
    await listK8sExplorerResources({ kind: K8S_EXPLORER_KIND.POD, limit: 999 });
    await stopDockerContainer(`${NODE_DOCKER}:c1`, 999);
    await fetchDockerContainerLogs(`${NODE_DOCKER}:c1`, 9999);
    expect(capturedUrls.some((u) => u.includes('/k8s/resources?') && u.includes('limit=200'))).toBe(true);
    expect(capturedUrls.some((u) => u.includes('/stop?timeout_secs=120'))).toBe(true);
    expect(capturedUrls.some((u) => u.includes('/logs?tail=500'))).toBe(true);

    // 2. P1 #1: KubeSystemExecApprovalModal fails closed when no concrete cluster UUID exists
    const noClusterModal = mount(KubeSystemExecApprovalModal, {
      props: { open: true, workload: makePodWorkload('kube-system', 'coredns-0'), clusterId: 'all', clusters: [] },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await flushPromises();
    expect(noClusterModal.find('[data-testid="k8s-exec-no-cluster-alert"]').exists()).toBe(true);
    expect(noClusterModal.find('[data-testid="four-eyes-approval-bar"]').exists()).toBe(false);
    expect((noClusterModal.find('[data-testid="k8s-exec-continue-btn"]').element as HTMLButtonElement).disabled).toBe(true);
    noClusterModal.unmount();

    // 3. P1 #2: INSPECTABLE_K8S_KINDS renders Inspect on ConfigMap and hides it on StatefulSet
    const expW = mount(K8sResourceExplorerPanel, {
      props: { clusterId: CLUSTER_ID, namespace: 'all', isAdmin: true, isOperatorOrHigher: true, requireFourEyes: false },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await flushPromises();
    await expW.find('[data-testid="k8s-kind-pill-configmap"]').trigger('click');
    await flushPromises();
    expect(expW.find('[data-testid="k8s-inspect-btn-default-app-cfg"]').exists()).toBe(true);
    await expW.find('[data-testid="k8s-kind-pill-statefulset"]').trigger('click');
    await flushPromises();
    expect(expW.find('[data-testid="k8s-inspect-btn-default-pg-sts"]').exists()).toBe(false);
    expW.unmount();

    // 4. P1 #3 + P2 #7: DockerContainerRemoveModal cancels Step-Up on close/unmount, disables X while submitting, and reveals 4-Eyes on 403 APPROVAL_REQUIRED
    const app = useAppStore();
    const cancelSpy = vi.spyOn(app, 'cancelStepUp');
    const stepUpResolvers: Array<(tok: string | null) => void> = [];
    vi.spyOn(app, 'requestStepUp').mockImplementation(
      () => new Promise<string | null>((resolve) => { stepUpResolvers.push(resolve); }),
    );

    const rmW = mount(DockerContainerRemoveModal, {
      props: { open: true, workload: makeDockerWorkload('web-9'), requireFourEyes: false },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await rmW.find('[data-testid="docker-remove-confirm-btn"]').trigger('click');
    await nextTick();
    expect((rmW.find('[aria-label="Close remove container dialog"]').element as HTMLButtonElement).disabled).toBe(true);
    await rmW.setProps({ open: false });
    await nextTick();
    expect(cancelSpy).toHaveBeenCalledTimes(1);
    stepUpResolvers.pop()?.(null);
    await flushPromises();

    // Re-open with requireFourEyes=false and verify 403 APPROVAL_REQUIRED reveals FourEyesApprovalBar
    vi.spyOn(app, 'requestStepUp').mockResolvedValue('sup-rm-403');
    await rmW.setProps({ open: true });
    await nextTick();
    expect(rmW.find('[data-testid="four-eyes-approval-bar"]').exists()).toBe(false);
    await rmW.find('[data-testid="docker-remove-confirm-btn"]').trigger('click');
    await flushPromises();
    expect(rmW.find('[data-testid="four-eyes-approval-bar"]').exists()).toBe(true);
    rmW.unmount();

    // 5. P1 #3 + P2 #7: K8sExplorerGuardModal cancels Step-Up on unmount and reveals 4-Eyes on 403 APPROVAL_REQUIRED
    cancelSpy.mockClear();
    const cordonResolvers: Array<(tok: string | null) => void> = [];
    vi.spyOn(app, 'requestStepUp').mockImplementation(
      () => new Promise<string | null>((resolve) => { cordonResolvers.push(resolve); }),
    );
    const nodeItem = {
      cluster_id: CLUSTER_ID, kind: 'node', namespace: null, name: 'worker-9', status: 'Ready',
      summary: 'v1.31', created_at: null, unschedulable: false, containers: [], node_name: 'worker-9',
      reason: null, message: null, event_type: null, count: null, involved_object: null,
    };
    const guardW = mount(K8sExplorerGuardModal, {
      props: { deleteTarget: null, cordonTarget: nodeItem, clusterId: CLUSTER_ID, requireFourEyes: false },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await guardW.find('[data-testid="k8s-cordon-confirm-btn"]').trigger('click');
    await nextTick();
    expect((guardW.find('[aria-label="Close cordon dialog"]').element as HTMLButtonElement).disabled).toBe(true);
    guardW.unmount();
    expect(cancelSpy).toHaveBeenCalledTimes(1);
    cordonResolvers.pop()?.(null);

    vi.spyOn(app, 'requestStepUp').mockResolvedValue('sup-crd-403');
    const guard403 = mount(K8sExplorerGuardModal, {
      props: { deleteTarget: null, cordonTarget: nodeItem, clusterId: CLUSTER_ID, requireFourEyes: false },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    expect(guard403.find('[data-testid="four-eyes-approval-bar"]').exists()).toBe(false);
    await guard403.find('[data-testid="k8s-cordon-confirm-btn"]').trigger('click');
    await flushPromises();
    expect(guard403.find('[data-testid="four-eyes-approval-bar"]').exists()).toBe(true);
    guard403.unmount();
  });
});
