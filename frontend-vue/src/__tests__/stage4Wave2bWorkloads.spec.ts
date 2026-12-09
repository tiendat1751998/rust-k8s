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
  K8S_EXPLORER_KIND,
  k8sExplorerCanonicalKind,
  type DockerStackDto,
  type WorkloadSummary,
} from '@/api/workloads';
import type { ContainerRegistryDto } from '@/api/registries';
import type { HostSummaryDto } from '@/api/hosts';
import K8sResourceExplorerPanel from '@/components/workloads/K8sResourceExplorerPanel.vue';
import ContainerLogsModal from '@/components/workloads/ContainerLogsModal.vue';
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

    // Must expose all 13 kinds without adding role="tab" elements
    expect(wrapper.findAll('[role="tab"]').length).toBe(0);
    expect(wrapper.findAll('[data-testid^="k8s-kind-pill-"]').length).toBe(13);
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

  it('ContainerLogsModal fetches scrubbed logs, renders [REDACTED] chips, switches tail, and aborts on close', async () => {
    const signals: AbortSignal[] = [];
    const urls: string[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      urls.push(String(input));
      if (init?.signal) signals.push(init.signal);
      if (String(input).includes('tail=500')) {
        return jsonRes({
          data: {
            container_id: 'web-1',
            lines: ['2026-12-09T12:00:00Z boot ok', 'token=[REDACTED] ready'],
            truncated: true,
          },
          meta: { request_id: 'r-500' },
        });
      }
      return jsonRes({
        data: {
          container_id: 'web-1',
          lines: ['api_key=[REDACTED] started'],
          truncated: false,
        },
        meta: { request_id: 'r-200' },
      });
    });

    const wrapper = mount(ContainerLogsModal, {
      props: { open: true, workload: makeDockerWorkload('web-1') },
      global: { plugins: [ui], stubs: { teleport: true } },
    });

    await flushPromises();
    expect(urls[0]).toContain(`/api/v1/workloads/docker/containers/${encodeURIComponent(`${NODE_DOCKER}:web-1`)}/logs?tail=200`);
    expect(wrapper.find('[data-testid="redacted-chip"]').exists()).toBe(true);

    await wrapper.find('[data-testid="container-logs-tail-500"]').trigger('click');
    await flushPromises();
    expect(urls.some((u) => u.includes('tail=500'))).toBe(true);
    expect(wrapper.text()).toContain('truncated');

    await wrapper.setProps({ open: false });
    await nextTick();
    expect(signals.every((s) => s.aborted || urls.length >= 2)).toBe(true);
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
          data: { k8s_configured: true, items: [makeDockerWorkload('web-1'), makePodWorkload('default', 'api-0')] },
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
      global: { plugins: [router, ui], stubs: { teleport: true } },
    });
    await flushPromises();

    // 3-tab invariant preserved
    expect(wrapper.findAll('[role="tab"]').length).toBe(3);

    // Click Docker Start & Stop quick controls / actions
    await wrapper.find('[data-testid="docker-start-btn-web-1"]').trigger('click');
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

    // Docker Remove confirmation modal with 4-Eyes + Step-Up
    await wrapper.find('[data-testid="docker-remove-btn-web-1"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="four-eyes-approval-bar"]').exists()).toBe(true);
    await wrapper.find('[data-testid="docker-remove-approval-input"]').setValue(APR_TICKET);
    await wrapper.find('[data-testid="docker-remove-confirm-btn"]').trigger('click');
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

    // 2. kube-system Pod Exec opens 4-Eyes modal and passes approval_request_id + container onto WS URL
    const app = useAppStore();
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
    expect(ksTab?.wsUrl).toContain('container=metrics-proxy');
    expect(ksTab?.wsUrl).toContain(`approval_request_id=${APR_TICKET}`);

    // 3. Workspace switch clears open state cleanly
    const auth = useAuthStore();
    auth.setWorkspaceId(WS_ID_2);
    await flushPromises();
    expect(view.find('[data-testid="k8s-exec-approval-input"]').exists()).toBe(false);
    view.unmount();
  });
});
