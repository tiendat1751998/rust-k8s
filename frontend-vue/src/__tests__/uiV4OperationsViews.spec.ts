import { nextTick } from 'vue';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import ui from '@nuxt/ui/vue-plugin';
import { createAppRouter } from '@/router';
import { useAuthStore } from '@/stores/authStore';
import type { K8sNodeHealthSnapshot } from '@/api/k8sRescue';
import { K8S_REMEDIATION_KIND } from '@/api/k8sRescue';
import LoginView from '@/views/LoginView.vue';
import AppShell from '@/components/layout/AppShell.vue';
import OverviewView from '@/views/OverviewView.vue';
import SaturationTrendsCanvas, {
  NET_SCALE_MIN_MAX_BYTES,
  computeNetScaleRange,
} from '@/components/overview/SaturationTrendsCanvas.vue';
import OnboardingChecklistCard from '@/components/overview/OnboardingChecklistCard.vue';
import NodeDiagnosticsDrawer from '@/components/overview/NodeDiagnosticsDrawer.vue';
import HostsView from '@/views/HostsView.vue';
import PgHaTab from '@/components/hosts/PgHaTab.vue';
import ConfigDriftTab from '@/components/hosts/ConfigDriftTab.vue';
import K8sNodeRescueDrawer from '@/components/hosts/K8sNodeRescueDrawer.vue';
import HostDetailDrawer from '@/components/hosts/HostDetailDrawer.vue';
import DriftDiffDrawer from '@/components/hosts/DriftDiffDrawer.vue';
import ClusterModal from '@/components/hosts/ClusterModal.vue';
import EnrollAgentModal from '@/components/hosts/EnrollAgentModal.vue';
import K8sRemediateModal from '@/components/hosts/K8sRemediateModal.vue';
import PgHaClusterModal from '@/components/hosts/PgHaClusterModal.vue';
import PromotePgStandbyModal from '@/components/hosts/PromotePgStandbyModal.vue';
import RotateHostTokenModal from '@/components/hosts/RotateHostTokenModal.vue';
import { PG_HA_STATUS } from '@/api/pgHa';
import WorkloadsView from '@/views/WorkloadsView.vue';
import ScaleModal from '@/components/workloads/ScaleModal.vue';
import HelmReleasesTab from '@/components/workloads/HelmReleasesTab.vue';
import K8sTopologyTab from '@/components/workloads/K8sTopologyTab.vue';
import K8sRbacTab from '@/components/workloads/K8sRbacTab.vue';
import VolumesNetworksTab from '@/components/workloads/VolumesNetworksTab.vue';
import ImagesRegistriesTab from '@/components/workloads/ImagesRegistriesTab.vue';
import StacksTab from '@/components/workloads/StacksTab.vue';
import StackInspectDrawer from '@/components/workloads/StackInspectDrawer.vue';
import WorkloadInspectorDrawer from '@/components/workloads/WorkloadInspectorDrawer.vue';
import LogsView from '@/views/LogsView.vue';
import LogStreamToolbar from '@/components/logs/LogStreamToolbar.vue';
import LogContextDrawer from '@/components/logs/LogContextDrawer.vue';
import LogArchiveQueryDrawer from '@/components/logs/LogArchiveQueryDrawer.vue';
import LogVolumeHistogram from '@/components/logs/LogVolumeHistogram.vue';
import LogArchivesTab from '@/components/logs/LogArchivesTab.vue';
import TraceWaterfallTab from '@/components/logs/TraceWaterfallTab.vue';

const WS_ID = 'aaaaaaaa-1111-4222-8333-444444444444';
const NODE_ON = '11111111-1111-4222-8333-444444444401';
const NODE_OFF = '11111111-1111-4222-8333-444444444402';

const jsonRes = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });

const makeUser = (role: 'admin' | 'operator' | 'viewer' = 'admin') => ({
  id: `u-${role}`,
  email: `${role}@local`,
  display_name: role,
  role,
  workspace_id: WS_ID,
  totp_enabled: false,
  workspaces: [{ id: WS_ID, name: 'Primary Ops', role }],
});

const makeOverviewNode = (id: string, hostname: string, online: boolean, runtime = 'kubernetes') => ({
  node_id: id,
  hostname,
  runtime_kind: runtime,
  status: online ? 'online' : 'offline',
  cpu_pct: online ? 42.5 : null,
  mem_used_bytes: online ? 4 * 1024 ** 3 : null,
  mem_total_bytes: online ? 16 * 1024 ** 3 : null,
  disk_used_bytes: online ? 20 * 1024 ** 3 : null,
  disk_total_bytes: online ? 100 * 1024 ** 3 : null,
  net_rx_bytes_sec: online ? 12000 : null,
  net_tx_bytes_sec: online ? 6000 : null,
  load_1m: online ? 0.65 : null,
  tunnel_rtt_ms: online ? 4 : null,
  checked_at: online ? '2026-12-07T03:00:00Z' : null,
});

const makeHost = (id: string, hostname: string, online: boolean, runtime = 'kubernetes') => ({
  id,
  workspace_id: WS_ID,
  cluster_id: null,
  hostname,
  runtime_kind: runtime,
  status: online ? 'online' : 'offline',
  agent_version: '0.7.0',
  os_arch: 'linux/amd64',
  host_shell_enabled: false,
  last_heartbeat_at: online ? '2026-12-07T03:00:00Z' : null,
  checked_at: online ? '2026-12-07T03:00:00Z' : null,
  metadata: { region: 'ap-southeast-1' },
  tunnel_connected: online,
  tunnel_rtt_ms: online ? 4 : null,
  dropped_logs_total: 0,
  created_at: '2026-12-01T00:00:00Z',
  updated_at: '2026-12-07T03:00:00Z',
});

const makePoint = (i: number, cpu = 20 + i * 10) => ({
  ts: new Date(Date.UTC(2026, 11, 7, 3, i, 0)).toISOString(),
  cpu_pct: cpu,
  cpu_max_pct: null,
  mem_used_bytes: (2 + i) * 1024 ** 3,
  mem_max_bytes: null,
  mem_total_bytes: 8 * 1024 ** 3,
  disk_used_bytes: 20 * 1024 ** 3,
  disk_total_bytes: 100 * 1024 ** 3,
  net_rx_bytes_sec: 4096,
  net_tx_bytes_sec: 2048,
  load_1m: 0.4,
  sample_count: 1,
});

class StubWebSocket {
  static instances: StubWebSocket[] = [];
  readonly url: string;
  readonly protocols?: string | string[];
  readyState = 1;
  onopen: ((ev: Event) => void) | null = null;
  onmessage: ((ev: MessageEvent) => void) | null = null;
  onerror: ((ev: Event) => void) | null = null;
  onclose: ((ev: CloseEvent) => void) | null = null;

  constructor(url: string, protocols?: string | string[]) {
    this.url = url;
    this.protocols = protocols;
    StubWebSocket.instances.push(this);
    queueMicrotask(() => this.onopen?.(new Event('open')));
  }

  close(): void {
    this.readyState = 3;
    this.onclose?.({ code: 1000 } as CloseEvent);
  }
}

describe('UI v4 Wave B1 Operations Views (/, /hosts, /workloads, /logs)', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    localStorage.clear();
    sessionStorage.clear();
    document.body.innerHTML = '';
    StubWebSocket.instances = [];
    vi.stubGlobal('WebSocket', StubWebSocket as unknown as typeof WebSocket);
    if (typeof globalThis.Path2D === 'undefined') {
      vi.stubGlobal(
        'Path2D',
        class JsdomPath2D {
          moveTo() {}
          lineTo() {}
          rect() {}
          arc() {}
          bezierCurveTo() {}
          closePath() {}
          addPath() {}
        },
      );
    }
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    document.body.innerHTML = '';
  });

  it('OverviewView adopts Bento strip (icons, subtitles, ratios, honest sparklines), MetricBar cells/cards, range switching, and aborts on unmount', async () => {
    useAuthStore().setSession('jwt-op', makeUser('operator'));
    const router = createAppRouter(createMemoryHistory());
    await router.push('/');
    await router.isReady();

    let seriesPointsPayload = [makePoint(0, 18), makePoint(1, 31), makePoint(2, 42.5)];
    let holdNextFetch = false;
    const rangeCalls: string[] = [];
    const inFlightSignals: AbortSignal[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      if (holdNextFetch && init?.signal) {
        inFlightSignals.push(init.signal);
        return new Promise<Response>((_resolve, reject) => {
          init.signal?.addEventListener('abort', () =>
            reject(new DOMException('Aborted', 'AbortError')),
          );
        });
      }
      const url = String(input);
      if (url.includes('/api/v1/metrics/overview')) {
        return jsonRes({
          data: {
            total_nodes: 2,
            online_nodes: 1,
            degraded_nodes: 0,
            offline_nodes: 1,
            avg_cpu_pct: 42.5,
            total_mem_used_bytes: 4 * 1024 ** 3,
            total_mem_total_bytes: 16 * 1024 ** 3,
            checked_at: '2026-12-07T03:00:00Z',
            nodes: [
              makeOverviewNode(NODE_OFF, 'edge-offline-02', false, 'bare_metal'),
              makeOverviewNode(NODE_ON, 'k8s-worker-01', true, 'kubernetes'),
            ],
          },
          meta: { request_id: 'r-ov' },
        });
      }
      if (url.includes('/api/v1/metrics/nodes/')) {
        rangeCalls.push(url);
        return jsonRes({
          data: {
            node_id: NODE_ON,
            range: url.includes('range=1h') ? '1h' : '15m',
            source_table: 'node_metrics_raw',
            tier: 'raw',
            points: seriesPointsPayload,
          },
          meta: { request_id: 'r-ser' },
        });
      }
      if (url.includes('/api/v1/workloads')) {
        return jsonRes({
          data: {
            k8s_configured: true,
            items: [
              {
                id: 'deployment:apps:api',
                runtime: 'k8s',
                kind: 'deployment',
                name: 'api',
                namespace: 'apps',
                node_id: NODE_ON,
                node_name: 'k8s-worker-01',
                image: 'api:1.0',
                status: 'ready',
                replicas_desired: 1,
                replicas_ready: 1,
                created_at: '2026-12-07T00:00:00Z',
              },
            ],
          },
          meta: { request_id: 'r-wl' },
        });
      }
      if (url.endsWith('/readyz')) {
        return jsonRes({ status: 'ready', checks: { postgres: 'ok', tunnel_hub: 'ok' }, stale: false });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wrapper = mount(OverviewView, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // Bento CompactSummaryStrip tiles: icons, quantitative-only subtitles, MetricBar ratios, and real >=2-point sparklines
    const tiles = wrapper.findAll('.summary-item');
    expect(tiles).toHaveLength(5);
    expect(tiles.every((t) => t.find('.summary-icon svg').exists())).toBe(true);
    expect(tiles[0].find('.summary-subtitle').text()).toContain('0 degraded · 1 offline');
    expect(tiles[1].find('.summary-subtitle').exists()).toBe(false);
    expect(tiles[2].find('.summary-subtitle').exists()).toBe(false);
    expect(tiles[3].find('.summary-subtitle').text()).toContain('4.0 / 16.0 GiB');
    expect(tiles[4].find('.summary-subtitle').exists()).toBe(false);
    expect(tiles[1].find('.kpi-value').text()).toBe('1 / 1');
    expect(tiles[2].find('svg.kpi-spark polyline').exists()).toBe(true);
    expect(tiles[3].find('svg.kpi-spark polyline').exists()).toBe(true);

    // Fleet table uses MetricBar for CPU, Memory, Disk; offline node renders honest -- / unmeasured meter
    const rows = wrapper.findAll('table.operational-table tbody tr');
    expect(rows).toHaveLength(2);
    expect(rows[0].findAll('[role="meter"]').length).toBeGreaterThanOrEqual(3);
    expect(rows[0].findAll('.metric-bar-root.is-unmeasured').length).toBeGreaterThanOrEqual(3);
    expect(rows[1].findAll('[role="meter"]').length).toBeGreaterThanOrEqual(3);
    expect(rows[1].text()).toContain('42.5%');
    expect(rows[1].text()).toContain('4.0 / 16.0 GiB');
    expect(rows[1].text()).toContain('20.0%');

    // Mobile cards render tonal MetricBar tiles with showValue
    const mobileCards = wrapper.findAll('.mobile-card');
    expect(mobileCards).toHaveLength(2);
    expect(mobileCards[1].findAll('.m-metric-tile [role="meter"]').length).toBeGreaterThanOrEqual(3);
    expect(mobileCards[1].text()).toContain('43%');

    // Global TimeRangeBar range selector switches to 1h and fetches real series
    const trends = wrapper.findComponent(SaturationTrendsCanvas);
    await wrapper.find('[data-testid="time-range-1h"]').trigger('click');
    await flushPromises();
    expect(rangeCalls.some((u) => u.includes('range=1h'))).toBe(true);
    expect(wrapper.find('[data-testid="time-range-1h"]').attributes('aria-pressed')).toBe('true');

    // Honest degraded sparkline (< 2 real points) falls back to baseline <line> and EmptyState
    seriesPointsPayload = [makePoint(0, 22)];
    await wrapper.find('[data-testid="overview-refresh-btn"]').trigger('click');
    await flushPromises();
    expect(wrapper.findAll('svg[data-sparkline-state="baseline"] line').length).toBeGreaterThanOrEqual(2);
    expect(wrapper.find('svg[data-sparkline-state="active"] polyline').exists()).toBe(false);
    expect(trends.find('.empty-panel').exists()).toBe(true);
    expect(trends.text()).toContain('No telemetry samples in the last 1h window.');

    // OnboardingChecklistCard stepped pills
    const onboarding = wrapper.findComponent(OnboardingChecklistCard);
    expect(onboarding.findAll('.step-index-pill').length).toBe(4);

    // NodeDiagnosticsDrawer renders tonal MetricBars + EmptyState when workloads = []
    await rows[1].find('[data-testid="inspect-node"]').trigger('click');
    await flushPromises();
    const drawerPanel = document.body.querySelector('.drawer-panel');
    expect(drawerPanel).not.toBeNull();
    expect(drawerPanel?.querySelectorAll('[role="meter"]').length).toBeGreaterThanOrEqual(3);

    // Standalone NodeDiagnosticsDrawer with 0 workloads renders EmptyState inside drawer
    const emptyDiagDrawer = mount(NodeDiagnosticsDrawer, {
      props: {
        open: true,
        node: makeOverviewNode(NODE_ON, 'k8s-worker-01', true),
        workloads: [],
      },
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();
    const panels = Array.from(document.body.querySelectorAll('.drawer-panel'));
    const diagEmptyPanels = Array.from(panels.at(-1)?.querySelectorAll('.empty-panel') ?? []);
    expect(diagEmptyPanels.some((el) => el.textContent?.includes('No running containers or pods bound to this node.'))).toBe(true);
    emptyDiagDrawer.unmount();

    holdNextFetch = true;
    await wrapper.find('[data-testid="overview-refresh-btn"]').trigger('click');
    await nextTick();
    expect(inFlightSignals.length).toBeGreaterThan(0);
    wrapper.unmount();
    expect(inFlightSignals.every((s) => s.aborted)).toBe(true);
  });

  it('HostsView, PgHaTab, ConfigDriftTab, K8sNodeRescueDrawer, and HostDetailDrawer adopt Bento, MetricBar, and EmptyState', async () => {
    useAuthStore().setSession('jwt-adm', makeUser('admin'));
    const router = createAppRouter(createMemoryHistory());
    await router.push('/hosts?tab=hosts');
    await router.isReady();

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/api/v1/hosts/drift')) {
        return jsonRes({ data: { items: [] }, meta: { request_id: 'r-dr' } });
      }
      if (url.includes('/api/v1/hosts')) {
        return jsonRes({
          data: [
            makeHost(NODE_OFF, 'edge-off', false, 'bare_metal'),
            makeHost(NODE_ON, 'k8s-worker-01', true, 'kubernetes'),
          ],
          meta: { request_id: 'r-h' },
        });
      }
      if (url.includes('/api/v1/clusters')) {
        return jsonRes({ data: [], meta: { request_id: 'r-c' } });
      }
      if (url.includes('/api/v1/metrics/overview')) {
        return jsonRes({
          data: {
            total_nodes: 2,
            online_nodes: 1,
            degraded_nodes: 0,
            offline_nodes: 1,
            avg_cpu_pct: 42.5,
            total_mem_used_bytes: 4 * 1024 ** 3,
            total_mem_total_bytes: 16 * 1024 ** 3,
            checked_at: '2026-12-07T03:00:00Z',
            nodes: [
              makeOverviewNode(NODE_OFF, 'edge-off', false, 'bare_metal'),
              makeOverviewNode(NODE_ON, 'k8s-worker-01', true, 'kubernetes'),
            ],
          },
          meta: { request_id: 'r-ov' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const hostsWrap = mount(HostsView, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // Bento summary strip + inline MetricBar in table and mobile cards (filler prose removed)
    expect(hostsWrap.find('.view-desc').exists()).toBe(false);
    const tiles = hostsWrap.findAll('.summary-item');
    expect(tiles).toHaveLength(5);
    expect(tiles.every((t) => t.find('.summary-icon svg').exists())).toBe(true);
    expect(tiles[0].find('.summary-subtitle').text()).toContain('1 online · 1 offline');
    expect(tiles[1].find('.summary-subtitle').exists()).toBe(false);
    expect(tiles[2].find('.summary-subtitle').exists()).toBe(false);
    expect(tiles[3].find('.summary-subtitle').text()).toContain('4.0 / 16.0 GiB');
    expect(tiles[4].find('.summary-subtitle').exists()).toBe(false);
    const hostRows = hostsWrap.findAll('table.operational-table tbody tr');
    expect(hostRows[0].findAll('.metric-bar-root.is-unmeasured').length).toBeGreaterThanOrEqual(1);
    expect(hostRows[1].findAll('[role="meter"]').length).toBeGreaterThanOrEqual(2);
    expect(hostsWrap.findAll('.mobile-card')[1].findAll('.m-metric-tile [role="meter"]').length).toBeGreaterThanOrEqual(3);
    expect(hostsWrap.findAll('.mobile-card')[1].findAll('.m-metric-lbl').map((e) => e.text())).toEqual(['CPU', 'Memory', 'Disk']);
    hostsWrap.unmount();

    // PgHaTab uses EmptyState (zero .empty-card) with #actions
    const pgEmpty = mount(PgHaTab, {
      props: {
        clusters: [],
        hosts: [],
        loading: false,
        error: null,
        busyId: null,
        isAdmin: true,
        isOperatorOrHigher: true,
      },
      global: { plugins: [ui] },
    });
    expect(pgEmpty.find('.empty-card').exists()).toBe(false);
    expect(pgEmpty.find('.empty-panel').exists()).toBe(true);
    expect(pgEmpty.find('.empty-icon-badge svg').exists()).toBe(true);
    await pgEmpty.find('[data-testid="pg-ha-empty-create-btn"]').trigger('click');
    expect(pgEmpty.emitted('create')).toHaveLength(1);
    pgEmpty.unmount();

    // ConfigDriftTab uses EmptyState & Bento summary strip
    const driftWrap = mount(ConfigDriftTab, {
      props: {
        hosts: [],
        clusters: [],
        isAdmin: true,
        isOperatorOrHigher: true,
        workspaceId: WS_ID,
      },
      global: { plugins: [ui] },
    });
    await flushPromises();
    expect(driftWrap.find('.empty-panel').exists()).toBe(true);
    expect(driftWrap.findAll('.summary-item').every((t) => t.find('.summary-icon svg').exists())).toBe(true);
    driftWrap.unmount();

    // K8sNodeRescueDrawer uses EmptyState for empty pods & certs + MetricBar for disk pressure
    const emptySnapshot: K8sNodeHealthSnapshot = {
      checked_at: '2026-12-07T03:00:00Z',
      services: [],
      ports: [],
      swap_active: false,
      swap_entries: [],
      disk_checks: [
        { path: '/var/lib/kubelet', total_bytes: 100_000, available_bytes: 12_000, used_pct: 88.0, pressure: true },
      ],
      static_pods: [],
      crictl_available: true,
      crictl_error: null,
      pki_certs: [],
      pki_dir_present: true,
      journal_tails: [],
      findings: [],
    };
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      jsonRes({ data: emptySnapshot, meta: { request_id: 'r-kr' } }),
    );
    const rescueWrap = mount(K8sNodeRescueDrawer, {
      props: {
        open: true,
        host: makeHost(NODE_ON, 'k8s-worker-01', true) as never,
        isAdmin: true,
        isOperatorOrHigher: true,
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    const rescuePanel = document.body.querySelector('.drawer-panel');
    expect(rescuePanel?.querySelector('[role="meter"]')).not.toBeNull();
    expect(rescuePanel?.textContent).toContain('88.0%');
    expect(rescuePanel?.querySelector('.empty-panel')).not.toBeNull();
    const pkiBtn = Array.from(document.body.querySelectorAll<HTMLButtonElement>('.drawer-panel .segmented-btn')).find(
      (b) => b.textContent?.includes('PKI Certs'),
    );
    pkiBtn?.click();
    await nextTick();
    expect(document.body.querySelector('.drawer-panel .empty-panel')?.textContent).toContain('Kubernetes PKI directory');
    rescueWrap.unmount();

    // HostDetailDrawer renders tonal detail cards
    const detailWrap = mount(HostDetailDrawer, {
      props: {
        open: true,
        host: makeHost(NODE_ON, 'k8s-worker-01', true) as never,
        isAdmin: true,
        isOperatorOrHigher: true,
      },
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await nextTick();
    expect(document.body.querySelector('.drawer-panel .detail-section-card')).not.toBeNull();
    detailWrap.unmount();
  });

  it('WorkloadsView and all 6 workload tabs replace dashed empty boxes with EmptyState and adopt Bento summary tiles', async () => {
    useAuthStore().setSession('jwt-adm', makeUser('admin'));
    const router = createAppRouter(createMemoryHistory());
    await router.push('/workloads?tab=deployments');
    await router.isReady();

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/api/v1/workloads')) {
        return jsonRes({ data: { k8s_configured: false, items: [] }, meta: { request_id: 'r-w' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wlWrap = mount(WorkloadsView, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // Unconfigured K8s uses EmptyState (not .k8s-empty) and omits boilerplate header/subtitle filler
    expect(wlWrap.find('.view-desc').exists()).toBe(false);
    expect(wlWrap.find('.k8s-empty').exists()).toBe(false);
    expect(wlWrap.find('.empty-panel').exists()).toBe(true);
    expect(wlWrap.find('a[href="/hosts?tab=clusters"]').exists()).toBe(true);
    expect(wlWrap.findAll('.summary-item').every((t) => t.find('.summary-icon svg').exists())).toBe(true);
    expect(wlWrap.findAll('.summary-item .summary-subtitle')).toHaveLength(0);

    // Switch across Docker stacks / resources and Registries and verify KPI ribbon items stay populated
    await wlWrap.find('[data-testid="wl-runtime-docker"]').trigger('click');
    await flushPromises();
    for (const sec of ['stacks', 'resources']) {
      await wlWrap.find(`[data-testid="wl-section-${sec}"]`).trigger('click');
      await flushPromises();
      expect(wlWrap.findAll('.summary-item').every((t) => t.find('.summary-icon svg').exists())).toBe(true);
    }
    await wlWrap.find('[data-testid="wl-runtime-registries"]').trigger('click');
    await flushPromises();
    expect(wlWrap.findAll('.summary-item').every((t) => t.find('.summary-icon svg').exists())).toBe(true);
    wlWrap.unmount();

    // Direct EmptyState verification across all 6 workload child tabs
    const helmEmpty = mount(HelmReleasesTab, {
      props: {
        clusters: [],
        selectedClusterId: 'all',
        selectedNamespace: 'all',
        isAdmin: true,
        isOperatorOrHigher: true,
        workspaceId: WS_ID,
      },
      global: { plugins: [router, ui] },
    });
    expect(helmEmpty.find('.empty-k8s-panel').exists()).toBe(false);
    expect(helmEmpty.find('.empty-panel').exists()).toBe(true);
    helmEmpty.unmount();

    const topoEmpty = mount(K8sTopologyTab, {
      props: { clusters: [], selectedClusterId: 'all', selectedNamespace: 'all', workspaceId: WS_ID },
      global: { plugins: [router, ui] },
    });
    expect(topoEmpty.find('.empty-k8s-panel').exists()).toBe(false);
    expect(topoEmpty.find('.empty-panel').exists()).toBe(true);
    topoEmpty.unmount();

    const rbacEmpty = mount(K8sRbacTab, {
      props: { clusters: [], selectedClusterId: 'all', selectedNamespace: 'all', workspaceId: WS_ID },
      global: { plugins: [router, ui] },
    });
    expect(rbacEmpty.find('.empty-k8s-panel').exists()).toBe(false);
    expect(rbacEmpty.find('.empty-panel').exists()).toBe(true);
    rbacEmpty.unmount();

    const volEmpty = mount(VolumesNetworksTab, {
      props: {
        dockerNodes: [],
        isAdmin: true,
        isOperatorOrHigher: true,
        workspaceId: WS_ID,
      },
      global: { plugins: [router, ui] },
    });
    expect(volEmpty.find('.empty-nodes-card').exists()).toBe(false);
    expect(volEmpty.find('.empty-panel').exists()).toBe(true);
    volEmpty.unmount();

    const imgEmpty = mount(ImagesRegistriesTab, {
      props: {
        dockerNodes: [],
        registries: [],
        registriesLoading: false,
        registriesError: null,
        isAdmin: true,
        isOperatorOrHigher: true,
        workspaceId: WS_ID,
      },
      global: { plugins: [router, ui] },
    });
    expect(imgEmpty.find('.empty-panel').exists()).toBe(true);
    await imgEmpty.find('[data-testid="img-toggle-images"]').trigger('click');
    await nextTick();
    expect(imgEmpty.find('.empty-nodes-card').exists()).toBe(false);
    expect(imgEmpty.find('.empty-panel').exists()).toBe(true);
    imgEmpty.unmount();

    const stacksEmpty = mount(StacksTab, {
      props: {
        stacks: [],
        dockerNodes: [],
        registries: [],
        hostNames: new Map(),
        loading: false,
        error: null,
        isAdmin: true,
        isOperatorOrHigher: true,
        workspaceId: WS_ID,
      },
      global: { plugins: [router, ui] },
    });
    expect(stacksEmpty.find('.empty-panel').exists()).toBe(true);
    stacksEmpty.unmount();
  });

  it('LogsView, LogStreamToolbar, LogVolumeHistogram, LogArchivesTab, and TraceWaterfallTab adopt Wave A height, tonal pills, Bento, and EmptyState', async () => {
    useAuthStore().setSession('jwt-op', makeUser('operator'));
    const router = createAppRouter(createMemoryHistory());
    await router.push('/logs');
    await router.isReady();

    vi.spyOn(globalThis, 'fetch').mockImplementation(async () =>
      jsonRes({ data: [], meta: { request_id: 'r-l', has_more: false } }),
    );

    const shell = mount(AppShell, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // AppShell binds .route-logs on .app-content and hosts .logs-workspace cleanly
    const content = shell.find('.app-content.route-logs');
    expect(content.exists()).toBe(true);
    const logsView = shell.findComponent(LogsView);
    expect(logsView.find('.logs-workspace').exists()).toBe(true);
    expect(logsView.findAll('.log-segmented').length).toBeGreaterThanOrEqual(2);
    expect(logsView.findAll('[aria-label="Log level filter"] button').map((b) => b.text())).toEqual([
      'All',
      'Info',
      'Warn',
      'Error',
    ]);
    shell.unmount();

    // LogVolumeHistogram renders EmptyState when no node selected or 0 buckets
    const histNoNode = mount(LogVolumeHistogram, {
      props: { buckets: [], nodeSelected: false },
    });
    expect(histNoNode.find('.empty-panel').exists()).toBe(true);
    expect(histNoNode.text()).toContain('Select a single node');
    histNoNode.unmount();

    const histEmpty = mount(LogVolumeHistogram, {
      props: { buckets: [], nodeSelected: true },
    });
    expect(histEmpty.find('.empty-panel').exists()).toBe(true);
    expect(histEmpty.text()).toContain('No histogram samples');
    histEmpty.unmount();

    // LogArchivesTab Bento icons/subtitles + EmptyState
    const archWrap = mount(LogArchivesTab, {
      props: {
        hosts: [makeHost(NODE_ON, 'log-01', true, 'docker') as never],
        isOperatorOrHigher: true,
        workspaceId: WS_ID,
      },
      global: { plugins: [router, ui] },
    });
    await flushPromises();
    expect(archWrap.findAll('.summary-item').every((t) => t.find('.summary-icon svg').exists())).toBe(true);
    expect(archWrap.findAll('.summary-item .summary-subtitle')).toHaveLength(0);
    expect(archWrap.find('.empty-panel').exists()).toBe(true);
    archWrap.unmount();

    // TraceWaterfallTab Bento icons + EmptyState (filler subtitles omitted)
    const traceWrap = mount(TraceWaterfallTab, {
      props: { workspaceId: WS_ID },
      global: { plugins: [router, ui] },
    });
    await flushPromises();
    expect(traceWrap.findAll('.summary-item').every((t) => t.find('.summary-icon svg').exists())).toBe(true);
    expect(traceWrap.findAll('.summary-item .summary-subtitle')).toHaveLength(0);
    expect(traceWrap.find('.empty-panel').exists()).toBe(true);
    traceWrap.unmount();
  });

  it('ClusterModal, PgHaClusterModal, RotateHostTokenModal, and ScaleModal enforce unified 36px inputs, MODAL_SELECT_UI, .input-unit-group, and .ui-switch without prose bloat', async () => {
    const auth = useAuthStore();
    auth.setSession('tok-d2', makeUser('admin'));
    const hostA = makeHost(NODE_ON, 'pg-primary-01', true, 'bare_metal');
    const hostB = makeHost(NODE_OFF, 'pg-standby-02', true, 'bare_metal');

    const clusterWrap = mount(ClusterModal, {
      props: {
        open: true,
        hosts: [hostA as never],
        cluster: {
          id: NODE_ON,
          name: 'prod-k8s',
          kind: 'kubernetes',
          connection_mode: 'agent_tunnel',
          auth_mode: 'in_cluster_sa',
          relay_node_id: NODE_ON,
          api_endpoint: null,
          has_credentials: true,
          aws_region: null,
          eks_cluster_name: null,
          status: 'healthy',
          checked_at: null,
          last_error: null,
          created_at: '2026-12-07T00:00:00Z',
          updated_at: '2026-12-07T00:00:00Z',
        },
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    const clusterDlg = document.body.querySelector('.cluster-dialog');
    expect(clusterDlg).not.toBeNull();
    expect(clusterDlg?.querySelector('.modal-sub')).toBeNull();
    const nameInput = clusterDlg?.querySelector('[data-testid="cluster-name-input"]');
    const endpointInput = clusterDlg?.querySelector('[data-testid="cluster-endpoint-input"]');
    const kindSelect = clusterDlg?.querySelector('[data-testid="cluster-kind-select"]');
    const relaySelect = clusterDlg?.querySelector('[data-testid="cluster-relay-select"]');
    expect(nameInput?.classList.contains('input')).toBe(true);
    expect(nameInput?.classList.contains('input-sm')).toBe(false);
    expect(endpointInput?.classList.contains('input')).toBe(true);
    expect(endpointInput?.classList.contains('input-sm')).toBe(false);
    expect(kindSelect?.className).toContain('h-9');
    expect(relaySelect?.className).toContain('h-9');
    expect(clusterDlg?.querySelector('input[type="checkbox"].ui-switch')).not.toBeNull();
    clusterWrap.unmount();

    const pgWrap = mount(PgHaClusterModal, {
      props: {
        open: true,
        editing: null,
        hosts: [hostA as never, hostB as never],
        workspaceId: WS_ID,
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    const pgDlg = document.body.querySelector('[data-testid="pg-ha-cluster-dialog"]');
    expect(pgDlg).not.toBeNull();
    expect(pgDlg?.querySelector('.modal-sub')).toBeNull();
    for (const tid of ['pg-ha-name-input', 'pg-ha-dsn-input', 'pg-ha-maxlag-input', 'pg-ha-datadir-input']) {
      const el = pgDlg?.querySelector(`[data-testid="${tid}"]`);
      expect(el?.classList.contains('input')).toBe(true);
      expect(el?.classList.contains('input-sm')).toBe(false);
    }
    const primarySelect = pgDlg?.querySelector('[data-testid="pg-ha-primary-select"]');
    expect(primarySelect?.className).toContain('h-9');
    const maxLagInput = pgDlg?.querySelector('[data-testid="pg-ha-maxlag-input"]');
    const unitGroup = maxLagInput?.closest('.input-unit-group');
    expect(unitGroup).not.toBeNull();
    expect(unitGroup?.querySelector('.input-unit-addon')?.textContent?.trim()).toBe('B');
    const standbySwitch = pgDlg?.querySelector(`[data-testid="pg-ha-standby-${NODE_OFF}"]`);
    expect(standbySwitch?.classList.contains('ui-switch')).toBe(true);
    pgWrap.unmount();

    const rotWrap = mount(RotateHostTokenModal, {
      props: {
        open: true,
        host: hostA as never,
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    const rotDlg = document.body.querySelector('[data-testid="rotate-host-token-dialog"]');
    expect(rotDlg?.querySelector('.modal-sub')).toBeNull();
    const graceInput = rotDlg?.querySelector('[data-testid="host-rotate-grace-input"]');
    expect(graceInput?.classList.contains('input')).toBe(true);
    expect(graceInput?.classList.contains('input-sm')).toBe(false);
    expect(graceInput?.closest('.input-unit-group')?.querySelector('.input-unit-addon')?.textContent?.trim()).toBe('s');
    rotWrap.unmount();

    const scaleWrap = mount(ScaleModal, {
      props: {
        open: true,
        workload: {
          id: 'deployment:apps:api-deploy',
          runtime: 'k8s',
          kind: 'deployment',
          name: 'api-deploy',
          namespace: 'apps',
          node_id: null,
          node_name: null,
          image: 'api:1.0',
          status: 'ready',
          replicas_desired: 2,
          replicas_ready: 2,
          created_at: '2026-12-07T00:00:00Z',
        },
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    const scaleText = document.body.textContent ?? '';
    expect(scaleText).toContain('0–500');
    expect(scaleText).not.toContain('..=');
    scaleWrap.unmount();

    const promoteWrap = mount(PromotePgStandbyModal, {
      props: {
        open: true,
        cluster: {
          id: NODE_ON,
          workspace_id: WS_ID,
          name: 'prod-orders-pg',
          primary_node_id: NODE_ON,
          primary_hostname: 'pg-primary-01',
          standby_node_ids: [NODE_OFF],
          dsn_secret_ref: 'env:PG_HA_ADMIN_DSN',
          pg_data_dir: '/var/lib/postgresql/16/main',
          max_lag_bytes: 1048576,
          status: PG_HA_STATUS.HEALTHY,
          last_telemetry: null,
          last_error: null,
          locked_until: null,
          checked_at: null,
          created_at: '2026-12-07T00:00:00Z',
          updated_at: '2026-12-07T00:00:00Z',
        },
        hosts: [hostA as never, hostB as never],
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    const promoteDlg = document.body.querySelector('[data-testid="pg-ha-promote-dialog"]');
    expect(promoteDlg).not.toBeNull();
    expect(promoteDlg?.querySelector('.modal-sub')).toBeNull();
    expect(promoteDlg?.textContent ?? '').not.toContain('..=');
    const waitInput = promoteDlg?.querySelector('[data-testid="pg-ha-wait-input"]');
    expect(waitInput?.classList.contains('input')).toBe(true);
    expect(waitInput?.classList.contains('input-sm')).toBe(false);
    expect(waitInput?.closest('.input-unit-group')?.querySelector('.input-unit-addon')?.textContent?.trim()).toBe('s');
    const aprInput = promoteDlg?.querySelector('[data-testid="pg-ha-approval-id-input"]');
    expect(aprInput?.classList.contains('input')).toBe(true);
    expect(aprInput?.classList.contains('input-sm')).toBe(false);
    const standbySelect = promoteDlg?.querySelector('[data-testid="pg-ha-promote-standby-select"]');
    expect(standbySelect?.className).toContain('h-9');
    promoteWrap.unmount();
  });

  it('Wave E2-A: enforces >=8px clusters, 0px same-row parity, unified 36px modal footers, PAGE_SELECT_UI & clash removal', async () => {
    useAuthStore().setSession('jwt-adm', makeUser('admin'));
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes('/api/v1/auth/login') && method === 'POST') {
        return jsonRes({ data: { mfa_required: true, mfa_challenge_token: 'chal-e2' }, meta: { request_id: 'r' } });
      }
      if (url.includes('/api/v1/auth/totp/enroll') && method === 'POST') {
        return jsonRes({
          data: {
            secret_base32: 'JBSWY3DPEHPK3PXP',
            otpauth_uri: 'otpauth://totp/k8sagents:admin@local?secret=JBSWY3DPEHPK3PXP',
            recovery_codes: ['aaaa-bbbb-cccc'],
          },
          meta: { request_id: 'r' },
        });
      }
      if (url.includes('/healthz')) return jsonRes({ status: 'ok', checks: { postgres: 'ok', tunnel_hub: 'ok' } });
      if (url.includes('/api/v1/auth/sso-status')) return jsonRes({ data: { oidc_enabled: false }, meta: { request_id: 'r' } });
      if (url.includes('/api/v1/agents/tokens') && method === 'POST') {
        return jsonRes({
          data: {
            node_id: NODE_ON,
            workspace_id: WS_ID,
            hostname: 'edge-09',
            runtime_kind: 'bare_metal',
            enroll_snippet: './deploy-agent.sh --token enroll_secret_value',
            created_at: '2026-12-08T00:00:00Z',
          },
          meta: { request_id: 'r' },
        });
      }
      if (url.includes('/k8s-rescue/health')) {
        const snap: K8sNodeHealthSnapshot = {
          checked_at: '2026-12-07T03:00:00Z',
          services: [],
          ports: [],
          swap_active: false,
          swap_entries: [],
          disk_checks: [],
          static_pods: [],
          crictl_available: true,
          crictl_error: null,
          pki_certs: [],
          pki_dir_present: true,
          journal_tails: [],
          findings: [],
        };
        return jsonRes({ data: snap, meta: { request_id: 'r' } });
      }
      if (url.includes('/archives/') && url.includes('/query')) {
        return jsonRes({
          data: {
            archive_id: 'arc-1',
            node_id: NODE_ON,
            source: '/var/log/kubelet.log',
            bucket: 'ops-logs',
            object_key: 'k8s/kubelet.log.zst',
            codec: 'zst',
            total_matched: 0,
            truncated: false,
            items: [],
          },
          meta: { request_id: 'r' },
        });
      }
      if (url.includes('/journal')) {
        return jsonRes({ data: { unit: 'kubelet.service', lines: ['kubelet ok'], truncated: false, redacted: false }, meta: { request_id: 'r' } });
      }
      if (url.includes('/rotate-token') && method === 'POST') {
        return jsonRes({
          data: {
            node_id: NODE_ON,
            new_token: 'tok_rotated_value',
            token_sha256_prefix: 'abcd1234',
            grace_seconds: 300,
            prev_token_expires_at: '2026-12-08T01:00:00Z',
          },
          meta: { request_id: 'r' },
        });
      }
      if (url.includes('/api/v1/hosts') && !url.includes('baseline') && !url.includes('drift')) {
        return jsonRes({ data: [makeHost(NODE_ON, 'k8s-on-01', true)], meta: { request_id: 'r' } });
      }
      if (url.includes('/api/v1/clusters')) return jsonRes({ data: [], meta: { request_id: 'r' } });
      if (url.includes('/api/v1/hosts/drift')) return jsonRes({ data: [], meta: { request_id: 'r' } });
      if (url.includes('/api/v1/hosts/baselines')) return jsonRes({ data: [], meta: { request_id: 'r' } });
      if (url.includes('/api/v1/workloads/registries')) {
        return jsonRes({ data: [], meta: { request_id: 'r' } });
      }
      if (url.includes('/api/v1/logs/sources')) return jsonRes({ data: [], meta: { request_id: 'r' } });
      if (url.includes('/api/v1/logs/query')) return jsonRes({ data: { entries: [], dropped: 0 }, meta: { request_id: 'r' } });
      return jsonRes({ data: [], meta: { request_id: 'r' } });
    });

    // 1. LoginView: clean icon-btn theme/password toggles, btn-lg submit, 44px mobile touch polish
    const loginRouter = createAppRouter(createMemoryHistory());
    await loginRouter.push('/login');
    await loginRouter.isReady();
    const loginWrap = mount(LoginView, { global: { plugins: [loginRouter, ui] } });
    await flushPromises();
    const themeToggle = loginWrap.find('button[aria-label*="theme"]');
    expect(themeToggle.classes()).toContain('icon-btn');
    expect(themeToggle.classes()).not.toContain('btn-xs');
    const pwInput = loginWrap.find('#password');
    expect(pwInput.classes()).toContain('max-md:pr-12');
    const pwToggle = loginWrap.find('button[aria-label*="password"]');
    expect(pwToggle.classes()).toContain('icon-btn');
    expect(pwToggle.classes()).not.toContain('btn-xs');
    const loginSubmit = loginWrap.find('button[type="submit"]');
    expect(loginSubmit.classes()).toContain('btn-lg');
    const rememberLabel = loginWrap.find('label[for="remember-session"]');
    expect(rememberLabel.classes()).toContain('min-h-6');
    expect(rememberLabel.classes()).toContain('max-md:min-h-11');
    await loginWrap.find('#username').setValue('admin@local');
    await pwInput.setValue('test-pass-value');
    await loginWrap.find('form').trigger('submit');
    await flushPromises();
    const mfaCodeInput = loginWrap.find('#mfa-code');
    expect(mfaCodeInput.exists()).toBe(true);
    expect(mfaCodeInput.classes()).toEqual(expect.arrayContaining(['h-10', 'max-md:h-11', 'max-md:min-h-11']));
    loginWrap.unmount();

    window.history.replaceState(null, '', '/login#oidc_enroll=enroll-tok-1');
    const enrollRouter = createAppRouter(createMemoryHistory());
    await enrollRouter.push('/login');
    await enrollRouter.isReady();
    const enrollLoginWrap = mount(LoginView, { global: { plugins: [enrollRouter, ui] } });
    await flushPromises();
    const enrollTotpInput = enrollLoginWrap.find('#enroll-totp-code');
    expect(enrollTotpInput.exists()).toBe(true);
    expect(enrollTotpInput.classes()).toEqual(expect.arrayContaining(['h-10', 'max-md:h-11', 'max-md:min-h-11']));
    enrollLoginWrap.unmount();
    window.history.replaceState(null, '', '/');

    // 2. EnrollAgentModal: Step 1 & Step 2 footers both use 36px .btn (no .btn-sm mismatch)
    const enrollWrap = mount(EnrollAgentModal, {
      props: { open: true, clusters: [] },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    const enrollDlg = document.body.querySelector('.enroll-dialog');
    expect(enrollDlg?.querySelector('.modal-head button')?.classList.contains('icon-btn')).toBe(true);
    for (const b of enrollDlg?.querySelectorAll('.modal-actions .btn') ?? []) {
      expect(b.classList.contains('btn-sm')).toBe(false);
    }
    enrollDlg?.querySelector<HTMLButtonElement>('[data-testid="enroll-mode-legacy"]')?.click();
    await nextTick();
    const hostInput = enrollDlg?.querySelector<HTMLInputElement>('input[type="text"]');
    if (hostInput) {
      hostInput.value = 'edge-09';
      hostInput.dispatchEvent(new Event('input'));
    }
    await nextTick();
    enrollDlg?.querySelector('.enroll-form')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    const enrollDoneBtn = Array.from(enrollDlg?.querySelectorAll('.modal-actions button') ?? []).find((b) =>
      b.textContent?.includes('Done'),
    );
    expect(enrollDoneBtn?.classList.contains('btn')).toBe(true);
    expect(enrollDoneBtn?.classList.contains('btn-sm')).toBe(false);
    enrollWrap.unmount();

    // 3. K8sRemediateModal: Queue Approval Request uses 36px .btn (not .btn-xs) & footer uses 36px .btn
    const remWrap = mount(K8sRemediateModal, {
      props: {
        open: true,
        host: makeHost(NODE_ON, 'k8s-on-01', true) as never,
        target: {
          kind: 'k8s',
          action: { kind: K8S_REMEDIATION_KIND.PRUNE_DEAD_CONTAINERS, include_unused_images: false },
          label: 'Prune Dead Containers',
          description: 'Clean stopped CRI containers',
          requiresFourEyes: true,
        },
        requireFourEyes: true,
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    const remDlg = document.body.querySelector('[data-testid="k8s-remediate-dialog"]');
    const queueAprBtn = remDlg?.querySelector('.approval-input-row button');
    expect(queueAprBtn?.classList.contains('btn')).toBe(true);
    expect(queueAprBtn?.classList.contains('btn-xs')).toBe(false);
    for (const b of remDlg?.querySelectorAll('.modal-actions button') ?? []) {
      expect(b.classList.contains('btn')).toBe(true);
      expect(b.classList.contains('btn-sm')).toBe(false);
    }
    remWrap.unmount();

    // 4. RotateHostTokenModal: Step 1 & Step 2 footers both use 36px .btn (no .btn-sm)
    const rotWrap = mount(RotateHostTokenModal, {
      props: { open: true, host: makeHost(NODE_ON, 'k8s-on-01', true) as never },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    const rotDlg = document.body.querySelector('[data-testid="rotate-host-token-dialog"]');
    expect(rotDlg?.querySelector('.modal-head button')?.classList.contains('icon-btn')).toBe(true);
    for (const b of rotDlg?.querySelectorAll('.modal-actions button') ?? []) {
      expect(b.classList.contains('btn-sm')).toBe(false);
    }
    rotWrap.unmount();

    // 5. PgHaClusterModal & PromotePgStandbyModal: unified 36px .btn footers & helper 28px alignment
    const hostA = makeHost(NODE_ON, 'pg-primary-01', true);
    const hostB = makeHost(NODE_OFF, 'pg-standby-02', true);
    const pgWrap = mount(PgHaClusterModal, {
      props: { open: true, editing: null, hosts: [hostA as never, hostB as never], workspaceId: WS_ID },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    const pgDlg = document.body.querySelector('[data-testid="pg-ha-create-dialog"]');
    for (const b of pgDlg?.querySelectorAll('.modal-actions button') ?? []) {
      expect(b.classList.contains('btn')).toBe(true);
      expect(b.classList.contains('btn-sm')).toBe(false);
    }
    pgWrap.unmount();

    const promoteWrap = mount(PromotePgStandbyModal, {
      props: {
        open: true,
        cluster: {
          id: NODE_ON,
          workspace_id: WS_ID,
          name: 'prod-pg',
          primary_node_id: NODE_ON,
          primary_hostname: 'pg-primary-01',
          standby_node_ids: [NODE_OFF],
          dsn_secret_ref: 'env:PG_HA_ADMIN_DSN',
          pg_data_dir: '/var/lib/postgresql/16/main',
          max_lag_bytes: 1048576,
          status: PG_HA_STATUS.HEALTHY,
          last_telemetry: null,
          last_error: null,
          locked_until: null,
          checked_at: null,
          created_at: '2026-12-07T00:00:00Z',
          updated_at: '2026-12-07T00:00:00Z',
        },
        hosts: [hostA as never, hostB as never],
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    const promoteDlg = document.body.querySelector('[data-testid="pg-ha-promote-dialog"]');
    for (const b of promoteDlg?.querySelectorAll('.modal-actions button') ?? []) {
      expect(b.classList.contains('btn')).toBe(true);
      expect(b.classList.contains('btn-sm')).toBe(false);
    }
    promoteWrap.unmount();

    // 6. K8sNodeRescueDrawer: header-extra .btn-sm (32px), CopyButton outside badge, journal/stop .btn-sm + size=md
    const rescueWrap = mount(K8sNodeRescueDrawer, {
      props: {
        open: true,
        host: makeHost(NODE_ON, 'k8s-on-01', true) as never,
        isAdmin: true,
        isOperatorOrHigher: true,
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    const headerExtraBtn = document.body.querySelector('[data-testid="k8s-rescue-reinspect-btn"]');
    expect(headerExtraBtn?.classList.contains('btn-sm')).toBe(true);
    expect(headerExtraBtn?.classList.contains('btn-xs')).toBe(false);
    const idCopyBtn = document.body.querySelector('button[aria-label="Copy node ID"]');
    expect(idCopyBtn).not.toBeNull();
    expect(idCopyBtn?.closest('.badge')).toBeNull();
    const journalTab = Array.from(document.body.querySelectorAll<HTMLButtonElement>('[role="tab"]')).find((b) =>
      b.textContent?.includes('Journald'),
    );
    journalTab?.click();
    await flushPromises();
    const journalUnitTrigger = document.body.querySelector<HTMLElement>('[data-testid="journal-unit-select"]');
    const journalLinesTrigger = document.body.querySelector<HTMLElement>('[data-testid="journal-lines-select"]');
    const stopUnitTrigger = document.body.querySelector<HTMLElement>('[data-testid="rescue-stop-unit-select"]');
    for (const trigger of [journalUnitTrigger, journalLinesTrigger, stopUnitTrigger]) {
      expect(trigger).not.toBeNull();
      expect(trigger?.className).toContain('px-3');
      expect(trigger?.className).toContain('pe-3');
      expect(trigger?.className).toContain('max-md:h-11');
      expect(trigger?.className).toContain('max-md:min-h-11');
      const trailing = trigger?.querySelector<HTMLElement>('[data-slot="trailing"]');
      expect(trailing).not.toBeNull();
      expect(trailing?.classList.contains('static')).toBe(true);
      expect(trailing?.classList.contains('absolute')).toBe(false);
    }
    journalUnitTrigger?.click();
    await flushPromises();
    await nextTick();
    const rescueSelectContent = document.body.querySelector<HTMLElement>('[data-slot="content"][data-state="open"]');
    expect(rescueSelectContent?.className).toContain('z-[130]');
    expect(rescueSelectContent?.className).toContain('min-w-[160px]');
    const journalRefresh = document.body.querySelector('[data-testid="journal-refresh-btn"]');
    expect(journalRefresh?.classList.contains('btn-sm')).toBe(true);
    expect(journalRefresh?.classList.contains('btn-xs')).toBe(false);
    const stopUnitBtn = document.body.querySelector('[data-testid="rescue-card-systemd-stop"]');
    expect(stopUnitBtn?.classList.contains('btn-sm')).toBe(true);
    expect(stopUnitBtn?.classList.contains('btn-xs')).toBe(false);
    rescueWrap.unmount();

    // 7. NodeDiagnosticsDrawer (36px .btn footer) vs HostDetailDrawer (5-btn 32px .btn-sm footer)
    const diagWrap = mount(NodeDiagnosticsDrawer, {
      props: { open: true, node: makeOverviewNode(NODE_ON, 'k8s-on-01', true) as never, workloads: [] },
      global: { plugins: [createAppRouter(createMemoryHistory()), ui] },
      attachTo: document.body,
    });
    await flushPromises();
    const diagFooterBtns = document.body.querySelectorAll('.drawer-panel footer .btn');
    expect(diagFooterBtns.length).toBe(2);
    for (const b of diagFooterBtns) {
      expect(b.classList.contains('btn-sm')).toBe(false);
    }
    diagWrap.unmount();

    const hostDetailWrap = mount(HostDetailDrawer, {
      props: { open: true, host: makeHost(NODE_ON, 'k8s-on-01', true) as never, isAdmin: true, isOperatorOrHigher: true },
      global: { plugins: [createAppRouter(createMemoryHistory()), ui] },
      attachTo: document.body,
    });
    await flushPromises();
    const hdFooterBtns = document.body.querySelectorAll('.drawer-panel footer .btn');
    expect(hdFooterBtns.length).toBeGreaterThanOrEqual(4);
    for (const b of hdFooterBtns) {
      expect(b.classList.contains('btn-sm')).toBe(true);
    }
    hostDetailWrap.unmount();

    // 8. HostsView (PAGE_SELECT_UI), ConfigDriftTab (no .field-group around .capture-bar selects), ImagesRegistriesTab (.input-secret-btn without btn-xs), StackInspectDrawer (.btn-sm header-extra)
    const hostsRouter = createAppRouter(createMemoryHistory());
    await hostsRouter.push('/hosts');
    await hostsRouter.isReady();
    const hostsWrap = mount(HostsView, { global: { plugins: [hostsRouter, ui] }, attachTo: document.body });
    await flushPromises();
    const statusTrigger = hostsWrap.find('[data-testid="hosts-status-filter"]');
    expect(statusTrigger.classes()).toContain('px-3');
    expect(statusTrigger.classes()).toContain('pe-3');
    hostsWrap.unmount();

    const driftWrap = mount(ConfigDriftTab, {
      props: { hosts: [makeHost(NODE_ON, 'k8s-on-01', true) as never], clusters: [], isAdmin: true, isOperatorOrHigher: true },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    const captureBar = driftWrap.find('.capture-bar');
    expect(captureBar.find('.field-group').exists()).toBe(false);
    driftWrap.unmount();

    const regWrap = mount(ImagesRegistriesTab, {
      props: {
        dockerNodes: [],
        registries: [],
        registriesLoading: false,
        registriesError: null,
        isAdmin: true,
        isOperatorOrHigher: true,
        workspaceId: WS_ID,
      },
      global: { plugins: [createAppRouter(createMemoryHistory()), ui] },
      attachTo: document.body,
    });
    await flushPromises();
    const addRegBtn = regWrap.findAll('button').find((b) => b.text().includes('Add Container Registry'));
    expect(addRegBtn).toBeDefined();
    await addRegBtn!.trigger('click');
    await nextTick();
    const secretToggle = document.body.querySelector('.input-secret-btn');
    expect(secretToggle).not.toBeNull();
    expect(secretToggle?.classList.contains('btn-xs')).toBe(false);
    regWrap.unmount();

    const stkDrawerWrap = mount(StackInspectDrawer, {
      props: {
        open: true,
        stack: {
          id: 'stk-1',
          node_id: NODE_ON,
          workspace_id: WS_ID,
          name: 'web-stack',
          source_kind: 'compose',
          status: 'running',
          services: [],
          created_at: '2026-12-07T00:00:00Z',
          updated_at: '2026-12-07T00:00:00Z',
        } as never,
        hostNames: new Map([[NODE_ON, 'k8s-on-01']]),
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    const stkRefreshBtn = document.body.querySelector('[data-testid="stack-live-refresh-btn"]');
    expect(stkRefreshBtn?.classList.contains('btn-sm')).toBe(true);
    expect(stkRefreshBtn?.classList.contains('btn-xs')).toBe(false);
    stkDrawerWrap.unmount();

    // 9. LogStreamToolbar (Apply Range 32px .btn-sm), LogArchiveQueryDrawer (Search 36px .btn), LogContextDrawer/WorkloadInspectorDrawer/DriftDiffDrawer (36px .btn footer)
    const toolbarWrap = mount(LogStreamToolbar, {
      props: {
        mode: 'history',
        nodeId: 'all',
        source: 'all',
        level: 'ALL',
        search: '',
        wrapLines: false,
        showHistogram: false,
        paused: false,
        offlineNodeSelected: false,
        hosts: [makeHost(NODE_ON, 'k8s-on-01', true) as never],
        sources: [],
        timePreset: 'custom',
      },
      global: { plugins: [ui] },
    });
    const applyRangeBtn = toolbarWrap.find('[data-testid="logs-apply-range-btn"]');
    expect(applyRangeBtn.classes()).toContain('btn-sm');
    expect(applyRangeBtn.classes()).not.toContain('btn-xs');
    toolbarWrap.unmount();

    const archiveDrawerWrap = mount(LogArchiveQueryDrawer, {
      props: {
        open: true,
        archive: {
          id: 'arc-1',
          workspace_id: WS_ID,
          node_id: NODE_ON,
          source: '/var/log/kubelet.log',
          bucket: 'ops-logs',
          object_key: 'k8s/kubelet.log.zst',
          codec: 'zst',
          min_ts: '2026-12-07T00:00:00Z',
          max_ts: '2026-12-07T01:00:00Z',
          line_count: 100,
          raw_bytes: 2048,
          compressed_bytes: 512,
          sha256_hex: 'abcd1234',
          created_at: '2026-12-07T01:05:00Z',
        } as never,
        workspaceId: WS_ID,
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    const archiveSearchBtn = document.body.querySelector('[data-testid="archive-query-submit-btn"]');
    expect(archiveSearchBtn?.classList.contains('btn')).toBe(true);
    expect(archiveSearchBtn?.classList.contains('btn-sm')).toBe(false);
    archiveDrawerWrap.unmount();

    const ctxWrap = mount(LogContextDrawer, {
      props: {
        open: true,
        entry: {
          id: 1,
          ts: '2026-12-07T00:00:00Z',
          level: 'INFO',
          source: 'kubelet',
          message: 'ready',
          line: 'ready',
          raw: 'ready',
        } as never,
        surroundingEntries: [],
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    const ctxFooterBtns = document.body.querySelectorAll('.drawer-panel footer .btn');
    expect(ctxFooterBtns.length).toBe(2);
    for (const b of ctxFooterBtns) expect(b.classList.contains('btn-sm')).toBe(false);
    ctxWrap.unmount();

    const wlInspWrap = mount(WorkloadInspectorDrawer, {
      props: {
        open: true,
        workload: {
          id: 'deployment:apps:api',
          runtime: 'k8s',
          kind: 'deployment',
          name: 'api',
          namespace: 'apps',
          node_id: NODE_ON,
          node_name: 'k8s-on-01',
          image: 'api:1.0',
          status: 'ready',
          replicas_desired: 1,
          replicas_ready: 1,
          created_at: '2026-12-07T00:00:00Z',
        },
      },
      global: { plugins: [createAppRouter(createMemoryHistory()), ui] },
      attachTo: document.body,
    });
    await flushPromises();
    const wlFooterBtns = document.body.querySelectorAll('.drawer-panel footer .btn');
    expect(wlFooterBtns.length).toBe(1);
    expect(wlFooterBtns[0]?.classList.contains('btn-sm')).toBe(false);
    wlInspWrap.unmount();

    const driftDrawerWrap = mount(DriftDiffDrawer, {
      props: {
        open: true,
        baseline: {
          id: 'drv-1',
          workspace_id: WS_ID,
          target_kind: 'node',
          node_id: NODE_ON,
          target_name: 'k8s-on-01',
          drift_status: 'drifted',
          baseline_sha256: 'aaaa',
          baseline_json: {},
          last_observed_sha256: 'bbbb',
          last_observed_json: {},
          last_diff_json: [],
          checked_at: '2026-12-07T00:00:00Z',
          created_at: '2026-12-07T00:00:00Z',
          updated_at: '2026-12-07T00:00:00Z',
        },
        isAdmin: true,
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    const driftFooterBtns = document.body.querySelectorAll('.drawer-panel footer .btn');
    expect(driftFooterBtns.length).toBe(2);
    for (const b of driftFooterBtns) expect(b.classList.contains('btn-sm')).toBe(false);
    driftDrawerWrap.unmount();

    // 10. Workloads tabs mobile cards mark .row-actions with .mobile-actions for flex-start alignment
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/docker/volumes')) {
        return jsonRes({
          data: {
            node_id: NODE_ON,
            items: [{ name: 'pg-data', driver: 'local', mountpoint: '/var/lib/docker/volumes/pg-data', scope: 'local', created_at: '2026-12-07T00:00:00Z' }],
          },
          meta: { request_id: 'r-v' },
        });
      }
      if (url.includes('/docker/networks')) {
        return jsonRes({
          data: {
            node_id: NODE_ON,
            items: [{ id: 'net-1', name: 'app-net', driver: 'bridge', internal: false, attachable: true, containers_count: 2 }],
          },
          meta: { request_id: 'r-n' },
        });
      }
      if (url.includes('/docker/images')) {
        return jsonRes({
          data: {
            node_id: NODE_ON,
            items: [{ id: 'sha256:abcdef0123456789', repo_tags: ['nginx:1.27'], size_bytes: 1024, created_at: 1765000000 }],
          },
          meta: { request_id: 'r-i' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-w' } });
    });

    const volMobileWrap = mount(VolumesNetworksTab, {
      props: { dockerNodes: [hostA as never], isAdmin: true, isOperatorOrHigher: true, workspaceId: WS_ID },
      global: { plugins: [createAppRouter(createMemoryHistory()), ui] },
    });
    await flushPromises();
    expect(volMobileWrap.find('.mobile-card .row-actions.mobile-actions').exists()).toBe(true);
    await volMobileWrap.find('[data-testid="res-toggle-networks"]').trigger('click');
    await nextTick();
    expect(volMobileWrap.find('.mobile-card .row-actions.mobile-actions').exists()).toBe(true);
    volMobileWrap.unmount();

    const stacksMobileWrap = mount(StacksTab, {
      props: {
        stacks: [
          {
            id: 'stk-m1',
            workspace_id: WS_ID,
            node_id: NODE_ON,
            name: 'web',
            spec_sha256: 'deadbeef1234',
            services_count: 1,
            status: 'running',
            normalized_spec: { version: '3.8', services: { web: { image: 'nginx:1.27' } } },
            last_error: null,
            last_reconciled_at: '2026-12-07T00:00:00Z',
            created_at: '2026-12-07T00:00:00Z',
            updated_at: '2026-12-07T00:00:00Z',
          } as never,
        ],
        dockerNodes: [hostA as never],
        registries: [],
        hostNames: new Map([[NODE_ON, 'pg-primary-01']]),
        loading: false,
        error: null,
        isAdmin: true,
        isOperatorOrHigher: true,
        workspaceId: WS_ID,
      },
      global: { plugins: [createAppRouter(createMemoryHistory()), ui] },
    });
    await nextTick();
    expect(stacksMobileWrap.find('.mobile-card .row-actions.mobile-actions').exists()).toBe(true);
    stacksMobileWrap.unmount();

    const imgMobileWrap = mount(ImagesRegistriesTab, {
      props: {
        dockerNodes: [hostA as never],
        registries: [
          {
            id: 'reg-1',
            workspace_id: WS_ID,
            name: 'ghcr-prod',
            server_address: 'ghcr.io',
            username: 'robot',
            has_credentials: true,
            credentials_key_version: 1,
            tls_verify: true,
            created_at: '2026-12-07T00:00:00Z',
            updated_at: '2026-12-07T00:00:00Z',
          },
        ],
        registriesLoading: false,
        registriesError: null,
        isAdmin: true,
        isOperatorOrHigher: true,
        workspaceId: WS_ID,
      },
      global: { plugins: [createAppRouter(createMemoryHistory()), ui] },
    });
    await flushPromises();
    expect(imgMobileWrap.find('.mobile-card .row-actions.mobile-actions').exists()).toBe(true);
    await imgMobileWrap.find('[data-testid="img-toggle-images"]').trigger('click');
    await flushPromises();
    expect(imgMobileWrap.find('.mobile-card .row-actions.mobile-actions').exists()).toBe(true);
    imgMobileWrap.unmount();
  });

  it('UI v5 Wave 2A: LoginView renders clamp(28px,3vw,38px) hero, flush hairline subsystem ledger, and elevated sign-in console', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/healthz')) return jsonRes({ status: 'ok', service: 'control-plane', version: '5.0.0' });
      if (url.includes('/readyz')) {
        return jsonRes({ status: 'ready', checks: { postgres: 'ok', tunnel_hub: 'ok' }, checked_at: '2026-12-09T02:00:00Z', stale: false });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const loginRouter = createAppRouter(createMemoryHistory());
    await loginRouter.push('/login');
    await loginRouter.isReady();
    const loginWrap = mount(LoginView, { global: { plugins: [loginRouter, ui] } });
    await flushPromises();

    const heroHeadline = loginWrap.find('aside h1');
    expect(heroHeadline.classes().join(' ')).toContain('clamp(28px,3vw,38px)');
    expect(heroHeadline.classes()).toContain('tracking-[-0.035em]');
    const probesLedger = loginWrap.find('[aria-label="Live Control Plane Probes"]');
    expect(probesLedger.classes().join(' ')).not.toContain('shadow-[var(--shadow-elevated)]');
    expect(probesLedger.findAll('.status-inline .dot-success').length).toBeGreaterThanOrEqual(3);
    const caps = loginWrap.find('[aria-label="Control Plane Capabilities"]');
    expect(caps.text()).toContain('Zero-SSH WSS');
    expect(caps.text()).toContain('PG16 FORCE-RLS');
    expect(caps.text()).toContain('Pure-Rust Zero-C');
    expect(caps.text()).toContain('K8s Node Rescue');
    loginWrap.unmount();
  });

  it('UI v5 Wave 2A: SaturationTrendsCanvas eliminates beaded points, enables spline+gradients, enforces 100 KiB/s net floor, and flushes header stats', async () => {
    // Adversarial & boundary net scale range checks
    expect(NET_SCALE_MIN_MAX_BYTES).toBe(102_400);
    expect(computeNetScaleRange(null, 0, null)).toEqual([0, 102_400]);
    expect(computeNetScaleRange(null, 0, Number.NaN)).toEqual([0, 102_400]);
    expect(computeNetScaleRange(null, 0, 0)).toEqual([0, 102_400]);
    expect(computeNetScaleRange(null, 0, 1843.2)).toEqual([0, 102_400]);
    expect(computeNetScaleRange(null, 0, 50 * 1024 * 1024)).toEqual([0, 50 * 1024 * 1024 * 1.25]);

    let arcCalls = 0;
    let bezierCalls = 0;
    let gradientCalls = 0;
    const origPath2D = globalThis.Path2D;
    vi.stubGlobal(
      'Path2D',
      class TrackedPath2D extends origPath2D {
        arc(...args: Parameters<Path2D['arc']>) {
          arcCalls += 1;
          return super.arc(...args);
        }
        bezierCurveTo(...args: Parameters<Path2D['bezierCurveTo']>) {
          bezierCalls += 1;
          return super.bezierCurveTo(...args);
        }
      },
    );
    const origGetCtx = HTMLCanvasElement.prototype.getContext;
    const ctxSpy = vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockImplementation(function (
      this: HTMLCanvasElement,
      type: string,
    ) {
      const ctx = origGetCtx.call(this, type as '2d');
      if (ctx && type === '2d' && 'createLinearGradient' in ctx) {
        const origGrad = ctx.createLinearGradient.bind(ctx);
        ctx.createLinearGradient = (...args: [number, number, number, number]) => {
          gradientCalls += 1;
          return origGrad(...args);
        };
      }
      return ctx;
    } as typeof HTMLCanvasElement.prototype.getContext);

    document.documentElement.style.setProperty('--chart-cpu', 'rgb(34, 211, 238)');
    document.documentElement.style.setProperty('--chart-mem', 'rgb(16, 185, 129)');
    try {
      const idlePts = [0, 1, 2, 3].map((i) => ({
        ...makePoint(i, 24 + i * 5),
        net_rx_bytes_sec: 1024,
        net_tx_bytes_sec: 819,
      }));
      const trendsWrap = mount(SaturationTrendsCanvas, {
        props: {
          points: idlePts,
          connectedAgents: 2,
          tunnelHealthy: true,
          avgRttMs: 4,
          range: '15m',
          ranges: ['15m', '1h', '6h', '24h'],
        },
        attachTo: document.body,
      });
      await flushPromises();
      expect(trendsWrap.findAll('.stat-pill')).toHaveLength(0);
      expect(trendsWrap.findAll('.trends-stat')).toHaveLength(3);
      expect(trendsWrap.find('.u-wrap').attributes('style')).toContain('height: 184px');
      expect(arcCalls).toBe(0);
      expect(bezierCalls).toBeGreaterThan(0);
      expect(gradientCalls).toBeGreaterThanOrEqual(2);

      await trendsWrap.setProps({ compact: true });
      await flushPromises();
      expect(trendsWrap.find('.u-wrap').attributes('style')).toContain('height: 128px');
      trendsWrap.unmount();
    } finally {
      ctxSpy.mockRestore();
      document.documentElement.style.removeProperty('--chart-cpu');
      document.documentElement.style.removeProperty('--chart-mem');
    }
  });

  it('UI v5 Wave 2A: OnboardingChecklistCard renders untruncated 4-col launchpad cells with arrow cues and preserves dismiss/reopen', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-adm', { ...makeUser('admin'), totp_enabled: true });
    const obRouter = createAppRouter(createMemoryHistory());
    await obRouter.push('/');
    await obRouter.isReady();
    const obCard = mount(OnboardingChecklistCard, {
      props: { totalNodes: 1, hasAlertRuleOrChannel: false, hasBackupPolicy: false, ready: true },
      global: { plugins: [obRouter, ui] },
    });
    const stepTitles = obCard.findAll('.step-title');
    expect(stepTitles).toHaveLength(4);
    for (const st of stepTitles) {
      expect(st.classes()).not.toContain('truncate');
    }
    expect(obCard.findAll('.step-arrow')).toHaveLength(4);
    expect(obCard.findAll('.step-desc')).toHaveLength(4);
    await obCard.find('[data-testid="onboarding-dismiss-btn"]').trigger('click');
    await nextTick();
    expect(obCard.find('[data-testid="onboarding-reopen-btn"]').exists()).toBe(true);
    obCard.unmount();
  });

  it('UI v5 Wave 2A: OverviewView and HostsView refine sync badge, deduplicate copy buttons, clean tunnel caption, and split CPU/MEM rows', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-adm', { ...makeUser('admin'), totp_enabled: true });
    let failOverview = false;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/api/v1/metrics/overview')) {
        if (failOverview) return jsonRes({ error: { code: 'UPSTREAM_ERR', message: 'metrics unavailable' } }, 503);
        return jsonRes({
          data: {
            total_nodes: 2,
            online_nodes: 1,
            degraded_nodes: 0,
            offline_nodes: 1,
            avg_cpu_pct: 42.5,
            total_mem_used_bytes: 4 * 1024 ** 3,
            total_mem_total_bytes: 16 * 1024 ** 3,
            checked_at: '2026-12-09T02:00:00Z',
            nodes: [
              makeOverviewNode(NODE_OFF, 'edge-off', false, 'bare_metal'),
              makeOverviewNode(NODE_ON, 'k8s-worker-01', true, 'kubernetes'),
            ],
          },
          meta: { request_id: 'r-ov' },
        });
      }
      if (url.includes('/api/v1/hosts')) {
        return jsonRes({
          data: [
            makeHost(NODE_OFF, 'edge-off', false, 'bare_metal'),
            makeHost(NODE_ON, 'k8s-worker-01', true, 'kubernetes'),
          ],
          meta: { request_id: 'r-h' },
        });
      }
      if (url.endsWith('/readyz')) {
        return jsonRes({ status: 'ready', checks: { postgres: 'ok', tunnel_hub: 'ok' }, stale: false });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const ovRouter = createAppRouter(createMemoryHistory());
    await ovRouter.push('/');
    await ovRouter.isReady();
    const ovWrap = mount(OverviewView, { global: { plugins: [ovRouter, ui] }, attachTo: document.body });
    await flushPromises();
    expect(ovWrap.find('.sync-badge.is-live').exists()).toBe(true);
    expect(ovWrap.find('.sync-badge.is-live .dot-success').exists()).toBe(true);
    expect(ovWrap.find('.sync-badge').text()).toContain('Last sync');

    // Adversarial overview sync failure flips badge to is-error without nesting .badge-rose
    failOverview = true;
    await ovWrap.find('[data-testid="overview-refresh-btn"]').trigger('click');
    await flushPromises();
    expect(ovWrap.find('.sync-badge.is-error').exists()).toBe(true);
    expect(ovWrap.find('.sync-badge.is-error .badge-rose').exists()).toBe(false);
    expect(ovWrap.find('.sync-badge.is-error .dot-danger').exists()).toBe(true);
    ovWrap.unmount();
    failOverview = false;

    const hostsRouter = createAppRouter(createMemoryHistory());
    await hostsRouter.push('/hosts?tab=hosts');
    await hostsRouter.isReady();
    const hostsWrap = mount(HostsView, { global: { plugins: [hostsRouter, ui] }, attachTo: document.body });
    await flushPromises();
    expect(hostsWrap.findAll('button[aria-label="Copy hostname"]')).toHaveLength(0);
    expect(hostsWrap.findAll('button[aria-label="Copy node ID"]').length).toBeGreaterThanOrEqual(2);
    expect(hostsWrap.text()).not.toContain('127.0.0.1:9100');
    expect(hostsWrap.text()).toContain('0 inbound · :9100 local');
    const hostRows = hostsWrap.findAll('table.operational-table tbody tr');
    expect(hostRows[0].findAll('.host-metric-row')).toHaveLength(2);
    expect(hostRows[0].text()).toContain('--');
    expect(hostRows[1].findAll('.host-metric-row')).toHaveLength(2);
    expect(hostRows[1].findAll('.host-metric-tag').map((el) => el.text())).toEqual(['CPU', 'MEM']);
    expect(hostRows[1].text()).toContain('42.5%');
    expect(hostRows[1].text()).toContain('4.0 / 16.0 GiB');
    hostsWrap.unmount();
  });

  it('UI v5 Wave 2A: K8sNodeRescueDrawer uses min(680px, 100vw), 2x2 hairline Diagnostics Matrix, and compact command rows', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/k8s-rescue/inspect')) {
        const snap: K8sNodeHealthSnapshot = {
          checked_at: '2026-12-09T02:00:00Z',
          services: [],
          ports: [],
          swap_active: false,
          swap_entries: [],
          disk_checks: [],
          static_pods: [],
          crictl_available: true,
          crictl_error: null,
          pki_certs: [],
          pki_dir_present: true,
          journal_tails: [],
          findings: [],
        };
        return jsonRes({ data: snap, meta: { request_id: 'r-kr' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const rescueWrap = mount(K8sNodeRescueDrawer, {
      props: {
        open: true,
        host: makeHost(NODE_ON, 'k8s-worker-01', true) as never,
        isAdmin: true,
        isOperatorOrHigher: true,
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    const drawerPanel = document.body.querySelector<HTMLElement>('.drawer-panel');
    expect(drawerPanel?.style.width).toBe('min(680px, 100vw)');
    const matrix = drawerPanel?.querySelector('.health-matrix');
    expect(matrix).not.toBeNull();
    const healthCells = Array.from(matrix?.querySelectorAll('.health-cell') ?? []);
    expect(healthCells).toHaveLength(4);
    for (const cell of healthCells) {
      expect(cell.classList.contains('card')).toBe(false);
    }
    const remRows = Array.from(drawerPanel?.querySelectorAll('.remediation-grid .rem-row') ?? []);
    expect(remRows.length).toBeGreaterThanOrEqual(8);
    expect(drawerPanel?.querySelectorAll('.remediation-grid .rem-card')).toHaveLength(0);
    expect(drawerPanel?.querySelector('[data-testid="rescue-stop-unit-select"]')).not.toBeNull();
    expect(drawerPanel?.querySelector('[data-testid="rescue-card-systemd-stop"]')).not.toBeNull();
    expect(drawerPanel?.querySelector('[data-testid="rescue-prune-images-toggle"]')).not.toBeNull();
    rescueWrap.unmount();
  });
});
