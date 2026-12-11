import { defineComponent, nextTick } from 'vue';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import ui from '@nuxt/ui/vue-plugin';
import { createAppRouter } from '@/router';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import { useTerminalStore } from '@/stores/terminalStore';
import {
  getFleetMetrics,
  type NodeMetricPoint,
  type NodeMetricsSummary,
} from '@/api/telemetry';
import { formatShortTraceId, listOtelTraces, type TraceSummaryDto } from '@/api/traces';
import {
  classifyWorkloadHealth,
  WORKLOAD_HEALTH,
  type WorkloadSummary,
} from '@/api/workloads';
import {
  LOG_RECONNECT_BACKOFF_MS,
  LOG_RECONNECT_MAX_ATTEMPTS,
  useLogStream,
} from '@/composables/useLogStream';
import { formatRelativeTime } from '@/utils/format';
import CompactSummaryStrip from '@/components/common/CompactSummaryStrip.vue';
import UnderlineTabs from '@/components/common/UnderlineTabs.vue';
import GlobalContextSelector from '@/components/layout/GlobalContextSelector.vue';
import NotificationCenterPopover from '@/components/layout/NotificationCenterPopover.vue';
import TopHud from '@/components/layout/TopHud.vue';
import LogStreamToolbar from '@/components/logs/LogStreamToolbar.vue';
import TraceWaterfallTab from '@/components/logs/TraceWaterfallTab.vue';
import VirtualWindow from '@/components/logs/VirtualWindow.vue';
import FleetHostMapCard from '@/components/overview/FleetHostMapCard.vue';
import ImagesRegistriesTab from '@/components/workloads/ImagesRegistriesTab.vue';
import VolumesNetworksTab from '@/components/workloads/VolumesNetworksTab.vue';
import WorkloadInspectorDrawer, {
  DRAWER_TAB,
} from '@/components/workloads/WorkloadInspectorDrawer.vue';
import HostsView from '@/views/HostsView.vue';
import LogsView from '@/views/LogsView.vue';
import OverviewView from '@/views/OverviewView.vue';
import WorkloadsView from '@/views/WorkloadsView.vue';

const WS_ID = 'aaaaaaaa-1111-4222-8333-444444444444';
const WS_ID_B = 'bbbbbbbb-1111-4222-8333-444444444444';
const NODE_1 = '11111111-1111-4222-8333-444444444401';
const NODE_2 = '11111111-1111-4222-8333-444444444402';
const CLUSTER_1 = '22222222-1111-4222-8333-444444444401';

const jsonRes = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });

function seedAdminSession(workspaceId = WS_ID): void {
  useAuthStore().setSession('jwt-stage6-t2', {
    id: 'u-adm',
    email: 'admin@local',
    display_name: 'Admin',
    role: 'admin',
    workspace_id: workspaceId,
    totp_enabled: true,
    workspaces: [
      { id: WS_ID, name: 'Primary Ops', role: 'admin' },
      { id: WS_ID_B, name: 'Secondary Ops', role: 'admin' },
    ],
  });
}

function makeHost(id: string, hostname: string, overrides: Record<string, unknown> = {}) {
  return {
    id,
    workspace_id: WS_ID,
    cluster_id: null,
    hostname,
    runtime_kind: 'docker',
    status: 'online',
    agent_version: '0.9.0',
    os_arch: 'linux/amd64',
    agent_shell_enabled: true,
    host_shell_approved: true,
    host_shell_enabled: true,
    last_heartbeat_at: '2026-12-10T10:00:00Z',
    checked_at: '2026-12-10T10:00:00Z',
    metadata: {},
    tunnel_connected: true,
    tunnel_rtt_ms: 8,
    dropped_logs_total: 0,
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-10T10:00:00Z',
    ...overrides,
  };
}

function makeOverviewNode(
  nodeId: string,
  hostname: string,
  overrides: Partial<NodeMetricsSummary> = {},
): NodeMetricsSummary {
  return {
    node_id: nodeId,
    hostname,
    runtime_kind: 'kubernetes',
    status: 'online',
    cpu_pct: 24.5,
    mem_used_bytes: 4 * 1024 ** 3,
    mem_total_bytes: 16 * 1024 ** 3,
    disk_used_bytes: 30 * 1024 ** 3,
    disk_total_bytes: 100 * 1024 ** 3,
    net_rx_bytes_sec: 48_000,
    net_tx_bytes_sec: 49_700,
    load_1m: 0.45,
    tunnel_rtt_ms: 9,
    checked_at: '2026-12-10T10:00:00Z',
    ...overrides,
  };
}

function makeMetricPoint(minuteOffset: number, cpu: number, memGiB = 4): NodeMetricPoint {
  return {
    ts: new Date(Date.UTC(2026, 11, 10, 10, minuteOffset, 0)).toISOString(),
    cpu_pct: cpu,
    cpu_max_pct: null,
    mem_used_bytes: memGiB * 1024 ** 3,
    mem_max_bytes: null,
    mem_total_bytes: 16 * 1024 ** 3,
    disk_used_bytes: 30 * 1024 ** 3,
    disk_total_bytes: 100 * 1024 ** 3,
    net_rx_bytes_sec: 50_000,
    net_tx_bytes_sec: 50_000,
    load_1m: 0.5,
    sample_count: 1,
  };
}

function makeDockerWorkload(
  rawId: string,
  name: string,
  status: string,
  runtime: 'docker' | 'swarm' = 'docker',
): WorkloadSummary {
  const prefix = runtime === 'swarm' ? 'service' : 'container';
  return {
    id: `${prefix}:${NODE_1}:${rawId}`,
    runtime,
    kind: runtime === 'swarm' ? 'service' : 'container',
    name,
    namespace: null,
    node_id: NODE_1,
    node_name: 'docker-edge-01',
    image: 'nginx:1.27-alpine',
    status,
    replicas_desired: runtime === 'swarm' ? 2 : null,
    replicas_ready: runtime === 'swarm' ? 1 : null,
    created_at: '2026-12-10T09:00:00Z',
  };
}

class ControlledWebSocket {
  static instances: ControlledWebSocket[] = [];
  readonly url: string;
  readonly protocols?: string | string[];
  readyState = 0;
  closedCount = 0;
  onopen: ((ev: Event) => void) | null = null;
  onmessage: ((ev: MessageEvent) => void) | null = null;
  onerror: ((ev: Event) => void) | null = null;
  onclose: ((ev: CloseEvent) => void) | null = null;

  constructor(url: string, protocols?: string | string[]) {
    this.url = url;
    this.protocols = protocols;
    ControlledWebSocket.instances.push(this);
  }

  emitOpen(): void {
    this.readyState = 1;
    this.onopen?.(new Event('open'));
  }

  emitClose(code = 1006): void {
    this.readyState = 3;
    this.onclose?.({ code } as CloseEvent);
  }

  close(): void {
    this.closedCount += 1;
    this.readyState = 3;
    this.onclose?.({ code: 1000 } as CloseEvent);
  }
}

describe('Stage 6 Track 2 — Wave 2C Core Shell, Logs, Overview, Workloads & HostsView', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    localStorage.clear();
    sessionStorage.clear();
    document.body.innerHTML = '';
    ControlledWebSocket.instances = [];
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
    vi.useRealTimers();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    document.body.innerHTML = '';
  });

  it('Class 1 & 2 (UI-P2 formatRelativeTime): clamps <=60s future clock skew to "just now" while preserving genuine future expiries', () => {
    vi.useFakeTimers();
    const baseMs = Date.UTC(2026, 11, 10, 12, 0, 0);
    vi.setSystemTime(baseMs);

    expect(formatRelativeTime(new Date(baseMs + 3_000).toISOString())).toBe('just now');
    expect(formatRelativeTime(new Date(baseMs + 60_000).toISOString())).toBe('just now');
    expect(formatRelativeTime(new Date(baseMs + 125_000).toISOString())).toBe('in 2m');
    expect(formatRelativeTime(new Date(baseMs + 7_200_000).toISOString())).toBe('in 2h');
    expect(formatRelativeTime(new Date(baseMs - 45_000).toISOString())).toBe('45s ago');
  });

  it('Class 1, 2 & 3 (UI-P0-3/4 LogsView, VirtualWindow, LogStreamToolbar, useLogStream): renders PageHeader, unwrapped horizontal class, collapsible filters, and bounded jittered WS reconnect with clean teardown', async () => {
    seedAdminSession();
    vi.useFakeTimers();
    vi.stubGlobal('WebSocket', ControlledWebSocket as unknown as typeof WebSocket);
    vi.spyOn(Math, 'random').mockReturnValue(0.5); // zero jitter offset for deterministic delay verification

    let ticketCount = 0;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/api/v1/auth/ws-ticket')) {
        ticketCount += 1;
        return jsonRes({ data: { ticket: `tk-${ticketCount}` }, meta: { request_id: 'r-tk' } });
      }
      if (url.includes('/api/v1/hosts')) {
        return jsonRes({ data: [makeHost(NODE_1, 'log-node-01')], meta: { request_id: 'r-h' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    // 1. VirtualWindow toggles .is-unwrapped cleanly
    const vwWrap = mount(VirtualWindow, {
      props: {
        items: [
          {
            id: 1,
            ts: '2026-12-10T10:00:00Z',
            node: 'log-node-01',
            source: '/var/log/syslog',
            level: 'INFO',
            line: 'very long log line '.repeat(20),
          },
        ],
        wrapLines: false,
      },
    });
    expect(vwWrap.find('.virtual-window').classes()).toContain('is-unwrapped');
    await vwWrap.setProps({ wrapLines: true });
    expect(vwWrap.find('.virtual-window').classes()).not.toContain('is-unwrapped');
    vwWrap.unmount();

    // 2. LogStreamToolbar renders Filters (N) toggle & expands secondary panel
    const tbWrap = mount(LogStreamToolbar, {
      props: {
        mode: 'live',
        nodeId: NODE_1,
        source: '/var/log/syslog',
        level: 'ERROR',
        search: '',
        wrapLines: false,
        showHistogram: false,
        paused: false,
        offlineNodeSelected: false,
        hosts: [makeHost(NODE_1, 'log-node-01') as never],
        sources: [],
      },
      global: { plugins: [ui] },
    });
    const filterToggle = tbWrap.find('[data-testid="logs-filters-toggle-btn"]');
    expect(filterToggle.exists()).toBe(true);
    expect(filterToggle.text()).toContain('Filters (3)');
    expect(filterToggle.attributes('aria-expanded')).toBe('false');
    expect(tbWrap.find('.log-secondary-filters').classes()).not.toContain('is-expanded');

    await filterToggle.trigger('click');
    expect(filterToggle.attributes('aria-expanded')).toBe('true');
    expect(tbWrap.find('.log-secondary-filters').classes()).toContain('is-expanded');
    tbWrap.unmount();

    // 3. LogsView uses standard PageHeader (h1.view-title)
    const router = createAppRouter(createMemoryHistory());
    await router.push('/logs');
    await router.isReady();
    const logsWrap = mount(LogsView, { global: { plugins: [router, ui] } });
    await flushPromises();
    expect(logsWrap.find('header.view-header h1.view-title').text()).toBe('Observability & Logs');
    logsWrap.unmount();

    // 4. useLogStream exponential backoff reconnect (max 8 attempts) + clean stop/unmount cancel
    ControlledWebSocket.instances = [];
    expect(LOG_RECONNECT_BACKOFF_MS).toEqual([1000, 2000, 4000, 8000, 15000, 30000]);
    expect(LOG_RECONNECT_MAX_ATTEMPTS).toBe(8);

    let streamApi!: ReturnType<typeof useLogStream>;
    const HostHarness = defineComponent({
      setup() {
        streamApi = useLogStream();
        return () => null;
      },
    });
    const harness = mount(HostHarness);

    await streamApi.startLiveTail({ nodeIds: [NODE_1] });
    expect(ControlledWebSocket.instances).toHaveLength(1);
    ControlledWebSocket.instances[0].emitOpen();
    expect(streamApi.connectionState.value).toBe('live');

    // Unexpected drop -> schedules attempt 1 (1000ms) -> succeeds and resets counter
    ControlledWebSocket.instances[0].emitClose(1006);
    expect(streamApi.connectionState.value).toBe('reconnecting');
    await vi.advanceTimersByTimeAsync(1000);
    await flushPromises();
    expect(ControlledWebSocket.instances).toHaveLength(2);
    ControlledWebSocket.instances[1].emitOpen();
    expect(streamApi.connectionState.value).toBe('live');

    // Exhaust all 8 attempts -> enters terminal error state
    for (let attempt = 0; attempt < LOG_RECONNECT_MAX_ATTEMPTS; attempt += 1) {
      const latest = ControlledWebSocket.instances[ControlledWebSocket.instances.length - 1];
      latest.emitClose(1006);
      expect(streamApi.connectionState.value).toBe('reconnecting');
      const expectedDelay =
        LOG_RECONNECT_BACKOFF_MS[Math.min(attempt, LOG_RECONNECT_BACKOFF_MS.length - 1)];
      await vi.advanceTimersByTimeAsync(expectedDelay);
      await flushPromises();
    }
    const finalWs = ControlledWebSocket.instances[ControlledWebSocket.instances.length - 1];
    finalWs.emitClose(1006);
    expect(streamApi.connectionState.value).toBe('error');
    expect(streamApi.errorMessage.value).toContain('reconnect');

    // Multi-node partial failure: NODE_1 opens while NODE_2 keeps closing -> reconnectAttempt MUST NOT reset (no infinite 1s storm)
    ControlledWebSocket.instances = [];
    await streamApi.startLiveTail({ nodeIds: [NODE_1, NODE_2] });
    expect(ControlledWebSocket.instances).toHaveLength(2);
    ControlledWebSocket.instances[0].emitOpen();
    ControlledWebSocket.instances[1].emitClose(1006);
    expect(streamApi.connectionState.value).toBe('reconnecting');
    expect(streamApi.reconnectAttempt.value).toBe(1);

    for (let attempt = 1; attempt < LOG_RECONNECT_MAX_ATTEMPTS; attempt += 1) {
      const prevDelay =
        LOG_RECONNECT_BACKOFF_MS[Math.min(attempt - 1, LOG_RECONNECT_BACKOFF_MS.length - 1)];
      await vi.advanceTimersByTimeAsync(prevDelay);
      await flushPromises();
      const batch = ControlledWebSocket.instances.slice(-2);
      batch[0].emitOpen(); // Node 1 connects, Node 2 fails -> counter MUST NOT reset!
      expect(streamApi.reconnectAttempt.value).toBe(attempt);
      batch[1].emitClose(1006);
      expect(streamApi.reconnectAttempt.value).toBe(attempt + 1);
    }
    const lastDelay =
      LOG_RECONNECT_BACKOFF_MS[
        Math.min(LOG_RECONNECT_MAX_ATTEMPTS - 1, LOG_RECONNECT_BACKOFF_MS.length - 1)
      ];
    await vi.advanceTimersByTimeAsync(lastDelay);
    await flushPromises();
    const finalBatch = ControlledWebSocket.instances.slice(-2);
    finalBatch[0].emitOpen();
    finalBatch[1].emitClose(1006);
    expect(streamApi.connectionState.value).toBe('error');

    // Workspace switch while reconnecting immediately cancels timer & closes sockets (zero cross-workspace reconnect)
    await streamApi.startLiveTail({ nodeIds: [NODE_1] });
    const countBeforeWsSwitch = ControlledWebSocket.instances.length;
    ControlledWebSocket.instances[countBeforeWsSwitch - 1].emitClose(1006);
    expect(streamApi.connectionState.value).toBe('reconnecting');
    useAuthStore().setWorkspaceId(WS_ID_B);
    await nextTick();
    await vi.advanceTimersByTimeAsync(35_000);
    await flushPromises();
    expect(ControlledWebSocket.instances).toHaveLength(countBeforeWsSwitch);
    expect(streamApi.connectionState.value).toBe('closed');
    useAuthStore().setWorkspaceId(WS_ID);

    // Start again, drop, then unmount before backoff timer fires -> zero new sockets created!
    await streamApi.startLiveTail({ nodeIds: [NODE_1] });
    const countBeforeDrop = ControlledWebSocket.instances.length;
    ControlledWebSocket.instances[countBeforeDrop - 1].emitClose(1006);
    expect(streamApi.connectionState.value).toBe('reconnecting');
    harness.unmount();
    await vi.advanceTimersByTimeAsync(35_000);
    await flushPromises();
    expect(ControlledWebSocket.instances).toHaveLength(countBeforeDrop);
  });

  it('Class 1 & 3 (UI-P1-6 & UI-P1-10): CompactSummaryStrip reserves uniform footer slot, UnderlineTabs renders overflow scroll buttons & disconnects ResizeObserver on unmount', async () => {
    const strip = mount(CompactSummaryStrip, {
      props: {
        items: [
          { key: 'a', label: 'Nodes Online', value: '2 / 2', tone: 'success', subtitle: 'All healthy' },
          { key: 'b', label: 'Avg RTT', value: '12 ms', tone: 'neutral' },
        ],
      },
    });
    const cards = strip.findAll('.summary-item');
    expect(cards).toHaveLength(2);
    expect(cards[0].find('.summary-foot').exists()).toBe(true);
    expect(cards[1].find('.summary-foot').exists()).toBe(true);
    expect(cards[1].find('.summary-subtitle').exists()).toBe(false);
    strip.unmount();

    // UnderlineTabs overflow detection & ResizeObserver cleanup
    let disconnectCount = 0;
    const observerBox: { cb: ResizeObserverCallback | null } = { cb: null };
    vi.stubGlobal(
      'ResizeObserver',
      class MockRO {
        constructor(cb: ResizeObserverCallback) {
          observerBox.cb = cb;
        }
        observe() {}
        unobserve() {}
        disconnect() {
          disconnectCount += 1;
        }
      },
    );

    const router = createAppRouter(createMemoryHistory());
    await router.push('/hosts?tab=hosts');
    await router.isReady();
    const tabsWrap = mount(UnderlineTabs, {
      props: {
        tabs: [
          { id: 'hosts', label: 'Linux & Agent Nodes' },
          { id: 'clusters', label: 'Kubernetes & Swarm Clusters' },
          { id: 'drift', label: 'Baseline Drift' },
          { id: 'pg-ha', label: 'PG HA' },
          { id: 'doctor', label: 'Cluster Doctor' },
          { id: 'files', label: 'Files' },
          { id: 'sysops', label: 'System Ops' },
        ],
        modelValue: 'hosts',
      },
      global: { plugins: [router] },
    });

    const listEl = tabsWrap.find('[role="tablist"]').element as HTMLElement;
    const scrollBySpy = vi.fn();
    Object.defineProperty(listEl, 'scrollWidth', { value: 900, configurable: true });
    Object.defineProperty(listEl, 'clientWidth', { value: 360, configurable: true });
    Object.defineProperty(listEl, 'scrollLeft', { value: 0, writable: true, configurable: true });
    listEl.scrollBy = scrollBySpy;

    observerBox.cb?.([], {} as ResizeObserver);
    await nextTick();
    expect(tabsWrap.find('[data-testid="underline-tabs-scroll-right"]').exists()).toBe(true);
    expect(tabsWrap.find('[data-testid="underline-tabs-scroll-left"]').exists()).toBe(false);

    await tabsWrap.find('[data-testid="underline-tabs-scroll-right"]').trigger('click');
    expect(scrollBySpy).toHaveBeenCalledTimes(1);

    listEl.scrollLeft = 200;
    await tabsWrap.find('[role="tablist"]').trigger('scroll');
    expect(tabsWrap.find('[data-testid="underline-tabs-scroll-left"]').exists()).toBe(true);

    // Label/count update with same tabs.length still recomputes overflow state
    Object.defineProperty(listEl, 'scrollWidth', { value: 360, configurable: true });
    listEl.scrollLeft = 0;
    await tabsWrap.setProps({
      tabs: [
        { id: 'hosts', label: 'Hosts', count: 12 },
        { id: 'clusters', label: 'Clusters', count: 0 },
        { id: 'drift', label: 'Drift' },
        { id: 'pg-ha', label: 'PG HA' },
        { id: 'doctor', label: 'Doctor' },
        { id: 'files', label: 'Files' },
        { id: 'sysops', label: 'SysOps' },
      ],
    });
    await flushPromises();
    await nextTick();
    expect(tabsWrap.find('[data-testid="underline-tabs-scroll-right"]').exists()).toBe(false);
    expect(tabsWrap.find('[data-testid="underline-tabs-scroll-left"]').exists()).toBe(false);

    tabsWrap.unmount();
    expect(disconnectCount).toBe(1);
  });

  it('Class 1 & 2 (UI-P1-7 OverviewView, telemetry.getFleetMetrics, FleetHostMapCard): fetches /api/v1/metrics/fleet by default, falls back cleanly on 404, unifies table meters, and removes duplicate tile CPU label', async () => {
    seedAdminSession();
    const seenUrls: string[] = [];
    let fleet404 = false;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      seenUrls.push(url);
      if (url.includes('/api/v1/metrics/fleet')) {
        if (fleet404) {
          return jsonRes(
            { error: { code: 'NOT_FOUND', message: 'not found', request_id: 'r-404' } },
            404,
          );
        }
        return jsonRes({
          data: {
            range: '15m',
            source_table: 'node_metrics_raw',
            tier: 'raw',
            node_count: 2,
            points: [makeMetricPoint(0, 22, 6), makeMetricPoint(1, 36, 8)],
          },
          meta: { request_id: 'r-fl' },
        });
      }
      if (url.includes(`/api/v1/metrics/nodes/${NODE_1}`)) {
        return jsonRes({
          data: {
            node_id: NODE_1,
            range: '15m',
            source_table: 'node_metrics_raw',
            tier: 'raw',
            points: [makeMetricPoint(0, 20, 4), makeMetricPoint(1, 40, 6)],
          },
          meta: { request_id: 'r-n1' },
        });
      }
      if (url.includes(`/api/v1/metrics/nodes/${NODE_2}`)) {
        return jsonRes({
          data: {
            node_id: NODE_2,
            range: '15m',
            source_table: 'node_metrics_raw',
            tier: 'raw',
            points: [makeMetricPoint(0, 40, 8), makeMetricPoint(1, 60, 10)],
          },
          meta: { request_id: 'r-n2' },
        });
      }
      if (url.includes('/api/v1/metrics/overview')) {
        return jsonRes({
          data: {
            total_nodes: 2,
            online_nodes: 2,
            degraded_nodes: 0,
            offline_nodes: 0,
            avg_cpu_pct: 30,
            total_mem_used_bytes: 8 * 1024 ** 3,
            total_mem_total_bytes: 32 * 1024 ** 3,
            checked_at: '2026-12-10T10:00:00Z',
            nodes: [
              makeOverviewNode(NODE_1, 'k8smasterdeb'),
              makeOverviewNode(NODE_2, 'k8sworker02'),
            ],
          },
          meta: { request_id: 'r-ov' },
        });
      }
      if (url.includes('/readyz')) {
        return jsonRes({ status: 'ready', checks: { postgres: 'ok', tunnel_hub: 'ok' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    // Direct API contract: 404 fallback aggregates across multiple online nodes
    fleet404 = true;
    const aggregated = await getFleetMetrics('15m', undefined, [NODE_1, NODE_2]);
    expect(aggregated.data.points).toHaveLength(2);
    expect(aggregated.data.points[0].cpu_pct).toBe(30); // avg(20, 40)
    expect(aggregated.data.points[1].cpu_pct).toBe(50); // avg(40, 60)
    expect(aggregated.data.points[0].mem_used_bytes).toBe(12 * 1024 ** 3); // sum(4, 8) GiB

    // OverviewView default fleet mode + node selector switch + unified .table-meter-cell
    fleet404 = false;
    seenUrls.length = 0;
    const router = createAppRouter(createMemoryHistory());
    await router.push('/');
    await router.isReady();

    const ovWrap = mount(OverviewView, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();

    expect(seenUrls.some((u) => u.includes('/api/v1/metrics/fleet?range=15m'))).toBe(true);
    const nodeSel = ovWrap.find<HTMLSelectElement>('[data-testid="overview-saturation-node-select"]');
    expect(nodeSel.exists()).toBe(true);
    expect(nodeSel.element.value).toBe('all');

    // Switch to specific node -> queries /api/v1/metrics/nodes/{NODE_1}
    await nodeSel.setValue(NODE_1);
    await flushPromises();
    expect(seenUrls.some((u) => u.includes(`/api/v1/metrics/nodes/${NODE_1}?range=15m`))).toBe(true);

    // Table uses uniform .table-meter-cell for CPU, Memory, AND Disk (zero .table-meter-stack)
    expect(ovWrap.findAll('.table-meter-stack')).toHaveLength(0);
    expect(ovWrap.findAll('table.operational-table tbody tr')[0].findAll('.table-meter-cell')).toHaveLength(3);

    // FleetHostMapCard does NOT render duplicate stacked CPU label above CPU bar
    const mapCard = ovWrap.findComponent(FleetHostMapCard);
    const firstTile = mapCard.findAll('[data-testid="host-map-tile"]')[0];
    expect(firstTile.find('.tile-metric-tag').exists()).toBe(false);
    expect(firstTile.findAll('.tile-bar-lbl').map((el) => el.text())).toEqual(['CPU', 'MEM', 'DISK']);
    expect(firstTile.find('.tile-runtime').text()).toBe('K8s');

    ovWrap.unmount();
  });

  it('Class 1 & 2 (UI-P1-5/12 WorkloadsView, WorkloadInspectorDrawer, Images/Volumes truncation): auto-defaults to containers, classifies stopped neutrally, compacts Docker actions, opens K8s Pod SSE logs directly, and shows truncation notice', async () => {
    seedAdminSession();

    // Pure classification unit checks
    expect(WORKLOAD_HEALTH).toEqual({
      RUNNING: 'running',
      STOPPED: 'stopped',
      DEGRADED: 'degraded',
    });
    expect(classifyWorkloadHealth('running')).toBe(WORKLOAD_HEALTH.RUNNING);
    expect(classifyWorkloadHealth('exited')).toBe(WORKLOAD_HEALTH.STOPPED);
    expect(classifyWorkloadHealth('Exited (0) 3 hours ago')).toBe(WORKLOAD_HEALTH.STOPPED);
    expect(classifyWorkloadHealth('created')).toBe(WORKLOAD_HEALTH.STOPPED);
    expect(classifyWorkloadHealth('paused')).toBe(WORKLOAD_HEALTH.STOPPED);
    expect(classifyWorkloadHealth('updating')).toBe(WORKLOAD_HEALTH.STOPPED);
    expect(classifyWorkloadHealth('pending')).toBe(WORKLOAD_HEALTH.STOPPED);
    expect(classifyWorkloadHealth('CrashLoopBackOff')).toBe(WORKLOAD_HEALTH.DEGRADED);
    expect(classifyWorkloadHealth('failed')).toBe(WORKLOAD_HEALTH.DEGRADED);

    const longSha = 'a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456';
    const runningCtr = makeDockerWorkload(longSha, 'edge-running', 'running');
    const stoppedCtr = makeDockerWorkload('stopped-02', 'edge-stopped', 'exited');
    const swarmPending = makeDockerWorkload('swarm-03', 'worker-svc', 'updating', 'swarm');

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.startsWith('/api/v1/workloads?') || url === '/api/v1/workloads') {
        return jsonRes({
          data: { k8s_configured: false, items: [runningCtr, stoppedCtr, swarmPending] },
          meta: { request_id: 'r-wl' },
        });
      }
      if (url.includes('/api/v1/hosts')) {
        return jsonRes({ data: [makeHost(NODE_1, 'docker-edge-01')], meta: { request_id: 'r-h' } });
      }
      if (url.includes('/api/v1/clusters')) {
        return jsonRes({ data: [], meta: { request_id: 'r-c' } });
      }
      if (url.includes('/api/v1/workloads/docker/')) {
        return jsonRes({
          data: {
            id: runningCtr.id,
            runtime: 'docker',
            kind: 'container',
            name: runningCtr.name,
            namespace: null,
            status: 'running',
            env: [],
            events: [],
            masked_manifest: {},
          },
          meta: { request_id: 'r-ins' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const router = createAppRouter(createMemoryHistory());
    await router.push('/workloads'); // NO ?tab= query!
    await router.isReady();

    const wlWrap = mount(WorkloadsView, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // Auto-defaults to Docker & Swarm (containers) when 0 K8s clusters and Docker workloads exist
    expect(wlWrap.find('[data-testid="wl-tab-containers"]').attributes('aria-selected')).toBe('true');

    // Stopped/exited/updating containers MUST NOT inflate red Degraded / Failed KPI
    const summaryTiles = wlWrap.findAll('.summary-item');
    const degradedTile = summaryTiles.find((t) => t.text().includes('Degraded'));
    expect(degradedTile?.find('.summary-value').text().trim()).toBe('0');
    expect(degradedTile?.attributes('data-tone')).toBe('neutral');

    // Compact Docker Actions: running row shows Stop (not Start), stopped row shows Start (not Stop); NO inline Recreate/Remove
    expect(wlWrap.find(`[data-testid="docker-stop-btn-${longSha}"]`).exists()).toBe(true);
    expect(wlWrap.find(`[data-testid="docker-start-btn-${longSha}"]`).exists()).toBe(false);
    expect(wlWrap.find(`[data-testid="docker-start-btn-stopped-02"]`).exists()).toBe(true);
    expect(wlWrap.find(`[data-testid="docker-stop-btn-stopped-02"]`).exists()).toBe(false);
    expect(wlWrap.find(`[data-testid="docker-recreate-btn-${longSha}"]`).exists()).toBe(false);
    expect(wlWrap.find(`[data-testid="docker-remove-btn-${longSha}"]`).exists()).toBe(false);
    wlWrap.unmount();

    // WorkloadInspectorDrawer: truncates 111-char composite Docker ID & fixes Events copy
    const dockerDrawer = mount(WorkloadInspectorDrawer, {
      props: { open: true, workload: runningCtr },
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();
    const drawerText = document.body.querySelector('.drawer-panel')?.textContent ?? '';
    expect(drawerText).toContain('a1b2c3d4e5f6');
    expect(drawerText).not.toContain(`container:${NODE_1}:${longSha}`);

    const eventsTab = Array.from(document.body.querySelectorAll<HTMLButtonElement>('.drawer-panel [role="tab"]'))
      .find((b) => b.textContent?.trim() === 'Events');
    eventsTab?.click();
    await nextTick();
    expect(document.body.querySelector('.drawer-panel')?.textContent).toContain(
      'Container events are not available for Docker runtimes',
    );
    dockerDrawer.unmount();

    // WorkloadInspectorDrawer: initialTab='pod_logs' opens directly on Pod SSE Logs & streams SSE
    const sseCalls: string[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/logs?')) {
        sseCalls.push(url);
        const stream = new ReadableStream({
          start(ctrl) {
            ctrl.enqueue(new TextEncoder().encode('data: pod-sse-live-line\n\n'));
            ctrl.close();
          },
        });
        return new Response(stream, { status: 200, headers: { 'Content-Type': 'text/event-stream' } });
      }
      return jsonRes({
        data: {
          id: 'pod:default:api-0',
          runtime: 'k8s',
          kind: 'pod',
          name: 'api-0',
          namespace: 'default',
          status: 'Running',
          env: [],
          events: [],
          masked_manifest: {},
        },
        meta: { request_id: 'r-pod' },
      });
    });

    const podDrawer = mount(WorkloadInspectorDrawer, {
      props: {
        open: true,
        workload: {
          id: 'pod:default:api-0',
          runtime: 'k8s',
          kind: 'pod',
          name: 'api-0',
          namespace: 'default',
          cluster_id: CLUSTER_1,
          node_id: null,
          node_name: 'k8s-01',
          image: 'api:1.0',
          status: 'Running',
          replicas_desired: null,
          replicas_ready: null,
          created_at: '2026-12-10T09:00:00Z',
        },
        clusterId: CLUSTER_1,
        initialTab: DRAWER_TAB.POD_LOGS,
      },
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();
    expect(sseCalls.some((u) => u.includes('/api/v1/workloads/k8s/pods/default/api-0/logs'))).toBe(true);
    expect(document.body.querySelector('.drawer-panel')?.textContent).toContain('pod-sse-live-line');
    podDrawer.unmount();

    // End-to-end WorkloadsView -> K8sResourceExplorerPanel Pod Logs button -> opens WorkloadInspectorDrawer on pod_logs (stays on /workloads)
    const e2eSseCalls: string[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/api/v1/workloads/k8s/pods/default/web-0/logs')) {
        e2eSseCalls.push(url);
        const stream = new ReadableStream({
          start(ctrl) {
            ctrl.enqueue(new TextEncoder().encode('data: explorer-pod-sse-line\n\n'));
            ctrl.close();
          },
        });
        return new Response(stream, { status: 200, headers: { 'Content-Type': 'text/event-stream' } });
      }
      if (url.includes('/api/v1/workloads/k8s/resources')) {
        return jsonRes({
          data: {
            cluster_id: CLUSTER_1,
            kind: 'pod',
            items: [
              {
                kind: 'pod',
                name: 'web-0',
                namespace: 'default',
                status: 'Running',
                summary: '1/1 Ready',
                containers: ['web'],
                node_name: 'k8s-01',
                created_at: '2026-12-10T09:00:00Z',
              },
            ],
          },
          meta: { request_id: 'r-exp' },
        });
      }
      if (url.includes('/api/v1/workloads/k8s/pods/default/web-0')) {
        return jsonRes({
          data: {
            id: 'pod:default:web-0',
            runtime: 'k8s',
            kind: 'pod',
            name: 'web-0',
            namespace: 'default',
            status: 'Running',
            env: [],
            events: [],
            masked_manifest: {},
          },
          meta: { request_id: 'r-pdet' },
        });
      }
      if (url.startsWith('/api/v1/workloads?') || url === '/api/v1/workloads') {
        return jsonRes({
          data: { k8s_configured: true, items: [] },
          meta: { request_id: 'r-wl-k8s' },
        });
      }
      if (url.includes('/api/v1/clusters')) {
        return jsonRes({
          data: [{ id: CLUSTER_1, name: 'prod-k8s', status: 'healthy', provider: 'self_hosted' }],
          meta: { request_id: 'r-cl' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    await router.push('/workloads?tab=explorer');
    await router.isReady();
    const explorerWrap = mount(WorkloadsView, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();
    const podLogsBtn = explorerWrap.find('[data-testid="k8s-pod-logs-btn-default-web-0"]');
    expect(podLogsBtn.exists()).toBe(true);
    await podLogsBtn.trigger('click');
    await flushPromises();
    expect(router.currentRoute.value.path).toBe('/workloads');
    expect(e2eSseCalls).toHaveLength(1);
    expect(e2eSseCalls[0]).toContain('/api/v1/workloads/k8s/pods/default/web-0/logs');
    expect(document.body.querySelector('.drawer-panel')?.textContent).toContain('explorer-pod-sse-line');
    explorerWrap.unmount();

    // ImagesRegistriesTab & VolumesNetworksTab truncation notice
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/api/v1/workloads/docker/images')) {
        return jsonRes({
          data: {
            node_id: NODE_1,
            truncated: true,
            total_count: 142,
            items: [{ id: 'sha256:abcdef123456', repo_tags: ['nginx:1.27'], size_bytes: 20_000_000, created_at: 1700000000 }],
          },
          meta: { request_id: 'r-img' },
        });
      }
      if (url.includes('/api/v1/workloads/docker/volumes')) {
        return jsonRes({
          data: {
            node_id: NODE_1,
            truncated: true,
            total_count: 85,
            items: [{ name: 'pg_data', driver: 'local', mountpoint: '/var/lib/docker/volumes/pg_data', labels: {}, scope: 'local' }],
          },
          meta: { request_id: 'r-vol' },
        });
      }
      if (url.includes('/api/v1/workloads/docker/networks')) {
        return jsonRes({
          data: {
            node_id: NODE_1,
            truncated: false,
            total_count: 1,
            items: [{ id: 'net-1', name: 'bridge', driver: 'bridge', scope: 'local', internal: false, attachable: false, containers_count: 2, labels: {} }],
          },
          meta: { request_id: 'r-net' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const imgWrap = mount(ImagesRegistriesTab, {
      props: {
        dockerNodes: [makeHost(NODE_1, 'docker-edge-01') as never],
        registries: [],
        registriesLoading: false,
        registriesError: null,
        isAdmin: true,
        isOperatorOrHigher: true,
        workspaceId: WS_ID,
      },
      global: { plugins: [router, ui] },
    });
    await imgWrap.find('[data-testid="img-toggle-images"]').trigger('click');
    await flushPromises();
    expect(imgWrap.find('[data-testid="images-truncated-notice"]').text()).toContain('Showing 1 of 142');
    imgWrap.unmount();

    const volWrap = mount(VolumesNetworksTab, {
      props: {
        dockerNodes: [makeHost(NODE_1, 'docker-edge-01') as never],
        isAdmin: true,
        isOperatorOrHigher: true,
        workspaceId: WS_ID,
      },
      global: { plugins: [router, ui] },
    });
    await flushPromises();
    expect(volWrap.find('[data-testid="volumes-truncated-notice"]').text()).toContain('Showing 1 of 85');
    await volWrap.find('[data-testid="res-toggle-networks"]').trigger('click');
    await nextTick();
    expect(volWrap.find('[data-testid="networks-truncated-notice"]').exists()).toBe(false);
    volWrap.unmount();
  });

  it('Class 1, 2 & 3 (UI-P1-11 HostsView): anchors UnderlineTabs above CompactSummaryStrip, hides strip on drift, strips stale panel param, opens multi-tab PTY with working onReconnect', async () => {
    seedAdminSession();
    vi.stubGlobal('WebSocket', ControlledWebSocket as unknown as typeof WebSocket);

    let wsTicketSeq = 0;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/api/v1/auth/ws-ticket')) {
        wsTicketSeq += 1;
        return jsonRes({ data: { ticket: `pty-ticket-${wsTicketSeq}` }, meta: { request_id: 'r-tk' } });
      }
      if (url.includes('/api/v1/hosts/drift')) {
        return jsonRes({ data: { items: [] }, meta: { request_id: 'r-dr' } });
      }
      if (url.includes('/api/v1/hosts')) {
        return jsonRes({ data: [makeHost(NODE_1, 'bare-ops-01')], meta: { request_id: 'r-h' } });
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
            avg_cpu_pct: 12,
            total_mem_used_bytes: 2 * 1024 ** 3,
            total_mem_total_bytes: 8 * 1024 ** 3,
            checked_at: '2026-12-10T10:00:00Z',
            nodes: [makeOverviewNode(NODE_1, 'bare-ops-01')],
          },
          meta: { request_id: 'r-ov' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const app = useAppStore();
    vi.spyOn(app, 'requestStepUp').mockResolvedValue('stepup-pty-tok');
    const termStore = useTerminalStore();

    const router = createAppRouter(createMemoryHistory());
    await router.push(`/hosts?tab=sysops&node=${NODE_1}&panel=nginx`);
    await router.isReady();

    const hostsWrap = mount(HostsView, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // On sysops tab: top-level CompactSummaryStrip is NOT rendered
    expect(hostsWrap.find('.summary-strip').exists()).toBe(false);

    // Switch to Hosts tab -> stale ?panel=nginx is stripped AND UnderlineTabs sits BEFORE CompactSummaryStrip
    const hostTabBtn = hostsWrap.findAll('.underline-tabs [role="tab"]')[0];
    await hostTabBtn.trigger('click');
    await flushPromises();
    expect(router.currentRoute.value.query.tab).toBe('hosts');
    expect(router.currentRoute.value.query.panel).toBeUndefined();

    const html = hostsWrap.html();
    expect(html.indexOf('role="tablist"')).toBeLessThan(html.indexOf('aria-label="Operational Summary"'));

    // Switch to Baseline Drift -> only ConfigDriftTab's own strip renders (never double strip!)
    const driftTabBtn = hostsWrap.findAll('.underline-tabs [role="tab"]').find((b) => b.text().includes('Baseline Drift'));
    await driftTabBtn?.trigger('click');
    await flushPromises();
    expect(hostsWrap.findAll('.summary-strip')).toHaveLength(1);

    // Back to hosts -> open 2 separate PTY tabs on same host + verify onReconnect acquires fresh ticket
    await hostTabBtn.trigger('click');
    await flushPromises();

    for (let i = 0; i < 2; i += 1) {
      await hostsWrap.findAll('button').find((b) => b.text().trim() === 'Inspect')?.trigger('click');
      await flushPromises();
      document.body.querySelector<HTMLButtonElement>('[data-testid="drawer-open-pty-btn"]')?.click();
      await flushPromises();
    }

    expect(termStore.tabs).toHaveLength(2);
    expect(termStore.tabs[0].id).toBe(`pty:${NODE_1}:1`);
    expect(termStore.tabs[1].id).toBe(`pty:${NODE_1}:2`);
    expect(termStore.tabs[1].title).toContain('#2');
    expect(typeof termStore.tabs[0].onReconnect).toBe('function');

    const reconnected = await termStore.tabs[0].onReconnect!();
    expect(reconnected.ticket).toBe('pty-ticket-3');
    expect(reconnected.wsUrl).toContain(`/api/v1/hosts/${NODE_1}/pty`);

    // Remount regression (P1 #2): unmounting & remounting HostsView MUST NOT collide with live pty:${NODE_1}:1..2
    hostsWrap.unmount();
    const hostsRemount = mount(HostsView, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();
    await hostsRemount.findAll('button').find((b) => b.text().trim() === 'Inspect')?.trigger('click');
    await flushPromises();
    document.body.querySelector<HTMLButtonElement>('[data-testid="drawer-open-pty-btn"]')?.click();
    await flushPromises();

    expect(termStore.tabs).toHaveLength(3);
    expect(termStore.tabs.map((t) => t.id)).toEqual([
      `pty:${NODE_1}:1`,
      `pty:${NODE_1}:2`,
      `pty:${NODE_1}:3`,
    ]);
    expect(termStore.tabs[2].title).toContain('#3');
    hostsRemount.unmount();

    // 4-Eyes onReconnect regression (P1 #3): must NOT replay consumed single-use approval_request_id
    termStore.closeAll();
    useAuthStore().setSession('jwt-team-4eyes', {
      id: 'u-adm',
      email: 'admin@local',
      display_name: 'Admin',
      role: 'admin',
      workspace_id: WS_ID,
      totp_enabled: true,
      governance_mode: 'team_four_eyes',
      workspaces: [{ id: WS_ID, name: 'Primary Ops', role: 'admin' }],
    });
    const consumedApprovalId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
    const freshApprovalId = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/api/v1/auth/ws-ticket')) {
        wsTicketSeq += 1;
        return jsonRes({ data: { ticket: `pty-4e-ticket-${wsTicketSeq}` }, meta: { request_id: 'r-tk' } });
      }
      if (url.includes('/api/v1/settings')) {
        return jsonRes({
          data: { require_four_eyes: true, governance_mode: 'team_four_eyes' },
          meta: { request_id: 'r-set' },
        });
      }
      if (url.includes('/api/v1/approvals')) {
        return jsonRes({
          data: [
            {
              id: freshApprovalId,
              status: 'approved',
              action_kind: 'host.pty',
              target_id: NODE_1,
              expires_at: '2099-01-01T00:00:00Z',
            },
          ],
          meta: { request_id: 'r-apr' },
        });
      }
      if (url.includes('/api/v1/hosts')) {
        return jsonRes({ data: [makeHost(NODE_1, 'bare-ops-01')], meta: { request_id: 'r-h' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const teamHosts = mount(HostsView, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();
    await teamHosts.findAll('button').find((b) => b.text().trim() === 'Inspect')?.trigger('click');
    await flushPromises();
    const aprInput = document.body.querySelector<HTMLInputElement>('[data-testid="pty-approval-id-input"]');
    if (aprInput) {
      aprInput.value = consumedApprovalId;
      aprInput.dispatchEvent(new Event('input'));
      await nextTick();
    }
    document.body.querySelector<HTMLButtonElement>('[data-testid="drawer-open-pty-btn"]')?.click();
    await flushPromises();
    expect(termStore.tabs).toHaveLength(1);
    const reconnected4Eyes = await termStore.tabs[0].onReconnect!();
    expect(reconnected4Eyes.wsUrl).not.toContain(consumedApprovalId);
    expect(reconnected4Eyes.wsUrl).toContain(`approval_request_id=${freshApprovalId}`);
    teamHosts.unmount();
  });

  it('Class 1, 2 & 3 (UI-P2 polish): coalesces concurrent incidents fetches in appStore, hides empty GlobalContextSelector, and disambiguates UUIDv7 traces with include_internal toggle', async () => {
    seedAdminSession();
    const router = createAppRouter(createMemoryHistory());
    await router.push('/');
    await router.isReady();

    let incidentsFetchCount = 0;
    let resolveIncidents!: (res: Response) => void;
    const seenTraceUrls: string[] = [];
    const seenIncidentSignals: AbortSignal[] = [];

    const uuidV7A = '019412ab34cd7000800000000000aaaa';
    const uuidV7B = '019412ab34cd7000800000000000bbbb';

    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = String(input);
      if (url.includes('/api/v1/incidents')) {
        incidentsFetchCount += 1;
        if (init?.signal) seenIncidentSignals.push(init.signal);
        return new Promise<Response>((resolve) => {
          resolveIncidents = resolve;
        });
      }
      if (url.includes('/api/v1/logs/traces')) {
        seenTraceUrls.push(url);
        const traces: TraceSummaryDto[] = [
          {
            trace_id: uuidV7A,
            root_span_name: 'GET /api/v1/hosts',
            service_name: 'control-plane',
            http_method: 'GET',
            http_route: '/api/v1/hosts',
            http_status: 200,
            status_code: 'ok',
            started_at: '2026-12-10T10:00:00Z',
            duration_us: 4200,
            span_count: 2,
          },
          {
            trace_id: uuidV7B,
            root_span_name: 'GET /api/v1/workloads',
            service_name: 'control-plane',
            http_method: 'GET',
            http_route: '/api/v1/workloads',
            http_status: 200,
            status_code: 'ok',
            started_at: '2026-12-10T10:00:01Z',
            duration_us: 5100,
            span_count: 3,
          },
        ];
        return Promise.resolve(jsonRes({ data: traces, meta: { request_id: 'r-tr', has_more: false } }));
      }
      return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-ok' } }));
    });

    // 1. Concurrent appStore.refreshOpenIncidents coalesces to 1 HTTP request; cancelling 1 of 2 callers does not abort shared fetch
    const app = useAppStore();
    const c1 = new AbortController();
    const c2 = new AbortController();
    const p1 = app.refreshOpenIncidents({ signal: c1.signal });
    const p2 = app.refreshOpenIncidents({ signal: c2.signal });
    expect(incidentsFetchCount).toBe(1);

    c1.abort();
    expect(seenIncidentSignals[0]?.aborted).toBe(false);

    resolveIncidents(
      jsonRes({
        data: [
          {
            id: 'inc-1',
            workspace_id: WS_ID,
            rule_id: null,
            node_id: null,
            fingerprint: 'fp-1',
            severity: 'critical',
            status: 'open',
            title: 'High CPU',
            summary: 'CPU > 90%',
            acknowledged_by: null,
            opened_at: '2026-12-10T10:00:00Z',
            resolved_at: null,
          },
        ],
        meta: { request_id: 'r-inc' },
      }),
    );
    const [r1, r2] = await Promise.all([p1, p2]);
    expect(r1).toHaveLength(1);
    expect(r2).toHaveLength(1);
    expect(app.alertCount).toBe(1);

    // Within 10s TTL window, NotificationCenterPopover reuses cached incidents without a 2nd fetch!
    const notifWrap = mount(NotificationCenterPopover, { global: { plugins: [router, ui] } });
    await flushPromises();
    expect(incidentsFetchCount).toBe(1);
    notifWrap.unmount();

    // 2. GlobalContextSelector & TopHud hide dead cluster:all / ns:all when availableClusters is empty
    await router.push('/hosts');
    await router.isReady();
    app.availableClusters = [];
    const hudEmpty = mount(TopHud, { global: { plugins: [router, ui] } });
    expect(hudEmpty.find('#hud-cluster-select').exists()).toBe(false);
    expect(hudEmpty.find('#hud-namespace-select').exists()).toBe(false);
    hudEmpty.unmount();

    const selEmpty = mount(GlobalContextSelector, { global: { plugins: [ui] } });
    expect(selEmpty.find('#hud-cluster-select').exists()).toBe(false);
    app.availableClusters = [{ id: CLUSTER_1, name: 'prod-eks' }];
    await nextTick();
    expect(selEmpty.find('#hud-cluster-select').exists()).toBe(true);
    selEmpty.unmount();

    // 3. UUIDv7 Trace ID disambiguation + include_internal query param & toggle
    expect(formatShortTraceId(uuidV7A)).toBe('019412ab…00aaaa');
    expect(formatShortTraceId(uuidV7B)).toBe('019412ab…00bbbb');
    expect(formatShortTraceId(uuidV7A)).not.toBe(formatShortTraceId(uuidV7B));

    await listOtelTraces({ limit: 10 });
    expect(seenTraceUrls.at(-1)).toContain('include_internal=false');

    const traceWrap = mount(TraceWaterfallTab, {
      props: { workspaceId: WS_ID },
      global: { plugins: [router, ui] },
    });
    await flushPromises();
    expect(traceWrap.text()).toContain('019412ab…00aaaa');
    expect(traceWrap.text()).toContain('019412ab…00bbbb');
    expect(seenTraceUrls.at(-1)).toContain('include_internal=false');

    const toggle = traceWrap.find<HTMLInputElement>('[data-testid="trace-include-internal-toggle"]');
    expect(toggle.exists()).toBe(true);
    await toggle.setValue(true);
    await flushPromises();
    expect(seenTraceUrls.at(-1)).toContain('include_internal=true');
    traceWrap.unmount();
  });

  it('Class 1, 2 & 3 (Track 2 Live QA DEFECT-1 VirtualWindow + LogsView): defaults unwrapped on mobile, syncs wrapped rowHeight across mobile/desktop resizes, clamps scrollTop on mode/filter shrink, and disconnects ResizeObserver', async () => {
    seedAdminSession();
    vi.stubGlobal('WebSocket', ControlledWebSocket as unknown as typeof WebSocket);
    const origInnerWidth = window.innerWidth;
    Object.defineProperty(window, 'innerWidth', { value: 375, configurable: true, writable: true });
    vi.stubGlobal(
      'matchMedia',
      vi.fn().mockImplementation((query: string) => ({
        matches: query.includes('767.98'),
        media: query,
        onchange: null,
        addEventListener: vi.fn(),
        removeEventListener: vi.fn(),
        addListener: vi.fn(),
        removeListener: vi.fn(),
        dispatchEvent: vi.fn(),
      })),
    );
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/api/v1/auth/ws-ticket')) {
        return jsonRes({ data: { ticket: 'tk-mobile-wrap' }, meta: { request_id: 'r-tk' } });
      }
      if (url.includes('/api/v1/hosts')) {
        return jsonRes({ data: [makeHost(NODE_1, 'log-node-01')], meta: { request_id: 'r-h' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    try {
      // 1. LogsView on 375px mobile MUST default wrapLines=false (unwrapped fixed 24px rows)
      const router = createAppRouter(createMemoryHistory());
      await router.push('/logs');
      await router.isReady();
      const logsWrap = mount(LogsView, { global: { plugins: [router, ui] } });
      await flushPromises();
      const wrapToggleBtn = logsWrap
        .findAll('button')
        .find((b) => b.text().trim() === 'Wrap');
      expect(wrapToggleBtn?.attributes('aria-pressed')).toBe('false');
      logsWrap.unmount();

      // 2. VirtualWindow keeps rowHeight, .is-compact, spacer height, and translateY mathematically synchronized
      let disconnectCount = 0;
      const observerBox: { cb: ResizeObserverCallback | null } = { cb: null };
      vi.stubGlobal(
        'ResizeObserver',
        class MockVirtualRO {
          constructor(cb: ResizeObserverCallback) {
            observerBox.cb = cb;
          }
          observe() {}
          unobserve() {}
          disconnect() {
            disconnectCount += 1;
          }
        },
      );

      const items200 = Array.from({ length: 200 }, (_, i) => ({
        id: i + 1,
        ts: '2026-12-10T10:00:00.123Z',
        node: 'k8s-prod-worker-01',
        source: '/var/log/containers/ingress-nginx-controller.log',
        level: i % 5 === 0 ? 'ERROR' : 'INFO',
        line: `request_id=req-${i + 1} upstream=edge-gateway status=200 payload=${'x'.repeat(160)}`,
      }));

      const vw = mount(VirtualWindow, {
        props: {
          items: items200,
          viewportHeight: 468,
          wrapLines: false,
          autoScrollPaused: true,
        },
      });

      const scrollerEl = vw.find('.virtual-scroller').element as HTMLDivElement;
      const emitResize = async (width: number, height: number) => {
        observerBox.cb?.(
          [{ contentRect: { width, height } } as ResizeObserverEntry],
          {} as ResizeObserver,
        );
        await nextTick();
      };

      // Mobile 339x468 unwrapped -> 24px fixed rows, .is-unwrapped & .is-compact
      await emitResize(339, 468);
      expect(vw.find('.virtual-window').classes()).toContain('is-unwrapped');
      expect((vw.find('.virtual-spacer').element as HTMLElement).style.height).toBe(`${200 * 24}px`);
      const unwrappedRows = vw.findAll('[data-testid="virtual-log-row"]');
      expect(unwrappedRows.length).toBeGreaterThan(0);
      expect(unwrappedRows[0].classes()).toContain('is-compact');
      expect((unwrappedRows[0].element as HTMLElement).style.height).toBe('24px');

      // Mobile 339x468 wrapped -> 68px deterministic height (header + 2-line full-width .log-msg), zero desync at bottom!
      await vw.setProps({ wrapLines: true });
      await nextTick();
      expect(vw.find('.virtual-window').classes()).not.toContain('is-unwrapped');
      expect((vw.find('.virtual-spacer').element as HTMLElement).style.height).toBe(`${200 * 68}px`);
      const mobileWrappedRows = vw.findAll('[data-testid="virtual-log-row"]');
      expect(mobileWrappedRows.length).toBeGreaterThan(0);
      expect(mobileWrappedRows[0].classes()).toContain('is-wrapped');
      expect(mobileWrappedRows[0].classes()).toContain('is-compact');
      expect((mobileWrappedRows[0].element as HTMLElement).style.height).toBe('68px');

      // Scroll to very bottom in mobile wrapped mode -> bottom log row (#200) MUST remain rendered (never blank black screen)
      scrollerEl.scrollTop = 200 * 68 - 468;
      await vw.find('.virtual-scroller').trigger('scroll');
      await nextTick();
      const bottomRows = vw.findAll('[data-testid="virtual-log-row"]');
      expect(bottomRows.length).toBeGreaterThan(0);
      expect(bottomRows.at(-1)?.text()).toContain('request_id=req-200');

      // Desktop 1134x468 wrapped -> 48px deterministic height, drops .is-compact
      await emitResize(1134, 468);
      expect((vw.find('.virtual-spacer').element as HTMLElement).style.height).toBe(`${200 * 48}px`);
      const desktopWrappedRows = vw.findAll('[data-testid="virtual-log-row"]');
      expect(desktopWrappedRows.length).toBeGreaterThan(0);
      expect(desktopWrappedRows[0].classes()).toContain('is-wrapped');
      expect(desktopWrappedRows[0].classes()).not.toContain('is-compact');
      expect((desktopWrappedRows[0].element as HTMLElement).style.height).toBe('48px');

      // Class 2/3 adversarial: scroll to deep wrapped bottom, then toggle wrapLines=false -> scrollTop clamps, rows stay visible!
      scrollerEl.scrollTop = 200 * 48 - 468;
      await vw.find('.virtual-scroller').trigger('scroll');
      await nextTick();
      await vw.setProps({ wrapLines: false });
      await nextTick();
      expect((vw.find('.virtual-spacer').element as HTMLElement).style.height).toBe(`${200 * 24}px`);
      const afterUnwrapRows = vw.findAll('[data-testid="virtual-log-row"]');
      expect(afterUnwrapRows.length).toBeGreaterThan(0);

      // Class 2/3 adversarial: filter shrinks 200 items -> 3 items while scrolled deep & paused -> clamps scrollTop, renders all 3 rows!
      await vw.setProps({ items: items200.slice(0, 3) });
      await nextTick();
      expect(vw.findAll('[data-testid="virtual-log-row"]')).toHaveLength(3);
      expect((vw.find('.virtual-window').element as HTMLElement).style.transform).toBe('translateY(0px)');

      vw.unmount();
      expect(disconnectCount).toBe(1);
    } finally {
      Object.defineProperty(window, 'innerWidth', {
        value: origInnerWidth,
        configurable: true,
        writable: true,
      });
    }
  });

  it('Class 1 & 2 (Track 2 Live QA DEFECT-2 WorkloadsView): truncates long Swarm names and images with full :title tooltips while keeping td layout clean and actions compact', async () => {
    seedAdminSession();
    const longSwarmName = 'tiki_proxysql.1.lw0nwy3iss8etpy2zkan7o6jb';
    const longImage =
      'registry.internal.corp:5000/platform/proxysql-cluster:2.6.3-debian-bookworm-20261210';
    const swarmRow: WorkloadSummary = {
      ...makeDockerWorkload('swarm-long-01', longSwarmName, 'running', 'swarm'),
      image: longImage,
    };

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.startsWith('/api/v1/workloads?') || url === '/api/v1/workloads') {
        return jsonRes({
          data: { k8s_configured: false, items: [swarmRow] },
          meta: { request_id: 'r-wl-long' },
        });
      }
      if (url.includes('/api/v1/hosts')) {
        return jsonRes({ data: [makeHost(NODE_1, 'swarm-mgr-01')], meta: { request_id: 'r-h' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const router = createAppRouter(createMemoryHistory());
    await router.push('/workloads');
    await router.isReady();

    const wlWrap = mount(WorkloadsView, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();

    const nameEl = wlWrap.find('.workload-name');
    expect(nameEl.exists()).toBe(true);
    expect(nameEl.text().trim()).toBe(longSwarmName);
    expect(nameEl.attributes('title')).toBe(longSwarmName);

    const imageEl = wlWrap.find('.image-text');
    expect(imageEl.exists()).toBe(true);
    expect(imageEl.text().trim()).toBe(longImage);
    expect(imageEl.attributes('title')).toBe(longImage);

    // Zero flex-wrapper classes applied directly to <td> (preserve native table-cell layout)
    for (const td of wlWrap.findAll('table.operational-table tbody td')) {
      expect(td.classes()).not.toContain('wl-name-cell');
      expect(td.classes()).not.toContain('wl-id-row');
      expect(td.classes()).not.toContain('row-actions');
    }

    // Compact action column exposes Inspect + overflow menu button cleanly
    const actionsWrap = wlWrap.find('.docker-compact-actions');
    expect(actionsWrap.exists()).toBe(true);
    expect(actionsWrap.find(`[data-testid="wl-actions-menu-${swarmRow.id}"]`).exists()).toBe(true);

    wlWrap.unmount();
  });
});
