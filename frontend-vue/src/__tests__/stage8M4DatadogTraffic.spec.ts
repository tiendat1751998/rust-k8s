import { defineComponent, h, nextTick, ref } from 'vue';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import ui from '@nuxt/ui/vue-plugin';
import { createAppRouter } from '@/router';
import { useAuthStore, type WorkspaceRole } from '@/stores/authStore';
import { CAPABILITY, GRANT_EFFECT, RESOURCE_KIND, type EffectivePermissionsDto } from '@/api/iam';
import type { AlertRuleDto, IncidentDto } from '@/api/alerts';
import type { HostSummaryDto } from '@/api/hosts';
import type { FleetTopNodesDto, NodeMetricPoint, NodeMetricsSummary } from '@/api/telemetry';
import {
  DASHBOARD_TIME_RANGES,
  NGINX_LOG_KIND,
  NGINX_STATUS_CLASS,
  SCHEDULE_SOURCE_KIND,
  fetchFleetScheduleMatrix,
  fetchHostNginxTraffic,
  queryHostNginxLogs,
  type FleetScheduleMatrixResponse,
  type HostNginxLogsResult,
  type HostNginxTrafficSnapshot,
} from '@/api/observabilityDash';
import { clearAllSwrCache, useSwrQuery } from '@/composables/useSwrQuery';
import {
  findNearestTimestampIndex,
  getActiveCrosshairSubscriberCount,
  useChartCrosshairSync,
} from '@/composables/useChartCrosshairSync';
import TimeRangeBar from '@/components/common/TimeRangeBar.vue';
import DatadogTopNCard, { TOP_N_METRIC } from '@/components/overview/DatadogTopNCard.vue';
import SaturationTrendsCanvas from '@/components/overview/SaturationTrendsCanvas.vue';
import HostNginxTrafficPanel from '@/components/hosts/sysops/HostNginxTrafficPanel.vue';
import HostNginxPanel from '@/components/hosts/sysops/HostNginxPanel.vue';
import FleetScheduleMatrixTab from '@/components/automation/FleetScheduleMatrixTab.vue';
import AlertRuleModal from '@/components/alerts/AlertRuleModal.vue';
import IncidentsTab from '@/components/alerts/IncidentsTab.vue';
import OverviewView from '@/views/OverviewView.vue';
import AutomationView from '@/views/AutomationView.vue';

const WS_ID = 'aaaaaaaa-1111-4222-8333-444444444444';
const NODE_MASTER = '11111111-1111-4222-8333-444444444401';
const NODE_WORKER = '11111111-1111-4222-8333-444444444402';

function jsonRes(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function seedSession(opts: {
  role?: WorkspaceRole;
  permissions?: EffectivePermissionsDto | null;
} = {}): void {
  const role = opts.role ?? 'admin';
  const auth = useAuthStore();
  auth.setSession('tok-stage8-m4-test', {
    id: `u-${role}`,
    email: `${role}@local`,
    display_name: role.toUpperCase(),
    role,
    workspace_id: WS_ID,
    totp_enabled: true,
    workspaces: [{ id: WS_ID, name: 'Primary Ops', role }],
  });
  if (opts.permissions !== undefined) {
    auth.setPermissions(opts.permissions);
  }
}

function makeHost(id: string, hostname: string, connected = true): HostSummaryDto {
  return {
    id,
    workspace_id: WS_ID,
    cluster_id: null,
    hostname,
    runtime_kind: 'bare_metal',
    status: connected ? 'online' : 'offline',
    agent_version: '0.8.4',
    os_arch: 'linux/amd64',
    host_shell_enabled: false,
    sysops_enabled: true,
    last_heartbeat_at: '2026-12-12T12:00:00Z',
    checked_at: '2026-12-12T12:00:00Z',
    metadata: {},
    tunnel_connected: connected,
    tunnel_rtt_ms: connected ? 6 : null,
    dropped_logs_total: 0,
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-12T12:00:00Z',
  };
}

function makeOverviewNode(id: string, hostname: string, cpuPct = 42.5): NodeMetricsSummary {
  return {
    node_id: id,
    hostname,
    runtime_kind: 'kubernetes',
    status: 'online',
    cpu_pct: cpuPct,
    mem_used_bytes: 8 * 1024 ** 3,
    mem_total_bytes: 16 * 1024 ** 3,
    disk_used_bytes: 40 * 1024 ** 3,
    disk_total_bytes: 100 * 1024 ** 3,
    net_rx_bytes_sec: 120_000,
    net_tx_bytes_sec: 80_000,
    load_1m: 0.72,
    tunnel_rtt_ms: 8,
    checked_at: '2026-12-12T12:00:00Z',
  };
}

function makeMetricPoint(minuteOffset: number, cpu = 20 + minuteOffset * 10): NodeMetricPoint {
  return {
    ts: new Date(Date.UTC(2026, 11, 12, 12, minuteOffset, 0)).toISOString(),
    cpu_pct: cpu,
    cpu_max_pct: cpu + 4,
    mem_used_bytes: (4 + minuteOffset) * 1024 ** 3,
    mem_max_bytes: null,
    mem_total_bytes: 16 * 1024 ** 3,
    disk_used_bytes: (30 + minuteOffset) * 1024 ** 3,
    disk_total_bytes: 100 * 1024 ** 3,
    net_rx_bytes_sec: 64_000 + minuteOffset * 4_096,
    net_tx_bytes_sec: 32_000 + minuteOffset * 2_048,
    load_1m: 0.5,
    sample_count: 1,
  };
}

function makeTopNodes(): FleetTopNodesDto {
  return {
    cpu_pct: [
      {
        node_id: NODE_MASTER,
        hostname: 'k8smaster',
        runtime_kind: 'kubernetes',
        status: 'online',
        value: 91.4,
        max_value: 96.2,
      },
      {
        node_id: NODE_WORKER,
        hostname: 'k8sworker02',
        runtime_kind: 'docker',
        status: 'online',
        value: 34.2,
        max_value: 41.0,
      },
    ],
    mem_pct: [
      {
        node_id: NODE_WORKER,
        hostname: 'k8sworker02',
        runtime_kind: 'docker',
        status: 'online',
        value: 76.5,
        max_value: 80.1,
      },
    ],
    disk_pct: [
      {
        node_id: NODE_MASTER,
        hostname: 'k8smaster',
        runtime_kind: 'kubernetes',
        status: 'online',
        value: 52.0,
        max_value: null,
      },
    ],
    net_bytes_sec: [
      {
        node_id: NODE_MASTER,
        hostname: 'k8smaster',
        runtime_kind: 'kubernetes',
        status: 'online',
        value: 2 * 1024 * 1024,
        max_value: null,
      },
      {
        node_id: NODE_WORKER,
        hostname: 'k8sworker02',
        runtime_kind: 'docker',
        status: 'online',
        value: 512 * 1024,
        max_value: null,
      },
    ],
  };
}

function makeTrafficSnapshot(): HostNginxTrafficSnapshot {
  return {
    checked_at: '2026-12-12T12:00:00Z',
    installed: true,
    active: true,
    window_secs: 300,
    summary: {
      total_requests: 1500,
      total_rps: 5.0,
      error_rate_pct: 4.0,
      server_error_rate_pct: 1.0,
      total_bandwidth_bytes_sec: 262_144,
      upstreams_total: 2,
      upstreams_healthy: 1,
      vhosts_total: 3,
    },
    vhosts: [
      {
        vhost_name: 'api.conf',
        layout: 'conf_d',
        enabled: true,
        server_names: ['api.example.com', 'v2.api.example.com'],
        access_log_path: '/var/log/nginx/api.access.log',
        error_log_path: '/var/log/nginx/api.error.log',
        requests_total: 1000,
        rps: 3.33,
        count_2xx: 900,
        count_3xx: 40,
        count_4xx: 45,
        count_5xx: 15,
        error_rate_pct: 6.0,
        server_error_rate_pct: 1.5,
        bytes_sent_total: 60 * 1024 * 1024,
        bandwidth_bytes_sec: 204_800,
        latency_p50_ms: 12.4,
        latency_p95_ms: 48.2,
        latency_p99_ms: 110.5,
        top_paths: [
          { path: '/v1/orders', requests: 600, error_count: 10 },
          { path: '/healthz', requests: 400, error_count: 0 },
        ],
        ssl_certs: [
          { cert_path: '/etc/letsencrypt/live/api/fullchain.pem', days_remaining: 45, status: 'ok' },
        ],
        min_cert_days_remaining: 45,
        upstreams: [
          { target: '127.0.0.1:8080', reachable: true, latency_ms: 2.3, error: null },
          { target: '127.0.0.1:8081', reachable: false, latency_ms: null, error: 'connection refused' },
        ],
      },
      {
        vhost_name: 'warn-ssl.conf',
        layout: 'conf_d',
        enabled: true,
        server_names: ['warn.example.com'],
        access_log_path: '/var/log/nginx/warn.access.log',
        error_log_path: null,
        requests_total: 300,
        rps: 1.0,
        count_2xx: 300,
        count_3xx: 0,
        count_4xx: 0,
        count_5xx: 0,
        error_rate_pct: 0,
        server_error_rate_pct: 0,
        bytes_sent_total: 10 * 1024 * 1024,
        bandwidth_bytes_sec: 32_768,
        latency_p50_ms: null,
        latency_p95_ms: null,
        latency_p99_ms: null,
        top_paths: [],
        ssl_certs: [
          { cert_path: '/etc/letsencrypt/live/warn/fullchain.pem', days_remaining: 15, status: 'expiring_soon' },
        ],
        min_cert_days_remaining: 15,
        upstreams: [],
      },
      {
        vhost_name: 'crit-ssl.conf',
        layout: 'conf_d',
        enabled: true,
        server_names: ['crit.example.com'],
        access_log_path: null,
        error_log_path: null,
        requests_total: 200,
        rps: 0.67,
        count_2xx: 200,
        count_3xx: 0,
        count_4xx: 0,
        count_5xx: 0,
        error_rate_pct: 0,
        server_error_rate_pct: 0,
        bytes_sent_total: 5 * 1024 * 1024,
        bandwidth_bytes_sec: 24_576,
        latency_p50_ms: null,
        latency_p95_ms: null,
        latency_p99_ms: null,
        top_paths: [],
        ssl_certs: [
          { cert_path: '/etc/letsencrypt/live/crit/fullchain.pem', days_remaining: 4, status: 'critical' },
        ],
        min_cert_days_remaining: 4,
        upstreams: [],
      },
    ],
    default_unmatched: null,
    lines_parsed: 1500,
    bytes_scanned: 1_048_576,
    truncated: false,
    upstreams_truncated: false,
  };
}

function makeScheduleMatrix(
  visibleKinds: FleetScheduleMatrixResponse['visible_kinds'] = [
    SCHEDULE_SOURCE_KIND.BACKUP_POLICY,
    SCHEDULE_SOURCE_KIND.CRON_PLAYBOOK,
    SCHEDULE_SOURCE_KIND.UPTIME_PROBE,
    SCHEDULE_SOURCE_KIND.HOST_CRON,
  ],
): FleetScheduleMatrixResponse {
  return {
    items: [
      {
        id: 'bp-1',
        source_kind: SCHEDULE_SOURCE_KIND.BACKUP_POLICY,
        name: 'Nightly PG16 Backup',
        schedule_expr: '0 2 * * *',
        enabled: true,
        node_id: NODE_MASTER,
        hostname: 'k8smaster',
        next_run_at: '2026-12-13T02:00:00Z',
        last_run_at: '2026-12-12T02:00:00Z',
        last_status: 'succeeded',
        detail: 'postgres -> s3_worm',
      },
      {
        id: 'pb-1',
        source_kind: SCHEDULE_SOURCE_KIND.CRON_PLAYBOOK,
        name: 'Cert Renewal Check',
        schedule_expr: '0 4 * * 1',
        enabled: true,
        node_id: NODE_MASTER,
        hostname: 'k8smaster',
        next_run_at: '2026-12-14T04:00:00Z',
        last_run_at: '2026-12-07T04:00:00Z',
        last_status: 'succeeded',
        detail: 'inspect_host',
      },
      {
        id: 'up-1',
        source_kind: SCHEDULE_SOURCE_KIND.UPTIME_PROBE,
        name: 'Gateway HTTPS Probe',
        schedule_expr: 'every 60s',
        enabled: true,
        node_id: null,
        hostname: null,
        next_run_at: '2026-12-12T12:01:00Z',
        last_run_at: '2026-12-12T12:00:00Z',
        last_status: 'up',
        detail: 'GET https://api.example.com/healthz',
      },
      {
        id: 'hc-1',
        source_kind: SCHEDULE_SOURCE_KIND.HOST_CRON,
        name: 'logrotate-custom',
        schedule_expr: '*/30 * * * *',
        enabled: false,
        node_id: NODE_WORKER,
        hostname: 'k8sworker02',
        next_run_at: null,
        last_run_at: null,
        last_status: null,
        detail: '/etc/cron.d/k8sagents-logrotate-custom',
      },
    ],
    counts: {
      total: 4,
      backup_policy: 1,
      cron_playbook: 1,
      uptime_probe: 1,
      host_cron: 1,
    },
    visible_kinds: visibleKinds,
    truncated: true,
  };
}

describe('Stage 8 M8.4 — Datadog Dashboards, Nginx Traffic Center, Schedule Matrix & Escalation', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    clearAllSwrCache();
    localStorage.clear();
    sessionStorage.clear();
    document.body.innerHTML = '';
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
    clearAllSwrCache();
    vi.useRealTimers();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    document.body.innerHTML = '';
  });

  it('1. TimeRangeBar supports 15m..30d, syncs ?range= preserving query params, rejects invalid URL range, and drives reactive useSwrQuery Live (10s) polling honoring document.hidden', async () => {
    vi.useFakeTimers();
    seedSession({ role: 'admin' });
    const router = createAppRouter(createMemoryHistory());
    await router.push('/?node=keep-me&range=invalid_99y');
    await router.isReady();

    let fetchCount = 0;
    const HostHarness = defineComponent({
      components: { TimeRangeBar },
      setup() {
        const selectedRange = ref<(typeof DASHBOARD_TIME_RANGES)[number]>('15m');
        const live = ref(false);
        const query = useSwrQuery(
          () => `m4:range:${selectedRange.value}`,
          async () => {
            fetchCount += 1;
            return { seq: fetchCount, range: selectedRange.value };
          },
          {
            staleTimeMs: 0,
            revalidateOnFocus: false,
            refreshIntervalMs: () => (live.value ? 10_000 : 0),
          },
        );
        return { selectedRange, live, query };
      },
      template: `
        <TimeRangeBar
          v-model="selectedRange"
          v-model:live="live"
          sync-url
          :last-updated="query.updatedAt.value"
          :loading="query.isValidating.value"
          @refresh="query.refresh()"
        />
      `,
    });

    const wrap = mount(HostHarness, {
      global: { plugins: [router, ui] },
    });
    await flushPromises();

    // All 6 ranges rendered; invalid URL ?range=invalid_99y ignored safely
    for (const r of DASHBOARD_TIME_RANGES) {
      expect(wrap.find(`[data-testid="time-range-${r}"]`).exists()).toBe(true);
    }
    expect(wrap.vm.selectedRange).toBe('15m');
    expect(fetchCount).toBe(1);

    // Click 30d -> updates model, fetches new key, preserves ?node=keep-me in router query
    await wrap.find('[data-testid="time-range-30d"]').trigger('click');
    await flushPromises();
    expect(wrap.vm.selectedRange).toBe('30d');
    expect(router.currentRoute.value.query).toEqual({ node: 'keep-me', range: '30d' });
    expect(fetchCount).toBe(2);

    // Live is OFF -> advancing 20s does NOT poll
    await vi.advanceTimersByTimeAsync(20_000);
    await flushPromises();
    expect(fetchCount).toBe(2);

    // Toggle Live (10s) ON -> advancing 10s polls dynamically
    await wrap.find('[data-testid="time-range-live-toggle"]').trigger('click');
    await nextTick();
    expect(wrap.vm.live).toBe(true);
    await vi.advanceTimersByTimeAsync(10_000);
    await flushPromises();
    expect(fetchCount).toBe(3);

    // Hidden document skips polling ticks
    Object.defineProperty(document, 'hidden', { value: true, configurable: true });
    await vi.advanceTimersByTimeAsync(10_000);
    await flushPromises();
    expect(fetchCount).toBe(3);
    Object.defineProperty(document, 'hidden', { value: false, configurable: true });

    // Toggle Live OFF -> stops polling
    await wrap.find('[data-testid="time-range-live-toggle"]').trigger('click');
    await nextTick();
    await vi.advanceTimersByTimeAsync(20_000);
    await flushPromises();
    expect(fetchCount).toBe(3);

    // Manual refresh triggers immediate revalidation
    await wrap.find('[data-testid="time-range-refresh-btn"]').trigger('click');
    await flushPromises();
    expect(fetchCount).toBe(4);

    wrap.unmount();
  });

  it('2. useChartCrosshairSync coalesces via 1 rAF per scope, prevents feedback loops, performs O(log N) binary search, syncs multi-chart SaturationTrendsCanvas, and cleans up on unmount', async () => {
    // Binary search boundary checks
    expect(findNearestTimestampIndex([], 100)).toBeNull();
    expect(findNearestTimestampIndex([100], 999)).toBe(0);
    expect(findNearestTimestampIndex([10, 20, 30, 40], Number.NaN)).toBeNull();
    expect(findNearestTimestampIndex([10, 20, 30, 40], 5)).toBe(0);
    expect(findNearestTimestampIndex([10, 20, 30, 40], 55)).toBe(3);
    expect(findNearestTimestampIndex([10, 20, 30, 40], 20)).toBe(1);
    expect(findNearestTimestampIndex([10, 20, 30, 40], 24)).toBe(1);
    expect(findNearestTimestampIndex([10, 20, 30, 40], 26)).toBe(2);

    // Controlled rAF queue for deterministic coalescing proof
    const rafQueue: FrameRequestCallback[] = [];
    let nextRafId = 1;
    const cancelledIds = new Set<number>();
    vi.stubGlobal('requestAnimationFrame', (cb: FrameRequestCallback) => {
      const id = nextRafId++;
      rafQueue.push((ts) => {
        if (!cancelledIds.has(id)) cb(ts);
      });
      return id;
    });
    vi.stubGlobal('cancelAnimationFrame', (id: number) => {
      cancelledIds.add(id);
    });
    const flushRaf = () => {
      const pending = rafQueue.splice(0, rafQueue.length);
      for (const fn of pending) fn(performance.now());
    };

    // Direct bus coalescing & scope isolation
    const receivedA: Array<number | null> = [];
    const receivedB: Array<number | null> = [];
    const receivedOther: Array<number | null> = [];

    const BusHarness = defineComponent({
      setup() {
        const a = useChartCrosshairSync('overview', (ts) => receivedA.push(ts), 'chart-a');
        const b = useChartCrosshairSync('overview', (ts) => receivedB.push(ts), 'chart-b');
        const c = useChartCrosshairSync('host:other', (ts) => receivedOther.push(ts), 'chart-c');
        return { a, b, c };
      },
      render: () => h('div'),
    });

    const busWrap = mount(BusHarness);
    expect(getActiveCrosshairSubscriberCount('overview')).toBe(2);
    expect(getActiveCrosshairSubscriberCount('host:other')).toBe(1);

    // Rapid burst of 3 updates in same frame coalesces to 1 delivery (last wins) & skips sourceChartId 'chart-a'
    busWrap.vm.a.publish(100);
    busWrap.vm.a.publish(200);
    busWrap.vm.a.publish(300);
    expect(rafQueue).toHaveLength(1);
    flushRaf();

    expect(receivedA).toEqual([]);
    expect(receivedB).toEqual([300]);
    expect(receivedOther).toEqual([]);

    // Unmount cleans up all subscribers cleanly
    busWrap.unmount();
    expect(getActiveCrosshairSubscriberCount('overview')).toBe(0);
    expect(getActiveCrosshairSubscriberCount('host:other')).toBe(0);

    // Multi-chart SaturationTrendsCanvas sync with zero feedback loop
    const pts = [makeMetricPoint(0, 15.0), makeMetricPoint(1, 55.0), makeMetricPoint(2, 85.0)];
    const DualCharts = defineComponent({
      components: { SaturationTrendsCanvas },
      setup() {
        return { pts };
      },
      template: `
        <div>
          <SaturationTrendsCanvas
            data-testid="chart-left"
            :points="pts"
            :connected-agents="2"
            :tunnel-healthy="true"
            :avg-rtt-ms="6"
            sync-scope="overview-sync-test"
            chart-id="left"
          />
          <SaturationTrendsCanvas
            data-testid="chart-right"
            :points="pts"
            :connected-agents="2"
            :tunnel-healthy="true"
            :avg-rtt-ms="6"
            sync-scope="overview-sync-test"
            chart-id="right"
          />
        </div>
      `,
    });

    const dualWrap = mount(DualCharts, { attachTo: document.body });
    await flushPromises();
    expect(getActiveCrosshairSubscriberCount('overview-sync-test')).toBe(2);

    const leftOver = dualWrap.find('[data-testid="chart-left"] .u-over').element as HTMLElement;
    const rightLegend = () => dualWrap.find('[data-testid="chart-right"] .trends-legend').text();
    // Before hover, right chart legend displays latest point (85.0%)
    expect(rightLegend()).toContain('85.0%');

    // Hover point 0 (15.0%) on left chart -> after rAF flush, right chart syncs to 15.0% without looping
    leftOver.dispatchEvent(new MouseEvent('mousemove', { clientX: 2, clientY: 60, bubbles: true }));
    flushRaf();
    await nextTick();
    expect(rightLegend()).toContain('15.0%');
    expect(rafQueue).toHaveLength(0);

    dualWrap.unmount();
    expect(getActiveCrosshairSubscriberCount('overview-sync-test')).toBe(0);
  });

  it('3. DatadogTopNCard renders proportional fill-bars across CPU/Mem/Disk/Net, emits inspect, and integrates inside OverviewView with NodeDiagnosticsDrawer 30d support', async () => {
    const topNodes = makeTopNodes();
    const card = mount(DatadogTopNCard, {
      props: { topNodes, loading: false },
    });

    // CPU tab default: k8smaster 91.4% (danger) + k8sworker02 34.2%
    const cpuRows = card.findAll('[data-testid^="topn-row-"]');
    expect(cpuRows).toHaveLength(2);
    expect(cpuRows[0].text()).toContain('k8smaster');
    expect(cpuRows[0].text()).toContain('91.4%');
    expect(cpuRows[0].find('.topn-fill').attributes('style')).toContain('width: 91.4%');
    expect(cpuRows[0].find('.topn-fill').classes()).toContain('tone-danger');

    // Switch to Net -> proportional to top talker (2 MiB/s = 100%, 512 KiB/s = 25%)
    await card.find(`[data-testid="topn-metric-${TOP_N_METRIC.NET}"]`).trigger('click');
    const netRows = card.findAll('[data-testid^="topn-row-"]');
    expect(netRows[0].text()).toContain('2.0 MiB/s');
    expect(netRows[0].find('.topn-fill').attributes('style')).toContain('width: 100%');
    expect(netRows[1].find('.topn-fill').attributes('style')).toContain('width: 25%');

    // Click row emits inspect(node_id)
    await netRows[1].trigger('click');
    expect(card.emitted('inspect')).toEqual([[NODE_WORKER]]);

    // Empty state when topNodes is undefined
    await card.setProps({ topNodes: undefined });
    expect(card.find('.empty-panel').exists()).toBe(true);
    card.unmount();

    // Full OverviewView integration with TimeRangeBar + DatadogTopNCard + NodeDiagnosticsDrawer 30d
    seedSession({ role: 'operator' });
    const router = createAppRouter(createMemoryHistory());
    await router.push('/');
    await router.isReady();

    const seenUrls: string[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      seenUrls.push(url);
      if (url.includes('/api/v1/metrics/overview')) {
        return jsonRes({
          data: {
            total_nodes: 2,
            online_nodes: 2,
            degraded_nodes: 0,
            offline_nodes: 0,
            avg_cpu_pct: 62.8,
            total_mem_used_bytes: 16 * 1024 ** 3,
            total_mem_total_bytes: 32 * 1024 ** 3,
            checked_at: '2026-12-12T12:00:00Z',
            nodes: [
              makeOverviewNode(NODE_MASTER, 'k8smaster', 91.4),
              makeOverviewNode(NODE_WORKER, 'k8sworker02', 34.2),
            ],
          },
          meta: { request_id: 'r-ov' },
        });
      }
      if (url.includes('/api/v1/metrics/fleet')) {
        return jsonRes({
          data: {
            range: url.includes('range=7d') ? '7d' : '15m',
            source_table: 'node_metrics_1m',
            tier: 'rollup1m',
            node_count: 2,
            points: [makeMetricPoint(0, 40), makeMetricPoint(1, 62)],
            top_nodes: topNodes,
          },
          meta: { request_id: 'r-fl' },
        });
      }
      if (url.includes('/api/v1/metrics/nodes/')) {
        return jsonRes({
          data: {
            node_id: NODE_MASTER,
            range: '7d',
            source_table: 'node_metrics_1m',
            tier: 'rollup1m',
            points: [makeMetricPoint(0, 80), makeMetricPoint(1, 91)],
          },
          meta: { request_id: 'r-ns' },
        });
      }
      if (url.includes('/readyz')) {
        return jsonRes({ status: 'ready', checks: { postgres: 'ok', tunnel_hub: 'ok' }, stale: false });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const ovWrap = mount(OverviewView, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // TimeRangeBar 7d fetches fleet?range=7d and updates URL
    await ovWrap.find('[data-testid="time-range-7d"]').trigger('click');
    await flushPromises();
    expect(seenUrls.some((u) => u.includes('/api/v1/metrics/fleet?range=7d'))).toBe(true);
    expect(router.currentRoute.value.query.range).toBe('7d');

    // Clicking Top-N row opens NodeDiagnosticsDrawer with 30d option available
    await ovWrap.find(`[data-testid="topn-row-${NODE_MASTER}"]`).trigger('click');
    await flushPromises();
    const drawer = document.body.querySelector('.drawer-panel');
    expect(drawer).not.toBeNull();
    expect(drawer?.textContent).toContain('k8smaster');
    expect(drawer?.textContent).toContain('30d');

    ovWrap.unmount();
  });

  it('4. HostNginxPanel gates Traffic & Health on nginx:read, renders KPI deck, vhost RPS/latency/SSL/upstreams, redacted XSS-safe logs, and aborts in-flight requests on unmount', async () => {
    const trafficCalls: string[] = [];
    const logCalls: string[] = [];
    const logSignals: AbortSignal[] = [];
    let holdLogForever = false;

    const logsPayload: HostNginxLogsResult = {
      checked_at: '2026-12-12T12:00:05Z',
      log_kind: NGINX_LOG_KIND.ACCESS,
      entries: [
        {
          ts: '2026-12-12T12:00:01Z',
          vhost_name: 'api.conf',
          domain: 'api.example.com',
          log_kind: NGINX_LOG_KIND.ACCESS,
          status: 502,
          method: 'POST',
          path: '/v1/orders',
          bytes_sent: 512,
          latency_ms: 88.5,
          remote_addr: '203.0.113.42',
          raw_line: 'POST /v1/orders?token=[REDACTED] <script>alert(1)</script> 502 88.5ms',
        },
      ],
      bytes_scanned: 4096,
      truncated: false,
    };

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.includes('/nginx/traffic/logs')) {
        logCalls.push(url);
        if (init?.signal) logSignals.push(init.signal);
        if (holdLogForever) {
          return new Promise<Response>((_res, reject) => {
            init?.signal?.addEventListener('abort', () =>
              reject(new DOMException('Aborted', 'AbortError')),
            );
          });
        }
        return jsonRes({ data: logsPayload, meta: { request_id: 'r-ngx-logs' } });
      }
      if (url.includes('/nginx/traffic')) {
        trafficCalls.push(url);
        return jsonRes({ data: makeTrafficSnapshot(), meta: { request_id: 'r-ngx-tr' } });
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
            version: 'nginx/1.26.2',
            layout: 'conf_d',
            vhosts: [],
            truncated: false,
          },
          meta: { request_id: 'r-ngx' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    // Direct API contract check
    seedSession({ role: 'admin' });
    const trRes = await fetchHostNginxTraffic(NODE_MASTER, { window_secs: 900, probe_upstreams: false });
    expect(trRes.data.summary.total_rps).toBe(5.0);
    expect(trafficCalls.at(-1)).toContain('window_secs=900');
    expect(trafficCalls.at(-1)).toContain('probe_upstreams=false');

    const lgRes = await queryHostNginxLogs(NODE_MASTER, {
      vhost: 'api.conf',
      log_kind: NGINX_LOG_KIND.ACCESS,
      status_class: NGINX_STATUS_CLASS.S5XX,
      search: 'orders',
      limit: 500, // clamped to 200
    });
    expect(lgRes.data.entries).toHaveLength(1);
    expect(logCalls.at(-1)).toContain('status_class=5xx');
    expect(logCalls.at(-1)).toContain('search=orders');
    expect(logCalls.at(-1)).not.toContain('q=');
    expect(logCalls.at(-1)).toContain('limit=200');

    // Adversarial RBAC: custom_policy_only user WITHOUT nginx:read cannot see Traffic & Health toggle
    seedSession({
      role: 'viewer',
      permissions: {
        workspace_id: WS_ID,
        user_id: 'u-no-nginx',
        base_role: 'viewer',
        is_superadmin: false,
        custom_policy_only: true,
        assigned_roles: [],
        grants: [],
        effective_capabilities: [],
      },
    });
    const host = makeHost(NODE_MASTER, 'k8smaster', true);
    const deniedPanel = mount(HostNginxPanel, {
      props: { host, isAdmin: false, workspaceId: WS_ID },
      global: { plugins: [ui] },
    });
    await flushPromises();
    expect(deniedPanel.find('[data-testid="nginx-mode-traffic"]').exists()).toBe(false);
    deniedPanel.unmount();

    // Node-scoped User A WITH nginx:read on k8smaster CAN open Traffic & Health
    seedSession({
      role: 'operator',
      permissions: {
        workspace_id: WS_ID,
        user_id: 'u-user-a',
        base_role: 'operator',
        is_superadmin: false,
        custom_policy_only: true,
        assigned_roles: [],
        grants: [
          {
            effect: GRANT_EFFECT.ALLOW,
            capability: CAPABILITY.NGINX_READ,
            resource_kind: RESOURCE_KIND.NODE,
            resource_id: NODE_MASTER,
          },
        ],
        effective_capabilities: [CAPABILITY.NGINX_READ],
      },
    });
    const panel = mount(HostNginxPanel, {
      props: { host, isAdmin: false, workspaceId: WS_ID },
      global: { plugins: [ui] },
    });
    await flushPromises();
    await panel.find('[data-testid="nginx-mode-traffic"]').trigger('click');
    await flushPromises();

    const traffic = panel.findComponent(HostNginxTrafficPanel);
    expect(traffic.exists()).toBe(true);
    // KPI deck
    expect(traffic.text()).toContain('5.00 req/s');
    expect(traffic.text()).toContain('4.00%');
    expect(traffic.text()).toContain('1 / 2');
    // SSL badges: >30d emerald (45d), 7-30d amber (15d), <7d rose (4d)
    expect(traffic.find('[data-testid="nginx-traffic-ssl-api.conf"]').classes()).toContain('badge-emerald');
    expect(traffic.find('[data-testid="nginx-traffic-ssl-warn-ssl.conf"]').classes()).toContain('badge-amber');
    expect(traffic.find('[data-testid="nginx-traffic-ssl-crit-ssl.conf"]').classes()).toContain('badge-rose');
    // Latency p50/p95/p99 and graceful '--' when null
    expect(traffic.text()).toContain('12.4 ms');
    expect(traffic.text()).toContain('110.5 ms');
    // Upstreams reachable & unreachable pills
    expect(traffic.text()).toContain('127.0.0.1:8080');
    expect(traffic.text()).toContain('127.0.0.1:8081');
    // Top paths accordion toggle
    await traffic.find('[data-testid="nginx-top-paths-toggle-api.conf"]').trigger('click');
    expect(traffic.text()).toContain('/v1/orders');

    // Domain/search input caps & inspectVhostLogs multi-domain vs single-domain prefill
    const domainInput = traffic.find<HTMLInputElement>('[data-testid="nginx-logs-domain-input"]');
    const searchInput = traffic.find<HTMLInputElement>('[data-testid="nginx-logs-search-input"]');
    expect(domainInput.attributes('maxlength')).toBe('255');
    expect(searchInput.attributes('maxlength')).toBe('128');

    // Multi-domain vhost (api.conf) keeps domain filter empty; single-domain (warn-ssl.conf) prefills it
    await traffic.find('[data-testid="nginx-vhost-logs-btn-api.conf"]').trigger('click');
    await flushPromises();
    expect(domainInput.element.value).toBe('');
    await traffic.find('[data-testid="nginx-vhost-logs-btn-warn-ssl.conf"]').trigger('click');
    await flushPromises();
    expect(domainInput.element.value).toBe('warn.example.com');

    // Switching workspace clears logSearch filter as well
    await searchInput.setValue('stale-query');
    await panel.setProps({ workspaceId: WS_ID.replace('aaaaaaaa', 'bbbbbbbb') });
    await flushPromises();
    expect(traffic.find<HTMLInputElement>('[data-testid="nginx-logs-search-input"]').element.value).toBe('');

    // Interactive Redacted Log Explorer: filters 5xx, renders [REDACTED] chip, zero <script> DOM injection
    await traffic.find('[data-testid="nginx-logs-status-5xx"]').trigger('click');
    await flushPromises();
    expect(traffic.find('.redacted-chip').text()).toBe('[REDACTED]');
    expect(traffic.element.querySelectorAll('script')).toHaveLength(0);
    expect(traffic.text()).toContain('<script>alert(1)</script>');

    // Concurrency: in-flight log query aborts cleanly on unmount
    holdLogForever = true;
    await traffic.find('[data-testid="nginx-logs-kind-error"]').trigger('click');
    await nextTick();
    const lastSignal = logSignals.at(-1);
    expect(lastSignal?.aborted).toBe(false);
    panel.unmount();
    expect(lastSignal?.aborted).toBe(true);
  });

  it('5. FleetScheduleMatrixTab filters by visible_kinds & search, renders AutomationView Schedule Matrix tab gated on 4 capabilities, and aborts on unmount', async () => {
    const matrixCalls: AbortSignal[] = [];
    const playbookCalls: string[] = [];
    const deployAppCalls: string[] = [];
    let holdMatrixForever = false;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.includes('/api/v1/automation/schedules/matrix')) {
        if (init?.signal) matrixCalls.push(init.signal);
        if (holdMatrixForever) {
          return new Promise<Response>((_res, reject) => {
            init?.signal?.addEventListener('abort', () =>
              reject(new DOMException('Aborted', 'AbortError')),
            );
          });
        }
        return jsonRes({
          data: makeScheduleMatrix([
            SCHEDULE_SOURCE_KIND.BACKUP_POLICY,
            SCHEDULE_SOURCE_KIND.UPTIME_PROBE,
          ]),
          meta: { request_id: 'r-mat' },
        });
      }
      if (url.includes('/api/v1/automation/playbooks')) {
        playbookCalls.push(url);
        return jsonRes({ data: [], meta: { request_id: 'r-pb' } });
      }
      if (url.includes('/api/v1/deploy/apps')) {
        deployAppCalls.push(url);
        return jsonRes({ data: [], meta: { request_id: 'r-dep' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    seedSession({ role: 'admin' });
    const apiRes = await fetchFleetScheduleMatrix();
    expect(apiRes.data.counts.total).toBe(4);

    // AutomationView shows Schedule Matrix tab for admin / any of the 4 read caps
    const router = createAppRouter(createMemoryHistory());
    await router.push('/automation?tab=schedules');
    await router.isReady();

    const autoWrap = mount(AutomationView, {
      global: { plugins: [router, ui] },
    });
    await flushPromises();

    const tabTexts = autoWrap.findAll('[role="tab"]').map((t) => t.text());
    expect(tabTexts).toContain('Schedule Matrix');

    const matrix = autoWrap.findComponent(FleetScheduleMatrixTab);
    expect(matrix.exists()).toBe(true);
    // Filter pills strictly match visible_kinds (Backup Policies & Uptime Probes present; Host Crons hidden)
    expect(matrix.find(`[data-testid="schedule-kind-${SCHEDULE_SOURCE_KIND.BACKUP_POLICY}"]`).exists()).toBe(true);
    expect(matrix.find(`[data-testid="schedule-kind-${SCHEDULE_SOURCE_KIND.UPTIME_PROBE}"]`).exists()).toBe(true);
    expect(matrix.find(`[data-testid="schedule-kind-${SCHEDULE_SOURCE_KIND.HOST_CRON}"]`).exists()).toBe(false);
    // Truncation banner visible
    expect(matrix.text().toLowerCase()).toContain('truncated');

    // Deep link for Uptime Probe targets /alerts?tab=slo (not slos)
    const links = matrix.findAll('a').map((a) => a.attributes('href') ?? '');
    expect(links.some((href) => href.includes('/alerts?tab=slo') && !href.includes('tab=slos'))).toBe(true);

    // Search filtering narrows schedule entries accurately
    const matrixSearch = matrix.find('input[type="search"]');
    await matrixSearch.setValue('PG16');
    await matrixSearch.trigger('keydown.enter');
    await nextTick();
    expect(matrix.text()).toContain('Nightly PG16 Backup');
    expect(matrix.text()).not.toContain('Gateway HTTPS Probe');
    await matrixSearch.setValue('');
    await matrixSearch.trigger('keydown.enter');
    await nextTick();

    // Filter to Uptime Probes only
    await matrix.find(`[data-testid="schedule-kind-${SCHEDULE_SOURCE_KIND.UPTIME_PROBE}"]`).trigger('click');
    await nextTick();
    expect(matrix.text()).toContain('Gateway HTTPS Probe');
    expect(matrix.text()).not.toContain('Nightly PG16 Backup');

    // Concurrency: pending matrix fetch aborts cleanly on unmount
    holdMatrixForever = true;
    const refreshBtn = autoWrap.findAll('button').find((b) => b.text().trim() === 'Refresh')!;
    await refreshBtn.trigger('click');
    await nextTick();
    const pendingMatrixSignal = matrixCalls.at(-1);
    expect(pendingMatrixSignal?.aborted).toBe(false);
    autoWrap.unmount();
    expect(pendingMatrixSignal?.aborted).toBe(true);
    holdMatrixForever = false;

    // Adversarial RBAC: direct navigation to /automation?tab=schedules for deploy:read-only user hides Schedule Matrix,
    // falls back to first permitted tab (Git Deploy Apps) with zero /playbooks calls, and Refresh refreshes Git Deploy Apps
    seedSession({
      role: 'viewer',
      permissions: {
        workspace_id: WS_ID,
        user_id: 'u-deploy-only',
        base_role: 'viewer',
        is_superadmin: false,
        custom_policy_only: true,
        assigned_roles: [],
        grants: [
          {
            effect: GRANT_EFFECT.ALLOW,
            capability: CAPABILITY.DEPLOY_READ,
            resource_kind: RESOURCE_KIND.WILDCARD,
            resource_id: null,
          },
        ],
        effective_capabilities: [CAPABILITY.DEPLOY_READ],
      },
    });
    playbookCalls.length = 0;
    deployAppCalls.length = 0;
    await router.push('/automation?tab=schedules');
    await router.isReady();
    const restrictedWrap = mount(AutomationView, {
      global: { plugins: [router, ui] },
    });
    await flushPromises();
    const restrictedTabs = restrictedWrap.findAll('[role="tab"]');
    expect(restrictedTabs.map((t) => t.text().trim())).toEqual(['Git Deploy Apps']);
    expect(restrictedWrap.findComponent(FleetScheduleMatrixTab).exists()).toBe(false);
    expect(restrictedTabs[0]?.attributes('aria-selected')).toBe('true');
    expect(playbookCalls).toHaveLength(0);
    const callsBeforeRefresh = deployAppCalls.length;
    const restrictedRefreshBtn = restrictedWrap
      .findAll('button')
      .find((b) => b.text().trim() === 'Refresh')!;
    await restrictedRefreshBtn.trigger('click');
    await flushPromises();
    expect(deployAppCalls.length).toBeGreaterThan(callsBeforeRefresh);
    expect(playbookCalls).toHaveLength(0);
    restrictedWrap.unmount();
  });

  it('6. AlertRuleModal validates Stage-2 escalation (rejects half-configured), serializes create/update/clear payloads accurately, and IncidentsTab shows Escalated badge', async () => {
    seedSession({ role: 'admin' });
    const submittedPayloads: Array<{ method: string; body: Record<string, unknown> }> = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.includes('/api/v1/alerts/rules') && (method === 'POST' || method === 'PUT')) {
        submittedPayloads.push({
          method,
          body: JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>,
        });
        return jsonRes({ data: { id: 'rule-esc-1' }, meta: { request_id: 'r-esc' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    // Create mode: reject mins without channels, then channels without mins, then accept complete Stage-2 escalation
    const createModal = mount(AlertRuleModal, {
      props: { open: true, rule: null, hosts: [] },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    const nameInput = document.body.querySelector<HTMLInputElement>('.rule-dialog input[type="text"]')!;
    nameInput.value = 'CPU Critical Escalation';
    nameInput.dispatchEvent(new Event('input'));
    const minsInput = document.body.querySelector<HTMLInputElement>('[data-testid="rule-escalation-mins-input"]')!;
    const submitBtn = () =>
      document.body.querySelector<HTMLButtonElement>('.rule-dialog button[type="submit"]')!;

    // Half-configured A: mins set (15) without any Stage-2 channel -> validation error & submit disabled
    minsInput.value = '15';
    minsInput.dispatchEvent(new Event('input'));
    await nextTick();
    expect(submitBtn().disabled).toBe(true);
    expect(document.body.querySelector('.rule-dialog .field-err')?.textContent).toMatch(/escalation channel/i);

    // Half-configured B: clear mins, enable Slack Stage-2 channel -> validation error & submit disabled
    minsInput.value = '';
    minsInput.dispatchEvent(new Event('input'));
    const escSlack = document.body.querySelector<HTMLInputElement>('[data-testid="rule-escalation-channel-slack"]')!;
    escSlack.checked = true;
    escSlack.dispatchEvent(new Event('change'));
    await nextTick();
    expect(submitBtn().disabled).toBe(true);
    expect(document.body.querySelector('.rule-dialog .field-err')?.textContent).toMatch(/escalation delay/i);

    // Valid complete config: mins=20 + Slack + Email -> submits exact Stage-2 fields
    minsInput.value = '20';
    minsInput.dispatchEvent(new Event('input'));
    const escEmail = document.body.querySelector<HTMLInputElement>('[data-testid="rule-escalation-channel-email"]')!;
    escEmail.checked = true;
    escEmail.dispatchEvent(new Event('change'));
    await nextTick();
    expect(submitBtn().disabled).toBe(false);

    document.body.querySelector<HTMLFormElement>('.rule-dialog form')!.dispatchEvent(
      new Event('submit', { cancelable: true }),
    );
    await flushPromises();
    expect(submittedPayloads).toHaveLength(1);
    expect(submittedPayloads[0]).toMatchObject({
      method: 'POST',
      body: {
        name: 'CPU Critical Escalation',
        escalation_after_mins: 20,
        escalation_channels: ['slack', 'email'],
      },
    });
    createModal.unmount();

    // Edit mode: hydrates existing Stage-2 escalation, preserves ALL masked objects on save without clearing, then clearing sends null + []
    const existingRule: AlertRuleDto = {
      id: 'rule-esc-edit',
      workspace_id: WS_ID,
      name: 'Existing Escalated Rule',
      metric_name: 'cpu_pct',
      operator: 'gt',
      threshold: 90,
      window_secs: 60,
      severity: 'critical',
      target_scope: {},
      notify_channels: ['webhook'],
      escalation_after_mins: 30,
      escalation_channels: [
        'telegram',
        { kind: 'slack', webhook_url: '****esc-a' },
        { kind: 'slack', webhook_url: '****esc-b' },
      ],
      silenced_until: null,
      enabled: true,
      created_at: '2026-12-12T00:00:00Z',
      updated_at: '2026-12-12T00:00:00Z',
    };
    const editModal = mount(AlertRuleModal, {
      props: { open: true, rule: existingRule, hosts: [] },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await nextTick();
    expect(
      document.body.querySelector<HTMLInputElement>('[data-testid="rule-escalation-mins-input"]')!.value,
    ).toBe('30');
    expect(
      document.body.querySelector<HTMLInputElement>('[data-testid="rule-escalation-channel-telegram"]')!.checked,
    ).toBe(true);
    expect(
      document.body.querySelector<HTMLInputElement>('[data-testid="rule-escalation-channel-slack"]')!.checked,
    ).toBe(true);

    // Save WITHOUT clicking Clear Escalation -> preserves mins and ALL masked escalation channel objects verbatim
    document.body.querySelector<HTMLFormElement>('.rule-dialog form')!.dispatchEvent(
      new Event('submit', { cancelable: true }),
    );
    await flushPromises();
    expect(submittedPayloads[1]).toMatchObject({
      method: 'PUT',
      body: {
        escalation_after_mins: 30,
        escalation_channels: [
          'telegram',
          { kind: 'slack', webhook_url: '****esc-a' },
          { kind: 'slack', webhook_url: '****esc-b' },
        ],
      },
    });

    // Click Clear Escalation -> clears both mins and channels cleanly on next save
    document.body.querySelector<HTMLButtonElement>('[data-testid="rule-escalation-clear-btn"]')!.click();
    await nextTick();
    document.body.querySelector<HTMLFormElement>('.rule-dialog form')!.dispatchEvent(
      new Event('submit', { cancelable: true }),
    );
    await flushPromises();
    expect(submittedPayloads[2]).toMatchObject({
      method: 'PUT',
      body: {
        escalation_after_mins: null,
        escalation_channels: [],
      },
    });
    editModal.unmount();

    // IncidentsTab renders Escalated badge when incident.escalated_at is non-null
    const incidents: IncidentDto[] = [
      {
        id: 'inc-esc-1',
        workspace_id: WS_ID,
        rule_id: 'rule-esc-edit',
        node_id: NODE_MASTER,
        fingerprint: 'fp-1',
        severity: 'critical',
        status: 'open',
        title: 'API 5xx Surge',
        summary: 'Sustained 5xx above threshold.',
        acknowledged_by: null,
        opened_at: '2026-12-12T11:30:00Z',
        resolved_at: null,
        escalated_at: '2026-12-12T11:50:00Z',
      },
      {
        id: 'inc-normal-2',
        workspace_id: WS_ID,
        rule_id: 'rule-2',
        node_id: NODE_WORKER,
        fingerprint: 'fp-2',
        severity: 'warning',
        status: 'open',
        title: 'Normal Warning',
        summary: 'Not escalated yet.',
        acknowledged_by: null,
        opened_at: '2026-12-12T11:55:00Z',
        resolved_at: null,
        escalated_at: null,
      },
    ];
    const incWrap = mount(IncidentsTab, {
      props: {
        incidents,
        hostNames: new Map([[NODE_MASTER, 'k8smaster']]),
        loading: false,
        error: null,
        hasMore: false,
        busyId: null,
        isOperatorOrHigher: true,
        search: '',
        statusFilter: 'all',
        severityFilter: 'all',
        selectedId: 'inc-esc-1',
        rulesCount: 2,
      },
      global: { plugins: [ui], stubs: { RouterLink: true } },
    });
    expect(incWrap.findAll('[data-testid="incident-escalated-badge"]').length).toBeGreaterThanOrEqual(2);
    expect(incWrap.text()).toContain('Escalated');
    expect(incWrap.text()).toContain('Escalated At');
    expect(incWrap.find('[data-testid="incident-item-inc-normal-2"]').text()).not.toContain('Escalated');
    incWrap.unmount();
  });
});
