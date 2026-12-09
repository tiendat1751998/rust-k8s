import { nextTick } from 'vue';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import ui from '@nuxt/ui/vue-plugin';
import { createAppRouter } from '@/router';
import { THEME_MODE, useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import type { NodeMetricPoint, NodeMetricsSummary } from '@/api/telemetry';
import type { WorkspaceSettingsDto } from '@/api/settings';
import CompactSummaryStrip from '@/components/common/CompactSummaryStrip.vue';
import MetricBar from '@/components/common/MetricBar.vue';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import FleetHostMapCard, { HOST_MAP_METRIC } from '@/components/overview/FleetHostMapCard.vue';
import SaturationTrendsCanvas, {
  computePctScaleRange,
} from '@/components/overview/SaturationTrendsCanvas.vue';
import OnboardingChecklistCard from '@/components/overview/OnboardingChecklistCard.vue';
import GeneralSecurityTab from '@/components/settings/GeneralSecurityTab.vue';
import OverviewView from '@/views/OverviewView.vue';
import LoginView from '@/views/LoginView.vue';

const WS_ID = 'aaaaaaaa-1111-4222-8333-444444444444';
const NODE_HEALTHY = '11111111-1111-4222-8333-444444444401';
const NODE_WARN = '11111111-1111-4222-8333-444444444402';
const NODE_CRIT = '11111111-1111-4222-8333-444444444403';
const NODE_OFFLINE = '11111111-1111-4222-8333-444444444404';
const NODE_DEGRADED_LOW = '11111111-1111-4222-8333-444444444405';
const NODE_DEGRADED_CRIT = '11111111-1111-4222-8333-444444444406';

const jsonRes = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });

function makeNode(
  nodeId: string,
  hostname: string,
  overrides: Partial<NodeMetricsSummary> = {},
): NodeMetricsSummary {
  return {
    node_id: nodeId,
    hostname,
    runtime_kind: 'kubernetes',
    status: 'online',
    cpu_pct: 28.4,
    mem_used_bytes: 4 * 1024 ** 3,
    mem_total_bytes: 16 * 1024 ** 3,
    disk_used_bytes: 25 * 1024 ** 3,
    disk_total_bytes: 100 * 1024 ** 3,
    net_rx_bytes_sec: 16_384,
    net_tx_bytes_sec: 8_192,
    load_1m: 0.42,
    tunnel_rtt_ms: 12,
    checked_at: '2026-12-09T04:00:00Z',
    ...overrides,
  };
}

function makeMetricPoint(i: number, cpu = 18 + i * 4): NodeMetricPoint {
  return {
    ts: new Date(Date.UTC(2026, 11, 9, 4, i, 0)).toISOString(),
    cpu_pct: cpu,
    cpu_max_pct: null,
    mem_used_bytes: (2 + i * 0.5) * 1024 ** 3,
    mem_max_bytes: null,
    mem_total_bytes: 16 * 1024 ** 3,
    disk_used_bytes: (20 + i) * 1024 ** 3,
    disk_total_bytes: 100 * 1024 ** 3,
    net_rx_bytes_sec: 8_192 + i * 1_024,
    net_tx_bytes_sec: 4_096 + i * 512,
    load_1m: 0.5,
    sample_count: 1,
  };
}

function makeSettings(overrides: Partial<WorkspaceSettingsDto> = {}): WorkspaceSettingsDto {
  return {
    workspace_id: WS_ID,
    name: 'Beszel Ops',
    x25519_public_key: null,
    webhook_url: null,
    webhook_secret_masked: null,
    telegram_bot_token_masked: null,
    telegram_chat_id: null,
    require_mfa: true,
    require_four_eyes: false,
    slo_target_pct: 99.95,
    slo_window_days: 30,
    retention: { raw_metrics_days: 14, metrics_1m_days: 90, audit_events_days: 365 },
    ...overrides,
  };
}

describe('UI v6 Beszel x Datadog Observability Hub', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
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
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    document.body.innerHTML = '';
  });

  it('FleetHostMapCard classifies thermal posture across CPU/Mem/Disk/RTT, switches metrics, emits inspect, and handles empty/loading/unmeasured states', async () => {
    expect(HOST_MAP_METRIC).toEqual({
      CPU: 'cpu',
      MEM: 'mem',
      DISK: 'disk',
      RTT: 'rtt',
    });

    const nodes: NodeMetricsSummary[] = [
      makeNode(NODE_HEALTHY, 'prod-k8s-01', {
        runtime_kind: 'kubernetes',
        cpu_pct: 22.0,
        mem_used_bytes: 15 * 1024 ** 3,
        mem_total_bytes: 16 * 1024 ** 3, // 93.75% -> critical on MEM
        disk_used_bytes: 76 * 1024 ** 3,
        disk_total_bytes: 100 * 1024 ** 3, // 76% -> warning on DISK
        tunnel_rtt_ms: 14, // <80ms -> healthy on RTT
      }),
      makeNode(NODE_WARN, 'docker-edge-02', {
        runtime_kind: 'docker',
        cpu_pct: 74.5, // warning on CPU
        mem_used_bytes: 4 * 1024 ** 3,
        mem_total_bytes: 16 * 1024 ** 3, // 25% -> healthy on MEM
        disk_used_bytes: 35 * 1024 ** 3,
        disk_total_bytes: 100 * 1024 ** 3, // 35% -> healthy on DISK
        tunnel_rtt_ms: 120, // 80-200ms -> warning on RTT
      }),
      makeNode(NODE_CRIT, 'swarm-db-03', {
        runtime_kind: 'docker_swarm',
        cpu_pct: 92.3, // danger on CPU
        mem_used_bytes: 12 * 1024 ** 3,
        mem_total_bytes: 16 * 1024 ** 3, // 75% -> warning on MEM
        disk_used_bytes: 95 * 1024 ** 3,
        disk_total_bytes: 100 * 1024 ** 3, // 95% -> danger on DISK
        tunnel_rtt_ms: 245, // >200ms -> danger on RTT
      }),
      makeNode(NODE_OFFLINE, 'bare-off-04', {
        runtime_kind: 'bare_metal',
        status: 'offline',
        cpu_pct: null,
        mem_used_bytes: null,
        mem_total_bytes: null,
        disk_used_bytes: null,
        disk_total_bytes: null,
        tunnel_rtt_ms: null,
      }),
      makeNode(NODE_DEGRADED_LOW, 'k8s-deg-05', {
        runtime_kind: 'kubernetes',
        status: 'degraded',
        cpu_pct: 28.0,
        mem_used_bytes: 4 * 1024 ** 3,
        mem_total_bytes: 16 * 1024 ** 3,
        disk_used_bytes: 20 * 1024 ** 3,
        disk_total_bytes: 100 * 1024 ** 3,
        tunnel_rtt_ms: 15,
      }),
      makeNode(NODE_DEGRADED_CRIT, 'k8s-deg-hot-06', {
        runtime_kind: 'kubernetes',
        status: 'degraded',
        cpu_pct: 94.0,
        mem_used_bytes: 4 * 1024 ** 3,
        mem_total_bytes: 16 * 1024 ** 3,
        disk_used_bytes: 20 * 1024 ** 3,
        disk_total_bytes: 100 * 1024 ** 3,
        tunnel_rtt_ms: -5, // negative RTT boundary -> unmeasured '--' / offline slate
      }),
    ];

    const wrapper = mount(FleetHostMapCard, {
      props: { nodes, loading: false },
    });

    // CPU active by default: healthy, warning, danger, offline, degraded-low->warning, degraded-crit->danger
    const tiles = () => wrapper.findAll('[data-testid="host-map-tile"]');
    expect(tiles()).toHaveLength(6);
    expect(tiles().map((t) => t.attributes('data-posture'))).toEqual([
      'healthy',
      'warning',
      'danger',
      'offline',
      'warning',
      'danger',
    ]);
    expect(tiles()[4].classes()).toContain('is-warning');
    expect(tiles()[4].classes()).not.toContain('is-offline');
    expect(tiles()[4].find('.dot-warning').exists()).toBe(true);
    expect(tiles()[4].find('.dot-neutral').exists()).toBe(false);
    expect(tiles()[5].classes()).toContain('is-danger');
    expect(tiles()[5].classes()).not.toContain('is-offline');
    expect(tiles()[5].find('.dot-danger').exists()).toBe(true);

    // Each tile carries 3 Beszel mini-bars (CPU, MEM, DISK)
    expect(tiles()[0].findAll('[role="meter"]')).toHaveLength(3);
    expect(tiles()[3].text()).toContain('--');

    // Switch metric -> MEM
    await wrapper.find(`[data-testid="host-map-metric-${HOST_MAP_METRIC.MEM}"]`).trigger('click');
    expect(tiles().map((t) => t.attributes('data-posture'))).toEqual([
      'danger',
      'healthy',
      'warning',
      'offline',
      'warning',
      'warning',
    ]);

    // Switch metric -> DISK
    await wrapper.find(`[data-testid="host-map-metric-${HOST_MAP_METRIC.DISK}"]`).trigger('click');
    expect(tiles().map((t) => t.attributes('data-posture'))).toEqual([
      'warning',
      'healthy',
      'danger',
      'offline',
      'warning',
      'warning',
    ]);

    // Switch metric -> RTT (negative RTT -5 renders -- and offline slate)
    await wrapper.find(`[data-testid="host-map-metric-${HOST_MAP_METRIC.RTT}"]`).trigger('click');
    expect(tiles().map((t) => t.attributes('data-posture'))).toEqual([
      'healthy',
      'warning',
      'danger',
      'offline',
      'warning',
      'offline',
    ]);
    expect(tiles()[0].text()).toContain('14 ms');
    expect(tiles()[5].text()).toContain('--');

    // Click tile emits inspect(node)
    await tiles()[1].trigger('click');
    const emitted = wrapper.emitted('inspect');
    expect(emitted).toHaveLength(1);
    expect((emitted?.[0]?.[0] as NodeMetricsSummary).node_id).toBe(NODE_WARN);

    // Loading state when empty
    await wrapper.setProps({ nodes: [], loading: true });
    expect(wrapper.find('[aria-busy="true"]').exists()).toBe(true);

    // Empty state when loaded with 0 nodes
    await wrapper.setProps({ nodes: [], loading: false });
    expect(wrapper.find('.empty-panel').exists()).toBe(true);

    wrapper.unmount();
  });

  it('SaturationTrendsCanvas computes auto-headroom percentage scales, draws 4 gradient area series, and toggles clickable legend series', async () => {
    // Boundary & adversarial scale checks
    expect(computePctScaleRange(null, null, null)).toEqual([0, 35]);
    expect(computePctScaleRange(null, null, undefined)).toEqual([0, 35]);
    expect(computePctScaleRange(null, 0, Number.NaN)).toEqual([0, 35]);
    expect(computePctScaleRange(null, 0, -5)).toEqual([0, 35]);
    expect(computePctScaleRange(null, 0, 0)).toEqual([0, 35]);
    expect(computePctScaleRange(null, 0, 18)).toEqual([0, 35]);
    expect(computePctScaleRange(null, 0, 22.9)).toEqual([0, 40]);
    expect(computePctScaleRange(null, 0, 52)).toEqual([0, 80]);
    expect(computePctScaleRange(null, 0, 78)).toEqual([0, 100]);
    expect(computePctScaleRange(null, 0, 130)).toEqual([0, 100]);

    let gradientCalls = 0;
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

    document.documentElement.style.setProperty('--chart-cpu', '#38bdf8');
    document.documentElement.style.setProperty('--chart-mem', '#10b981');
    document.documentElement.style.setProperty('--chart-disk', '#f59e0b');
    document.documentElement.style.setProperty('--chart-net', '#2dd4bf');

    try {
      const pts = [0, 1, 2, 3].map((i) => makeMetricPoint(i, 16 + i * 3));
      const wrap = mount(SaturationTrendsCanvas, {
        props: {
          points: pts,
          connectedAgents: 3,
          tunnelHealthy: true,
          avgRttMs: 9,
          range: '15m',
          ranges: ['15m', '1h', '6h', '24h'],
        },
        attachTo: document.body,
      });
      await flushPromises();

      // All 4 series gradients rendered
      expect(gradientCalls).toBeGreaterThanOrEqual(4);

      // Legend items are interactive toggle buttons preserving exact readable labels
      const legendBtns = wrap.findAll('.trends-legend button.legend-toggle-btn');
      expect(legendBtns).toHaveLength(4);
      for (const btn of legendBtns) {
        expect(btn.attributes('aria-pressed')).toBe('true');
      }
      expect(wrap.find('.trends-legend').text()).toContain('CPU');
      expect(wrap.find('.trends-legend').text()).toContain('Mem');
      expect(wrap.find('.trends-legend').text()).toContain('Disk');
      expect(wrap.find('.trends-legend').text()).toContain('Net');

      // Toggle series off -> on idempotently
      await legendBtns[0].trigger('click');
      expect(legendBtns[0].attributes('aria-pressed')).toBe('false');
      await legendBtns[2].trigger('click');
      expect(legendBtns[2].attributes('aria-pressed')).toBe('false');
      await legendBtns[0].trigger('click');
      expect(legendBtns[0].attributes('aria-pressed')).toBe('true');

      // Theme switch + compact true -> false rebuild keeps visibility synced in rebuilt uPlot & DOM
      const app = useAppStore();
      app.setTheme(THEME_MODE.LIGHT);
      await flushPromises();
      expect(legendBtns[2].attributes('aria-pressed')).toBe('false');

      const beforeCompactOn = gradientCalls;
      await wrap.setProps({ compact: true });
      await flushPromises();
      expect(wrap.find('.u-wrap').attributes('style')).toContain('height: 128px');
      expect(legendBtns[2].attributes('aria-pressed')).toBe('false');
      expect(gradientCalls - beforeCompactOn).toBe(3);

      const beforeCompactOff = gradientCalls;
      await wrap.setProps({ compact: false });
      await flushPromises();
      expect(wrap.find('.u-wrap').attributes('style')).toContain('height: 184px');
      expect(legendBtns[2].attributes('aria-pressed')).toBe('false');
      expect(gradientCalls - beforeCompactOff).toBe(3);

      await legendBtns[2].trigger('click');
      expect(legendBtns[2].attributes('aria-pressed')).toBe('true');

      wrap.unmount();
    } finally {
      ctxSpy.mockRestore();
      document.documentElement.style.removeProperty('--chart-cpu');
      document.documentElement.style.removeProperty('--chart-mem');
      document.documentElement.style.removeProperty('--chart-disk');
      document.documentElement.style.removeProperty('--chart-net');
    }
  });

  it('CompactSummaryStrip resolves explicit and auto-derived data-accent attributes and MetricBar maps Beszel gradient tones', async () => {
    const strip = mount(CompactSummaryStrip, {
      props: {
        items: [
          { key: 'explicit', label: 'Throughput', value: '12 MB/s', accent: 'teal', sparkline: [2, 5, 4, 8] },
          { key: 'err', label: 'Alerts', value: 2, tone: 'danger' },
          { key: 'warn', label: 'Degraded', value: 1, tone: 'warning' },
          { key: 'outage', label: 'Nodes Online', value: '0 / 4', tone: 'danger', accent: 'emerald' },
          { key: 'degraded_strip', label: 'Nodes Partial', value: '2 / 4', tone: 'warning', accent: 'emerald' },
          { key: 'ok', label: 'Healthy', value: '4 / 4', tone: 'success' },
          { key: 'ratio', label: 'Coverage', value: '100%', tone: 'neutral', ratio: 100, ratioTone: 'emerald' },
          { key: 'def', label: 'Avg CPU', value: '24%', tone: 'neutral' },
        ],
      },
    });

    const items = strip.findAll('.summary-item');
    expect(items.map((el) => el.attributes('data-accent'))).toEqual([
      'teal',
      'rose',
      'amber',
      'rose',
      'amber',
      'emerald',
      'emerald',
      'sky',
    ]);
    expect(items[0].find('svg.summary-spark.spark-teal').exists()).toBe(true);
    strip.unmount();

    const bar = mount(MetricBar, { props: { value: 40, tone: 'emerald' } });
    expect(bar.find('.metric-bar-root').classes()).toContain('tone-emerald');
    await bar.setProps({ tone: 'teal' });
    expect(bar.find('.metric-bar-root').classes()).toContain('tone-teal');
    await bar.setProps({ tone: 'auto', value: 69.9 });
    expect(bar.find('.metric-bar-root').classes()).toContain('tone-sky');
    await bar.setProps({ tone: 'auto', value: 70 });
    expect(bar.find('.metric-bar-root').classes()).toContain('tone-warning');
    await bar.setProps({ tone: 'auto', value: 90 });
    expect(bar.find('.metric-bar-root').classes()).toContain('tone-danger');
    bar.unmount();
  });

  it('OverviewView wires observability deck (Trends + FleetHostMapCard), vivid strip accents, differentiated table MetricBar tones, and tile inspect drawer', async () => {
    useAuthStore().setSession('jwt-op', {
      id: 'u-op',
      email: 'op@local',
      display_name: 'Operator',
      role: 'operator',
      workspace_id: WS_ID,
      totp_enabled: true,
      workspaces: [{ id: WS_ID, name: 'Primary Ops', role: 'operator' }],
    });
    const router = createAppRouter(createMemoryHistory());
    await router.push('/');
    await router.isReady();

    let openAlertItems: { id: string }[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/api/v1/metrics/overview')) {
        return jsonRes({
          data: {
            total_nodes: 2,
            online_nodes: 2,
            degraded_nodes: 0,
            offline_nodes: 0,
            avg_cpu_pct: 34.0,
            total_mem_used_bytes: 8 * 1024 ** 3,
            total_mem_total_bytes: 32 * 1024 ** 3,
            checked_at: '2026-12-09T04:00:00Z',
            nodes: [
              makeNode(NODE_HEALTHY, 'k8s-alpha-01', {
                cpu_pct: 32.0,
                mem_used_bytes: 4 * 1024 ** 3,
                mem_total_bytes: 16 * 1024 ** 3, // 25% -> emerald
                disk_used_bytes: 30 * 1024 ** 3,
                disk_total_bytes: 100 * 1024 ** 3, // 30% -> teal
              }),
              makeNode(NODE_WARN, 'k8s-beta-02', {
                cpu_pct: 36.0,
                mem_used_bytes: 13 * 1024 ** 3,
                mem_total_bytes: 16 * 1024 ** 3, // 81.25% -> auto (warning)
                disk_used_bytes: 92 * 1024 ** 3,
                disk_total_bytes: 100 * 1024 ** 3, // 92% -> auto (danger)
              }),
            ],
          },
          meta: { request_id: 'r-ov' },
        });
      }
      if (url.includes('/api/v1/metrics/nodes/')) {
        return jsonRes({
          data: {
            node_id: NODE_HEALTHY,
            range: '15m',
            source_table: 'node_metrics_raw',
            tier: 'raw',
            points: [makeMetricPoint(0, 20), makeMetricPoint(1, 32)],
          },
          meta: { request_id: 'r-ser' },
        });
      }
      if (url.includes('/api/v1/incidents')) {
        return jsonRes({ data: openAlertItems, meta: { request_id: 'r-inc' } });
      }
      if (url.includes('/readyz')) {
        return jsonRes({ status: 'ready', checks: { postgres: 'ok', tunnel_hub: 'ok' }, stale: false });
      }
      return jsonRes({ data: { items: [] }, meta: { request_id: 'r-x' } });
    });

    const ovWrap = mount(OverviewView, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // Vivid summary accents: emerald, sky, sky, teal, emerald
    expect(ovWrap.findAll('.summary-item').map((el) => el.attributes('data-accent'))).toEqual([
      'emerald',
      'sky',
      'sky',
      'teal',
      'emerald',
    ]);

    // Observability deck hosts both SaturationTrendsCanvas and FleetHostMapCard
    const deck = ovWrap.find('.overview-observability-deck');
    expect(deck.exists()).toBe(true);
    expect(deck.findComponent(SaturationTrendsCanvas).exists()).toBe(true);
    expect(deck.findComponent(FleetHostMapCard).exists()).toBe(true);

    // Differentiated Beszel tones in healthy row vs warning/danger escalation in loaded row
    const rows = ovWrap.findAll('table.operational-table tbody tr');
    const healthyMeters = rows[0].findAll('.metric-bar-root');
    expect(healthyMeters[0].classes()).toContain('tone-sky');
    expect(healthyMeters[1].classes()).toContain('tone-emerald');
    expect(healthyMeters[2].classes()).toContain('tone-teal');

    const loadedMeters = rows[1].findAll('.metric-bar-root');
    expect(loadedMeters[0].classes()).toContain('tone-sky');
    expect(loadedMeters[1].classes()).toContain('tone-warning');
    expect(loadedMeters[2].classes()).toContain('tone-danger');

    // Clicking a FleetHostMapCard tile opens NodeDiagnosticsDrawer
    await deck.findAll('[data-testid="host-map-tile"]')[0].trigger('click');
    await flushPromises();
    expect(document.body.querySelector('.drawer-panel')).not.toBeNull();

    // Refresh with firing alert flips 5th summary tile accent to rose
    openAlertItems = [{ id: 'inc-1' }];
    await ovWrap.find('[data-testid="overview-refresh-btn"]').trigger('click');
    await flushPromises();
    expect(ovWrap.findAll('.summary-item')[4].attributes('data-accent')).toBe('rose');

    ovWrap.unmount();
  });

  it('GeneralSecurityTab binds semantic data-accent on rail icons and colored retention badges, while OnboardingChecklistCard & LoginView keep contracts', async () => {
    const genWrap = mount(GeneralSecurityTab, {
      props: { isAdmin: true, settings: makeSettings() },
      global: { plugins: [ui] },
    });
    await nextTick();

    const icons = genWrap.findAll('.split-section .settings-card-icon');
    expect(icons).toHaveLength(5);
    expect(icons.slice(0, 4).map((el) => el.attributes('data-accent'))).toEqual([
      'sky',
      'emerald',
      'amber',
      'teal',
    ]);
    expect(icons[4].attributes('data-accent')).toBe('sky');

    const retBadges = genWrap.findAll('.retention-pills .badge');
    expect(retBadges).toHaveLength(3);
    expect(retBadges[0].classes()).toContain('badge-sky');
    expect(retBadges[1].classes()).toContain('badge-teal');
    expect(retBadges[2].classes()).toContain('badge-emerald');
    genWrap.unmount();

    const auth = useAuthStore();
    auth.setSession('jwt-adm', {
      id: 'u-adm',
      email: 'adm@local',
      display_name: 'Admin',
      role: 'admin',
      workspace_id: WS_ID,
      totp_enabled: true,
    });
    const router = createAppRouter(createMemoryHistory());
    await router.push('/login');
    await router.isReady();

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/healthz')) return jsonRes({ status: 'ok' });
      if (url.includes('/readyz')) return jsonRes({ status: 'ready', checks: { postgres: 'ok', tunnel_hub: 'ok' }, stale: false });
      return jsonRes({ data: [], meta: { request_id: 'r' } });
    });

    const obWrap = mount(OnboardingChecklistCard, {
      props: { totalNodes: 1, hasAlertRuleOrChannel: false, hasBackupPolicy: false, ready: true },
      global: { plugins: [router, ui] },
    });
    expect(obWrap.find('.step-index-pill.is-complete').exists()).toBe(true);
    expect(obWrap.findAll('.step-index-pill').length).toBe(4);
    obWrap.unmount();

    const loginWrap = mount(LoginView, { global: { plugins: [router, ui] } });
    await flushPromises();
    expect(loginWrap.findAll('.capability-badge')).toHaveLength(4);
    loginWrap.unmount();
  });

  it('SaturationTrendsCanvas renders 4 .u-cursor-pt DOM dots with zero canvas Path2D.arc calls, tracks hover tooltip, pins/unpins via click and Escape, and handles null/hidden/shrink edge cases', async () => {
    let arcCalls = 0;
    const origPath2D = globalThis.Path2D;
    vi.stubGlobal(
      'Path2D',
      class TrackedPath2D extends origPath2D {
        arc(...args: Parameters<Path2D['arc']>) {
          arcCalls += 1;
          return super.arc(...args);
        }
      },
    );

    document.documentElement.style.setProperty('--chart-cpu', '#38bdf8');
    document.documentElement.style.setProperty('--chart-mem', '#10b981');
    document.documentElement.style.setProperty('--chart-disk', '#f59e0b');
    document.documentElement.style.setProperty('--chart-net', '#2dd4bf');
    document.documentElement.style.setProperty('--surface-2', '#132038');

    try {
      const pts: NodeMetricPoint[] = [
        {
          ts: new Date(Date.UTC(2026, 11, 9, 4, 0, 0)).toISOString(),
          cpu_pct: 12.5,
          cpu_max_pct: null,
          mem_used_bytes: 4 * 1024 ** 3, // 25.0%
          mem_max_bytes: null,
          mem_total_bytes: 16 * 1024 ** 3,
          disk_used_bytes: 30 * 1024 ** 3, // 30.0%
          disk_total_bytes: 100 * 1024 ** 3,
          net_rx_bytes_sec: 10_240,
          net_tx_bytes_sec: 5_120, // 15.0 KiB/s
          load_1m: 0.3,
          sample_count: 1,
        },
        {
          ts: new Date(Date.UTC(2026, 11, 9, 4, 1, 0)).toISOString(),
          cpu_pct: 48.2,
          cpu_max_pct: null,
          mem_used_bytes: 8 * 1024 ** 3, // 50.0%
          mem_max_bytes: null,
          mem_total_bytes: 16 * 1024 ** 3,
          disk_used_bytes: 42 * 1024 ** 3, // 42.0%
          disk_total_bytes: 100 * 1024 ** 3,
          net_rx_bytes_sec: 20_480,
          net_tx_bytes_sec: 10_240, // 30.0 KiB/s
          load_1m: 0.6,
          sample_count: 1,
        },
        {
          ts: new Date(Date.UTC(2026, 11, 9, 4, 2, 0)).toISOString(),
          cpu_pct: 71.4,
          cpu_max_pct: null,
          mem_used_bytes: 12 * 1024 ** 3, // 75.0%
          mem_max_bytes: null,
          mem_total_bytes: 16 * 1024 ** 3,
          disk_used_bytes: 55 * 1024 ** 3, // 55.0%
          disk_total_bytes: 100 * 1024 ** 3,
          net_rx_bytes_sec: null,
          net_tx_bytes_sec: null, // '--' null boundary
          load_1m: 0.9,
          sample_count: 1,
        },
      ];

      const wrap = mount(SaturationTrendsCanvas, {
        props: {
          points: pts,
          connectedAgents: 3,
          tunnelHealthy: true,
          avgRttMs: 11,
          range: '15m',
          ranges: ['15m', '1h', '6h', '24h'],
        },
        attachTo: document.body,
      });
      await flushPromises();

      // 1. All 4 uPlot cursor intersection DOM dots exist while canvas Path2D.arc stays 0
      const over = wrap.find('.u-over').element as HTMLElement;
      expect(over).toBeTruthy();
      expect(over.querySelectorAll('.u-cursor-pt').length).toBeGreaterThanOrEqual(4);
      expect(arcCalls).toBe(0);

      // Tooltip hidden before hover; legend initially shows latest point (point 2: 71.4%)
      expect(wrap.find('[data-testid="trends-chart-tooltip"]').exists()).toBe(false);
      expect(wrap.find('.trends-legend').text()).toContain('71.4%');

      // 2. Hover left edge (point 0) -> tooltip appears with exact formatted values & legend updates dynamically
      over.dispatchEvent(new MouseEvent('mousemove', { clientX: 2, clientY: 60, bubbles: true }));
      await nextTick();
      const tooltip = () => wrap.find('[data-testid="trends-chart-tooltip"]');
      expect(tooltip().exists()).toBe(true);
      expect(tooltip().classes()).not.toContain('is-pinned');
      expect(tooltip().text()).toContain('12.5%');
      expect(tooltip().text()).toContain('25.0%');
      expect(tooltip().text()).toContain('30.0%');
      expect(tooltip().text()).toContain('15.0 KiB/s');
      expect(tooltip().text()).toContain('Click point to pin');
      expect(wrap.find('.trends-legend').text()).toContain('12.5%');

      // 3. Click (mousedown + mouseup button 0) on .u-over pins tooltip & resists mouseleave
      over.dispatchEvent(new MouseEvent('mousedown', { button: 0, clientX: 2, clientY: 60, bubbles: true }));
      over.dispatchEvent(new MouseEvent('mouseup', { button: 0, clientX: 2, clientY: 60, bubbles: true }));
      await nextTick();
      expect(tooltip().exists()).toBe(true);
      expect(tooltip().classes()).toContain('is-pinned');
      expect(tooltip().text()).toContain('Pinned');
      expect(tooltip().text()).toContain('Click to release');

      over.dispatchEvent(new MouseEvent('mouseleave', { bubbles: false }));
      await nextTick();
      expect(tooltip().exists()).toBe(true);
      expect(tooltip().classes()).toContain('is-pinned');

      // 4. Toggling Disk off hides Disk row in tooltip; toggling all off renders cleanly
      const legendBtns = wrap.findAll('.trends-legend button.legend-toggle-btn');
      await legendBtns[2].trigger('click'); // hide Disk
      expect(tooltip().text()).not.toContain('30.0%');
      expect(tooltip().text()).toContain('CPU');
      await legendBtns[0].trigger('click');
      await legendBtns[1].trigger('click');
      await legendBtns[3].trigger('click');
      expect(tooltip().exists()).toBe(true);
      expect(tooltip().text()).toContain('All series hidden');
      // Restore all series
      for (const btn of legendBtns) {
        await btn.trigger('click');
      }

      // 5. Second click releases pin; mouseleave then dismisses tooltip & restores latest legend readout
      over.dispatchEvent(new MouseEvent('mousedown', { button: 0, clientX: 2, clientY: 60, bubbles: true }));
      over.dispatchEvent(new MouseEvent('mouseup', { button: 0, clientX: 2, clientY: 60, bubbles: true }));
      await nextTick();
      expect(tooltip().exists()).toBe(true);
      expect(tooltip().classes()).not.toContain('is-pinned');
      expect(tooltip().text()).not.toContain('Pinned');

      over.dispatchEvent(new MouseEvent('mouseleave', { bubbles: false }));
      await nextTick();
      expect(tooltip().exists()).toBe(false);
      expect(wrap.find('.trends-legend').text()).toContain('71.4%');

      // 6. Hover right edge (point 2 with null network) -> flips left, formats '--' cleanly, pin -> Escape releases & unlocks hover
      const overWidth = parseFloat(over.style.width) || 520;
      over.dispatchEvent(new MouseEvent('mousemove', { clientX: Math.max(10, overWidth - 2), clientY: 60, bubbles: true }));
      await nextTick();
      expect(tooltip().exists()).toBe(true);
      expect(tooltip().classes()).toContain('is-flipped');
      expect(tooltip().text()).toContain('71.4%');
      expect(tooltip().text()).toContain('--');
      const cursorPts = Array.from(over.querySelectorAll<HTMLElement>('.u-cursor-pt'));
      expect(cursorPts.every((pt) => pt.style.borderWidth === '2px' && pt.style.borderColor.length > 0)).toBe(true);

      over.dispatchEvent(new MouseEvent('mousedown', { button: 0, clientX: Math.max(10, overWidth - 2), clientY: 60, bubbles: true }));
      over.dispatchEvent(new MouseEvent('mouseup', { button: 0, clientX: Math.max(10, overWidth - 2), clientY: 60, bubbles: true }));
      await nextTick();
      expect(tooltip().classes()).toContain('is-pinned');

      // Escape while pinned stops propagation to bubbling window listeners (e.g. SlideOverDrawer)
      const bubbleEscapeSpy = vi.fn();
      window.addEventListener('keydown', bubbleEscapeSpy);
      try {
        const escEv = new KeyboardEvent('keydown', { key: 'Escape', cancelable: true });
        window.dispatchEvent(escEv);
        await nextTick();
        expect(escEv.defaultPrevented).toBe(true);
        expect(bubbleEscapeSpy).not.toHaveBeenCalled();
        expect(tooltip().exists()).toBe(false);

        // Second Escape (now unpinned) reaches bubbling window listeners cleanly
        window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', cancelable: true }));
        expect(bubbleEscapeSpy).toHaveBeenCalledTimes(1);
      } finally {
        window.removeEventListener('keydown', bubbleEscapeSpy);
      }

      // Hover after Escape works immediately (proves uPlot cursor._lock was unlocked)
      over.dispatchEvent(new MouseEvent('mousemove', { clientX: 2, clientY: 60, bubbles: true }));
      await nextTick();
      expect(tooltip().exists()).toBe(true);
      expect(tooltip().classes()).not.toContain('is-pinned');

      // 6b. Outside-left mouseup (both near -40 snapped by uPlot and far -400) after mousedown inside .u-over must NOT stick cursor._lock
      for (const outsideLeftX of [-40, -400]) {
        over.dispatchEvent(new MouseEvent('mousedown', { button: 0, clientX: 20, clientY: 60, bubbles: true }));
        document.dispatchEvent(new MouseEvent('mouseup', { button: 0, clientX: outsideLeftX, clientY: 60, bubbles: true }));
        await nextTick();
        expect(tooltip().exists()).toBe(false);
        over.dispatchEvent(new MouseEvent('mousemove', { clientX: 2, clientY: 60, bubbles: true }));
        await nextTick();
        expect(tooltip().exists()).toBe(true);
        expect(tooltip().classes()).not.toContain('is-pinned');
      }

      // 6c. Outside-right mouseup (both near +120 and far +400) after mousedown inside .u-over must NOT leave off-canvas pinned tooltip or stuck lock
      for (const outsideRightX of [overWidth + 120, overWidth + 400]) {
        over.dispatchEvent(new MouseEvent('mousedown', { button: 0, clientX: 20, clientY: 60, bubbles: true }));
        document.dispatchEvent(new MouseEvent('mouseup', { button: 0, clientX: outsideRightX, clientY: 60, bubbles: true }));
        await nextTick();
        expect(tooltip().exists()).toBe(false);
        over.dispatchEvent(new MouseEvent('mousemove', { clientX: 2, clientY: 60, bubbles: true }));
        await nextTick();
        expect(tooltip().exists()).toBe(true);
        expect(tooltip().classes()).not.toContain('is-pinned');
      }

      // 6d. Scrolling page after pinning + live setData poll must preserve pinned tooltip (stale mouseup dedup)
      over.dispatchEvent(new MouseEvent('mousedown', { button: 0, clientX: 2, clientY: 60, bubbles: true }));
      over.dispatchEvent(new MouseEvent('mouseup', { button: 0, clientX: 2, clientY: 60, bubbles: true }));
      await nextTick();
      expect(tooltip().classes()).toContain('is-pinned');
      expect(tooltip().text()).toContain('Pinned');

      const origRect = over.getBoundingClientRect();
      const rectSpy = vi.spyOn(over, 'getBoundingClientRect').mockReturnValue({
        ...origRect,
        top: origRect.top - 240,
        bottom: origRect.bottom - 240,
        y: origRect.y - 240,
      } as DOMRect);
      try {
        await wrap.setProps({ points: [...pts, makeMetricPoint(3, 55.0)] });
        await flushPromises();
        expect(tooltip().exists()).toBe(true);
        expect(tooltip().classes()).toContain('is-pinned');
        expect(tooltip().text()).toContain('Pinned');
      } finally {
        rectSpy.mockRestore();
      }
      window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', cancelable: true }));
      await nextTick();
      expect(tooltip().exists()).toBe(false);
      await wrap.setProps({ points: pts });
      await flushPromises();

      // 6e. In-place points shrink (3 -> 2) while pinned at index 2 resets activeIdx & isPinned cleanly
      over.dispatchEvent(new MouseEvent('mousedown', { button: 0, clientX: Math.max(10, overWidth - 2), clientY: 60, bubbles: true }));
      over.dispatchEvent(new MouseEvent('mouseup', { button: 0, clientX: Math.max(10, overWidth - 2), clientY: 60, bubbles: true }));
      await nextTick();
      expect(tooltip().classes()).toContain('is-pinned');
      expect(tooltip().text()).toContain('71.4%');
      await wrap.setProps({ points: pts.slice(0, 2) });
      await flushPromises();
      expect(tooltip().exists()).toBe(false);
      // Subsequent hover on shrunk 2-point series still works
      over.dispatchEvent(new MouseEvent('mousemove', { clientX: 2, clientY: 60, bubbles: true }));
      await nextTick();
      expect(tooltip().exists()).toBe(true);
      expect(tooltip().text()).toContain('12.5%');
      expect(tooltip().classes()).not.toContain('is-pinned');

      // 7. Theme/compact rebuild & shrinking below 2 samples resets tooltip cleanly without runtime <style>
      const app = useAppStore();
      app.setTheme(THEME_MODE.LIGHT);
      await flushPromises();
      expect(tooltip().exists()).toBe(false);
      expect(document.head.querySelectorAll('style')).toHaveLength(0);

      await wrap.setProps({ points: [pts[0]] });
      await flushPromises();
      expect(tooltip().exists()).toBe(false);

      wrap.unmount();
      // Dispatching Escape after unmount must not throw (listener cleaned up)
      expect(() => window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }))).not.toThrow();
    } finally {
      document.documentElement.style.removeProperty('--chart-cpu');
      document.documentElement.style.removeProperty('--chart-mem');
      document.documentElement.style.removeProperty('--chart-disk');
      document.documentElement.style.removeProperty('--chart-net');
      document.documentElement.style.removeProperty('--surface-2');
    }
  });

  it('FleetHostMapCard avoids nested scroll capture for <= 12 nodes, enables .is-scrollable-fleet for > 12 nodes, and SlideOverDrawer guards scroll containment', async () => {
    const makeFleet = (count: number): NodeMetricsSummary[] =>
      Array.from({ length: count }, (_, idx) =>
        makeNode(`11111111-1111-4222-8333-4444444400${String(idx + 1).padStart(2, '0')}`, `host-${idx + 1}`),
      );

    const wrap = mount(FleetHostMapCard, {
      props: { nodes: makeFleet(3), loading: false },
    });
    expect(wrap.find('.hostmap-body').classes()).not.toContain('is-scrollable-fleet');

    await wrap.setProps({ nodes: makeFleet(12) });
    expect(wrap.find('.hostmap-body').classes()).not.toContain('is-scrollable-fleet');

    await wrap.setProps({ nodes: makeFleet(13) });
    expect(wrap.find('.hostmap-body').classes()).toContain('is-scrollable-fleet');
    wrap.unmount();

    const drawer = mount(SlideOverDrawer, {
      props: { open: true, title: 'Scroll Guard Check' },
      attachTo: document.body,
    });
    await nextTick();
    const drawerBody = document.body.querySelector<HTMLElement>('.drawer-panel > div');
    expect(drawerBody?.classList.contains('min-h-0')).toBe(true);
    expect(drawerBody?.classList.contains('overscroll-contain')).toBe(true);
    drawer.unmount();
  });
});
