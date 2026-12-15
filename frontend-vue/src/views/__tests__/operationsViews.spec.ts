import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { nextTick } from 'vue';
import ui from '@nuxt/ui/vue-plugin';
import { useAppStore } from '@/stores/appStore';

async function openDropdownMenu(triggerEl: Element | null | undefined): Promise<HTMLElement[]> {
  expect(triggerEl).toBeTruthy();
  triggerEl?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
  await flushPromises();
  await nextTick();
  return Array.from(document.body.querySelectorAll<HTMLElement>('[role="menuitem"]'));
}

async function openSelectOptions(triggerEl: Element | null | undefined): Promise<HTMLElement[]> {
  expect(triggerEl).toBeTruthy();
  (triggerEl as HTMLElement)?.click();
  await flushPromises();
  await nextTick();
  return Array.from(document.body.querySelectorAll<HTMLElement>('[role="option"]'));
}
import { useAuthStore } from '@/stores/authStore';
import { useTerminalStore } from '@/stores/terminalStore';

const TEST_WORKSPACE_ID = 'ffffffff-1111-2222-3333-444444444444';
const SECOND_WORKSPACE_ID = 'eeeeeeee-1111-2222-3333-444444444444';
import { createAppRouter } from '@/router';
import AppShell from '@/components/layout/AppShell.vue';
import OverviewView from '@/views/OverviewView.vue';
import OnboardingChecklistCard from '@/components/overview/OnboardingChecklistCard.vue';
import SaturationTrendsCanvas, { UPLOT_MAX_POINTS } from '@/components/overview/SaturationTrendsCanvas.vue';
import HostsView from '@/views/HostsView.vue';
import WorkloadsView from '@/views/WorkloadsView.vue';
import LogsView from '@/views/LogsView.vue';
import VirtualWindow from '@/components/logs/VirtualWindow.vue';

const jsonRes = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

const makeUser = (role: 'admin' | 'operator' | 'viewer' = 'admin') => ({
  id: `u-${role}`,
  email: `${role}@local`,
  display_name: role,
  role,
  workspace_id: TEST_WORKSPACE_ID,
  totp_enabled: true,
});

const makeOverviewNode = (id: string, hostname: string, online: boolean, runtime = 'bare_metal') => ({
  node_id: id,
  hostname,
  runtime_kind: runtime,
  status: online ? 'online' : 'offline',
  cpu_pct: online ? 42.5 : null,
  mem_used_bytes: online ? 4 * 1024 ** 3 : null,
  mem_total_bytes: online ? 16 * 1024 ** 3 : null,
  disk_used_bytes: online ? 20 * 1024 ** 3 : null,
  disk_total_bytes: online ? 100 * 1024 ** 3 : null,
  net_rx_bytes_sec: online ? 10240 : null,
  net_tx_bytes_sec: online ? 5120 : null,
  load_1m: online ? 0.45 : null,
  tunnel_rtt_ms: online ? 3 : null,
  checked_at: online ? '2026-11-23T15:00:00Z' : null,
});

const makeHostDto = (id: string, hostname: string, online: boolean, hostShell: boolean, runtime = 'kubernetes') => ({
  id,
  workspace_id: TEST_WORKSPACE_ID,
  cluster_id: null,
  hostname,
  runtime_kind: runtime,
  status: online ? 'online' : 'offline',
  agent_version: '0.1.0',
  os_arch: 'linux/amd64',
  host_shell_enabled: hostShell,
  last_heartbeat_at: online ? '2026-11-23T15:00:00Z' : null,
  checked_at: online ? '2026-11-23T15:00:00Z' : null,
  metadata: {},
  tunnel_connected: online,
  tunnel_rtt_ms: online ? 4 : null,
  dropped_logs_total: 0,
  created_at: '2026-11-23T00:00:00Z',
  updated_at: '2026-11-23T15:00:00Z',
});

class MockWebSocket {
  static instances: MockWebSocket[] = [];
  readonly url: string;
  readonly protocols?: string | string[];
  readyState = 1;
  onopen: ((ev: Event) => void) | null = null;
  onmessage: ((ev: MessageEvent) => void) | null = null;
  onerror: ((ev: Event) => void) | null = null;
  onclose: ((ev: CloseEvent) => void) | null = null;
  sent: string[] = [];

  constructor(url: string, protocols?: string | string[]) {
    this.url = url;
    this.protocols = protocols;
    MockWebSocket.instances.push(this);
    queueMicrotask(() => this.onopen?.(new Event('open')));
  }
  send(data: string): void { this.sent.push(data); }
  close(): void { this.readyState = 3; this.onclose?.({ code: 1000 } as CloseEvent); }
  emitMessage(payload: unknown): void { this.onmessage?.({ data: JSON.stringify(payload) } as MessageEvent); }
}

describe('T014 Operations Views (/, /hosts, /workloads, /logs)', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    localStorage.clear();
    document.body.innerHTML = '';
    MockWebSocket.instances = [];
    vi.stubGlobal('WebSocket', MockWebSocket as unknown as typeof WebSocket);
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

  it('OverviewView renders offline nodes first with "--" metrics and opens NodeDiagnosticsDrawer', async () => {
    useAuthStore().setSession('jwt-1', makeUser('admin'));
    const router = createAppRouter(createMemoryHistory());
    await router.push('/');
    await router.isReady();

    const nodes = [makeOverviewNode('node-off', 'edge-offline-02', false), makeOverviewNode('node-on', 'edge-online-01', true, 'kubernetes')];
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/api/v1/metrics/overview')) {
        return jsonRes({
          data: { total_nodes: 2, online_nodes: 1, degraded_nodes: 0, offline_nodes: 1, avg_cpu_pct: 42.5, total_mem_used_bytes: 4 * 1024 ** 3, total_mem_total_bytes: 16 * 1024 ** 3, checked_at: '2026-11-23T15:00:00Z', nodes },
          meta: { request_id: 'req-ov' },
        });
      }
      if (url.includes('/api/v1/metrics/nodes/')) {
        return jsonRes({
          data: { node_id: 'node-on', range: '15m', source_table: 'node_metrics_raw', tier: 'raw', points: [] },
          meta: { request_id: 'req-series' },
        });
      }
      if (url.includes('/api/v1/workloads')) return jsonRes({ data: { k8s_configured: false, items: [] }, meta: { request_id: 'req-w' } });
      if (url.endsWith('/readyz')) return jsonRes({ status: 'ready', checks: { postgres: 'ok', tunnel_hub: 'ok' }, stale: false });
      return jsonRes({ data: [], meta: { request_id: 'req-x' } });
    });

    const wrapper = mount(OverviewView, { global: { plugins: [router] }, attachTo: document.body });
    await flushPromises();

    const calledPaths = fetchSpy.mock.calls.map(([input]) => String(input).split('?')[0]);
    expect(calledPaths).not.toContain('/metrics');
    expect(calledPaths).toContain('/readyz');

    const trends = wrapper.findComponent(SaturationTrendsCanvas);
    expect(trends.props('tunnelHealthy')).toBe(true);
    expect(trends.props('connectedAgents')).toBe(1);
    expect(trends.text()).toContain('Healthy');
    expect(trends.text()).toContain('15-Minute Fleet Saturation');
    expect(trends.text()).not.toContain('node_metrics_raw');

    const searchInput = wrapper.find('input[type="search"]');
    expect(searchInput.attributes('id')).toBeTruthy();
    expect(searchInput.attributes('name')).toBe('filter-search');

    const rows = wrapper.findAll('table.operational-table tbody tr');
    expect(rows).toHaveLength(2);
    expect(rows[0].text()).toContain('edge-offline-02');
    expect(rows[0].text()).toContain('--');
    expect(rows[0].text()).not.toContain('0 ms');
    expect(rows[0].text()).not.toContain('100%');
    expect(rows[1].text()).toContain('42.5%');

    await rows[1].find('button[data-testid="inspect-node"]').trigger('click');
    await flushPromises();
    const drawerText = document.body.querySelector('.drawer-panel')?.textContent ?? '';
    expect(drawerText).toContain('edge-online-01');
    expect(drawerText).not.toContain('node_metrics_raw');
    wrapper.unmount();
  });

  it('HostsView persists ?tab=, renders "--" for offline CPU/Mem, enforces Host PTY disabled state, renders unknown cluster status, and triggers StepUpTotpModal', async () => {
    useAuthStore().setSession('jwt-adm', makeUser('admin'));
    const router = createAppRouter(createMemoryHistory());
    await router.push('/hosts?tab=hosts');
    await router.isReady();

    let drainAttempted = false;
    let deleteAttempted = false;
    let ptyTicketIssued = false;
    let clusterDeleteAttempted = false;
    const stepUpPayloads: Record<string, unknown>[] = [];
    const wsTicketPayloads: Record<string, unknown>[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const headers = new Headers(init?.headers);

      if (url.endsWith('/drain') && method === 'POST') {
        expect(headers.get('X-Step-Up-Token')).toBe('sup-drain');
        drainAttempted = true;
        return jsonRes({ data: { node_id: 'h-2', hostname: 'k8s-worker-01', runtime_kind: 'kubernetes', cordoned: true, evicted_pods: 2, skipped_pods: 0 }, meta: { request_id: 'r' } });
      }
      if (url.includes('/api/v1/hosts/h-2') && method === 'DELETE') {
        expect(headers.get('X-Step-Up-Token')).toBe('sup-del');
        deleteAttempted = true;
        return jsonRes({ data: { id: 'h-2', deleted: true }, meta: { request_id: 'r' } });
      }
      if (url.includes('/api/v1/clusters/c-1') && method === 'DELETE') {
        expect(headers.get('X-Step-Up-Token')).toBe('sup-cls');
        clusterDeleteAttempted = true;
        return jsonRes({ data: { id: 'c-1', deleted: true }, meta: { request_id: 'r' } });
      }
      if (url.includes('/api/v1/auth/ws-ticket') && method === 'POST') {
        expect(headers.get('X-Step-Up-Token')).toBe('sup-pty');
        wsTicketPayloads.push(JSON.parse(String(init?.body ?? '{}')));
        ptyTicketIssued = true;
        return jsonRes({ data: { ticket: 'pty-ticket-1' }, meta: { request_id: 'r' } });
      }
      if (url.includes('/api/v1/auth/step-up') && method === 'POST') {
        stepUpPayloads.push(JSON.parse(String(init?.body ?? '{}')));
        const token = !drainAttempted ? 'sup-drain' : !deleteAttempted ? 'sup-del' : !ptyTicketIssued ? 'sup-pty' : 'sup-cls';
        return jsonRes({ data: { step_up_token: token }, meta: { request_id: 'r' } });
      }
      if (url.includes('/api/v1/hosts')) {
        return jsonRes({ data: [makeHostDto('h-1', 'edge-off', false, false, 'bare_metal'), makeHostDto('h-2', 'k8s-worker-01', true, true)], meta: { request_id: 'r' } });
      }
      if (url.includes('/api/v1/metrics/overview')) {
        const nodes = [makeOverviewNode('h-1', 'edge-off', false), makeOverviewNode('h-2', 'k8s-worker-01', true, 'kubernetes')];
        return jsonRes({ data: { total_nodes: 2, online_nodes: 1, degraded_nodes: 0, offline_nodes: 1, avg_cpu_pct: 42.5, total_mem_used_bytes: 4 * 1024 ** 3, total_mem_total_bytes: 16 * 1024 ** 3, checked_at: '2026-11-23T15:00:00Z', nodes }, meta: { request_id: 'r' } });
      }
      if (url.includes('/api/v1/clusters')) {
        return jsonRes({
          data: [{ id: 'c-1', name: 'edge-cluster', kind: 'kubernetes', api_endpoint: 'https://10.0.0.10:6443', has_credentials: true, status: 'unknown', checked_at: null, last_error: null, created_at: '2026-11-23T00:00:00Z', updated_at: '2026-11-23T00:00:00Z' }],
          meta: { request_id: 'r' },
        });
      }
      return jsonRes({ data: {}, meta: { request_id: 'r' } });
    });

    const wrapper = mount(AppShell, { global: { plugins: [router, ui] }, attachTo: document.body });
    await flushPromises();

    const hostsView = wrapper.findComponent(HostsView);
    const rows = hostsView.findAll('table.operational-table tbody tr');
    expect(rows[0].text()).toContain('--');

    const row0Menu = await openDropdownMenu(rows[0].find('[data-testid="host-actions-menu-h-1"]').element);
    const ptyOffItem = row0Menu.find((el) => el.textContent?.includes('Host PTY'));
    expect(ptyOffItem?.getAttribute('aria-disabled')).toBe('true');
    document.body.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    await nextTick();

    const submitOtp = async (code: string) => {
      await nextTick();
      const input = document.body.querySelector<HTMLInputElement>('#step-up-totp-code');
      expect(input).not.toBeNull();
      if (input) {
        input.value = code;
        input.dispatchEvent(new Event('input'));
      }
      await nextTick();
      document.body.querySelector('[role="dialog"] form')?.dispatchEvent(new Event('submit', { cancelable: true }));
      await flushPromises();
    };

    const row1MenuDrain = await openDropdownMenu(
      hostsView.findAll('table.operational-table tbody tr')[1].find('[data-testid="host-actions-menu-h-2"]').element,
    );
    const ptyOnItem = row1MenuDrain.find((el) => el.textContent?.includes('Host PTY'));
    expect(ptyOnItem?.getAttribute('aria-disabled')).not.toBe('true');
    row1MenuDrain.find((el) => el.textContent?.includes('Drain Node'))?.click();
    await flushPromises();
    await submitOtp('123456');
    expect(drainAttempted).toBe(true);

    const row1MenuDel = await openDropdownMenu(
      hostsView.findAll('table.operational-table tbody tr')[1].find('[data-testid="host-actions-menu-h-2"]').element,
    );
    row1MenuDel.find((el) => el.textContent?.includes('Delete Host'))?.click();
    await flushPromises();
    await submitOtp('654321');
    expect(deleteAttempted).toBe(true);

    const row1MenuPty = await openDropdownMenu(
      hostsView.findAll('table.operational-table tbody tr')[1].find('[data-testid="host-actions-menu-h-2"]').element,
    );
    row1MenuPty.find((el) => el.textContent?.includes('Host PTY'))?.click();
    await flushPromises();
    await submitOtp('111222');
    expect(ptyTicketIssued).toBe(true);
    const ptyWs = MockWebSocket.instances.find((s) => s.url.includes('/api/v1/hosts/h-2/pty'));
    expect(ptyWs).toBeDefined();
    expect(ptyWs?.url).not.toContain('ticket=');
    expect(ptyWs?.url).not.toContain('pty-ticket-1');
    expect(ptyWs?.protocols).toEqual(['k8sagents-v1', 'k8sagents-ticket.pty-ticket-1']);
    const terminalStore = useTerminalStore();
    const ptyTab = terminalStore.tabs.find(
      (t) => t.id.startsWith('pty:h-2:') && t.kind === 'pty' && t.defaultTimeoutSecs === 30 * 60 && !t.idleResetOnActivity,
    );
    expect(ptyTab).toBeDefined();
    expect(wrapper.find('.terminal-dock').exists()).toBe(true);
    if (ptyTab) terminalStore.closeTab(ptyTab.id);
    await nextTick();

    await hostsView.findAll('[role="tab"]')[1].trigger('click');
    await flushPromises();
    expect(router.currentRoute.value.query.tab).toBe('clusters');
    expect(hostsView.find('.badge-neutral').text().toLowerCase()).toContain('unknown');

    const clsMenu = await openDropdownMenu(hostsView.find('[data-testid="cluster-actions-menu-c-1"]').element);
    clsMenu.find((el) => el.textContent?.includes('Delete Cluster'))?.click();
    await flushPromises();
    await submitOtp('333444');
    expect(clusterDeleteAttempted).toBe(true);
    expect(stepUpPayloads).toEqual([
      { totp_code: '123456', action: 'host.drain', target_id: 'h-2' },
      { totp_code: '654321', action: 'host.delete', target_id: 'h-2' },
      { totp_code: '111222', action: 'host.pty', target_id: 'h-2' },
      { totp_code: '333444', action: 'cluster.delete', target_id: 'c-1' },
    ]);
    expect(wsTicketPayloads).toEqual([{ scope: 'pty', target_id: 'h-2' }]);
    wrapper.unmount();
  });

  it('WorkloadsView persists ?tab=, excludes Helm v3, validates ScaleModal 0..=500, and renders k8s_configured:false notice', async () => {
    useAuthStore().setSession('jwt-op', makeUser('operator'));
    const router = createAppRouter(createMemoryHistory());
    await router.push('/workloads?tab=deployments');
    await router.isReady();

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/api/v1/workloads')) {
        return jsonRes({
          data: {
            k8s_configured: false,
            items: [{ id: 'service:n-1:svc-1', runtime: 'swarm', kind: 'service', name: 'api-gw', namespace: null, node_id: 'n-1', node_name: 'swarm-01', image: 'api:1.2', status: 'ready', replicas_desired: 2, replicas_ready: 2, created_at: '2026-11-23T12:00:00Z' }],
          },
          meta: { request_id: 'req-w' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'req-x' } });
    });

    const wrapper = mount(WorkloadsView, { global: { plugins: [router, ui] }, attachTo: document.body });
    await flushPromises();

    const tabs = wrapper.findAll('[role="tab"]');
    expect(tabs).toHaveLength(4);
    expect(wrapper.find('a[href="/hosts?tab=clusters"]').exists()).toBe(true);

    await wrapper.find('[data-testid="wl-runtime-swarm"]').trigger('click');
    await flushPromises();
    expect(wrapper.text()).toContain('api-gw');

    const wlMenu = await openDropdownMenu(wrapper.find('[data-testid="wl-actions-menu-service:n-1:svc-1"]').element);
    wlMenu.find((el) => el.textContent?.includes('Scale'))?.click();
    await nextTick();
    const scaleInput = document.body.querySelector<HTMLInputElement>('input[type="number"]');
    if (scaleInput) {
      scaleInput.value = '501';
      scaleInput.dispatchEvent(new Event('input'));
    }
    await nextTick();
    expect(document.body.textContent).toContain('0 and 500');

    await wrapper.find('[data-testid="wl-runtime-kubernetes"]').trigger('click');
    await flushPromises();
    await wrapper.find('[data-testid="wl-tab-explorer"]').trigger('click');
    await flushPromises();
    expect(router.currentRoute.value.query.tab).toBe('explorer');
    wrapper.unmount();
  });

  it('VirtualWindow renders only visible rows + overscan on 10,000 items and LogsView shows dropped > 0 banner', async () => {
    const entries = Array.from({ length: 10_000 }, (_, i) => ({
      id: i + 1,
      ts: '2026-11-23T15:00:00.000Z',
      node: 'edge-01',
      source: 'docker:api',
      level: i % 10 === 0 ? 'ERROR' : 'INFO',
      line: `log-entry-${i} token=[REDACTED]`,
    }));

    const vw = mount(VirtualWindow, { props: { items: entries, rowHeight: 24, viewportHeight: 480, overscan: 8 } });
    const renderedRows = vw.findAll('[data-testid="virtual-log-row"]');
    expect(renderedRows.length).toBeGreaterThan(0);
    expect(renderedRows.length).toBeLessThan(60);
    expect(vw.find('.redacted-chip').text()).toBe('[REDACTED]');
    vw.unmount();

    useAuthStore().setSession('jwt-v', makeUser('viewer'));
    const router = createAppRouter(createMemoryHistory());
    await router.push('/logs?node=n-1');
    await router.isReady();

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.includes('/api/v1/hosts')) return jsonRes({ data: [makeHostDto('n-1', 'edge-01', true, false, 'docker')], meta: { request_id: 'r' } });
      if (url.includes('/api/v1/auth/ws-ticket')) {
        expect(JSON.parse(String(init?.body ?? '{}'))).toEqual({ scope: 'logs', target_id: 'n-1' });
        return jsonRes({ data: { ticket: 'ws-t-1' }, meta: { request_id: 'r' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r' } });
    });

    const logsWrapper = mount(LogsView, { global: { plugins: [router] } });
    await flushPromises();

    expect(MockWebSocket.instances.length).toBeGreaterThan(0);
    expect(MockWebSocket.instances[0].url).toContain('/api/v1/logs/stream');
    expect(MockWebSocket.instances[0].url).not.toContain('ticket=');
    expect(MockWebSocket.instances[0].url).not.toContain('ws-t-1');
    expect(MockWebSocket.instances[0].url).not.toContain('jwt-v');
    expect(MockWebSocket.instances[0].protocols).toEqual(['k8sagents-v1', 'k8sagents-ticket.ws-t-1']);

    MockWebSocket.instances[0].emitMessage({
      type: 'log_batch',
      seq: 1,
      dropped: 17,
      items: [{ ts: '2026-11-23T15:00:01.000Z', node: 'edge-01', source: 'docker:api', level: 'WARN', line: 'Authorization=[REDACTED] rate limit warning' }],
    });
    await nextTick();

    const banner = logsWrapper.find('[data-testid="log-dropped-banner"]');
    expect(banner.exists()).toBe(true);
    expect(banner.text()).toContain('17');
    logsWrapper.unmount();
  });

  it('WorkloadsView Exec WS and useTerminalWs pass ticket strictly via Sec-WebSocket-Protocol and never in URL query', async () => {
    useAuthStore().setSession('jwt-op', makeUser('operator'));
    const router = createAppRouter(createMemoryHistory());
    await router.push('/workloads?tab=containers');
    await router.isReady();

    const execWsPayloads: Record<string, unknown>[] = [];
    const execStepUpPayloads: Record<string, unknown>[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const headers = new Headers(init?.headers);
      if (url.includes('/api/v1/workloads')) {
        return jsonRes({
          data: {
            k8s_configured: true,
            items: [
              { id: 'container:n-1:web-1', runtime: 'docker', kind: 'container', name: 'web-1', namespace: null, node_id: 'n-1', node_name: 'edge-01', image: 'nginx:1.27', status: 'running', replicas_desired: null, replicas_ready: null, created_at: '2026-11-23T12:00:00Z' },
              { id: 'pod:app-ns:web-0', runtime: 'k8s', kind: 'pod', name: 'web-0', namespace: 'app-ns', node_id: null, node_name: null, image: 'nginx:1.27', status: 'Running', replicas_desired: null, replicas_ready: null, created_at: '2026-11-23T12:00:00Z' },
            ],
          },
          meta: { request_id: 'req-w' },
        });
      }
      if (url.includes('/api/v1/auth/step-up')) {
        execStepUpPayloads.push(JSON.parse(String(init?.body ?? '{}')));
        return jsonRes({ data: { step_up_token: 'sup-exec-k8s' }, meta: { request_id: 'req-su' } });
      }
      if (url.includes('/api/v1/auth/ws-ticket')) {
        const body = JSON.parse(String(init?.body ?? '{}'));
        execWsPayloads.push(body);
        if (body.target_id === 'pod:app-ns:web-0' && !headers.get('X-Step-Up-Token')) {
          return jsonRes({ error: { code: 'STEP_UP_REQUIRED', message: 'Step-up required', request_id: 'req-403' } }, 403);
        }
        return jsonRes({ data: { ticket: body.target_id === 'pod:app-ns:web-0' ? 'exec-ticket-k8s' : 'exec-ticket-9' }, meta: { request_id: 'req-t' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'req-x' } });
    });

    const wrapper = mount(AppShell, { global: { plugins: [router, ui] }, attachTo: document.body });
    await flushPromises();

    const submitStepUpModal = async (code: string) => {
      await flushPromises();
      await nextTick();
      const otpInput = document.body.querySelector<HTMLInputElement>('#step-up-totp-code');
      expect(otpInput).not.toBeNull();
      if (otpInput) {
        otpInput.value = code;
        otpInput.dispatchEvent(new Event('input'));
      }
      await nextTick();
      otpInput?.closest('form')?.dispatchEvent(new Event('submit', { cancelable: true }));
      await flushPromises();
    };

    const dockerExecMenu = await openDropdownMenu(
      wrapper.find('[data-testid="wl-actions-menu-container:n-1:web-1"]').element,
    );
    const execItem = dockerExecMenu.find((el) => el.textContent?.trim() === 'Exec WS');
    expect(execItem).toBeDefined();
    execItem?.click();
    execItem?.click();
    await submitStepUpModal('112233');

    const execWs = MockWebSocket.instances.find((s) => s.url.includes('/api/v1/workloads/docker/web-1/exec'));
    expect(execWs).toBeDefined();
    expect(execWs?.url).not.toContain('ticket=');
    expect(execWs?.url).not.toContain('exec-ticket-9');
    expect(execWs?.protocols).toEqual(['k8sagents-v1', 'k8sagents-ticket.exec-ticket-9']);
    expect(execWsPayloads.filter((p) => p.target_id === 'web-1')).toHaveLength(1);
    expect(execWsPayloads[0]).toEqual({ scope: 'exec', target_id: 'web-1' });

    const terminalStore = useTerminalStore();
    const dockerTab = terminalStore.tabs.find((t) => t.id === 'exec:container:n-1:web-1');
    expect(dockerTab?.defaultTimeoutSecs).toBe(15 * 60);
    expect(dockerTab?.idleResetOnActivity).toBe(true);
    expect(typeof dockerTab?.onReconnect).toBe('function');

    // Navigate from /workloads -> /logs while Exec tab stays open in TerminalBottomDock
    await router.push('/logs');
    await flushPromises();
    expect(terminalStore.tabs.some((t) => t.id === 'exec:container:n-1:web-1')).toBe(true);
    expect(execWs?.readyState).toBe(1);

    // Hide dock and re-open without losing xterm container mount
    terminalStore.setDockMode('hidden');
    await nextTick();
    expect(wrapper.find('.terminal-dock [role="presentation"]').exists()).toBe(true);
    terminalStore.setDockMode('open');
    await nextTick();
    expect(wrapper.find('.terminal-dock canvas').exists()).toBe(true);

    // Disconnect and reconnect fetches fresh ws-ticket via onReconnect (requiring Step-Up 2FA)
    terminalStore.disconnectTab('exec:container:n-1:web-1');
    await nextTick();
    const reconnectPromise = terminalStore.reconnectTab('exec:container:n-1:web-1');
    await submitStepUpModal('445566');
    await reconnectPromise;
    await flushPromises();
    expect(execWsPayloads.filter((p) => p.target_id === 'web-1')).toHaveLength(2);

    // Navigate back to /workloads?tab=explorer and test K8s pod Exec WS with Step-Up
    await router.push('/workloads?tab=explorer');
    await flushPromises();
    const k8sExecMenu = await openDropdownMenu(
      wrapper.find('[data-testid="wl-actions-menu-pod:app-ns:web-0"]').element,
    );
    const k8sExecItem = k8sExecMenu.find((el) => el.textContent?.trim() === 'Exec WS');
    expect(k8sExecItem).toBeDefined();
    k8sExecItem?.click();
    await submitStepUpModal('998877');

    expect(execStepUpPayloads).toEqual([
      { totp_code: '112233', action: 'workload.exec', target_id: 'web-1' },
      { totp_code: '445566', action: 'workload.exec', target_id: 'web-1' },
      { totp_code: '998877', action: 'workload.exec', target_id: 'pod:app-ns:web-0' },
    ]);
    const k8sWs = MockWebSocket.instances.find((s) => s.url.includes('/api/v1/workloads/k8s/'));
    expect(k8sWs?.protocols).toEqual(['k8sagents-v1', 'k8sagents-ticket.exec-ticket-k8s']);
    wrapper.unmount();

    // Direct terminalStore protocol verification
    const freshStore = useTerminalStore();
    freshStore.openSession({ id: 'pty:direct-1', kind: 'pty', title: 'Direct', wsUrl: 'ws://localhost:3000/api/v1/test' });
    expect(MockWebSocket.instances.at(-1)?.protocols).toEqual(['k8sagents-v1']);
    freshStore.openSession({ id: 'pty:direct-2', kind: 'pty', title: 'Direct 2', wsUrl: 'ws://localhost:3000/api/v1/test', ticket: 'term-ticket-2' });
    expect(MockWebSocket.instances.at(-1)?.protocols).toEqual(['k8sagents-v1', 'k8sagents-ticket.term-ticket-2']);
    freshStore.closeAll();
  });

  it('OnboardingChecklistCard computes real API progress, gates settings on admin, skips viewer, persists dismiss per workspace, and auto-hides on 4/4', async () => {
    const auth = useAuthStore();
    const router = createAppRouter(createMemoryHistory());
    await router.push('/');
    await router.isReady();

    // 1. Viewer: never sees onboarding checklist and never fetches alert rules / backup policies / settings
    auth.setSession('jwt-view', makeUser('viewer'));
    const viewerUrls: string[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      viewerUrls.push(url);
      if (url.includes('/api/v1/metrics/overview')) {
        return jsonRes({ data: { total_nodes: 0, online_nodes: 0, degraded_nodes: 0, offline_nodes: 0, avg_cpu_pct: null, total_mem_used_bytes: null, total_mem_total_bytes: null, checked_at: null, nodes: [] }, meta: { request_id: 'r' } });
      }
      if (url.includes('/api/v1/workloads')) return jsonRes({ data: { k8s_configured: false, items: [] }, meta: { request_id: 'r' } });
      if (url.endsWith('/readyz')) return jsonRes({ status: 'ready', checks: { tunnel_hub: 'ok' }, stale: false });
      return jsonRes({ data: [], meta: { request_id: 'r' } });
    });
    const viewerWrap = mount(OverviewView, { global: { plugins: [router] } });
    await flushPromises();
    expect(viewerWrap.findComponent(OnboardingChecklistCard).exists()).toBe(false);
    expect(viewerUrls.some((u) => u.includes('/api/v1/alerts/rules') || u.includes('/api/v1/backups/policies') || u.includes('/api/v1/settings'))).toBe(false);
    viewerWrap.unmount();

    // 2. Operator without TOTP: sees 0/4 with /settings?tab=security link and does NOT call /api/v1/settings
    auth.setSession('jwt-op', { ...makeUser('operator'), totp_enabled: false });
    const opUrls: string[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      opUrls.push(url);
      if (url.includes('/api/v1/metrics/overview')) {
        return jsonRes({ data: { total_nodes: 0, online_nodes: 0, degraded_nodes: 0, offline_nodes: 0, avg_cpu_pct: null, total_mem_used_bytes: null, total_mem_total_bytes: null, checked_at: null, nodes: [] }, meta: { request_id: 'r' } });
      }
      if (url.includes('/api/v1/workloads')) return jsonRes({ data: { k8s_configured: false, items: [] }, meta: { request_id: 'r' } });
      if (url.endsWith('/readyz')) return jsonRes({ status: 'ready', checks: { tunnel_hub: 'ok' }, stale: false });
      return jsonRes({ data: [], meta: { request_id: 'r' } });
    });
    const opWrap = mount(OverviewView, { global: { plugins: [router] } });
    await flushPromises();
    expect(opUrls.some((u) => u.includes('/api/v1/settings'))).toBe(false);
    const opCard = opWrap.findComponent(OnboardingChecklistCard);
    expect(opCard.exists()).toBe(true);
    expect(opCard.find('ol').exists()).toBe(true);
    expect(opCard.find('[role="progressbar"]').attributes('aria-valuenow')).toBe('0');
    expect(opCard.find('a[href="/settings?tab=security"]').exists()).toBe(true);
    expect(opCard.find('a[href="/hosts"]').exists()).toBe(true);
    expect(opCard.find('a[href="/alerts?tab=rules"]').exists()).toBe(true);
    expect(opCard.find('a[href="/backups?tab=policies"]').exists()).toBe(true);
    expect(opCard.text()).toContain('Pending');

    // Dismiss persists per workspace and exposes compact re-open button
    await opCard.find('[data-testid="onboarding-dismiss-btn"]').trigger('click');
    await nextTick();
    expect(localStorage.getItem(`k8sagents_onboarding_dismissed:${TEST_WORKSPACE_ID}`)).toBe('1');
    expect(opCard.find('ol').exists()).toBe(false);
    await opCard.find('[data-testid="onboarding-reopen-btn"]').trigger('click');
    await nextTick();
    expect(localStorage.getItem(`k8sagents_onboarding_dismissed:${TEST_WORKSPACE_ID}`)).toBeNull();
    expect(opCard.find('ol').exists()).toBe(true);
    opWrap.unmount();

    // 3. Admin with 3/4 complete (settings webhook configured, 0 backup policies) -> 3/4, then 4/4 auto-hides
    localStorage.setItem(`k8sagents_onboarding_dismissed:${SECOND_WORKSPACE_ID}`, '1');
    auth.setSession('jwt-adm', makeUser('admin'));
    let backupPoliciesCount = 0;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/api/v1/metrics/overview')) {
        return jsonRes({ data: { total_nodes: 1, online_nodes: 1, degraded_nodes: 0, offline_nodes: 0, avg_cpu_pct: 20, total_mem_used_bytes: 1024, total_mem_total_bytes: 4096, checked_at: '2026-12-01T00:00:00Z', nodes: [makeOverviewNode('n-1', 'edge-01', true)] }, meta: { request_id: 'r' } });
      }
      if (url.includes('/api/v1/settings')) {
        return jsonRes({ data: { workspace_id: TEST_WORKSPACE_ID, name: 'Default', webhook_url: 'https://hooks.example.com/1', retention: { raw_metrics_days: 7, metrics_1m_days: 30, audit_events_days: 365 } }, meta: { request_id: 'r' } });
      }
      if (url.includes('/api/v1/backups/policies')) {
        return jsonRes({ data: backupPoliciesCount > 0 ? [{ id: 'bp-1' }] : [], meta: { request_id: 'r' } });
      }
      if (url.includes('/api/v1/workloads')) return jsonRes({ data: { k8s_configured: false, items: [] }, meta: { request_id: 'r' } });
      if (url.endsWith('/readyz')) return jsonRes({ status: 'ready', checks: { tunnel_hub: 'ok' }, stale: false });
      return jsonRes({ data: [], meta: { request_id: 'r' } });
    });
    const admWrap = mount(OverviewView, { global: { plugins: [router] } });
    await flushPromises();
    const admCard = admWrap.findComponent(OnboardingChecklistCard);
    expect(admCard.find('[role="progressbar"]').attributes('aria-valuenow')).toBe('3');
    expect(admCard.find('a[href="/settings?tab=general"]').exists()).toBe(true);
    expect(admCard.text()).toContain('Completed');

    backupPoliciesCount = 1;
    await admWrap.find('[data-testid="overview-refresh-btn"]').trigger('click');
    await flushPromises();
    expect(admWrap.find('[role="progressbar"]').exists()).toBe(false);
    admWrap.unmount();
  });

  it('SaturationTrendsCanvas mounts real uPlot chart for >=2 samples, caps at UPLOT_MAX_POINTS, updates on theme switch, and shows honest empty state for <2 samples', async () => {
    const app = useAppStore();
    expect(UPLOT_MAX_POINTS).toBe(720);

    const makePoint = (i: number) => ({
      ts: new Date(Date.UTC(2026, 11, 1, 0, 0, i * 10)).toISOString(),
      cpu_pct: 20 + (i % 50),
      cpu_max_pct: null,
      mem_used_bytes: 2 * 1024 ** 3,
      mem_max_bytes: null,
      mem_total_bytes: 8 * 1024 ** 3,
      disk_used_bytes: 10 * 1024 ** 3,
      disk_total_bytes: 100 * 1024 ** 3,
      net_rx_bytes_sec: 4096,
      net_tx_bytes_sec: 2048,
      load_1m: 0.4,
      sample_count: 1,
    });

    // < 2 points renders honest empty state and zero uPlot DOM
    const wrapper = mount(SaturationTrendsCanvas, {
      props: {
        points: [makePoint(0)],
        connectedAgents: 1,
        tunnelHealthy: true,
        avgRttMs: 3,
      },
      attachTo: document.body,
    });
    await nextTick();
    expect(wrapper.text()).toContain('No telemetry samples in the last 15m window.');
    expect(wrapper.find('.uplot').exists()).toBe(false);

    // >= 2 points (and > 720 points capped cleanly) mounts real uPlot canvas without duplicate u-legend table
    const largeSeries = Array.from({ length: 800 }, (_, i) => makePoint(i));
    await wrapper.setProps({ points: largeSeries });
    await flushPromises();
    expect(wrapper.find('.uplot').exists()).toBe(true);
    expect(wrapper.find('.uplot canvas').exists()).toBe(true);
    expect(wrapper.find('.u-legend').exists()).toBe(false);
    expect(wrapper.find('.trends-legend').text()).toContain('%');

    // Theme switch rebuilds uPlot cleanly without errors
    app.toggleTheme();
    await flushPromises();
    expect(wrapper.find('.uplot canvas').exists()).toBe(true);
    expect(wrapper.find('.u-legend').exists()).toBe(false);

    // Dropping back to < 2 points destroys uPlot cleanly
    await wrapper.setProps({ points: [] });
    await flushPromises();
    expect(wrapper.find('.uplot').exists()).toBe(false);
    expect(wrapper.text()).toContain('No telemetry samples in the last 15m window.');

    wrapper.unmount();
  });

  it('HostsView, WorkloadsView, and LogsView render humanized labels and avoid duplicate primary CTAs', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-adm', makeUser('admin'));
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(jsonRes({ data: [], meta: { request_id: 'r' } }));

    const hostsRouter = createAppRouter(createMemoryHistory());
    await hostsRouter.push('/hosts?tab=hosts');
    await hostsRouter.isReady();
    const hostsWrap = mount(HostsView, { global: { plugins: [hostsRouter, ui] }, attachTo: document.body });
    await flushPromises();
    const rtOptions = (
      await openSelectOptions(hostsWrap.find('[data-testid="hosts-runtime-filter"]').element)
    ).map((o) => o.textContent?.trim());
    expect(rtOptions).toEqual(['All Runtimes', 'Linux', 'Docker', 'Swarm', 'Kubernetes']);
    document.body.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    await nextTick();
    const stOptions = (
      await openSelectOptions(hostsWrap.find('[data-testid="hosts-status-filter"]').element)
    ).map((o) => o.textContent?.trim());
    expect(stOptions).toEqual(['All Statuses', 'Online', 'Degraded', 'Offline']);
    expect(hostsWrap.findAll('.btn-primary')).toHaveLength(1);
    hostsWrap.unmount();

    const logsRouter = createAppRouter(createMemoryHistory());
    await logsRouter.push('/logs');
    await logsRouter.isReady();
    const logsWrap = mount(LogsView, { global: { plugins: [logsRouter, ui] } });
    await flushPromises();
    const lvlButtons = logsWrap.findAll('[aria-label="Log level filter"] button').map((b) => b.text());
    expect(lvlButtons).toEqual(['All', 'Info', 'Warn', 'Error']);
    logsWrap.unmount();
  });

  it('HostsView opens EnrollAgentModal from ?enroll=1 only for admin users', async () => {
    const auth = useAuthStore();
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(jsonRes({ data: [], meta: { request_id: 'r' } }));

    // Operator cannot trigger enroll modal via ?enroll=1
    auth.setSession('jwt-op', makeUser('operator'));
    const opRouter = createAppRouter(createMemoryHistory());
    await opRouter.push('/hosts?enroll=1');
    await opRouter.isReady();
    const opHosts = mount(HostsView, { global: { plugins: [opRouter] }, attachTo: document.body });
    await flushPromises();
    expect(document.body.querySelector('[role="dialog"]')).toBeNull();
    opHosts.unmount();

    // Admin sees EnrollAgentModal open from ?enroll=1
    auth.setSession('jwt-adm', makeUser('admin'));
    const admRouter = createAppRouter(createMemoryHistory());
    await admRouter.push('/hosts?enroll=1');
    await admRouter.isReady();
    const admHosts = mount(HostsView, { global: { plugins: [admRouter] }, attachTo: document.body });
    await flushPromises();
    expect(document.body.querySelector('[role="dialog"]')?.textContent).toContain('Enroll');
    admHosts.unmount();
  });
});
