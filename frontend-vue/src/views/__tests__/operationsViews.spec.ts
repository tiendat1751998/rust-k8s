import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { defineComponent, nextTick } from 'vue';
import { useAuthStore } from '@/stores/authStore';
import { useTerminalWs } from '@/composables/useTerminalWs';

const TEST_WORKSPACE_ID = 'ffffffff-1111-2222-3333-444444444444';
import { createAppRouter } from '@/router';
import AppShell from '@/components/layout/AppShell.vue';
import OverviewView from '@/views/OverviewView.vue';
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
    vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue(null);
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
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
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
      if (url.endsWith('/metrics')) return new Response('control_plane_tunnel_agents_connected 1\ncontrol_plane_tunnel_hub_up 1\n');
      return jsonRes({ data: [], meta: { request_id: 'req-x' } });
    });

    const wrapper = mount(OverviewView, { global: { plugins: [router] }, attachTo: document.body });
    await flushPromises();

    const rows = wrapper.findAll('table.operational-table tbody tr');
    expect(rows).toHaveLength(2);
    expect(rows[0].text()).toContain('edge-offline-02');
    expect(rows[0].text()).toContain('--');
    expect(rows[0].text()).not.toContain('0 ms');
    expect(rows[0].text()).not.toContain('100%');
    expect(rows[1].text()).toContain('42.5%');

    await rows[1].find('button[data-testid="inspect-node"]').trigger('click');
    await flushPromises();
    expect(document.body.querySelector('.drawer-panel')?.textContent).toContain('edge-online-01');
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
      if (url.includes('/api/v1/auth/ws-ticket') && method === 'POST') {
        expect(headers.get('X-Step-Up-Token')).toBe('sup-pty');
        ptyTicketIssued = true;
        return jsonRes({ data: { ticket: 'pty-ticket-1' }, meta: { request_id: 'r' } });
      }
      if (url.includes('/api/v1/auth/step-up') && method === 'POST') {
        const token = !drainAttempted ? 'sup-drain' : !deleteAttempted ? 'sup-del' : 'sup-pty';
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

    const wrapper = mount(AppShell, { global: { plugins: [router] }, attachTo: document.body });
    await flushPromises();

    const hostsView = wrapper.findComponent(HostsView);
    const rows = hostsView.findAll('table.operational-table tbody tr');
    expect(rows[0].text()).toContain('--');
    expect((rows[0].find('button[data-testid="host-pty-btn"]').element as HTMLButtonElement).disabled).toBe(true);
    expect((rows[1].find('button[data-testid="host-pty-btn"]').element as HTMLButtonElement).disabled).toBe(false);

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

    await rows[1].find('button[data-testid="host-drain-btn"]').trigger('click');
    await submitOtp('123456');
    expect(drainAttempted).toBe(true);

    await hostsView.findAll('table.operational-table tbody tr')[1].find('button[data-testid="host-delete-btn"]').trigger('click');
    await submitOtp('654321');
    expect(deleteAttempted).toBe(true);

    await hostsView.findAll('table.operational-table tbody tr')[1].find('button[data-testid="host-pty-btn"]').trigger('click');
    await submitOtp('111222');
    expect(ptyTicketIssued).toBe(true);
    const ptyWs = MockWebSocket.instances.find((s) => s.url.includes('/api/v1/hosts/h-2/pty'));
    expect(ptyWs).toBeDefined();
    expect(ptyWs?.url).not.toContain('ticket=');
    expect(ptyWs?.url).not.toContain('pty-ticket-1');
    expect(ptyWs?.protocols).toEqual(['k8sagents-v1', 'k8sagents-ticket.pty-ticket-1']);

    await hostsView.findAll('[role="tab"]')[1].trigger('click');
    await flushPromises();
    expect(router.currentRoute.value.query.tab).toBe('clusters');
    expect(hostsView.find('.badge-neutral').text().toLowerCase()).toContain('unknown');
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

    const wrapper = mount(WorkloadsView, { global: { plugins: [router] }, attachTo: document.body });
    await flushPromises();

    const tabs = wrapper.findAll('[role="tab"]');
    expect(tabs.map((t) => t.text()).join(' ')).not.toContain('Helm');
    expect(tabs).toHaveLength(3);
    expect(wrapper.find('a[href="/hosts?tab=clusters"]').exists()).toBe(true);

    await tabs[1].trigger('click');
    await flushPromises();
    expect(router.currentRoute.value.query.tab).toBe('containers');
    expect(wrapper.text()).toContain('api-gw');

    await wrapper.find('button[data-testid="wl-scale-btn"]').trigger('click');
    await nextTick();
    const scaleInput = document.body.querySelector<HTMLInputElement>('input[type="number"]');
    if (scaleInput) {
      scaleInput.value = '501';
      scaleInput.dispatchEvent(new Event('input'));
    }
    await nextTick();
    expect(document.body.textContent).toContain('0 and 500');

    await tabs[2].trigger('click');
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

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/api/v1/hosts')) return jsonRes({ data: [makeHostDto('n-1', 'edge-01', true, false, 'docker')], meta: { request_id: 'r' } });
      if (url.includes('/api/v1/auth/ws-ticket')) return jsonRes({ data: { ticket: 'ws-t-1' }, meta: { request_id: 'r' } });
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

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.includes('/api/v1/workloads')) {
        return jsonRes({
          data: {
            k8s_configured: false,
            items: [{ id: 'container:n-1:web-1', runtime: 'docker', kind: 'container', name: 'web-1', namespace: null, node_id: 'n-1', node_name: 'edge-01', image: 'nginx:1.27', status: 'running', replicas_desired: null, replicas_ready: null, created_at: '2026-11-23T12:00:00Z' }],
          },
          meta: { request_id: 'req-w' },
        });
      }
      if (url.includes('/api/v1/auth/ws-ticket')) {
        expect(JSON.parse(String(init?.body ?? '{}'))).toEqual({ scope: 'exec' });
        return jsonRes({ data: { ticket: 'exec-ticket-9' }, meta: { request_id: 'req-t' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'req-x' } });
    });

    const wrapper = mount(WorkloadsView, { global: { plugins: [router] }, attachTo: document.body });
    await flushPromises();

    const execBtn = wrapper.findAll('button').find((b) => b.text().trim() === 'Exec WS');
    expect(execBtn).toBeDefined();
    await execBtn!.trigger('click');
    await flushPromises();

    const execWs = MockWebSocket.instances.find((s) => s.url.includes('/api/v1/workloads/docker/web-1/exec'));
    expect(execWs).toBeDefined();
    expect(execWs?.url).not.toContain('ticket=');
    expect(execWs?.url).not.toContain('exec-ticket-9');
    expect(execWs?.protocols).toEqual(['k8sagents-v1', 'k8sagents-ticket.exec-ticket-9']);
    wrapper.unmount();

    const TermHarness = defineComponent({ setup: () => useTerminalWs(60, false), render: () => null });
    const termWrapper = mount(TermHarness);
    termWrapper.vm.connect('ws://localhost:3000/api/v1/test');
    expect(MockWebSocket.instances.at(-1)?.protocols).toEqual(['k8sagents-v1']);
    termWrapper.vm.connect('ws://localhost:3000/api/v1/test', 'term-ticket-2');
    expect(MockWebSocket.instances.at(-1)?.protocols).toEqual(['k8sagents-v1', 'k8sagents-ticket.term-ticket-2']);
    termWrapper.unmount();
  });
});
