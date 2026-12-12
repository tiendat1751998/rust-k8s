import { nextTick } from 'vue';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import ui from '@nuxt/ui/vue-plugin';
import { createAppRouter } from '@/router';
import { useAuthStore } from '@/stores/authStore';
import { clearAllSwrCache } from '@/composables/useSwrQuery';
import UnderlineTabs from '@/components/common/UnderlineTabs.vue';
import FacetFilterRail, { type FacetGroup } from '@/components/common/FacetFilterRail.vue';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import AppShell from '@/components/layout/AppShell.vue';
import HostsView from '@/views/HostsView.vue';
import LogsView from '@/views/LogsView.vue';
import AlertsView from '@/views/AlertsView.vue';

const WS_ID = 'aaaaaaaa-1111-4222-8333-444444444444';
const WS_ID_B = 'bbbbbbbb-1111-4222-8333-444444444444';
const NODE_LINUX = '11111111-1111-4222-8333-444444444401';
const NODE_DOCKER = '11111111-1111-4222-8333-444444444402';
const NODE_K8S = '11111111-1111-4222-8333-444444444403';
const NODE_SWARM = '11111111-1111-4222-8333-444444444404';
const INC_1 = '22222222-1111-4222-8333-444444444401';
const INC_2 = '22222222-1111-4222-8333-444444444402';
const INC_B = '22222222-1111-4222-8333-444444444403';

function jsonRes(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function seedAdmin(workspaceId = WS_ID): void {
  useAuthStore().setSession('tok-m85a-test', {
    id: 'u-adm-m85a',
    email: 'admin@local',
    display_name: 'Ops Admin',
    role: 'admin',
    workspace_id: workspaceId,
    totp_enabled: true,
    workspaces: [
      { id: WS_ID, name: 'Fluid Ops', role: 'admin' },
      { id: WS_ID_B, name: 'Secondary Ops', role: 'admin' },
    ],
  });
}

function makeHost(
  id: string,
  hostname: string,
  runtime_kind: 'bare_metal' | 'docker' | 'docker_swarm' | 'kubernetes',
  status: 'online' | 'degraded' | 'offline',
) {
  return {
    id,
    workspace_id: WS_ID,
    cluster_id: null,
    hostname,
    runtime_kind,
    status,
    agent_version: '0.9.5',
    os_arch: 'linux/amd64',
    host_shell_enabled: false,
    last_heartbeat_at: status === 'offline' ? null : '2026-12-12T10:00:00Z',
    checked_at: status === 'offline' ? null : '2026-12-12T10:00:00Z',
    metadata: {},
    tunnel_connected: status !== 'offline',
    tunnel_rtt_ms: status === 'offline' ? null : 11,
    dropped_logs_total: 0,
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-12T10:00:00Z',
  };
}

function makeIncident(id: string, title: string, status: 'open' | 'acknowledged' | 'resolved' = 'open') {
  return {
    id,
    workspace_id: WS_ID,
    rule_id: 'rule-1',
    node_id: NODE_K8S,
    fingerprint: `fp-${id}`,
    severity: 'critical' as const,
    status,
    title,
    summary: `Summary for ${title}`,
    opened_at: '2026-12-12T09:55:00Z',
    acknowledged_at: null,
    acknowledged_by: null,
    resolved_at: null,
    escalated_at: null,
    created_at: '2026-12-12T09:55:00Z',
    updated_at: '2026-12-12T09:55:00Z',
  };
}

class StubWebSocket {
  static instances: StubWebSocket[] = [];
  readonly url: string;
  readyState = 1;
  onopen: ((ev: Event) => void) | null = null;
  onmessage: ((ev: MessageEvent) => void) | null = null;
  onerror: ((ev: Event) => void) | null = null;
  onclose: ((ev: CloseEvent) => void) | null = null;

  constructor(url: string) {
    this.url = url;
    StubWebSocket.instances.push(this);
    queueMicrotask(() => this.onopen?.(new Event('open')));
  }

  emitBatch(items: Array<{ ts: string; node: string; source: string; level: string; line: string }>): void {
    this.onmessage?.(
      new MessageEvent('message', {
        data: JSON.stringify({ type: 'log_batch', dropped: 0, items }),
      }),
    );
  }

  close(): void {
    this.readyState = 3;
    this.onclose?.({ code: 1000 } as CloseEvent);
  }
}

describe('Stage 8 M8.5 Wave 8.5A — UI v5 Fluid Precision & De-Boxification', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    clearAllSwrCache();
    localStorage.clear();
    sessionStorage.clear();
    document.body.innerHTML = '';
    StubWebSocket.instances = [];
    vi.stubGlobal('WebSocket', StubWebSocket as unknown as typeof WebSocket);
  });

  afterEach(() => {
    clearAllSwrCache();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    document.body.innerHTML = '';
  });

  it('Class 1, 2 & 3 (UnderlineTabs): renders gliding active-tab indicator, updates on click & ArrowRight/ArrowLeft, handles zero-geometry jsdom, and disconnects ResizeObserver on unmount', async () => {
    let disconnectCount = 0;
    const observerBox: { cb: ResizeObserverCallback | null } = { cb: null };
    vi.stubGlobal(
      'ResizeObserver',
      class TrackedRO {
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

    const tabs = [
      { id: 'hosts', label: 'Hosts', count: 4 },
      { id: 'clusters', label: 'Clusters', count: 2 },
      { id: 'drift', label: 'Drift' },
    ];

    const wrapper = mount(UnderlineTabs, {
      props: { tabs, modelValue: 'hosts', syncUrl: true },
      global: { plugins: [router] },
      attachTo: document.body,
    });
    await nextTick();

    const glider = () => wrapper.find('[data-testid="underline-tabs-glider"]');
    expect(glider().exists()).toBe(true);

    // Zero-geometry jsdom degrades safely without throwing
    expect(glider().classes()).not.toContain('is-ready');

    // Provide deterministic tab button geometry and trigger ResizeObserver
    const buttons = wrapper.findAll<HTMLButtonElement>('[role="tab"]');
    expect(buttons).toHaveLength(3);
    const geom = [
      { left: 0, width: 88 },
      { left: 108, width: 104 },
      { left: 232, width: 64 },
    ];
    buttons.forEach((btn, idx) => {
      Object.defineProperty(btn.element, 'offsetLeft', { value: geom[idx].left, configurable: true });
      Object.defineProperty(btn.element, 'offsetWidth', { value: geom[idx].width, configurable: true });
    });

    observerBox.cb?.([], {} as ResizeObserver);
    await nextTick();
    expect(glider().classes()).toContain('is-ready');
    expect(glider().classes()).toContain('is-instant');
    expect(glider().attributes('style')).toContain('translate3d(0px, 0px, 0px)');
    expect(glider().attributes('style')).toContain('width: 88px');

    // Click second tab -> glides smoothly (not instant) to x=108px, width=104px
    await buttons[1].trigger('click');
    await flushPromises();
    await nextTick();
    expect(buttons[1].attributes('aria-selected')).toBe('true');
    expect(glider().classes()).not.toContain('is-instant');
    expect(glider().attributes('style')).toContain('translate3d(108px, 0px, 0px)');
    expect(glider().attributes('style')).toContain('width: 104px');

    // ArrowRight -> third tab (x=232px, width=64px)
    await buttons[1].trigger('keydown', { key: 'ArrowRight' });
    await flushPromises();
    await nextTick();
    expect(buttons[2].attributes('aria-selected')).toBe('true');
    expect(glider().attributes('style')).toContain('translate3d(232px, 0px, 0px)');
    expect(glider().attributes('style')).toContain('width: 64px');

    // ArrowLeft -> wraps back to second tab
    await buttons[2].trigger('keydown', { key: 'ArrowLeft' });
    await flushPromises();
    await nextTick();
    expect(buttons[1].attributes('aria-selected')).toBe('true');
    expect(glider().attributes('style')).toContain('translate3d(108px, 0px, 0px)');

    // Cleanup disconnects ResizeObserver cleanly
    wrapper.unmount();
    expect(disconnectCount).toBe(1);

    // Adversarial: mounts & unmounts cleanly even when ResizeObserver is undefined
    vi.stubGlobal('ResizeObserver', undefined);
    const noRoWrap = mount(UnderlineTabs, {
      props: { tabs, modelValue: 'hosts', syncUrl: false },
      global: { plugins: [router] },
    });
    await nextTick();
    expect(noRoWrap.find('[data-testid="underline-tabs-glider"]').exists()).toBe(true);
    noRoWrap.unmount();
  });

  it('Class 1 & 2 (FacetFilterRail): renders facet groups with counts, toggles multi & single select, collapses mobile drawer, and clears all', async () => {
    const groups: FacetGroup[] = [
      {
        id: 'runtime',
        label: 'Runtime Kind',
        multiple: true,
        options: [
          { value: 'bare_metal', label: 'Linux', count: 3, tone: 'emerald' },
          { value: 'docker', label: 'Docker', count: 2, tone: 'teal' },
          { value: 'kubernetes', label: 'K8s', count: 4, tone: 'sky' },
        ],
      },
      {
        id: 'tier',
        label: 'Priority',
        multiple: false,
        options: [
          { value: 'p0', label: 'Critical', count: 1, tone: 'rose' },
          { value: 'p1', label: 'Warning', count: 2, tone: 'amber' },
        ],
      },
    ];

    let model: Record<string, string[]> = { runtime: [], tier: [] };
    const wrapper = mount(FacetFilterRail, {
      props: {
        groups,
        modelValue: model,
        testIdPrefix: 'demo-facet',
        'onUpdate:modelValue': (next: Record<string, string[]>) => {
          model = next;
          void wrapper.setProps({ modelValue: next });
        },
      },
    });

    // Renders both groups and live counts
    expect(wrapper.text()).toContain('Runtime Kind');
    expect(wrapper.text()).toContain('Priority');
    expect(wrapper.find('[data-testid="demo-facet-opt-runtime-bare_metal"]').text()).toContain('3');
    expect(wrapper.find('[data-testid="demo-facet-clear-all"]').exists()).toBe(false);

    // Multi-select toggles two options in runtime group
    const linuxBtn = wrapper.find('[data-testid="demo-facet-opt-runtime-bare_metal"]');
    const k8sBtn = wrapper.find('[data-testid="demo-facet-opt-runtime-kubernetes"]');
    await linuxBtn.trigger('click');
    await nextTick();
    expect(model.runtime).toEqual(['bare_metal']);
    expect(linuxBtn.attributes('aria-pressed')).toBe('true');

    await k8sBtn.trigger('click');
    await nextTick();
    expect(model.runtime).toEqual(['bare_metal', 'kubernetes']);
    expect(k8sBtn.attributes('aria-pressed')).toBe('true');

    // Single-select group swaps selection and unselects on second click
    const p0Btn = wrapper.find('[data-testid="demo-facet-opt-tier-p0"]');
    const p1Btn = wrapper.find('[data-testid="demo-facet-opt-tier-p1"]');
    await p0Btn.trigger('click');
    await nextTick();
    expect(model.tier).toEqual(['p0']);
    await p1Btn.trigger('click');
    await nextTick();
    expect(model.tier).toEqual(['p1']);
    expect(p0Btn.attributes('aria-pressed')).toBe('false');
    expect(p1Btn.attributes('aria-pressed')).toBe('true');

    // Active badge displays total selected count (3) and Clear all resets everything
    expect(wrapper.find('[data-testid="demo-facet-active-count"]').text().trim()).toBe('3');
    const clearBtn = wrapper.find('[data-testid="demo-facet-clear-all"]');
    expect(clearBtn.exists()).toBe(true);
    await clearBtn.trigger('click');
    await nextTick();
    expect(model).toEqual({ runtime: [], tier: [] });
    expect(wrapper.emitted('clear')).toHaveLength(1);
    expect(wrapper.find('[data-testid="demo-facet-clear-all"]').exists()).toBe(false);

    // Mobile drawer toggle updates aria-expanded cleanly
    const mobileToggle = wrapper.find('[data-testid="demo-facet-mobile-toggle"]');
    expect(mobileToggle.attributes('aria-expanded')).toBe('false');
    await mobileToggle.trigger('click');
    expect(mobileToggle.attributes('aria-expanded')).toBe('true');
    await mobileToggle.trigger('click');
    expect(mobileToggle.attributes('aria-expanded')).toBe('false');

    // Group accordion collapse toggles aria-expanded
    const groupToggle = wrapper.find('[data-testid="demo-facet-group-toggle-runtime"]');
    expect(groupToggle.attributes('aria-expanded')).toBe('true');
    await groupToggle.trigger('click');
    expect(groupToggle.attributes('aria-expanded')).toBe('false');

    wrapper.unmount();
  });

  it('Class 1, 2 & 3 (HostsView): integrates FacetFilterRail live with rows AND performs zero-flicker SWR background refresh with Syncing pill', async () => {
    seedAdmin();
    const router = createAppRouter(createMemoryHistory());
    await router.push('/hosts?tab=hosts');
    await router.isReady();

    let hostsPayload = [
      makeHost(NODE_LINUX, 'edge-linux-01', 'bare_metal', 'online'),
      makeHost(NODE_DOCKER, 'app-docker-02', 'docker', 'degraded'),
      makeHost(NODE_K8S, 'prod-k8s-03', 'kubernetes', 'online'),
      makeHost(NODE_SWARM, 'legacy-swarm-04', 'docker_swarm', 'offline'),
    ];
    const pendingRefresh: { resolve: ((res: Response) => void) | null } = { resolve: null };
    let holdNextHostsFetch = false;
    let failNextHostsFetch = false;

    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = String(input);
      if (url.includes('/api/v1/hosts')) {
        if (failNextHostsFetch) {
          failNextHostsFetch = false;
          return Promise.resolve(
            jsonRes({ error: { code: 'UPSTREAM_ERROR', message: 'Transient backend timeout' } }, 503),
          );
        }
        if (holdNextHostsFetch) {
          holdNextHostsFetch = false;
          return new Promise<Response>((resolve) => {
            pendingRefresh.resolve = resolve;
          });
        }
        return Promise.resolve(jsonRes({ data: hostsPayload, meta: { request_id: 'r-h' } }));
      }
      if (url.includes('/api/v1/clusters')) {
        return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-c' } }));
      }
      if (url.includes('/api/v1/metrics/overview')) {
        return Promise.resolve(
          jsonRes({
            data: {
              total_nodes: 4,
              online_nodes: 2,
              degraded_nodes: 1,
              offline_nodes: 1,
              avg_cpu_pct: 32,
              total_mem_used_bytes: 8 * 1024 ** 3,
              total_mem_total_bytes: 32 * 1024 ** 3,
              checked_at: '2026-12-12T10:00:00Z',
              nodes: [],
            },
            meta: { request_id: 'r-ov' },
          }),
        );
      }
      return Promise.resolve(jsonRes({ data: {}, meta: { request_id: 'r-x' } }));
    });

    const wrapper = mount(HostsView, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();

    const rowHostnames = () =>
      wrapper.findAll('table.operational-table tbody tr').map((tr) => tr.find('td').text());

    expect(rowHostnames()).toHaveLength(4);
    expect(wrapper.find('[data-testid="hosts-facet-rail"]').exists()).toBe(true);

    // Filter by Runtime Kind: K8s -> 1 row
    await wrapper.find('[data-testid="hosts-facet-opt-runtime-kubernetes"]').trigger('click');
    await nextTick();
    expect(rowHostnames()).toHaveLength(1);
    expect(rowHostnames()[0]).toContain('prod-k8s-03');

    // Multi-select Runtime Kind: add Linux -> 2 rows
    await wrapper.find('[data-testid="hosts-facet-opt-runtime-bare_metal"]').trigger('click');
    await nextTick();
    expect(rowHostnames()).toHaveLength(2);

    // Combine with Health Status: Attention Needed (degraded) -> 0 matching K8s/Linux
    await wrapper.find('[data-testid="hosts-facet-opt-status-degraded"]').trigger('click');
    await nextTick();
    expect(wrapper.findAll('table.operational-table tbody tr')).toHaveLength(0);

    // Clear all facets -> restores all 4 rows
    await wrapper.find('[data-testid="hosts-facet-clear-all"]').trigger('click');
    await nextTick();
    expect(rowHostnames()).toHaveLength(4);

    // SWR Zero-Flicker Refresh: rows stay mounted (ZERO skeleton) while Syncing… pill shows
    holdNextHostsFetch = true;
    const refreshBtn = wrapper.findAll('button').find((b) => b.text().trim() === 'Refresh');
    expect(refreshBtn).toBeDefined();
    await refreshBtn!.trigger('click');
    await nextTick();

    expect(wrapper.find('[data-testid="hosts-swr-syncing-pill"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="hosts-swr-syncing-pill"]').text()).toContain('Syncing');
    expect(wrapper.find('[aria-busy="true"]').exists()).toBe(false);
    expect(rowHostnames()).toHaveLength(4);

    // Complete refresh with updated host list
    hostsPayload = [
      ...hostsPayload,
      makeHost('11111111-1111-4222-8333-444444444405', 'edge-linux-05', 'bare_metal', 'online'),
    ];
    pendingRefresh.resolve?.(jsonRes({ data: hostsPayload, meta: { request_id: 'r-h2' } }));
    await flushPromises();
    expect(wrapper.find('[data-testid="hosts-swr-syncing-pill"]').exists()).toBe(false);
    expect(rowHostnames()).toHaveLength(5);

    // Adversarial: transient background refresh failure keeps last-good 5 rows rendered + shows inline alert
    failNextHostsFetch = true;
    await refreshBtn!.trigger('click');
    await flushPromises();
    expect(rowHostnames()).toHaveLength(5);
    expect(wrapper.find('[role="alert"]').text()).toContain('Transient backend timeout');

    wrapper.unmount();
  });

  it('Class 1 & 2 (LogsView): integrates FacetFilterRail (Level & Source) live with VirtualWindow rows and syncs Clear All', async () => {
    seedAdmin();
    const router = createAppRouter(createMemoryHistory());
    await router.push('/logs');
    await router.isReady();

    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = String(input);
      if (url.includes('/api/v1/auth/ws-ticket')) {
        return Promise.resolve(jsonRes({ data: { ticket: 'tk-log-facet' }, meta: { request_id: 'r-tk' } }));
      }
      if (url.includes('/api/v1/hosts')) {
        return Promise.resolve(
          jsonRes({
            data: [
              makeHost(NODE_LINUX, 'edge-linux-01', 'bare_metal', 'online'),
              makeHost(NODE_DOCKER, 'app-docker-02', 'docker', 'online'),
            ],
            meta: { request_id: 'r-h' },
          }),
        );
      }
      return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-x' } }));
    });

    const wrapper = mount(LogsView, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();

    expect(wrapper.find('[data-testid="logs-facet-rail"]').exists()).toBe(true);
    expect(StubWebSocket.instances.length).toBeGreaterThan(0);

    StubWebSocket.instances[0].emitBatch([
      { ts: '2026-12-12T10:00:01Z', node: 'edge-linux-01', source: 'nginx', level: 'ERROR', line: 'upstream 502 bad gateway' },
      { ts: '2026-12-12T10:00:02Z', node: 'edge-linux-01', source: 'nginx', level: 'WARN', line: 'slow upstream response' },
      { ts: '2026-12-12T10:00:03Z', node: 'app-docker-02', source: 'postgres', level: 'INFO', line: 'checkpoint complete' },
      { ts: '2026-12-12T10:00:04Z', node: 'app-docker-02', source: 'postgres', level: 'DEBUG', line: 'planner trace detail' },
    ]);
    await nextTick();

    const logRows = () => wrapper.findAll('[data-testid="virtual-log-row"]');
    expect(logRows()).toHaveLength(4);

    // Filter by Level: DEBUG -> 1 row
    await wrapper.find('[data-testid="logs-facet-opt-level-DEBUG"]').trigger('click');
    await nextTick();
    expect(logRows()).toHaveLength(1);
    expect(logRows()[0].text()).toContain('planner trace detail');

    // Multi-select Level: add ERROR -> 2 rows
    await wrapper.find('[data-testid="logs-facet-opt-level-ERROR"]').trigger('click');
    await nextTick();
    expect(logRows()).toHaveLength(2);

    // Combine with Source: nginx -> 1 row (ERROR from nginx)
    await wrapper.find('[data-testid="logs-facet-opt-source-nginx"]').trigger('click');
    await nextTick();
    expect(logRows()).toHaveLength(1);
    expect(logRows()[0].text()).toContain('upstream 502 bad gateway');

    // Clear all facets -> restores all 4 rows
    await wrapper.find('[data-testid="logs-facet-clear-all"]').trigger('click');
    await nextTick();
    expect(logRows()).toHaveLength(4);

    wrapper.unmount();
  });

  it('Class 1, 2 & 3 (AlertsView): adopts zero-flicker SWR background refresh keeping incident rows mounted without skeleton flash or tab snap-back', async () => {
    seedAdmin();
    const router = createAppRouter(createMemoryHistory());
    await router.push('/alerts?tab=incidents');
    await router.isReady();

    let incidentsPayload = [makeIncident(INC_1, 'CPU Saturation > 95%')];
    let holdNextIncidents = false;
    const pendingIncidents: { resolve: ((res: Response) => void) | null } = { resolve: null };
    let failNextIncidents = false;

    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = String(input);
      if (url.includes(`/api/v1/incidents/${INC_1}/rca`) || url.includes(`/api/v1/incidents/${INC_2}/rca`)) {
        return Promise.resolve(jsonRes({ error: { code: 'NOT_FOUND', message: 'none' } }, 404));
      }
      if (url.includes('/api/v1/incidents')) {
        if (failNextIncidents) {
          failNextIncidents = false;
          return Promise.resolve(
            jsonRes({ error: { code: 'UPSTREAM_ERROR', message: 'Alerts backend hiccup' } }, 502),
          );
        }
        if (holdNextIncidents) {
          holdNextIncidents = false;
          return new Promise<Response>((resolve) => {
            pendingIncidents.resolve = resolve;
          });
        }
        return Promise.resolve(
          jsonRes({ data: incidentsPayload, meta: { request_id: 'r-inc', has_more: false } }),
        );
      }
      return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-0', has_more: false } }));
    });

    const wrapper = mount(AlertsView, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();

    expect(wrapper.find(`[data-testid="incident-item-${INC_1}"]`).exists()).toBe(true);

    // Background SWR refresh: keeps existing incident mounted, ZERO skeleton, shows Syncing… pill
    holdNextIncidents = true;
    const refreshBtn = wrapper.findAll('button').find((b) => b.text().trim() === 'Refresh');
    expect(refreshBtn).toBeDefined();
    await refreshBtn!.trigger('click');
    await nextTick();

    expect(wrapper.find('[data-testid="alerts-swr-syncing-pill"]').exists()).toBe(true);
    expect(wrapper.find('[aria-busy="true"]').exists()).toBe(false);
    expect(wrapper.find(`[data-testid="incident-item-${INC_1}"]`).exists()).toBe(true);

    incidentsPayload = [
      makeIncident(INC_1, 'CPU Saturation > 95%'),
      makeIncident(INC_2, 'Disk Full on worker-02'),
    ];
    pendingIncidents.resolve?.(
      jsonRes({ data: incidentsPayload, meta: { request_id: 'r-inc2', has_more: false } }),
    );
    await flushPromises();
    expect(wrapper.find('[data-testid="alerts-swr-syncing-pill"]').exists()).toBe(false);
    expect(wrapper.find(`[data-testid="incident-item-${INC_2}"]`).exists()).toBe(true);

    // Switch tab to rules -> stays on rules across background refresh (zero tab snap-back)
    await wrapper.findAll('[role="tab"]')[1].trigger('click');
    await flushPromises();
    expect(router.currentRoute.value.query.tab).toBe('rules');
    failNextIncidents = true;
    await refreshBtn!.trigger('click');
    await flushPromises();
    expect(router.currentRoute.value.query.tab).toBe('rules');
    expect(wrapper.find('[role="alert"]').text()).toContain('Alerts backend hiccup');

    wrapper.unmount();
  });

  it('Class 1 & 3 (AppShell & SlideOverDrawer): renders RouterView inside <Transition name="route-fluid"> across route switches and SlideOverDrawer inside <Transition name="drawer-spring">', async () => {
    seedAdmin();
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = String(input);
      if (url.includes('/api/v1/auth/ws-ticket')) {
        return Promise.resolve(jsonRes({ data: { ticket: 'tk-shell' }, meta: { request_id: 'r-tk' } }));
      }
      if (url.includes('/api/v1/hosts')) {
        return Promise.resolve(
          jsonRes({
            data: [makeHost(NODE_LINUX, 'edge-linux-01', 'bare_metal', 'online')],
            meta: { request_id: 'r-h' },
          }),
        );
      }
      return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-x' } }));
    });

    const router = createAppRouter(createMemoryHistory());
    await router.push('/hosts');
    await router.isReady();

    // Stub transition explicitly so we can verify <Transition name="route-fluid" mode="out-in"> contract
    const shell = mount(AppShell, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();

    const routeTransition = shell.find('transition-stub[name="route-fluid"]');
    expect(routeTransition.exists()).toBe(true);
    expect(routeTransition.attributes('mode')).toBe('out-in');
    expect(shell.findComponent(HostsView).exists()).toBe(true);

    // Switch route /hosts -> /logs cleanly
    await router.push('/logs');
    await flushPromises();
    await nextTick();
    expect(shell.find('.app-content.route-logs').exists()).toBe(true);
    expect(shell.findComponent(LogsView).exists()).toBe(true);
    expect(shell.findComponent(HostsView).exists()).toBe(false);
    // Verify zero dynamic <style> tags injected into document.head (CSP style-src 'self')
    expect(document.head.querySelectorAll('style')).toHaveLength(0);
    shell.unmount();

    // SlideOverDrawer wraps backdrop in <Transition name="drawer-spring">
    const drawer = mount(SlideOverDrawer, {
      props: { open: true, title: 'Fluid Spring Sheet' },
      attachTo: document.body,
    });
    await nextTick();
    expect(document.body.querySelector('transition-stub[name="drawer-spring"]')).not.toBeNull();
    expect(document.body.querySelector('.drawer-panel')).not.toBeNull();
    await drawer.setProps({ open: false });
    await nextTick();
    expect(document.body.querySelector('.drawer-panel')).toBeNull();
    drawer.unmount();
  });

  it('Class 2 & 3 (LogsView bi-directional source multi-select): single-select syncs selectedSource/?app= and adding a second source widens selectedSource back to all', async () => {
    seedAdmin();
    const router = createAppRouter(createMemoryHistory());
    await router.push('/logs');
    await router.isReady();

    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = String(input);
      if (url.includes('/api/v1/auth/ws-ticket')) {
        return Promise.resolve(jsonRes({ data: { ticket: 'tk-log-src' }, meta: { request_id: 'r-tk' } }));
      }
      if (url.includes('/api/v1/hosts')) {
        return Promise.resolve(
          jsonRes({
            data: [makeHost(NODE_LINUX, 'edge-linux-01', 'bare_metal', 'online')],
            meta: { request_id: 'r-h' },
          }),
        );
      }
      return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-x' } }));
    });

    const wrapper = mount(LogsView, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();

    expect(StubWebSocket.instances.length).toBeGreaterThan(0);
    StubWebSocket.instances[0].emitBatch([
      { ts: '2026-12-12T10:00:01Z', node: 'edge-linux-01', source: 'nginx', level: 'INFO', line: 'nginx line 1' },
      { ts: '2026-12-12T10:00:02Z', node: 'edge-linux-01', source: 'postgres', level: 'INFO', line: 'pg line 1' },
      { ts: '2026-12-12T10:00:03Z', node: 'edge-linux-01', source: 'redis', level: 'INFO', line: 'redis line 1' },
    ]);
    await nextTick();

    const logRows = () => wrapper.findAll('[data-testid="virtual-log-row"]');
    expect(logRows()).toHaveLength(3);

    // 1. Single-select 'nginx' in FacetFilterRail -> syncs selectedSource='nginx' (?app=nginx)
    await wrapper.find('[data-testid="logs-facet-opt-source-nginx"]').trigger('click');
    await flushPromises();
    await nextTick();
    expect(router.currentRoute.value.query.app).toBe('nginx');
    expect(logRows()).toHaveLength(1);
    expect(logRows()[0].text()).toContain('nginx line 1');

    // 2. Add second source 'postgres' -> widens selectedSource back to 'all' (?app removed) and shows both nginx + postgres
    await wrapper.find('[data-testid="logs-facet-opt-source-postgres"]').trigger('click');
    await flushPromises();
    await nextTick();
    expect(router.currentRoute.value.query.app).toBeUndefined();
    expect(logRows()).toHaveLength(2);
    expect(logRows().map((r) => r.text()).join(' ')).toContain('nginx line 1');
    expect(logRows().map((r) => r.text()).join(' ')).toContain('pg line 1');

    // 3. Uncheck 'nginx' -> remaining single source 'postgres' syncs selectedSource='postgres' (?app=postgres)
    await wrapper.find('[data-testid="logs-facet-opt-source-nginx"]').trigger('click');
    await flushPromises();
    await nextTick();
    expect(router.currentRoute.value.query.app).toBe('postgres');
    expect(logRows()).toHaveLength(1);
    expect(logRows()[0].text()).toContain('pg line 1');

    wrapper.unmount();
  });

  it('Class 2 & 3 (AlertsView cross-workspace SWR isolation): in-flight handleAck and loadMoreIncidents from WS A never pollute WS B cache after workspace switch', async () => {
    seedAdmin(WS_ID);
    const auth = useAuthStore();
    const router = createAppRouter(createMemoryHistory());
    await router.push('/alerts?tab=incidents');
    await router.isReady();

    const incA1 = makeIncident(INC_1, 'WS-A Primary Incident', 'open');
    const incA2 = makeIncident(INC_2, 'WS-A Page-2 Incident', 'open');
    const incB1 = { ...makeIncident(INC_B, 'WS-B Isolated Incident', 'open'), workspace_id: WS_ID_B };

    const pendingAck: { resolve: ((res: Response) => void) | null } = { resolve: null };
    const pendingLoadMore: { resolve: ((res: Response) => void) | null } = { resolve: null };

    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = String(input);
      const wsHeader = new Headers(init?.headers).get('X-Workspace-Id');
      if (url.includes('/rca')) {
        return Promise.resolve(jsonRes({ error: { code: 'NOT_FOUND', message: 'none' } }, 404));
      }
      if (url.includes(`/api/v1/incidents/${INC_1}/ack`)) {
        return new Promise<Response>((resolve) => {
          pendingAck.resolve = resolve;
        });
      }
      if (url.includes('/api/v1/incidents') && url.includes('cursor=cur-a-2')) {
        return new Promise<Response>((resolve) => {
          pendingLoadMore.resolve = resolve;
        });
      }
      if (url.includes('/api/v1/incidents')) {
        if (wsHeader === WS_ID_B) {
          return Promise.resolve(
            jsonRes({ data: [incB1], meta: { request_id: 'r-inc-b', has_more: false } }),
          );
        }
        return Promise.resolve(
          jsonRes({
            data: [incA1],
            meta: { request_id: 'r-inc-a', has_more: true, next_cursor: 'cur-a-2' },
          }),
        );
      }
      return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-0', has_more: false } }));
    });

    const wrapper = mount(AlertsView, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();
    expect(wrapper.find(`[data-testid="incident-item-${INC_1}"]`).exists()).toBe(true);

    // Kick off BOTH in-flight handleAck AND loadMoreIncidents in WS A
    await wrapper.find('[data-testid="incident-ack-btn"]').trigger('click');
    const loadMoreBtn = wrapper.findAll('button').find((b) => b.text().trim() === 'Load More Incidents');
    expect(loadMoreBtn).toBeDefined();
    await loadMoreBtn!.trigger('click');
    await nextTick();
    expect(pendingAck.resolve).not.toBeNull();
    expect(pendingLoadMore.resolve).not.toBeNull();

    // Switch workspace to WS B while both WS A promises are still pending
    auth.setWorkspaceId(WS_ID_B);
    await flushPromises();
    await nextTick();
    expect(wrapper.find(`[data-testid="incident-item-${INC_B}"]`).exists()).toBe(true);
    expect(wrapper.find(`[data-testid="incident-item-${INC_1}"]`).exists()).toBe(false);

    // Now resolve stale WS A ack & loadMore responses -> MUST NOT pollute WS B list or show WS A notice!
    pendingAck.resolve?.(
      jsonRes({
        data: { ...incA1, status: 'acknowledged', acknowledged_at: '2026-12-12T10:05:00Z' },
        meta: { request_id: 'r-ack-a' },
      }),
    );
    pendingLoadMore.resolve?.(
      jsonRes({ data: [incA2], meta: { request_id: 'r-more-a', has_more: false } }),
    );
    await flushPromises();
    await nextTick();

    expect(wrapper.find(`[data-testid="incident-item-${INC_B}"]`).exists()).toBe(true);
    expect(wrapper.find(`[data-testid="incident-item-${INC_1}"]`).exists()).toBe(false);
    expect(wrapper.find(`[data-testid="incident-item-${INC_2}"]`).exists()).toBe(false);
    expect(wrapper.find('.notice-banner').exists()).toBe(false);
    expect(wrapper.text()).not.toContain('WS-A Primary Incident');
    expect(wrapper.text()).not.toContain('WS-A Page-2 Incident');

    wrapper.unmount();
  });
});
