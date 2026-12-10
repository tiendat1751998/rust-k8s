import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { nextTick } from 'vue';
import { listOidcProviders } from '@/api/client';
import { approveApproval, listApprovals, rejectApproval } from '@/api/approvals';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import { MAX_DOCK_TABS, useTerminalStore } from '@/stores/terminalStore';
import { createAppRouter } from '@/router';
import { utf8ToBase64 } from '@/utils/format';
import BaseIcon from '@/components/common/BaseIcon.vue';
import AppShell from '@/components/layout/AppShell.vue';

const WS_PRIMARY = 'aaaaaaaa-1111-2222-3333-444444444444';
const WS_SECONDARY = 'bbbbbbbb-1111-2222-3333-444444444444';

function jsonRes(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

async function selectWorkspaceOption(
  wrapper: ReturnType<typeof mount>,
  workspaceName: string,
): Promise<void> {
  await wrapper.find('#sidebar-workspace-select').trigger('click');
  await flushPromises();
  const options = Array.from(document.body.querySelectorAll<HTMLElement>('[role="option"]'));
  const target = options.find((opt) => opt.textContent?.includes(workspaceName));
  expect(target).toBeDefined();
  target?.click();
  await flushPromises();
}

class StubWebSocket {
  static instances: StubWebSocket[] = [];
  readonly url: string;
  readonly protocols?: string | string[];
  readyState = 1;
  onopen: ((ev: Event) => void) | null = null;
  onmessage: ((ev: MessageEvent) => void) | null = null;
  onerror: ((ev: Event) => void) | null = null;
  onclose: ((ev: CloseEvent) => void) | null = null;
  sent: string[] = [];
  closedCount = 0;

  constructor(url: string, protocols?: string | string[]) {
    this.url = url;
    this.protocols = protocols;
    StubWebSocket.instances.push(this);
    queueMicrotask(() => this.onopen?.(new Event('open')));
  }

  send(data: string): void {
    this.sent.push(data);
  }

  close(): void {
    this.closedCount += 1;
    this.readyState = 3;
    this.onclose?.({ code: 1000 } as CloseEvent);
  }

  emitFrame(payload: unknown): void {
    this.onmessage?.({ data: JSON.stringify(payload) } as MessageEvent);
  }
}

describe('Stage 2 Wave 2.1B Shell, Icons, Notification Center, Dynamic Ctrl+K & Persistent Xterm Dock', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    localStorage.clear();
    sessionStorage.clear();
    document.documentElement.removeAttribute('data-theme');
    document.body.innerHTML = '';
    StubWebSocket.instances = [];
    vi.stubGlobal('WebSocket', StubWebSocket as unknown as typeof WebSocket);
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    document.body.innerHTML = '';
  });

  it('renders @iconify/vue lucide icons cleanly across all Stage 2 icon names and unknown fallback', () => {
    const names = [
      'overview',
      'hosts',
      'workloads',
      'logs',
      'alerts',
      'backups',
      'automation',
      'settings',
      'terminal',
      'chevron-up',
      'maximize',
      'minimize',
      'check-circle',
      'circle',
      'arrow-right',
      'bell-off',
      'key-round',
      'users',
      'webhook',
      'file-text',
      'trash',
      'external-link',
      'info',
      'bell',
      'activity',
      'more-horizontal',
      'inbox',
      'non-existent-icon',
    ];
    for (const name of names) {
      const icon = mount(BaseIcon, { props: { name, size: 18 } });
      const svg = icon.find('svg');
      expect(svg.exists()).toBe(true);
      expect(svg.attributes('aria-hidden')).toBe('true');
      expect(svg.attributes('stroke-width')).toBe('1.75');
      icon.unmount();
    }
  });

  it('provides public listOidcProviders without workspace header and typed approvals API client', async () => {
    const seenHeaders: { oidcWs: string | null; listUrl: string; approveUrl: string; rejectBody: string | null } = {
      oidcWs: null,
      listUrl: '',
      approveUrl: '',
      rejectBody: null,
    };
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const headers = new Headers(init?.headers);
      if (url.includes('/api/v1/auth/oidc/providers')) {
        seenHeaders.oidcWs = headers.get('X-Workspace-Id');
        return jsonRes({
          data: [{ slug: 'okta', display_name: 'Okta SSO', issuer_url: 'https://idp.example.com', scopes: ['openid', 'email'] }],
          meta: { request_id: 'r-oidc' },
        });
      }
      if (url.includes('/api/v1/approvals/req-1/approve')) {
        seenHeaders.approveUrl = url;
        return jsonRes({ data: { id: 'req-1', status: 'approved' }, meta: { request_id: 'r-app' } });
      }
      if (url.includes('/api/v1/approvals/req-1/reject')) {
        seenHeaders.rejectBody = String(init?.body ?? '');
        return jsonRes({ data: { id: 'req-1', status: 'rejected' }, meta: { request_id: 'r-rej' } });
      }
      if (url.includes('/api/v1/approvals')) {
        seenHeaders.listUrl = url;
        return jsonRes({
          data: [{ id: 'req-1', workspace_id: WS_PRIMARY, action_kind: 'host.pty', target_id: 'node-1', payload_sha256: 'ab'.repeat(32), requested_by: 'u-1', approved_by: null, status: 'pending', reason: 'diag', created_at: '2026-12-01T00:00:00Z', decided_at: null, expires_at: '2026-12-01T01:00:00Z' }],
          meta: { request_id: 'r-list', has_more: false },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    // Unauthenticated + empty workspaceId must succeed for OIDC provider discovery
    const providers = await listOidcProviders();
    expect(providers).toHaveLength(1);
    expect(providers[0].slug).toBe('okta');
    expect(seenHeaders.oidcWs).toBeNull();

    useAuthStore().setSession('jwt-adm', {
      id: 'u-adm',
      email: 'adm@local',
      display_name: 'Admin',
      role: 'admin',
      workspace_id: WS_PRIMARY,
      totp_enabled: true,
    });
    const listRes = await listApprovals({ status: 'pending', limit: 10 });
    expect(seenHeaders.listUrl).toContain('status=pending');
    expect(seenHeaders.listUrl).toContain('limit=10');
    expect(listRes.data[0].action_kind).toBe('host.pty');

    await approveApproval('req-1');
    expect(seenHeaders.approveUrl).toContain('/api/v1/approvals/req-1/approve');

    await rejectApproval('req-1', 'Maintenance window closed');
    expect(seenHeaders.rejectBody).toContain('Maintenance window closed');
  });

  it('deduplicates workspace switcher to sidebar only, expands collapsed sidebar on switcher click, and resets cluster/namespace on workspace change', async () => {
    const auth = useAuthStore();
    const app = useAppStore();
    auth.setSession('jwt-adm', {
      id: 'u-adm',
      email: 'adm@local',
      display_name: 'Admin',
      role: 'admin',
      workspace_id: WS_PRIMARY,
      totp_enabled: true,
      workspaces: [
        { id: WS_PRIMARY, name: 'Prod Core', role: 'admin' },
        { id: WS_SECONDARY, name: 'Staging Edge', role: 'operator' },
      ],
    });
    app.availableClusters = [{ id: 'cls-prod', name: 'prod' }];
    app.selectedClusterId = 'cls-prod';
    app.selectedNamespace = 'payments';

    vi.spyOn(globalThis, 'fetch').mockResolvedValue(jsonRes({ data: [], meta: { request_id: 'r-x' } }));

    const router = createAppRouter(createMemoryHistory());
    await router.push('/workloads');
    await router.isReady();

    const wrapper = mount(AppShell, { global: { plugins: [router] }, attachTo: document.body });
    await flushPromises();

    // Only sidebar workspace switcher exists; HUD keeps cluster & namespace only
    expect(wrapper.find('#sidebar-workspace-select').exists()).toBe(true);
    expect(wrapper.find('#hud-workspace-select').exists()).toBe(false);
    expect(wrapper.find('#hud-cluster-select').exists()).toBe(true);
    expect(wrapper.find('#hud-namespace-select').exists()).toBe(true);

    // Switching workspace resets cluster & namespace to 'all'
    await selectWorkspaceOption(wrapper, 'Staging Edge');
    expect(auth.workspaceId).toBe(WS_SECONDARY);
    expect(app.selectedClusterId).toBe('all');
    expect(app.selectedNamespace).toBe('all');

    // Collapsed sidebar renders expand button that expands sidebar and focuses #sidebar-workspace-select
    app.toggleSidebar();
    await nextTick();
    const expandBtn = wrapper.find<HTMLButtonElement>('[aria-label="Expand sidebar to switch workspace"]');
    expect(expandBtn.exists()).toBe(true);
    await expandBtn.trigger('click');
    await nextTick();
    expect(app.sidebarCollapsed).toBe(false);
    expect(document.activeElement?.id).toBe('sidebar-workspace-select');

    wrapper.unmount();
  });

  it('NotificationCenterPopover gates /approvals by role (viewer skips), supports idempotent inline Ack, and closes on Escape restoring focus', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-view', {
      id: 'u-view',
      email: 'viewer@local',
      display_name: 'Viewer',
      role: 'viewer',
      workspace_id: WS_PRIMARY,
      totp_enabled: false,
    });

    const calledUrls: string[] = [];
    let ackCalls = 0;
    const ackGate: { resolve: ((r: Response) => void) | null } = { resolve: null };
    const openIncident = {
      id: 'inc-9',
      workspace_id: WS_PRIMARY,
      rule_id: 'rule-1',
      node_id: 'node-1',
      fingerprint: 'fp-9',
      severity: 'critical',
      status: 'open',
      title: 'High CPU on edge-01',
      summary: 'cpu_pct > 95',
      acknowledged_by: null,
      opened_at: '2026-12-01T07:00:00Z',
      resolved_at: null,
    };

    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = String(input);
      calledUrls.push(url);
      if (url.includes('/api/v1/incidents/inc-9/ack') && init?.method === 'POST') {
        ackCalls += 1;
        return new Promise<Response>((resolve) => {
          ackGate.resolve = resolve;
        });
      }
      if (url.includes('/api/v1/incidents')) {
        return Promise.resolve(jsonRes({ data: [openIncident], meta: { request_id: 'r-inc', has_more: false } }));
      }
      if (url.includes('/api/v1/approvals')) {
        return Promise.resolve(
          jsonRes({
            data: [{ id: 'apr-1', workspace_id: WS_PRIMARY, action_kind: 'host.drain', target_id: 'node-1', payload_sha256: 'cc'.repeat(32), requested_by: 'u-op', approved_by: null, status: 'pending', reason: 'patch', created_at: '2026-12-01T07:30:00Z', decided_at: null, expires_at: new Date(Date.now() + 600_000).toISOString() }],
            meta: { request_id: 'r-apr', has_more: false },
          }),
        );
      }
      return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-x' } }));
    });

    const router = createAppRouter(createMemoryHistory());
    await router.push('/');
    await router.isReady();

    // 1. Viewer: fetches incidents, NEVER fetches /api/v1/approvals
    const viewerWrapper = mount(AppShell, { global: { plugins: [router] }, attachTo: document.body });
    await flushPromises();
    expect(calledUrls.some((u) => u.includes('/api/v1/incidents'))).toBe(true);
    expect(calledUrls.some((u) => u.includes('/api/v1/approvals'))).toBe(false);

    const bellBtn = viewerWrapper.find<HTMLButtonElement>('button[aria-label="Open notifications"]');
    bellBtn.element.focus();
    await bellBtn.trigger('click');
    await flushPromises();
    const popover = document.body.querySelector<HTMLElement>('[role="dialog"][aria-label="Notification Center"]');
    expect(popover).not.toBeNull();
    expect(popover?.getAttribute('aria-modal')).toBe('false');
    expect(popover?.textContent).toContain('High CPU on edge-01');
    expect(popover?.querySelector('[data-testid="notif-ack-inc-9"]')).toBeNull();

    // Escape closes popover and restores focus
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }));
    await nextTick();
    expect(document.body.querySelector('[aria-label="Notification Center"]')).toBeNull();
    expect(document.activeElement).toBe(bellBtn.element);
    viewerWrapper.unmount();

    // 2. Operator: fetches BOTH incidents and approvals, allows idempotent Ack
    calledUrls.length = 0;
    auth.setSession('jwt-op', {
      id: 'u-op',
      email: 'op@local',
      display_name: 'Operator',
      role: 'operator',
      workspace_id: WS_PRIMARY,
      totp_enabled: false,
    });
    const opWrapper = mount(AppShell, { global: { plugins: [router] }, attachTo: document.body });
    await flushPromises();
    expect(calledUrls.some((u) => u.includes('/api/v1/approvals'))).toBe(true);

    const opBell = opWrapper.find<HTMLButtonElement>('button[aria-label="Open notifications"]');
    expect(opBell.text()).toContain('2');
    await opBell.trigger('click');
    await flushPromises();

    const opPopover = document.body.querySelector('[aria-label="Notification Center"]');
    expect(opPopover?.textContent).toContain('host.drain');
    const ackBtn = opPopover?.querySelector<HTMLButtonElement>('[data-testid="notif-ack-inc-9"]');
    expect(ackBtn).not.toBeNull();

    // Rapid double-click sends only 1 POST /ack
    ackBtn?.click();
    await nextTick();
    ackBtn?.click();
    expect(ackCalls).toBe(1);
    ackGate.resolve?.(jsonRes({ data: { ...openIncident, status: 'acknowledged', acknowledged_by: 'u-op' }, meta: { request_id: 'r-ack' } }));
    await flushPromises();
    expect(document.body.querySelector('[data-testid="notif-ack-inc-9"]')).toBeNull();

    opWrapper.unmount();
  });

  it('CommandPaletteModal dynamically queries live hosts/workloads/playbooks and aborts pending fetches on close', async () => {
    useAuthStore().setSession('jwt-adm', {
      id: 'u-adm',
      email: 'adm@local',
      display_name: 'Admin',
      role: 'admin',
      workspace_id: WS_PRIMARY,
      totp_enabled: true,
    });

    const signals: AbortSignal[] = [];
    let holdRequests = false;
    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = String(input);
      if (init?.signal) signals.push(init.signal);
      if (holdRequests && (url.includes('/api/v1/hosts') || url.includes('/api/v1/workloads'))) {
        return new Promise<Response>(() => {});
      }
      if (url.includes('/api/v1/hosts')) {
        return Promise.resolve(jsonRes({ data: [{ id: 'h-99', hostname: 'prod-db-01', status: 'online', runtime_kind: 'bare_metal' }], meta: { request_id: 'r-h' } }));
      }
      if (url.includes('/api/v1/clusters')) {
        return Promise.resolve(jsonRes({ data: [{ id: 'c-1', name: 'eks-main', kind: 'kubernetes', status: 'healthy' }], meta: { request_id: 'r-c' } }));
      }
      if (url.includes('/api/v1/workloads')) {
        return Promise.resolve(jsonRes({ data: { k8s_configured: true, items: [{ id: 'pod:default:billing-api', runtime: 'k8s', kind: 'pod', name: 'billing-api', namespace: 'default', node_id: null, node_name: null, image: 'bill:1', status: 'Running', replicas_desired: null, replicas_ready: null, created_at: null }] }, meta: { request_id: 'r-w' } }));
      }
      if (url.includes('/api/v1/automation/playbooks')) {
        return Promise.resolve(jsonRes({ data: [{ id: 'pb-9', name: 'Prune Cache' }], meta: { request_id: 'r-p' } }));
      }
      return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-x' } }));
    });

    const router = createAppRouter(createMemoryHistory());
    await router.push('/');
    await router.isReady();

    const wrapper = mount(AppShell, { global: { plugins: [router] }, attachTo: document.body });
    await flushPromises();

    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', ctrlKey: true }));
    await flushPromises();

    const input = document.body.querySelector<HTMLInputElement>('#command-palette-input');
    expect(input).not.toBeNull();
    if (input) {
      input.value = 'prod-db-01';
      input.dispatchEvent(new Event('input'));
    }
    await nextTick();
    expect(document.body.textContent).toContain('prod-db-01');

    if (input) {
      input.value = 'billing-api';
      input.dispatchEvent(new Event('input'));
    }
    await nextTick();
    expect(document.body.textContent).toContain('billing-api');

    // Selecting billing-api navigates to /workloads and closes palette
    const itemBtn = document.body.querySelector<HTMLButtonElement>('.palette-item');
    itemBtn?.click();
    await flushPromises();
    expect(router.currentRoute.value.path).toBe('/workloads');

    // Re-open with hanging fetches and close immediately -> AbortSignal fires
    holdRequests = true;
    signals.length = 0;
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', ctrlKey: true }));
    await nextTick();
    expect(signals.some((s) => !s.aborted)).toBe(true);
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }));
    await nextTick();
    expect(signals.every((s) => s.aborted)).toBe(true);

    wrapper.unmount();
  });

  it('persists multi-tab xterm CanvasAddon dock across route navigation, enforces 8-tab cap, and closes all WS on workspace switch and logout', async () => {
    const auth = useAuthStore();
    const app = useAppStore();
    const terminalStore = useTerminalStore();

    auth.setSession('jwt-adm', {
      id: 'u-adm',
      email: 'adm@local',
      display_name: 'Admin',
      role: 'admin',
      workspace_id: WS_PRIMARY,
      totp_enabled: true,
      workspaces: [
        { id: WS_PRIMARY, name: 'Primary WS', role: 'admin' },
        { id: WS_SECONDARY, name: 'Secondary WS', role: 'admin' },
      ],
    });

    vi.spyOn(globalThis, 'fetch').mockResolvedValue(jsonRes({ data: [], meta: { request_id: 'r-x' } }));

    const router = createAppRouter(createMemoryHistory());
    await router.push('/workloads');
    await router.isReady();

    const wrapper = mount(AppShell, { global: { plugins: [router] }, attachTo: document.body });
    await flushPromises();

    // Open Host PTY & Container Exec tabs
    terminalStore.openSession({
      id: 'pty:node-1',
      kind: 'pty',
      title: 'PTY edge-01',
      subtitle: 'bare_metal · 30m max',
      wsUrl: 'ws://localhost:3000/api/v1/hosts/node-1/pty?workspace_id=' + WS_PRIMARY,
      ticket: 't-pty-1',
    });
    terminalStore.openSession({
      id: 'exec:web-1',
      kind: 'exec',
      title: 'Exec web-1',
      subtitle: 'docker · 15m idle',
      wsUrl: 'ws://localhost:3000/api/v1/workloads/docker/web-1/exec?workspace_id=' + WS_PRIMARY,
      ticket: 't-exec-1',
      shellCmd: '/bin/sh',
      idleResetOnActivity: true,
    });
    await flushPromises();
    await nextTick();

    expect(StubWebSocket.instances).toHaveLength(2);
    expect(StubWebSocket.instances[0].protocols).toEqual(['k8sagents-v1', 'k8sagents-ticket.t-pty-1']);
    expect(StubWebSocket.instances[1].protocols).toEqual(['k8sagents-v1', 'k8sagents-ticket.t-exec-1']);

    // CanvasAddon rendered <canvas> elements and ZERO injected <style> inside .xterm
    const dock = wrapper.find('.terminal-dock');
    expect(dock.exists()).toBe(true);
    expect(dock.findAll('canvas').length).toBeGreaterThan(0);
    expect(dock.findAll('.xterm style')).toHaveLength(0);

    // Tab buttons and sibling close buttons are NOT nested
    const roleTabs = dock.findAll('[role="tab"]');
    expect(roleTabs).toHaveLength(2);
    for (const tabBtn of roleTabs) {
      expect(tabBtn.find('button').exists()).toBe(false);
    }

    // Stream output frame from WS -> processed cleanly
    StubWebSocket.instances[1].emitFrame({
      type: 'stdout',
      data_b64: utf8ToBase64('root@web-1:/# \r\n'),
    });
    await nextTick();

    // Navigate from /workloads -> /logs: terminal dock and sockets stay alive!
    await router.push('/logs');
    await flushPromises();
    expect(terminalStore.tabs).toHaveLength(2);
    expect(terminalStore.dockMode).toBe('open');
    expect(StubWebSocket.instances[0].readyState).toBe(1);
    expect(StubWebSocket.instances[1].readyState).toBe(1);

    // Minimize / Maximize / Restore modes
    await dock.find('[aria-label="Minimize terminal dock"]').trigger('click');
    expect(terminalStore.dockMode).toBe('minimized');
    await dock.find('[aria-label="Maximize terminal dock"]').trigger('click');
    expect(terminalStore.dockMode).toBe('maximized');
    await dock.find('[aria-label="Restore terminal dock"]').trigger('click');
    expect(terminalStore.dockMode).toBe('open');

    // Soft key sends stdin frame
    await dock.find('[data-testid="dock-softkey-ctrl-c"]').trigger('click');
    expect(StubWebSocket.instances[1].sent.some((m) => m.includes('"type":"stdin"'))).toBe(true);

    // Theme toggle updates without crashing xterm
    app.toggleTheme();
    await nextTick();

    // Enforce MAX_DOCK_TABS = 8 cap
    for (let i = 3; i <= MAX_DOCK_TABS + 2; i += 1) {
      terminalStore.openSession({
        id: `exec:extra-${i}`,
        kind: 'exec',
        title: `Exec extra-${i}`,
        wsUrl: `ws://localhost:3000/api/v1/workloads/docker/extra-${i}/exec`,
        ticket: `t-${i}`,
      });
    }
    await nextTick();
    expect(terminalStore.tabs).toHaveLength(MAX_DOCK_TABS);

    // Switching workspace closes ALL live WebSockets and clears dock
    const activeSockets = [...StubWebSocket.instances];
    await selectWorkspaceOption(wrapper, 'Secondary WS');
    expect(terminalStore.tabs).toHaveLength(0);
    expect(terminalStore.dockMode).toBe('hidden');
    expect(activeSockets.every((s) => s.closedCount >= 1)).toBe(true);

    // Re-open session and logout -> closes WS and clears dock
    terminalStore.openSession({
      id: 'pty:node-2',
      kind: 'pty',
      title: 'PTY edge-02',
      wsUrl: 'ws://localhost:3000/api/v1/hosts/node-2/pty',
      ticket: 't-pty-2',
    });
    await nextTick();
    const logoutSocket = StubWebSocket.instances.at(-1)!;
    auth.clearSession();
    await flushPromises();
    expect(logoutSocket.closedCount).toBeGreaterThanOrEqual(1);
    expect(terminalStore.tabs).toHaveLength(0);

    wrapper.unmount();
  });
});
