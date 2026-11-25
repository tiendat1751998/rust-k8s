import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { nextTick } from 'vue';
import { DEFAULT_WORKSPACE_ID } from '@/api/client';
import type { IncidentDto } from '@/api/alerts';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import { createAppRouter } from '@/router';
import AppShell from '@/components/layout/AppShell.vue';
import AlertsView from '@/views/AlertsView.vue';
import BackupsView from '@/views/BackupsView.vue';
import SettingsView from '@/views/SettingsView.vue';

const jsonRes = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

const adminUser = {
  id: 'u-admin',
  email: 'admin@local',
  display_name: 'Admin',
  role: 'admin' as const,
  workspace_id: DEFAULT_WORKSPACE_ID,
  totp_enabled: true,
};

const hostFixture = {
  id: 'node-1',
  workspace_id: DEFAULT_WORKSPACE_ID,
  cluster_id: null,
  hostname: 'edge-01',
  runtime_kind: 'docker',
  status: 'online',
  agent_version: '0.1.0',
  os_arch: 'linux/amd64',
  host_shell_enabled: false,
  last_heartbeat_at: '2026-11-23T15:00:00Z',
  checked_at: '2026-11-23T15:00:00Z',
  metadata: {},
  tunnel_connected: true,
  tunnel_rtt_ms: 3,
  dropped_logs_total: 0,
  created_at: '2026-11-23T00:00:00Z',
  updated_at: '2026-11-23T15:00:00Z',
};

describe('T015 Round 1 Review Fixes', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    localStorage.clear();
    sessionStorage.clear();
    document.body.innerHTML = '';
  });

  afterEach(() => {
    vi.restoreAllMocks();
    document.body.innerHTML = '';
  });

  it('AlertsView refreshes app.alertCount on ack, shows "in ..." for muted rule, and preserves existing target_scope on edit', async () => {
    useAuthStore().setSession('jwt-adm', adminUser);
    const app = useAppStore();
    app.alertCount = 1;
    const router = createAppRouter(createMemoryHistory());
    await router.push('/alerts?tab=incidents');
    await router.isReady();

    const incidents: IncidentDto[] = [
      { id: 'inc-open', workspace_id: DEFAULT_WORKSPACE_ID, rule_id: 'rule-1', node_id: 'node-1', fingerprint: 'fp-1', severity: 'critical', status: 'open', title: 'High CPU', summary: 'cpu > 90', acknowledged_by: null, opened_at: '2026-11-23T15:00:00Z', resolved_at: null },
    ];
    const captured = { savedRuleBody: null as Record<string, unknown> | null };
    const futureSilence = new Date(Date.now() + 3_600_000).toISOString();

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.includes('/api/v1/incidents/inc-open/ack') && method === 'POST') {
        incidents[0] = { ...incidents[0], status: 'acknowledged', acknowledged_by: 'u-admin' };
        return jsonRes({ data: incidents[0], meta: { request_id: 'r-ack' } });
      }
      if (url.includes('/api/v1/incidents')) return jsonRes({ data: incidents, meta: { request_id: 'r-inc', has_more: false } });
      if (url.includes('/api/v1/alerts/rules/rule-1') && method === 'PUT') {
        captured.savedRuleBody = JSON.parse(String(init?.body ?? '{}'));
        return jsonRes({ data: { id: 'rule-1', workspace_id: DEFAULT_WORKSPACE_ID, name: 'Cluster CPU', metric_name: 'cpu_pct', operator: 'gt', threshold: 90, window_secs: 60, severity: 'critical', target_scope: captured.savedRuleBody?.target_scope ?? {}, notify_channels: [{ kind: 'webhook' }], silenced_until: futureSilence, enabled: true, created_at: '2026-11-23T10:00:00Z', updated_at: '2026-11-23T10:00:00Z' }, meta: { request_id: 'r-put' } });
      }
      if (url.includes('/api/v1/alerts/rules')) {
        return jsonRes({ data: [{ id: 'rule-1', workspace_id: DEFAULT_WORKSPACE_ID, name: 'Cluster CPU', metric_name: 'cpu_pct', operator: 'gt', threshold: 90, window_secs: 60, severity: 'critical', target_scope: { cluster_id: 'cls-prod', node_ids: ['node-1', 'node-2'] }, notify_channels: [{ kind: 'webhook' }], silenced_until: futureSilence, enabled: true, created_at: '2026-11-23T10:00:00Z', updated_at: '2026-11-23T10:00:00Z' }], meta: { request_id: 'r-rules', has_more: false } });
      }
      if (url.includes('/api/v1/alerts/slos')) return jsonRes({ data: [], meta: { request_id: 'r-slo' } });
      if (url.includes('/api/v1/hosts')) return jsonRes({ data: [hostFixture], meta: { request_id: 'r-h' } });
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wrapper = mount(AlertsView, { global: { plugins: [router] }, attachTo: document.body });
    await flushPromises();

    await wrapper.find('[data-testid="incident-ack-btn"]').trigger('click');
    await flushPromises();
    expect(app.alertCount).toBe(0);

    await wrapper.findAll('[role="tab"]')[1].trigger('click');
    await flushPromises();
    expect(wrapper.text()).toContain('Muted (in 1h)');
    expect(wrapper.text()).not.toContain('Muted (0s ago)');

    await wrapper.find('[data-testid="rule-edit-btn"]').trigger('click');
    await nextTick();
    document.body.querySelector('[role="dialog"] form')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    expect(captured.savedRuleBody?.target_scope).toEqual({ cluster_id: 'cls-prod', node_ids: ['node-1', 'node-2'] });
    wrapper.unmount();
  });

  it('BackupsView empty-state CTA syncs route.query.tab to policies so UnderlineTabs stays synced', async () => {
    useAuthStore().setSession('jwt-adm', adminUser);
    const router = createAppRouter(createMemoryHistory());
    await router.push('/backups?tab=snapshots');
    await router.isReady();

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/api/v1/hosts')) return jsonRes({ data: [hostFixture], meta: { request_id: 'r-h' } });
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wrapper = mount(BackupsView, { global: { plugins: [router] }, attachTo: document.body });
    await flushPromises();

    const ctaBtn = wrapper.findAll('button').find((b) => b.text().includes('Create First Backup Policy'));
    await ctaBtn?.trigger('click');
    await flushPromises();

    expect(router.currentRoute.value.query.tab).toBe('policies');
    expect(wrapper.findAll('[role="tab"]')[1].attributes('aria-selected')).toBe('true');
    expect(document.body.querySelector('.drawer-panel')).not.toBeNull();
    wrapper.unmount();
  });

  it('SettingsView displays future API key expiry as "in 90d" and clears masked secrets when endpoints are blanked', async () => {
    useAuthStore().setSession('jwt-adm', adminUser);
    const router = createAppRouter(createMemoryHistory());
    await router.push('/settings?tab=access');
    await router.isReady();

    const expiresAt = new Date(Date.now() + 90 * 86_400_000).toISOString();
    const captured = { savedBody: null as Record<string, unknown> | null };
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.includes('/api/v1/workspaces/members')) return jsonRes({ data: [{ workspace_id: DEFAULT_WORKSPACE_ID, user_id: 'u-admin', email: 'admin@local', display_name: 'Admin', role: 'admin', totp_enabled: true, is_active: true, created_at: '2026-11-23T00:00:00Z' }], meta: { request_id: 'r-m', has_more: false } });
      if (url.includes('/api/v1/auth/api-keys')) return jsonRes({ data: [{ id: 'ak-1', workspace_id: DEFAULT_WORKSPACE_ID, user_id: 'u-admin', label: 'ci-deploy', key_prefix: 'k8sa_1234', scope: 'admin', last_used_at: null, expires_at: expiresAt, revoked_at: null, created_at: '2026-11-23T00:00:00Z' }], meta: { request_id: 'r-ak' } });
      if (url.includes('/api/v1/settings')) {
        if (method === 'PUT') captured.savedBody = JSON.parse(String(init?.body ?? '{}'));
        return jsonRes({ data: { workspace_id: DEFAULT_WORKSPACE_ID, name: 'Default Workspace', x25519_public_key: '0123456789abcdef', webhook_url: 'https://hooks.example.com/ops', webhook_secret_masked: '****abcd', telegram_bot_token_masked: '****wxyz', telegram_chat_id: '-100999', retention: { raw_metrics_days: 7, metrics_1m_days: 90, audit_events_days: 365 } }, meta: { request_id: 'r-set' } });
      }
      if (url.includes('/api/v1/audit')) return jsonRes({ data: [], meta: { request_id: 'r-a', has_more: false } });
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wrapper = mount(SettingsView, { global: { plugins: [router] }, attachTo: document.body });
    await flushPromises();
    expect(wrapper.text()).toContain('in 90d');
    expect(wrapper.text()).not.toContain('0s ago');

    await wrapper.findAll('[role="tab"]')[2].trigger('click');
    await flushPromises();
    await wrapper.find('input[type="url"]').setValue('');
    await wrapper.find('input[placeholder="-1001234567890"]').setValue('');
    await wrapper.find('[data-testid="save-channels-btn"]').trigger('click');
    await flushPromises();

    expect(captured.savedBody).toMatchObject({ webhook_url: null, webhook_secret: '', telegram_chat_id: null, telegram_bot_token: '' });
    wrapper.unmount();
  });

  it('SettingsView syncs updated workspace name immediately to sidebar and HUD context selector', async () => {
    useAuthStore().setSession('jwt-adm', {
      ...adminUser,
      workspaces: [{ id: DEFAULT_WORKSPACE_ID, name: 'Default Workspace', role: 'admin' }],
    });
    const router = createAppRouter(createMemoryHistory());
    await router.push('/settings?tab=general');
    await router.isReady();

    let currentName = 'Default Workspace';
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.includes('/api/v1/settings')) {
        if (method === 'PUT') {
          const body = JSON.parse(String(init?.body ?? '{}')) as { name?: string };
          currentName = body.name ?? currentName;
        }
        return jsonRes({ data: { workspace_id: DEFAULT_WORKSPACE_ID, name: currentName, x25519_public_key: null, webhook_url: null, webhook_secret_masked: null, telegram_bot_token_masked: null, telegram_chat_id: null, retention: { raw_metrics_days: 7, metrics_1m_days: 90, audit_events_days: 365 } }, meta: { request_id: 'r-set' } });
      }
      if (url.includes('/api/v1/hosts')) return jsonRes({ data: [], meta: { request_id: 'r-h' } });
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wrapper = mount(AppShell, { global: { plugins: [router] }, attachTo: document.body });
    await flushPromises();

    const nameInput = wrapper.find('input[maxlength="120"]');
    await nameInput.setValue('Prod Control Plane');
    await wrapper.find('form.setting-form').trigger('submit');
    await flushPromises();

    expect(wrapper.find('#sidebar-workspace-select').text()).toContain('Prod Control Plane');
    await router.push('/');
    await flushPromises();
    expect(wrapper.find('#hud-workspace-select').text()).toContain('ws: Prod Control Plane');
    wrapper.unmount();
  });
});
