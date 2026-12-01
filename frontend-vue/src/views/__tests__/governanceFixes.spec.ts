import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { nextTick } from 'vue';
import type { IncidentDto } from '@/api/alerts';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import { createAppRouter } from '@/router';
import AppShell from '@/components/layout/AppShell.vue';
import EnrollAgentModal from '@/components/hosts/EnrollAgentModal.vue';
import GeneralSecurityTab from '@/components/settings/GeneralSecurityTab.vue';
import SloTab from '@/components/alerts/SloTab.vue';
import AlertsView from '@/views/AlertsView.vue';
import BackupsView from '@/views/BackupsView.vue';
import SettingsView from '@/views/SettingsView.vue';

const TEST_WORKSPACE_ID = 'cccccccc-1111-2222-3333-444444444444';

const jsonRes = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

const adminUser = {
  id: 'u-admin',
  email: 'admin@local',
  display_name: 'Admin',
  role: 'admin' as const,
  workspace_id: TEST_WORKSPACE_ID,
  totp_enabled: true,
};

const hostFixture = {
  id: 'node-1',
  workspace_id: TEST_WORKSPACE_ID,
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
      { id: 'inc-open', workspace_id: TEST_WORKSPACE_ID, rule_id: 'rule-1', node_id: 'node-1', fingerprint: 'fp-1', severity: 'critical', status: 'open', title: 'High CPU', summary: 'cpu > 90', acknowledged_by: null, opened_at: '2026-11-23T15:00:00Z', resolved_at: null },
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
        return jsonRes({ data: { id: 'rule-1', workspace_id: TEST_WORKSPACE_ID, name: 'Cluster CPU', metric_name: 'cpu_pct', operator: 'gt', threshold: 90, window_secs: 60, severity: 'critical', target_scope: captured.savedRuleBody?.target_scope ?? {}, notify_channels: [{ kind: 'webhook' }], silenced_until: futureSilence, enabled: true, created_at: '2026-11-23T10:00:00Z', updated_at: '2026-11-23T10:00:00Z' }, meta: { request_id: 'r-put' } });
      }
      if (url.includes('/api/v1/alerts/rules')) {
        return jsonRes({ data: [{ id: 'rule-1', workspace_id: TEST_WORKSPACE_ID, name: 'Cluster CPU', metric_name: 'cpu_pct', operator: 'gt', threshold: 90, window_secs: 60, severity: 'critical', target_scope: { cluster_id: 'cls-prod', node_ids: ['node-1', 'node-2'] }, notify_channels: [{ kind: 'webhook' }], silenced_until: futureSilence, enabled: true, created_at: '2026-11-23T10:00:00Z', updated_at: '2026-11-23T10:00:00Z' }], meta: { request_id: 'r-rules', has_more: false } });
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
      if (url.includes('/api/v1/workspaces/members')) return jsonRes({ data: [{ workspace_id: TEST_WORKSPACE_ID, user_id: 'u-admin', email: 'admin@local', display_name: 'Admin', role: 'admin', totp_enabled: true, is_active: true, created_at: '2026-11-23T00:00:00Z' }], meta: { request_id: 'r-m', has_more: false } });
      if (url.includes('/api/v1/auth/api-keys')) return jsonRes({ data: [{ id: 'ak-1', workspace_id: TEST_WORKSPACE_ID, user_id: 'u-admin', label: 'ci-deploy', key_prefix: 'k8sa_1234', scope: 'admin', last_used_at: null, expires_at: expiresAt, revoked_at: null, created_at: '2026-11-23T00:00:00Z' }], meta: { request_id: 'r-ak' } });
      if (url.includes('/api/v1/settings')) {
        if (method === 'PUT') captured.savedBody = JSON.parse(String(init?.body ?? '{}'));
        return jsonRes({ data: { workspace_id: TEST_WORKSPACE_ID, name: 'Default Workspace', x25519_public_key: '0123456789abcdef', webhook_url: 'https://hooks.example.com/ops', webhook_secret_masked: '****abcd', telegram_bot_token_masked: '****wxyz', telegram_chat_id: '-100999', retention: { raw_metrics_days: 7, metrics_1m_days: 90, audit_events_days: 365 } }, meta: { request_id: 'r-set' } });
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

  it('SettingsView syncs updated workspace name immediately to single sidebar switcher and omits HUD workspace selector', async () => {
    useAuthStore().setSession('jwt-adm', {
      ...adminUser,
      workspaces: [{ id: TEST_WORKSPACE_ID, name: 'Default Workspace', role: 'admin' }],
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
        return jsonRes({ data: { workspace_id: TEST_WORKSPACE_ID, name: currentName, x25519_public_key: null, webhook_url: null, webhook_secret_masked: null, telegram_bot_token_masked: null, telegram_chat_id: null, retention: { raw_metrics_days: 7, metrics_1m_days: 90, audit_events_days: 365 } }, meta: { request_id: 'r-set' } });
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
    expect(wrapper.find('#hud-workspace-select').exists()).toBe(false);
    wrapper.unmount();
  });

  it('GeneralSecurityTab validates/saves slo_target_pct & slo_window_days and EnrollAgentModal displays secrets.env + deploy-agent.sh guidance', async () => {
    useAuthStore().setSession('jwt-adm', adminUser);
    let savedSettings: Record<string, unknown> | null = null;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.includes('/api/v1/settings')) {
        savedSettings = JSON.parse(String(init?.body ?? '{}'));
        return jsonRes({
          data: {
            workspace_id: TEST_WORKSPACE_ID,
            name: 'Ops',
            x25519_public_key: null,
            webhook_url: null,
            webhook_secret_masked: null,
            telegram_bot_token_masked: null,
            telegram_chat_id: null,
            slo_target_pct: Number(savedSettings?.slo_target_pct ?? 99.9),
            slo_window_days: Number(savedSettings?.slo_window_days ?? 30),
            retention: { raw_metrics_days: 7, metrics_1m_days: 90, audit_events_days: 365 },
          },
          meta: { request_id: 'r-slo-put' },
        });
      }
      if (url.includes('/api/v1/agents/tokens')) {
        return jsonRes({
          data: {
            node_id: 'n-9',
            workspace_id: TEST_WORKSPACE_ID,
            hostname: 'edge-09',
            runtime_kind: 'bare_metal',
            cluster_id: null,
            token: 'k8sa_tok_once',
            enroll_snippet: 'CONTROL_PLANE_URL=wss://cp:8080/api/v1/agents/tunnel AGENT_AUTH_TOKEN=k8sa_tok_once ./deploy-agent.sh root@edge-09',
            created_at: '2026-11-25T00:00:00Z',
          },
          meta: { request_id: 'r-enr' },
        }, 201);
      }
      return jsonRes({ data: {}, meta: { request_id: 'r-x' } });
    });

    const genWrapper = mount(GeneralSecurityTab, {
      props: {
        isAdmin: true,
        settings: {
          workspace_id: TEST_WORKSPACE_ID,
          name: 'Ops',
          x25519_public_key: null,
          webhook_url: null,
          webhook_secret_masked: null,
          telegram_bot_token_masked: null,
          telegram_chat_id: null,
          slo_target_pct: 99.95,
          slo_window_days: 14,
          retention: { raw_metrics_days: 7, metrics_1m_days: 90, audit_events_days: 365 },
        },
      },
    });
    await nextTick();
    const targetInput = genWrapper.find<HTMLInputElement>('[data-testid="slo-target-input"]');
    const windowInput = genWrapper.find<HTMLInputElement>('[data-testid="slo-window-input"]');
    expect(targetInput.element.value).toBe('99.95');
    expect(windowInput.element.value).toBe('14');

    await targetInput.setValue('100.1');
    expect(genWrapper.find('[role="alert"]').text()).toContain('100');
    expect((genWrapper.find('button[type="submit"]').element as HTMLButtonElement).disabled).toBe(true);

    await targetInput.setValue('0');
    expect(genWrapper.find('[role="alert"]').text()).toContain('greater than 0');
    expect((genWrapper.find('button[type="submit"]').element as HTMLButtonElement).disabled).toBe(true);

    await targetInput.setValue('');
    expect(genWrapper.find('[role="alert"]').text()).toContain('required');
    expect((genWrapper.find('button[type="submit"]').element as HTMLButtonElement).disabled).toBe(true);

    await targetInput.setValue('99.999');
    expect(targetInput.element.validity.stepMismatch).toBe(false);
    await windowInput.setValue('366');
    expect(genWrapper.find('[role="alert"]').text()).toContain('365');
    expect((genWrapper.find('button[type="submit"]').element as HTMLButtonElement).disabled).toBe(true);

    await windowInput.setValue('');
    expect(genWrapper.find('[role="alert"]').text()).toContain('required');

    await windowInput.setValue('30');
    expect(genWrapper.findAll('.field-err')).toHaveLength(0);
    await genWrapper.find('form.setting-form').trigger('submit');
    await flushPromises();
    expect(savedSettings).toMatchObject({ slo_target_pct: 99.999, slo_window_days: 30 });
    genWrapper.unmount();

    const enrollWrapper = mount(EnrollAgentModal, {
      props: { open: true, clusters: [] },
      attachTo: document.body,
    });
    await nextTick();
    const hostInput = document.body.querySelector<HTMLInputElement>('.enroll-dialog input[type="text"]');
    if (hostInput) {
      hostInput.value = 'edge-09';
      hostInput.dispatchEvent(new Event('input'));
    }
    await nextTick();
    document.body.querySelector('.enroll-form')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    const dialogText = document.body.querySelector('.enroll-dialog')?.textContent ?? '';
    expect(dialogText).toContain('/etc/k8s-agent/secrets.env');
    expect(dialogText).toContain('chmod 0600');
    expect(dialogText).toContain('CONTROL_PLANE_URL');
    expect(dialogText).toContain('AGENT_AUTH_TOKEN');
    expect(dialogText).toContain('./deploy-agent.sh');
    enrollWrapper.unmount();
  });

  it('SloTab and AlertsView preserve 3-decimal SLO precision and render dynamic window_days copy', async () => {
    useAuthStore().setSession('jwt-op', { ...adminUser, role: 'operator', totp_enabled: false });
    const router = createAppRouter(createMemoryHistory());
    await router.push('/alerts?tab=slo');
    await router.isReady();

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/api/v1/alerts/slos')) {
        return jsonRes({
          data: [
            { target_id: 'workspace', target_pct: 99.95, window_days: 14, actual_pct: 99.985, error_budget_remaining_pct: 70, measured_samples: 120 },
          ],
          meta: { request_id: 'r-slo-14' },
        });
      }
      if (url.includes('/api/v1/hosts')) return jsonRes({ data: [hostFixture], meta: { request_id: 'r-h' } });
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wrapper = mount(AlertsView, { global: { plugins: [router] } });
    await flushPromises();
    expect(wrapper.text()).toContain('14-day');
    expect(wrapper.text()).not.toContain('30-day');
    expect(wrapper.text()).toContain('14d Actual');
    expect(wrapper.text()).not.toContain('30d Actual');
    expect(wrapper.text()).toContain('99.95%');
    expect(wrapper.text()).not.toContain('100.0%');
    expect(wrapper.text()).toContain('99.985%');
    wrapper.unmount();

    const sloPrecise = mount(SloTab, {
      props: {
        slos: [{ target_id: 'workspace', target_pct: 99.999, window_days: 14, actual_pct: 99.999, error_budget_remaining_pct: 100, measured_samples: 10 }],
        loading: false,
        error: null,
      },
    });
    expect(sloPrecise.text()).toContain('99.999%');
    expect(sloPrecise.text()).toContain('14d Actual');
    sloPrecise.unmount();

    const sloEmpty = mount(SloTab, { props: { slos: [], loading: false, error: null } });
    expect(sloEmpty.text()).toContain('rolling');
    expect(sloEmpty.text()).not.toContain('30-day');
    sloEmpty.unmount();
  });
});
