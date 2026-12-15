import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { nextTick } from 'vue';
import type { IncidentDto } from '@/api/alerts';

const TEST_WORKSPACE_ID = 'eeeeeeee-1111-2222-3333-444444444444';
import { formatRelativeTime } from '@/utils/format';
import { useAuthStore } from '@/stores/authStore';
import { createAppRouter } from '@/router';
import AppShell from '@/components/layout/AppShell.vue';
import AlertsView from '@/views/AlertsView.vue';
import BackupsView from '@/views/BackupsView.vue';
import AutomationView from '@/views/AutomationView.vue';
import SettingsView from '@/views/SettingsView.vue';

const jsonRes = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

const makeUser = (role: 'admin' | 'operator' | 'viewer' = 'admin', totp = true) => ({
  id: `u-${role}`,
  email: `${role}@local`,
  display_name: role,
  role,
  workspace_id: TEST_WORKSPACE_ID,
  totp_enabled: totp,
});

const makeHost = (id = 'node-1', hostname = 'edge-01') => ({
  id,
  workspace_id: TEST_WORKSPACE_ID,
  cluster_id: null,
  hostname,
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
});

const DEFAULT_INNER_WIDTH = window.innerWidth;

function setViewportWidth(width: number): void {
  Object.defineProperty(window, 'innerWidth', {
    value: width,
    configurable: true,
    writable: true,
  });
  window.dispatchEvent(new Event('resize'));
}

describe('T015 Governance Views (/alerts, /backups, /automation, /settings)', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    localStorage.clear();
    sessionStorage.clear();
    document.body.innerHTML = '';
    setViewportWidth(1440);
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    document.body.innerHTML = '';
    setViewportWidth(DEFAULT_INNER_WIDTH);
  });

  it('AlertsView renders desktop Master-Detail workbench, suppresses drawer >= 1024px, disables actions on resolved incidents, validates window_secs & preserves masked channel secrets, and renders "--" for empty SLO', async () => {
    useAuthStore().setSession('jwt-op', makeUser('operator'));
    const router = createAppRouter(createMemoryHistory());
    await router.push('/alerts?tab=incidents');
    await router.isReady();

    const captured = { updatedRuleBody: null as Record<string, unknown> | null };
    const incidents: IncidentDto[] = [
      { id: 'inc-open', workspace_id: TEST_WORKSPACE_ID, rule_id: 'rule-1', node_id: 'node-1', fingerprint: 'fp-open', severity: 'critical', status: 'open', title: 'High CPU on edge-01', summary: 'cpu_pct > 90 for 60s', acknowledged_by: null, opened_at: '2026-11-23T15:00:00Z', resolved_at: null },
      { id: 'inc-resolved', workspace_id: TEST_WORKSPACE_ID, rule_id: 'rule-1', node_id: 'node-1', fingerprint: 'fp-resolved', severity: 'warning', status: 'resolved', title: 'Recovered Disk Pressure', summary: 'disk_pct <= 80', acknowledged_by: 'u-operator', opened_at: '2026-11-23T14:00:00Z', resolved_at: '2026-11-23T14:30:00Z' },
    ];
    const rules = [
      { id: 'rule-1', workspace_id: TEST_WORKSPACE_ID, name: 'CPU High', metric_name: 'cpu_pct', operator: 'gt', threshold: 90, window_secs: 60, severity: 'critical', target_scope: { node_id: 'node-1' }, notify_channels: [{ kind: 'webhook', url: 'https://hooks.example.com/alert', secret: '****abcd' }], silenced_until: null, enabled: true, created_at: '2026-11-23T10:00:00Z', updated_at: '2026-11-23T10:00:00Z' },
    ];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.includes('/api/v1/incidents/inc-open/ack') && method === 'POST') {
        incidents[0] = { ...incidents[0], status: 'acknowledged', acknowledged_by: 'u-operator' };
        return jsonRes({ data: incidents[0], meta: { request_id: 'r-ack' } });
      }
      if (url.includes('/api/v1/incidents')) return jsonRes({ data: incidents, meta: { request_id: 'r-inc', has_more: false } });
      if (url.includes('/api/v1/alerts/rules/rule-1') && method === 'PUT') {
        captured.updatedRuleBody = JSON.parse(String(init?.body ?? '{}'));
        return jsonRes({ data: rules[0], meta: { request_id: 'r-put' } });
      }
      if (url.includes('/api/v1/alerts/rules')) return jsonRes({ data: rules, meta: { request_id: 'r-rules', has_more: false } });
      if (url.includes('/api/v1/alerts/slos')) {
        return jsonRes({
          data: [
            { target_id: 'workspace', target_pct: 99.9, actual_pct: null, error_budget_remaining_pct: null, measured_samples: 0 },
            { target_id: 'cluster:lan-k8s', target_pct: 99.9, actual_pct: 99.95, error_budget_remaining_pct: 50.0, measured_samples: 120 },
          ],
          meta: { request_id: 'r-slo' },
        });
      }
      if (url.includes('/api/v1/hosts')) return jsonRes({ data: [makeHost()], meta: { request_id: 'r-h' } });
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wrapper = mount(AlertsView, { global: { plugins: [router] }, attachTo: document.body });
    await flushPromises();

    expect(wrapper.find('.incidents-master-detail').exists()).toBe(true);
    const masterItems = wrapper.findAll('.incident-item-trigger');
    expect(masterItems).toHaveLength(2);
    expect(masterItems[0].attributes('aria-current')).toBe('true');
    expect(masterItems[1].attributes('aria-current')).toBeUndefined();

    const detailPane = wrapper.find('.incident-detail-pane');
    expect(detailPane.exists()).toBe(true);
    expect(detailPane.text()).toContain('High CPU on edge-01');
    expect(detailPane.text()).toContain('fp-open');
    expect(detailPane.find('a[href*="/logs"]').attributes('href')).toContain('node=node-1');
    expect((detailPane.find('[data-testid="incident-ack-btn"]').element as HTMLButtonElement).disabled).toBe(false);
    expect((detailPane.find('[data-testid="incident-resolve-btn"]').element as HTMLButtonElement).disabled).toBe(false);
    expect(document.body.querySelector('.drawer-panel')).toBeNull();

    // Select resolved incident -> updates detail pane, disables Ack & Resolve, keeps drawer suppressed
    await masterItems[1].trigger('click');
    await flushPromises();
    expect(masterItems[1].attributes('aria-current')).toBe('true');
    expect(detailPane.text()).toContain('Recovered Disk Pressure');
    expect((detailPane.find('[data-testid="incident-ack-btn"]').element as HTMLButtonElement).disabled).toBe(true);
    expect((detailPane.find('[data-testid="incident-resolve-btn"]').element as HTMLButtonElement).disabled).toBe(true);
    expect(document.body.querySelector('.drawer-panel')).toBeNull();

    await wrapper.findAll('[role="tab"]')[1].trigger('click');
    await flushPromises();
    expect(router.currentRoute.value.query.tab).toBe('rules');

    await wrapper.find('[data-testid="rule-edit-btn"]').trigger('click');
    await nextTick();
    const winInput = document.body.querySelector<HTMLInputElement>('[data-testid="rule-window-input"]');
    if (winInput) {
      winInput.value = '5';
      winInput.dispatchEvent(new Event('input'));
    }
    await nextTick();
    expect(document.body.textContent).toContain('15');
    if (winInput) {
      winInput.value = '120';
      winInput.dispatchEvent(new Event('input'));
    }
    await nextTick();
    document.body.querySelector('[role="dialog"] form')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    expect(JSON.stringify(captured.updatedRuleBody)).toContain('****abcd');

    await wrapper.findAll('[role="tab"]')[2].trigger('click');
    await flushPromises();
    expect(router.currentRoute.value.query.tab).toBe('slo');
    const sloRows = wrapper.findAll('table.operational-table tbody tr');
    expect(sloRows[0].text()).toContain('--');
    expect(sloRows[0].text()).not.toContain('100%');
    expect(sloRows[1].text()).toContain('99.95%');
    wrapper.unmount();
  });

  it('BackupsView rejects non-env:* secret refs, triggers Verify, invokes StepUpTotpModal on live restore, and clears transient X25519 private key', async () => {
    vi.useFakeTimers();
    useAuthStore().setSession('jwt-adm', makeUser('admin'));
    const router = createAppRouter(createMemoryHistory());
    await router.push('/backups?tab=snapshots');
    await router.isReady();

    const captured = {
      verifyCalled: false,
      restoreHeaders: null as Headers | null,
      restoreBody: null as Record<string, unknown> | null,
      stepUpBody: null as Record<string, unknown> | null,
      runFetchCount: 0,
    };
    const validPubKey = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
    const validPrivKey = 'fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210';

    const runs = [
      { id: 'run-ok', workspace_id: TEST_WORKSPACE_ID, policy_id: 'pol-1', node_id: 'node-1', trigger_kind: 'cron', status: 'succeeded', artifact_uri: 's3://corp-backups/pg-main.k8sbk', sha256_manifest: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', bytes_uncompressed: 1024 * 1024, bytes_compressed: 512 * 1024, error_message: null, started_at: '2026-11-23T12:00:00Z', finished_at: '2026-11-23T12:01:00Z' },
      { id: 'run-running', workspace_id: TEST_WORKSPACE_ID, policy_id: 'pol-1', node_id: 'node-1', trigger_kind: 'manual', status: 'running', artifact_uri: null, sha256_manifest: null, bytes_uncompressed: null, bytes_compressed: null, error_message: null, started_at: '2026-11-23T15:00:00Z', finished_at: null },
    ];
    const policies = [
      { id: 'pol-1', workspace_id: TEST_WORKSPACE_ID, node_id: 'node-1', name: 'pg-nightly', driver: 'postgres', target_path_or_db: 'app_prod', secret_ref: 'env:PG_BACKUP_DSN', x25519_public_key: validPubKey, dest_kind: 's3_worm', dest_uri: 's3://corp-backups', cron_expr: '0 2 * * *', retention_count: 14, enabled: true, next_run_at: '2026-11-24T02:00:00Z', locked_until: null, created_at: '2026-11-23T00:00:00Z' },
    ];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.includes('/api/v1/backups/runs/run-ok/verify') && method === 'POST') {
        captured.verifyCalled = true;
        return jsonRes({ data: { verified: true, run: runs[0], object_lock_mode: 'COMPLIANCE', object_lock_retain_until: '2026-12-23T00:00:00Z' }, meta: { request_id: 'r-ver' } });
      }
      if (url.includes('/api/v1/backups/runs/run-ok/restore') && method === 'POST') {
        captured.restoreHeaders = new Headers(init?.headers);
        captured.restoreBody = JSON.parse(String(init?.body ?? '{}'));
        return jsonRes({ data: { run: runs[0], dry_run: false, message: 'restored', detail: null }, meta: { request_id: 'r-rst' } });
      }
      if (url.includes('/api/v1/auth/step-up') && method === 'POST') {
        captured.stepUpBody = JSON.parse(String(init?.body ?? '{}'));
        return jsonRes({ data: { step_up_token: 'sup-restore-1' }, meta: { request_id: 'r-su' } });
      }
      if (url.includes('/api/v1/backups/runs')) {
        captured.runFetchCount += 1;
        return jsonRes({ data: runs, meta: { request_id: 'r-runs', has_more: false } });
      }
      if (url.includes('/api/v1/backups/policies')) return jsonRes({ data: policies, meta: { request_id: 'r-pol', has_more: false } });
      if (url.includes('/api/v1/hosts')) return jsonRes({ data: [makeHost()], meta: { request_id: 'r-h' } });
      if (url.includes('/api/v1/settings')) {
        return jsonRes({ data: { workspace_id: TEST_WORKSPACE_ID, name: 'Default', x25519_public_key: validPubKey, retention: { raw_metrics_days: 7, metrics_1m_days: 90, audit_events_days: 365 } }, meta: { request_id: 'r-set' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wrapper = mount(AppShell, { global: { plugins: [router] }, attachTo: document.body });
    await flushPromises();

    const bView = wrapper.findComponent(BackupsView);
    expect(captured.runFetchCount).toBe(1);
    vi.advanceTimersByTime(3100);
    await flushPromises();
    expect(captured.runFetchCount).toBeGreaterThanOrEqual(2);

    await bView.find('[data-testid="backup-verify-btn"]').trigger('click');
    await flushPromises();
    expect(captured.verifyCalled).toBe(true);

    await bView.find('[data-testid="backup-restore-btn"]').trigger('click');
    await nextTick();
    const liveRadio = document.body.querySelector<HTMLInputElement>('[data-testid="restore-mode-live"]');
    if (liveRadio) {
      liveRadio.checked = true;
      liveRadio.dispatchEvent(new Event('change'));
    }
    const keyInput = document.body.querySelector<HTMLInputElement>('[data-testid="restore-private-key"]');
    if (keyInput) {
      keyInput.value = validPrivKey;
      keyInput.dispatchEvent(new Event('input'));
    }
    await nextTick();
    document.body.querySelector('[data-testid="restore-modal-form"]')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    await nextTick();

    const otpInput = document.body.querySelector<HTMLInputElement>('#step-up-totp-code');
    expect(otpInput).not.toBeNull();
    if (otpInput) {
      otpInput.value = '123456';
      otpInput.dispatchEvent(new Event('input'));
    }
    await nextTick();
    otpInput?.closest('form')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();

    expect(captured.stepUpBody).toEqual({ totp_code: '123456', action: 'backup.restore', target_id: 'run-ok' });
    expect(captured.restoreHeaders?.get('X-Step-Up-Token')).toBe('sup-restore-1');
    expect(captured.restoreBody?.x25519_private_key).toBe(validPrivKey);
    expect(localStorage.getItem('x25519_private_key')).toBeNull();
    expect(sessionStorage.getItem('x25519_private_key')).toBeNull();
    expect(document.body.querySelector('[data-testid="restore-private-key"]')).toBeNull();

    await bView.findAll('[role="tab"]')[1].trigger('click');
    await flushPromises();
    await bView.find('[data-testid="new-policy-btn"]').trigger('click');
    await nextTick();
    const secretRefInput = document.body.querySelector<HTMLInputElement>('[data-testid="policy-secret-ref-input"]');
    if (secretRefInput) {
      secretRefInput.value = 'postgres://user:secret@10.0.0.5:5432/prod';
      secretRefInput.dispatchEvent(new Event('input'));
    }
    await nextTick();
    expect(document.body.textContent).toContain('env:');
    expect(document.body.querySelector<HTMLButtonElement>('[data-testid="policy-save-btn"]')?.disabled).toBe(true);

    wrapper.unmount();
    const fetchesAfterUnmount = captured.runFetchCount;
    vi.advanceTimersByTime(6500);
    await flushPromises();
    expect(captured.runFetchCount).toBe(fetchesAfterUnmount);
  });

  it('AutomationView enforces closed AgentCommand <select> with zero shell <textarea>, renders future next_run_at, and avoids duplicate admin Trigger Now history rows', async () => {
    expect(formatRelativeTime(new Date(Date.now() + 30_000).toISOString())).toBe('just now');
    expect(formatRelativeTime(new Date(Date.now() + 120_000).toISOString())).toMatch(/^in \d+m$/);
    expect(formatRelativeTime(new Date(Date.now() + 90 * 86_400_000).toISOString())).toBe('in 90d');

    useAuthStore().setSession('jwt-adm', makeUser('admin'));
    const router = createAppRouter(createMemoryHistory());
    await router.push('/automation?tab=playbooks');
    await router.isReady();

    const nowIso = new Date().toISOString();
    const nextRunIso = new Date(Date.now() + 3_600_000).toISOString();
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.includes('/api/v1/automation/playbooks/pb-1/trigger') && method === 'POST') {
        return jsonRes({
          data: { execution_id: 'aud-1', playbook_id: 'pb-1', playbook_name: 'Restart Nginx', command_kind: 'restart_container', status: 'succeeded', trigger_source: 'manual', duration_ms: 42, output: 'container restarted cleanly', detail: 'ok' },
          meta: { request_id: 'r-trig' },
        });
      }
      if (url.includes('/api/v1/automation/playbooks')) {
        return jsonRes({
          data: [{ id: 'pb-1', workspace_id: TEST_WORKSPACE_ID, name: 'Restart Nginx', trigger_kind: 'cron', trigger_filter: { cooldown_secs: 300, cron_expr: '0 * * * *' }, compiled_command: { kind: 'restart_container', node_id: 'node-1', container_id: 'nginx-web' }, pre_approved: true, enabled: true, next_run_at: nextRunIso, locked_until: null, last_triggered_at: nowIso, created_at: '2026-11-23T00:00:00Z' }],
          meta: { request_id: 'r-pb', has_more: false },
        });
      }
      if (url.includes('/api/v1/audit')) {
        return jsonRes({
          data: [{ id: 'aud-1', workspace_id: TEST_WORKSPACE_ID, actor_user_id: 'u-admin', actor_email: 'admin@local', actor_display_name: 'Admin', request_id: 'req-1', step_up: false, action: 'automation.playbook.executed', target_type: 'automation_playbook', target_id: 'pb-1', metadata: { playbook_name: 'Restart Nginx', trigger_source: 'manual', command_kind: 'restart_container', node_id: 'node-1', duration_ms: 42, status: 'succeeded', output: 'container restarted cleanly', compiled_command: { kind: 'restart_container', node_id: 'node-1', container_id: 'nginx-web' } }, ip_addr: '127.0.0.1', occurred_at: nowIso }],
          meta: { request_id: 'r-aud', has_more: false },
        });
      }
      if (url.includes('/api/v1/hosts')) return jsonRes({ data: [makeHost()], meta: { request_id: 'r-h' } });
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wrapper = mount(AutomationView, { global: { plugins: [router] }, attachTo: document.body });
    await flushPromises();
    expect(wrapper.text()).toContain('in 1h');

    await wrapper.find('[data-testid="new-playbook-btn"]').trigger('click');
    await nextTick();
    const drawer = document.body.querySelector('.drawer-panel');
    expect(drawer?.querySelectorAll('textarea').length).toBe(0);
    const cmdTrigger = drawer?.querySelector<HTMLElement>('[data-testid="playbook-command-select"]');
    expect(cmdTrigger).not.toBeNull();
    cmdTrigger?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    await nextTick();
    const optionLabels = Array.from(document.body.querySelectorAll<HTMLElement>('[role="option"]')).map((o) =>
      o.textContent?.trim() ?? '',
    );
    expect(optionLabels).toHaveLength(6);
    expect(optionLabels).toContain('Systemd Service Op');
    expect(optionLabels.some((t) => /host shell|pty/i.test(t))).toBe(false);
    expect(optionLabels.some((t) => /restore/i.test(t))).toBe(false);
    expect(optionLabels.some((t) => /drain/i.test(t))).toBe(false);
    cmdTrigger?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    await nextTick();

    document.body.querySelector<HTMLButtonElement>('[aria-label="Close drawer"]')?.click();
    await nextTick();

    const trigBtn = wrapper.findAll('button').find((b) => b.text().trim() === 'Trigger Now');
    await trigBtn?.trigger('click');
    await flushPromises();
    document.body.querySelector<HTMLButtonElement>('[aria-label="Close drawer"]')?.click();
    await nextTick();

    await wrapper.findAll('[role="tab"]')[1].trigger('click');
    await flushPromises();
    expect(router.currentRoute.value.query.tab).toBe('history');
    expect(wrapper.findAll('table.operational-table tbody tr')).toHaveLength(1);
    expect(wrapper.text()).toContain('Restart Nginx');
    expect(wrapper.text()).toContain('42 ms');

    await wrapper.find('[data-testid="inspect-exec-btn"]').trigger('click');
    await nextTick();
    expect(document.body.querySelector('.drawer-panel')?.textContent).toContain('container restarted cleanly');
    wrapper.unmount();
  });

  it('SettingsView preserves masked channel secrets, surfaces 409 LAST ADMIN alert, renders read-only audit_events, and gates non-admin to personal TOTP', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-op', makeUser('operator', false));
    const router = createAppRouter(createMemoryHistory());
    await router.push('/settings?tab=security');
    await router.isReady();

    const captured = { adminSettingsCalls: 0, savedSettingsBody: null as Record<string, unknown> | null };
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.includes('/api/v1/auth/totp/enroll') && method === 'POST') {
        return jsonRes({ data: { secret_base32: 'JBSWY3DPEHPK3PXP', otpauth_uri: 'otpauth://totp/k8sagents-rust:operator%40local?secret=JBSWY3DPEHPK3PXP', recovery_codes: ['AAAA-BBBB-CCCC', 'DDDD-EEEE-FFFF', '1111-2222-3333', '4444-5555-6666', '7777-8888-9999', 'ABCD-EFGH-IJKL', 'MNOP-QRST-UVWX', 'YZ12-3456-7890'] }, meta: { request_id: 'r-totp' } });
      }
      if (url.includes('/api/v1/settings/channels/test') && method === 'POST') return jsonRes({ data: { channel: 'webhook', ok: true, latency_ms: 19 }, meta: { request_id: 'r-ct' } });
      if (url.includes('/api/v1/settings')) {
        captured.adminSettingsCalls += 1;
        if (method === 'PUT') captured.savedSettingsBody = JSON.parse(String(init?.body ?? '{}'));
        return jsonRes({ data: { workspace_id: TEST_WORKSPACE_ID, name: 'Default Workspace', x25519_public_key: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef', webhook_url: 'https://hooks.example.com/ops', webhook_secret_masked: '****abcd', telegram_bot_token_masked: '****wxyz', telegram_chat_id: '-100999', retention: { raw_metrics_days: 7, metrics_1m_days: 90, audit_events_days: 365 } }, meta: { request_id: 'r-set' } });
      }
      if (url.includes('/api/v1/workspaces/members/u-admin') && method === 'DELETE') {
        return jsonRes({ error: { code: 'CONFLICT', message: 'Cannot remove or demote the last workspace admin', request_id: 'r-409' } }, 409);
      }
      if (url.includes('/api/v1/workspaces/members')) {
        return jsonRes({ data: [{ workspace_id: TEST_WORKSPACE_ID, user_id: 'u-admin', email: 'admin@local', display_name: 'Admin', role: 'admin', totp_enabled: true, is_active: true, created_at: '2026-11-23T00:00:00Z' }], meta: { request_id: 'r-mem', has_more: false } });
      }
      if (url.includes('/api/v1/auth/api-keys')) return jsonRes({ data: [], meta: { request_id: 'r-ak' } });
      if (url.includes('/api/v1/audit')) {
        return jsonRes({ data: [{ id: 'aud-9', workspace_id: TEST_WORKSPACE_ID, actor_user_id: 'u-admin', actor_email: 'admin@local', actor_display_name: 'Admin', request_id: 'req-9', step_up: true, action: 'backup_run.restore_dispatched', target_type: 'backup_run', target_id: 'run-1', metadata: { dry_run: false }, ip_addr: '10.0.0.5', occurred_at: '2026-11-23T15:00:00Z' }], meta: { request_id: 'r-aud', has_more: false } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const opWrapper = mount(SettingsView, { global: { plugins: [router] }, attachTo: document.body });
    await flushPromises();
    expect(captured.adminSettingsCalls).toBe(0);
    expect(opWrapper.findAll('[role="tab"]')).toHaveLength(0);
    expect(opWrapper.find('.settings-rail').exists()).toBe(false);
    expect(opWrapper.find('.settings-nonadmin').exists()).toBe(true);
    await opWrapper.find('[data-testid="enroll-totp-btn"]').trigger('click');
    await flushPromises();
    const totpPwInput = document.body.querySelector<HTMLInputElement>('[data-testid="totp-current-password-input"]');
    expect(totpPwInput).not.toBeNull();
    if (totpPwInput) {
      totpPwInput.value = ['synth', 'op', 'pass'].join('-');
      totpPwInput.dispatchEvent(new Event('input'));
    }
    await nextTick();
    document.body
      .querySelector<HTMLFormElement>('[data-testid="totp-password-step"]')
      ?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    expect(document.body.textContent).toContain('JBSWY3DPEHPK3PXP');
    expect(document.body.textContent).toContain('AAAA-BBBB-CCCC');
    opWrapper.unmount();

    auth.setSession('jwt-adm', makeUser('admin', true));
    await router.push('/settings?tab=channels');
    const admWrapper = mount(SettingsView, { global: { plugins: [router] }, attachTo: document.body });
    await flushPromises();
    expect(admWrapper.find('[data-testid="settings-unified-layout"]').exists()).toBe(true);
    expect(admWrapper.find('.settings-rail').exists()).toBe(false);
    const settingsTabs = admWrapper.findAll('[role="tab"]');
    expect(settingsTabs).toHaveLength(4);
    expect(settingsTabs[2].attributes('aria-selected')).toBe('true');
    expect(settingsTabs[1].text()).toContain('1');

    await admWrapper.find('[data-testid="save-channels-btn"]').trigger('click');
    await flushPromises();
    expect(captured.savedSettingsBody?.webhook_secret).toBe('****abcd');
    expect(captured.savedSettingsBody?.telegram_bot_token).toBe('****wxyz');

    await settingsTabs[1].trigger('click');
    await flushPromises();
    expect(router.currentRoute.value.query.tab).toBe('access');
    await admWrapper.find('[data-testid="remove-member-btn"]').trigger('click');
    await flushPromises();
    expect(admWrapper.find('[role="alert"]').text()).toContain('last workspace admin');

    await settingsTabs[3].trigger('click');
    await flushPromises();
    expect(router.currentRoute.value.query.tab).toBe('audit');
    expect(admWrapper.text()).toContain('backup_run.restore_dispatched');
    const auditBtnTexts = admWrapper.findAll('table.operational-table button').map((b) => b.text().toLowerCase());
    expect(auditBtnTexts.some((t) => t.includes('edit') || t.includes('delete'))).toBe(false);
    admWrapper.unmount();
  });

  it('AlertsView deep-links ?incident=<id>, resolves incident with app.alertCount sync, and opens IncidentDetailDrawer at < 1024px (768px)', async () => {
    setViewportWidth(768);
    useAuthStore().setSession('jwt-op', makeUser('operator'));
    const router = createAppRouter(createMemoryHistory());
    await router.push('/alerts?tab=incidents&incident=inc-2');
    await router.isReady();

    const incidents: IncidentDto[] = [
      { id: 'inc-1', workspace_id: TEST_WORKSPACE_ID, rule_id: 'rule-1', node_id: 'node-1', fingerprint: 'fp-1', severity: 'warning', status: 'open', title: 'Elevated Memory', summary: 'mem_pct > 85', acknowledged_by: null, opened_at: '2026-11-23T14:00:00Z', resolved_at: null },
      { id: 'inc-2', workspace_id: TEST_WORKSPACE_ID, rule_id: 'rule-2', node_id: 'node-1', fingerprint: 'fp-2', severity: 'critical', status: 'open', title: 'Node Unreachable', summary: 'heartbeat missed', acknowledged_by: null, opened_at: '2026-11-23T15:00:00Z', resolved_at: null },
    ];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.includes('/api/v1/incidents/inc-2/resolve') && method === 'POST') {
        incidents[1] = { ...incidents[1], status: 'resolved', resolved_at: '2026-11-23T15:05:00Z' };
        return jsonRes({ data: incidents[1], meta: { request_id: 'r-res' } });
      }
      if (url.includes('/api/v1/incidents')) return jsonRes({ data: incidents, meta: { request_id: 'r-inc', has_more: false } });
      if (url.includes('/api/v1/hosts')) return jsonRes({ data: [makeHost()], meta: { request_id: 'r-h' } });
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wrapper = mount(AlertsView, { global: { plugins: [router] }, attachTo: document.body });
    await flushPromises();

    // ?incident=inc-2 auto-selects inc-2 in master list
    const masterItems = wrapper.findAll('.incident-item-trigger');
    expect(masterItems[1].attributes('aria-current')).toBe('true');

    // < 1024px: clicking Inspect (or item) opens IncidentDetailDrawer in body
    await wrapper.findAll('[data-testid="incident-inspect-btn"]')[1].trigger('click');
    await nextTick();
    const drawer = document.body.querySelector('.drawer-panel');
    expect(drawer).not.toBeNull();
    expect(drawer?.textContent).toContain('Node Unreachable');
    expect(drawer?.querySelector('a[href*="/logs"]')?.getAttribute('href')).toContain('node=node-1');

    // Resolve from drawer updates incident state
    drawer?.querySelector<HTMLButtonElement>('[data-testid="drawer-incident-resolve-btn"]')?.click();
    await flushPromises();
    expect(drawer?.textContent).toContain('Resolved');

    // Resizing back to desktop (>= 1024px) closes/suppresses drawer
    setViewportWidth(1440);
    await nextTick();
    expect(document.body.querySelector('.drawer-panel')).toBeNull();
    wrapper.unmount();
  });
});
