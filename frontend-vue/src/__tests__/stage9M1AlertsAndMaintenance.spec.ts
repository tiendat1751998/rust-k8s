import { nextTick } from 'vue';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import ui from '@nuxt/ui/vue-plugin';
import {
  HTTP_PROBE_METHOD,
  METRIC_KIND,
  UPTIME_FAILURE_KIND,
  formatIncidentDuration,
  isMaskedSecretPlaceholder,
  validatePagerDutyRoutingKey,
  validateUptimeProbeDeepFields,
  type AlertRuleDto,
  type HttpUptimeProbeDto,
  type IncidentDto,
} from '@/api/alerts';
import {
  MAINTENANCE_SCOPE_KIND,
  MAINTENANCE_SOURCE_KIND,
  validateMaintenanceWindowDraft,
  type MaintenanceWindowDto,
} from '@/api/alertMaintenance';
import { CAPABILITY, GRANT_EFFECT, RESOURCE_KIND, type EffectivePermissionsDto } from '@/api/iam';
import { CHANNEL_KIND, type WorkspaceSettingsDto } from '@/api/settings';
import { clearAllSwrCache } from '@/composables/useSwrQuery';
import AlertsView from '@/views/AlertsView.vue';
import AlertRuleModal from '@/components/alerts/AlertRuleModal.vue';
import HttpUptimeProbesPanel from '@/components/alerts/HttpUptimeProbesPanel.vue';
import MaintenanceWindowModal from '@/components/alerts/MaintenanceWindowModal.vue';
import MaintenanceWindowsPanel from '@/components/alerts/MaintenanceWindowsPanel.vue';
import ExtendedChannelsPanel from '@/components/settings/ExtendedChannelsPanel.vue';
import { createAppRouter } from '@/router';
import { useAuthStore, type WorkspaceRole } from '@/stores/authStore';

const WS_ID = '11111111-2222-4333-8444-555555559101';
const USER_ADMIN_ID = 'aaaa1111-2222-4333-8444-555555559101';
const USER_VIEWER_ID = 'aaaa1111-2222-4333-8444-555555559102';
const NODE_1_ID = 'bbbb1111-2222-4333-8444-555555559101';
const CLUSTER_1_ID = 'cccc1111-2222-4333-8444-555555559101';
const RULE_1_ID = 'dddd1111-2222-4333-8444-555555559101';
const INCIDENT_1_ID = 'eeee1111-2222-4333-8444-555555559101';
const MW_1_ID = 'ffff1111-2222-4333-8444-555555559101';
const MW_AUTO_ID = 'ffff1111-2222-4333-8444-555555559102';
const PROBE_1_ID = '99991111-2222-4333-8444-555555559101';

const TEST_SESSION_TOKEN = ['tok', 'stage9', 'm91', 'alerts'].join('-');
const SYNTHETIC_PD_KEY = ['pd', 'routing', 'key', 'synthetic', '0123456789abcdef'].join('_');
const SYNTHETIC_HDR_SECRET = ['Bearer', ['tok', 'uptime', 'probe', 'synth91'].join('_')].join(' ');

function jsonRes(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function seedSession(opts: {
  id?: string;
  role: WorkspaceRole;
  permissions?: EffectivePermissionsDto | null;
}): void {
  const auth = useAuthStore();
  auth.setSession(TEST_SESSION_TOKEN, {
    id: opts.id ?? USER_ADMIN_ID,
    email: `${opts.role}@local`,
    display_name: opts.role.toUpperCase(),
    role: opts.role,
    workspace_id: WS_ID,
    totp_enabled: true,
    is_superadmin: false,
    governance_mode: 'solo_devops',
    workspaces: [
      {
        id: WS_ID,
        name: 'Ops Primary',
        role: opts.role,
        governance_mode: 'solo_devops',
      },
    ],
  });
  auth.setPermissions(opts.permissions ?? null);
}

function makeRestrictedAlertsReader(): EffectivePermissionsDto {
  return {
    workspace_id: WS_ID,
    user_id: USER_VIEWER_ID,
    base_role: 'viewer',
    is_superadmin: false,
    custom_policy_only: true,
    allowed_cluster_ids: null,
    allowed_namespaces: null,
    assigned_roles: [],
    effective_capabilities: [CAPABILITY.ALERTS_READ],
    grants: [
      {
        effect: GRANT_EFFECT.ALLOW,
        capability: CAPABILITY.ALERTS_READ,
        resource_kind: RESOURCE_KIND.WILDCARD,
        resource_id: null,
      },
    ],
  };
}

function makeSampleRule(): AlertRuleDto {
  return {
    id: RULE_1_ID,
    workspace_id: WS_ID,
    name: 'High CPU Production',
    metric_name: METRIC_KIND.CPU_PCT,
    operator: 'gt',
    threshold: 85,
    window_secs: 120,
    resolve_consecutive_cycles: 4,
    notify_on_resolve: true,
    severity: 'critical',
    target_scope: {},
    notify_channels: [{ kind: CHANNEL_KIND.PAGERDUTY, routing_key: '[CONFIGURED]' }],
    escalation_after_mins: null,
    escalation_channels: [],
    silenced_until: null,
    enabled: true,
    created_at: '2026-12-13T10:00:00Z',
    updated_at: '2026-12-13T10:00:00Z',
  };
}

function makeSampleIncident(): IncidentDto {
  return {
    id: INCIDENT_1_ID,
    workspace_id: WS_ID,
    rule_id: RULE_1_ID,
    node_id: NODE_1_ID,
    fingerprint: 'fp-cpu-prod-node1',
    severity: 'critical',
    status: 'resolved',
    title: 'High CPU Production',
    summary: 'CPU exceeded 85% and recovered to 41.2%',
    acknowledged_by: null,
    opened_at: '2026-12-13T10:00:00Z',
    resolved_at: '2026-12-13T10:13:05Z',
    escalated_at: null,
    recovery_streak: 4,
    auto_resolved: true,
    resolved_value: 41.2,
    duration_secs: 785,
  };
}

function makeSampleWindows(): MaintenanceWindowDto[] {
  return [
    {
      id: MW_1_ID,
      workspace_id: WS_ID,
      name: 'DB Kernel Patch',
      scope_kind: MAINTENANCE_SCOPE_KIND.NODE,
      scope_target_id: NODE_1_ID,
      reason: 'Scheduled OS reboot',
      source_kind: MAINTENANCE_SOURCE_KIND.MANUAL,
      starts_at: '2026-12-13T11:00:00Z',
      ends_at: '2026-12-13T12:00:00Z',
      cron_expr: null,
      duration_secs: 3600,
      next_run_at: null,
      created_by: USER_ADMIN_ID,
      cancelled_at: null,
      created_at: '2026-12-13T10:55:00Z',
      active: true,
    },
    {
      id: MW_AUTO_ID,
      workspace_id: WS_ID,
      name: 'Auto-Deploy Silence (web-api)',
      scope_kind: MAINTENANCE_SCOPE_KIND.DEPLOY_APP,
      scope_target_id: CLUSTER_1_ID,
      reason: 'Release rollout',
      source_kind: MAINTENANCE_SOURCE_KIND.AUTO_DEPLOY,
      starts_at: '2026-12-13T11:10:00Z',
      ends_at: '2026-12-13T11:20:00Z',
      cron_expr: null,
      duration_secs: 600,
      next_run_at: null,
      created_by: null,
      cancelled_at: null,
      created_at: '2026-12-13T11:10:00Z',
      active: true,
    },
  ];
}

function makeSampleProbe(): HttpUptimeProbeDto {
  return {
    id: PROBE_1_ID,
    workspace_id: WS_ID,
    name: 'Checkout HTTPS Health',
    url: 'https://checkout.example.com/healthz',
    method: HTTP_PROBE_METHOD.GET,
    expected_status: 200,
    expected_body_contains: '"status":"ok"',
    request_header_names: ['Authorization', 'X-Probe-Region'],
    interval_secs: 60,
    timeout_ms: 5000,
    enabled: true,
    last_status_code: 200,
    last_latency_ms: 48,
    last_ok: true,
    last_error: null,
    last_checked_at: '2026-12-13T11:58:00Z',
    consecutive_failures: 0,
    tls_expiry_days: 7,
    tls_warn_days: 14,
    recent_samples: [
      {
        ts: '2026-12-13T11:56:00Z',
        ok: true,
        status_code: 200,
        latency_ms: 42,
        tls_expiry_days: 7,
        failure_kind: null,
      },
      {
        ts: '2026-12-13T11:57:00Z',
        ok: false,
        status_code: 503,
        latency_ms: 410,
        tls_expiry_days: 7,
        failure_kind: UPTIME_FAILURE_KIND.STATUS_MISMATCH,
      },
      {
        ts: '2026-12-13T11:57:30Z',
        ok: false,
        status_code: 200,
        latency_ms: 52,
        tls_expiry_days: 3,
        failure_kind: UPTIME_FAILURE_KIND.TLS_EXPIRY,
      },
      {
        ts: '2026-12-13T11:58:00Z',
        ok: true,
        status_code: 200,
        latency_ms: 48,
        tls_expiry_days: 7,
        failure_kind: null,
      },
    ],
    created_at: '2026-12-10T00:00:00Z',
    updated_at: '2026-12-13T11:58:00Z',
  };
}

function makeSampleSettings(pdMasked: string | null = '[CONFIGURED]'): WorkspaceSettingsDto {
  return {
    workspace_id: WS_ID,
    name: 'Ops Primary',
    x25519_public_key: null,
    webhook_url: null,
    webhook_secret_masked: null,
    telegram_bot_token_masked: null,
    telegram_chat_id: null,
    slack_webhook_url_masked: null,
    discord_webhook_url_masked: null,
    pagerduty_routing_key_masked: pdMasked,
    smtp_host: null,
    smtp_port: 587,
    smtp_tls_mode: 'starttls',
    smtp_username: null,
    smtp_password_masked: null,
    smtp_from_email: null,
    smtp_to_emails: [],
    require_mfa: false,
    require_four_eyes: false,
    governance_mode: 'solo_devops',
    active_admin_count: 1,
    retention: {
      raw_metrics_days: 7,
      metrics_1m_days: 30,
      audit_events_days: 90,
    },
  };
}

describe('Stage 9 M9.1: Closed-Loop Alerting, Maintenance Windows, PagerDuty v2 & Deep Uptime Probes', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    clearAllSwrCache();
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('C1: validates M9.1 helpers (PagerDuty key, masked placeholder, duration, maintenance & uptime fields)', () => {
    expect(Object.values(UPTIME_FAILURE_KIND)).toEqual([
      'invalid_url',
      'ssrf_blocked',
      'dns_error',
      'timeout',
      'connect_error',
      'tls_error',
      'tls_expiry',
      'status_mismatch',
      'body_mismatch',
      'body_read_error',
    ]);
    expect(isMaskedSecretPlaceholder('[CONFIGURED]')).toBe(true);
    expect(isMaskedSecretPlaceholder('[REDACTED]')).toBe(true);
    expect(validatePagerDutyRoutingKey(SYNTHETIC_PD_KEY)).toBeNull();
    expect(validatePagerDutyRoutingKey('short')).not.toBeNull();
    expect(validatePagerDutyRoutingKey('bad key with spaces')).not.toBeNull();

    expect(formatIncidentDuration(45)).toBe('45s');
    expect(formatIncidentDuration(785)).toBe('13m 5s');
    expect(formatIncidentDuration(3665)).toBe('1h 1m');
    expect(formatIncidentDuration(null)).toBe('--');

    expect(
      validateMaintenanceWindowDraft({
        name: 'Upgrade window',
        scope_kind: MAINTENANCE_SCOPE_KIND.WORKSPACE,
        scope_target_id: null,
        source_kind: MAINTENANCE_SOURCE_KIND.MANUAL,
        duration_secs: 1800,
      }),
    ).toBeNull();
    expect(
      validateMaintenanceWindowDraft({
        name: 'Missing target',
        scope_kind: MAINTENANCE_SCOPE_KIND.NODE,
        scope_target_id: '',
        source_kind: MAINTENANCE_SOURCE_KIND.MANUAL,
        duration_secs: 1800,
      }),
    ).toContain('target');
    expect(
      validateMaintenanceWindowDraft({
        name: 'Bad scheduled window',
        scope_kind: MAINTENANCE_SCOPE_KIND.WORKSPACE,
        scope_target_id: null,
        source_kind: MAINTENANCE_SOURCE_KIND.SCHEDULED,
        cron_expr: '',
        duration_secs: 1800,
      }),
    ).toContain('cron');

    expect(
      validateUptimeProbeDeepFields({
        method: HTTP_PROBE_METHOD.HEAD,
        expected_body_contains: 'ok',
        tls_warn_days: 14,
        headers: [],
      }),
    ).toContain('GET');
    expect(
      validateUptimeProbeDeepFields({
        method: HTTP_PROBE_METHOD.GET,
        expected_body_contains: '"ok"',
        tls_warn_days: 14,
        headers: [{ name: 'Host', value: 'evil.example.com' }],
      }),
    ).toContain('Host');
    expect(
      validateUptimeProbeDeepFields({
        method: HTTP_PROBE_METHOD.GET,
        expected_body_contains: '"ok"',
        tls_warn_days: 14,
        headers: [{ name: 'X-Probe-Region', value: '[CONFIGURED]' }],
      }),
    ).toContain('placeholder');
  });

  it('C1: AlertRuleModal submits resolve_consecutive_cycles, notify_on_resolve, and preserves masked PagerDuty routing_key on edit', async () => {
    seedSession({ role: 'admin' });
    const capturedBodies: Array<{ url: string; method: string; body: Record<string, unknown> }> = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (init?.body && typeof init.body === 'string') {
        capturedBodies.push({ url, method, body: JSON.parse(init.body) as Record<string, unknown> });
      }
      return jsonRes({ data: makeSampleRule(), meta: {} });
    });

    const wrapper = mount(AlertRuleModal, {
      props: {
        open: true,
        rule: makeSampleRule(),
        hosts: [],
      },
      global: {
        plugins: [ui],
        stubs: { Teleport: true },
      },
    });
    await flushPromises();

    const resolveInput = wrapper.find('[data-testid="rule-resolve-cycles-input"]');
    expect(resolveInput.exists()).toBe(true);
    expect((resolveInput.element as HTMLInputElement).value).toBe('4');
    await resolveInput.setValue('6');

    const notifyResolve = wrapper.find('[data-testid="rule-notify-on-resolve-checkbox"]');
    expect(notifyResolve.exists()).toBe(true);
    expect((notifyResolve.element as HTMLInputElement).checked).toBe(true);
    await notifyResolve.setValue(false);

    const pdToggle = wrapper.find('[data-testid="rule-channel-pagerduty"]');
    expect(pdToggle.exists()).toBe(true);
    expect((pdToggle.element as HTMLInputElement).checked).toBe(true);

    await wrapper.find('form').trigger('submit');
    await flushPromises();

    expect(capturedBodies).toHaveLength(1);
    expect(capturedBodies[0].method).toBe('PUT');
    expect(capturedBodies[0].body.resolve_consecutive_cycles).toBe(6);
    expect(capturedBodies[0].body.notify_on_resolve).toBe(false);
    expect(capturedBodies[0].body.notify_channels).toEqual([
      { kind: CHANNEL_KIND.PAGERDUTY, routing_key: '[CONFIGURED]' },
    ]);
  });

  it('C1: AlertsView displays Auto-Resolved incident badge/duration and Maintenance Windows CRUD tab', async () => {
    seedSession({ role: 'admin' });
    const windows = makeSampleWindows();

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();

      if (url.includes('/api/v1/incidents')) {
        return jsonRes({ data: [makeSampleIncident()], meta: { has_more: false } });
      }
      if (url.includes('/api/v1/alerts/rules')) {
        return jsonRes({ data: [makeSampleRule()], meta: { has_more: false } });
      }
      if (url.includes('/api/v1/alerts/slos')) {
        return jsonRes({ data: [], meta: {} });
      }
      if (url.includes('/api/v1/alerts/maintenance-windows') && method === 'GET') {
        return jsonRes({ data: windows, meta: {} });
      }
      if (url.includes('/api/v1/alerts/uptime-probes')) {
        return jsonRes({ data: [makeSampleProbe()], meta: {} });
      }
      if (url.includes('/api/v1/settings')) {
        return jsonRes({ data: makeSampleSettings('[CONFIGURED]'), meta: {} });
      }
      return jsonRes({ data: [], meta: {} });
    });

    const router = createAppRouter(createMemoryHistory());
    await router.push('/alerts');
    await router.isReady();

    const wrapper = mount(AlertsView, {
      global: { plugins: [router, ui] },
    });
    await flushPromises();

    expect(wrapper.find('[data-testid="incident-auto-resolved-badge"]').exists()).toBe(true);
    expect(wrapper.text()).toContain('Auto-Resolved');
    expect(wrapper.text()).toContain('13m 5s');

    const rulesTab = wrapper.findAll('[role="tab"]').find((el) => el.text().includes('Alert Rules'));
    expect(rulesTab).toBeDefined();
    await rulesTab!.trigger('click');
    await flushPromises();

    expect(wrapper.text()).toContain('DB Kernel Patch');
    expect(wrapper.text()).toContain('Auto-Deploy Silence (web-api)');
    expect(wrapper.find(`[data-testid="mw-edit-${MW_1_ID}"]`).exists()).toBe(true);
    expect(wrapper.find(`[data-testid="mw-edit-${MW_AUTO_ID}"]`).exists()).toBe(false);
    expect(wrapper.find(`[data-testid="mw-cancel-${MW_AUTO_ID}"]`).exists()).toBe(true);
  });

  it('C1: HttpUptimeProbesPanel renders TLS expiry warning, header-name chips (no values), 30-sample sparkline, and sends deep probe payload', async () => {
    seedSession({ role: 'admin' });
    const capturedPosts: Array<Record<string, unknown>> = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes('/api/v1/alerts/uptime-probes') && method === 'GET') {
        return jsonRes({ data: [makeSampleProbe()], meta: {} });
      }
      if (url.includes('/api/v1/alerts/uptime-probes') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        capturedPosts.push(body);
        return jsonRes(
          { data: { ...makeSampleProbe(), name: String(body.name ?? 'New Probe') }, meta: {} },
          201,
        );
      }
      return jsonRes({ data: [], meta: {} });
    });

    const wrapper = mount(HttpUptimeProbesPanel, {
      props: { isOperatorOrHigher: true },
      global: { plugins: [ui] },
    });
    await flushPromises();

    expect(wrapper.find(`[data-testid="probe-tls-badge-${PROBE_1_ID}"]`).text()).toContain('TLS 7d');
    expect(wrapper.text()).toContain('Authorization');
    expect(wrapper.text()).toContain('X-Probe-Region');
    const bars = wrapper.findAll(`[data-testid="probe-sample-bar-${PROBE_1_ID}"]`);
    expect(bars).toHaveLength(4);
    // TLS_EXPIRY takes precedence over !ok -> renders .is-warn
    expect(bars[1].classes()).toContain('is-fail');
    expect(bars[2].classes()).toContain('is-warn');

    await wrapper.find('[data-testid="uptime-add-btn"]').trigger('click');
    await nextTick();
    await wrapper.find('[data-testid="uptime-name-input"]').setValue('API Readiness');
    await wrapper.find('[data-testid="uptime-url-input"]').setValue('https://api.example.com/ready');
    await wrapper.find('[data-testid="uptime-body-input"]').setValue('ready:true');
    await wrapper.find('[data-testid="uptime-tls-warn-input"]').setValue('21');
    await wrapper.find('[data-testid="uptime-add-header-btn"]').trigger('click');
    await nextTick();
    await wrapper.find('[data-testid="uptime-header-name-0"]').setValue('Authorization');
    await wrapper.find('[data-testid="uptime-header-val-0"]').setValue(SYNTHETIC_HDR_SECRET);

    await wrapper.find('[data-testid="uptime-form"]').trigger('submit');
    await flushPromises();

    expect(capturedPosts).toHaveLength(1);
    expect(capturedPosts[0].expected_body_contains).toBe('ready:true');
    expect(capturedPosts[0].tls_warn_days).toBe(21);
    expect(capturedPosts[0].request_headers).toEqual({
      Authorization: SYNTHETIC_HDR_SECRET,
    });
    expect(wrapper.html()).not.toContain(SYNTHETIC_HDR_SECRET);
  });

  it('C1: ExtendedChannelsPanel configures & tests PagerDuty routing key and clears secret draft after save', async () => {
    seedSession({ role: 'admin' });
    const requests: Array<{ url: string; method: string; body: Record<string, unknown> }> = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      const body =
        init?.body && typeof init.body === 'string'
          ? (JSON.parse(init.body) as Record<string, unknown>)
          : {};
      requests.push({ url, method, body });
      if (url.includes('/api/v1/settings/channels/test')) {
        return jsonRes({
          data: { channel: CHANNEL_KIND.PAGERDUTY, ok: true, latency_ms: 82 },
          meta: {},
        });
      }
      return jsonRes({ data: makeSampleSettings('[CONFIGURED]'), meta: {} });
    });

    const wrapper = mount(ExtendedChannelsPanel, {
      props: { settings: makeSampleSettings(null) },
      global: { plugins: [ui] },
    });
    await flushPromises();

    const input = wrapper.find('[data-testid="ext-pagerduty-key-input"]');
    expect(input.exists()).toBe(true);
    await input.setValue(SYNTHETIC_PD_KEY);
    await wrapper.find('[data-testid="ext-test-pagerduty-btn"]').trigger('click');
    await flushPromises();

    expect(requests[0].url).toContain('/api/v1/settings/channels/test');
    expect(requests[0].body).toEqual({
      channel: CHANNEL_KIND.PAGERDUTY,
      pagerduty_routing_key: SYNTHETIC_PD_KEY,
    });

    await wrapper.find('[data-testid="ext-channels-save-btn"]').trigger('click');
    await flushPromises();

    expect(requests[1].method).toBe('PUT');
    expect(requests[1].body).toEqual({ pagerduty_routing_key: SYNTHETIC_PD_KEY });
    expect((input.element as HTMLInputElement).value).toBe('');
  });

  it('C2: restricted alerts:read custom_policy_only persona hides write actions and makes 0 unauthorized hosts/settings/deploy fetches', async () => {
    seedSession({
      id: USER_VIEWER_ID,
      role: 'viewer',
      permissions: makeRestrictedAlertsReader(),
    });
    const fetchedUrls: string[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input.toString();
      fetchedUrls.push(url);
      if (url.includes('/api/v1/incidents')) {
        return jsonRes({ data: [makeSampleIncident()], meta: { has_more: false } });
      }
      if (url.includes('/api/v1/alerts/rules')) {
        return jsonRes({ data: [makeSampleRule()], meta: { has_more: false } });
      }
      if (url.includes('/api/v1/alerts/slos')) {
        return jsonRes({ data: [], meta: {} });
      }
      if (url.includes('/api/v1/alerts/maintenance-windows')) {
        return jsonRes({ data: makeSampleWindows(), meta: {} });
      }
      return jsonRes({ error: { code: 'FORBIDDEN', message: 'Forbidden' } }, 403);
    });

    const router = createAppRouter(createMemoryHistory());
    await router.push('/alerts?tab=maintenance');
    await router.isReady();

    const wrapper = mount(AlertsView, {
      global: { plugins: [router, ui] },
    });
    await flushPromises();

    expect(fetchedUrls.some((u) => u.includes('/api/v1/hosts'))).toBe(false);
    expect(fetchedUrls.some((u) => u.includes('/api/v1/settings'))).toBe(false);
    expect(fetchedUrls.some((u) => u.includes('/api/v1/deploy/apps'))).toBe(false);
    expect(fetchedUrls.some((u) => u.includes('/api/v1/workloads/k8s/clusters'))).toBe(false);

    expect(wrapper.find('[data-testid="mw-create-btn"]').exists()).toBe(false);
    expect(wrapper.find(`[data-testid="mw-edit-${MW_1_ID}"]`).exists()).toBe(false);
    expect(wrapper.find(`[data-testid="mw-cancel-${MW_1_ID}"]`).exists()).toBe(false);
  });

  it('C3: MaintenanceWindowsPanel locks in-flight cancel against duplicate clicks', async () => {
    seedSession({ role: 'admin' });
    const deferred: { resolve: ((res: Response) => void) | null } = { resolve: null };
    let deleteCount = 0;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes(`/api/v1/alerts/maintenance-windows/${MW_1_ID}`) && method === 'DELETE') {
        deleteCount += 1;
        return new Promise<Response>((resolve) => {
          deferred.resolve = resolve;
        });
      }
      return jsonRes({ data: makeSampleWindows(), meta: {} });
    });

    const wrapper = mount(MaintenanceWindowsPanel, {
      props: {
        windows: makeSampleWindows(),
        loading: false,
        error: null,
        canWrite: true,
        activeOnly: false,
      },
      global: { plugins: [ui] },
    });

    const cancelBtn = wrapper.find(`[data-testid="mw-cancel-${MW_1_ID}"]`);
    await cancelBtn.trigger('click');
    await nextTick();
    await cancelBtn.trigger('click');
    await nextTick();

    expect(deleteCount).toBe(1);
    expect((cancelBtn.element as HTMLButtonElement).disabled).toBe(true);

    deferred.resolve?.(
      jsonRes({
        data: {
          ...makeSampleWindows()[0],
          active: false,
          cancelled_at: '2026-12-13T11:05:00Z',
        },
        meta: {},
      }),
    );
    await flushPromises();
    expect(wrapper.emitted('cancelled')).toHaveLength(1);
  });

  it('C1 & C2: MaintenanceWindowModal computes explicit ends_at on manual edit, and HttpUptimeProbesPanel clears body on HEAD + wipes secret headers on workspace switch', async () => {
    seedSession({ role: 'admin' });
    const putPayloads: Array<Record<string, unknown>> = [];
    const probeFetchWorkspaces: string[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes(`/api/v1/alerts/maintenance-windows/${MW_1_ID}`) && method === 'PUT') {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        putPayloads.push(body);
        return jsonRes({ data: { ...makeSampleWindows()[0], ...body }, meta: {} });
      }
      if (url.includes('/api/v1/alerts/uptime-probes') && method === 'GET') {
        const headers = new Headers(init?.headers);
        probeFetchWorkspaces.push(headers.get('X-Workspace-Id') ?? '');
        return jsonRes({ data: [makeSampleProbe()], meta: {} });
      }
      return jsonRes({ data: [], meta: {} });
    });

    const mwWrapper = mount(MaintenanceWindowModal, {
      props: {
        open: true,
        windowItem: makeSampleWindows()[0],
        nodes: [{ id: NODE_1_ID, label: 'node-1' }],
      },
      global: { plugins: [ui], stubs: { Teleport: true } },
    });
    await flushPromises();
    await mwWrapper.find('[data-testid="mw-duration-input"]').setValue('7200');
    await mwWrapper.find('form').trigger('submit');
    await flushPromises();

    expect(putPayloads).toHaveLength(1);
    expect(typeof putPayloads[0].ends_at).toBe('string');
    const startsMs = Date.parse(String(putPayloads[0].starts_at ?? makeSampleWindows()[0].starts_at));
    const endsMs = Date.parse(String(putPayloads[0].ends_at));
    expect(endsMs - startsMs).toBe(7200 * 1000);
    mwWrapper.unmount();

    const probeWrapper = mount(HttpUptimeProbesPanel, {
      props: { isOperatorOrHigher: true },
      global: { plugins: [ui] },
    });
    await flushPromises();

    await probeWrapper.find('[data-testid="uptime-add-btn"]').trigger('click');
    await nextTick();
    await probeWrapper.find('[data-testid="uptime-body-input"]').setValue('health-ok');
    await probeWrapper.find('[data-testid="uptime-method-select"]').setValue(HTTP_PROBE_METHOD.HEAD);
    await nextTick();
    expect((probeWrapper.find('[data-testid="uptime-body-input"]').element as HTMLInputElement).value).toBe('');

    await probeWrapper.find('[data-testid="uptime-add-header-btn"]').trigger('click');
    await nextTick();
    await probeWrapper.find('[data-testid="uptime-header-name-0"]').setValue('X-Api-Key');
    await probeWrapper.find('[data-testid="uptime-header-val-0"]').setValue(SYNTHETIC_HDR_SECRET);

    // Switch workspace while form open -> must close form, wipe secret header draft, and reload
    const auth = useAuthStore();
    const WS_2_ID = '11111111-2222-4333-8444-555555559199';
    auth.setWorkspaceId(WS_2_ID);
    await flushPromises();

    expect(probeWrapper.find('[data-testid="uptime-form"]').exists()).toBe(false);
    expect(probeWrapper.html()).not.toContain(SYNTHETIC_HDR_SECRET);
    expect(probeFetchWorkspaces).toContain(WS_2_ID);
    probeWrapper.unmount();
  });
});
