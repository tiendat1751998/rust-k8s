import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { nextTick } from 'vue';
import { CANONICAL_ROUTES, createAppRouter } from '@/router';
import { useAuthStore } from '@/stores/authStore';
import AppShell from '@/components/layout/AppShell.vue';
import AlertsView from '@/views/AlertsView.vue';
import HostsView from '@/views/HostsView.vue';
import SettingsView from '@/views/SettingsView.vue';
import CertExpiryRadarTab from '@/components/alerts/CertExpiryRadarTab.vue';
import ConfigDriftTab from '@/components/hosts/ConfigDriftTab.vue';
import RotateHostTokenModal from '@/components/hosts/RotateHostTokenModal.vue';
import RotateApiKeyModal from '@/components/settings/RotateApiKeyModal.vue';
import {
  buildApiKeyRotateApprovalPayload,
  buildDriftAcceptApprovalPayload,
  buildHostRotateTokenApprovalPayload,
  validateGraceSecs,
  validateHttpsEndpointUrl,
  type CertRadarItemDto,
  type DriftBaselineDto,
} from '@/api/devsecops';
import type { HostSummaryDto } from '@/api/hosts';
import type { ApiKeySummaryDto } from '@/api/settings';
import {
  certSourceKindLabel,
  certStatusLabel,
  driftStatusLabel,
  formatCertDaysRemaining,
  formatChronoUtcRfc3339,
} from '@/utils/format';

const WS_A = '11111111-2222-4333-8444-555555555555';
const NODE_1 = 'aaaa1111-2222-4333-8444-555555555555';
const EP_1 = 'bbbb1111-2222-4333-8444-555555555555';
const BASELINE_1 = 'cccc1111-2222-4333-8444-555555555555';
const KEY_OWN = 'dddd1111-2222-4333-8444-555555555555';
const KEY_OTHER = 'eeee1111-2222-4333-8444-555555555555';
const KEY_NEW = 'ffff1111-2222-4333-8444-555555555555';
const APPROVAL_UUID = '01935a7b-4f10-7000-8000-000000000099';
const SHA_BASE = 'a'.repeat(64);
const SHA_OBS = 'b'.repeat(64);

const jsonRes = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });

const makeUser = (role: 'admin' | 'operator' | 'viewer' = 'admin') => ({
  id: `u-${role}`,
  email: `${role}@local`,
  display_name: role,
  role,
  workspace_id: WS_A,
  totp_enabled: true,
  workspaces: [{ id: WS_A, name: 'Prod SecOps', role }],
});

const makeHost = (overrides: Partial<HostSummaryDto> = {}): HostSummaryDto => ({
  id: NODE_1,
  workspace_id: WS_A,
  cluster_id: null,
  hostname: 'edge-sec-01',
  runtime_kind: 'docker',
  status: 'online',
  agent_version: '0.5.0',
  os_arch: 'linux/amd64',
  host_shell_enabled: false,
  last_heartbeat_at: '2026-12-02T03:00:00Z',
  checked_at: '2026-12-02T03:00:00Z',
  metadata: {},
  tunnel_connected: true,
  tunnel_rtt_ms: 4,
  dropped_logs_total: 0,
  created_at: '2026-12-01T00:00:00Z',
  updated_at: '2026-12-02T03:00:00Z',
  ...overrides,
});

const makeCertItem = (overrides: Partial<CertRadarItemDto> = {}): CertRadarItemDto => ({
  source_kind: 'endpoint',
  source_id: EP_1,
  label: 'Public Gateway',
  url: 'https://gw.example.internal',
  serial: '01ab34cd',
  issuer: 'CN=Internal Root CA',
  subject: 'CN=gw.example.internal',
  not_after: '2026-12-06T00:00:00Z',
  days_remaining: 4,
  status: 'critical',
  last_checked_at: '2026-12-02T03:00:00Z',
  last_error: null,
  ...overrides,
});

const makeBaseline = (overrides: Partial<DriftBaselineDto> = {}): DriftBaselineDto => ({
  id: BASELINE_1,
  workspace_id: WS_A,
  target_kind: 'node',
  node_id: NODE_1,
  cluster_id: null,
  target_name: 'edge-sec-01',
  baseline_sha256: SHA_BASE,
  baseline_json: {
    kernel_release: '6.8.0-45-generic',
    sysctl: { 'net.ipv4.ip_forward': '1' },
  },
  last_observed_sha256: SHA_OBS,
  last_observed_json: {
    kernel_release: '6.8.0-49-generic',
    sysctl: { 'net.ipv4.ip_forward': '0' },
  },
  last_diff_json: [
    { path: 'kernel_release', expected: '6.8.0-45-generic', actual: '6.8.0-49-generic' },
    { path: 'sysctl.net.ipv4.ip_forward', expected: '1', actual: '0' },
  ],
  drift_status: 'drifted',
  last_error: null,
  checked_at: '2026-12-02T03:00:00Z',
  approved_by: 'u-admin',
  created_at: '2026-12-01T00:00:00Z',
  updated_at: '2026-12-02T03:00:00Z',
  ...overrides,
});

const makeApiKey = (overrides: Partial<ApiKeySummaryDto> = {}): ApiKeySummaryDto => ({
  id: KEY_OWN,
  label: 'ci-prod-deployer',
  user_id: 'u-admin',
  workspace_id: WS_A,
  key_preview: 'k8s_••••12ab34',
  max_role: 'operator',
  allowed_cidrs: ['10.0.0.0/8'],
  rotated_from_id: null,
  last_used_at: null,
  expires_at: '2027-03-01T00:00:00Z',
  revoked_at: null,
  created_at: '2026-12-01T00:00:00Z',
  ...overrides,
});

async function submitStepUpOtp(code: string): Promise<void> {
  await nextTick();
  const input = document.body.querySelector<HTMLInputElement>('#step-up-totp-code');
  expect(input).not.toBeNull();
  if (input) {
    input.value = code;
    input.dispatchEvent(new Event('input'));
  }
  await nextTick();
  input?.closest('form')?.dispatchEvent(new Event('submit', { cancelable: true }));
  await flushPromises();
}

function setDomInput(selector: string, value: string): void {
  const el = document.body.querySelector<
    HTMLInputElement | HTMLSelectElement
  >(selector);
  expect(el).not.toBeNull();
  if (el) {
    el.value = value;
    el.dispatchEvent(new Event(el.tagName === 'SELECT' ? 'change' : 'input'));
  }
}

describe('Stage 3 M5-C DevSecOps Cert Radar, Drift Baselines & Grace Rotation UI', () => {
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

  it('Class 1: preserves 14 canonical routes, validates URL/grace bounds, and matches backend canonical 4-Eyes JSON shapes', () => {
    expect(CANONICAL_ROUTES).toHaveLength(14);
    expect(CANONICAL_ROUTES).toEqual([
      '/login',
      '/',
      '/hosts',
      '/workloads',
      '/networking',
      '/databases',
      '/logs',
      '/github',
      '/cicd',
      '/automation',
      '/security',
      '/alerts',
      '/backups',
      '/settings',
    ]);

    expect(certSourceKindLabel('node_cert')).toBe('Node mTLS');
    expect(certSourceKindLabel('cluster')).toBe('K8s Cluster');
    expect(certSourceKindLabel('endpoint')).toBe('HTTPS Endpoint');
    expect(certStatusLabel('ok')).toBe('OK');
    expect(certStatusLabel('critical')).toBe('Critical');
    expect(driftStatusLabel('in_sync')).toBe('In Sync');
    expect(driftStatusLabel('drifted')).toBe('Drifted');
    expect(formatCertDaysRemaining(-2)).toBe('Expired (2d ago)');
    expect(formatCertDaysRemaining(0)).toBe('Expires today');
    expect(formatCertDaysRemaining(14)).toBe('14d');

    expect(validateHttpsEndpointUrl('http://insecure.local')).toContain('https://');
    expect(validateHttpsEndpointUrl('https://api.prod.internal:8443/health')).toBeNull();
    expect(validateGraceSecs(59)).toContain('60');
    expect(validateGraceSecs(86401)).toContain('86400');
    expect(validateGraceSecs(3600)).toBeNull();

    // Chrono to_rfc3339() formatting parity (+00:00, trimming .000)
    expect(formatChronoUtcRfc3339('2027-01-15T10:30:00.000Z')).toBe('2027-01-15T10:30:00+00:00');
    expect(formatChronoUtcRfc3339('2027-01-15T10:30:00.250Z')).toBe('2027-01-15T10:30:00.250+00:00');

    expect(buildDriftAcceptApprovalPayload(BASELINE_1, SHA_OBS)).toEqual({
      baseline_id: BASELINE_1,
      observed_sha256: SHA_OBS,
    });
    expect(buildHostRotateTokenApprovalPayload(NODE_1, 3600)).toEqual({
      node_id: NODE_1,
      grace_secs: 3600,
    });
    expect(buildApiKeyRotateApprovalPayload(KEY_OWN, 600, null)).toEqual({
      api_key_id: KEY_OWN,
      grace_secs: 600,
      expires_at: null,
    });
    expect(
      buildApiKeyRotateApprovalPayload(KEY_OWN, 600, '2027-02-01T12:00:00Z'),
    ).toEqual({
      api_key_id: KEY_OWN,
      grace_secs: 600,
      expires_at: '2027-02-01T12:00:00+00:00',
    });
  });

  it('Class 2 & 3: CertExpiryRadarTab + AddCertEndpointModal list/filter/scan/add/delete endpoints and sync ?tab=certs in AlertsView', async () => {
    useAuthStore().setSession('jwt-op', makeUser('operator'));
    const router = createAppRouter(createMemoryHistory());
    await router.push('/alerts?tab=certs');
    await router.isReady();

    let items: CertRadarItemDto[] = [
      makeCertItem(),
      makeCertItem({
        source_kind: 'node_cert',
        source_id: 'serial-node-01',
        label: 'edge-sec-01 (mTLS)',
        url: null,
        serial: null,
        issuer: 'k8sagents-control-plane-ca',
        subject: 'spiffe://k8sagents.local/ns/ws/node/edge-sec-01',
        days_remaining: 20,
        status: 'warning',
      }),
      makeCertItem({
        source_kind: 'cluster',
        source_id: 'cls-1',
        label: 'prod-k8s (ca)',
        url: null,
        serial: '998877',
        issuer: 'CN=k8s-ca',
        subject: 'CN=k8s-ca',
        days_remaining: 180,
        status: 'ok',
      }),
    ];

    let scanCalls = 0;
    const scanGate: { resolve: ((r: Response) => void) | null } = { resolve: null };
    const postedEndpoints: Record<string, unknown>[] = [];
    const deletedIds: string[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.includes('/api/v1/alerts/certs/scan') && method === 'POST') {
        scanCalls += 1;
        return new Promise<Response>((resolve) => {
          scanGate.resolve = resolve;
        });
      }
      if (url.includes(`/api/v1/alerts/certs/endpoints/${EP_1}`) && method === 'DELETE') {
        deletedIds.push(EP_1);
        items = items.filter((i) => i.source_id !== EP_1);
        return jsonRes({ data: { id: EP_1, deleted: true }, meta: { request_id: 'r-del' } });
      }
      if (url.includes('/api/v1/alerts/certs/endpoints') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}')) as { name: string; url: string };
        postedEndpoints.push(body);
        if (body.name === 'dup-ep') {
          return jsonRes(
            { error: { code: 'CONFLICT', message: 'cert radar endpoint already exists', request_id: 'r-409' } },
            409,
          );
        }
        items = [
          ...items,
          makeCertItem({
            source_id: 'ep-new-2',
            label: body.name,
            url: body.url,
            days_remaining: 90,
            status: 'ok',
          }),
        ];
        return jsonRes(
          {
            data: {
              id: 'ep-new-2',
              workspace_id: WS_A,
              name: body.name,
              url: body.url,
              status: 'unknown',
              created_at: '2026-12-02T03:10:00Z',
              updated_at: '2026-12-02T03:10:00Z',
            },
            meta: { request_id: 'r-ep' },
          },
          201,
        );
      }
      if (url.includes('/api/v1/alerts/certs') && method === 'GET') {
        return jsonRes({
          data: {
            items,
            summary: {
              total: items.length,
              ok: items.filter((i) => i.status === 'ok').length,
              warning: items.filter((i) => i.status === 'warning').length,
              critical: items.filter((i) => i.status === 'critical').length,
              error: items.filter((i) => i.status === 'error').length,
              unknown: 0,
            },
          },
          meta: { request_id: 'r-certs' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wrapper = mount(AlertsView, {
      global: { plugins: [router] },
      attachTo: document.body,
    });
    await flushPromises();

    // AlertsView shows Certificate Radar workbench & single primary CTA
    expect(wrapper.findComponent(CertExpiryRadarTab).exists()).toBe(true);
    expect(wrapper.findAll('.btn-primary')).toHaveLength(1);
    expect(wrapper.text()).toContain('Public Gateway');
    expect(wrapper.text()).toContain('edge-sec-01 (mTLS)');
    expect(wrapper.text()).toContain('prod-k8s (ca)');

    // Filter by status = critical and source = node_cert via <USelect> keyboard-open + option selection
    const selectNuxtFilter = async (selector: string, optionText: string) => {
      const trigger = wrapper.find(selector);
      expect(trigger.exists()).toBe(true);
      await trigger.trigger('keydown', { key: 'Enter' });
      await nextTick();
      const option = Array.from(document.body.querySelectorAll<HTMLElement>('[role="option"]')).find((el) =>
        el.textContent?.trim() === optionText,
      );
      expect(option).toBeDefined();
      option?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
      await flushPromises();
    };

    await selectNuxtFilter('[data-testid="cert-status-filter"]', 'Critical');
    expect(wrapper.findAll('table.operational-table tbody tr')).toHaveLength(1);
    expect(wrapper.find('table.operational-table').text()).toContain('Public Gateway');

    await selectNuxtFilter('[data-testid="cert-status-filter"]', 'All Statuses');
    await selectNuxtFilter('[data-testid="cert-source-filter"]', 'Node mTLS');
    expect(wrapper.findAll('table.operational-table tbody tr')).toHaveLength(1);
    expect(wrapper.find('table.operational-table').text()).toContain('edge-sec-01 (mTLS)');

    await selectNuxtFilter('[data-testid="cert-source-filter"]', 'All Sources');
    expect(wrapper.findAll('table.operational-table tbody tr')).toHaveLength(3);

    // Open AddCertEndpointModal -> rejects http:// client-side, surfaces 409 preserving input, then saves https://
    await wrapper.find('[data-testid="cert-add-endpoint-btn"]').trigger('click');
    await nextTick();
    setDomInput('[data-testid="cert-endpoint-name-input"]', 'dup-ep');
    setDomInput('[data-testid="cert-endpoint-url-input"]', 'http://plain.example.com');
    await nextTick();
    expect(document.body.textContent).toContain('https://');
    expect(
      document.body.querySelector<HTMLButtonElement>('[data-testid="cert-endpoint-submit-btn"]')?.disabled,
    ).toBe(true);

    setDomInput('[data-testid="cert-endpoint-url-input"]', 'https://valid.example.com');
    await nextTick();
    document.body
      .querySelector<HTMLFormElement>('[data-testid="cert-endpoint-form"]')
      ?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    expect(document.body.textContent).toContain('already exists');
    expect(
      document.body.querySelector<HTMLInputElement>('[data-testid="cert-endpoint-url-input"]')?.value,
    ).toBe('https://valid.example.com');

    setDomInput('[data-testid="cert-endpoint-name-input"]', 'Auth Gateway');
    await nextTick();
    document.body
      .querySelector<HTMLFormElement>('[data-testid="cert-endpoint-form"]')
      ?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    expect(postedEndpoints).toHaveLength(2);
    expect(wrapper.text()).toContain('Auth Gateway');

    // Scan Radar double-click sends single POST until resolved
    const scanBtn = wrapper.find('[data-testid="cert-scan-btn"]');
    await scanBtn.trigger('click');
    await scanBtn.trigger('click');
    expect(scanCalls).toBe(1);
    scanGate.resolve?.(
      jsonRes({
        data: {
          workspace_id: WS_A,
          checked_endpoints: 2,
          evaluated_sources: 4,
          ok: 2,
          warning: 1,
          critical: 1,
          error: 0,
          incidents_opened_or_updated: 1,
          incidents_resolved: 0,
        },
        meta: { request_id: 'r-scan' },
      }),
    );
    await flushPromises();

    // Remove endpoint row
    await wrapper.find(`[data-testid="cert-remove-endpoint-${EP_1}"]`).trigger('click');
    await flushPromises();
    expect(deletedIds).toEqual([EP_1]);
    expect(wrapper.find('.notice-banner').text()).toContain('Removed monitored endpoint "Public Gateway"');
    expect(wrapper.find('table.operational-table').text()).not.toContain('Public Gateway');

    // Unified 4-tab bar: click Incidents tab -> syncs ?tab=incidents
    expect(wrapper.findAll('[role="tab"]')).toHaveLength(4);
    await wrapper.findAll('[role="tab"]')[0].trigger('click');
    await flushPromises();
    expect(router.currentRoute.value.query.tab).toBe('incidents');

    wrapper.unmount();
  });

  it('Class 2 & 3: ConfigDriftTab + DriftDiffDrawer check drift, render field diffs, handle 409 APPROVAL_REQUIRED 4-Eyes queue & Step-Up accept', async () => {
    useAuthStore().setSession('jwt-adm', makeUser('admin'));
    const router = createAppRouter(createMemoryHistory());
    await router.push('/hosts?tab=drift');
    await router.isReady();

    let baselines: DriftBaselineDto[] = [makeBaseline()];
    let requireFourEyesOnAccept = true;
    const stepUpPayloads: Record<string, unknown>[] = [];
    const approvalPayloads: Record<string, unknown>[] = [];
    const acceptCalls: { headers: Headers; body: Record<string, unknown> }[] = [];
    const checkPayloads: Record<string, unknown>[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const headers = new Headers(init?.headers);

      if (url.includes('/api/v1/auth/step-up') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        stepUpPayloads.push(body);
        return jsonRes({
          data: { step_up_token: `sup-${stepUpPayloads.length}` },
          meta: { request_id: 'r-su' },
        });
      }
      if (url.includes('/api/v1/approvals') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        approvalPayloads.push(body);
        return jsonRes(
          {
            data: {
              id: APPROVAL_UUID,
              workspace_id: WS_A,
              action_kind: body.action_kind,
              target_id: body.target_id,
              payload_sha256: SHA_OBS,
              requested_by: 'u-admin',
              approved_by: null,
              status: 'pending',
              reason: body.reason ?? null,
              created_at: '2026-12-02T03:05:00Z',
              decided_at: null,
              expires_at: '2026-12-02T03:20:00Z',
            },
            meta: { request_id: 'r-apr' },
          },
          201,
        );
      }
      if (url.includes('/api/v1/hosts/drift/check') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        checkPayloads.push(body);
        const updated = makeBaseline({ drift_status: 'drifted' });
        baselines = [updated];
        return jsonRes({ data: updated, meta: { request_id: 'r-chk' } });
      }
      if (url.includes(`/api/v1/hosts/drift/${BASELINE_1}/accept`) && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        acceptCalls.push({ headers, body });
        if (requireFourEyesOnAccept && !headers.get('X-Approval-Request-Id')) {
          return jsonRes(
            {
              error: {
                code: 'APPROVAL_REQUIRED',
                message: '4-eyes approval required for drift.accept_baseline',
                request_id: 'r-409',
              },
            },
            409,
          );
        }
        const promoted = makeBaseline({
          baseline_sha256: SHA_OBS,
          baseline_json: baselines[0].last_observed_json ?? {},
          last_diff_json: [],
          drift_status: 'in_sync',
        });
        baselines = [promoted];
        return jsonRes({ data: promoted, meta: { request_id: 'r-acc' } });
      }
      if (url.includes('/api/v1/hosts/drift') && method === 'GET') {
        return jsonRes({ data: { items: baselines }, meta: { request_id: 'r-dr' } });
      }
      if (url.includes('/api/v1/hosts')) {
        return jsonRes({ data: [makeHost()], meta: { request_id: 'r-h' } });
      }
      if (url.includes('/api/v1/clusters')) {
        return jsonRes({ data: [], meta: { request_id: 'r-c' } });
      }
      if (url.includes('/api/v1/settings')) {
        return jsonRes({
          data: {
            workspace_id: WS_A,
            name: 'Prod SecOps',
            require_four_eyes: false,
            retention: { raw_metrics_days: 7, metrics_1m_days: 90, audit_events_days: 365 },
          },
          meta: { request_id: 'r-s' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const shell = mount(AppShell, {
      global: { plugins: [router] },
      attachTo: document.body,
    });
    await flushPromises();

    const hostsView = shell.findComponent(HostsView);
    expect(hostsView.findComponent(ConfigDriftTab).exists()).toBe(true);
    expect(hostsView.text()).toContain('edge-sec-01');
    expect(hostsView.text()).toContain('Drifted');

    // Capture / Check Drift hits POST /api/v1/hosts/drift/check
    await hostsView.find('[data-testid="drift-check-btn"]').trigger('click');
    await flushPromises();
    expect(checkPayloads).toEqual([{ target_kind: 'node', target_id: NODE_1 }]);

    // Inspect Diff opens DriftDiffDrawer with field-level diff table
    await hostsView.find(`[data-testid="drift-inspect-${BASELINE_1}"]`).trigger('click');
    await nextTick();
    const drawer = document.body.querySelector('.drawer-panel');
    expect(drawer).not.toBeNull();
    expect(drawer?.textContent).toContain('kernel_release');
    expect(drawer?.textContent).toContain('6.8.0-45-generic');
    expect(drawer?.textContent).toContain('6.8.0-49-generic');
    expect(drawer?.textContent).toContain('sysctl.net.ipv4.ip_forward');

    // Accept Baseline triggers Step-Up, receives 409 APPROVAL_REQUIRED, and allows queuing 4-Eyes approval
    drawer
      ?.querySelector<HTMLButtonElement>('[data-testid="drawer-accept-baseline-btn"]')
      ?.click();
    await submitStepUpOtp('123456');
    expect(stepUpPayloads[0]).toEqual({
      totp_code: '123456',
      action: 'drift.accept_baseline',
      target_id: BASELINE_1,
    });
    expect(acceptCalls[0].body).toEqual({ expected_observed_sha256: SHA_OBS });
    expect(drawer?.textContent).toContain('4-eyes approval required');

    // Click "Submit 4-Eyes Approval" inside drawer -> sends canonical { baseline_id, observed_sha256 }
    drawer
      ?.querySelector<HTMLButtonElement>('[data-testid="drift-create-approval-btn"]')
      ?.click();
    await flushPromises();
    expect(approvalPayloads[0]).toMatchObject({
      action_kind: 'drift.accept_baseline',
      target_id: BASELINE_1,
      payload: {
        baseline_id: BASELINE_1,
        observed_sha256: SHA_OBS,
      },
    });
    expect(drawer?.textContent).toContain(APPROVAL_UUID);

    // Retry Accept Baseline with approved X-Approval-Request-Id -> promotes baseline to In Sync
    requireFourEyesOnAccept = false;
    setDomInput('[data-testid="drift-approval-id-input"]', APPROVAL_UUID);
    await nextTick();
    drawer
      ?.querySelector<HTMLButtonElement>('[data-testid="drawer-accept-baseline-btn"]')
      ?.click();
    await submitStepUpOtp('654321');
    expect(acceptCalls[1].headers.get('X-Approval-Request-Id')).toBe(APPROVAL_UUID);
    expect(hostsView.text()).toContain('In Sync');

    shell.unmount();

    // Viewer / Operator RBAC hides Accept Baseline button
    useAuthStore().setSession('jwt-op', makeUser('operator'));
    const opWrap = mount(ConfigDriftTab, {
      props: {
        hosts: [makeHost()],
        clusters: [],
        isAdmin: false,
        isOperatorOrHigher: true,
        workspaceId: WS_A,
      },
      attachTo: document.body,
    });
    await flushPromises();
    expect(opWrap.find('[data-testid="drift-check-btn"]').exists()).toBe(true);
    expect(opWrap.find(`[data-testid="drift-accept-${BASELINE_1}"]`).exists()).toBe(false);
    opWrap.unmount();
  });

  it('Class 2 & 3: RotateHostTokenModal rotates token with Step-Up + grace window, cuts off previous token, and wipes secret on close', async () => {
    useAuthStore().setSession('jwt-adm', makeUser('admin'));
    const router = createAppRouter(createMemoryHistory());
    await router.push('/hosts?tab=hosts');
    await router.isReady();

    const stepUpBodies: Record<string, unknown>[] = [];
    const rotateBodies: { headers: Headers; body: Record<string, unknown> }[] = [];
    let revokeCalls = 0;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const headers = new Headers(init?.headers);

      if (url.includes('/api/v1/auth/step-up') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        stepUpBodies.push(body);
        return jsonRes({ data: { step_up_token: `sup-${body.action}` }, meta: { request_id: 'r-su' } });
      }
      if (url.includes(`/api/v1/hosts/${NODE_1}/rotate-token`) && method === 'POST') {
        rotateBodies.push({ headers, body: JSON.parse(String(init?.body ?? '{}')) });
        return jsonRes({
          data: {
            node_id: NODE_1,
            workspace_id: WS_A,
            agent_token: 'k8sa_rotated_secret_token_99',
            grace_secs: 900,
            prev_token_expires_at: '2026-12-02T03:15:00Z',
            pushed_to_agent: true,
            push_message: 'agent persisted rotated token',
          },
          meta: { request_id: 'r-rot' },
        });
      }
      if (url.includes(`/api/v1/hosts/${NODE_1}/revoke-prev-token`) && method === 'POST') {
        expect(headers.get('X-Step-Up-Token')).toBe('sup-host.revoke_prev_token');
        revokeCalls += 1;
        return jsonRes({
          data: { node_id: NODE_1, revoked: true, had_prev_token: true },
          meta: { request_id: 'r-rev' },
        });
      }
      if (url.includes('/api/v1/hosts')) {
        return jsonRes({ data: [makeHost()], meta: { request_id: 'r-h' } });
      }
      if (url.includes('/api/v1/clusters')) {
        return jsonRes({ data: [], meta: { request_id: 'r-c' } });
      }
      if (url.includes('/api/v1/settings')) {
        return jsonRes({
          data: {
            workspace_id: WS_A,
            name: 'Prod SecOps',
            require_four_eyes: false,
            retention: { raw_metrics_days: 7, metrics_1m_days: 90, audit_events_days: 365 },
          },
          meta: { request_id: 'r-s' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const shell = mount(AppShell, {
      global: { plugins: [router] },
      attachTo: document.body,
    });
    await flushPromises();

    await shell.find('[data-testid="host-rotate-token-btn"]').trigger('click');
    await nextTick();
    const modal = document.body.querySelector('[data-testid="rotate-host-token-dialog"]');
    expect(modal).not.toBeNull();

    // Select 15m preset (900s) and verify invalid grace_secs blocks submit
    setDomInput('[data-testid="host-rotate-grace-input"]', '30');
    await nextTick();
    expect(
      document.body.querySelector<HTMLButtonElement>('[data-testid="host-rotate-submit-btn"]')?.disabled,
    ).toBe(true);

    document.body
      .querySelector<HTMLButtonElement>('[data-testid="grace-preset-900"]')
      ?.click();
    await nextTick();
    document.body
      .querySelector<HTMLFormElement>('[data-testid="rotate-host-token-form"]')
      ?.dispatchEvent(new Event('submit', { cancelable: true }));
    await submitStepUpOtp('112233');

    expect(stepUpBodies[0]).toEqual({
      totp_code: '112233',
      action: 'host.rotate_token',
      target_id: NODE_1,
    });
    expect(rotateBodies[0].body).toEqual({ grace_secs: 900 });
    expect(rotateBodies[0].headers.get('X-Step-Up-Token')).toBe('sup-host.rotate_token');
    expect(modal?.textContent).toContain('k8sa_rotated_secret_token_99');
    expect(modal?.textContent).toContain('Pushed to Agent');

    // Cut Off Previous Token
    document.body
      .querySelector<HTMLButtonElement>('[data-testid="revoke-prev-token-btn"]')
      ?.click();
    await submitStepUpOtp('445566');
    expect(stepUpBodies[1]).toEqual({
      totp_code: '445566',
      action: 'host.revoke_prev_token',
      target_id: NODE_1,
    });
    expect(revokeCalls).toBe(1);
    expect(modal?.textContent).toContain('Previous token');

    // Close wipes secret from modal DOM
    document.body
      .querySelector<HTMLButtonElement>('[data-testid="host-rotate-done-btn"]')
      ?.click();
    await nextTick();
    expect(document.body.textContent).not.toContain('k8sa_rotated_secret_token_99');
    shell.unmount();

    // Direct RotateHostTokenModal closed clears memory
    const directModal = mount(RotateHostTokenModal, {
      props: { open: false, host: makeHost() },
      attachTo: document.body,
    });
    directModal.unmount();
  });

  it('Class 2 & 3: RbacAccessTab + RotateApiKeyModal gate Rotate to owned active keys, send Chrono +00:00 4-Eyes shape, and reveal rotated key + badge', async () => {
    useAuthStore().setSession('jwt-adm', makeUser('admin'));
    const router = createAppRouter(createMemoryHistory());
    await router.push('/settings?tab=access');
    await router.isReady();

    let apiKeys: ApiKeySummaryDto[] = [
      makeApiKey(),
      makeApiKey({
        id: KEY_OTHER,
        label: 'bob-ci-key',
        user_id: 'u-bob',
        key_preview: 'k8s_••••998877',
      }),
    ];
    const stepUpPayloads: Record<string, unknown>[] = [];
    const approvalPayloads: Record<string, unknown>[] = [];
    const rotateCalls: { headers: Headers; body: Record<string, unknown> }[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const headers = new Headers(init?.headers);

      if (url.includes('/api/v1/auth/step-up') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        stepUpPayloads.push(body);
        return jsonRes({ data: { step_up_token: 'sup-apikey-1' }, meta: { request_id: 'r-su' } });
      }
      if (url.includes('/api/v1/approvals') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        approvalPayloads.push(body);
        return jsonRes(
          {
            data: {
              id: APPROVAL_UUID,
              workspace_id: WS_A,
              action_kind: body.action_kind,
              target_id: body.target_id,
              payload_sha256: 'c'.repeat(64),
              requested_by: 'u-admin',
              approved_by: null,
              status: 'pending',
              reason: null,
              created_at: '2026-12-02T03:00:00Z',
              decided_at: null,
              expires_at: '2026-12-02T03:15:00Z',
            },
            meta: { request_id: 'r-apr' },
          },
          201,
        );
      }
      if (url.includes(`/api/v1/auth/api-keys/${KEY_OWN}/rotate`) && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        rotateCalls.push({ headers, body });
        const rotated = {
          id: KEY_NEW,
          rotated_from_id: KEY_OWN,
          label: 'ci-prod-deployer',
          api_key: 'k8s_new_rotated_secret_xyz',
          workspace_id: WS_A,
          max_role: 'operator' as const,
          allowed_cidrs: ['10.0.0.0/8'],
          grace_secs: body.grace_secs,
          grace_expires_at: '2026-12-02T04:00:00Z',
          expires_at: body.expires_at ?? '2027-03-01T00:00:00+00:00',
          created_at: '2026-12-02T03:00:00Z',
        };
        apiKeys = [
          makeApiKey({
            id: KEY_NEW,
            rotated_from_id: KEY_OWN,
            key_preview: 'k8s_••••fedcba',
          }),
          ...apiKeys,
        ];
        return jsonRes({ data: rotated, meta: { request_id: 'r-rk' } });
      }
      if (url.includes('/api/v1/auth/api-keys')) {
        return jsonRes({ data: apiKeys, meta: { request_id: 'r-ak' } });
      }
      if (url.includes('/api/v1/settings')) {
        return jsonRes({
          data: {
            workspace_id: WS_A,
            name: 'Prod SecOps',
            require_four_eyes: true,
            retention: { raw_metrics_days: 7, metrics_1m_days: 90, audit_events_days: 365 },
          },
          meta: { request_id: 'r-set' },
        });
      }
      if (url.includes('/api/v1/workspaces/members')) {
        return jsonRes({ data: [], meta: { request_id: 'r-mem', has_more: false } });
      }
      if (url.includes('/api/v1/audit')) {
        return jsonRes({ data: [], meta: { request_id: 'r-aud', has_more: false } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const shell = mount(AppShell, {
      global: { plugins: [router] },
      attachTo: document.body,
    });
    await flushPromises();

    const settingsView = shell.findComponent(SettingsView);
    const rotateBtns = settingsView.findAll('[data-testid="rotate-api-key-btn"]');
    // Only owned active key shows Rotate button (Bob's key does not)
    expect(rotateBtns).toHaveLength(1);

    await rotateBtns[0].trigger('click');
    await nextTick();
    const modal = document.body.querySelector('[data-testid="rotate-apikey-dialog"]');
    expect(modal).not.toBeNull();

    // Queue 4-Eyes approval with null expires_at -> matches api_keys.rs:485-489 exact JSON shape
    document.body
      .querySelector<HTMLButtonElement>('[data-testid="apikey-create-approval-btn"]')
      ?.click();
    await flushPromises();
    expect(approvalPayloads[0]).toMatchObject({
      action_kind: 'apikey.rotate',
      target_id: KEY_OWN,
      payload: {
        api_key_id: KEY_OWN,
        grace_secs: 3600,
        expires_at: null,
      },
    });

    setDomInput('[data-testid="apikey-approval-id-input"]', APPROVAL_UUID);
    await nextTick();
    document.body
      .querySelector<HTMLFormElement>('[data-testid="rotate-apikey-form"]')
      ?.dispatchEvent(new Event('submit', { cancelable: true }));
    await submitStepUpOtp('778899');

    expect(stepUpPayloads[0]).toEqual({
      totp_code: '778899',
      action: 'apikey.rotate',
      target_id: KEY_OWN,
    });
    expect(rotateCalls[0].headers.get('X-Approval-Request-Id')).toBe(APPROVAL_UUID);
    expect(rotateCalls[0].headers.get('X-Step-Up-Token')).toBe('sup-apikey-1');
    expect(modal?.textContent).toContain('k8s_new_rotated_secret_xyz');
    expect(modal?.textContent).toContain(`from:${KEY_OWN.slice(0, 8)}`);

    // Close wipes secret
    document.body
      .querySelector<HTMLButtonElement>('[data-testid="apikey-rotate-done-btn"]')
      ?.click();
    await nextTick();
    expect(document.body.textContent).not.toContain('k8s_new_rotated_secret_xyz');
    shell.unmount();

    // Direct RotateApiKeyModal mount verifies non-null expires_at formats as +00:00
    const direct = mount(RotateApiKeyModal, {
      props: { open: true, apiKey: makeApiKey(), requireFourEyes: true },
      attachTo: document.body,
    });
    await nextTick();
    setDomInput('[data-testid="apikey-expires-at-input"]', '2027-06-15T14:30');
    await nextTick();
    expect(document.body.textContent).toContain('+00:00');
    direct.unmount();
  });
});
