import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { nextTick } from 'vue';
import type { WorkspaceSettingsDto } from '@/api/settings';
import { createAppRouter } from '@/router';
import { useAuthStore } from '@/stores/authStore';
import AppShell from '@/components/layout/AppShell.vue';
import GeneralSecurityTab from '@/components/settings/GeneralSecurityTab.vue';

const TEST_WORKSPACE_ID = 'ffffffff-1111-2222-3333-444444444444';
const APPROVAL_UUID = '01935a7b-4f10-7000-8000-000000000042';

const jsonRes = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });

const adminUser = {
  id: 'u-admin',
  email: 'admin@local',
  display_name: 'Admin',
  role: 'admin' as const,
  workspace_id: TEST_WORKSPACE_ID,
  totp_enabled: true,
};

const TIER3_KEYS = [
  'step_up_ttl_secs',
  'ws_ticket_ttl_secs',
  'mfa_challenge_ttl_secs',
  'mfa_enroll_ttl_secs',
  'enroll_token_ttl_secs',
  'approval_ttl_secs',
  'invite_ttl_secs',
  'api_key_default_ttl_days',
  'playbook_default_cooldown_secs',
  'terminal_idle_timeout_secs',
  'terminal_max_duration_secs',
  'audit_retention_days',
] as const;

function makeFullSettings(overrides: Partial<WorkspaceSettingsDto> = {}): WorkspaceSettingsDto {
  return {
    workspace_id: TEST_WORKSPACE_ID,
    name: 'Prod Ops',
    x25519_public_key: null,
    webhook_url: null,
    webhook_secret_masked: null,
    telegram_bot_token_masked: null,
    telegram_chat_id: null,
    require_mfa: true,
    require_four_eyes: false,
    slo_target_pct: 99.95,
    slo_window_days: 30,
    step_up_ttl_secs: 45,
    ws_ticket_ttl_secs: 30,
    mfa_challenge_ttl_secs: 300,
    mfa_enroll_ttl_secs: 600,
    enroll_token_ttl_secs: 900,
    approval_ttl_secs: 900,
    invite_ttl_secs: 604800,
    api_key_default_ttl_days: 90,
    playbook_default_cooldown_secs: 300,
    terminal_idle_timeout_secs: 600,
    terminal_max_duration_secs: 1800,
    audit_retention_days: 365,
    retention: { raw_metrics_days: 7, metrics_1m_days: 90, audit_events_days: 365 },
    ...overrides,
  };
}

async function submitStepUpOtp(code: string): Promise<void> {
  await nextTick();
  const input = document.body.querySelector<HTMLInputElement>('#step-up-totp-code');
  expect(input).not.toBeNull();
  if (input) {
    input.value = code;
    input.dispatchEvent(new Event('input'));
  }
  await nextTick();
  document.body
    .querySelector('[role="dialog"] form')
    ?.dispatchEvent(new Event('submit', { cancelable: true }));
  await flushPromises();
}

describe('ADR-010 Tier-3 Workspace Settings (GeneralSecurityTab)', () => {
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

  it('populates all 12 Tier-3 inputs with unique paired id/name/label and saves operational edits directly without Step-Up', async () => {
    useAuthStore().setSession('jwt-adm', adminUser);
    const baseline = makeFullSettings();

    let putCalls = 0;
    let putBody: Record<string, unknown> | null = null;
    let stepUpCalls = 0;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.includes('/api/v1/auth/step-up')) {
        stepUpCalls += 1;
        return jsonRes({ data: { step_up_token: 'unexpected' }, meta: { request_id: 'r-su' } });
      }
      if (url.includes('/api/v1/settings') && init?.method === 'PUT') {
        putCalls += 1;
        putBody = JSON.parse(String(init.body ?? '{}')) as Record<string, unknown>;
        return jsonRes({
          data: { ...baseline, ...putBody },
          meta: { request_id: 'r-put' },
        });
      }
      return jsonRes({ data: {}, meta: { request_id: 'r-x' } });
    });

    const wrapper = mount(GeneralSecurityTab, {
      props: { isAdmin: true, settings: baseline },
      attachTo: document.body,
    });
    await nextTick();

    const seenIds = new Set<string>();
    const seenNames = new Set<string>();
    expect(wrapper.findAll('.setting-row-h').length).toBeGreaterThanOrEqual(12);
    expect(wrapper.text()).not.toContain('node_metrics_raw');
    expect(wrapper.text()).not.toContain('node_metrics_1m');
    expect(wrapper.text()).not.toContain('audit_events:');
    for (const key of TIER3_KEYS) {
      const input = wrapper.find<HTMLInputElement>(`[data-testid="setting-${key}"]`);
      expect(input.exists()).toBe(true);
      expect(input.classes()).toContain('tier3-num-input');
      expect(input.classes()).toContain('text-right');
      expect(input.element.value).toBe(String(baseline[key]));

      const id = input.attributes('id') ?? '';
      const name = input.attributes('name') ?? '';
      expect(id.length).toBeGreaterThan(0);
      expect(name.length).toBeGreaterThan(0);
      expect(seenIds.has(id)).toBe(false);
      expect(seenNames.has(name)).toBe(false);
      seenIds.add(id);
      seenNames.add(name);

      const pairedLabel = wrapper.find(`label[for="${id}"]`);
      expect(pairedLabel.exists()).toBe(true);
    }

    // Operational edits + tightening security values must NOT trigger Step-Up.
    await wrapper.find('[data-testid="setting-approval_ttl_secs"]').setValue('3600');
    await wrapper.find('[data-testid="setting-playbook_default_cooldown_secs"]').setValue('600');
    await wrapper.find('[data-testid="setting-step_up_ttl_secs"]').setValue('30');
    await wrapper.find('[data-testid="setting-audit_retention_days"]').setValue('730');

    await wrapper.find('form.setting-form').trigger('submit');
    await flushPromises();

    expect(stepUpCalls).toBe(0);
    expect(putCalls).toBe(1);
    expect(putBody).toMatchObject({
      approval_ttl_secs: 3600,
      playbook_default_cooldown_secs: 600,
      step_up_ttl_secs: 30,
      audit_retention_days: 730,
    });
    expect(wrapper.emitted('updated')).toHaveLength(1);
    wrapper.unmount();
  });

  it('triggers StepUpTotpModal on TTL increase or audit_retention_days decrease and forwards X-Step-Up-Token and optional X-Approval-Request-Id', async () => {
    useAuthStore().setSession('jwt-adm', adminUser);
    const router = createAppRouter(createMemoryHistory());
    await router.push('/settings?tab=general');
    await router.isReady();

    let currentSettings = makeFullSettings({ require_four_eyes: true });
    const stepUpPayloads: Record<string, unknown>[] = [];
    const seenHeaders: { stepUp: string | null; approvalId: string | null }[] = [];
    const savedBodies: Record<string, unknown>[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const headers = new Headers(init?.headers);
      if (url.includes('/api/v1/auth/step-up') && method === 'POST') {
        stepUpPayloads.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>);
        return jsonRes({
          data: { step_up_token: `sup-tok-${stepUpPayloads.length}` },
          meta: { request_id: 'r-su' },
        });
      }
      if (url.includes('/api/v1/settings')) {
        if (method === 'PUT') {
          seenHeaders.push({
            stepUp: headers.get('X-Step-Up-Token'),
            approvalId: headers.get('X-Approval-Request-Id'),
          });
          const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
          savedBodies.push(body);
          currentSettings = { ...currentSettings, ...body };
        }
        return jsonRes({ data: currentSettings, meta: { request_id: 'r-set' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wrapper = mount(AppShell, {
      global: { plugins: [router] },
      attachTo: document.body,
    });
    await flushPromises();

    // 1. Increasing step_up_ttl_secs (45 -> 120) + providing optional X-Approval-Request-Id
    await wrapper.find('[data-testid="setting-step_up_ttl_secs"]').setValue('120');
    await wrapper.find('[data-testid="approval-request-id-input"]').setValue(` ${APPROVAL_UUID} `);
    await wrapper.find('form.setting-form').trigger('submit');
    await submitStepUpOtp('123456');

    expect(stepUpPayloads[0]).toEqual({
      totp_code: '123456',
      action: 'settings.security_downgrade',
      target_id: TEST_WORKSPACE_ID,
    });
    expect(seenHeaders[0]).toEqual({
      stepUp: 'sup-tok-1',
      approvalId: APPROVAL_UUID,
    });
    expect(savedBodies[0]).toMatchObject({ step_up_ttl_secs: 120 });

    // Single-use approval ID cleared after successful consume.
    expect(
      wrapper.find<HTMLInputElement>('[data-testid="approval-request-id-input"]').element.value,
    ).toBe('');

    // 2. Decreasing audit_retention_days (365 -> 90) also triggers Step-Up
    await wrapper.find('[data-testid="setting-audit_retention_days"]').setValue('90');
    await wrapper.find('form.setting-form').trigger('submit');
    await submitStepUpOtp('654321');

    expect(stepUpPayloads[1]).toEqual({
      totp_code: '654321',
      action: 'settings.security_downgrade',
      target_id: TEST_WORKSPACE_ID,
    });
    expect(seenHeaders[1]).toEqual({
      stepUp: 'sup-tok-2',
      approvalId: null,
    });
    expect(savedBodies[1]).toMatchObject({ audit_retention_days: 90 });

    wrapper.unmount();
  });

  it('rejects invalid numeric bounds and terminal_max_duration_secs < terminal_idle_timeout_secs before any network call, and preserves dirty edits on 409 Conflict', async () => {
    useAuthStore().setSession('jwt-adm', adminUser);
    const baseline = makeFullSettings({
      require_four_eyes: true,
      terminal_idle_timeout_secs: 600,
      terminal_max_duration_secs: 1800,
    });

    let putCalls = 0;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.includes('/api/v1/settings') && init?.method === 'PUT') {
        putCalls += 1;
        return jsonRes(
          {
            error: {
              code: 'CONFLICT',
              message: 'workspace settings were concurrently modified; reload and retry',
              request_id: 'r-409',
            },
          },
          409,
        );
      }
      return jsonRes({ data: {}, meta: { request_id: 'r-x' } });
    });

    const wrapper = mount(GeneralSecurityTab, {
      props: { isAdmin: true, settings: baseline },
      attachTo: document.body,
    });
    await nextTick();

    // Cross-field violation: terminal_max_duration_secs (300) < terminal_idle_timeout_secs (600)
    const maxDurInput = wrapper.find<HTMLInputElement>('[data-testid="setting-terminal_max_duration_secs"]');
    await maxDurInput.setValue('300');
    await nextTick();
    expect(maxDurInput.attributes('aria-invalid')).toBe('true');
    expect((wrapper.find('button[type="submit"]').element as HTMLButtonElement).disabled).toBe(true);
    await wrapper.find('form.setting-form').trigger('submit');
    await flushPromises();
    expect(putCalls).toBe(0);
    expect(wrapper.text()).toContain('idle timeout');

    // Out-of-range violation: ws_ticket_ttl_secs = 5 (< 10)
    const wsTicketInput = wrapper.find<HTMLInputElement>('[data-testid="setting-ws_ticket_ttl_secs"]');
    await maxDurInput.setValue('1800');
    await wsTicketInput.setValue('5');
    await nextTick();
    expect(wsTicketInput.attributes('aria-invalid')).toBe('true');
    await wrapper.find('form.setting-form').trigger('submit');
    await flushPromises();
    expect(putCalls).toBe(0);

    // Invalid non-empty approval UUID
    await wsTicketInput.setValue('30');
    const approvalInput = wrapper.find<HTMLInputElement>('[data-testid="approval-request-id-input"]');
    await approvalInput.setValue('not-a-uuid');
    await nextTick();
    expect(approvalInput.attributes('aria-invalid')).toBe('true');
    await wrapper.find('form.setting-form').trigger('submit');
    await flushPromises();
    expect(putCalls).toBe(0);

    // Valid operational edit hitting 409 Conflict preserves dirty form edits
    await approvalInput.setValue('');
    await wrapper.find('[data-testid="setting-approval_ttl_secs"]').setValue('2400');
    await wrapper.find('form.setting-form').trigger('submit');
    await flushPromises();
    expect(putCalls).toBe(1);
    expect(wrapper.find('[role="alert"]').text()).toContain('concurrently modified');
    expect(
      wrapper.find<HTMLInputElement>('[data-testid="setting-approval_ttl_secs"]').element.value,
    ).toBe('2400');

    wrapper.unmount();
  });

  it('prevents duplicate concurrent PUT submissions and aborts pending PUT request on unmount', async () => {
    useAuthStore().setSession('jwt-adm', adminUser);
    const baseline = makeFullSettings();

    let putCalls = 0;
    let capturedSignal: AbortSignal | undefined;
    const pendingResolvers: ((resp: Response) => void)[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = String(input);
      if (url.includes('/api/v1/settings') && init?.method === 'PUT') {
        putCalls += 1;
        capturedSignal = init.signal ?? undefined;
        return new Promise<Response>((resolve) => {
          pendingResolvers.push(resolve);
        });
      }
      return Promise.resolve(jsonRes({ data: {}, meta: { request_id: 'r-x' } }));
    });

    const wrapper = mount(GeneralSecurityTab, {
      props: { isAdmin: true, settings: baseline },
      attachTo: document.body,
    });
    await nextTick();

    await wrapper.find('[data-testid="setting-approval_ttl_secs"]').setValue('1200');
    await wrapper.find('form.setting-form').trigger('submit');
    await nextTick();

    // Second submit while first is in flight must be ignored
    expect((wrapper.find('button[type="submit"]').element as HTMLButtonElement).disabled).toBe(true);
    await wrapper.find('form.setting-form').trigger('submit');
    expect(putCalls).toBe(1);
    expect(capturedSignal?.aborted).toBe(false);

    // Unmount aborts in-flight fetch cleanly
    wrapper.unmount();
    expect(capturedSignal?.aborted).toBe(true);
    for (const resolve of pendingResolvers) {
      resolve(jsonRes({ data: baseline, meta: { request_id: 'r-late' } }));
    }
    await flushPromises();
  });

  it('detects every security-relaxing TTL field, handles StepUpTotpModal cancel without losing dirty edits, and hides admin controls for non-admins', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-op', { ...adminUser, role: 'operator' });
    const opWrapper = mount(GeneralSecurityTab, {
      props: { isAdmin: false, settings: null },
      attachTo: document.body,
    });
    await nextTick();
    expect(opWrapper.find('[data-testid="setting-step_up_ttl_secs"]').exists()).toBe(false);
    opWrapper.unmount();

    auth.setSession('jwt-adm', adminUser);
    const router = createAppRouter(createMemoryHistory());
    await router.push('/settings?tab=general');
    await router.isReady();

    let currentSettings = makeFullSettings({
      ws_ticket_ttl_secs: 60,
      terminal_max_duration_secs: 1800,
    });
    const stepUpActions: string[] = [];
    let putCount = 0;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.includes('/api/v1/auth/step-up') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}')) as { action?: string };
        stepUpActions.push(body.action ?? '');
        return jsonRes({ data: { step_up_token: `sup-${stepUpActions.length}` }, meta: { request_id: 'r-su' } });
      }
      if (url.includes('/api/v1/settings')) {
        if (method === 'PUT') {
          putCount += 1;
          const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
          currentSettings = { ...currentSettings, ...body };
        }
        return jsonRes({ data: currentSettings, meta: { request_id: 'r-set' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wrapper = mount(AppShell, {
      global: { plugins: [router] },
      attachTo: document.body,
    });
    await flushPromises();

    // 1. Tightening ws_ticket_ttl_secs (60 -> 30) and terminal_max_duration_secs (1800 -> 1200) saves without Step-Up
    await wrapper.find('[data-testid="setting-ws_ticket_ttl_secs"]').setValue('30');
    await wrapper.find('[data-testid="setting-terminal_max_duration_secs"]').setValue('1200');
    await wrapper.find('form.setting-form').trigger('submit');
    await flushPromises();
    expect(stepUpActions).toHaveLength(0);
    expect(putCount).toBe(1);

    // 2. Cancelling StepUpTotpModal on relax (invite_ttl_secs 604800 -> 700000) preserves dirty edit and skips PUT
    await wrapper.find('[data-testid="setting-invite_ttl_secs"]').setValue('700000');
    await wrapper.find('form.setting-form').trigger('submit');
    await nextTick();
    const cancelBtn = document.body.querySelector<HTMLButtonElement>('[role="dialog"] button[aria-label="Cancel step-up verification"]');
    expect(cancelBtn).not.toBeNull();
    cancelBtn?.click();
    await flushPromises();
    expect(putCount).toBe(1);
    expect(
      wrapper.find<HTMLInputElement>('[data-testid="setting-invite_ttl_secs"]').element.value,
    ).toBe('700000');
    expect((wrapper.find('button[type="submit"]').element as HTMLButtonElement).disabled).toBe(false);

    // 3. Re-submit and confirm StepUp for remaining TTL relaxation
    await wrapper.find('form.setting-form').trigger('submit');
    await submitStepUpOtp('987654');
    expect(stepUpActions).toEqual(['settings.security_downgrade']);
    expect(putCount).toBe(2);

    // 4. Verify each remaining increase-downgrade field triggers Step-Up when raised individually
    const remainingRelaxFields: [
      keyof WorkspaceSettingsDto,
      number,
    ][] = [
      ['mfa_challenge_ttl_secs', 600],
      ['mfa_enroll_ttl_secs', 1200],
      ['enroll_token_ttl_secs', 1800],
      ['api_key_default_ttl_days', 180],
      ['terminal_idle_timeout_secs', 900],
      ['terminal_max_duration_secs', 2400],
    ];
    for (const [field, nextVal] of remainingRelaxFields) {
      await wrapper.find(`[data-testid="setting-${field}"]`).setValue(String(nextVal));
      await wrapper.find('form.setting-form').trigger('submit');
      await submitStepUpOtp('112233');
    }
    expect(stepUpActions).toHaveLength(1 + remainingRelaxFields.length);
    expect(putCount).toBe(2 + remainingRelaxFields.length);

    wrapper.unmount();
  });

  it('triggers StepUpTotpModal when toggling require_mfa or require_four_eyes off (with X-Approval-Request-Id), marks invalid X25519 key aria-invalid, and cancels fallback 403 step-up on unmount', async () => {
    useAuthStore().setSession('jwt-adm', adminUser);
    const router = createAppRouter(createMemoryHistory());
    await router.push('/settings?tab=general');
    await router.isReady();

    let currentSettings = makeFullSettings({
      require_mfa: true,
      require_four_eyes: true,
    });
    const stepUpBodies: Record<string, unknown>[] = [];
    const putHeaders: { stepUp: string | null; approvalId: string | null }[] = [];
    const putBodies: Record<string, unknown>[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const headers = new Headers(init?.headers);
      if (url.includes('/api/v1/auth/step-up') && method === 'POST') {
        stepUpBodies.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>);
        return jsonRes({
          data: { step_up_token: `sup-bool-${stepUpBodies.length}` },
          meta: { request_id: 'r-su' },
        });
      }
      if (url.includes('/api/v1/settings')) {
        if (method === 'PUT') {
          const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
          if (body.name === 'Force Fallback 403') {
            return jsonRes(
              {
                error: {
                  code: 'STEP_UP_REQUIRED',
                  message: 'Step-Up verification required by policy',
                  request_id: 'r-403-su',
                  details: { action: 'settings.security_downgrade', resource_id: TEST_WORKSPACE_ID },
                },
              },
              403,
            );
          }
          putHeaders.push({
            stepUp: headers.get('X-Step-Up-Token'),
            approvalId: headers.get('X-Approval-Request-Id'),
          });
          putBodies.push(body);
          currentSettings = { ...currentSettings, ...body };
        }
        return jsonRes({ data: currentSettings, meta: { request_id: 'r-set' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wrapper = mount(AppShell, {
      global: { plugins: [router] },
      attachTo: document.body,
    });
    await flushPromises();

    // Invalid X25519 key input sets aria-invalid="true" and links aria-describedby
    const pubKeyInput = wrapper.find<HTMLInputElement>('input[autocomplete="off"]');
    expect(pubKeyInput.attributes('aria-invalid')).toBe('false');
    await pubKeyInput.setValue('not-a-valid-32-byte-key');
    await nextTick();
    expect(pubKeyInput.attributes('aria-invalid')).toBe('true');
    const pubKeyErrId = pubKeyInput.attributes('aria-describedby');
    expect(pubKeyErrId).toBeTruthy();
    expect(wrapper.find(`#${pubKeyErrId}`).text()).toContain('32');
    await pubKeyInput.setValue('');

    // 1. Toggle require_mfa: true -> false (with optional X-Approval-Request-Id while require_four_eyes is still true)
    await wrapper.find('[data-testid="require-mfa-checkbox"]').setValue(false);
    await wrapper.find('[data-testid="approval-request-id-input"]').setValue(APPROVAL_UUID);
    await wrapper.find('form.setting-form').trigger('submit');
    await submitStepUpOtp('135790');

    expect(stepUpBodies[0]).toEqual({
      totp_code: '135790',
      action: 'settings.security_downgrade',
      target_id: TEST_WORKSPACE_ID,
    });
    expect(putHeaders[0]).toEqual({ stepUp: 'sup-bool-1', approvalId: APPROVAL_UUID });
    expect(putBodies[0]).toMatchObject({ require_mfa: false });

    // 2. Switch Governance Mode team_four_eyes -> solo_devops (drives require_four_eyes: false with X-Approval-Request-Id)
    await wrapper.find('[data-testid="governance-mode-solo_devops"]').setValue(true);
    await wrapper.find('[data-testid="approval-request-id-input"]').setValue(APPROVAL_UUID);
    await wrapper.find('form.setting-form').trigger('submit');
    await submitStepUpOtp('246801');

    expect(stepUpBodies[1]).toEqual({
      totp_code: '246801',
      action: 'settings.security_downgrade',
      target_id: TEST_WORKSPACE_ID,
    });
    expect(putHeaders[1]).toEqual({ stepUp: 'sup-bool-2', approvalId: APPROVAL_UUID });
    expect(putBodies[1]).toMatchObject({ require_four_eyes: false });

    // 3. Unmounting mid-403 STEP_UP_REQUIRED fallback retry cleanly cancels StepUpTotpModal
    await wrapper.find('input[maxlength="120"]').setValue('Force Fallback 403');
    await wrapper.find('form.setting-form').trigger('submit');
    await flushPromises();
    await nextTick();
    expect(document.body.querySelector('#step-up-totp-code')).not.toBeNull();

    wrapper.unmount();
    await flushPromises();
    await nextTick();
    expect(document.body.querySelector('#step-up-totp-code')).toBeNull();
  });
});
