import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { nextTick } from 'vue';
import { useAuthStore } from '@/stores/authStore';
import { createAppRouter } from '@/router';
import AppShell from '@/components/layout/AppShell.vue';
import StepUpTotpModal from '@/components/common/StepUpTotpModal.vue';

const TEST_WORKSPACE_ID = 'aaaaaaaa-2222-3333-4444-555555555555';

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

async function submitStepUpOtp(code: string): Promise<void> {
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
}

describe('Wave 1.3B Step-Up Binding Governance Callers', () => {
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

  it('BackupsView binds backup_policy.delete step-up to policyId and passes X-Step-Up-Token on DELETE', async () => {
    useAuthStore().setSession('jwt-adm', adminUser);
    const router = createAppRouter(createMemoryHistory());
    await router.push('/backups?tab=policies');
    await router.isReady();

    const stepUpBodies: Record<string, unknown>[] = [];
    let deleteStepUpHeader: string | null = null;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const headers = new Headers(init?.headers);
      if (url.includes('/api/v1/auth/step-up') && method === 'POST') {
        stepUpBodies.push(JSON.parse(String(init?.body ?? '{}')));
        return jsonRes({ data: { step_up_token: 'sup-pol-del' }, meta: { request_id: 'r-su' } });
      }
      if (url.includes('/api/v1/backups/policies/pol-1') && method === 'DELETE') {
        deleteStepUpHeader = headers.get('X-Step-Up-Token');
        return jsonRes({ data: { deleted: true, id: 'pol-1' }, meta: { request_id: 'r-del' } });
      }
      if (url.includes('/api/v1/backups/policies')) {
        return jsonRes({
          data: [{ id: 'pol-1', workspace_id: TEST_WORKSPACE_ID, node_id: 'n-1', name: 'pg-nightly', driver: 'postgres', target_path_or_db: 'app_prod', secret_ref: 'env:PG_DSN', x25519_public_key: '11'.repeat(32), dest_kind: 's3_worm', dest_uri: 's3://bk', cron_expr: '0 2 * * *', retention_count: 7, enabled: true, next_run_at: '2026-11-27T02:00:00Z', locked_until: null, created_at: '2026-11-25T00:00:00Z' }],
          meta: { request_id: 'r-pol', has_more: false },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wrapper = mount(AppShell, { global: { plugins: [router] }, attachTo: document.body });
    await flushPromises();

    const delBtn = wrapper.findAll('table.operational-table button').find((b) => b.text().trim() === 'Delete');
    expect(delBtn).toBeDefined();
    await delBtn!.trigger('click');
    await submitStepUpOtp('246810');

    expect(stepUpBodies).toEqual([{ totp_code: '246810', action: 'backup_policy.delete', target_id: 'pol-1' }]);
    expect(deleteStepUpHeader).toBe('sup-pol-del');
    wrapper.unmount();
  });

  it('SettingsView binds member.promote_admin, member.add_admin, member.invite_admin, and settings.security_downgrade', async () => {
    useAuthStore().setSession('jwt-adm', adminUser);
    const router = createAppRouter(createMemoryHistory());
    await router.push('/settings?tab=access');
    await router.isReady();

    const stepUpBodies: Record<string, unknown>[] = [];
    const seenHeaders: { promote?: string | null; add?: string | null; invite?: string | null; settings?: string | null } = {};
    let currentSettings = {
      workspace_id: TEST_WORKSPACE_ID,
      name: 'Ops',
      x25519_public_key: null,
      webhook_url: null,
      webhook_secret_masked: null,
      telegram_bot_token_masked: null,
      telegram_chat_id: null,
      require_mfa: true,
      require_four_eyes: true,
      slo_target_pct: 99.9,
      slo_window_days: 30,
      retention: { raw_metrics_days: 7, metrics_1m_days: 90, audit_events_days: 365 },
    };

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const headers = new Headers(init?.headers);
      if (url.includes('/api/v1/auth/step-up') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        stepUpBodies.push(body);
        return jsonRes({ data: { step_up_token: `sup-${body.action}` }, meta: { request_id: 'r-su' } });
      }
      if (url.includes('/api/v1/workspaces/members/u-op') && method === 'PATCH') {
        seenHeaders.promote = headers.get('X-Step-Up-Token');
        return jsonRes({ data: { workspace_id: TEST_WORKSPACE_ID, user_id: 'u-op', email: 'op@local', display_name: 'Op', role: 'admin', totp_enabled: false, is_active: true, created_at: '2026-11-23T00:00:00Z' }, meta: { request_id: 'r-p' } });
      }
      if (url.includes('/api/v1/workspaces/members') && method === 'POST') {
        seenHeaders.add = headers.get('X-Step-Up-Token');
        return jsonRes({ data: { workspace_id: TEST_WORKSPACE_ID, user_id: 'u-new', email: 'newadmin@local', display_name: 'New', role: 'admin', totp_enabled: false, is_active: true, created_at: '2026-11-23T00:00:00Z' }, meta: { request_id: 'r-a' } });
      }
      if (url.includes('/api/v1/members/invite') && method === 'POST') {
        seenHeaders.invite = headers.get('X-Step-Up-Token');
        return jsonRes({ data: { invited: true, invitation_id: 'inv-1', workspace_id: TEST_WORKSPACE_ID, role: 'admin', expires_at: '2026-12-03T00:00:00Z', token: 'k8si_tok_1' }, meta: { request_id: 'r-i' } });
      }
      if (url.includes('/api/v1/workspaces/members')) {
        return jsonRes({ data: [{ workspace_id: TEST_WORKSPACE_ID, user_id: 'u-op', email: 'op@local', display_name: 'Op', role: 'operator', totp_enabled: false, is_active: true, created_at: '2026-11-23T00:00:00Z' }], meta: { request_id: 'r-m', has_more: false } });
      }
      if (url.includes('/api/v1/settings')) {
        if (method === 'PUT') {
          seenHeaders.settings = headers.get('X-Step-Up-Token');
          const body = JSON.parse(String(init?.body ?? '{}'));
          currentSettings = { ...currentSettings, ...body };
        }
        return jsonRes({ data: currentSettings, meta: { request_id: 'r-s' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wrapper = mount(AppShell, { global: { plugins: [router] }, attachTo: document.body });
    await flushPromises();

    const selectRoleOption = async (selector: string, optionLabel: string) => {
      const trigger = wrapper.find(selector);
      expect(trigger.exists()).toBe(true);
      await trigger.trigger('keydown', { key: 'Enter' });
      await nextTick();
      const option = Array.from(document.body.querySelectorAll<HTMLElement>('[role="option"]')).find(
        (el) => el.textContent?.trim() === optionLabel,
      );
      expect(option).toBeDefined();
      option?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
      await flushPromises();
    };

    // 1. Promote operator -> admin
    await selectRoleOption('[data-testid="member-role-select-u-op"]', 'Admin');
    await submitStepUpOtp('111111');
    expect(seenHeaders.promote).toBe('sup-member.promote_admin');

    // 2. Add admin (normalizes email to lowercase trimmed)
    await wrapper.find('[data-testid="add-member-toggle-btn"]').trigger('click');
    await wrapper.find('[data-testid="member-email-input"]').setValue('  NewAdmin@Local ');
    await selectRoleOption('[data-testid="member-role-select"]', 'Admin');
    await wrapper.find('[data-testid="member-submit-form"]').trigger('submit');
    await submitStepUpOtp('222222');
    expect(seenHeaders.add).toBe('sup-member.add_admin');

    // 3. Invite admin (normalizes email to lowercase trimmed)
    await wrapper.find('[data-testid="invite-member-toggle-btn"]').trigger('click');
    await wrapper.find('[data-testid="member-email-input"]').setValue('  InvAdmin@Local ');
    await selectRoleOption('[data-testid="member-role-select"]', 'Admin');
    await wrapper.find('[data-testid="member-submit-form"]').trigger('submit');
    await submitStepUpOtp('333333');
    expect(seenHeaders.invite).toBe('sup-member.invite_admin');

    // 4. Settings security downgrade (switch governance_mode team_four_eyes -> solo_devops)
    await wrapper.findAll('[role="tab"]')[0].trigger('click');
    await flushPromises();
    await wrapper.find('[data-testid="governance-mode-solo_devops"]').setValue(true);
    await wrapper.find('form.setting-form').trigger('submit');
    await submitStepUpOtp('444444');
    expect(seenHeaders.settings).toBe('sup-settings.security_downgrade');

    expect(stepUpBodies).toEqual([
      { totp_code: '111111', action: 'member.promote_admin', target_id: 'u-op' },
      { totp_code: '222222', action: 'member.add_admin', target_id: 'newadmin@local' },
      { totp_code: '333333', action: 'member.invite_admin', target_id: 'invadmin@local' },
      { totp_code: '444444', action: 'settings.security_downgrade', target_id: TEST_WORKSPACE_ID },
    ]);
    wrapper.unmount();
  });

  it('StepUpTotpModal renders .stepup-backdrop above later-mounted .modal-backdrop overlays', async () => {
    const stepUpWrap = mount(StepUpTotpModal, {
      props: { open: true, actionSummary: 'Deploy Bind-Mount Stack' },
      attachTo: document.body,
    });
    const callerBackdrop = document.createElement('div');
    callerBackdrop.className = 'modal-backdrop';
    document.body.appendChild(callerBackdrop);
    await nextTick();

    const backdrops = Array.from(document.body.querySelectorAll('.modal-backdrop'));
    expect(backdrops).toHaveLength(2);
    expect(backdrops[0].classList.contains('stepup-backdrop')).toBe(true);
    expect(backdrops[0].textContent).toContain('Step-Up TOTP Verification');
    expect(backdrops[1].classList.contains('stepup-backdrop')).toBe(false);

    stepUpWrap.unmount();
    callerBackdrop.remove();
  });
});
