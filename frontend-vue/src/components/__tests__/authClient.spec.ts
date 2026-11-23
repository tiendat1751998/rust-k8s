import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { nextTick } from 'vue';
import { apiClient, ApiError, DEFAULT_WORKSPACE_ID } from '@/api/client';
import { useAuthStore } from '@/stores/authStore';
import { CANONICAL_ROUTES, createAppRouter } from '@/router';
import AppShell from '@/components/layout/AppShell.vue';
import LoginView from '@/views/LoginView.vue';

function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  });
}

function makeUser(role: 'admin' | 'operator' | 'viewer' = 'operator') {
  return {
    id: `u-${role}`,
    email: `${role}@local`,
    display_name: role,
    role,
    workspace_id: DEFAULT_WORKSPACE_ID,
    totp_enabled: role === 'admin',
  };
}

describe('T013 Auth, API Client & Router Guards', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    localStorage.clear();
    document.documentElement.removeAttribute('data-theme');
    document.body.innerHTML = '';
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.useRealTimers();
    document.body.innerHTML = '';
  });

  it('coalesces concurrent 401 responses into a single-flight POST /api/v1/auth/refresh and injects X-Workspace-Id', async () => {
    const auth = useAuthStore();
    auth.setSession('expired-jwt', makeUser('operator'));

    let refreshCount = 0;
    const seenWorkspaces: string[] = [];
    const seenAuthHeaders: string[] = [];

    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const headers = new Headers(init?.headers);
      const wsHeader = headers.get('X-Workspace-Id');
      if (wsHeader) seenWorkspaces.push(wsHeader);

      if (url.endsWith('/api/v1/auth/refresh')) {
        refreshCount += 1;
        await new Promise((r) => setTimeout(r, 20));
        return jsonResponse({
          data: { access_token: 'fresh-jwt-123' },
          meta: { request_id: 'req-refresh' },
        });
      }

      const authHeader = headers.get('Authorization') ?? '';
      seenAuthHeaders.push(authHeader);
      if (authHeader === 'Bearer expired-jwt') {
        return jsonResponse(
          { error: { code: 'TOKEN_EXPIRED', message: 'Expired', request_id: 'req-401' } },
          401,
        );
      }

      return jsonResponse({
        data: { endpoint: url },
        meta: { request_id: 'req-ok' },
      });
    });

    const [resA, resB] = await Promise.all([
      apiClient.request<{ endpoint: string }>('/api/v1/hosts'),
      apiClient.request<{ endpoint: string }>('/api/v1/workloads'),
    ]);

    expect(refreshCount).toBe(1);
    expect(resA.data.endpoint).toBe('/api/v1/hosts');
    expect(resB.data.endpoint).toBe('/api/v1/workloads');
    expect(auth.accessToken).toBe('fresh-jwt-123');
    expect(seenWorkspaces.every((w) => w === DEFAULT_WORKSPACE_ID)).toBe(true);
    expect(seenAuthHeaders).toContain('Bearer fresh-jwt-123');

    const customWs = '11111111-1111-1111-1111-111111111111';
    auth.setWorkspaceId(customWs);
    await apiClient.request('/api/v1/alerts/rules');
    const lastCallHeaders = new Headers(fetchMock.mock.calls.at(-1)?.[1]?.headers);
    expect(lastCallHeaders.get('X-Workspace-Id')).toBe(customWs);
  });

  it('clears session and navigates to /login?redirect=... when refresh fails', async () => {
    const router = createAppRouter(createMemoryHistory('/hosts'));
    await router.push('/hosts');
    await router.isReady();

    const auth = useAuthStore();
    auth.setSession('stale-jwt', makeUser('operator'));
    await router.push('/hosts?tab=clusters');

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.endsWith('/api/v1/auth/refresh')) {
        return jsonResponse(
          { error: { code: 'UNAUTHORIZED', message: 'Revoked', request_id: 'req-ref-fail' } },
          401,
        );
      }
      return jsonResponse(
        { error: { code: 'TOKEN_EXPIRED', message: 'Expired', request_id: 'req-401' } },
        401,
      );
    });

    await expect(apiClient.request('/api/v1/hosts')).rejects.toBeInstanceOf(ApiError);
    await flushPromises();
    expect(auth.accessToken).toBeNull();
    expect(router.currentRoute.value.path).toBe('/login');
    expect(router.currentRoute.value.query.redirect).toBe('/hosts?tab=clusters');
  });

  it('opens StepUpTotpModal on 403 STEP_UP_REQUIRED, posts OTP, and replays request once with X-Step-Up-Token', async () => {
    const router = createAppRouter(createMemoryHistory());
    const auth = useAuthStore();
    auth.setSession('valid-jwt', makeUser('admin'));
    await router.push('/');
    await router.isReady();

    const wrapper = mount(AppShell, {
      global: { plugins: [router] },
      attachTo: document.body,
    });

    let drainCalls = 0;
    const drainStepUpTokens: (string | null)[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const headers = new Headers(init?.headers);

      if (url.endsWith('/api/v1/hosts/node-1/drain')) {
        drainCalls += 1;
        const stepToken = headers.get('X-Step-Up-Token');
        drainStepUpTokens.push(stepToken);
        if (!stepToken) {
          return jsonResponse(
            {
              error: {
                code: 'STEP_UP_REQUIRED',
                message: 'Fresh 30s TOTP verification required',
                request_id: 'req-step',
                details: { action: 'drain_node', resource_id: 'node-1' },
              },
            },
            403,
          );
        }
        return jsonResponse({ data: { drained: true }, meta: { request_id: 'req-ok' } });
      }

      if (url.endsWith('/api/v1/auth/step-up')) {
        const parsed = JSON.parse(String(init?.body ?? '{}'));
        expect(parsed.totp_code).toBe('654321');
        return jsonResponse({
          data: { step_up_token: 'stepup-once-xyz' },
          meta: { request_id: 'req-su' },
        });
      }

      if (url.endsWith('/api/v1/auth/ws-ticket')) {
        expect(headers.get('X-Step-Up-Token')).toBe('stepup-pty-1');
        return jsonResponse({
          data: { ticket: 'ws-ticket-abc' },
          meta: { request_id: 'req-ws' },
        });
      }

      return jsonResponse({ data: {}, meta: { request_id: 'req-any' } });
    });

    const pendingRequest = apiClient.request<{ drained: boolean }>('/api/v1/hosts/node-1/drain', {
      method: 'POST',
    });

    await flushPromises();
    await nextTick();

    const dialog = document.body.querySelector('[role="dialog"]');
    expect(dialog).not.toBeNull();
    const otpInput = document.body.querySelector<HTMLInputElement>('#step-up-totp-code');
    expect(otpInput?.getAttribute('inputmode')).toBe('numeric');
    expect(otpInput?.getAttribute('autocomplete')).toBe('one-time-code');

    if (otpInput) {
      otpInput.value = '654321';
      otpInput.dispatchEvent(new Event('input'));
    }
    await nextTick();
    dialog?.querySelector('form')?.dispatchEvent(new Event('submit', { cancelable: true }));

    const result = await pendingRequest;
    expect(result.data.drained).toBe(true);
    expect(drainCalls).toBe(2);
    expect(drainStepUpTokens).toEqual([null, 'stepup-once-xyz']);

    await nextTick();
    expect(document.body.querySelector('#step-up-totp-code')).toBeNull();

    const ticket = await apiClient.getWsTicket('pty', 'stepup-pty-1');
    expect(ticket).toBe('ws-ticket-abc');
    wrapper.unmount();
  });

  it('handles /login Step 1 -> Step 2 TOTP/Recovery MFA and 429 Retry-After countdown', async () => {
    vi.useFakeTimers();
    const router = createAppRouter(createMemoryHistory());
    await router.push('/login?redirect=%2Fhosts');
    await router.isReady();

    let loginAttempts = 0;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.endsWith('/healthz')) {
        return jsonResponse({ status: 'ok', service: 'control-plane', version: '0.1.0' });
      }
      if (url.endsWith('/api/v1/auth/login')) {
        loginAttempts += 1;
        if (loginAttempts === 1) {
          return jsonResponse(
            { error: { code: 'RATE_LIMITED', message: 'Slow down', request_id: 'req-429' } },
            429,
            { 'Retry-After': '3' },
          );
        }
        return jsonResponse(
          {
            error: {
              code: 'MFA_REQUIRED',
              message: 'TOTP verification required',
              request_id: 'req-mfa',
              details: { mfa_challenge_token: 'chal-tok-99' },
            },
          },
          401,
        );
      }
      if (url.endsWith('/api/v1/auth/login/mfa')) {
        const body = JSON.parse(String(init?.body ?? '{}'));
        expect(body.mfa_challenge_token).toBe('chal-tok-99');
        expect(body.code).toBe('123456');
        return jsonResponse({
          data: { access_token: 'jwt-logged-in' },
          meta: { request_id: 'req-mfa-ok' },
        });
      }
      if (url.endsWith('/api/v1/auth/me')) {
        return jsonResponse({ data: makeUser('admin'), meta: { request_id: 'req-me' } });
      }
      return jsonResponse({ data: {}, meta: { request_id: 'req-x' } });
    });

    const wrapper = mount(LoginView, { global: { plugins: [router] } });
    await flushPromises();

    await wrapper.find('#username').setValue('admin@local');
    await wrapper.find('#password').setValue('correct-horse-battery');
    await wrapper.find('form').trigger('submit');
    await flushPromises();

    const submitBtn = wrapper.find('button[type="submit"]');
    expect(wrapper.find('[role="alert"]').text()).toContain('3s');
    expect((submitBtn.element as HTMLButtonElement).disabled).toBe(true);

    vi.advanceTimersByTime(3000);
    await nextTick();
    expect((submitBtn.element as HTMLButtonElement).disabled).toBe(false);

    await wrapper.find('form').trigger('submit');
    await flushPromises();

    const mfaInput = wrapper.find('#mfa-code');
    expect(mfaInput.exists()).toBe(true);
    expect(mfaInput.attributes('inputmode')).toBe('numeric');
    expect(mfaInput.attributes('autocomplete')).toBe('one-time-code');

    await wrapper.find('[data-testid="toggle-recovery-mode"]').trigger('click');
    expect(wrapper.find('#recovery-code').exists()).toBe(true);
    await wrapper.find('[data-testid="toggle-recovery-mode"]').trigger('click');

    await wrapper.find('#mfa-code').setValue('123456');
    await wrapper.find('form').trigger('submit');
    await flushPromises();

    expect(useAuthStore().accessToken).toBe('jwt-logged-in');
    expect(router.currentRoute.value.fullPath).toBe('/hosts');
    wrapper.unmount();
  });

  it('enforces all 9 canonical routes, unauthenticated redirects, and admin /settings guard', async () => {
    expect(CANONICAL_ROUTES).toEqual([
      '/login',
      '/',
      '/hosts',
      '/workloads',
      '/logs',
      '/alerts',
      '/backups',
      '/automation',
      '/settings',
    ]);

    const auth = useAuthStore();
    auth.bootstrapped = true;

    const router = createAppRouter(createMemoryHistory());
    await router.push('/hosts?tab=clusters');
    expect(router.currentRoute.value.path).toBe('/login');
    expect(router.currentRoute.value.query.redirect).toBe('/hosts?tab=clusters');

    auth.setSession('op-jwt', makeUser('operator'));
    await router.push('/settings?tab=access');
    expect(router.currentRoute.value.path).toBe('/');
    await router.push('/settings');
    expect(router.currentRoute.value.path).toBe('/');
    await router.push('/login');
    expect(router.currentRoute.value.path).toBe('/');

    auth.setSession('admin-jwt', makeUser('admin'));
    await router.push('/settings?tab=audit');
    expect(router.currentRoute.value.fullPath).toBe('/settings?tab=audit');
  });

  it('does not refresh or replay on 401 UNAUTHORIZED from /step-up and rolls back session if fetchMe rejects', async () => {
    const auth = useAuthStore();
    auth.setSession('valid-jwt', makeUser('admin'));

    let refreshCalls = 0;
    let stepUpCalls = 0;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.endsWith('/api/v1/auth/refresh')) {
        refreshCalls += 1;
        return jsonResponse({ data: { access_token: 'rotated' }, meta: { request_id: 'r' } });
      }
      if (url.endsWith('/api/v1/auth/step-up')) {
        stepUpCalls += 1;
        return jsonResponse(
          { error: { code: 'UNAUTHORIZED', message: 'Invalid OTP code', request_id: 's' } },
          401,
        );
      }
      if (url.endsWith('/api/v1/auth/login')) {
        return jsonResponse({ data: { access_token: 'partial-jwt' }, meta: { request_id: 'l' } });
      }
      if (url.endsWith('/api/v1/auth/me')) {
        return jsonResponse(
          { error: { code: 'INTERNAL_ERROR', message: 'DB failure', request_id: 'm' } },
          500,
        );
      }
      return jsonResponse({ status: 'ok' });
    });

    await expect(apiClient.verifyStepUp('000000')).rejects.toBeInstanceOf(ApiError);
    expect(stepUpCalls).toBe(1);
    expect(refreshCalls).toBe(0);

    const router = createAppRouter(createMemoryHistory());
    await router.push('/login');
    await router.isReady();
    auth.clearSession();
    const wrapper = mount(LoginView, { global: { plugins: [router] } });
    await flushPromises();
    await wrapper.find('#username').setValue('admin@local');
    await wrapper.find('#password').setValue('pw');
    await wrapper.find('form').trigger('submit');
    await flushPromises();

    expect(auth.accessToken).toBeNull();
    expect(wrapper.find('[role="alert"]').text()).toContain('DB failure');
    wrapper.unmount();
  });
});
