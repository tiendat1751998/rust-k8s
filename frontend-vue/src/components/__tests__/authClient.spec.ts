import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { defineComponent, nextTick } from 'vue';
import { apiClient, ApiError } from '@/api/client';
import { streamPodLogsSse } from '@/api/workloads';
import { useAuthStore } from '@/stores/authStore';
import { useTerminalStore } from '@/stores/terminalStore';
import { CANONICAL_ROUTES, createAppRouter } from '@/router';
import AppShell from '@/components/layout/AppShell.vue';
import { useLogStream } from '@/composables/useLogStream';
import LoginView from '@/views/LoginView.vue';
import HostsView from '@/views/HostsView.vue';
import WorkloadsView from '@/views/WorkloadsView.vue';

const TEST_WORKSPACE_ID = 'aaaaaaaa-1111-2222-3333-444444444444';
const SECOND_WORKSPACE_ID = 'bbbbbbbb-1111-2222-3333-444444444444';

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
    workspace_id: TEST_WORKSPACE_ID,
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
    expect(seenWorkspaces.every((w) => w === TEST_WORKSPACE_ID)).toBe(true);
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
        expect(['654321', '112233']).toContain(parsed.totp_code);
        if (parsed.totp_code === '654321') {
          expect(parsed).toEqual({ totp_code: '654321', action: 'drain_node', target_id: 'node-1' });
          return jsonResponse({ data: { step_up_token: 'stepup-once-xyz' }, meta: { request_id: 'req-su' } });
        }
        expect(parsed).toEqual({ totp_code: '112233', action: 'host.pty', target_id: 'node-1' });
        return jsonResponse({ data: { step_up_token: 'stepup-pty-1' }, meta: { request_id: 'req-su2' } });
      }

      if (url.endsWith('/api/v1/auth/ws-ticket')) {
        expect(headers.get('X-Step-Up-Token')).toBe('stepup-pty-1');
        expect(JSON.parse(String(init?.body ?? '{}'))).toEqual({ scope: 'pty', target_id: 'node-1' });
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

    const directStepUp = await apiClient.stepUp('112233', 'host.pty', 'node-1');
    expect(directStepUp).toBe('stepup-pty-1');
    const ticket = await apiClient.getWsTicket('pty', 'node-1', directStepUp);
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
        expect(new Headers(init?.headers).get('X-Workspace-Id')).toBeNull();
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

  it('renders architectural split-screen security capabilities, health status, and theme toggle on /login', async () => {
    const router = createAppRouter(createMemoryHistory());
    await router.push('/login');
    await router.isReady();

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith('/healthz')) return jsonResponse({ status: 'ok' });
      if (url.endsWith('/api/v1/auth/oidc/providers')) return jsonResponse({ data: [], meta: { request_id: 'r' } });
      return jsonResponse({ data: {}, meta: { request_id: 'r' } });
    });

    const wrapper = mount(LoginView, { global: { plugins: [router] } });
    await flushPromises();

    const text = wrapper.text();
    expect(text).toContain('TLS 1.3');
    expect(text).toContain('PG16 RLS');
    expect(text).toContain('Pure-Rust Zero-C');
    expect(text).toContain('postgres');
    expect(text).toContain('tunnel_hub');
    expect(text).toContain('Control Plane Online');
    expect(wrapper.find('button[aria-label="Switch to light theme"]').exists()).toBe(true);
    wrapper.unmount();
  });

  it('enforces all 14 canonical routes, unauthenticated redirects, and admin /settings guard', async () => {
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

  it('omits X-Workspace-Id on login and empty-storage refresh/me, hydrates workspaceId, and injects it on tenant calls', async () => {
    const auth = useAuthStore();
    expect(auth.workspaceId).toBe('');
    auth.setWorkspaceId(SECOND_WORKSPACE_ID);

    const seenHeaders: Record<string, string | null> = {};
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      seenHeaders[url] = new Headers(init?.headers).get('X-Workspace-Id');
      if (url.endsWith('/healthz')) return jsonResponse({ status: 'ok' });
      if (url.endsWith('/api/v1/auth/login')) {
        return jsonResponse({ data: { access_token: 'jwt-1', user: makeUser('admin') }, meta: { request_id: 'r-l' } });
      }
      if (url.endsWith('/api/v1/auth/refresh')) return jsonResponse({ data: { access_token: 'jwt-2' }, meta: { request_id: 'r-r' } });
      if (url.endsWith('/api/v1/auth/me')) return jsonResponse({ data: makeUser('admin'), meta: { request_id: 'r-m' } });
      return jsonResponse({ data: [], meta: { request_id: 'r-h' } });
    });

    const router = createAppRouter(createMemoryHistory());
    await router.push('/login');
    await router.isReady();
    const loginWrapper = mount(LoginView, { global: { plugins: [router] } });
    await flushPromises();
    await loginWrapper.find('#username').setValue('admin@local');
    await loginWrapper.find('#password').setValue('correct-horse');
    await loginWrapper.find('form').trigger('submit');
    await flushPromises();
    expect(seenHeaders['/api/v1/auth/login']).toBeNull();
    expect(seenHeaders['/api/v1/auth/me']).toBe(TEST_WORKSPACE_ID);
    expect(auth.workspaceId).toBe(TEST_WORKSPACE_ID);
    loginWrapper.unmount();

    auth.clearSession();
    expect(auth.workspaceId).toBe('');
    expect(localStorage.getItem('k8sagents_workspace_id')).toBeNull();

    auth.bootstrapped = false;
    expect(await auth.bootstrapSession()).toBe(true);
    expect(seenHeaders['/api/v1/auth/refresh']).toBeNull();
    expect(seenHeaders['/api/v1/auth/me']).toBeNull();
    expect(auth.workspaceId).toBe(TEST_WORKSPACE_ID);

    await apiClient.request('/api/v1/hosts');
    expect(seenHeaders['/api/v1/hosts']).toBe(TEST_WORKSPACE_ID);
  });

  it('rejects workspace-scoped REST, SSE, and WebSocket calls cleanly when workspaceId is missing', async () => {
    const auth = useAuthStore();
    auth.setWorkspaceId(SECOND_WORKSPACE_ID);
    auth.setSession('jwt-no-ws');
    expect(auth.workspaceId).toBe('');

    const fetchSpy = vi.spyOn(globalThis, 'fetch');
    const createdWs: string[] = [];
    vi.stubGlobal('WebSocket', class { constructor(url: string) { createdWs.push(url); } } as unknown as typeof WebSocket);

    await expect(apiClient.request('/api/v1/hosts')).rejects.toMatchObject({ name: 'ApiError', status: 400, code: 'INVALID_INPUT' });
    await expect(apiClient.request('/metrics')).rejects.toMatchObject({ name: 'ApiError', status: 400, code: 'INVALID_INPUT' });
    await expect(streamPodLogsSse({ namespace: 'default', pod: 'pod-1' }, () => {}, new AbortController().signal)).rejects.toBeInstanceOf(ApiError);
    expect(fetchSpy).not.toHaveBeenCalled();

    const LogHarness = defineComponent({ setup: () => useLogStream(), render: () => null });
    const logWrapper = mount(LogHarness);
    await logWrapper.vm.startLiveTail({ nodeIds: ['node-1'] });
    expect(logWrapper.vm.connectionState).toBe('error');
    expect(logWrapper.vm.errorMessage).toContain('workspace');
    logWrapper.unmount();

    const host = { id: 'n-1', workspace_id: TEST_WORKSPACE_ID, cluster_id: null, hostname: 'edge-01', runtime_kind: 'bare_metal' as const, status: 'online' as const, agent_version: null, os_arch: null, host_shell_enabled: true, last_heartbeat_at: null, checked_at: null, metadata: {}, tunnel_connected: true, tunnel_rtt_ms: 2, dropped_logs_total: 0, created_at: '', updated_at: '' };
    await expect(apiClient.getWsTicket('pty', host.id)).rejects.toMatchObject({ name: 'ApiError', status: 400, code: 'INVALID_INPUT' });
    const hostsRouter = createAppRouter(createMemoryHistory());
    await hostsRouter.push('/hosts');
    await hostsRouter.isReady();
    const hostsWrapper = mount(HostsView, { global: { plugins: [hostsRouter] }, attachTo: document.body });
    await flushPromises();
    expect(hostsWrapper.find('[role="alert"]').text()).toContain('workspace');
    expect(useTerminalStore().tabs).toHaveLength(0);
    hostsWrapper.unmount();

    const workload = { id: 'c-1', runtime: 'docker', kind: 'container', name: 'api', namespace: null, node_id: 'n-1', node_name: 'edge-01', image: 'nginx', status: 'running', replicas_desired: null, replicas_ready: null, created_at: null };
    await expect(apiClient.getWsTicket('exec', workload.id)).rejects.toMatchObject({ name: 'ApiError', status: 400, code: 'INVALID_INPUT' });
    const wlRouter = createAppRouter(createMemoryHistory());
    await wlRouter.push('/workloads');
    await wlRouter.isReady();
    const wlWrapper = mount(WorkloadsView, { global: { plugins: [wlRouter] }, attachTo: document.body });
    await flushPromises();
    expect(wlWrapper.find('[role="alert"]').text()).toContain('workspace');
    expect(createdWs).toHaveLength(0);
    wlWrapper.unmount();
    vi.unstubAllGlobals();
  });

  it('renders OIDC SSO buttons with safe redirect href and handles provider discovery errors gracefully', async () => {
    const router = createAppRouter(createMemoryHistory());
    await router.push('/login?redirect=%2Fworkloads%3Ftab%3Dcontainers');
    await router.isReady();

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith('/healthz')) return jsonResponse({ status: 'ok' });
      if (url.endsWith('/api/v1/auth/oidc/providers')) {
        return jsonResponse({
          data: [
            { slug: 'okta prod', display_name: 'Okta SSO', issuer_url: 'https://idp.example.com', scopes: ['openid', 'email'] },
            { slug: 'azure-ad', display_name: 'Microsoft Entra', issuer_url: 'https://login.microsoftonline.com', scopes: ['openid'] },
          ],
          meta: { request_id: 'req-oidc' },
        });
      }
      return jsonResponse({ data: {}, meta: { request_id: 'req-x' } });
    });

    const wrapper = mount(LoginView, { global: { plugins: [router] } });
    await flushPromises();

    const divider = wrapper.find('.sso-divider[role="separator"]');
    expect(divider.exists()).toBe(true);
    expect(divider.text()).toContain('Or continue with SSO');

    const buttons = wrapper.findAll('a[data-testid="oidc-sso-btn"]');
    expect(buttons).toHaveLength(2);
    expect(buttons[0].text()).toContain('Continue with Okta SSO');
    expect(buttons[0].attributes('href')).toBe(
      '/api/v1/auth/oidc/okta%20prod/start?mode=browser&redirect=%2Fworkloads%3Ftab%3Dcontainers',
    );
    expect(buttons[1].attributes('href')).toBe(
      '/api/v1/auth/oidc/azure-ad/start?mode=browser&redirect=%2Fworkloads%3Ftab%3Dcontainers',
    );
    wrapper.unmount();

    // Unsafe redirect falls back to '/' and failed provider discovery renders 0 buttons without alert
    const unsafeRouter = createAppRouter(createMemoryHistory());
    await unsafeRouter.push('/login?redirect=//evil.example');
    await unsafeRouter.isReady();
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith('/healthz')) return jsonResponse({ status: 'ok' });
      if (url.endsWith('/api/v1/auth/oidc/providers')) {
        return jsonResponse({ error: { code: 'INTERNAL_ERROR', message: 'db down', request_id: 'r' } }, 500);
      }
      return jsonResponse({ data: {}, meta: { request_id: 'r' } });
    });

    const unsafeWrapper = mount(LoginView, { global: { plugins: [unsafeRouter] } });
    await flushPromises();
    expect(unsafeWrapper.findAll('a[data-testid="oidc-sso-btn"]')).toHaveLength(0);
    expect(unsafeWrapper.find('#login-error-alert').exists()).toBe(false);
    unsafeWrapper.unmount();
  });

  it('handles DEC-016 ?oidc_error=, #oidc_mfa= fragment scrubbing, and #oidc_enroll= inline TOTP enrollment', async () => {
    // 1. ?oidc_error= renders safe static alert banner
    const errRouter = createAppRouter(createMemoryHistory());
    await errRouter.push('/login?oidc_error=access_denied');
    await errRouter.isReady();
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith('/healthz')) return jsonResponse({ status: 'ok' });
      if (url.endsWith('/api/v1/auth/oidc/providers')) return jsonResponse({ data: [], meta: { request_id: 'r' } });
      return jsonResponse({ data: {}, meta: { request_id: 'r' } });
    });
    const errWrapper = mount(LoginView, { global: { plugins: [errRouter] } });
    await flushPromises();
    const errBanner = errWrapper.find('#login-error-alert[role="alert"]');
    expect(errBanner.exists()).toBe(true);
    expect(errBanner.text()).toContain('Single sign-on authentication failed or expired. Please try again.');
    expect(errBanner.text()).not.toContain('access_denied');
    errWrapper.unmount();

    // 2. #oidc_mfa=<jwt> scrubs hash immediately and submits loginMfa
    window.history.replaceState(null, '', '/login#oidc_mfa=eyJ.oidc.mfa99');
    const mfaRouter = createAppRouter(createMemoryHistory());
    await mfaRouter.push('/login');
    await mfaRouter.isReady();
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith('/healthz')) return jsonResponse({ status: 'ok' });
      if (url.endsWith('/api/v1/auth/oidc/providers')) return jsonResponse({ data: [], meta: { request_id: 'r' } });
      if (url.endsWith('/api/v1/auth/login/mfa')) {
        const body = JSON.parse(String(init?.body ?? '{}'));
        expect(body).toEqual({ mfa_challenge_token: 'eyJ.oidc.mfa99', code: '654321' });
        return jsonResponse({ data: { access_token: 'jwt-oidc-mfa' }, meta: { request_id: 'r-mfa' } });
      }
      if (url.endsWith('/api/v1/auth/me')) {
        return jsonResponse({ data: makeUser('operator'), meta: { request_id: 'r-me' } });
      }
      return jsonResponse({ data: {}, meta: { request_id: 'r' } });
    });
    const mfaWrapper = mount(LoginView, { global: { plugins: [mfaRouter] } });
    await flushPromises();
    expect(window.location.hash).toBe('');
    expect(mfaWrapper.find('#mfa-code').exists()).toBe(true);
    expect(mfaWrapper.findAll('a[data-testid="oidc-sso-btn"]')).toHaveLength(0);
    await mfaWrapper.find('#mfa-code').setValue('654321');
    await mfaWrapper.find('form').trigger('submit');
    await flushPromises();
    expect(useAuthStore().accessToken).toBe('jwt-oidc-mfa');
    mfaWrapper.unmount();

    // 3. #oidc_enroll=<jwt> scrubs hash, enrolls & verifies TOTP with Bearer mfa_token and no X-Workspace-Id
    useAuthStore().clearSession();
    window.history.replaceState(null, '', '/login#oidc_enroll=eyJ.oidc.enroll77');
    const enrRouter = createAppRouter(createMemoryHistory());
    await enrRouter.push('/login');
    await enrRouter.isReady();
    const enrollHeaders: { auth: string | null; ws: string | null }[] = [];
    let verifyCalls = 0;
    const verifyGate: { resolve: ((res: Response) => void) | null } = { resolve: null };
    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = String(input);
      const hdrs = new Headers(init?.headers);
      if (url.endsWith('/healthz')) return Promise.resolve(jsonResponse({ status: 'ok' }));
      if (url.endsWith('/api/v1/auth/oidc/providers')) {
        return Promise.resolve(jsonResponse({
          data: [{ slug: 'okta', display_name: 'Okta', issuer_url: 'https://idp.example.com', scopes: ['openid'] }],
          meta: { request_id: 'r-p' },
        }));
      }
      if (url.endsWith('/api/v1/auth/totp/enroll')) {
        enrollHeaders.push({ auth: hdrs.get('Authorization'), ws: hdrs.get('X-Workspace-Id') });
        return Promise.resolve(jsonResponse({
          data: {
            secret_base32: 'JBSWY3DPEHPK3PXP',
            otpauth_uri: 'otpauth://totp/k8sagents:user@local?secret=JBSWY3DPEHPK3PXP',
            recovery_codes: ['aaaa-bbbb', 'cccc-dddd'],
          },
          meta: { request_id: 'r-enr' },
        }));
      }
      if (url.endsWith('/api/v1/auth/totp/verify')) {
        verifyCalls += 1;
        enrollHeaders.push({ auth: hdrs.get('Authorization'), ws: hdrs.get('X-Workspace-Id') });
        expect(JSON.parse(String(init?.body ?? '{}'))).toEqual({ code: '246810' });
        return new Promise<Response>((resolve) => {
          verifyGate.resolve = resolve;
        });
      }
      return Promise.resolve(jsonResponse({ data: {}, meta: { request_id: 'r' } }));
    });
    const enrWrapper = mount(LoginView, { global: { plugins: [enrRouter] } });
    await flushPromises();
    expect(window.location.hash).toBe('');
    expect(enrWrapper.text()).toContain('JBSWY3DPEHPK3PXP');
    expect(enrWrapper.text()).toContain('aaaa-bbbb');
    await enrWrapper.find('#enroll-totp-code').setValue('246810');
    // Double submit while verifying stays single-flight
    await enrWrapper.find('form').trigger('submit');
    await enrWrapper.find('form').trigger('submit');
    expect(verifyCalls).toBe(1);
    verifyGate.resolve?.(jsonResponse({ data: { totp_enabled: true }, meta: { request_id: 'r-ver' } }));
    await flushPromises();
    expect(enrollHeaders).toEqual([
      { auth: 'Bearer eyJ.oidc.enroll77', ws: null },
      { auth: 'Bearer eyJ.oidc.enroll77', ws: null },
    ]);
    expect(enrWrapper.find('[role="status"]').text()).toContain('Two-factor authentication');
    expect(enrWrapper.find('a[data-testid="oidc-sso-btn"]').exists()).toBe(true);
    enrWrapper.unmount();
  });
});
