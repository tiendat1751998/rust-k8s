import { nextTick } from 'vue';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import ui from '@nuxt/ui/vue-plugin';
import App from '@/App.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import StepUpTotpModal from '@/components/common/StepUpTotpModal.vue';
import LoginView from '@/views/LoginView.vue';
import { createAppRouter } from '@/router';
import { useAppStore } from '@/stores/appStore';

function jsonRes(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('UI v3 Hybrid Precision Ops foundation', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    localStorage.clear();
    sessionStorage.clear();
    document.head.innerHTML = '';
    document.body.innerHTML = '';
    document.documentElement.removeAttribute('data-theme');
    document.documentElement.classList.remove('dark', 'light');
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it('mounts App with @nuxt/ui plugin injecting ZERO <style> tags into document.head (CSP style-src self)', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = String(input);
      if (url.includes('/healthz')) {
        return Promise.resolve(jsonRes({ status: 'ok', service: 'control-plane', version: '3.5.0' }));
      }
      if (url.includes('/readyz')) {
        return Promise.resolve(
          jsonRes({
            status: 'ready',
            checks: { postgres: 'ok', tunnel_hub: 'ok' },
            checked_at: '2026-12-03T02:00:00Z',
            stale: false,
          }),
        );
      }
      if (url.includes('/api/v1/auth/oidc/providers')) {
        return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-oidc' } }));
      }
      return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-0' } }));
    });

    const router = createAppRouter(createMemoryHistory());
    await router.push('/login');
    await router.isReady();

    const wrapper = mount(App, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();

    expect(document.head.querySelectorAll('style')).toHaveLength(0);
    expect(wrapper.find('[aria-live="polite"], [data-slot="viewport"], ol[tabindex="-1"]').exists() || document.body.querySelector('ol[tabindex="-1"]') !== null).toBe(true);

    wrapper.unmount();
  });

  it('syncs both .dark/.light class and data-theme attribute via useAppStore', () => {
    const app = useAppStore();
    app.initTheme();

    expect(app.theme).toBe('dark');
    expect(document.documentElement.classList.contains('dark')).toBe(true);
    expect(document.documentElement.classList.contains('light')).toBe(false);
    expect(document.documentElement.getAttribute('data-theme')).toBe('dark');

    app.toggleTheme();
    expect(app.theme).toBe('light');
    expect(document.documentElement.classList.contains('light')).toBe(true);
    expect(document.documentElement.classList.contains('dark')).toBe(false);
    expect(document.documentElement.getAttribute('data-theme')).toBe('light');
    expect(localStorage.getItem('k8sagents_theme')).toBe('light');
  });

  it('renders offline Lucide icons synchronously without external Iconify API fetches and blocks non-lucide prefixes', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch');
    const wrapper = mount(BaseIcon, { props: { name: 'shield', size: 16 } });
    await flushPromises();

    const svg = wrapper.find('svg');
    expect(svg.exists()).toBe(true);
    expect(svg.findAll('path, circle, rect, line, polyline, polygon').length).toBeGreaterThan(0);

    await wrapper.setProps({ name: 'mdi:home' });
    await flushPromises();
    expect(wrapper.find('svg').exists()).toBe(true);
    expect(wrapper.find('svg circle').exists()).toBe(true);
    expect(fetchSpy).not.toHaveBeenCalled();

    wrapper.unmount();
  });

  it('CopyButton copies text, toggles emerald check state for 1500ms, handles rejection, and cleans up timer on unmount', async () => {
    vi.useFakeTimers();
    const writeText = vi.fn().mockResolvedValueOnce(undefined).mockRejectedValueOnce(new Error('Clipboard blocked'));
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });

    const wrapper = mount(CopyButton, {
      props: { value: 'k8sa_tok_1234', label: 'Copy token' },
      global: { plugins: [ui] },
    });

    const btn = wrapper.find('button');
    await btn.trigger('click');
    await flushPromises();

    expect(writeText).toHaveBeenCalledWith('k8sa_tok_1234');
    expect(wrapper.attributes('data-copied') ?? btn.attributes('data-copied')).toBe('true');
    expect(wrapper.find('[aria-live="polite"]').text()).toContain('Copied');

    vi.advanceTimersByTime(1500);
    await nextTick();
    expect(wrapper.attributes('data-copied') ?? btn.attributes('data-copied')).toBe('false');

    // Second click tests error handling (must never swallow silently)
    await btn.trigger('click');
    await flushPromises();
    expect(wrapper.find('[aria-live="polite"]').text().toLowerCase()).toContain('failed');

    // Re-trigger copy then unmount before timer elapses -> no dangling timer crash
    writeText.mockResolvedValueOnce(undefined);
    await btn.trigger('click');
    await flushPromises();
    wrapper.unmount();
    vi.advanceTimersByTime(2000);
  });

  it('OperationalTable supports opt-in TanStack column sorting, USkeleton loading, error retry, and mobile fallback', async () => {
    const columns: TableColumn[] = [
      { key: 'name', label: 'Node', sortable: true },
      { key: 'cpu', label: 'CPU %', align: 'right', sortable: true },
      { key: 'status_slot', label: 'Status' },
      { key: 'actions', label: 'Actions' },
    ];
    const rows = [
      { id: 'n2', name: 'edge-02', cpu: 12 },
      { id: 'n1', name: 'edge-01', cpu: 88 },
      { id: 'n3', name: 'edge-03', cpu: 41 },
    ];

    const wrapper = mount(OperationalTable, {
      props: { columns, rows, loading: false, clickable: true },
      global: { plugins: [ui] },
    });

    // Preserves unsorted order initially
    const initialNames = () => wrapper.findAll('tbody tr').map((tr) => tr.find('td').text());
    expect(initialNames()).toEqual(['edge-02', 'edge-01', 'edge-03']);

    // Opt-in sorting only: virtual/omitted columns must NOT render clickable sort buttons
    const headers = wrapper.findAll('thead th');
    expect(headers[0].find('button').exists()).toBe(true);
    expect(headers[1].find('button').exists()).toBe(true);
    expect(headers[2].find('button').exists()).toBe(false);
    expect(headers[3].find('button').exists()).toBe(false);

    // Click CPU header -> asc -> desc -> none
    await headers[1].find('button').trigger('click');
    expect(headers[1].attributes('aria-sort')).toBe('ascending');
    expect(initialNames()).toEqual(['edge-02', 'edge-03', 'edge-01']);

    await headers[1].find('button').trigger('click');
    expect(headers[1].attributes('aria-sort')).toBe('descending');
    expect(initialNames()).toEqual(['edge-01', 'edge-03', 'edge-02']);

    await headers[1].find('button').trigger('click');
    expect(headers[1].attributes('aria-sort')).toBe('none');
    expect(initialNames()).toEqual(['edge-02', 'edge-01', 'edge-03']);

    // Loading state renders USkeleton without clobbering [role="alert"] error semantics
    await wrapper.setProps({ rows: [], loading: true });
    expect(wrapper.find('[aria-busy="true"]').exists()).toBe(true);
    expect(wrapper.find('[role="alert"]').exists()).toBe(false);

    // Error state renders [role="alert"] + Retry button
    await wrapper.setProps({ rows: [], loading: false, error: 'Database unavailable' });
    expect(wrapper.find('[role="alert"]').text()).toContain('Database unavailable');
    await wrapper.find('[role="alert"] button').trigger('click');
    expect(wrapper.emitted('retry')).toHaveLength(1);

    wrapper.unmount();
  });

  it('StepUpTotpModal enforces z-[140] stacking strictly above modal (100) and drawer (40)', async () => {
    const onConfirm = vi.fn();
    const onCancel = vi.fn();

    const wrapper = mount(StepUpTotpModal, {
      props: {
        open: true,
        actionSummary: 'Drain host edge-01',
        action: 'host.drain',
        targetId: 'node-1',
        onConfirm,
        onCancel,
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await nextTick();

    const backdrop = document.body.querySelector<HTMLElement>('.stepup-backdrop');
    expect(backdrop).not.toBeNull();
    expect(backdrop?.className).toContain('z-[140]');
    expect(document.body.querySelector('#step-up-totp-code')).not.toBeNull();

    const codeInput = document.body.querySelector<HTMLInputElement>('#step-up-totp-code')!;
    codeInput.value = '123456';
    codeInput.dispatchEvent(new Event('input'));
    await nextTick();
    document.body.querySelector<HTMLFormElement>('.stepup-backdrop form')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    expect(onConfirm).toHaveBeenCalledWith('123456', 'host.drain', 'node-1');

    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }));
    expect(onCancel).toHaveBeenCalledTimes(1);

    wrapper.unmount();
  });

  it('LoginView renders live /healthz + /readyz posture, zero legacy marketing boxes, and aborts probes on unmount', async () => {
    const signals: AbortSignal[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      if (init?.signal) signals.push(init.signal);
      const url = String(input);
      if (url.includes('/healthz')) {
        return Promise.resolve(jsonRes({ status: 'ok', service: 'control-plane', version: '3.5.0' }));
      }
      if (url.includes('/readyz')) {
        return Promise.resolve(
          jsonRes(
            {
              status: 'not_ready',
              checks: { postgres: 'ok', tunnel_hub: 'not_ready' },
              checked_at: '2026-12-03T02:00:00Z',
              stale: false,
            },
            503,
          ),
        );
      }
      if (url.includes('/api/v1/auth/oidc/providers')) {
        return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-oidc' } }));
      }
      return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-0' } }));
    });

    const router = createAppRouter(createMemoryHistory());
    await router.push('/login');
    await router.isReady();

    const wrapper = mount(LoginView, {
      global: { plugins: [router, ui] },
    });
    await flushPromises();

    const text = wrapper.text();
    expect(text).toContain('TLS 1.3');
    expect(text).toContain('PG16 RLS');
    expect(text).toContain('Pure-Rust Zero-C');
    expect(text).toContain('postgres');
    expect(text).toContain('tunnel_hub');
    expect(text).not.toContain('Zero-SSH Outbound mTLS');
    expect(text).not.toContain('Encrypted Streaming DR');

    // /readyz semantic StatusDot mapping: 'ok' -> emerald dot (.dot-success), 'not_ready' -> rose pill (.badge-rose)
    const probes = wrapper.find('[aria-label="Live Control Plane Probes"]');
    expect(probes.findAll('.status-inline .dot-success').length).toBeGreaterThanOrEqual(2);
    expect(probes.find('.badge-rose').text()).toContain('not_ready');
    expect(probes.find('.badge-neutral').exists()).toBe(false);

    // Below lg (<1024px) posture body & footer collapse (hidden lg:flex) to keep login form above fold
    expect(wrapper.find('aside footer').classes()).toContain('hidden');
    expect(wrapper.find('aside footer').classes()).toContain('lg:flex');

    wrapper.unmount();
    expect(signals.every((s) => s.aborted)).toBe(true);
  });
});
