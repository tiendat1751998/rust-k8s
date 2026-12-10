import { defineComponent, nextTick, ref } from 'vue';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import ui from '@nuxt/ui/vue-plugin';
import USelect from '@nuxt/ui/components/Select.vue';
import USelectMenu from '@nuxt/ui/components/SelectMenu.vue';
import CompactSummaryStrip from '@/components/common/CompactSummaryStrip.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import MetricBar from '@/components/common/MetricBar.vue';
import OperationalTable from '@/components/common/OperationalTable.vue';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import StepUpTotpModal from '@/components/common/StepUpTotpModal.vue';
import AppSidebar from '@/components/layout/AppSidebar.vue';
import ClusterModal from '@/components/hosts/ClusterModal.vue';
import GlobalContextSelector from '@/components/layout/GlobalContextSelector.vue';
import NotificationCenterPopover from '@/components/layout/NotificationCenterPopover.vue';
import TerminalBottomDock from '@/components/layout/TerminalBottomDock.vue';
import TopHud from '@/components/layout/TopHud.vue';
import OnboardingChecklistCard from '@/components/overview/OnboardingChecklistCard.vue';
import RbacAccessTab from '@/components/settings/RbacAccessTab.vue';
import LoginView from '@/views/LoginView.vue';
import { apiClient, READINESS_STATUS } from '@/api/client';
import { createAppRouter } from '@/router';
import { THEME_MODE, useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import { useTerminalStore } from '@/stores/terminalStore';
import { FORM_SELECT_UI, MODAL_SELECT_UI, PAGE_SELECT_UI } from '@/utils/selectUi';

function jsonRes(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('UI v4 Obsidian & Porcelain 2026 foundation', () => {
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

  it('MetricBar renders continuous optical laser meter, threshold tones, clamping, and honest -- unmeasured fallback', async () => {
    const measured = mount(MetricBar, {
      props: { value: 64, label: 'CPU', segments: 10 },
    });

    const meter = measured.find('[role="meter"]');
    expect(meter.exists()).toBe(true);
    expect(meter.attributes('aria-valuemin')).toBe('0');
    expect(meter.attributes('aria-valuemax')).toBe('100');
    expect(meter.attributes('aria-valuenow')).toBe('64');
    expect(measured.text()).toContain('64%');
    expect(measured.findAll('.metric-bar-seg')).toHaveLength(0);
    expect(measured.find('.metric-bar-fill').attributes('style')).toContain('width: 64%');
    expect(measured.find('.metric-bar-root').classes()).toContain('tone-sky');

    // Warning threshold (>= 70)
    await measured.setProps({ value: 78 });
    expect(measured.find('.metric-bar-root').classes()).toContain('tone-warning');
    expect(measured.find('.metric-bar-fill').attributes('style')).toContain('width: 78%');

    // Danger threshold (>= 90) and clamping > 100
    await measured.setProps({ value: 132 });
    expect(meter.attributes('aria-valuenow')).toBe('100');
    expect(measured.find('.metric-bar-root').classes()).toContain('tone-danger');
    expect(measured.find('.metric-bar-fill').attributes('style')).toContain('width: 100%');

    // Clamping < 0 renders 0% with empty optical track
    await measured.setProps({ value: -12 });
    expect(meter.attributes('aria-valuenow')).toBe('0');
    expect(measured.find('.metric-bar-fill').exists()).toBe(false);

    // Honest unmeasured telemetry (LES-002): null / NaN renders -- and omits fill
    await measured.setProps({ value: null });
    expect(measured.text()).toContain('--');
    expect(meter.attributes('aria-valuenow')).toBeUndefined();
    expect(meter.attributes('aria-valuetext')).toBe('Unmeasured');
    expect(measured.find('.metric-bar-root').classes()).toContain('is-unmeasured');
    expect(measured.find('.metric-bar-fill').exists()).toBe(false);

    await measured.setProps({ value: Number.NaN });
    expect(measured.text()).toContain('--');
    expect(meter.attributes('aria-valuenow')).toBeUndefined();
    expect(measured.find('.metric-bar-fill').exists()).toBe(false);

    // Non-finite legacy segments prop still renders continuous optical fill cleanly
    await measured.setProps({ value: 50, segments: Number.NaN });
    expect(measured.findAll('.metric-bar-seg')).toHaveLength(0);
    expect(measured.find('.metric-bar-fill').attributes('style')).toContain('width: 50%');

    measured.unmount();
  });

  it('EmptyState renders dot-grid panel, layered icon badge, copy, and optional #actions slot', () => {
    const plain = mount(EmptyState, {
      props: {
        title: 'No clusters registered',
        description: 'Attach a cluster via kubeconfig or agent tunnel.',
        icon: 'database',
      },
    });

    expect(plain.find('.empty-panel').exists()).toBe(true);
    expect(plain.find('.empty-icon-badge svg').exists()).toBe(true);
    expect(plain.find('.empty-title').text()).toBe('No clusters registered');
    expect(plain.find('.empty-desc').text()).toBe(
      'Attach a cluster via kubeconfig or agent tunnel.',
    );
    expect(plain.find('.empty-actions').exists()).toBe(false);
    plain.unmount();

    const onAdd = vi.fn();
    const withActions = mount(EmptyState, {
      props: {
        title: 'No backups yet',
        description: 'Create an encrypted policy.',
      },
      slots: {
        actions: '<button type="button" class="btn btn-primary btn-sm">Add Policy</button>',
      },
    });
    withActions.find('button').element.addEventListener('click', onAdd);
    expect(withActions.find('.empty-actions button').exists()).toBe(true);
    withActions.find('.empty-actions button').trigger('click');
    expect(onAdd).toHaveBeenCalledTimes(1);
    withActions.unmount();
  });

  it('CompactSummaryStrip renders Bento tiles with icon, subtitle, MetricBar ratio, and honest sparklines', async () => {
    const router = createAppRouter(createMemoryHistory());
    await router.push('/');
    await router.isReady();

    const strip = mount(CompactSummaryStrip, {
      props: {
        items: [
          {
            key: 'cpu',
            label: 'Avg CPU',
            value: '42.0%',
            subtitle: 'Across 4 online nodes',
            icon: 'cpu',
            ratio: 42,
            sparkline: [18, 24, 31, 42],
          },
          {
            key: 'mem',
            label: 'Avg Memory',
            value: '--',
            icon: 'hard-drive',
            ratio: null,
            sparkline: [50],
          },
          {
            key: 'nodes',
            label: 'Nodes Online',
            value: '4 / 4',
            tone: 'success',
            to: '/hosts',
          },
        ],
      },
      global: { plugins: [router] },
    });

    const tiles = strip.findAll('.summary-item');
    expect(tiles).toHaveLength(3);
    expect(strip.findAll('.summary-divider')).toHaveLength(0);

    // Tile 1: icon, subtitle, active MetricBar, active SVG sparkline polyline
    expect(tiles[0].find('.summary-icon svg').exists()).toBe(true);
    expect(tiles[0].find('.summary-subtitle').text()).toBe('Across 4 online nodes');
    expect(tiles[0].find('[role="meter"]').attributes('aria-valuenow')).toBe('42');
    expect(tiles[0].find('svg[data-sparkline-state="active"] polyline').exists()).toBe(true);
    expect(tiles[0].find('svg[data-sparkline-state="active"] polygon').exists()).toBe(true);

    // Tile 2: unmeasured ratio + <2 point sparkline renders honest baseline <line> (zero fake waveforms)
    expect(tiles[1].find('[role="meter"]').attributes('aria-valuenow')).toBeUndefined();
    expect(tiles[1].find('svg[data-sparkline-state="baseline"] line').exists()).toBe(true);
    expect(tiles[1].find('svg polyline').exists()).toBe(false);

    // Tile 3: link tile preserves status dot
    expect(tiles[2].element.tagName).toBe('A');
    expect(tiles[2].find('.status-dot-6px.dot-success').exists()).toBe(true);

    strip.unmount();
  });

  it('CompactSummaryStrip honors explicit ratioTone for positive 100% metrics while preserving auto thresholds for saturation', async () => {
    const strip = mount(CompactSummaryStrip, {
      props: {
        items: [
          {
            key: 'four_eyes',
            label: '4-Eyes Protected',
            value: 1,
            tone: 'neutral',
            ratio: 100,
            ratioTone: 'sky',
          },
          {
            key: 'enabled',
            label: 'Enabled',
            value: '1 / 1',
            tone: 'neutral',
            ratio: 100,
            ratioTone: 'emerald',
          },
          {
            key: 'cpu_hot',
            label: 'Avg CPU',
            value: '95%',
            tone: 'neutral',
            ratio: 95,
          },
        ],
      },
    });

    const meters = strip.findAll('.metric-bar-root');
    expect(meters).toHaveLength(3);
    expect(meters[0].classes()).toContain('tone-sky');
    expect(meters[0].classes()).not.toContain('tone-danger');
    expect(meters[1].classes()).toContain('tone-emerald');
    expect(meters[1].classes()).not.toContain('tone-danger');
    expect(meters[2].classes()).toContain('tone-danger');

    strip.unmount();
  });

  it('UI v5 CompactSummaryStrip binds data-tone on ribbon items and shows All clear posture only for zero success items without subtitle', () => {
    const strip = mount(CompactSummaryStrip, {
      props: {
        items: [
          { key: 'alerts', label: 'Firing Alerts', value: 0, tone: 'success' },
          { key: 'custom', label: 'Open Incidents', value: 0, tone: 'success', subtitle: '0 total' },
          { key: 'warn', label: 'Degraded', value: 0, tone: 'warning' },
          { key: 'nodes', label: 'Nodes Online', value: '4 / 4', tone: 'success' },
          { key: 'cpu', label: 'Avg CPU', value: '42%' },
        ],
      },
    });

    const items = strip.findAll('.summary-item');
    expect(items).toHaveLength(5);
    expect(items[0].attributes('data-tone')).toBe('success');
    expect(items[2].attributes('data-tone')).toBe('warning');
    expect(items[4].attributes('data-tone')).toBe('neutral');

    expect(items[0].find('.summary-posture').text()).toBe('All clear');
    expect(items[0].find('.summary-subtitle').exists()).toBe(false);
    expect(items[1].find('.summary-subtitle').text()).toBe('0 total');
    expect(items[1].find('.summary-posture').exists()).toBe(false);
    expect(items[2].find('.summary-posture').exists()).toBe(false);
    expect(items[3].find('.summary-posture').exists()).toBe(false);

    strip.unmount();
  });

  it('OnboardingChecklistCard renders responsive flex/grid structure, dismiss-btn hook, and all four step titles', async () => {
    const auth = useAuthStore();
    auth.setSession('tok-op', {
      id: 'u-op',
      email: 'op@local',
      display_name: 'Operator',
      role: 'operator',
      workspace_id: 'ws-1',
      totp_enabled: true,
    });

    const router = createAppRouter(createMemoryHistory());
    await router.push('/');
    await router.isReady();

    const card = mount(OnboardingChecklistCard, {
      props: {
        totalNodes: 1,
        hasAlertRuleOrChannel: false,
        hasBackupPolicy: false,
        ready: true,
      },
      global: { plugins: [router, ui] },
    });

    expect(card.find('.onboarding-row').exists()).toBe(true);
    expect(card.find('.head-left').exists()).toBe(true);
    const dismissBtn = card.find('[data-testid="onboarding-dismiss-btn"]');
    expect(dismissBtn.exists()).toBe(true);
    expect(dismissBtn.classes()).toContain('dismiss-btn');
    expect(card.find('.onboarding-pills').exists()).toBe(true);
    expect(card.findAll('.step-pill-item')).toHaveLength(4);
    expect(card.findAll('.step-pill-link')).toHaveLength(4);
    expect(card.findAll('.step-title').map((el) => el.text())).toEqual([
      'Enroll 2FA (TOTP)',
      'Enroll First Node Agent',
      'Configure Alert Rule or Channel',
      'Create First Backup Policy',
    ]);

    card.unmount();
  });

  it('OperationalTable delegates empty state to EmptyState and SlideOverDrawer avoids border-l wall', async () => {
    const table = mount(OperationalTable, {
      props: {
        columns: [{ key: 'name', label: 'Name' }],
        rows: [],
        emptyTitle: 'No snapshots',
        emptyDescription: 'Run a policy backup to record snapshots.',
      },
      slots: {
        'empty-actions': '<button type="button" class="btn btn-secondary btn-xs">Trigger</button>',
      },
    });
    expect(table.find('.empty-panel').exists()).toBe(true);
    expect(table.find('.empty-icon-badge svg').exists()).toBe(true);
    expect(table.find('.empty-title').text()).toBe('No snapshots');
    expect(table.find('.empty-actions button').text()).toBe('Trigger');
    table.unmount();

    const drawer = mount(SlideOverDrawer, {
      props: { open: true, title: 'Floating Sheet' },
      attachTo: document.body,
    });
    await nextTick();
    const panel = document.body.querySelector<HTMLElement>('.drawer-panel');
    expect(panel).not.toBeNull();
    expect(panel?.className).not.toContain('border-l');
    drawer.unmount();
  });

  it('LoginView renders 52/48 architectural split, Live Infrastructure Posture card, 2x2 capability pills, and aborts probes on unmount', async () => {
    const signals: AbortSignal[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      if (init?.signal) signals.push(init.signal);
      const url = String(input);
      if (url.includes('/healthz')) {
        return Promise.resolve(jsonRes({ status: 'ok', service: 'control-plane', version: '4.0.0' }));
      }
      if (url.includes('/readyz')) {
        return Promise.resolve(
          jsonRes({
            status: 'ready',
            checks: { postgres: 'ok', tunnel_hub: 'ok' },
            checked_at: '2026-12-07T03:00:00Z',
            stale: false,
          }),
        );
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

    expect(wrapper.find('.login-split-root').exists()).toBe(true);
    expect(wrapper.html()).toContain('lg:grid-cols-[52%_48%]');

    const text = wrapper.text();
    expect(text).toContain('Zero-SSH WSS');
    expect(text).toContain('PG16 FORCE-RLS');
    expect(text).toContain('Pure-Rust Zero-C');
    expect(text).toContain('K8s Node Rescue');
    expect(text).toContain('TLS 1.3');
    expect(text).toContain('PG16 RLS');

    const probes = wrapper.find('[aria-label="Live Control Plane Probes"]');
    expect(probes.findAll('.status-inline .dot-success').length).toBeGreaterThanOrEqual(3);

    wrapper.unmount();
    expect(signals.every((s) => s.aborted)).toBe(true);
  });

  it('selectUi presets apply token-only classes, zero hex/rgba literals, exact trigger DOM contracts, and portal z-index layering for <USelect> and <USelectMenu>', async () => {
    const rawColorPattern = /#[0-9a-fA-F]{3,8}\b|rgba?\(/;
    for (const preset of [FORM_SELECT_UI, MODAL_SELECT_UI, PAGE_SELECT_UI]) {
      for (const value of Object.values(preset)) {
        expect(value).not.toMatch(rawColorPattern);
      }
    }

    const Harness = defineComponent({
      components: { USelect, USelectMenu },
      setup() {
        const drawerVal = ref('cpu');
        const modalVal = ref('strict');
        const pageVal = ref('all');
        const items = [
          { value: 'cpu', label: 'CPU' },
          { value: 'mem', label: 'Memory' },
        ];
        const modalItems = [
          { value: 'strict', label: 'Strict Mode' },
          { value: 'audit', label: 'Audit Only' },
        ];
        const pageItems = [
          { value: 'all', label: 'All Nodes' },
          { value: 'online', label: 'Online Only' },
        ];
        return {
          drawerVal,
          modalVal,
          pageVal,
          items,
          modalItems,
          pageItems,
          FORM_SELECT_UI,
          MODAL_SELECT_UI,
          PAGE_SELECT_UI,
        };
      },
      template: `
        <div>
          <div class="field-group">
            <USelect
              v-model="drawerVal"
              :items="items"
              value-key="value"
              label-key="label"
              size="sm"
              :ui="FORM_SELECT_UI"
              data-testid="form-select"
              aria-label="Form Select"
            />
          </div>
          <div class="field-group">
            <USelect
              v-model="drawerVal"
              :items="items"
              value-key="value"
              label-key="label"
              :ui="FORM_SELECT_UI"
              data-testid="form-select-default-size"
              aria-label="Form Select Default Size"
            />
          </div>
          <div class="form-grid-2">
            <USelectMenu
              v-model="modalVal"
              :items="modalItems"
              value-key="value"
              label-key="label"
              :search-input="false"
              size="sm"
              :ui="MODAL_SELECT_UI"
              data-testid="modal-select-menu"
              aria-label="Modal SelectMenu"
            />
          </div>
          <div class="filter-toolbar">
            <USelectMenu
              v-model="pageVal"
              :items="pageItems"
              value-key="value"
              label-key="label"
              :search-input="false"
              size="sm"
              :ui="PAGE_SELECT_UI"
              data-testid="page-select-menu"
              aria-label="Page SelectMenu"
            />
          </div>
        </div>
      `,
    });

    const wrapper = mount(Harness, {
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // 1. Inspect exact rendered trigger DOM contracts for @nuxt/ui@4.13.1 <USelect> & <USelectMenu>
    const formTrigger = wrapper.find('[data-testid="form-select"]');
    expect(formTrigger.element.tagName).toBe('BUTTON');
    expect(formTrigger.attributes('data-slot')).toBe('base');
    expect(formTrigger.attributes('role')).toBe('combobox');
    expect(formTrigger.classes()).toContain('h-9');
    expect(formTrigger.classes()).toContain('min-h-9');
    expect(formTrigger.classes()).toContain('px-3');
    expect(formTrigger.classes()).toContain('pe-3');
    expect(formTrigger.classes()).toContain('gap-2');
    expect(formTrigger.classes()).not.toContain('px-[11px]');
    expect(formTrigger.classes()).not.toContain('pe-[11px]');
    expect(formTrigger.classes()).not.toContain('gap-1.5');
    expect(formTrigger.classes()).not.toContain('pe-8');
    expect(formTrigger.classes()).not.toContain('bg-default');
    expect(formTrigger.classes()).not.toContain('hover:bg-elevated');
    expect(formTrigger.classes()).not.toContain('ring');
    expect(formTrigger.classes()).toContain('shadow-none');
    expect(formTrigger.classes()).not.toContain('md:text-xs');
    expect(formTrigger.classes()).toContain('bg-[var(--bg-field)]');
    expect(formTrigger.classes()).toContain('border-[var(--border-interactive)]');
    expect(formTrigger.classes()).toContain('ring-0');

    const defaultSizeTrigger = wrapper.find('[data-testid="form-select-default-size"]');
    expect(defaultSizeTrigger.classes()).toContain('h-9');
    expect(defaultSizeTrigger.classes()).toContain('px-3');
    expect(defaultSizeTrigger.classes()).toContain('pe-3');
    expect(defaultSizeTrigger.classes()).toContain('gap-2');
    expect(defaultSizeTrigger.classes()).not.toContain('pe-[11px]');
    expect(defaultSizeTrigger.classes()).not.toContain('pe-9');
    expect(defaultSizeTrigger.classes()).not.toContain('md:text-sm');
    expect(defaultSizeTrigger.classes()).not.toContain('ring');

    const modalTrigger = wrapper.find('[data-testid="modal-select-menu"]');
    expect(modalTrigger.element.tagName).toBe('BUTTON');
    expect(modalTrigger.attributes('data-slot')).toBe('base');
    expect(modalTrigger.attributes('aria-haspopup')).toBe('listbox');
    expect(modalTrigger.classes()).toContain('h-9');
    expect(modalTrigger.classes()).toContain('min-h-9');
    expect(modalTrigger.classes()).toContain('px-3');
    expect(modalTrigger.classes()).toContain('pe-3');
    expect(modalTrigger.classes()).toContain('gap-2');
    expect(modalTrigger.classes()).not.toContain('px-[11px]');
    expect(modalTrigger.classes()).not.toContain('pe-8');
    expect(modalTrigger.classes()).toContain('bg-[var(--bg-field)]');
    expect(modalTrigger.classes()).toContain('border-[var(--border-interactive)]');
    expect(modalTrigger.classes()).toContain('ring-0');

    const pageTrigger = wrapper.find('[data-testid="page-select-menu"]');
    expect(pageTrigger.element.tagName).toBe('BUTTON');
    expect(pageTrigger.attributes('data-slot')).toBe('base');
    expect(pageTrigger.attributes('aria-haspopup')).toBe('listbox');
    expect(pageTrigger.classes()).toContain('h-8');
    expect(pageTrigger.classes()).toContain('min-h-8');
    expect(pageTrigger.classes()).toContain('px-3');
    expect(pageTrigger.classes()).toContain('pe-3');
    expect(pageTrigger.classes()).toContain('gap-2');
    expect(pageTrigger.classes()).not.toContain('px-[11px]');
    expect(pageTrigger.classes()).not.toContain('pe-8');
    expect(pageTrigger.classes()).toContain('bg-[var(--bg-field)]');
    expect(pageTrigger.classes()).toContain('border-[var(--color-border-subtle)]');
    expect(pageTrigger.classes()).toContain('ring-0');

    // 2. Open <USelect> (FORM_SELECT_UI -> z-[120]) and select an option
    formTrigger.element.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    await flushPromises();
    await nextTick();
    let contentEl = document.body.querySelector<HTMLElement>('[data-slot="content"][data-state="open"]');
    expect(contentEl).not.toBeNull();
    expect(contentEl?.className).toContain('z-[120]');
    const memOption = Array.from(document.body.querySelectorAll<HTMLElement>('[role="option"]')).find(
      (opt) => opt.textContent?.trim() === 'Memory',
    );
    expect(memOption).toBeDefined();
    memOption?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    await flushPromises();
    expect((wrapper.vm as unknown as { drawerVal: string }).drawerVal).toBe('mem');

    // 3. Open <USelectMenu> (MODAL_SELECT_UI -> z-[130]) and select an option
    (modalTrigger.element as HTMLElement).click();
    await flushPromises();
    await nextTick();
    contentEl = document.body.querySelector<HTMLElement>('[data-slot="content"][data-state="open"]');
    expect(contentEl).not.toBeNull();
    expect(contentEl?.className).toContain('z-[130]');
    const auditOption = Array.from(document.body.querySelectorAll<HTMLElement>('[role="option"]')).find(
      (opt) => opt.textContent?.trim() === 'Audit Only',
    );
    expect(auditOption).toBeDefined();
    auditOption?.click();
    await flushPromises();
    expect((wrapper.vm as unknown as { modalVal: string }).modalVal).toBe('audit');

    // 4. Open <USelectMenu> (PAGE_SELECT_UI -> z-[60]) and select an option
    (pageTrigger.element as HTMLElement).click();
    await flushPromises();
    await nextTick();
    contentEl = document.body.querySelector<HTMLElement>('[data-slot="content"][data-state="open"]');
    expect(contentEl).not.toBeNull();
    expect(contentEl?.className).toContain('z-[60]');
    const onlineOption = Array.from(document.body.querySelectorAll<HTMLElement>('[role="option"]')).find(
      (opt) => opt.textContent?.trim() === 'Online Only',
    );
    expect(onlineOption).toBeDefined();
    onlineOption?.click();
    await flushPromises();
    expect((wrapper.vm as unknown as { pageVal: string }).pageVal).toBe('online');

    wrapper.unmount();
  });

  it('ui-switch preserves native checkbox toggling semantics and disabled guard inside switch-card', async () => {
    const SwitchHarness = defineComponent({
      setup() {
        const mfaRequired = ref(false);
        const lockedFlag = ref(true);
        return { mfaRequired, lockedFlag };
      },
      template: `
        <div>
          <label class="switch-card" for="mfa-toggle">
            <span>Require MFA</span>
            <input id="mfa-toggle" v-model="mfaRequired" type="checkbox" class="ui-switch" data-testid="mfa-switch" />
          </label>
          <label class="switch-card" for="locked-toggle">
            <span>Locked Policy</span>
            <input id="locked-toggle" v-model="lockedFlag" type="checkbox" class="ui-switch" disabled data-testid="locked-switch" />
          </label>
        </div>
      `,
    });

    const wrapper = mount(SwitchHarness, { attachTo: document.body });
    const mfaInput = wrapper.find<HTMLInputElement>('[data-testid="mfa-switch"]');
    const lockedInput = wrapper.find<HTMLInputElement>('[data-testid="locked-switch"]');

    expect(mfaInput.element.type).toBe('checkbox');
    expect(mfaInput.classes()).toContain('ui-switch');
    expect(mfaInput.element.checked).toBe(false);

    await mfaInput.setValue(true);
    expect(mfaInput.element.checked).toBe(true);
    expect((wrapper.vm as unknown as { mfaRequired: boolean }).mfaRequired).toBe(true);

    await mfaInput.setValue(false);
    expect(mfaInput.element.checked).toBe(false);

    expect(lockedInput.element.disabled).toBe(true);
    expect(lockedInput.element.checked).toBe(true);
    (lockedInput.element as HTMLElement).click();
    await nextTick();
    expect(lockedInput.element.checked).toBe(true);

    wrapper.unmount();
  });

  it('input-unit-group and input-secret-group support bound values, focus management, and secret reveal toggling', async () => {
    const GroupHarness = defineComponent({
      setup() {
        const ttlDays = ref<number | string>(30);
        const apiSecret = ref('tok_sample_value');
        const reveal = ref(false);
        return { ttlDays, apiSecret, reveal };
      },
      template: `
        <div class="config-container">
          <div class="input-unit-group is-compact" data-testid="unit-group">
            <input id="ttl-days" v-model="ttlDays" type="number" class="input" data-testid="unit-input" />
            <span class="input-unit-addon" data-testid="unit-addon">days</span>
          </div>

          <div class="input-secret-group" data-testid="secret-group">
            <input
              id="secret-val"
              v-model="apiSecret"
              :type="reveal ? 'text' : 'password'"
              class="input font-mono"
              data-testid="secret-input"
            />
            <button
              type="button"
              class="input-secret-btn"
              :aria-label="reveal ? 'Hide secret' : 'Reveal secret'"
              :aria-pressed="reveal"
              data-testid="secret-toggle"
              @click="reveal = !reveal"
            >
              Toggle
            </button>
          </div>
        </div>
      `,
    });

    const wrapper = mount(GroupHarness, { attachTo: document.body });
    const unitInput = wrapper.find<HTMLInputElement>('[data-testid="unit-input"]');
    const unitAddon = wrapper.find('[data-testid="unit-addon"]');
    const secretInput = wrapper.find<HTMLInputElement>('[data-testid="secret-input"]');
    const secretToggle = wrapper.find<HTMLButtonElement>('[data-testid="secret-toggle"]');

    expect(wrapper.find('.config-container').exists()).toBe(true);
    expect(wrapper.find('[data-testid="unit-group"]').classes()).toContain('is-compact');
    expect(unitAddon.text()).toBe('days');

    unitInput.element.focus();
    expect(document.activeElement).toBe(unitInput.element);
    await unitInput.setValue('90');
    expect((wrapper.vm as unknown as { ttlDays: number | string }).ttlDays).toBe(90);

    expect(secretInput.element.type).toBe('password');
    expect(secretToggle.attributes('aria-pressed')).toBe('false');
    expect(secretToggle.attributes('aria-label')).toBe('Reveal secret');

    await secretToggle.trigger('click');
    expect(secretInput.element.type).toBe('text');
    expect(secretToggle.attributes('aria-pressed')).toBe('true');
    expect(secretToggle.attributes('aria-label')).toBe('Hide secret');

    secretInput.element.focus();
    expect(document.activeElement).toBe(secretInput.element);

    wrapper.unmount();
  });

  it('UI v4.2 Wave E1 enforces 4px-grid presets in selectUi and shared common/layout component DOM contracts', async () => {
    for (const preset of [FORM_SELECT_UI, MODAL_SELECT_UI, PAGE_SELECT_UI]) {
      expect(preset.base).toContain('px-3');
      expect(preset.base).toContain('pe-3');
      expect(preset.base).toContain('gap-2');
      expect(preset.base).not.toContain('px-[11px]');
      expect(preset.base).not.toContain('pe-[11px]');
      expect(preset.base).not.toContain('gap-1.5');
      expect(preset.base).not.toContain('pe-8');
    }

    // CopyButton size ladder >= 24x24 WCAG 2.2 AA (44px mobile touch targets on < 768px)
    const copyXs = mount(CopyButton, { props: { value: 'id-1', size: 'xs' } });
    expect(copyXs.classes()).toEqual(
      expect.arrayContaining(['min-h-6', 'min-w-6', 'h-6', 'px-1.5', 'gap-1', 'max-md:h-11', 'max-md:min-h-11', 'max-md:min-w-11']),
    );
    copyXs.unmount();

    const copySm = mount(CopyButton, { props: { value: 'id-2', size: 'sm' } });
    expect(copySm.classes()).toEqual(
      expect.arrayContaining(['h-7', 'min-w-7', 'px-2', 'gap-1', 'max-md:h-11', 'max-md:min-h-11', 'max-md:min-w-11']),
    );
    copySm.unmount();

    const copyMd = mount(CopyButton, { props: { value: 'id-3', size: 'md' } });
    expect(copyMd.classes()).toEqual(
      expect.arrayContaining(['h-8', 'min-w-8', 'px-2.5', 'gap-1', 'max-md:h-11', 'max-md:min-h-11', 'max-md:min-w-11']),
    );
    copyMd.unmount();

    const copyLabeledMd = mount(CopyButton, { props: { value: 'id-4', size: 'md', label: 'Copy Logs' } });
    expect(copyLabeledMd.classes()).toEqual(
      expect.arrayContaining(['h-8', 'min-w-8', 'px-2.5', 'max-md:h-11', 'max-md:min-h-11']),
    );
    expect(copyLabeledMd.classes()).not.toContain('max-md:min-w-11');
    copyLabeledMd.unmount();

    // SlideOverDrawer 4px/8px grid, flex-wrap footer, and icon-btn close target (32px desktop / 44px mobile)
    const drawer = mount(SlideOverDrawer, {
      props: { open: true, title: 'Grid Check' },
      slots: {
        footer: '<button type="button" class="btn btn-primary">Save</button>',
      },
      attachTo: document.body,
    });
    await nextTick();
    const drawerHeader = document.body.querySelector<HTMLElement>('.drawer-panel > header');
    const drawerHeaderActions = drawerHeader?.querySelector<HTMLElement>(':scope > div:last-child');
    const drawerCloseBtn = document.body.querySelector<HTMLButtonElement>('.drawer-panel button[aria-label="Close drawer"]');
    const drawerBody = document.body.querySelector<HTMLElement>('.drawer-panel > div');
    const drawerFooter = document.body.querySelector<HTMLElement>('.drawer-panel > footer');
    expect(drawerHeader?.className).toContain('px-6');
    expect(drawerHeader?.className).toContain('py-4');
    expect(drawerHeaderActions?.className).toContain('gap-2');
    expect(drawerCloseBtn?.classList.contains('btn-sm')).toBe(true);
    expect(drawerCloseBtn?.classList.contains('icon-btn')).toBe(true);
    expect(drawerCloseBtn?.classList.contains('max-md:h-11')).toBe(true);
    expect(drawerCloseBtn?.classList.contains('max-md:w-11')).toBe(true);
    expect(drawerBody?.className).toContain('px-6');
    expect(drawerFooter?.className).toContain('flex-wrap');
    expect(drawerFooter?.className).toContain('gap-2');
    expect(drawerFooter?.className).toContain('px-6');
    drawer.unmount();

    // StepUpTotpModal 40px OTP input (44px mobile), flex-wrap actions, z-[140] preserved
    const stepUp = mount(StepUpTotpModal, {
      props: { open: true, actionSummary: 'Rotate key', targetId: 'k-1' },
      attachTo: document.body,
    });
    await nextTick();
    const otpInput = document.body.querySelector<HTMLInputElement>('#step-up-totp-code');
    const stepUpBackdrop = document.body.querySelector<HTMLElement>('.stepup-backdrop');
    const stepUpClose = document.body.querySelector<HTMLButtonElement>('button[aria-label="Cancel step-up verification"]');
    const stepUpActions = document.body.querySelector<HTMLElement>('.stepup-backdrop form > div:last-child');
    expect(stepUpBackdrop?.className).toContain('z-[140]');
    expect(otpInput?.className).toContain('h-10');
    expect(otpInput?.className).toContain('max-md:h-11');
    expect(otpInput?.className).not.toContain('h-[42px]');
    expect(stepUpClose?.classList.contains('icon-btn')).toBe(true);
    expect(stepUpActions?.className).toContain('flex-wrap');
    expect(stepUpActions?.className).toContain('gap-2');
    stepUp.unmount();

    // GlobalContextSelector, TopHud, NotificationCenterPopover, AppSidebar, TerminalBottomDock
    vi.spyOn(globalThis, 'fetch').mockImplementation(() =>
      Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-e1' } })),
    );
    const auth = useAuthStore();
    auth.setSession('tok-admin', {
      id: 'u-adm',
      email: 'adm@local',
      display_name: 'Admin',
      role: 'admin',
      workspace_id: 'ws-1',
      totp_enabled: true,
    });
    const app = useAppStore();
    const router = createAppRouter(createMemoryHistory());
    await router.push('/hosts');
    await router.isReady();

    app.availableClusters = [{ id: 'cls-1', name: 'prod' }];
    const ctxSel = mount(GlobalContextSelector, { global: { plugins: [ui] } });
    const clusterSel = ctxSel.find('#hud-cluster-select');
    const nsSel = ctxSel.find('#hud-namespace-select');
    expect(clusterSel.classes()).toContain('h-8');
    expect(clusterSel.classes()).toContain('min-h-8');
    expect(clusterSel.classes()).not.toContain('h-[30px]');
    expect(nsSel.classes()).toContain('h-8');
    expect(nsSel.classes()).toContain('min-h-8');
    expect(nsSel.classes()).not.toContain('h-[30px]');
    ctxSel.unmount();
    app.availableClusters = [];

    const hud = mount(TopHud, { global: { plugins: [router, ui] } });
    const themeBtn = hud.find('button[aria-label="Switch to light theme"], button[aria-label="Switch to dark theme"]');
    expect(themeBtn.classes()).toEqual(expect.arrayContaining(['h-8', 'w-8', 'max-md:h-11', 'max-md:w-11']));
    const bellBtn = hud.find('button[aria-label="Open notifications"]');
    expect(bellBtn.classes()).toEqual(expect.arrayContaining(['h-8', 'w-8', 'max-md:h-11', 'max-md:w-11']));
    await bellBtn.trigger('click');
    await flushPromises();
    const popoverHeaderActions = document.body.querySelector<HTMLElement>('[aria-label="Notification Center"] header > div:last-child');
    const refreshBellBtn = document.body.querySelector<HTMLButtonElement>('button[aria-label="Refresh notifications"]');
    expect(popoverHeaderActions?.className).toContain('gap-2');
    expect(refreshBellBtn?.classList.contains('icon-btn')).toBe(true);
    hud.unmount();

    app.alertCount = 3;
    const notif = mount(NotificationCenterPopover, { global: { plugins: [router, ui] } });
    const notifBell = notif.find('button[aria-label="Open notifications"]');
    expect(notifBell.classes()).toEqual(expect.arrayContaining(['h-8', 'w-auto', 'px-2', 'max-md:h-11', 'max-md:px-3']));
    notif.unmount();
    app.alertCount = 0;

    app.sidebarCollapsed = true;
    const sidebar = mount(AppSidebar, { global: { plugins: [router, ui] } });
    const collapseBtn = sidebar.find('.collapse-btn');
    expect(collapseBtn.classes()).toContain('icon-btn');
    const collapsedWsBtn = sidebar.find('button[aria-label="Expand sidebar to switch workspace"]');
    expect(collapsedWsBtn.classes()).toEqual(expect.arrayContaining(['h-9', 'w-[36px]']));
    sidebar.unmount();

    // Uncollapsed AppSidebar workspace selector preserves static PAGE_SELECT_UI slots + 44px mobile touch target
    app.sidebarCollapsed = false;
    const expandedSidebar = mount(AppSidebar, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await nextTick();
    const wsSelect = expandedSidebar.find('#sidebar-workspace-select');
    expect(wsSelect.classes()).toEqual(
      expect.arrayContaining(['h-8', 'min-h-8', 'max-md:h-11', 'max-md:min-h-11', 'px-3', 'pe-3']),
    );
    const wsTrailing = wsSelect.find('[data-slot="trailing"]');
    expect(wsTrailing.exists()).toBe(true);
    expect(wsTrailing.classes()).toContain('static');
    expect(wsTrailing.classes()).not.toContain('absolute');
    expandedSidebar.unmount();

    // RbacAccessTab mobile .m-meta <USelect> enforces 44px mobile target and static trailing slot
    const rbacWrap = mount(RbacAccessTab, {
      props: {
        members: [
          {
            workspace_id: 'ws-1',
            user_id: 'u-1',
            email: 'op@local',
            display_name: 'Operator',
            role: 'operator',
            is_active: true,
            totp_enabled: true,
            created_at: '2026-12-07T00:00:00Z',
          },
        ],
        telegramMembers: [],
        apiKeys: [],
        loading: false,
        error: null,
      },
      global: { plugins: [ui] },
    });
    await nextTick();
    const mobileRoleSelect = rbacWrap.find('.m-meta [data-slot="base"]');
    expect(mobileRoleSelect.exists()).toBe(true);
    expect(mobileRoleSelect.classes()).toEqual(
      expect.arrayContaining(['h-8', 'min-h-8', 'max-md:h-11', 'max-md:min-h-11']),
    );
    expect(mobileRoleSelect.find('[data-slot="trailing"]').classes()).toContain('static');
    rbacWrap.unmount();

    const termStore = useTerminalStore();
    termStore.tabs = [
      {
        id: 't-1',
        kind: 'pty',
        title: 'node-01',
        subtitle: 'root@node-01',
        wsUrl: 'ws://localhost/ws/pty',
        status: 'connected',
        error: null,
        exitCode: null,
        remainingSecs: 600,
        defaultTimeoutSecs: 600,
        idleResetOnActivity: true,
        reconnecting: false,
      },
    ];
    termStore.activeTabId = 't-1';
    termStore.dockMode = 'open';
    const dock = mount(TerminalBottomDock);
    await nextTick();
    expect(dock.find('[data-testid="dock-softkey-ctrl-c"]').classes()).toContain('dock-softkey');
    expect(dock.findAll('.dock-icon-btn').length).toBeGreaterThanOrEqual(2);
    expect(dock.find('.dock-tab-close').exists()).toBe(true);
    dock.unmount();
  });

  it('AppSidebar sign-out icon button carries 44x44px (<768px) mobile touch classes in both collapsed and expanded footer states', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(() =>
      Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-sidebar-44' } })),
    );

    const auth = useAuthStore();
    auth.setSession('tok-admin', {
      id: 'u-adm',
      email: 'adm@local',
      display_name: 'Admin',
      role: 'admin',
      workspace_id: 'ws-1',
      totp_enabled: true,
    });
    const app = useAppStore();
    const router = createAppRouter(createMemoryHistory());
    await router.push('/hosts');
    await router.isReady();

    app.sidebarCollapsed = true;
    app.mobileSidebarOpen = false;
    const collapsedSidebar = mount(AppSidebar, { global: { plugins: [router, ui] } });
    const collapsedSignOut = collapsedSidebar.find('button[aria-label="Sign out"]');
    expect(collapsedSignOut.exists()).toBe(true);
    expect(collapsedSignOut.classes()).toEqual(
      expect.arrayContaining([
        'btn',
        'btn-ghost',
        'btn-xs',
        'icon-btn',
        'max-md:w-11',
        'max-md:min-w-11',
        'max-md:h-11',
        'max-md:min-h-11',
      ]),
    );
    collapsedSidebar.unmount();

    app.sidebarCollapsed = false;
    const expandedSidebar = mount(AppSidebar, { global: { plugins: [router, ui] } });
    const expandedSignOut = expandedSidebar.find('button[aria-label="Sign out"]');
    expect(expandedSignOut.exists()).toBe(true);
    expect(expandedSignOut.classes()).toEqual(
      expect.arrayContaining([
        'btn',
        'btn-ghost',
        'btn-xs',
        'max-md:w-11',
        'max-md:min-w-11',
        'max-md:h-11',
        'max-md:min-h-11',
      ]),
    );
    expandedSidebar.unmount();
  });

  it('UI v5 AppSidebar stacks user identity above compact role tag so Platform Admin never truncates against sign-out', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(() =>
      Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-sidebar-v5' } })),
    );

    const auth = useAuthStore();
    auth.setSession('tok-admin', {
      id: 'u-adm',
      email: 'adm@local',
      display_name: 'Platform Admin',
      role: 'admin',
      workspace_id: 'ws-1',
      totp_enabled: true,
    });
    const app = useAppStore();
    app.sidebarCollapsed = false;
    app.mobileSidebarOpen = false;
    const router = createAppRouter(createMemoryHistory());
    await router.push('/');
    await router.isReady();

    const sidebar = mount(AppSidebar, { global: { plugins: [router, ui] } });
    const identityCol = sidebar.find('[data-testid="sidebar-user-identity"]');
    expect(identityCol.exists()).toBe(true);
    expect(identityCol.classes()).toContain('flex-col');
    expect(identityCol.text()).toContain('Platform Admin');
    const roleTag = sidebar.find('[data-testid="sidebar-user-role"]');
    expect(roleTag.exists()).toBe(true);
    expect(roleTag.text()).toBe('admin');
    expect(roleTag.classes()).not.toContain('badge');
    sidebar.unmount();
  });

  it('ClusterModal renders .mode-seg segmented tracks and .check-row switch row', async () => {
    const auth = useAuthStore();
    auth.setSession('tok-admin', {
      id: 'u-adm',
      email: 'adm@local',
      display_name: 'Admin',
      role: 'admin',
      workspace_id: 'ws-1',
      totp_enabled: true,
    });

    const clusterModal = mount(ClusterModal, {
      props: {
        open: true,
        hosts: [
          {
            id: 'node-01',
            hostname: 'k8s-edge-01',
            ip_address: '198.51.100.10',
            status: 'online',
            tunnel_connected: true,
            runtime_kind: 'kubernetes',
            agent_version: '0.4.0',
            cpu_pct: 12,
            memory_pct: 34,
            disk_pct: 20,
            last_heartbeat: '2026-12-08T00:00:00Z',
          } as never,
        ],
        cluster: {
          id: 'cluster-01',
          name: 'edge-k8s',
          kind: 'kubernetes',
          connection_mode: 'agent_tunnel',
          auth_mode: 'in_cluster_sa',
          relay_node_id: 'node-01',
          api_endpoint: 'https://kubernetes.default.svc:443',
          has_credentials: true,
          aws_region: null,
          eks_cluster_name: null,
          status: 'healthy',
          checked_at: null,
          last_error: null,
          created_at: '2026-12-08T00:00:00Z',
          updated_at: '2026-12-08T00:00:00Z',
        },
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    const modeGroups = document.body.querySelectorAll('[data-testid="cluster-form"] .segmented-control.mode-seg');
    expect(modeGroups).toHaveLength(2);
    expect(modeGroups[0]?.querySelectorAll('.segmented-btn')).toHaveLength(2);
    expect(modeGroups[1]?.querySelectorAll('.segmented-btn')).toHaveLength(3);

    const directBtn = document.body.querySelector<HTMLButtonElement>('[data-testid="cluster-mode-direct"]');
    expect(directBtn?.classList.contains('is-active')).toBe(false);
    directBtn?.click();
    await nextTick();
    expect(directBtn?.classList.contains('is-active')).toBe(true);
    expect(document.body.querySelector('[data-testid="cluster-auth-in_cluster_sa"]')).toBeNull();

    const clearCredsRow = document.body.querySelector<HTMLLabelElement>('[data-testid="cluster-form"] label.check-row');
    expect(clearCredsRow).not.toBeNull();
    const clearCredsSwitch = clearCredsRow?.querySelector<HTMLInputElement>('input[type="checkbox"].ui-switch');
    expect(clearCredsSwitch).not.toBeNull();
    expect(clearCredsSwitch?.checked).toBe(false);
    clearCredsSwitch?.click();
    await nextTick();
    expect(clearCredsSwitch?.checked).toBe(true);
    clusterModal.unmount();
  });

  it('THEME_MODE and READINESS_STATUS enforce typed enum contracts, invalid-value fallbacks, and idempotent state updates', async () => {
    expect(THEME_MODE).toEqual({ DARK: 'dark', LIGHT: 'light' });
    expect(READINESS_STATUS).toEqual({
      READY: 'ready',
      NOT_READY: 'not_ready',
      UNKNOWN: 'unknown',
    });

    try {
      // Adversarial: unknown persisted theme in localStorage falls back cleanly to THEME_MODE.DARK
      localStorage.setItem('k8sagents_theme', 'solarized-invalid');
      const app = useAppStore();
      app.initTheme();
      expect(app.theme).toBe(THEME_MODE.DARK);
      expect(document.documentElement.getAttribute('data-theme')).toBe(THEME_MODE.DARK);
      expect(document.documentElement.classList.contains(THEME_MODE.DARK)).toBe(true);
      expect(document.documentElement.classList.contains(THEME_MODE.LIGHT)).toBe(false);

      // Idempotent repeated setTheme + toggleTheme cycle
      app.setTheme(THEME_MODE.LIGHT);
      app.setTheme(THEME_MODE.LIGHT);
      expect(app.theme).toBe(THEME_MODE.LIGHT);
      expect(document.documentElement.getAttribute('data-theme')).toBe(THEME_MODE.LIGHT);
      expect(document.documentElement.classList.contains(THEME_MODE.LIGHT)).toBe(true);
      expect(document.documentElement.classList.contains(THEME_MODE.DARK)).toBe(false);
      expect(localStorage.getItem('k8sagents_theme')).toBe(THEME_MODE.LIGHT);

      app.toggleTheme();
      expect(app.theme).toBe(THEME_MODE.DARK);
      expect(localStorage.getItem('k8sagents_theme')).toBe(THEME_MODE.DARK);
    } finally {
      document.documentElement.removeAttribute('data-theme');
      document.documentElement.classList.remove(THEME_MODE.DARK, THEME_MODE.LIGHT);
    }

    // Real-boundary + adversarial /readyz payloads
    const fetchMock = vi.spyOn(globalThis, 'fetch');
    fetchMock
      .mockResolvedValueOnce(
        jsonRes({
          status: READINESS_STATUS.READY,
          checks: { postgres: 'ok', tunnel_hub: 'ok' },
          stale: false,
          checked_at: '2026-12-08T06:00:00Z',
        }),
      )
      .mockResolvedValueOnce(
        jsonRes(
          {
            status: READINESS_STATUS.NOT_READY,
            checks: { postgres: 'ok', tunnel_hub: 'not_ready' },
            stale: true,
            checked_at: null,
          },
          503,
        ),
      )
      .mockResolvedValueOnce(jsonRes({ status: 'unexpected_value' }, 200))
      .mockResolvedValueOnce(jsonRes({ status: 'unexpected_value' }, 503))
      .mockResolvedValueOnce(new Response('not-json', { status: 502 }))
      .mockRejectedValueOnce(new Error('network down'));

    const readyRes = await apiClient.checkReadiness();
    expect(readyRes.status).toBe(READINESS_STATUS.READY);
    expect(readyRes.postgres).toBe('ok');

    const notReadyRes = await apiClient.checkReadiness();
    expect(notReadyRes.status).toBe(READINESS_STATUS.NOT_READY);
    expect(notReadyRes.stale).toBe(true);

    const unknownOkRes = await apiClient.checkReadiness();
    expect(unknownOkRes.status).toBe(READINESS_STATUS.READY);

    const unknownErrRes = await apiClient.checkReadiness();
    expect(unknownErrRes.status).toBe(READINESS_STATUS.NOT_READY);

    const malformedRes = await apiClient.checkReadiness();
    expect(malformedRes.status).toBe(READINESS_STATUS.UNKNOWN);
    expect(malformedRes.postgres).toBe(READINESS_STATUS.UNKNOWN);

    const networkErrRes = await apiClient.checkReadiness();
    expect(networkErrRes.status).toBe(READINESS_STATUS.UNKNOWN);
  });
});
