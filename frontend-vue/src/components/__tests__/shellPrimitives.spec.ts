import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { defineComponent, h, nextTick } from 'vue';
import { useAuthStore } from '@/stores/authStore';
import { useAppStore } from '@/stores/appStore';

const TEST_WORKSPACE_ID = 'dddddddd-1111-2222-3333-444444444444';
import { createAppRouter } from '@/router';
import AppShell from '@/components/layout/AppShell.vue';
import CompactSummaryStrip from '@/components/common/CompactSummaryStrip.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import UnderlineTabs from '@/components/common/UnderlineTabs.vue';
import OperationalTable from '@/components/common/OperationalTable.vue';

describe('T013 Calm Operational Shell & Primitives', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    localStorage.clear();
    document.documentElement.removeAttribute('data-theme');
    document.body.innerHTML = '';
  });

  afterEach(() => {
    document.body.innerHTML = '';
  });

  it('renders 6px healthy dots, Teleport drawer focus restore, URL tabs, theme toggle, and table retry', async () => {
    const healthy = mount(StatusDot, { props: { status: 'online', label: 'Online' } });
    expect(healthy.find('.status-dot-6px.dot-success').exists()).toBe(true);
    expect(healthy.find('.badge').exists()).toBe(false);

    const degraded = mount(StatusDot, { props: { status: 'degraded', label: 'Degraded' } });
    expect(degraded.find('.badge.badge-amber').exists()).toBe(true);

    const offline = mount(StatusDot, { props: { status: 'offline', label: 'Offline' } });
    expect(offline.find('.badge.badge-rose').exists()).toBe(true);

    const app = useAppStore();
    app.initTheme();
    expect(app.theme).toBe('dark');
    app.toggleTheme();
    expect(document.documentElement.getAttribute('data-theme')).toBe('light');
    expect(localStorage.getItem('k8sagents_theme')).toBe('light');

    const router = createAppRouter(createMemoryHistory());
    await router.push('/hosts?tab=hosts');
    await router.isReady();

    const tabs = mount(UnderlineTabs, {
      props: {
        modelValue: 'hosts',
        tabs: [
          { id: 'hosts', label: 'Linux & Agent Nodes', count: 2 },
          { id: 'clusters', label: 'Clusters', count: 1 },
        ],
      },
      global: { plugins: [router] },
    });
    await tabs.findAll('[role="tab"]')[1].trigger('click');
    await flushPromises();
    expect(router.currentRoute.value.query.tab).toBe('clusters');

    const HostHarness = defineComponent({
      components: { SlideOverDrawer },
      data() {
        return { open: false };
      },
      render() {
        return h('div', [
          h(
            'button',
            {
              id: 'drawer-trigger',
              onClick: () => {
                this.open = true;
              },
            },
            'Inspect',
          ),
          h(
            SlideOverDrawer,
            {
              open: this.open,
              title: 'Host Diagnostics',
              onClose: () => {
                this.open = false;
              },
            },
            { default: () => h('p', 'Details') },
          ),
        ]);
      },
    });

    const drawerWrapper = mount(HostHarness, { attachTo: document.body });
    const trigger = drawerWrapper.find('#drawer-trigger').element as HTMLButtonElement;
    trigger.focus();
    await drawerWrapper.find('#drawer-trigger').trigger('click');
    await nextTick();

    expect(document.body.querySelector('.drawer-panel')).not.toBeNull();
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }));
    await nextTick();
    expect(document.body.querySelector('.drawer-panel')).toBeNull();
    expect(document.activeElement).toBe(trigger);
    drawerWrapper.unmount();

    const table = mount(OperationalTable, {
      props: {
        columns: [
          { key: 'hostname', label: 'Node' },
          { key: 'cpu', label: 'CPU', mono: true },
        ],
        rows: [{ id: '1', hostname: 'edge-01', cpu: '--' }],
      },
    });
    expect(table.find('table.operational-table').exists()).toBe(true);
    expect(table.find('.mobile-cards').exists()).toBe(true);
    expect(table.find('.mobile-cards').classes()).toContain('mobile-only');
    expect(table.find('.mobile-cards').classes()).not.toContain('is-cards-mode');
    await table.setProps({ viewMode: 'cards' });
    expect(table.find('table.operational-table').exists()).toBe(false);
    expect(table.find('.mobile-cards').classes()).toContain('is-cards-mode');
    expect(table.find('.mobile-cards').classes()).not.toContain('mobile-only');

    const errTable = mount(OperationalTable, {
      props: {
        columns: [{ key: 'hostname', label: 'Node' }],
        rows: [],
        error: 'Upstream timeout',
      },
    });
    expect(errTable.find('[role="alert"]').text()).toContain('Upstream timeout');
    await errTable.find('button').trigger('click');
    expect(errTable.emitted('retry')).toHaveLength(1);

    const emptyTable = mount(OperationalTable, {
      props: {
        columns: [{ key: 'hostname', label: 'Node' }],
        rows: [],
        emptyTitle: 'No hosts enrolled',
        emptyDescription: 'Issue an agent token to connect.',
      },
    });
    expect(emptyTable.find('.empty-panel').exists()).toBe(true);
    expect(emptyTable.find('.empty-icon-badge svg').exists()).toBe(true);
    expect(emptyTable.find('.empty-title').text()).toBe('No hosts enrolled');
    expect(emptyTable.find('.empty-desc').text()).toBe('Issue an agent token to connect.');
  });

  it('renders 2-group 8-link sidebar, 5-tab mobile bar, route-scoped GlobalContextSelector, and Ctrl+K CommandPaletteModal', async () => {
    const router = createAppRouter(createMemoryHistory());
    const auth = useAuthStore();
    auth.setSession('adm-jwt', {
      id: 'u-adm',
      email: 'adm@local',
      display_name: 'Admin',
      role: 'admin',
      workspace_id: TEST_WORKSPACE_ID,
      totp_enabled: true,
    });

    useAppStore().availableClusters = [{ id: 'cls-1', name: 'prod' }];

    await router.push('/workloads');
    await router.isReady();

    const wrapper = mount(AppShell, {
      global: { plugins: [router] },
      attachTo: document.body,
    });

    expect(wrapper.find('.brand-wordmark').text()).toContain('k8sagents-rust');
    const sidebarHrefs = wrapper
      .findAll('.app-sidebar .sidebar-link')
      .map((el) => el.attributes('href'));
    expect(sidebarHrefs).toEqual([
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

    const mobileLinks = wrapper.findAll('.mobile-bottom-bar a.mobile-bottom-link');
    const mobileHrefs = mobileLinks.map((el) => el.attributes('href'));
    expect(mobileHrefs).toEqual(['/', '/hosts', '/workloads', '/alerts']);

    const moreBtn = wrapper.find<HTMLButtonElement>('.mobile-bottom-bar button.mobile-bottom-link');
    expect(moreBtn.exists()).toBe(true);
    expect(moreBtn.text()).toContain('More');
    expect(moreBtn.classes()).not.toContain('is-active');

    expect(wrapper.find('.context-selector').exists()).toBe(true);
    expect(wrapper.find('.hud-breadcrumb-section').text()).toBe('Operations');
    expect(wrapper.find('.hud-breadcrumb-current').text()).toBe('Workloads');

    await router.push('/backups');
    await flushPromises();
    expect(wrapper.find('.context-selector').exists()).toBe(false);
    expect(wrapper.find('.mobile-bottom-bar button.mobile-bottom-link').classes()).toContain(
      'is-active',
    );

    for (const moreRoute of ['/logs', '/automation', '/settings']) {
      await router.push(moreRoute);
      await flushPromises();
      expect(wrapper.find('.mobile-bottom-bar button.mobile-bottom-link').classes()).toContain(
        'is-active',
      );
    }

    await router.push('/hosts');
    await flushPromises();
    expect(wrapper.find('.mobile-bottom-bar button.mobile-bottom-link').classes()).not.toContain(
      'is-active',
    );

    await moreBtn.trigger('click');
    await nextTick();
    expect(useAppStore().mobileSidebarOpen).toBe(true);
    expect(wrapper.find('.app-sidebar').classes()).toContain('is-mobile-open');
    useAppStore().closeMobileSidebar();
    await nextTick();

    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', ctrlKey: true }));
    await nextTick();
    const paletteInput = document.body.querySelector<HTMLInputElement>('#command-palette-input');
    expect(paletteInput).not.toBeNull();
    if (paletteInput) {
      paletteInput.value = 'Logs';
      paletteInput.dispatchEvent(new Event('input'));
    }
    await nextTick();
    expect(document.body.querySelectorAll('.palette-item').length).toBe(1);

    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }));
    await nextTick();
    expect(document.body.querySelector('#command-palette-input')).toBeNull();

    // Collapsed desktop sidebar still reveals labels when mobile drawer opens, and non-admin Settings routes to ?tab=security
    const app = useAppStore();
    app.toggleSidebar();
    await nextTick();
    expect(wrapper.find('.app-sidebar').classes()).toContain('is-collapsed');
    app.openMobileSidebar();
    await nextTick();
    expect(wrapper.find('.app-sidebar').classes()).not.toContain('is-collapsed');
    expect(wrapper.find('.app-sidebar .brand-wordmark').text()).toContain('k8sagents-rust');

    auth.setSession('op-jwt', {
      id: 'u-op',
      email: 'op@local',
      display_name: 'Operator',
      role: 'operator',
      workspace_id: TEST_WORKSPACE_ID,
      totp_enabled: false,
    });
    await nextTick();
    const opHrefs = wrapper.findAll('.app-sidebar .sidebar-link').map((el) => el.attributes('href'));
    expect(opHrefs).toHaveLength(13);
    expect(opHrefs[12]).toBe('/settings?tab=security');

    wrapper.unmount();
  });

  it('renders CompactSummaryStrip as a metric ledger omitting dots on neutral KPIs while showing semantic dots and links', async () => {
    const router = createAppRouter(createMemoryHistory());
    await router.push('/');
    await router.isReady();

    const strip = mount(CompactSummaryStrip, {
      props: {
        items: [
          { key: 'nodes', label: 'Nodes Online', value: '4 / 4', tone: 'success' },
          { key: 'cpu', label: 'Avg CPU', value: '38%', tone: 'neutral' },
          { key: 'mem', label: 'Avg Memory', value: '62%' },
          { key: 'warn', label: 'Degraded', value: 1, tone: 'warning', pill: true },
          { key: 'alerts', label: 'Firing Alerts', value: 2, tone: 'danger', pill: true, to: '/alerts' },
        ],
      },
      global: { plugins: [router] },
    });

    const cells = strip.findAll('.summary-item');
    expect(cells).toHaveLength(5);
    expect(strip.findAll('.summary-divider')).toHaveLength(0);

    // Semantic tones show status dot; neutral and undefined tones do not
    expect(cells[0].find('.status-dot-6px.dot-success').exists()).toBe(true);
    expect(cells[1].find('.status-dot-6px').exists()).toBe(false);
    expect(cells[2].find('.status-dot-6px').exists()).toBe(false);
    expect(cells[3].find('.status-dot-6px.dot-warning').exists()).toBe(true);
    expect(cells[3].find('.badge.badge-amber').text()).toBe('1');
    expect(cells[4].element.tagName).toBe('A');
    expect(cells[4].attributes('href')).toBe('/alerts');
    expect(cells[4].find('.status-dot-6px.dot-danger').exists()).toBe(true);
    expect(cells[4].find('.badge.badge-rose').text()).toBe('2');

    strip.unmount();
  });
});
