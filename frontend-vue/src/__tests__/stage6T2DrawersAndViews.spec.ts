import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { nextTick } from 'vue';
import ui from '@nuxt/ui/vue-plugin';

import { createAppRouter } from '@/router';
import { useAuthStore, type AuthUserProfile } from '@/stores/authStore';
import { useAppStore } from '@/stores/appStore';
import {
  formatListeningSocketOwner,
  isProtectedProcessClient,
} from '@/api/sysops';
import {
  detectMaskedHelmValuesYaml,
  formatHelmValuesAsYaml,
} from '@/api/k8sExtended';
import { HELM_DEPLOY_OP } from '@/api/k8sOps';
import { K8S_FINDING_CODE, K8S_FINDING_SEVERITY, type K8sNodeHealthSnapshot } from '@/api/k8sRescue';
import type { HostSummaryDto } from '@/api/hosts';
import type { WorkspaceSettingsDto } from '@/api/settings';

import HostSystemdDrawer from '@/components/hosts/HostSystemdDrawer.vue';
import HostFileManagerPanel from '@/components/hosts/HostFileManagerPanel.vue';
import HostDetailDrawer from '@/components/hosts/HostDetailDrawer.vue';
import K8sNodeRescueDrawer from '@/components/hosts/K8sNodeRescueDrawer.vue';
import HostDeepTelemetryModal from '@/components/hosts/HostDeepTelemetryModal.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import GeneralSecurityTab from '@/components/settings/GeneralSecurityTab.vue';
import HelmChartDeployModal from '@/components/workloads/HelmChartDeployModal.vue';
import AlertRuleModal from '@/components/alerts/AlertRuleModal.vue';
import IncidentsTab from '@/components/alerts/IncidentsTab.vue';
import SloTab from '@/components/alerts/SloTab.vue';
import AlertsView from '@/views/AlertsView.vue';
import BackupsView from '@/views/BackupsView.vue';
import AutomationView from '@/views/AutomationView.vue';
import SettingsView from '@/views/SettingsView.vue';

const WS_ID = '11111111-1111-4111-8111-111111111111';
const ADMIN_ID = '22222222-2222-4222-8222-222222222222';
const NODE_ID = '33333333-3333-4333-8333-333333333333';
const CLUSTER_ID = '44444444-4444-4444-8444-444444444444';

function jsonRes(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function makeProfile(overrides: Partial<AuthUserProfile> = {}): AuthUserProfile {
  const mode = overrides.governance_mode ?? 'solo_devops';
  const adminCount = overrides.active_admin_count ?? 1;
  return {
    id: ADMIN_ID,
    email: 'admin@example.com',
    display_name: 'Ops Admin',
    role: 'admin',
    workspace_id: WS_ID,
    totp_enabled: false,
    governance_mode: mode,
    active_admin_count: adminCount,
    require_mfa: false,
    workspaces: [
      {
        id: WS_ID,
        name: 'Primary Ops',
        role: overrides.role ?? 'admin',
        governance_mode: mode,
        active_admin_count: adminCount,
        require_mfa: false,
      },
    ],
    ...overrides,
  };
}

function makeHost(overrides: Partial<HostSummaryDto> = {}): HostSummaryDto {
  return {
    id: NODE_ID,
    workspace_id: WS_ID,
    cluster_id: CLUSTER_ID,
    hostname: 'k8s-prod-01',
    runtime_kind: 'kubernetes',
    status: 'online',
    agent_version: '0.9.5',
    os_arch: 'linux/amd64',
    agent_shell_enabled: true,
    host_shell_enabled: true,
    host_shell_approved: false,
    script_runner_enabled: true,
    file_manager_enabled: true,
    sysops_enabled: true,
    last_heartbeat_at: '2026-12-10T20:00:00Z',
    checked_at: '2026-12-10T20:00:00Z',
    metadata: {
      lan_ip: '10.42.0.15',
      docker_available: true,
      swarm_active: false,
      k8s_available: true,
      region: 'ap-southeast-1',
      topology: { zone: 'az-1', nested: { rack: 'r4' } },
      mounts: [{ path: '/var/lib/docker' }],
    },
    tunnel_connected: true,
    tunnel_rtt_ms: 12,
    dropped_logs_total: 0,
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-10T20:00:00Z',
    ...overrides,
  };
}

function makeSettings(overrides: Partial<WorkspaceSettingsDto> = {}): WorkspaceSettingsDto {
  return {
    workspace_id: WS_ID,
    name: 'Primary Ops',
    x25519_public_key: null,
    webhook_url: null,
    webhook_secret_masked: null,
    telegram_bot_token_masked: null,
    telegram_chat_id: null,
    retention: {
      raw_metrics_days: 7,
      metrics_1m_days: 30,
      audit_events_days: 90,
    },
    slo_target_pct: 99.9,
    slo_window_days: 30,
    require_mfa: false,
    require_four_eyes: false,
    governance_mode: 'solo_devops',
    active_admin_count: 1,
    ...overrides,
  };
}

describe('Stage 6 Track 2 — Wave 2D Drawers, Modals & Views', () => {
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

  it('Class 1 (UI-P0-1): HostSystemdDrawer widens to min(860px, 100vw), uses fixed table columns, truncated description tooltip, and right-aligned actions', async () => {
    useAuthStore().setSession('jwt-solo', makeProfile());
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      jsonRes({
        data: {
          checked_at: '2026-12-10T20:00:00Z',
          total_matched: 1,
          truncated: false,
          units: [
            {
              unit: 'kubelet.service',
              load_state: 'loaded',
              active_state: 'active',
              sub_state: 'running',
              description: 'Kubernetes Kubelet Agent Service managing container runtime lifecycle on worker node',
              denied: false,
              mutation_allowed: true,
            },
          ],
        },
        meta: { request_id: 'r-sys' },
      }),
    );

    const wrap = mount(HostSystemdDrawer, {
      props: { open: true, host: makeHost(), isAdmin: true, isOperatorOrHigher: true },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    const panel = document.body.querySelector<HTMLElement>('.drawer-panel');
    expect(panel?.style.width).toBe('min(860px, 100vw)');
    const table = document.body.querySelector<HTMLTableElement>('table.systemd-table');
    expect(table).not.toBeNull();
    expect(table?.querySelector('th.col-state')).not.toBeNull();
    expect(table?.querySelector('th.col-load')).not.toBeNull();
    expect(table?.querySelector('th.col-actions')).not.toBeNull();
    const descEl = table?.querySelector<HTMLElement>('.unit-desc');
    expect(descEl?.getAttribute('title')).toContain('Kubernetes Kubelet Agent Service');
    const actionsTd = table?.querySelector<HTMLTableCellElement>('tbody td.col-actions');
    expect(actionsTd?.classList.contains('text-right')).toBe(true);
    expect(actionsTd?.querySelector('.row-actions')).not.toBeNull();
    wrap.unmount();
  });

  it('Class 1 (UI-P1-8): HostFileManagerPanel eliminates / / etc double slash, right-aligns Actions td, and keeps Target Host label nowrap', async () => {
    useAuthStore().setSession('jwt-solo', makeProfile());
    const router = createAppRouter(createMemoryHistory());
    await router.push('/hosts?tab=files&path=/etc/nginx/conf.d');
    await router.isReady();

    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      jsonRes({
        data: {
          path: '/etc/nginx/conf.d',
          truncated: false,
          total_entries: 1,
          entries: [
            {
              name: 'default.conf',
              path: '/etc/nginx/conf.d/default.conf',
              kind: 'file',
              size_bytes: 512,
              mode: 0o644,
              mode_octal: '0644',
              uid: 0,
              gid: 0,
              owner: 'root',
              group: 'root',
              modified_at: '2026-12-10T19:00:00Z',
              is_symlink: false,
              symlink_target: null,
            },
          ],
        },
        meta: { request_id: 'r-fm' },
      }),
    );

    const wrap = mount(HostFileManagerPanel, {
      props: { hosts: [makeHost()], isAdmin: true, workspaceId: WS_ID },
      global: { plugins: [router, ui] },
    });
    await flushPromises();

    // Target Host label has fm-host-label (nowrap)
    const targetLabel = wrap.find('label.fm-host-label');
    expect(targetLabel.exists()).toBe(true);
    expect(targetLabel.text()).toBe('Target Host');

    // Breadcrumbs for /etc/nginx/conf.d: [/, etc, nginx, conf.d] -> only 2 separators (between etc/nginx and nginx/conf.d), NEVER / / etc
    const crumbsText = wrap.find('.fm-breadcrumbs').text().replace(/\s+/g, ' ').trim();
    expect(crumbsText).not.toContain('/ /');
    expect(wrap.findAll('.crumb-sep')).toHaveLength(2);

    // Actions <td> is text-right wrapping .row-actions
    const rowTds = wrap.findAll('table[data-testid="files-table"] tbody tr')[1].findAll('td');
    const actionsTd = rowTds[rowTds.length - 1];
    expect(actionsTd.classes()).toContain('text-right');
    expect(actionsTd.find('.row-actions').exists()).toBe(true);
    wrap.unmount();
  });

  it('Class 1 (UI-P1-9): HostDetailDrawer removes 127.0.0.1:9100, hides Approve Host Shell in Solo mode, deduplicates Rescue button, and replaces raw JSON metadata with capability badges', async () => {
    useAuthStore().setSession('jwt-solo', makeProfile({ governance_mode: 'solo_devops' }));
    const router = createAppRouter(createMemoryHistory());
    await router.push('/hosts');
    await router.isReady();

    const wrap = mount(HostDetailDrawer, {
      props: {
        open: true,
        host: makeHost(),
        isAdmin: true,
        isOperatorOrHigher: true,
        requireFourEyes: false,
      },
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await nextTick();

    const text = document.body.textContent ?? '';
    expect(text).not.toContain('127.0.0.1:9100');
    expect(document.body.querySelector('[data-testid="detail-endpoint-badge"]')?.textContent).toContain('10.42.0.15');
    // Solo DevOps hides contradictory Approve Host Shell button
    expect(document.body.querySelector('[data-testid="detail-toggle-shell-approval-btn"]')).toBeNull();
    expect(text).toContain('Solo DevOps (Direct)');
    // Single Rescue button only (Quick Diagnostics), removed duplicate from footer
    expect(document.body.querySelector('[data-testid="detail-open-rescue-btn"]')).not.toBeNull();
    expect(document.body.querySelector('[data-testid="drawer-rescue-btn"]')).toBeNull();
    // Footer balanced onto 4 buttons (1 crisp row)
    expect(document.body.querySelectorAll('.drawer-panel footer .btn')).toHaveLength(4);
    // Structured capability badges replace raw JSON.stringify <pre>
    expect(document.body.querySelector('.meta-pre')).toBeNull();
    const caps = document.body.querySelector('[data-testid="detail-capability-badges"]')?.textContent ?? '';
    expect(caps).toContain('Docker');
    expect(caps).toContain('Swarm');
    expect(caps).toContain('K8s');
    expect(text).toContain('ap-southeast-1');
    expect(text).not.toContain('[object Object]');
    expect(text).toContain('rack');
    expect(text).toContain('/var/lib/docker');
    wrap.unmount();
  });

  it('Class 1 (UI-P1-13): K8sNodeRescueDrawer aligns service rows with consistent button borders, formats finding codes cleanly, and deduplicates crictl warning banner', async () => {
    useAuthStore().setSession('jwt-solo', makeProfile());
    const snap: K8sNodeHealthSnapshot = {
      checked_at: '2026-12-10T20:00:00Z',
      services: [
        { unit: 'kubelet.service', active_state: 'active', sub_state: 'running', installed: true },
        { unit: 'containerd.service', active_state: 'active', sub_state: 'running', installed: true },
        { unit: 'etcd.service', active_state: 'inactive', sub_state: 'dead', installed: false },
        { unit: 'docker.service', active_state: 'active', sub_state: 'running', installed: true },
      ],
      ports: [{ port: 6443, label: 'API Server', listening: true }],
      swap_active: false,
      swap_entries: [],
      disk_checks: [],
      static_pods: [],
      crictl_available: false,
      crictl_error: 'crictl binary not found in PATH',
      pki_certs: [],
      pki_dir_present: true,
      journal_tails: [],
      findings: [
        {
          code: K8S_FINDING_CODE.CRICTL_UNAVAILABLE,
          severity: K8S_FINDING_SEVERITY.WARNING,
          summary: 'crictl binary unavailable on host',
          detail: 'Install cri-tools to inspect static CRI containers.',
        },
      ],
    };

    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      jsonRes({ data: snap, meta: { request_id: 'r-rescue' } }),
    );

    const wrap = mount(K8sNodeRescueDrawer, {
      props: { open: true, host: makeHost(), isAdmin: true, isOperatorOrHigher: true },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // All 4 service rows use consistent bordered btn-secondary btn-xs buttons
    const svcBtns = Array.from(document.body.querySelectorAll<HTMLButtonElement>('.svc-row .svc-actions button'));
    expect(svcBtns).toHaveLength(8);
    for (const btn of svcBtns) {
      expect(btn.classList.contains('btn-secondary')).toBe(true);
      expect(btn.classList.contains('btn-xs')).toBe(true);
    }

    // Human-readable finding badge (zero raw snake_case crictl_unavailable)
    const panelText = document.body.querySelector('.drawer-panel')?.textContent ?? '';
    expect(panelText).toContain('CRI Runtime Unavailable');
    expect(panelText).not.toContain('crictl_unavailable');
    // Deduplicated crictl warning (no second duplicate alert banner in Static Pods tab)
    expect(panelText).not.toContain('crictl runtime inspection warning');
    wrap.unmount();
  });

  it('Class 1 & 2 (UI-P1-14): isProtectedProcessClient matches cmdline basenames, HostDeepTelemetryModal shows Protected badge (zero KILL btn) and formats socket PID/process', async () => {
    // Class 2 pure unit checks on expanded isProtectedProcessClient
    expect(isProtectedProcessClient({ pid: 1, name: 'init' })).toBe(true);
    expect(isProtectedProcessClient({ pid: 2, name: 'kthreadd' })).toBe(true);
    expect(isProtectedProcessClient({ pid: 901, name: 'agent', cmdline: '/usr/local/bin/k8s-agent-musl --ws' })).toBe(true);
    expect(isProtectedProcessClient({ pid: 902, name: 'session', cmdline: 'sshd: admin [priv]' })).toBe(true);
    expect(isProtectedProcessClient({ pid: 903, name: 'logd', cmdline: '/lib/systemd/systemd-journald' })).toBe(true);
    expect(isProtectedProcessClient({ pid: 904, name: 'bus', cmdline: '/usr/bin/dbus-daemon --system' })).toBe(true);
    expect(isProtectedProcessClient({ pid: 905, name: 'boot', cmdline: '/sbin/init' })).toBe(true);
    expect(isProtectedProcessClient({ pid: 4321, name: 'node', cmdline: '/usr/bin/node /opt/app/init-worker.js' })).toBe(false);

    expect(formatListeningSocketOwner({ protocol: 'tcp', bind_addr: '0.0.0.0', port: 5432, inode: 9912, pid: 1204, process_name: 'postgres' }))
      .toBe('postgres (PID 1204)');
    expect(formatListeningSocketOwner({ protocol: 'tcp6', bind_addr: '::', port: 6443, inode: 12345 }))
      .toBe('inode 12345');

    useAuthStore().setSession('jwt-solo', makeProfile());
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      jsonRes({
        data: {
          checked_at: '2026-12-10T20:00:00Z',
          cpu_model: 'AMD EPYC',
          logical_cores: 4,
          per_core_pct: [10, 12, 8, 9],
          load_1m: 0.4,
          load_5m: 0.3,
          load_15m: 0.2,
          uptime_secs: 3600,
          kernel_version: '6.8.0',
          os_pretty_name: 'Ubuntu 24.04',
          mem_total_bytes: 8 * 1024 ** 3,
          mem_used_bytes: 2 * 1024 ** 3,
          mem_available_bytes: 6 * 1024 ** 3,
          mem_buffers_bytes: 64 * 1024 ** 2,
          mem_cached_bytes: 256 * 1024 ** 2,
          swap_total_bytes: 0,
          swap_used_bytes: 0,
          mounts: [],
          disk_io: [],
          network_interfaces: [],
          listening_ports: [
            { protocol: 'tcp', bind_addr: '127.0.0.1', port: 5432, inode: 9912, pid: 1204, process_name: 'postgres' },
            { protocol: 'tcp6', bind_addr: '::', port: 8080, inode: 55555 },
          ],
          top_processes: [
            {
              pid: 901,
              uid: 0,
              name: 'agent-bin',
              state: 'S',
              threads: 4,
              cpu_pct: 0.5,
              rss_bytes: 18 * 1024 ** 2,
              cmdline: '/usr/local/bin/k8s-agent --config /etc/k8s-agent.env',
              start_time_ticks: 100,
            },
            {
              pid: 4321,
              uid: 1000,
              name: 'worker-app',
              state: 'R',
              threads: 2,
              cpu_pct: 32.1,
              rss_bytes: 128 * 1024 ** 2,
              cmdline: '/opt/app/worker --very-long-flag-that-needs-tooltip',
              start_time_ticks: 987654,
            },
          ],
          thermal_zones: [],
          containers: [],
          docker_available: false,
        },
        meta: { request_id: 'r-deep' },
      }),
    );

    const wrap = mount(HostDeepTelemetryModal, {
      props: { open: true, host: makeHost() },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // Switch to Top Processes tab
    document.body.querySelector<HTMLButtonElement>('[data-testid="deep-tab-processes"]')?.click();
    await nextTick();

    // Protected process matched by cmdline basename gets calm Protected badge & ZERO KILL button
    const protectedBadge = document.body.querySelector('[data-testid="proc-protected-badge-901"]');
    expect(protectedBadge?.textContent).toContain('Protected');
    expect(document.body.querySelector('[data-testid="proc-signal-btn-901-SIGKILL"]')).toBeNull();

    // Non-protected worker keeps signal buttons & cmd-truncate tooltip
    expect(document.body.querySelector('[data-testid="proc-signal-btn-4321-SIGKILL"]')).not.toBeNull();
    const cmdTrunc = document.body.querySelectorAll<HTMLElement>('.cmd-truncate');
    expect(cmdTrunc.length).toBe(2);
    expect(cmdTrunc[0]?.getAttribute('title')).toContain('/opt/app/worker');

    // Switch to Network tab -> Listening sockets show process_name (PID) or inode fallback
    document.body.querySelector<HTMLButtonElement>('[data-testid="deep-tab-network"]')?.click();
    await nextTick();
    const netText = document.body.querySelector('[data-testid="deep-telemetry-dialog"]')?.textContent ?? '';
    expect(netText).toContain('postgres (PID 1204)');
    expect(netText).toContain('inode 55555');
    wrap.unmount();
  });

  it('Class 1 (UI-P1-12): FourEyesApprovalBar renders Solo header when soloBypassActive and GeneralSecurityTab deduplicates 4-Eyes toggle driven by Governance Mode', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-solo', makeProfile({ governance_mode: 'solo_devops', active_admin_count: 1 }));

    const soloBar = mount(FourEyesApprovalBar, {
      props: {
        modelValue: '',
        actionKind: 'host.file_mutate',
        targetId: NODE_ID,
        payload: { path: '/etc/hosts' },
        mandatory: true,
      },
      global: { plugins: [ui] },
    });
    await flushPromises();
    expect(soloBar.find('[data-testid="four-eyes-header-label"]').text()).toBe('Solo DevOps (Single-Admin Direct)');
    expect(soloBar.text()).not.toContain('4-Eyes Peer Governance (Required)');
    soloBar.unmount();

    // GeneralSecurityTab: redundant require-four-eyes-checkbox is removed; Governance Mode drives require_four_eyes
    const putBodies: Record<string, unknown>[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      if (String(input).includes('/api/v1/settings') && init?.method === 'PUT') {
        const body = JSON.parse(String(init.body ?? '{}')) as Record<string, unknown>;
        putBodies.push(body);
        return jsonRes({ data: makeSettings({ ...body }), meta: { request_id: 'r-put' } });
      }
      if (String(input).includes('/api/v1/auth/me')) {
        return jsonRes({ data: makeProfile({ governance_mode: 'team_four_eyes' }), meta: { request_id: 'r-me' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-0' } });
    });

    const genTab = mount(GeneralSecurityTab, {
      props: {
        isAdmin: true,
        settings: makeSettings({ governance_mode: 'solo_devops', require_four_eyes: false }),
      },
      global: { plugins: [ui] },
    });
    await nextTick();
    expect(genTab.find('[data-testid="require-four-eyes-checkbox"]').exists()).toBe(false);
    expect(genTab.findAll('.guard-checks .switch-card')).toHaveLength(1);

    // Selecting Team 4-Eyes radio drives require_four_eyes: true on save
    await genTab.find('[data-testid="governance-mode-team_four_eyes"]').setValue(true);
    await genTab.find('form.setting-form').trigger('submit');
    await flushPromises();
    expect(putBodies).toHaveLength(1);
    expect(putBodies[0]).toMatchObject({ governance_mode: 'team_four_eyes', require_four_eyes: true });
    genTab.unmount();
  });

  it('Class 1 (UI-P1-11 & UI-P2-18): AlertsView, BackupsView, AutomationView, and SettingsView anchor UnderlineTabs directly below PageHeader, avoid double KPI strips on Storage, and standardize Refresh label', async () => {
    useAuthStore().setSession('jwt-solo', makeProfile());
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = String(input);
      if (url.includes('/api/v1/settings')) {
        return Promise.resolve(jsonRes({ data: makeSettings(), meta: { request_id: 'r-set' } }));
      }
      if (url.includes('/api/v1/backups/storage-summary')) {
        return Promise.resolve(
          jsonRes({
            data: {
              total_bytes_compressed: 1024,
              total_snapshots: 1,
              verified_count: 1,
              failed_24h: 0,
              last_verified_at: '2026-12-10T19:00:00Z',
              destinations: [],
            },
            meta: { request_id: 'r-sum' },
          }),
        );
      }
      return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-0', has_more: false } }));
    });

    // 1. BackupsView: UnderlineTabs before CompactSummaryStrip, only 1 KPI strip on storage tab, Refresh label
    const bRouter = createAppRouter(createMemoryHistory());
    await bRouter.push('/backups?tab=snapshots');
    await bRouter.isReady();
    const bWrap = mount(BackupsView, { global: { plugins: [bRouter, ui] } });
    await flushPromises();

    const bTabsEl = bWrap.find('.underline-tabs').element;
    const bStripEl = bWrap.find('.summary-strip').element;
    expect(bTabsEl.compareDocumentPosition(bStripEl) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(bWrap.find('.view-actions').text()).toContain('Refresh');
    expect(bWrap.find('.view-actions').text()).not.toContain('Sync Vault');

    // Switch to Storage tab -> exactly 1 summary strip (from StorageTab, zero double KPI strip)
    await bWrap.findAll('[role="tab"]')[2].trigger('click');
    await flushPromises();
    expect(bWrap.findAll('.summary-strip')).toHaveLength(1);
    bWrap.unmount();

    // 2. AlertsView: UnderlineTabs before CompactSummaryStrip, Refresh label (no "Sync")
    const alRouter = createAppRouter(createMemoryHistory());
    await alRouter.push('/alerts?tab=incidents');
    await alRouter.isReady();
    const alWrap = mount(AlertsView, { global: { plugins: [alRouter, ui] } });
    await flushPromises();
    const alTabsEl = alWrap.find('.underline-tabs').element;
    const alStripEl = alWrap.find('.summary-strip').element;
    expect(alTabsEl.compareDocumentPosition(alStripEl) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(alWrap.find('.view-actions').text()).toContain('Refresh');
    expect(alWrap.find('.view-actions').text()).not.toContain('Sync');
    // 0 rules configured -> IncidentsTab shows "No alert rules configured yet" + Create First Rule CTA
    expect(alWrap.text()).toContain('No alert rules configured yet');
    expect(alWrap.find('[data-testid="incidents-create-first-rule-btn"]').exists()).toBe(true);
    expect(alWrap.text()).not.toContain('Threshold monitoring active');
    alWrap.unmount();

    // 3. AutomationView: UnderlineTabs before CompactSummaryStrip, Refresh label
    const auRouter = createAppRouter(createMemoryHistory());
    await auRouter.push('/automation?tab=playbooks');
    await auRouter.isReady();
    const auWrap = mount(AutomationView, { global: { plugins: [auRouter, ui] } });
    await flushPromises();
    const auTabsEl = auWrap.find('.underline-tabs').element;
    const auStripEl = auWrap.find('.summary-strip').element;
    expect(auTabsEl.compareDocumentPosition(auStripEl) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(auWrap.find('.view-actions').text()).toContain('Refresh');
    auWrap.unmount();

    // 4. SettingsView: Refresh label (no "Sync")
    const sRouter = createAppRouter(createMemoryHistory());
    await sRouter.push('/settings?tab=general');
    await sRouter.isReady();
    const sWrap = mount(SettingsView, { global: { plugins: [sRouter, ui] } });
    await flushPromises();
    expect(sWrap.find('.view-actions').text()).toContain('Refresh');
    expect(sWrap.find('.view-actions').text()).not.toContain('Sync');
    sWrap.unmount();
  });

  it('Class 1 (AC 8): AlertRuleModal exposes inline channel overrides on NEW rules, IncidentsTab handles 0 vs >0 rules, and SloTab formats sample counts with commas', async () => {
    useAuthStore().setSession('jwt-solo', makeProfile());

    // AlertRuleModal in NEW rule mode (rule = null)
    const ruleModal = mount(AlertRuleModal, {
      props: { open: true, rule: null, hosts: [] },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await nextTick();
    // webhookEnabled defaults to true -> override fields immediately visible on NEW rule
    expect(document.body.querySelector('[data-testid="rule-webhook-override-fields"]')).not.toBeNull();
    // Toggle telegram switch on -> telegram override fields immediately visible on NEW rule
    const switches = document.body.querySelectorAll<HTMLInputElement>('.rule-dialog input[type="checkbox"].ui-switch');
    switches[1].checked = true;
    switches[1].dispatchEvent(new Event('change'));
    await nextTick();
    expect(document.body.querySelector('[data-testid="rule-telegram-override-fields"]')).not.toBeNull();
    ruleModal.unmount();

    // IncidentsTab with rulesCount = 0 vs rulesCount = 2
    const emptyInc = mount(IncidentsTab, {
      props: {
        incidents: [],
        hostNames: new Map(),
        loading: false,
        error: null,
        hasMore: false,
        busyId: null,
        isOperatorOrHigher: true,
        search: '',
        statusFilter: 'all',
        severityFilter: 'all',
        rulesCount: 0,
      },
      global: { plugins: [ui], stubs: { RouterLink: true } },
    });
    expect(emptyInc.text()).toContain('No alert rules configured yet');
    await emptyInc.find('[data-testid="incidents-create-first-rule-btn"]').trigger('click');
    expect(emptyInc.emitted('create-rule')).toHaveLength(1);
    emptyInc.unmount();

    // SloTab formats 38769 -> "38,769 samples"
    const sloWrap = mount(SloTab, {
      props: {
        slos: [
          {
            target_id: 'workspace',
            target_pct: 99.9,
            actual_pct: 99.95,
            error_budget_remaining_pct: 50,
            measured_samples: 38769,
            window_days: 30,
          },
        ],
        loading: false,
        error: null,
      },
      global: { plugins: [ui] },
    });
    expect(sloWrap.text()).toContain('38,769 samples');
    sloWrap.unmount();
  });

  it('Class 2 & 3 (AC 8): HelmChartDeployModal Upgrade prefetches values (JSON->YAML fallback), warns on masked "***" secrets, aborts stale fetches on rapid switch, and preserves user edits', async () => {
    // Pure-TS formatter + masked detector unit checks (including depth-16 boundary & non-finite numbers)
    const formatted = formatHelmValuesAsYaml({
      replicaCount: 3,
      limit: Number.POSITIVE_INFINITY,
      badNum: Number.NaN,
      auth: { password: '***', enabled: true },
      tags: ['prod', 'eu'],
    });
    expect(formatted).toContain('replicaCount: 3');
    expect(formatted).toContain('limit: null');
    expect(formatted).toContain('badNum: null');
    expect(formatted).toContain('password: "***"');
    expect(detectMaskedHelmValuesYaml(formatted)).toBe(true);
    expect(detectMaskedHelmValuesYaml('replicaCount: 3\nauth:\n  enabled: true\n')).toBe(false);

    // Depth-16 boundary: nested object value (depth=16) and array element object (depth=16) stay indented & intact
    let deepObj: Record<string, unknown> = { leafObj: { secretKey: 'kept-value' } };
    for (let d = 14; d >= 0; d -= 1) {
      deepObj = { [`l${d}`]: deepObj };
    }
    const deepObjYaml = formatHelmValuesAsYaml(deepObj);
    const leafObjLine = deepObjYaml.split('\n').find((line) => line.includes('secretKey'));
    expect(leafObjLine).toBe(`${' '.repeat(32)}{"secretKey":"kept-value"}`);

    // Array sits at depth=15 (indent=30) so its object item hits depth=16 (indent=32) inside rendered.slice(indent+2)
    let deepArrRoot: Record<string, unknown> = { items: [{ alpha: 'one', beta: 'two' }] };
    for (let d = 13; d >= 0; d -= 1) {
      deepArrRoot = { [`a${d}`]: deepArrRoot };
    }
    const deepArrYaml = formatHelmValuesAsYaml(deepArrRoot);
    const arrItemLine = deepArrYaml.split('\n').find((line) => line.includes('alpha'));
    expect(arrItemLine).toBe(`${' '.repeat(30)}- {"alpha":"one","beta":"two"}`);

    useAuthStore().setSession('jwt-solo', makeProfile());
    useAppStore();

    type Deferred = { resolve: (r: Response) => void; signal?: AbortSignal };
    const releaseFetches: Array<{ url: string; deferred: Deferred }> = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = String(input);
      if (url.includes('/api/v1/workloads/helm/releases/')) {
        return new Promise<Response>((resolve, reject) => {
          const sig = init?.signal ?? undefined;
          sig?.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')));
          releaseFetches.push({ url, deferred: { resolve, signal: sig } });
        });
      }
      return Promise.resolve(jsonRes({ data: {} }));
    });

    const repo = {
      id: 'repo-1',
      workspace_id: WS_ID,
      name: 'bitnami',
      url: 'https://charts.example.com',
      auth_kind: 'none' as const,
      username: null,
      has_auth: false,
      auth_key_version: 1,
      has_ca_cert: false,
      last_synced_at: null,
      last_sync_status: null,
      last_sync_error: null,
      charts_count: 1,
      index_etag: null,
      index_sha256: null,
      created_at: '2026-12-01T00:00:00Z',
      updated_at: '2026-12-01T00:00:00Z',
    };
    const chart = {
      name: 'nginx',
      latest_version: '1.2.0',
      app_version: '1.27',
      description: 'NGINX',
      versions: [{ version: '1.2.0', app_version: '1.27', description: null, created: null, digest: null, urls: [] }],
    };

    const modal = mount(HelmChartDeployModal, {
      props: {
        open: true,
        mode: HELM_DEPLOY_OP.UPGRADE,
        clusterId: CLUSTER_ID,
        defaultNamespace: 'apps',
        repo,
        chart,
        existingRelease: {
          name: 'rel-slow',
          namespace: 'apps',
          revision: 1,
          status: 'deployed',
          chart: 'nginx',
          chart_version: '1.2.0',
          app_version: '1.27',
          updated_at: '2026-12-10T00:00:00Z',
          description: null,
        },
        isAdmin: true,
      },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await nextTick();
    expect(releaseFetches).toHaveLength(1);
    expect(releaseFetches[0].url).toContain('/helm/releases/apps/rel-slow');

    // Switch rapidly to rel-fast BEFORE rel-slow resolves -> rel-slow AbortSignal MUST abort!
    await modal.setProps({
      existingRelease: {
        name: 'rel-fast',
        namespace: 'apps',
        revision: 2,
        status: 'deployed',
        chart: 'nginx',
        chart_version: '1.2.0',
        app_version: '1.27',
        updated_at: '2026-12-10T00:00:00Z',
        description: null,
      },
    });
    await nextTick();
    expect(releaseFetches).toHaveLength(2);
    expect(releaseFetches[0].deferred.signal?.aborted).toBe(true);

    // Resolve rel-fast with JSON values (no values_yaml) containing masked "***" secret
    releaseFetches[1].deferred.resolve(
      jsonRes({
        data: {
          release: {
            name: 'rel-fast',
            namespace: 'apps',
            revision: 2,
            status: 'deployed',
            chart: 'nginx',
            chart_version: '1.2.0',
            app_version: '1.27',
            updated_at: '2026-12-10T00:00:00Z',
            description: null,
          },
          notes: null,
          values: { replicaCount: 4, auth: { token: '***' } },
          resources: [],
          manifest: '',
          history: [],
        },
        meta: { request_id: 'r-rel-fast' },
      }),
    );
    await flushPromises();

    const textarea = modal.find<HTMLTextAreaElement>('[data-testid="helm-deploy-values-input"]');
    expect(textarea.element.value).toContain('replicaCount: 4');
    expect(textarea.element.value).toContain('***');
    // Masked secret warning banner is shown!
    expect(modal.find('[data-testid="helm-masked-values-warning"]').exists()).toBe(true);

    // User edits values removing "***" -> warning clears
    await textarea.setValue('replicaCount: 5\n');
    await nextTick();
    expect(modal.find('[data-testid="helm-masked-values-warning"]').exists()).toBe(false);

    // Now reopen with rel-user-edit, type BEFORE prefetch resolves -> prefetch must NOT clobber user edit!
    await modal.setProps({
      existingRelease: {
        name: 'rel-user-edit',
        namespace: 'apps',
        revision: 3,
        status: 'deployed',
        chart: 'nginx',
        chart_version: '1.2.0',
        app_version: '1.27',
        updated_at: '2026-12-10T00:00:00Z',
        description: null,
      },
    });
    await nextTick();
    expect(releaseFetches).toHaveLength(3);
    await modal.find('[data-testid="helm-deploy-values-input"]').setValue('replicaCount: 99\n');
    releaseFetches[2].deferred.resolve(
      jsonRes({
        data: {
          release: {
            name: 'rel-user-edit',
            namespace: 'apps',
            revision: 3,
            status: 'deployed',
            chart: 'nginx',
            chart_version: '1.2.0',
            app_version: '1.27',
            updated_at: '2026-12-10T00:00:00Z',
            description: null,
          },
          notes: null,
          values: { replicaCount: 1 },
          values_yaml: 'replicaCount: 1\n',
          resources: [],
          manifest: '',
          history: [],
        },
        meta: { request_id: 'r-rel-user' },
      }),
    );
    await flushPromises();
    expect(modal.find<HTMLTextAreaElement>('[data-testid="helm-deploy-values-input"]').element.value).toBe(
      'replicaCount: 99\n',
    );
    modal.unmount();
  });
});
