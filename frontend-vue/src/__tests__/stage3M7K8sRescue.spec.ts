import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { nextTick } from 'vue';
import ui from '@nuxt/ui/vue-plugin';
import {
  AGENT_ALLOWED_K8S_REMEDIATIONS,
  AGENT_ALLOWED_SYSTEMD_UNITS,
  FOUR_EYES_ACTION,
  K8S_CERT_STATUS,
  K8S_FINDING_CODE,
  K8S_FINDING_SEVERITY,
  K8S_REMEDIATION_KIND,
  PLAYBOOK_SYSTEMD_ACTIONS,
  STEP_UP_ACTION,
  buildHostSystemdStopApprovalHelper,
  buildK8sRescueApprovalHelper,
  doesK8sRemediationRequireFourEyes,
  isPermanentlyDeniedSystemdUnit,
  validateSystemdUnitName,
  type K8sNodeHealthSnapshot,
} from '@/api/k8sRescue';
import { ALLOWED_PLAYBOOK_COMMANDS, PLAYBOOK_COMMAND_KIND } from '@/api/automation';
import { createAppRouter } from '@/router';
import { useAuthStore } from '@/stores/authStore';
import AppShell from '@/components/layout/AppShell.vue';
import HostDetailDrawer from '@/components/hosts/HostDetailDrawer.vue';
import K8sNodeRescueDrawer from '@/components/hosts/K8sNodeRescueDrawer.vue';
import K8sRemediateModal from '@/components/hosts/K8sRemediateModal.vue';
import PlaybookEditorDrawer from '@/components/automation/PlaybookEditorDrawer.vue';

const WS_ID = 'aaaaaaaa-1111-4222-8333-444444444444';
const NODE_K8S_1 = '11111111-1111-4222-8333-444444444401';
const NODE_LINUX_2 = '11111111-1111-4222-8333-444444444402';
const APPROVAL_UUID = '99999999-aaaa-4bbb-8ccc-dddddddddddd';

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
  workspace_id: WS_ID,
  totp_enabled: true,
});

const makeHost = (
  id: string,
  hostname: string,
  opts: {
    runtime_kind?: 'kubernetes' | 'bare_metal';
    status?: 'online' | 'degraded' | 'offline';
    tunnel_connected?: boolean;
  } = {},
) => {
  const status = opts.status ?? 'online';
  const tunnelConnected = opts.tunnel_connected ?? status !== 'offline';
  return {
    id,
    workspace_id: WS_ID,
    cluster_id: null,
    hostname,
    runtime_kind: opts.runtime_kind ?? 'kubernetes',
    status,
    agent_version: '0.6.0',
    os_arch: 'linux/amd64',
    host_shell_enabled: false,
    last_heartbeat_at: tunnelConnected ? '2026-12-04T10:00:00Z' : null,
    checked_at: tunnelConnected ? '2026-12-04T10:00:00Z' : null,
    metadata: {},
    tunnel_connected: tunnelConnected,
    tunnel_rtt_ms: tunnelConnected ? 4 : null,
    dropped_logs_total: 0,
    created_at: '2026-12-04T00:00:00Z',
    updated_at: '2026-12-04T10:00:00Z',
  };
};

const makeSnapshot = (overrides: Partial<K8sNodeHealthSnapshot> = {}): K8sNodeHealthSnapshot => ({
  checked_at: '2026-12-04T10:05:00Z',
  services: [
    { unit: 'kubelet.service', active_state: 'failed', sub_state: 'failed', installed: true, detail: 'code=exited' },
    { unit: 'containerd.service', active_state: 'active', sub_state: 'running', installed: true, detail: null },
    { unit: 'etcd.service', active_state: 'active', sub_state: 'running', installed: true, detail: null },
    { unit: 'docker.service', active_state: 'inactive', sub_state: 'dead', installed: false, detail: null },
  ],
  ports: [
    { port: 6443, label: 'kube-apiserver', listening: true, error: null },
    { port: 2379, label: 'etcd', listening: true, error: null },
    { port: 10250, label: 'kubelet', listening: false, error: 'connection refused' },
  ],
  swap_active: true,
  swap_entries: [
    { filename: '/swapfile', swap_type: 'file', size_bytes: 2_147_483_648, used_bytes: 0, priority: -2 },
  ],
  disk_checks: [
    { path: '/var/lib/kubelet', total_bytes: 100_000_000_000, available_bytes: 12_000_000_000, used_pct: 88.0, pressure: true },
    { path: '/', total_bytes: 80_000_000_000, available_bytes: 60_000_000_000, used_pct: 25.0, pressure: false },
  ],
  static_pods: [
    { id: 'cri-kube-apiserver-1', name: 'kube-apiserver-k8s-01', namespace: 'kube-system', state: 'running', is_control_plane: true, created_at: '2026-12-04T08:00:00Z' },
    { id: 'cri-coredns-1', name: 'coredns-worker-1', namespace: 'kube-system', state: 'exited', is_control_plane: false, created_at: '2026-12-04T08:01:00Z' },
  ],
  crictl_available: true,
  crictl_error: null,
  pki_certs: [
    { file_name: 'apiserver.crt', subject: 'CN=kube-apiserver', not_after: '2026-12-10T00:00:00Z', days_remaining: 6, status: K8S_CERT_STATUS.CRITICAL },
    { file_name: 'apiserver-kubelet-client.crt', subject: 'CN=kube-apiserver-kubelet-client', not_after: '2027-06-01T00:00:00Z', days_remaining: 179, status: K8S_CERT_STATUS.OK },
    { file_name: 'front-proxy-client.crt', subject: 'CN=front-proxy-client', not_after: '2026-12-20T00:00:00Z', days_remaining: 16, status: K8S_CERT_STATUS.EXPIRING_SOON },
    { file_name: 'etcd/peer.crt', subject: 'CN=etcd-peer', not_after: '2026-11-01T00:00:00Z', days_remaining: -33, status: K8S_CERT_STATUS.EXPIRED },
  ],
  pki_dir_present: true,
  journal_tails: [
    { unit: 'kubelet.service', lines: ['kubelet initial tail line', 'token=[REDACTED] rejected'] },
  ],
  findings: [
    {
      code: K8S_FINDING_CODE.KUBELET_INACTIVE,
      severity: K8S_FINDING_SEVERITY.CRITICAL,
      summary: 'kubelet.service is inactive',
      detail: 'Port 10250 is not listening',
      suggested_action: { kind: K8S_REMEDIATION_KIND.RESTART_KUBELET },
    },
    {
      code: K8S_FINDING_CODE.PKI_CERT_EXPIRED,
      severity: K8S_FINDING_SEVERITY.CRITICAL,
      summary: 'etcd/peer.crt is expired',
      detail: 'Expired 33 days ago',
      suggested_action: { kind: K8S_REMEDIATION_KIND.RENEW_KUBEADM_CERTS, dry_run: false },
    },
  ],
  ...overrides,
});

function setDomInput(selector: string, value: string): void {
  const el = document.body.querySelector<HTMLInputElement | HTMLTextAreaElement>(selector);
  expect(el, `Missing input ${selector}`).not.toBeNull();
  if (!el) return;
  el.value = value;
  el.dispatchEvent(new Event('input', { bubbles: true }));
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
    .querySelector<HTMLFormElement>('.stepup-backdrop form')
    ?.dispatchEvent(new Event('submit', { cancelable: true }));
  await flushPromises();
}

async function openDropdownMenu(triggerEl: Element): Promise<HTMLElement[]> {
  triggerEl.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
  await flushPromises();
  await nextTick();
  return Array.from(document.body.querySelectorAll<HTMLElement>('[role="menuitem"]'));
}

async function openSelectMenuOptions(triggerEl: Element): Promise<HTMLElement[]> {
  (triggerEl as HTMLElement).click();
  await flushPromises();
  await nextTick();
  return Array.from(document.body.querySelectorAll<HTMLElement>('[role="option"]'));
}

async function openSelectOptions(triggerEl: Element): Promise<HTMLElement[]> {
  triggerEl.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
  await flushPromises();
  await nextTick();
  return Array.from(document.body.querySelectorAll<HTMLElement>('[role="option"]'));
}

describe('Stage 3 M7-C K8s Node Rescue Workbench & Playbook SystemdOp', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    localStorage.clear();
    sessionStorage.clear();
    document.body.innerHTML = '';
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    document.body.innerHTML = '';
  });

  it('Class 1: validates ValidatedUnitName + permanent denylist and builds exact M7-A canonical 4-Eyes JSON with explicit booleans', () => {
    expect(ALLOWED_PLAYBOOK_COMMANDS).toContain(PLAYBOOK_COMMAND_KIND.SYSTEMD_OP);
    expect(PLAYBOOK_SYSTEMD_ACTIONS).toEqual(['restart', 'start', 'status']);
    expect(AGENT_ALLOWED_K8S_REMEDIATIONS).toBe('AGENT_ALLOWED_K8S_REMEDIATIONS');
    expect(AGENT_ALLOWED_SYSTEMD_UNITS).toBe('AGENT_ALLOWED_SYSTEMD_UNITS');

    expect(validateSystemdUnitName('kubelet.service')).toBeNull();
    expect(validateSystemdUnitName('containerd.service')).toBeNull();
    expect(validateSystemdUnitName('worker@1.service')).toBeNull();

    for (const invalid of ['', '.', '-bad.service', '../etc/passwd', 'foo/bar.service', 'foo..bar.service']) {
      expect(validateSystemdUnitName(invalid)).not.toBeNull();
    }

    for (const denied of [
      'k8s-agent',
      'k8s-agent.service',
      'sshd.service',
      'SSHD@0.SOCKET',
      'ssh.service',
      'openssh-daemon.service',
      'openssh-server.service',
      'dbus.service',
      'reboot.target',
      'poweroff.target',
      'shutdown.service',
      'halt.service',
      'systemd-journald.service',
      'systemd-udevd',
    ]) {
      expect(isPermanentlyDeniedSystemdUnit(denied), `${denied} must be denied`).toBe(true);
      expect(validateSystemdUnitName(denied), `${denied} must fail validation`).not.toBeNull();
    }

    expect(doesK8sRemediationRequireFourEyes({ kind: K8S_REMEDIATION_KIND.RESTART_KUBELET })).toBe(false);
    expect(doesK8sRemediationRequireFourEyes({ kind: K8S_REMEDIATION_KIND.RESTART_CONTAINERD })).toBe(false);
    expect(doesK8sRemediationRequireFourEyes({ kind: K8S_REMEDIATION_KIND.DISABLE_SWAP })).toBe(false);
    expect(
      doesK8sRemediationRequireFourEyes({ kind: K8S_REMEDIATION_KIND.RENEW_KUBEADM_CERTS, dry_run: true }),
    ).toBe(false);
    expect(doesK8sRemediationRequireFourEyes({ kind: K8S_REMEDIATION_KIND.RESTART_ETCD })).toBe(true);
    expect(
      doesK8sRemediationRequireFourEyes({
        kind: K8S_REMEDIATION_KIND.PRUNE_DEAD_CONTAINERS,
        include_unused_images: false,
      }),
    ).toBe(true);
    expect(
      doesK8sRemediationRequireFourEyes({ kind: K8S_REMEDIATION_KIND.RENEW_KUBEADM_CERTS, dry_run: false }),
    ).toBe(true);

    const renewHelper = buildK8sRescueApprovalHelper(NODE_K8S_1, {
      kind: K8S_REMEDIATION_KIND.RENEW_KUBEADM_CERTS,
      dry_run: false,
    });
    expect(renewHelper.action_kind).toBe(FOUR_EYES_ACTION.K8S_RESCUE_REMEDIATE);
    expect(renewHelper.target_id).toBe(NODE_K8S_1);
    expect(renewHelper.canonical_json).toBe(
      JSON.stringify({
        action: { dry_run: false, kind: 'renew_kubeadm_certs' },
        node_id: NODE_K8S_1,
      }),
    );

    const pruneHelper = buildK8sRescueApprovalHelper(NODE_K8S_1, {
      kind: K8S_REMEDIATION_KIND.PRUNE_DEAD_CONTAINERS,
      include_unused_images: true,
    });
    expect(pruneHelper.canonical_json).toBe(
      JSON.stringify({
        action: { include_unused_images: true, kind: 'prune_dead_containers' },
        node_id: NODE_K8S_1,
      }),
    );

    const stopHelper = buildHostSystemdStopApprovalHelper(NODE_K8S_1, 'kubelet.service');
    expect(stopHelper.action_kind).toBe(FOUR_EYES_ACTION.HOST_SYSTEMD_STOP);
    expect(stopHelper.target_id).toBe(NODE_K8S_1);
    expect(stopHelper.canonical_json).toBe(
      JSON.stringify({
        action: 'stop',
        node_id: NODE_K8S_1,
        unit: 'kubelet.service',
      }),
    );
  });

  it('Class 2 & 3: opens K8sNodeRescueDrawer from HostsView menu and HostDetailDrawer (single drawer), inspects health, renders tabs + redacted Journald', async () => {
    useAuthStore().setSession('jwt-adm', makeUser('admin'));
    const router = createAppRouter(createMemoryHistory());
    await router.push('/hosts?tab=hosts');
    await router.isReady();

    let inspectCalls = 0;
    const journalQueries: string[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.endsWith(`/api/v1/hosts/${NODE_K8S_1}/k8s-rescue/inspect`) && method === 'POST') {
        inspectCalls += 1;
        return jsonRes({ data: makeSnapshot(), meta: { request_id: 'r-ins' } });
      }
      if (url.includes(`/api/v1/hosts/${NODE_K8S_1}/journal`) && method === 'GET') {
        journalQueries.push(url);
        return jsonRes({
          data: {
            node_id: NODE_K8S_1,
            hostname: 'k8s-node-01',
            unit: 'containerd.service',
            requested_lines: 100,
            lines: ['containerd shim started', 'Bearer [REDACTED] rejected'],
            output: 'containerd shim started\nBearer [REDACTED] rejected',
            detail: { unit: 'containerd.service', lines: 100 },
          },
          meta: { request_id: 'r-jrn' },
        });
      }
      if (url.includes('/api/v1/hosts')) {
        return jsonRes({
          data: [
            makeHost(NODE_K8S_1, 'k8s-node-01', { runtime_kind: 'kubernetes', status: 'degraded' }),
            makeHost(NODE_LINUX_2, 'linux-box-02', { runtime_kind: 'bare_metal', status: 'online' }),
          ],
          meta: { request_id: 'r-h' },
        });
      }
      if (url.includes('/api/v1/clusters')) {
        return jsonRes({ data: [], meta: { request_id: 'r-c' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const shell = mount(AppShell, { global: { plugins: [router, ui] }, attachTo: document.body });
    try {
      await flushPromises();

      // Rotate Token button untouched
      expect(shell.findAll('[data-testid="host-rotate-token-btn"]').length).toBeGreaterThan(0);

      // First dropdown menu item is "Rescue & Diagnostics"
      const menuTrigger = shell.find(`[data-testid="host-actions-menu-${NODE_K8S_1}"]`).element;
      const menuItems = await openDropdownMenu(menuTrigger);
      expect(menuItems[0]?.textContent).toContain('Rescue & Diagnostics');
      document.body.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
      await nextTick();

      // Open unified NodeCockpitDrawer via Inspect -> switch to K8s Rescue v2 tab (single drawer guarantee)
      const rows = shell.findAll('table.operational-table tbody tr');
      await rows[0].findAll('button').find((b) => b.text().trim() === 'Inspect')?.trigger('click');
      await nextTick();
      expect(document.body.querySelectorAll('.drawer-backdrop')).toHaveLength(1);
      expect(document.body.querySelector('[data-testid="node-cockpit-drawer"]')).not.toBeNull();

      document.body.querySelector<HTMLButtonElement>('[data-testid="cockpit-tab-k8s-rescue"]')?.click();
      await flushPromises();
      await nextTick();

      // Only one drawer open at z-[40] (single-drawer guarantee)
      expect(document.body.querySelectorAll('.drawer-backdrop')).toHaveLength(1);
      expect(inspectCalls).toBe(1);

      const drawerText = document.body.querySelector('.drawer-panel')?.textContent ?? '';
      expect(drawerText).toContain('kubelet');
      expect(drawerText).toContain('containerd');
      expect(drawerText).toContain('etcd');
      expect(drawerText).toContain(':6443');
      expect(drawerText).toContain(':2379');
      expect(drawerText).toContain(':10250');
      expect(drawerText).toContain('Swap ON');
      expect(drawerText).toContain('88.0%');
      expect(drawerText).toContain('kube-apiserver-k8s-01');

      // Switch to PKI Certs tab
      const segBtns = Array.from(document.body.querySelectorAll<HTMLButtonElement>('.drawer-panel .segmented-btn'));
      segBtns.find((b) => b.textContent?.includes('PKI Certs'))?.click();
      await nextTick();
      expect(document.body.querySelector('.drawer-panel')?.textContent).toContain('apiserver.crt');
      expect(document.body.querySelector('.drawer-panel')?.textContent).toContain('Expired');

      // Jump directly to containerd Journal via 4-cell service strip & verify z-[130] select portal
      document.body.querySelector<HTMLButtonElement>('[data-testid="svc-journal-btn-containerd"]')?.click();
      await flushPromises();
      await nextTick();

      expect(journalQueries.some((u) => u.includes('unit=containerd.service'))).toBe(true);
      expect(document.body.querySelector('.drawer-panel .redacted-chip')?.textContent).toBe('[REDACTED]');

      const linesTrigger = document.body.querySelector<HTMLElement>('[data-testid="journal-lines-select"]')!;
      const linesOpts = await openSelectMenuOptions(linesTrigger);
      expect(linesOpts.map((o) => o.textContent?.trim())).toEqual(['50 lines', '100 lines', '200 lines']);
      expect(document.body.querySelector('[data-slot="content"]')?.className).toContain('z-[130]');
      document.body.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
      await nextTick();
    } finally {
      shell.unmount();
    }
  });

  it('Class 2 & 3: executes Standard Step-Up, Mandatory 4-Eyes RenewKubeadmCerts (dry_run:false), Mandatory 4-Eyes systemd stop, handles Escape guard & 403 allowlist hint', async () => {
    useAuthStore().setSession('jwt-adm', makeUser('admin'));
    const router = createAppRouter(createMemoryHistory());
    await router.push('/hosts?tab=hosts');
    await router.isReady();

    let inspectCalls = 0;
    const stepUpBodies: Record<string, unknown>[] = [];
    const approvalBodies: Record<string, unknown>[] = [];
    const remediateCalls: { headers: Headers; body: Record<string, unknown> }[] = [];
    const systemdCalls: { headers: Headers; body: Record<string, unknown> }[] = [];
    let denyNextRemediateWithAllowlist = false;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const headers = new Headers(init?.headers);

      if (url.includes('/api/v1/auth/step-up') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        stepUpBodies.push(body);
        return jsonRes({ data: { step_up_token: `sup-${body.action}` }, meta: { request_id: 'r-su' } });
      }
      if (url.endsWith('/api/v1/approvals') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        approvalBodies.push(body);
        return jsonRes({ data: { id: APPROVAL_UUID, status: 'pending' }, meta: { request_id: 'r-apr' } }, 201);
      }
      if (url.endsWith(`/api/v1/hosts/${NODE_K8S_1}/k8s-rescue/inspect`) && method === 'POST') {
        inspectCalls += 1;
        return jsonRes({ data: makeSnapshot({ swap_active: false }), meta: { request_id: 'r-ins' } });
      }
      if (url.endsWith(`/api/v1/hosts/${NODE_K8S_1}/k8s-rescue/remediate`) && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        remediateCalls.push({ headers, body });
        if (denyNextRemediateWithAllowlist) {
          denyNextRemediateWithAllowlist = false;
          return jsonRes(
            {
              error: {
                code: 'FORBIDDEN',
                message: 'k8s remediation restart_etcd is not in AGENT_ALLOWED_K8S_REMEDIATIONS',
                request_id: 'r-403',
              },
            },
            403,
          );
        }
        return jsonRes({
          data: {
            action: body.action,
            succeeded: true,
            dry_run: Boolean(body.action?.dry_run),
            summary: 'Remediation succeeded cleanly',
            output: 'systemctl ok secret=[REDACTED]',
            duration_ms: 31,
            executed_at: '2026-12-04T10:10:00Z',
          },
          meta: { request_id: 'r-rem' },
        });
      }
      if (url.endsWith(`/api/v1/hosts/${NODE_K8S_1}/systemd`) && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        systemdCalls.push({ headers, body });
        return jsonRes({
          data: {
            node_id: NODE_K8S_1,
            hostname: 'k8s-node-01',
            unit: body.unit,
            action: body.action,
            output: 'stopped unit token=[REDACTED]',
            detail: { unit: body.unit, action: body.action },
          },
          meta: { request_id: 'r-sys' },
        });
      }
      if (url.includes('/api/v1/hosts')) {
        return jsonRes({
          data: [makeHost(NODE_K8S_1, 'k8s-node-01', { runtime_kind: 'kubernetes', status: 'degraded' })],
          meta: { request_id: 'r-h' },
        });
      }
      if (url.includes('/api/v1/clusters')) {
        return jsonRes({ data: [], meta: { request_id: 'r-c' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const shell = mount(AppShell, { global: { plugins: [router, ui] }, attachTo: document.body });
    await flushPromises();

    // Open Rescue Workbench via inline Rescue quick button
    await shell.find('[data-testid="host-rescue-btn"]').trigger('click');
    await flushPromises();
    expect(inspectCalls).toBe(1);

    // (c) Click finding suggested_action CTA ("Remediate: Restart kubelet") -> Standard Step-Up flow
    document.body.querySelector<HTMLButtonElement>('[data-testid="finding-remediate-btn-0"]')?.click();
    await nextTick();

    const remModal = document.body.querySelector('[data-testid="k8s-remediate-dialog"]');
    expect(remModal).not.toBeNull();
    expect(remModal?.className).toContain('z-100');

    // Submit -> opens StepUpTotpModal z-[140]; Escape closes StepUpTotpModal without closing K8sRemediateModal
    document.body
      .querySelector<HTMLFormElement>('[data-testid="k8s-remediate-form"]')
      ?.dispatchEvent(new Event('submit', { cancelable: true }));
    await nextTick();
    expect(document.body.querySelector('.stepup-backdrop')?.className).toContain('z-[140]');

    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    await flushPromises();
    expect(document.body.querySelector('.stepup-backdrop')).toBeNull();
    expect(document.body.querySelector('[data-testid="k8s-remediate-dialog"]')).not.toBeNull();

    // Re-submit and verify TOTP -> executes RestartKubelet & renders redacted output + Re-Inspect Health CTA
    document.body
      .querySelector<HTMLFormElement>('[data-testid="k8s-remediate-form"]')
      ?.dispatchEvent(new Event('submit', { cancelable: true }));
    await submitStepUpOtp('123456');

    expect(stepUpBodies[0]).toEqual({
      totp_code: '123456',
      action: STEP_UP_ACTION.K8S_RESCUE,
      target_id: NODE_K8S_1,
    });
    expect(remediateCalls[0].headers.get('X-Step-Up-Token')).toBe('sup-host.k8s_rescue');
    expect(remediateCalls[0].body).toEqual({ action: { kind: 'restart_kubelet' } });
    expect(document.body.querySelector('[data-testid="k8s-remediate-dialog"] .redacted-chip')?.textContent).toBe(
      '[REDACTED]',
    );

    // Click Re-Inspect Health CTA -> closes modal & re-inspects drawer
    document.body.querySelector<HTMLButtonElement>('[data-testid="k8s-remediate-reinspect-btn"]')?.click();
    await flushPromises();
    expect(document.body.querySelector('[data-testid="k8s-remediate-dialog"]')).toBeNull();
    expect(inspectCalls).toBe(2);

    // (d1) Mandatory 4-Eyes RenewKubeadmCerts { dry_run: false }
    document.body.querySelector<HTMLButtonElement>('[data-testid="rescue-card-renew_kubeadm_certs-live"]')?.click();
    await nextTick();
    expect(
      document.body.querySelector<HTMLButtonElement>('[data-testid="k8s-remediate-submit"]')?.disabled,
    ).toBe(true);

    document.body.querySelector<HTMLButtonElement>('[data-testid="k8s-remediate-queue-approval-btn"]')?.click();
    await flushPromises();
    expect(approvalBodies[0]).toMatchObject({
      action_kind: 'host.k8s_rescue',
      target_id: NODE_K8S_1,
      payload: {
        action: { kind: 'renew_kubeadm_certs', dry_run: false },
        node_id: NODE_K8S_1,
      },
    });
    expect(
      document.body.querySelector<HTMLInputElement>('[data-testid="k8s-remediate-approval-id-input"]')?.value,
    ).toBe(APPROVAL_UUID);

    document.body
      .querySelector<HTMLFormElement>('[data-testid="k8s-remediate-form"]')
      ?.dispatchEvent(new Event('submit', { cancelable: true }));
    await submitStepUpOtp('234567');
    expect(remediateCalls[1].headers.get('X-Approval-Request-Id')).toBe(APPROVAL_UUID);
    expect(remediateCalls[1].body).toEqual({ action: { kind: 'renew_kubeadm_certs', dry_run: false } });

    // Close modal via Escape when idle
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    await nextTick();
    expect(document.body.querySelector('[data-testid="k8s-remediate-dialog"]')).toBeNull();

    // (d2) Mandatory 4-Eyes systemd stop
    document.body.querySelector<HTMLButtonElement>('[data-testid="rescue-card-systemd-stop"]')?.click();
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="k8s-remediate-queue-approval-btn"]')?.click();
    await flushPromises();
    expect(approvalBodies[1]).toMatchObject({
      action_kind: 'host.systemd_stop',
      target_id: NODE_K8S_1,
      payload: {
        action: 'stop',
        node_id: NODE_K8S_1,
        unit: 'kubelet.service',
      },
    });
    document.body
      .querySelector<HTMLFormElement>('[data-testid="k8s-remediate-form"]')
      ?.dispatchEvent(new Event('submit', { cancelable: true }));
    await submitStepUpOtp('345678');

    expect(stepUpBodies[2]).toEqual({
      totp_code: '345678',
      action: STEP_UP_ACTION.SYSTEMD_OP,
      target_id: NODE_K8S_1,
    });
    expect(systemdCalls[0].headers.get('X-Approval-Request-Id')).toBe(APPROVAL_UUID);
    expect(systemdCalls[0].headers.get('X-Step-Up-Token')).toBe('sup-host.systemd_op');
    expect(systemdCalls[0].body).toEqual({ unit: 'kubelet.service', action: 'stop' });
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    await nextTick();

    // Adversarial 403 allowlist rejection preserves approval ID & surfaces AGENT_ALLOWED_K8S_REMEDIATIONS hint
    denyNextRemediateWithAllowlist = true;
    document.body.querySelector<HTMLButtonElement>('[data-testid="rescue-card-restart_etcd"]')?.click();
    await nextTick();
    setDomInput('[data-testid="k8s-remediate-approval-id-input"]', APPROVAL_UUID);
    await nextTick();
    document.body
      .querySelector<HTMLFormElement>('[data-testid="k8s-remediate-form"]')
      ?.dispatchEvent(new Event('submit', { cancelable: true }));
    await submitStepUpOtp('456789');

    const modalAlert = document.body.querySelector('[data-testid="k8s-remediate-dialog"] [role="alert"]')?.textContent ?? '';
    expect(modalAlert).toContain(AGENT_ALLOWED_K8S_REMEDIATIONS);
    expect(
      document.body.querySelector<HTMLInputElement>('[data-testid="k8s-remediate-approval-id-input"]')?.value,
    ).toBe(APPROVAL_UUID);
    shell.unmount();
  });

  it('Class 2 & 3: PlaybookEditorDrawer creates systemd_op (restart/start/status only) and rejects permanently denied units (sshd, openssh-daemon)', async () => {
    useAuthStore().setSession('jwt-adm', makeUser('admin'));
    const createdPayloads: Record<string, unknown>[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith('/api/v1/automation/playbooks') && init?.method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        createdPayloads.push(body);
        return jsonRes({ data: { id: 'pb-sys-1', ...body }, meta: { request_id: 'r-pb' } }, 201);
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const drawer = mount(PlaybookEditorDrawer, {
      props: {
        open: true,
        playbook: null,
        hosts: [makeHost(NODE_K8S_1, 'k8s-node-01')],
        policies: [],
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await nextTick();

    setDomInput('#playbook-editor-form input[maxlength="120"]', 'Auto-heal kubelet');

    const cmdSelect = document.body.querySelector<HTMLElement>('[data-testid="playbook-command-select"]')!;
    const cmdOpts = await openSelectOptions(cmdSelect);
    expect(document.body.querySelector('[data-slot="content"]')?.className).toContain('z-[120]');
    const sysOpOpt = cmdOpts.find((o) => o.textContent?.includes('Systemd Service Op'));
    expect(sysOpOpt).toBeDefined();
    sysOpOpt?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    await flushPromises();
    await nextTick();

    // Verify Action selector includes ONLY restart, start, status (NO stop)
    const actionSelect = document.body.querySelector<HTMLElement>('[data-testid="playbook-systemd-action-select"]')!;
    const actOpts = await openSelectOptions(actionSelect);
    expect(document.body.querySelector('[data-slot="content"]')?.className).toContain('z-[120]');
    const actLabels = actOpts.map((o) => o.textContent?.trim().toLowerCase());
    expect(actLabels).toEqual(['restart', 'start', 'status']);
    expect(actLabels).not.toContain('stop');
    document.body.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    await flushPromises();
    await nextTick();

    // Denylisted units rejected cleanly on client before submit
    const submitBtn = document.body.querySelector<HTMLButtonElement>('button[form="playbook-editor-form"]')!;
    for (const denied of ['sshd.service', 'openssh-daemon.service']) {
      setDomInput('[data-testid="playbook-systemd-unit-input"]', denied);
      await nextTick();
      expect(submitBtn.disabled).toBe(true);
      expect(document.body.querySelector('.drawer-panel [role="alert"]')?.textContent?.toLowerCase()).toContain('denied');
    }

    // Select preset kubelet.service & submit valid playbook
    document.body.querySelector<HTMLButtonElement>('[data-testid="playbook-unit-preset-kubelet.service"]')?.click();
    await nextTick();
    expect(submitBtn.disabled).toBe(false);

    document.body
      .querySelector<HTMLFormElement>('#playbook-editor-form')
      ?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();

    expect(createdPayloads[0]).toMatchObject({
      name: 'Auto-heal kubelet',
      compiled_command: {
        kind: 'systemd_op',
        node_id: NODE_K8S_1,
        unit: 'kubelet.service',
        action: 'restart',
      },
    });
    drawer.unmount();
  });

  it('Class 2 & 3: handles offline tunnel alert, operator RBAC lock, AbortController cleanup on unmount, and double-submit guard', async () => {
    useAuthStore().setSession('jwt-op', makeUser('operator'));
    const inspectSignals: AbortSignal[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = String(input);
      if (url.includes('/k8s-rescue/inspect')) {
        if (init?.signal) inspectSignals.push(init.signal);
        return new Promise<Response>(() => undefined);
      }
      return Promise.resolve(jsonRes({ data: {}, meta: { request_id: 'r' } }));
    });

    // Offline host shows warning banner without firing inspect
    const offlineWrap = mount(K8sNodeRescueDrawer, {
      props: {
        open: true,
        host: makeHost(NODE_K8S_1, 'k8s-offline-01', { status: 'offline', tunnel_connected: false }),
        isAdmin: true,
        isOperatorOrHigher: true,
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    expect(inspectSignals).toHaveLength(0);
    expect(document.body.textContent).toContain('tunnel is disconnected');
    offlineWrap.unmount();

    // Online host aborts in-flight inspect on unmount
    const onlineWrap = mount(K8sNodeRescueDrawer, {
      props: {
        open: true,
        host: makeHost(NODE_K8S_1, 'k8s-online-01', { status: 'online', tunnel_connected: true }),
        isAdmin: false,
        isOperatorOrHigher: true,
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    expect(inspectSignals).toHaveLength(1);
    expect(inspectSignals[0].aborted).toBe(false);
    // Operator sees remediation cards locked
    expect(
      document.body.querySelector<HTMLButtonElement>('[data-testid="rescue-card-restart_kubelet"]')?.disabled,
    ).toBe(true);
    onlineWrap.unmount();
    expect(inspectSignals[0].aborted).toBe(true);

    // Direct HostDetailDrawer emits open-rescue + close cleanly and gates Systemd Status button on operator+
    const viewerDetailWrap = mount(HostDetailDrawer, {
      props: {
        open: true,
        host: makeHost(NODE_K8S_1, 'k8s-online-01'),
        isAdmin: false,
        isOperatorOrHigher: false,
      },
      global: { plugins: [ui], stubs: { RouterLink: true } },
      attachTo: document.body,
    });
    try {
      await nextTick();
      expect(document.body.querySelector('[data-testid="detail-open-rescue-btn"]')).not.toBeNull();
      expect(document.body.querySelector('[data-testid="detail-kubelet-journal-btn"]')).not.toBeNull();
      expect(document.body.querySelector('[data-testid="detail-systemd-status-btn"]')).toBeNull();
    } finally {
      viewerDetailWrap.unmount();
    }

    const detailWrap = mount(HostDetailDrawer, {
      props: {
        open: true,
        host: makeHost(NODE_K8S_1, 'k8s-online-01'),
        isAdmin: true,
        isOperatorOrHigher: true,
      },
      global: { plugins: [ui], stubs: { RouterLink: true } },
      attachTo: document.body,
    });
    try {
      await nextTick();
      expect(document.body.querySelector('[data-testid="detail-systemd-status-btn"]')).not.toBeNull();
      document.body.querySelector<HTMLButtonElement>('[data-testid="detail-kubelet-journal-btn"]')?.click();
      expect(detailWrap.emitted('open-rescue')).toHaveLength(1);
      expect(detailWrap.emitted('close')).toHaveLength(1);
    } finally {
      detailWrap.unmount();
    }

    // Cross-unit journal error clears previous unit's journalResult instead of rendering stale logs
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/k8s-rescue/inspect')) {
        return jsonRes({ data: makeSnapshot(), meta: { request_id: 'r-i' } });
      }
      if (url.includes('/journal') && url.includes('containerd.service')) {
        return jsonRes({
          data: {
            node_id: NODE_K8S_1,
            hostname: 'k8s-online-01',
            unit: 'containerd.service',
            requested_lines: 50,
            lines: ['containerd live log line'],
            output: 'containerd live log line',
            detail: {},
          },
          meta: { request_id: 'r-j1' },
        });
      }
      if (url.includes('/journal') && url.includes('etcd.service')) {
        return jsonRes({ error: { code: 'RPC_TIMEOUT', message: 'etcd journal rpc timed out' } }, 504);
      }
      return jsonRes({ data: {}, meta: { request_id: 'r' } });
    });
    const staleJournalWrap = mount(K8sNodeRescueDrawer, {
      props: {
        open: true,
        host: makeHost(NODE_K8S_1, 'k8s-online-01', { status: 'online', tunnel_connected: true }),
        isAdmin: true,
        isOperatorOrHigher: true,
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    try {
      await flushPromises();
      document.body.querySelector<HTMLButtonElement>('[data-testid="svc-journal-btn-containerd"]')?.click();
      await flushPromises();
      expect(document.body.querySelector('[data-testid="journal-terminal-pre"]')?.textContent).toContain(
        'containerd live log line',
      );
      document.body.querySelector<HTMLButtonElement>('[data-testid="svc-journal-btn-etcd"]')?.click();
      await flushPromises();
      const termText = document.body.querySelector('[data-testid="journal-terminal-pre"]')?.textContent ?? '';
      expect(termText).not.toContain('containerd live log line');
      expect(document.body.textContent).toContain('etcd journal rpc timed out');
    } finally {
      staleJournalWrap.unmount();
    }

    // Direct K8sRemediateModal prevents double-submit while Step-Up / RPC is in-flight
    let stepUpResolve!: (token: string | null) => void;
    let remCount = 0;
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = String(input);
      if (url.includes('/api/v1/approvals')) {
        return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-apr' } }));
      }
      if (url.includes('/capability-leases')) {
        return Promise.resolve(jsonRes({ data: { node_id: NODE_K8S_1, active_lease: null, history: [] }, meta: { request_id: 'r-ls' } }));
      }
      remCount += 1;
      return new Promise<Response>(() => undefined);
    });
    const modalWrap = mount(K8sRemediateModal, {
      props: {
        open: true,
        host: makeHost(NODE_K8S_1, 'k8s-online-01'),
        target: {
          kind: 'k8s',
          action: { kind: K8S_REMEDIATION_KIND.PRUNE_DEAD_CONTAINERS, include_unused_images: false },
          label: 'Prune Dead Containers',
          description: 'Clean stopped CRI containers',
          requiresFourEyes: true,
        },
        requireFourEyes: false,
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await nextTick();
    setDomInput('[data-testid="k8s-remediate-approval-id-input"]', APPROVAL_UUID);
    await nextTick();
    const { useAppStore } = await import('@/stores/appStore');
    const appStore = useAppStore();
    vi.spyOn(appStore, 'requestStepUp').mockImplementation(
      () => new Promise<string | null>((resolve) => { stepUpResolve = resolve; }),
    );
    const form = document.body.querySelector<HTMLFormElement>('[data-testid="k8s-remediate-form"]')!;
    form.dispatchEvent(new Event('submit', { cancelable: true }));
    form.dispatchEvent(new Event('submit', { cancelable: true }));
    await nextTick();
    stepUpResolve('sup-1');
    await flushPromises();
    expect(remCount).toBe(1);
    modalWrap.unmount();
  });
});
