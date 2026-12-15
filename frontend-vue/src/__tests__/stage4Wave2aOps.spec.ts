import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { nextTick } from 'vue';
import ui from '@nuxt/ui/vue-plugin';
import { createAppRouter } from '@/router';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import { useTerminalStore } from '@/stores/terminalStore';
import { computeCanonicalSha256Hex, type ChangeRequestDto } from '@/api/approvals';
import { K8S_FINDING_SEVERITY, K8S_REMEDIATION_KIND } from '@/api/k8sRescue';
import type { HostSummaryDto } from '@/api/hosts';
import type { IncidentDto } from '@/api/alerts';
import AppShell from '@/components/layout/AppShell.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import ApprovalsInboxDrawer from '@/components/layout/ApprovalsInboxDrawer.vue';
import NotificationCenterPopover from '@/components/layout/NotificationCenterPopover.vue';
import HostDeepTelemetryModal from '@/components/hosts/HostDeepTelemetryModal.vue';
import HostSystemdDrawer from '@/components/hosts/HostSystemdDrawer.vue';
import HostDetailDrawer from '@/components/hosts/HostDetailDrawer.vue';
import K8sRemediateModal from '@/components/hosts/K8sRemediateModal.vue';
import ClusterModal from '@/components/hosts/ClusterModal.vue';
import ClusterDoctorTab from '@/components/hosts/ClusterDoctorTab.vue';
import IncidentRcaPanel from '@/components/alerts/IncidentRcaPanel.vue';
import HostsView from '@/views/HostsView.vue';

const WS_ID = 'aaaaaaaa-1111-4222-8333-444444444444';
const NODE_CP = '11111111-1111-4222-8333-444444444401';
const NODE_WK = '11111111-1111-4222-8333-444444444402';
const CLUSTER_ID = '22222222-1111-4222-8333-444444444401';
const USER_ADMIN_A = 'aaaa1111-1111-4222-8333-444444444401';
const USER_ADMIN_B = 'bbbb1111-1111-4222-8333-444444444402';
const APR_APPROVED = '99999999-aaaa-4bbb-8ccc-ddddddddddd1';
const APR_PENDING_OTHER = '99999999-aaaa-4bbb-8ccc-ddddddddddd2';
const APR_PENDING_SELF = '99999999-aaaa-4bbb-8ccc-ddddddddddd3';
const APR_CREATED = '99999999-aaaa-4bbb-8ccc-ddddddddddd4';

const jsonRes = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });

const makeUser = (
  id: string,
  role: 'admin' | 'operator' | 'viewer' = 'admin',
  email = 'admin@local',
) => ({
  id,
  email,
  display_name: email.split('@')[0],
  role,
  workspace_id: WS_ID,
  totp_enabled: true,
  workspaces: [{ id: WS_ID, name: 'Primary Ops', role }],
});

const makeHost = (
  id: string,
  hostname: string,
  overrides: Partial<HostSummaryDto> = {},
): HostSummaryDto => ({
  id,
  workspace_id: WS_ID,
  cluster_id: CLUSTER_ID,
  hostname,
  runtime_kind: 'kubernetes',
  status: 'online',
  agent_version: '0.8.0',
  os_arch: 'linux/amd64',
  agent_shell_enabled: true,
  host_shell_approved: false,
  host_shell_enabled: false,
  last_heartbeat_at: '2026-12-09T11:00:00Z',
  checked_at: '2026-12-09T11:00:00Z',
  metadata: {},
  tunnel_connected: true,
  tunnel_rtt_ms: 4,
  dropped_logs_total: 0,
  created_at: '2026-12-01T00:00:00Z',
  updated_at: '2026-12-09T11:00:00Z',
  ...overrides,
});

const futureIso = () => new Date(Date.now() + 15 * 60_000).toISOString();

describe('Stage 4 Wave 2A Frontend — 4-Eyes UX, Deep Telemetry, Systemd Manager, Shell Approval, Cluster Doctor & K8s Discovery', () => {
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

  it('Class 1, 2 & 3 (4-Eyes Governance): FourEyesApprovalBar auto-selects matching approved ticket, enforces non-self-approval on pending, allows peer 1-click Approve, and single-flight creates requests with collapsed advanced UUID input', async () => {
    const auth = useAuthStore();
    auth.setSession('tok-a', makeUser(USER_ADMIN_A, 'admin', 'alice@local'));

    const payload = { action: { kind: 'restart_etcd' }, node_id: NODE_CP };
    const sha = (await computeCanonicalSha256Hex(payload)) ?? 'a'.repeat(64);

    // 1. Matching approved ticket auto-emits modelValue & renders Emerald Ready banner
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      expect(url).toContain('action_kind=host.k8s_rescue');
      expect(url).toContain(`target_id=${NODE_CP}`);
      return jsonRes({
        data: [
          {
            id: APR_APPROVED,
            workspace_id: WS_ID,
            action_kind: 'host.k8s_rescue',
            target_id: NODE_CP,
            payload_sha256: sha,
            requested_by: USER_ADMIN_B,
            approved_by: USER_ADMIN_A,
            status: 'approved',
            reason: 'etcd recovery',
            created_at: '2026-12-09T11:00:00Z',
            decided_at: '2026-12-09T11:01:00Z',
            expires_at: futureIso(),
          },
        ],
        meta: { request_id: 'r-1' },
      });
    });

    const approvedWrap = mount(FourEyesApprovalBar, {
      props: {
        modelValue: '',
        actionKind: 'host.k8s_rescue',
        targetId: NODE_CP,
        payload,
        mandatory: true,
        inputTestId: 'test-apr-input',
        queueBtnTestId: 'test-apr-queue',
      },
      global: { plugins: [ui] },
    });
    await vi.waitFor(() => {
      expect(approvedWrap.emitted('update:modelValue')?.at(-1)).toEqual([APR_APPROVED]);
    });
    expect(approvedWrap.text()).toContain('4-Eyes Approved');
    expect(approvedWrap.text()).toContain('Ready to Execute');
    // Fallback UUID input lives inside collapsed <details>
    const detailsEl = approvedWrap.find('details');
    expect(detailsEl.exists()).toBe(true);
    expect(detailsEl.attributes('open')).toBeUndefined();
    expect(detailsEl.find('[data-testid="test-apr-input"]').exists()).toBe(true);
    approvedWrap.unmount();

    // 2. Adversarial: Self-requested pending item MUST NOT render Approve button
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      jsonRes({
        data: [
          {
            id: APR_PENDING_SELF,
            workspace_id: WS_ID,
            action_kind: 'host.k8s_rescue',
            target_id: NODE_CP,
            payload_sha256: sha,
            requested_by: USER_ADMIN_A,
            approved_by: null,
            status: 'pending',
            reason: 'self req',
            created_at: '2026-12-09T11:00:00Z',
            decided_at: null,
            expires_at: futureIso(),
          },
        ],
        meta: { request_id: 'r-2' },
      }),
    );

    const selfPendingWrap = mount(FourEyesApprovalBar, {
      props: {
        modelValue: '',
        actionKind: 'host.k8s_rescue',
        targetId: NODE_CP,
        payload,
        mandatory: true,
      },
      global: { plugins: [ui] },
    });
    await flushPromises();
    expect(selfPendingWrap.text()).toContain('Pending 2nd Admin Approval');
    expect(selfPendingWrap.text()).toContain('Requested by you');
    expect(selfPendingWrap.find('[data-testid="four-eyes-approve-btn"]').exists()).toBe(false);
    selfPendingWrap.unmount();

    // 3. Peer Admin sees 1-click Approve Request -> calls POST /approve and auto-selects Ready
    let approveCalls = 0;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.includes(`/api/v1/approvals/${APR_PENDING_OTHER}/approve`) && init?.method === 'POST') {
        approveCalls += 1;
        return jsonRes({
          data: {
            id: APR_PENDING_OTHER,
            workspace_id: WS_ID,
            action_kind: 'host.k8s_rescue',
            target_id: NODE_CP,
            payload_sha256: sha,
            requested_by: USER_ADMIN_B,
            approved_by: USER_ADMIN_A,
            status: 'approved',
            reason: 'peer req',
            created_at: '2026-12-09T11:00:00Z',
            decided_at: '2026-12-09T11:02:00Z',
            expires_at: futureIso(),
          },
          meta: { request_id: 'r-ap' },
        });
      }
      return jsonRes({
        data: [
          {
            id: APR_PENDING_OTHER,
            workspace_id: WS_ID,
            action_kind: 'host.k8s_rescue',
            target_id: NODE_CP,
            payload_sha256: sha,
            requested_by: USER_ADMIN_B,
            approved_by: null,
            status: 'pending',
            reason: 'peer req',
            created_at: '2026-12-09T11:00:00Z',
            decided_at: null,
            expires_at: futureIso(),
          },
        ],
        meta: { request_id: 'r-list' },
      });
    });

    const peerWrap = mount(FourEyesApprovalBar, {
      props: {
        modelValue: '',
        actionKind: 'host.k8s_rescue',
        targetId: NODE_CP,
        payload,
        mandatory: true,
      },
      global: { plugins: [ui] },
    });
    await flushPromises();
    const approveBtn = peerWrap.find('[data-testid="four-eyes-approve-btn"]');
    expect(approveBtn.exists()).toBe(true);
    await approveBtn.trigger('click');
    await flushPromises();
    expect(approveCalls).toBe(1);
    expect(peerWrap.emitted('update:modelValue')?.at(-1)).toEqual([APR_PENDING_OTHER]);
    expect(peerWrap.text()).toContain('4-Eyes Approved');
    peerWrap.unmount();

    // 4. Concurrency / single-flight: rapid double-click on Request 4-Eyes sends single POST
    let createCalls = 0;
    let resolveCreate!: (r: Response) => void;
    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = String(input);
      if (url.endsWith('/api/v1/approvals') && init?.method === 'POST') {
        createCalls += 1;
        return new Promise<Response>((resolve) => {
          resolveCreate = resolve;
        });
      }
      return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-empty' } }));
    });

    const createWrap = mount(FourEyesApprovalBar, {
      props: {
        modelValue: '',
        actionKind: 'host.k8s_rescue',
        targetId: NODE_CP,
        payload,
        mandatory: true,
        queueBtnTestId: 'test-create-btn',
      },
      global: { plugins: [ui] },
    });
    await flushPromises();
    const reqBtn = createWrap.find('[data-testid="test-create-btn"]');
    await reqBtn.trigger('click');
    await reqBtn.trigger('click');
    expect(createCalls).toBe(1);
    resolveCreate(
      jsonRes(
        {
          data: {
            id: APR_CREATED,
            workspace_id: WS_ID,
            action_kind: 'host.k8s_rescue',
            target_id: NODE_CP,
            payload_sha256: sha,
            requested_by: USER_ADMIN_A,
            approved_by: null,
            status: 'pending',
            reason: 'request',
            created_at: '2026-12-09T11:00:00Z',
            decided_at: null,
            expires_at: futureIso(),
          },
          meta: { request_id: 'r-cr' },
        },
        201,
      ),
    );
    await flushPromises();
    expect(createWrap.emitted('update:modelValue')?.at(-1)).toEqual([APR_CREATED]);
    createWrap.unmount();
  });

  it('Class 1 & 2 (Approvals Inbox & NotificationCenterPopover): 1-click peer Approve/Reject, self-request blocked, and Open Approvals Inbox opens drawer in AppShell', async () => {
    const auth = useAuthStore();
    auth.setSession('tok-a', makeUser(USER_ADMIN_A, 'admin', 'alice@local'));
    const router = createAppRouter(createMemoryHistory());
    await router.push('/hosts');
    await router.isReady();

    let approvals: ChangeRequestDto[] = [
      {
        id: APR_PENDING_OTHER,
        workspace_id: WS_ID,
        action_kind: 'host.k8s_rescue',
        target_id: NODE_CP,
        payload_sha256: 'a'.repeat(64),
        requested_by: USER_ADMIN_B,
        approved_by: null,
        status: 'pending',
        reason: 'Restart etcd member',
        created_at: '2026-12-09T11:00:00Z',
        decided_at: null,
        expires_at: futureIso(),
      },
      {
        id: APR_PENDING_SELF,
        workspace_id: WS_ID,
        action_kind: 'pg.promote',
        target_id: CLUSTER_ID,
        payload_sha256: 'b'.repeat(64),
        requested_by: USER_ADMIN_A,
        approved_by: null,
        status: 'pending',
        reason: 'Self failover',
        created_at: '2026-12-09T11:00:00Z',
        decided_at: null,
        expires_at: futureIso(),
      },
    ];
    let approvedId: string | null = null;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.includes(`/api/v1/approvals/${APR_PENDING_OTHER}/approve`) && method === 'POST') {
        approvedId = APR_PENDING_OTHER;
        approvals = approvals.map((a) =>
          a.id === APR_PENDING_OTHER ? { ...a, status: 'approved', approved_by: USER_ADMIN_A } : a,
        );
        return jsonRes({ data: approvals[0], meta: { request_id: 'r-ap' } });
      }
      if (url.includes('/api/v1/approvals')) {
        return jsonRes({ data: approvals, meta: { request_id: 'r-apr' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const shell = mount(AppShell, { global: { plugins: [router, ui] }, attachTo: document.body });
    await flushPromises();

    // Open Notification Center -> verify peer Approve visible, self Approve hidden
    await shell.find('button[aria-label="Open notifications"]').trigger('click');
    await flushPromises();
    expect(document.body.querySelector(`[data-testid="notif-approve-${APR_PENDING_OTHER}"]`)).not.toBeNull();
    expect(document.body.querySelector(`[data-testid="notif-approve-${APR_PENDING_SELF}"]`)).toBeNull();

    // Click Open Approvals Inbox -> opens ApprovalsInboxDrawer
    const app = useAppStore();
    app.availableClusters = [{ id: CLUSTER_ID, name: 'prod-k8s-eu' }];
    document.body.querySelector<HTMLButtonElement>('[data-testid="open-approvals-inbox-btn"]')?.click();
    await flushPromises();
    await nextTick();
    const drawer = document.body.querySelector('[data-testid="approvals-inbox-drawer"]');
    expect(drawer).not.toBeNull();
    expect(drawer?.textContent).toContain('Awaiting 2nd Admin');
    expect(drawer?.querySelector(`[data-testid="inbox-approve-${APR_PENDING_SELF}"]`)).toBeNull();

    // Zero raw 36-char UUID clutter in visible ApprovalsInboxDrawer cards (full UUID preserved in title tooltip)
    const rawUuidRe = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i;
    expect(drawer?.textContent ?? '').not.toMatch(rawUuidRe);
    const targetRefs = Array.from(drawer?.querySelectorAll<HTMLElement>('[data-testid="inbox-target-ref"]') ?? []);
    expect(targetRefs.length).toBe(2);
    expect(targetRefs[0]?.textContent?.trim()).toBe(`Ref: #${NODE_CP.slice(0, 8)}`);
    expect(targetRefs[0]?.getAttribute('title')).toBe(NODE_CP);
    expect(targetRefs[1]?.textContent?.trim()).toBe('Target: prod-k8s-eu');
    expect(targetRefs[1]?.getAttribute('title')).toBe(CLUSTER_ID);

    // 1-click Approve peer request inside inbox
    drawer?.querySelector<HTMLButtonElement>(`[data-testid="inbox-approve-${APR_PENDING_OTHER}"]`)?.click();
    await flushPromises();
    expect(approvedId).toBe(APR_PENDING_OTHER);
    shell.unmount();

    // Direct mount of ApprovalsInboxDrawer verifies composite UUID and plain target formatting
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      jsonRes({
        data: [
          {
            id: APR_CREATED,
            workspace_id: WS_ID,
            action_kind: 'k8s.kube_system.mutate',
            target_id: `${CLUSTER_ID}:kube-system:coredns`,
            payload_sha256: 'c'.repeat(64),
            requested_by: USER_ADMIN_B,
            approved_by: null,
            status: 'pending',
            reason: 'Patch coredns',
            created_at: '2026-12-09T11:00:00Z',
            decided_at: null,
            expires_at: futureIso(),
          },
          {
            id: APR_APPROVED,
            workspace_id: WS_ID,
            action_kind: 'host.drain',
            target_id: 'worker-1',
            payload_sha256: 'd'.repeat(64),
            requested_by: USER_ADMIN_B,
            approved_by: null,
            status: 'pending',
            reason: 'Drain worker-1',
            created_at: '2026-12-09T11:00:00Z',
            decided_at: null,
            expires_at: futureIso(),
          },
        ],
        meta: { request_id: 'r-direct' },
      }),
    );
    const directInbox = mount(ApprovalsInboxDrawer, {
      props: { open: true },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await flushPromises();
    expect(directInbox.text()).not.toMatch(rawUuidRe);
    const directRefs = directInbox.findAll('[data-testid="inbox-target-ref"]');
    expect(directRefs.map((el) => el.text().trim())).toEqual([
      'Target: prod-k8s-eu:kube-system:coredns',
      'Target: worker-1',
    ]);
    expect(directRefs[0]?.attributes('title')).toBe(`${CLUSTER_ID}:kube-system:coredns`);
    directInbox.unmount();
    expect(NotificationCenterPopover).toBeDefined();
  });

  it('Class 1 & 2 (Pack 1 Deep Host Telemetry): renders all 5 Beszel x Datadog tabs, sorts Top Processes, scrubs [REDACTED], degrades cleanly when docker_available=false, and aborts on unmount', async () => {
    useAuthStore().setSession('tok-a', makeUser(USER_ADMIN_A));
    const seenSignals: AbortSignal[] = [];
    let dockerAvailable = true;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      if (init?.signal) seenSignals.push(init.signal);
      const url = String(input);
      if (url.includes(`/api/v1/hosts/${NODE_CP}/telemetry/deep`)) {
        return jsonRes({
          data: {
            checked_at: '2026-12-09T11:20:00Z',
            cpu_model: 'AMD EPYC 7763 64-Core',
            logical_cores: 4,
            per_core_pct: [12.5, 68.0, 84.2, 92.1],
            load_1m: 1.42,
            load_5m: 1.15,
            load_15m: 0.98,
            uptime_secs: 185_400,
            kernel_version: '6.8.0-49-generic',
            os_pretty_name: 'Ubuntu 24.04.1 LTS',
            mem_total_bytes: 16 * 1024 ** 3,
            mem_used_bytes: 6 * 1024 ** 3,
            mem_available_bytes: 10 * 1024 ** 3,
            mem_buffers_bytes: 512 * 1024 ** 2,
            mem_cached_bytes: 2 * 1024 ** 3,
            swap_total_bytes: 2 * 1024 ** 3,
            swap_used_bytes: 0,
            mounts: [
              {
                device: '/dev/nvme0n1p1',
                mount_point: '/',
                fs_type: 'ext4',
                read_only: false,
                total_bytes: 100 * 1024 ** 3,
                used_bytes: 42 * 1024 ** 3,
                available_bytes: 58 * 1024 ** 3,
                inodes_total: 1_000_000,
                inodes_used: 120_000,
              },
            ],
            disk_io: [
              {
                device: 'nvme0n1',
                reads_completed: 4200,
                writes_completed: 1800,
                read_bytes: 512 * 1024 ** 2,
                write_bytes: 256 * 1024 ** 2,
                io_ms: 940,
              },
            ],
            network_interfaces: [
              {
                name: 'eth0',
                oper_state: 'up',
                mtu: 1500,
                speed_mbps: 10000,
                rx_bytes: 1024 ** 3,
                tx_bytes: 512 * 1024 ** 2,
                rx_packets: 900_000,
                tx_packets: 450_000,
                rx_errs: 0,
                tx_errs: 0,
                rx_drop: 2,
                tx_drop: 0,
              },
            ],
            listening_ports: [
              { protocol: 'tcp6', bind_addr: '::', port: 6443, inode: 12345 },
            ],
            top_processes: [
              {
                pid: 101,
                uid: 0,
                name: 'kube-apiserver',
                state: 'S',
                threads: 14,
                cpu_pct: 41.2,
                rss_bytes: 800 * 1024 ** 2,
                cmdline: 'kube-apiserver --token=[REDACTED]',
              },
              {
                pid: 202,
                uid: 999,
                name: 'postgres',
                state: 'S',
                threads: 6,
                cpu_pct: 8.5,
                rss_bytes: 2 * 1024 ** 3,
                cmdline: 'postgres -D /var/lib/pg',
              },
            ],
            thermal_zones: [{ label: 'x86_pkg_temp', temp_celsius: 62.5 }],
            containers: dockerAvailable
              ? [
                  {
                    container_id: 'abc123def456',
                    name: 'edge-nginx',
                    image: 'sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
                    state: 'running',
                    cpu_pct: 4.5,
                    mem_usage_bytes: 128 * 1024 ** 2,
                    mem_limit_bytes: 512 * 1024 ** 2,
                    net_rx_bytes: 10 * 1024 ** 2,
                    net_tx_bytes: 5 * 1024 ** 2,
                    block_read_bytes: 1024 ** 2,
                    block_write_bytes: 512 * 1024,
                    pids: 5,
                  },
                ]
              : [],
            docker_available: dockerAvailable,
          },
          meta: { request_id: 'r-deep' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wrap = mount(HostDeepTelemetryModal, {
      props: { open: true, host: makeHost(NODE_CP, 'k8s-cp-01') },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    const dlg = document.body.querySelector('[data-testid="deep-telemetry-dialog"]');
    expect(dlg).not.toBeNull();
    expect(dlg?.textContent).toContain('AMD EPYC 7763');
    expect(dlg?.textContent).toContain('62.5°C');
    expect(dlg?.querySelectorAll('[role="meter"]').length).toBeGreaterThanOrEqual(4);

    // Tab 2: Top Processes sorted by CPU then RSS, with [REDACTED] chip & .meter-cell wrapper inside .meter-td
    dlg?.querySelector<HTMLButtonElement>('[data-testid="deep-tab-processes"]')?.click();
    await nextTick();
    expect(dlg?.textContent).toContain('kube-apiserver');
    expect(dlg?.querySelector('.redacted-chip')?.textContent).toBe('[REDACTED]');
    const procMeterTds = Array.from(dlg?.querySelectorAll<HTMLTableCellElement>('td.meter-td') ?? []);
    expect(procMeterTds.length).toBe(2);
    for (const td of procMeterTds) {
      expect(td.children.length).toBe(1);
      expect(td.firstElementChild?.classList.contains('meter-cell')).toBe(true);
      expect(td.querySelector('.meter-cell [role="meter"]')).not.toBeNull();
    }
    dlg?.querySelector<HTMLButtonElement>('[data-testid="deep-proc-sort-rss"]')?.click();
    await nextTick();
    const firstProcRow = dlg?.querySelector('tbody tr')?.textContent ?? '';
    expect(firstProcRow).toContain('postgres');

    // Tab 3: Disks & I/O (.meter-td wraps .meter-cell)
    dlg?.querySelector<HTMLButtonElement>('[data-testid="deep-tab-disks"]')?.click();
    await nextTick();
    expect(dlg?.textContent).toContain('/dev/nvme0n1p1');
    expect(dlg?.textContent).toContain('nvme0n1');
    const diskMeterTds = Array.from(dlg?.querySelectorAll<HTMLTableCellElement>('td.meter-td') ?? []);
    expect(diskMeterTds.length).toBe(1);
    expect(diskMeterTds[0]?.children.length).toBe(1);
    expect(diskMeterTds[0]?.firstElementChild?.classList.contains('meter-cell')).toBe(true);

    // Tab 4: NICs & Ports
    dlg?.querySelector<HTMLButtonElement>('[data-testid="deep-tab-network"]')?.click();
    await nextTick();
    expect(dlg?.textContent).toContain('eth0');
    expect(dlg?.textContent).toContain('6443');

    // Tab 5: Containers Live — 7 distinct <td> cells matching 7 <th> headers, .meter-cell inside every .meter-td, truncated digest tooltip
    dlg?.querySelector<HTMLButtonElement>('[data-testid="deep-tab-containers"]')?.click();
    await nextTick();
    expect(dlg?.textContent).toContain('edge-nginx');
    const ctrHeaders = Array.from(dlg?.querySelectorAll('table thead th') ?? []).map((th) => th.textContent?.trim());
    expect(ctrHeaders).toEqual(['Container', 'State', 'CPU %', 'Memory', 'Net Rx / Tx', 'Block R / W', 'PIDs']);
    const ctrRow = dlg?.querySelector('table tbody tr');
    const ctrCells = Array.from(ctrRow?.querySelectorAll<HTMLTableCellElement>(':scope > td') ?? []);
    expect(ctrCells.length).toBe(7);
    const imgEl = ctrCells[0]?.querySelector<HTMLElement>('.ctr-image');
    expect(imgEl).not.toBeNull();
    expect(imgEl?.getAttribute('title')).toBe('sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef');
    expect(ctrCells[2]?.classList.contains('meter-td')).toBe(true);
    expect(ctrCells[3]?.classList.contains('meter-td')).toBe(true);
    for (const meterCellTd of [ctrCells[2], ctrCells[3]]) {
      expect(meterCellTd?.children.length).toBe(1);
      expect(meterCellTd?.firstElementChild?.classList.contains('meter-cell')).toBe(true);
      expect(meterCellTd?.querySelector('.meter-cell [role="meter"]')).not.toBeNull();
    }
    expect(ctrCells[2]?.textContent).toContain('4.5%');
    expect(ctrCells[3]?.textContent).toContain('128.0 MiB / 512.0 MiB');
    expect(ctrCells[4]?.textContent).toContain('10.0 MiB / 5.0 MiB');
    expect(ctrCells[5]?.textContent).toContain('1.0 MiB / 512.0 KiB');
    expect(ctrCells[6]?.textContent?.trim()).toBe('5');

    dockerAvailable = false;
    dlg?.querySelector<HTMLButtonElement>('[data-testid="deep-telemetry-refresh-btn"]')?.click();
    await flushPromises();
    expect(dlg?.textContent).toContain('Docker');

    wrap.unmount();
    expect(seenSignals.every((s) => s.aborted)).toBe(true);
  });

  it('Class 1 & 2 (Pack 2 Systemd Manager, Shell Approval & K8sRemediateModal zero-UUID): manages systemd units + Protected denylist, approves Host Shell, passes ?approval_request_id= on PTY WS, and removes raw Node UUID from K8sRemediateModal', async () => {
    const auth = useAuthStore();
    auth.setSession('tok-a', makeUser(USER_ADMIN_A));
    const app = useAppStore();
    vi.spyOn(app, 'requestStepUp').mockResolvedValue('sup-tok-shell');

    // 1. K8sRemediateModal subtitle shows hostname + runtime label (ZERO raw Node UUID)
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(jsonRes({ data: [], meta: { request_id: 'r' } }));
    const remWrap = mount(K8sRemediateModal, {
      props: {
        open: true,
        host: makeHost(NODE_CP, 'k8s-cp-01'),
        target: {
          kind: 'k8s',
          action: { kind: K8S_REMEDIATION_KIND.RESTART_KUBELET },
          label: 'Restart kubelet',
          description: 'Restart kubelet.service',
          requiresFourEyes: false,
        },
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    const subText = document.body.querySelector('[data-testid="k8s-remediate-dialog"] .modal-sub')?.textContent ?? '';
    expect(subText).toContain('k8s-cp-01');
    expect(subText).not.toContain(NODE_CP);
    remWrap.unmount();

    // 2. HostSystemdDrawer: lists units, filters Failed, disables Protected units, loads inline Journal, emits remediate
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes(`/api/v1/hosts/${NODE_CP}/systemd/units`)) {
        return jsonRes({
          data: {
            checked_at: '2026-12-09T11:25:00Z',
            total_matched: 2,
            truncated: false,
            units: [
              {
                unit: 'kubelet.service',
                load_state: 'loaded',
                active_state: 'failed',
                sub_state: 'failed',
                description: 'Kubernetes Kubelet',
                denied: false,
                mutation_allowed: true,
              },
              {
                unit: 'sshd.service',
                load_state: 'loaded',
                active_state: 'active',
                sub_state: 'running',
                description: 'OpenSSH server daemon',
                denied: true,
                mutation_allowed: false,
              },
            ],
          },
          meta: { request_id: 'r-su' },
        });
      }
      if (url.includes(`/api/v1/hosts/${NODE_CP}/journal`)) {
        return jsonRes({
          data: {
            node_id: NODE_CP,
            hostname: 'k8s-cp-01',
            unit: 'kubelet.service',
            requested_lines: 100,
            lines: ['kubelet failed auth=[REDACTED]'],
            output: 'kubelet failed auth=[REDACTED]',
            detail: null,
          },
          meta: { request_id: 'r-j' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const sysWrap = mount(HostSystemdDrawer, {
      props: {
        open: true,
        host: makeHost(NODE_CP, 'k8s-cp-01'),
        isAdmin: true,
        isOperatorOrHigher: true,
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    const sysPanel = document.body.querySelector('[data-testid="host-systemd-drawer"]');
    expect(sysPanel).not.toBeNull();
    expect(sysPanel?.textContent).toContain('kubelet.service');
    expect(sysPanel?.textContent).toContain('Protected');
    const sshStopBtn = sysPanel?.querySelector<HTMLButtonElement>('[data-testid="systemd-stop-sshd.service"]');
    expect(sshStopBtn?.disabled).toBe(true);

    // Inline journal click
    sysPanel?.querySelector<HTMLButtonElement>('[data-testid="systemd-journal-kubelet.service"]')?.click();
    await flushPromises();
    expect(sysPanel?.querySelector('.redacted-chip')?.textContent).toBe('[REDACTED]');

    // Guarded Stop emits remediate with requiresFourEyes: true
    sysPanel?.querySelector<HTMLButtonElement>('[data-testid="systemd-stop-kubelet.service"]')?.click();
    await nextTick();
    expect(sysWrap.emitted('remediate')?.[0]?.[0]).toMatchObject({
      kind: 'systemd',
      unit: 'kubelet.service',
      action: 'stop',
      requiresFourEyes: true,
    });
    sysWrap.unmount();

    // 3. HostDetailDrawer Host Shell approval calls PATCH /api/v1/hosts/{id}/shell-approval
    let shellPatchBody: Record<string, unknown> | null = null;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.includes(`/api/v1/hosts/${NODE_CP}/shell-approval`) && init?.method === 'PATCH') {
        shellPatchBody = JSON.parse(String(init.body ?? '{}')) as Record<string, unknown>;
        return jsonRes({
          data: { node_id: NODE_CP, host_shell_approved: true, host_shell_enabled: true },
          meta: { request_id: 'r-sa' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const detailWrap = mount(HostDetailDrawer, {
      props: {
        open: true,
        host: makeHost(NODE_CP, 'k8s-cp-01', { agent_shell_enabled: true, host_shell_approved: false, host_shell_enabled: false }),
        isAdmin: true,
        isOperatorOrHigher: true,
        requireFourEyes: false,
      },
      global: { plugins: [ui], stubs: { RouterLink: true } },
      attachTo: document.body,
    });
    await flushPromises();
    expect(document.body.textContent).toContain('Enabled on node');
    expect(document.body.textContent).toContain('Not Approved');
    document.body.querySelector<HTMLButtonElement>('[data-testid="detail-toggle-shell-approval-btn"]')?.click();
    await flushPromises();
    expect(shellPatchBody).toEqual({ approved: true });
    expect(detailWrap.emitted('shell-updated')).toHaveLength(1);
    detailWrap.unmount();

    // 4. HostsView openHostPty forwards ?approval_request_id=<uuid> on PTY WS URL when requireFourEyes is enabled
    const router = createAppRouter(createMemoryHistory());
    await router.push('/hosts?tab=hosts');
    await router.isReady();
    const ptySha = (await computeCanonicalSha256Hex({ node_id: NODE_CP })) ?? 'c'.repeat(64);
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/api/v1/auth/ws-ticket')) {
        return jsonRes({ data: { ticket: 'pty-tkt-99' }, meta: { request_id: 'r-t' } });
      }
      if (url.includes('/api/v1/approvals')) {
        return jsonRes({
          data: [
            {
              id: APR_APPROVED,
              workspace_id: WS_ID,
              action_kind: 'host.pty',
              target_id: NODE_CP,
              payload_sha256: ptySha,
              requested_by: USER_ADMIN_B,
              approved_by: USER_ADMIN_A,
              status: 'approved',
              reason: 'break glass',
              created_at: '2026-12-09T11:00:00Z',
              decided_at: '2026-12-09T11:01:00Z',
              expires_at: futureIso(),
            },
          ],
          meta: { request_id: 'r-apr' },
        });
      }
      if (url.includes('/api/v1/settings')) {
        return jsonRes({
          data: { workspace_id: WS_ID, name: 'Ops', require_four_eyes: true, retention: { raw_metrics_days: 7, metrics_1m_days: 90, audit_events_days: 365 } },
          meta: { request_id: 'r-s' },
        });
      }
      if (url.includes('/api/v1/hosts')) {
        return jsonRes({
          data: [makeHost(NODE_CP, 'k8s-cp-01', { agent_shell_enabled: true, host_shell_approved: true, host_shell_enabled: true })],
          meta: { request_id: 'r-h' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const termStore = useTerminalStore();
    const openSpy = vi.spyOn(termStore, 'openSession').mockImplementation(() => null);
    const hostsWrap = mount(HostsView, { global: { plugins: [router, ui] }, attachTo: document.body });
    await flushPromises();
    await hostsWrap.findAll('button').find((b) => b.text().trim() === 'Inspect')?.trigger('click');
    await flushPromises();
    document.body.querySelector<HTMLButtonElement>('[data-testid="drawer-open-pty-btn"]')?.click();
    await vi.waitFor(() => {
      expect(openSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          wsUrl: expect.stringContaining(`approval_request_id=${APR_APPROVED}`),
        }),
      );
    });
    hostsWrap.unmount();
  });

  it('Class 1 & 2 (Pack 4 Cluster Doctor, 1-Click K8s Discovery & IncidentRcaPanel deep-link): correlates multi-node report with partial unreachable nodes, triggers Guided Runbook remediation, auto-discovers cluster metadata, and links RCA to Cluster Doctor', async () => {
    useAuthStore().setSession('tok-a', makeUser(USER_ADMIN_A));

    // 1. ClusterDoctorTab: partial unreachable node + findings + Guided Runbook action
    let doctorCalls = 0;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.includes('/api/v1/hosts/cluster-doctor') && init?.method === 'POST') {
        doctorCalls += 1;
        return jsonRes({
          data: {
            checked_at: '2026-12-09T11:30:00Z',
            cluster_id: CLUSTER_ID,
            total_nodes: 2,
            reachable_nodes: 1,
            unreachable_nodes: 1,
            api_plane: {
              cluster_id: CLUSTER_ID,
              api_plane_reachable: false,
              error: 'connection refused :6443',
              not_ready_nodes: ['k8s-wk-02'],
              unhealthy_pods: [],
              warning_events: [],
            },
            nodes: [
              {
                node_id: NODE_CP,
                hostname: 'k8s-cp-01',
                reachable: true,
                error: null,
                snapshot: {
                  checked_at: '2026-12-09T11:30:00Z',
                  services: [{ unit: 'kubelet.service', active_state: 'failed', sub_state: 'failed', installed: true, detail: null }],
                  ports: [{ port: 6443, label: 'kube-apiserver', listening: false, error: 'refused' }],
                  swap_active: true,
                  swap_entries: [],
                  disk_checks: [],
                  static_pods: [],
                  crictl_available: true,
                  crictl_error: null,
                  pki_certs: [],
                  pki_dir_present: true,
                  journal_tails: [],
                  findings: [],
                },
              },
              {
                node_id: NODE_WK,
                hostname: 'k8s-wk-02',
                reachable: false,
                error: 'agent tunnel disconnected',
                snapshot: null,
              },
            ],
            findings: [
              {
                code: 'control_plane_api_unreachable',
                severity: K8S_FINDING_SEVERITY.CRITICAL,
                title: 'Kubernetes API Server (:6443) is unreachable',
                detail: 'TCP :6443 not listening on k8s-cp-01',
                affected_nodes: ['k8s-cp-01'],
              },
            ],
            runbook: {
              summary: '2 remediation actions ordered for cluster recovery',
              steps: [
                {
                  step_order: 1,
                  step_kind: 'pre_check',
                  title: 'Inspect kubelet journal on k8s-cp-01',
                  description: 'Review kubelet logs before restarting services.',
                  target_node_id: NODE_CP,
                  target_hostname: 'k8s-cp-01',
                  remediation_action: null,
                  systemd_unit: 'kubelet.service',
                  requires_step_up: false,
                  requires_four_eyes: false,
                },
                {
                  step_order: 2,
                  step_kind: 'guarded_action',
                  title: 'Disable swap on k8s-cp-01',
                  description: 'Run swapoff -a to satisfy kubelet preflight.',
                  target_node_id: NODE_CP,
                  target_hostname: 'k8s-cp-01',
                  remediation_action: { kind: K8S_REMEDIATION_KIND.DISABLE_SWAP },
                  systemd_unit: null,
                  requires_step_up: true,
                  requires_four_eyes: false,
                },
                {
                  step_order: 3,
                  step_kind: 'post_check',
                  title: 'Re-run Cluster Doctor verification',
                  description: 'Verify all findings cleared.',
                  target_node_id: null,
                  target_hostname: null,
                  remediation_action: null,
                  systemd_unit: null,
                  requires_step_up: false,
                  requires_four_eyes: false,
                },
              ],
            },
          },
          meta: { request_id: 'r-doc' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const docWrap = mount(ClusterDoctorTab, {
      props: {
        hosts: [makeHost(NODE_CP, 'k8s-cp-01'), makeHost(NODE_WK, 'k8s-wk-02', { status: 'offline', tunnel_connected: false })],
        clusters: [],
        isAdmin: true,
        isOperatorOrHigher: true,
        workspaceId: WS_ID,
      },
      global: { plugins: [ui] },
    });

    await docWrap.find('[data-testid="cluster-doctor-run-btn"]').trigger('click');
    await flushPromises();
    expect(doctorCalls).toBe(1);
    expect(docWrap.text()).toContain('k8s-cp-01');
    expect(docWrap.text()).toContain('Control Plane');
    expect(docWrap.text()).toContain('k8s-wk-02');
    expect(docWrap.text()).toContain('agent tunnel disconnected');
    expect(docWrap.text()).toContain('Kubernetes API Server (:6443) is unreachable');

    await docWrap.find('[data-testid="doctor-runbook-action-2"]').trigger('click');
    expect(docWrap.emitted('remediate')?.[0]?.[0]).toMatchObject({
      host: expect.objectContaining({ id: NODE_CP }),
      target: expect.objectContaining({ kind: 'k8s', action: { kind: K8S_REMEDIATION_KIND.DISABLE_SWAP } }),
    });

    await docWrap.find('[data-testid="doctor-postcheck-rerun-btn"]').trigger('click');
    await flushPromises();
    expect(doctorCalls).toBe(2);
    docWrap.unmount();

    // 2. ClusterModal 1-click Auto-Discover from enrolled K8s host
    const testCaPem = ['-----BEGIN CERTIFICATE-----', 'MIIBFAKEPUBLICCA', '-----END CERTIFICATE-----'].join('\n');
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes(`/api/v1/hosts/${NODE_CP}/k8s-discovery`)) {
        return jsonRes({
          data: {
            checked_at: '2026-12-09T11:32:00Z',
            kubeconfig_found: true,
            source_path: '/etc/kubernetes/admin.conf',
            api_server_url: 'https://10.10.0.10:6443',
            ca_cert_pem: testCaPem,
            apiserver_port_listening: true,
            detected_lan_ip: '10.10.0.10',
            suggested_cluster_name: 'k8s-cp-01-cluster',
            notes: ['Discovered kubeadm admin.conf (public CA only)'],
          },
          meta: { request_id: 'r-disc' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const clusterWrap = mount(ClusterModal, {
      props: {
        open: true,
        hosts: [makeHost(NODE_CP, 'k8s-cp-01')],
        cluster: null,
        requireFourEyes: false,
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    document.body.querySelector<HTMLButtonElement>('[data-testid="cluster-autodiscover-btn"]')?.click();
    await flushPromises();
    await nextTick();

    expect(document.body.querySelector<HTMLInputElement>('[data-testid="cluster-name-input"]')?.value).toBe('k8s-cp-01-cluster');
    expect(document.body.querySelector<HTMLInputElement>('[data-testid="cluster-endpoint-input"]')?.value).toBe('https://10.10.0.10:6443');
    expect(document.body.querySelector<HTMLButtonElement>('[data-testid="cluster-mode-agent_tunnel"]')?.getAttribute('aria-pressed')).toBe('true');
    expect(document.body.querySelector<HTMLTextAreaElement>('[data-testid="cluster-ca-pem-input"]')?.value).toContain('BEGIN CERTIFICATE');
    clusterWrap.unmount();

    // 3. IncidentRcaPanel renders Cluster Doctor deep-link only for node-scoped incidents
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      jsonRes({ error: { code: 'NOT_FOUND', message: 'none', request_id: 'r' } }, 404),
    );
    const nodeInc: IncidentDto = {
      id: 'inc-1',
      workspace_id: WS_ID,
      rule_id: 'r-1',
      node_id: NODE_CP,
      fingerprint: 'fp-1',
      severity: 'critical',
      status: 'open',
      title: 'Kubelet down',
      summary: 'down',
      acknowledged_by: null,
      opened_at: '2026-12-09T11:00:00Z',
      resolved_at: null,
    };
    const rcaWithNode = mount(IncidentRcaPanel, {
      props: { incident: nodeInc, isOperatorOrHigher: true },
      global: { plugins: [ui] },
    });
    await flushPromises();
    const docLink = rcaWithNode.find('[data-testid="rca-open-doctor-link"]');
    expect(docLink.exists()).toBe(true);
    expect(docLink.attributes('href')).toContain('/hosts?tab=doctor');
    rcaWithNode.unmount();

    const rcaNoNode = mount(IncidentRcaPanel, {
      props: { incident: { ...nodeInc, node_id: null }, isOperatorOrHigher: true },
      global: { plugins: [ui] },
    });
    await flushPromises();
    expect(rcaNoNode.find('[data-testid="rca-open-doctor-link"]').exists()).toBe(false);
    rcaNoNode.unmount();
  });

  it('Review regressions: HostDeepTelemetryModal & HostSystemdDrawer abort and reload on host switch while loading, and NotificationCenterPopover fails closed without user.id', async () => {
    const auth = useAuthStore();
    auth.setSession('tok-w2a-reg', makeUser(USER_ADMIN_A, 'admin'));

    // 1. HostDeepTelemetryModal host-switch while Host A request is pending
    const teleSignals: AbortSignal[] = [];
    const teleUrls: string[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = String(input);
      teleUrls.push(url);
      if (init?.signal) teleSignals.push(init.signal);
      if (url.includes(NODE_CP)) {
        return new Promise<Response>(() => {});
      }
      return Promise.resolve(
        jsonRes({
          data: {
            checked_at: '2026-12-09T13:00:00Z',
            os_pretty_name: 'Ubuntu 24.04',
            kernel_version: '6.8.0',
            uptime_secs: 7200,
            cpu_model: 'AMD EPYC',
            logical_cores: 8,
            load_1m: 0.5,
            load_5m: 0.4,
            load_15m: 0.3,
            per_core_pct: [10, 15],
            mem_total_bytes: 8 * 1024 ** 3,
            mem_used_bytes: 2 * 1024 ** 3,
            mem_available_bytes: 6 * 1024 ** 3,
            mem_buffers_bytes: 0,
            mem_cached_bytes: 0,
            swap_total_bytes: 0,
            swap_used_bytes: 0,
            thermal_zones: [],
            top_processes: [],
            mounts: [],
            disk_io: [],
            network_interfaces: [],
            listening_ports: [],
            docker_available: false,
            containers: [],
          },
          meta: { request_id: 'r-wk' },
        }),
      );
    });

    const teleW = mount(HostDeepTelemetryModal, {
      props: { open: true, host: makeHost(NODE_CP, 'k8s-cp-01') },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await nextTick();
    expect(teleUrls[0]).toContain(NODE_CP);
    expect(teleSignals[0]?.aborted).toBe(false);

    await teleW.setProps({ host: makeHost(NODE_WK, 'k8s-wk-01') });
    await flushPromises();
    expect(teleSignals[0]?.aborted).toBe(true);
    expect(teleUrls.some((u) => u.includes(NODE_WK))).toBe(true);
    expect(teleW.text()).toContain('AMD EPYC');
    teleW.unmount();

    // 2. HostSystemdDrawer host-switch while Host A request is pending
    const sysSignals: AbortSignal[] = [];
    const sysUrls: string[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = String(input);
      sysUrls.push(url);
      if (init?.signal) sysSignals.push(init.signal);
      if (url.includes(NODE_CP)) {
        return new Promise<Response>(() => {});
      }
      return Promise.resolve(
        jsonRes({
          data: {
            node_id: NODE_WK,
            hostname: 'k8s-wk-01',
            collected_at: '2026-12-09T13:00:00Z',
            units: [
              {
                unit: 'containerd.service',
                load_state: 'loaded',
                active_state: 'active',
                sub_state: 'running',
                description: 'containerd container runtime',
                denied: false,
                mutation_allowed: true,
              },
            ],
            truncated: false,
          },
          meta: { request_id: 'r-sys-wk' },
        }),
      );
    });

    const sysW = mount(HostSystemdDrawer, {
      props: { open: true, host: makeHost(NODE_CP, 'k8s-cp-01'), isAdmin: true, isOperatorOrHigher: true },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await nextTick();
    expect(sysUrls[0]).toContain(NODE_CP);
    expect(sysSignals[0]?.aborted).toBe(false);

    await sysW.setProps({ host: makeHost(NODE_WK, 'k8s-wk-01') });
    await flushPromises();
    expect(sysSignals[0]?.aborted).toBe(true);
    expect(sysUrls.some((u) => u.includes(NODE_WK))).toBe(true);
    expect(sysW.text()).toContain('containerd.service');
    sysW.unmount();

    // 3. NotificationCenterPopover fails closed when auth.user.id is absent
    auth.setSession('tok-empty-id', { ...makeUser(USER_ADMIN_A, 'admin'), id: '' });
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/api/v1/approvals')) {
        return jsonRes({
          data: [
            {
              id: APR_PENDING_OTHER,
              workspace_id: WS_ID,
              action_kind: 'host.drain',
              target_id: 'worker-1',
              payload_sha256: 'a'.repeat(64),
              requested_by: USER_ADMIN_B,
              approved_by: null,
              status: 'pending',
              reason: 'Maintenance',
              created_at: '2026-12-09T12:00:00Z',
              decided_at: null,
              expires_at: futureIso(),
            },
          ],
          meta: { request_id: 'r-aprs' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-inc' } });
    });

    const router = createAppRouter(createMemoryHistory());
    await router.push('/');
    await router.isReady();
    const popW = mount(NotificationCenterPopover, {
      global: { plugins: [router, ui], stubs: { teleport: true } },
    });
    await popW.find('button').trigger('click');
    await flushPromises();
    expect(popW.find(`[data-testid="notif-approve-${APR_PENDING_OTHER}"]`).exists()).toBe(false);
    popW.unmount();
  });
});
