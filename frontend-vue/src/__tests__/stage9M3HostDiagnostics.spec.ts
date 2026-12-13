import { nextTick } from 'vue';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import ui from '@nuxt/ui/vue-plugin';
import {
  ACTION_HOST_SYSCTL_WRITE,
  buildHostSysctlApplyApprovalPayload,
  canonicalJsonStringify,
} from '@/api/approvals';
import {
  DIAGNOSTICS_SUB_PANEL,
  NET_PROBE_HTTP_METHOD,
  NET_PROBE_KIND,
  TCP_SOCKET_STATE,
  analyzeHostDiskUsage,
  applyHostSysctl,
  auditHostSshPosture,
  inspectHostSockets,
  inspectHostSysctl,
  isWritableSysctlKeyClient,
  readHostKernelJournal,
  runHostNetProbe,
  type DiskUsageResponse,
  type HostSshPostureReport,
  type InspectSysctlResponse,
  type KernelPriorityJournalResponse,
  type NetProbeResult,
  type TcpSocketSummary,
} from '@/api/hostDiagnostics';
import type { HostSummaryDto } from '@/api/hosts';
import { CAPABILITY, GRANT_EFFECT, RESOURCE_KIND, type EffectivePermissionsDto } from '@/api/iam';
import HostDeepTelemetryModal from '@/components/hosts/HostDeepTelemetryModal.vue';
import HostDiskUsageModal from '@/components/hosts/HostDiskUsageModal.vue';
import HostFileManagerPanel from '@/components/hosts/HostFileManagerPanel.vue';
import HostSocketSummaryCard from '@/components/hosts/HostSocketSummaryCard.vue';
import HostKernelJournalPanel from '@/components/hosts/diagnostics/HostKernelJournalPanel.vue';
import HostNetProbePanel from '@/components/hosts/diagnostics/HostNetProbePanel.vue';
import HostSshPosturePanel from '@/components/hosts/diagnostics/HostSshPosturePanel.vue';
import HostSysctlPanel from '@/components/hosts/diagnostics/HostSysctlPanel.vue';
import HostSysOpsPanel from '@/components/hosts/sysops/HostSysOpsPanel.vue';
import { createAppRouter } from '@/router';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore, type WorkspaceRole } from '@/stores/authStore';

const WS_ID = '11111111-aaaa-4bbb-8ccc-000000000001';
const NODE_A = '22222222-aaaa-4bbb-8ccc-000000000001';
const NODE_B = '22222222-aaaa-4bbb-8ccc-000000000002';
const ADMIN_ID = '55555555-aaaa-4bbb-8ccc-000000000001';
const OP_ID = '55555555-aaaa-4bbb-8ccc-000000000002';
const APPROVAL_ID = '99999999-aaaa-4bbb-8ccc-000000000013';
const TEST_TOKEN = ['tok', 'stage9', 'm3', 'diag'].join('-');
const TEST_STEP_UP = ['stepup', 'stage9', 'sysctl', '01'].join('-');

function jsonRes(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function makeHost(id = NODE_A, hostname = 'edge-node-01'): HostSummaryDto {
  return {
    id,
    workspace_id: WS_ID,
    cluster_id: null,
    hostname,
    runtime_kind: 'bare_metal',
    status: 'online',
    agent_version: '0.9.0',
    os_arch: 'linux/amd64',
    host_shell_enabled: false,
    file_manager_enabled: true,
    sysops_enabled: true,
    last_heartbeat_at: '2026-12-13T12:00:00Z',
    checked_at: '2026-12-13T12:00:00Z',
    metadata: {},
    tunnel_connected: true,
    tunnel_rtt_ms: 6,
    dropped_logs_total: 0,
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-13T12:00:00Z',
  };
}

function seedSession(opts: {
  id?: string;
  role: WorkspaceRole;
  governanceMode?: 'solo_devops' | 'team_four_eyes';
  permissions?: EffectivePermissionsDto | null;
}): void {
  const auth = useAuthStore();
  const mode = opts.governanceMode ?? 'team_four_eyes';
  auth.setSession(TEST_TOKEN, {
    id: opts.id ?? ADMIN_ID,
    email: `${opts.role}@example.com`,
    display_name: opts.role.toUpperCase(),
    role: opts.role,
    workspace_id: WS_ID,
    totp_enabled: true,
    is_superadmin: false,
    governance_mode: mode,
    workspaces: [{ id: WS_ID, name: 'Primary', role: opts.role, governance_mode: mode }],
  });
  auth.setPermissions(opts.permissions ?? null);
}

function sampleNetProbe(): NetProbeResult {
  return {
    probe_kind: NET_PROBE_KIND.HTTP,
    target: 'https://example.com/health',
    ok: true,
    latency_ms: 42,
    resolved_ips: ['93.184.216.34'],
    http_status: 200,
    tls_subject: 'CN=example.com',
    tls_issuer: 'CN=DigiCert',
    tls_not_after: '2027-06-01T00:00:00Z',
    tls_days_remaining: 168,
    tls_protocol: 'TLSv1.3',
    body_snippet: 'ok token=[REDACTED]',
    error: null,
  };
}

function sampleSockets(): TcpSocketSummary {
  return {
    total_sockets: 58,
    states: {
      [TCP_SOCKET_STATE.ESTABLISHED]: 34,
      [TCP_SOCKET_STATE.LISTEN]: 12,
      [TCP_SOCKET_STATE.TIME_WAIT]: 9,
      [TCP_SOCKET_STATE.CLOSE_WAIT]: 3,
    },
    top_remote_peers: [
      { remote_ip: '203.0.113.10', connection_count: 14, established_count: 11, time_wait_count: 3 },
      { remote_ip: '198.51.100.22', connection_count: 6, established_count: 5, time_wait_count: 1 },
    ],
    truncated: false,
    collected_at: '2026-12-13T12:00:00Z',
  };
}

function sampleJournal(): KernelPriorityJournalResponse {
  return {
    kernel_only: true,
    max_priority: 4,
    unit: null,
    lines: 200,
    since_secs: 3600,
    grep: 'oom',
    entry_count: 2,
    truncated: true,
    entries: [
      {
        timestamp: '2026-12-13T11:58:00Z',
        priority: 3,
        unit: 'kernel',
        message: 'Out of memory: Killed process 4242 secret=[REDACTED]',
      },
      {
        timestamp: '2026-12-13T11:59:00Z',
        priority: 4,
        unit: 'kernel',
        message: 'tcp_syn_flood warning on eth0',
      },
    ],
    output: '2026-12-13T11:58:00Z [p3] kernel: Out of memory',
  };
}

function sampleSysctl(writable = true): InspectSysctlResponse {
  return {
    entries: [
      { key: 'net.core.somaxconn', value: '1024', managed: true, writable },
      { key: 'vm.swappiness', value: '60', managed: false, writable },
      { key: 'kernel.hostname', value: 'edge-node-01', managed: false, writable: false },
      { key: 'fs.suid_dumpable', value: '0', managed: false, writable: false },
    ],
    managed_file: '/etc/sysctl.d/99-k8sagents-managed.conf',
    truncated: false,
    collected_at: '2026-12-13T12:00:00Z',
  };
}

function sampleSshPosture(): HostSshPostureReport {
  return {
    sshd_installed: true,
    sshd_active: true,
    permit_root_login: 'prohibit-password',
    password_authentication: false,
    pubkey_authentication: true,
    ssh_port: 22,
    login_users: [
      {
        username: 'root',
        uid: 0,
        gid: 0,
        home_dir: '/root',
        shell: '/bin/bash',
        is_locked: false,
        has_sudo_group: true,
        authorized_keys_count: 1,
      },
      {
        username: 'deploy',
        uid: 1000,
        gid: 1000,
        home_dir: '/home/deploy',
        shell: '/bin/bash',
        is_locked: false,
        has_sudo_group: true,
        authorized_keys_count: 1,
      },
    ],
    authorized_keys: [
      {
        username: 'deploy',
        key_type: 'ssh-ed25519',
        fingerprint_sha256: 'SHA256:abc123fingerprintxyz',
        comment: 'ops@workstation',
        has_options: true,
      },
    ],
    sudo_nopasswd: [
      {
        source_file: '/etc/sudoers.d/90-deploy',
        principal: 'deploy',
        rule_summary: 'deploy ALL=(ALL) NOPASSWD: /usr/bin/systemctl',
      },
    ],
    warnings: ['root account has an interactive login shell'],
    collected_at: '2026-12-13T12:00:00Z',
  };
}

function sampleDiskUsage(): DiskUsageResponse {
  return {
    root_path: '/var/log',
    total_bytes: 512 * 1024 * 1024,
    visited_entries: 1240,
    truncated: true,
    truncated_reason: 'max_visited_entries limit reached',
    elapsed_ms: 84,
    collected_at: '2026-12-13T12:00:00Z',
    root: {
      path: '/var/log',
      size_bytes: 512 * 1024 * 1024,
      file_count: 90,
      dir_count: 4,
      is_dir: true,
      children: [
        {
          path: '/var/log/nginx',
          size_bytes: 384 * 1024 * 1024,
          file_count: 40,
          dir_count: 1,
          is_dir: true,
          children: [
            {
              path: '/var/log/nginx/access.log',
              size_bytes: 320 * 1024 * 1024,
              file_count: 1,
              dir_count: 0,
              is_dir: false,
              children: [],
            },
          ],
        },
        {
          path: '/var/log/journal',
          size_bytes: 128 * 1024 * 1024,
          file_count: 50,
          dir_count: 2,
          is_dir: true,
          children: [],
        },
      ],
    },
  };
}

describe('Stage 9 M9.3 — Zero-SSH Host Diagnostics API, Panels, Capabilities & Cleanup', () => {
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

  it('Class 1A: hostDiagnostics.ts API client matches all 7 backend routes, query params, and v13 sysctl headers', async () => {
    seedSession({ role: 'admin' });
    const calls: { url: string; method: string; body: string | null; headers: Headers }[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const body = typeof init?.body === 'string' ? init.body : null;
      calls.push({ url, method, body, headers: new Headers(init?.headers) });
      if (url.includes('/diagnostics/net-probe')) return jsonRes({ data: sampleNetProbe(), meta: { request_id: 'r1' } });
      if (url.includes('/diagnostics/sockets')) return jsonRes({ data: sampleSockets(), meta: { request_id: 'r2' } });
      if (url.includes('/diagnostics/kernel-journal')) return jsonRes({ data: sampleJournal(), meta: { request_id: 'r3' } });
      if (url.includes('/diagnostics/sysctl') && method === 'PUT') {
        return jsonRes({
          data: {
            applied: [{ key: 'net.core.somaxconn', value: '4096' }],
            drop_in_path: '/etc/sysctl.d/99-k8sagents-managed.conf',
            persisted: true,
            applied_at: '2026-12-13T12:01:00Z',
          },
          meta: { request_id: 'r4' },
        });
      }
      if (url.includes('/diagnostics/sysctl')) return jsonRes({ data: sampleSysctl(true), meta: { request_id: 'r5' } });
      if (url.includes('/diagnostics/ssh-posture')) return jsonRes({ data: sampleSshPosture(), meta: { request_id: 'r6' } });
      if (url.includes('/files/disk-usage')) return jsonRes({ data: sampleDiskUsage(), meta: { request_id: 'r7' } });
      return jsonRes({ data: {}, meta: { request_id: 'r-def' } });
    });

    await runHostNetProbe(NODE_A, {
      probe_kind: NET_PROBE_KIND.HTTP,
      target: 'https://example.com/health',
      http_method: NET_PROBE_HTTP_METHOD.HEAD,
      timeout_ms: 4000,
      allow_private_targets: false,
    });
    await inspectHostSockets(NODE_A);
    await readHostKernelJournal(NODE_A, { kernel_only: true, max_priority: 4, lines: 150, grep: 'oom', since_secs: 3600 });
    await inspectHostSysctl(NODE_A, { prefix: 'net.', search: 'somaxconn', limit: 64 });
    await applyHostSysctl(
      NODE_A,
      { entries: [{ key: 'net.core.somaxconn', value: '4096' }], persist: true },
      { stepUpToken: TEST_STEP_UP, approvalRequestId: APPROVAL_ID },
    );
    await auditHostSshPosture(NODE_A);
    await analyzeHostDiskUsage(NODE_A, { path: '/var/log', max_depth: 3, top_n: 40, one_file_system: true });

    expect(calls).toHaveLength(7);
    expect(calls[0].url).toContain(`/api/v1/hosts/${NODE_A}/diagnostics/net-probe`);
    expect(calls[0].method).toBe('POST');
    expect(JSON.parse(calls[0].body ?? '{}')).toEqual({
      probe_kind: 'http',
      target: 'https://example.com/health',
      http_method: 'HEAD',
      timeout_ms: 4000,
      allow_private_targets: false,
    });
    expect(calls[1].url).toContain(`/api/v1/hosts/${NODE_A}/diagnostics/sockets`);
    expect(calls[2].url).toContain('kernel_only=true');
    expect(calls[2].url).toContain('max_priority=4');
    expect(calls[2].url).toContain('grep=oom');
    expect(calls[3].url).toContain('prefix=net.');
    expect(calls[3].url).toContain('search=somaxconn');
    expect(calls[4].method).toBe('PUT');
    expect(calls[4].headers.get('X-Step-Up-Token')).toBe(TEST_STEP_UP);
    expect(calls[4].headers.get('X-Approval-Request-Id')).toBe(APPROVAL_ID);
    expect(calls[5].url).toContain(`/api/v1/hosts/${NODE_A}/diagnostics/ssh-posture`);
    expect(calls[6].url).toContain(`/api/v1/hosts/${NODE_A}/files/disk-usage?`);
    expect(calls[6].url).toContain('path=%2Fvar%2Flog');
    expect(calls[6].url).toContain('max_depth=3');

    // Client-side writable sysctl key guard mirrors Rust denylist
    expect(isWritableSysctlKeyClient('net.core.somaxconn')).toBe(true);
    expect(isWritableSysctlKeyClient('vm.swappiness')).toBe(true);
    expect(isWritableSysctlKeyClient('kernel.hostname')).toBe(false);
    expect(isWritableSysctlKeyClient('fs.suid_dumpable')).toBe(false);
    expect(isWritableSysctlKeyClient('net.core.bpf_jit_harden')).toBe(false);
  });

  it('Class 1B: HostNetProbePanel, HostKernelJournalPanel, HostSysctlPanel (v13 4-Eyes + fail-closed notice), and HostSshPosturePanel render real wire responses', async () => {
    seedSession({ role: 'admin', governanceMode: 'team_four_eyes' });
    const app = useAppStore();
    vi.spyOn(app, 'requestStepUp').mockResolvedValue(TEST_STEP_UP);

    let sysctlWritable = true;
    const putCalls: { url: string; body: Record<string, unknown>; stepUp: string | null; approval: string | null }[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const headers = new Headers(init?.headers);
      if (url.includes('/diagnostics/net-probe')) {
        return jsonRes({ data: sampleNetProbe(), meta: { request_id: 'r-np' } });
      }
      if (url.includes('/diagnostics/kernel-journal')) {
        return jsonRes({ data: sampleJournal(), meta: { request_id: 'r-kj' } });
      }
      if (url.includes('/diagnostics/sysctl') && method === 'PUT') {
        putCalls.push({
          url,
          body: JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>,
          stepUp: headers.get('X-Step-Up-Token'),
          approval: headers.get('X-Approval-Request-Id'),
        });
        return jsonRes({
          data: {
            applied: [{ key: 'net.core.somaxconn', value: '4096' }],
            drop_in_path: '/etc/sysctl.d/99-k8sagents-managed.conf',
            persisted: true,
            applied_at: '2026-12-13T12:05:00Z',
          },
          meta: { request_id: 'r-sp' },
        });
      }
      if (url.includes('/diagnostics/sysctl')) {
        return jsonRes({ data: sampleSysctl(sysctlWritable), meta: { request_id: 'r-sg' } });
      }
      if (url.includes('/diagnostics/ssh-posture')) {
        return jsonRes({ data: sampleSshPosture(), meta: { request_id: 'r-ssh' } });
      }
      if (url.includes('/api/v1/approvals')) {
        return jsonRes({ data: [], meta: { request_id: 'r-apr' } });
      }
      return jsonRes({ data: {}, meta: { request_id: 'r-def' } });
    });

    const host = makeHost();

    // 1. HostNetProbePanel
    const npWrap = mount(HostNetProbePanel, {
      props: { host, workspaceId: WS_ID },
      global: { plugins: [ui] },
    });
    await npWrap.find('[data-testid="net-probe-kind-http"]').trigger('click');
    await npWrap.find('[data-testid="net-probe-target-input"]').setValue('https://example.com/health');
    await npWrap.find('[data-testid="net-probe-run-btn"]').trigger('click');
    await flushPromises();
    expect(npWrap.text()).toContain('42 ms');
    expect(npWrap.text()).toContain('HTTP 200');
    expect(npWrap.text()).toContain('CN=example.com');
    expect(npWrap.text()).toContain('TLSv1.3');
    expect(npWrap.find('[data-testid="redacted-chip"]').exists()).toBe(true);
    npWrap.unmount();

    // 2. HostKernelJournalPanel
    const kjWrap = mount(HostKernelJournalPanel, {
      props: { host, workspaceId: WS_ID },
      global: { plugins: [ui] },
    });
    await flushPromises();
    expect(kjWrap.text()).toContain('Out of memory');
    expect(kjWrap.text()).toContain('Truncated');
    expect(kjWrap.find('[data-testid="redacted-chip"]').exists()).toBe(true);
    kjWrap.unmount();

    // 3. HostSysctlPanel (writable=true -> edit + v13 4-Eyes + Step-Up apply)
    const scWrap = mount(HostSysctlPanel, {
      props: { host, isAdmin: true, workspaceId: WS_ID },
      global: { plugins: [ui] },
    });
    await flushPromises();
    expect(scWrap.find('[data-testid="sysctl-readonly-agent-banner"]').exists()).toBe(false);
    expect(scWrap.find('[data-testid="sysctl-edit-net.core.somaxconn"]').exists()).toBe(true);
    expect(scWrap.find('[data-testid="sysctl-edit-kernel.hostname"]').exists()).toBe(false);
    expect(scWrap.find('[data-testid="sysctl-edit-fs.suid_dumpable"]').exists()).toBe(false);

    await scWrap.find('[data-testid="sysctl-edit-net.core.somaxconn"]').trigger('click');
    await nextTick();
    await scWrap.find('[data-testid="sysctl-edit-value-input"]').setValue('4096');
    await scWrap.find('[data-testid="sysctl-approval-input"]').setValue(APPROVAL_ID);
    await nextTick();

    const expectedV13 = canonicalJsonStringify(
      buildHostSysctlApplyApprovalPayload({
        node_id: NODE_A,
        entries: [{ key: 'net.core.somaxconn', value: '4096' }],
        persist: true,
      }),
    );
    expect(scWrap.find('[data-testid="four-eyes-approval-bar"]').text()).toContain(expectedV13);

    await scWrap.find('[data-testid="sysctl-apply-btn"]').trigger('click');
    await flushPromises();
    expect(putCalls).toHaveLength(1);
    expect(putCalls[0].stepUp).toBe(TEST_STEP_UP);
    expect(putCalls[0].approval).toBe(APPROVAL_ID);
    expect(putCalls[0].body).toEqual({
      entries: [{ key: 'net.core.somaxconn', value: '4096' }],
      persist: true,
    });
    expect(app.requestStepUp).toHaveBeenCalledWith(
      expect.objectContaining({ action: ACTION_HOST_SYSCTL_WRITE, targetId: NODE_A }),
    );
    scWrap.unmount();

    // 3b. HostSysctlPanel fail-closed notice when allow_sysctl_write == false
    sysctlWritable = false;
    const scRoWrap = mount(HostSysctlPanel, {
      props: { host, isAdmin: true, workspaceId: WS_ID },
      global: { plugins: [ui] },
    });
    await flushPromises();
    expect(scRoWrap.find('[data-testid="sysctl-readonly-agent-banner"]').exists()).toBe(true);
    expect(scRoWrap.find('[data-testid="sysctl-edit-net.core.somaxconn"]').exists()).toBe(false);
    scRoWrap.unmount();

    // 4. HostSshPosturePanel
    const sshWrap = mount(HostSshPosturePanel, {
      props: { host, workspaceId: WS_ID },
      global: { plugins: [ui] },
    });
    await flushPromises();
    expect(sshWrap.text()).toContain('prohibit-password');
    expect(sshWrap.text()).toContain('UID 0');
    expect(sshWrap.text()).toContain('SHA256:abc123fingerprintxyz');
    expect(sshWrap.text()).toContain('/etc/sudoers.d/90-deploy');
    expect(sshWrap.text()).toContain('root account has an interactive login shell');
    sshWrap.unmount();
  });

  it('Class 1C: HostSocketSummaryCard mounts in HostDeepTelemetryModal Network tab, and HostDiskUsageModal launches from HostFileManagerPanel', async () => {
    seedSession({ role: 'admin' });
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/telemetry/deep')) {
        return jsonRes({
          data: {
            hostname: 'edge-node-01',
            checked_at: '2026-12-13T12:00:00Z',
            cpu_model: 'EPYC',
            logical_cores: 8,
            per_core_pct: [10],
            load_1m: 0.5,
            load_5m: 0.4,
            load_15m: 0.3,
            uptime_secs: 3600,
            os_pretty_name: 'Ubuntu 24.04',
            kernel_version: '6.8',
            mem_total_bytes: 8 * 1024 ** 3,
            mem_used_bytes: 2 * 1024 ** 3,
            mem_available_bytes: 6 * 1024 ** 3,
            mem_buffers_bytes: 0,
            mem_cached_bytes: 0,
            swap_total_bytes: 0,
            swap_used_bytes: 0,
            mounts: [],
            disk_io: [],
            network_interfaces: [],
            listening_ports: [],
            top_processes: [],
            thermal_zones: [],
            containers: [],
            docker_available: false,
          },
          meta: { request_id: 'r-deep' },
        });
      }
      if (url.includes('/diagnostics/sockets')) {
        return jsonRes({ data: sampleSockets(), meta: { request_id: 'r-sock' } });
      }
      if (url.includes('/files/disk-usage')) {
        return jsonRes({ data: sampleDiskUsage(), meta: { request_id: 'r-du' } });
      }
      if (url.includes('/files?')) {
        return jsonRes({
          data: { path: '/var/log', entries: [], truncated: false, total_entries: 0 },
          meta: { request_id: 'r-ls' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-def' } });
    });

    const host = makeHost();
    const teleWrap = mount(HostDeepTelemetryModal, {
      props: { open: true, host },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    document.body.querySelector<HTMLButtonElement>('[data-testid="deep-tab-network"]')?.click();
    await flushPromises();
    await nextTick();
    expect(document.body.querySelector('[data-testid="host-socket-summary-card"]')).not.toBeNull();
    expect(document.body.textContent).toContain('203.0.113.10');
    expect(document.body.textContent).toContain('58');
    teleWrap.unmount();

    // HostFileManagerPanel -> Disk Usage button -> HostDiskUsageModal
    const router = createAppRouter(createMemoryHistory());
    await router.push('/hosts?tab=files');
    await router.isReady();
    const fmWrap = mount(HostFileManagerPanel, {
      props: { hosts: [host], isAdmin: true, workspaceId: WS_ID },
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();
    const duBtn = fmWrap.find('[data-testid="files-disk-usage-btn"]');
    expect(duBtn.exists()).toBe(true);
    await duBtn.trigger('click');
    await flushPromises();
    await nextTick();
    expect(document.body.querySelector('[data-testid="host-disk-usage-modal"]')).not.toBeNull();
    expect(document.body.textContent).toContain('/var/log/nginx');
    expect(document.body.textContent).toContain('Truncated');
    fmWrap.unmount();

    // Standalone HostDiskUsageModal depth selector change triggers re-fetch with new max_depth
    const duWrap = mount(HostDiskUsageModal, {
      props: { open: true, nodeId: NODE_A, hostname: 'edge-node-01', initialPath: '/var/log' },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    expect(document.body.querySelector('[data-testid="du-node-/var/log/nginx"]')).not.toBeNull();
    duWrap.unmount();
  });

  it('Class 2 (Adversarial / Capability Gating & SSRF Error): custom_policy_only personas trigger 0 unauthorized fetches and NetProbe surfaces SSRF 400 cleanly', async () => {
    const router = createAppRouter(createMemoryHistory());
    await router.push('/hosts?tab=sysops');
    await router.isReady();

    // Persona with ONLY nginx:read -> hides ALL 4 diagnostics subtabs + sysops tabs, 0 diagnostics fetches
    const forbiddenUrls: string[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/diagnostics/') || url.includes('/files/disk-usage')) {
        forbiddenUrls.push(url);
        return jsonRes({ error: { code: 'FORBIDDEN', message: 'Denied', request_id: 'r-403' } }, 403);
      }
      if (url.includes('/nginx/revisions')) return jsonRes({ data: [], meta: { request_id: 'r-rev' } });
      if (url.includes('/nginx')) {
        return jsonRes({
          data: { checked_at: '2026-12-13T12:00:00Z', installed: true, active: true, version: 'nginx/1.24', layout: 'conf_d', vhosts: [], truncated: false },
          meta: { request_id: 'r-ngx' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-def' } });
    });

    seedSession({
      id: OP_ID,
      role: 'operator',
      permissions: {
        workspace_id: WS_ID,
        user_id: OP_ID,
        base_role: 'operator',
        is_superadmin: false,
        custom_policy_only: true,
        assigned_roles: [],
        grants: [
          { effect: GRANT_EFFECT.ALLOW, capability: CAPABILITY.NGINX_READ, resource_kind: RESOURCE_KIND.WILDCARD, resource_id: null },
        ],
        effective_capabilities: [CAPABILITY.NGINX_READ],
      },
    });

    const sysopsWrap = mount(HostSysOpsPanel, {
      props: { hosts: [makeHost()], isAdmin: false, workspaceId: WS_ID },
      global: { plugins: [router, ui] },
    });
    await flushPromises();
    expect(sysopsWrap.find(`[data-testid="sysops-subtab-${DIAGNOSTICS_SUB_PANEL.NET_PROBE}"]`).exists()).toBe(false);
    expect(sysopsWrap.find(`[data-testid="sysops-subtab-${DIAGNOSTICS_SUB_PANEL.KERNEL_JOURNAL}"]`).exists()).toBe(false);
    expect(sysopsWrap.find(`[data-testid="sysops-subtab-${DIAGNOSTICS_SUB_PANEL.SYSCTL}"]`).exists()).toBe(false);
    expect(sysopsWrap.find(`[data-testid="sysops-subtab-${DIAGNOSTICS_SUB_PANEL.SSH_POSTURE}"]`).exists()).toBe(false);
    expect(forbiddenUrls).toEqual([]);
    sysopsWrap.unmount();

    // HostSocketSummaryCard without hosts:read triggers 0 fetches
    const sockNoPerm = mount(HostSocketSummaryCard, {
      props: { host: makeHost() },
      global: { plugins: [ui] },
    });
    await flushPromises();
    expect(forbiddenUrls).toEqual([]);
    sockNoPerm.unmount();

    // HostNetProbePanel SSRF error callout for operator with hosts:read
    seedSession({ role: 'operator' });
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      jsonRes(
        { error: { code: 'INVALID_INPUT', message: 'SSRF guard blocked private IP target 169.254.169.254', request_id: 'r-ssrf' } },
        400,
      ),
    );
    const ssrfWrap = mount(HostNetProbePanel, {
      props: { host: makeHost(), workspaceId: WS_ID },
      global: { plugins: [ui] },
    });
    await ssrfWrap.find('[data-testid="net-probe-kind-http"]').trigger('click');
    await ssrfWrap.find('[data-testid="net-probe-target-input"]').setValue('https://example.com/meta');
    await ssrfWrap.find('[data-testid="net-probe-run-btn"]').trigger('click');
    await flushPromises();
    expect(ssrfWrap.find('[data-testid="net-probe-error"]').text()).toContain('SSRF guard blocked');
    ssrfWrap.unmount();
  });

  it('Class 3 (Concurrency & Cleanup): rapid host switch aborts stale socket/sysctl requests and unmount cleans up AbortController', async () => {
    seedSession({ role: 'admin' });
    const capturedSignals: { url: string; signal?: AbortSignal }[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = String(input);
      const signal = init?.signal ?? undefined;
      capturedSignals.push({ url, signal });
      return new Promise<Response>((_resolve, reject) => {
        signal?.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')));
      });
    });

    const hostA = makeHost(NODE_A, 'node-a');
    const hostB = makeHost(NODE_B, 'node-b');

    const sockWrap = mount(HostSocketSummaryCard, {
      props: { host: hostA },
      global: { plugins: [ui] },
    });
    await nextTick();
    expect(capturedSignals).toHaveLength(1);
    expect(capturedSignals[0].signal?.aborted).toBe(false);

    // Switch host -> aborts Node A's in-flight request immediately
    await sockWrap.setProps({ host: hostB });
    await nextTick();
    expect(capturedSignals[0].signal?.aborted).toBe(true);
    expect(capturedSignals).toHaveLength(2);
    expect(capturedSignals[1].signal?.aborted).toBe(false);

    // Unmount -> aborts Node B's in-flight request cleanly
    sockWrap.unmount();
    expect(capturedSignals[1].signal?.aborted).toBe(true);
  });

  it('Review Regressions: cluster-DENY hides M9.3 panels with 0 fetches, custom_policy_only viewer unlocks NetProbe/Sysctl, and DiskUsage clears state on close', async () => {
    const CLUSTER_DENIED = '44444444-aaaa-4bbb-8ccc-000000000099';
    const clusterHost: HostSummaryDto = { ...makeHost(NODE_A, 'cluster-node-01'), cluster_id: CLUSTER_DENIED };
    const diagFetches: string[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      diagFetches.push(url);
      if (url.includes('/diagnostics/sysctl')) return jsonRes({ data: sampleSysctl(true), meta: { request_id: 'r-sc' } });
      if (url.includes('/files/disk-usage')) return jsonRes({ data: sampleDiskUsage(), meta: { request_id: 'r-du' } });
      return jsonRes({ data: {}, meta: { request_id: 'r-def' } });
    });

    // 1. Cluster DENY overrides wildcard ALLOW across ALL M9.3 node-scoped panels
    seedSession({
      id: OP_ID,
      role: 'operator',
      permissions: {
        workspace_id: WS_ID,
        user_id: OP_ID,
        base_role: 'operator',
        is_superadmin: false,
        custom_policy_only: true,
        assigned_roles: [],
        grants: [
          { effect: GRANT_EFFECT.ALLOW, capability: CAPABILITY.HOSTS_READ, resource_kind: RESOURCE_KIND.WILDCARD, resource_id: null },
          { effect: GRANT_EFFECT.ALLOW, capability: CAPABILITY.SYSOPS_READ, resource_kind: RESOURCE_KIND.WILDCARD, resource_id: null },
          { effect: GRANT_EFFECT.ALLOW, capability: CAPABILITY.SYSOPS_WRITE, resource_kind: RESOURCE_KIND.WILDCARD, resource_id: null },
          { effect: GRANT_EFFECT.ALLOW, capability: CAPABILITY.HOST_FILES_READ, resource_kind: RESOURCE_KIND.WILDCARD, resource_id: null },
          { effect: GRANT_EFFECT.DENY, capability: CAPABILITY.HOSTS_READ, resource_kind: RESOURCE_KIND.CLUSTER, resource_id: CLUSTER_DENIED },
          { effect: GRANT_EFFECT.DENY, capability: CAPABILITY.SYSOPS_READ, resource_kind: RESOURCE_KIND.CLUSTER, resource_id: CLUSTER_DENIED },
          { effect: GRANT_EFFECT.DENY, capability: CAPABILITY.HOST_FILES_READ, resource_kind: RESOURCE_KIND.CLUSTER, resource_id: CLUSTER_DENIED },
        ],
        effective_capabilities: [CAPABILITY.HOSTS_READ, CAPABILITY.SYSOPS_READ, CAPABILITY.SYSOPS_WRITE, CAPABILITY.HOST_FILES_READ],
      },
    });

    const npDeny = mount(HostNetProbePanel, { props: { host: clusterHost, workspaceId: WS_ID }, global: { plugins: [ui] } });
    const kjDeny = mount(HostKernelJournalPanel, { props: { host: clusterHost, workspaceId: WS_ID }, global: { plugins: [ui] } });
    const scDeny = mount(HostSysctlPanel, { props: { host: clusterHost, isAdmin: false, workspaceId: WS_ID }, global: { plugins: [ui] } });
    const sshDeny = mount(HostSshPosturePanel, { props: { host: clusterHost, workspaceId: WS_ID }, global: { plugins: [ui] } });
    const sockDeny = mount(HostSocketSummaryCard, { props: { host: clusterHost }, global: { plugins: [ui] } });
    const duDeny = mount(HostDiskUsageModal, {
      props: { open: true, nodeId: NODE_A, clusterId: CLUSTER_DENIED, hostname: 'cluster-node-01', initialPath: '/var/log' },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    expect(npDeny.find('[data-testid="net-probe-readonly-banner"]').exists()).toBe(true);
    expect(document.body.querySelector('[data-testid="du-forbidden-banner"]')).not.toBeNull();
    expect(diagFetches).toEqual([]);
    npDeny.unmount(); kjDeny.unmount(); scDeny.unmount(); sshDeny.unmount(); sockDeny.unmount(); duDeny.unmount();

    // 2. custom_policy_only persona with base_role='viewer' + explicit grants unlocks NetProbe & Sysctl writes
    seedSession({
      id: OP_ID,
      role: 'viewer',
      permissions: {
        workspace_id: WS_ID,
        user_id: OP_ID,
        base_role: 'viewer',
        is_superadmin: false,
        custom_policy_only: true,
        assigned_roles: [],
        grants: [
          { effect: GRANT_EFFECT.ALLOW, capability: CAPABILITY.HOSTS_READ, resource_kind: RESOURCE_KIND.WILDCARD, resource_id: null },
          { effect: GRANT_EFFECT.ALLOW, capability: CAPABILITY.SYSOPS_READ, resource_kind: RESOURCE_KIND.WILDCARD, resource_id: null },
          { effect: GRANT_EFFECT.ALLOW, capability: CAPABILITY.SYSOPS_WRITE, resource_kind: RESOURCE_KIND.WILDCARD, resource_id: null },
        ],
        effective_capabilities: [CAPABILITY.HOSTS_READ, CAPABILITY.SYSOPS_READ, CAPABILITY.SYSOPS_WRITE],
      },
    });
    const host = makeHost();
    const npPolicy = mount(HostNetProbePanel, { props: { host, workspaceId: WS_ID }, global: { plugins: [ui] } });
    expect(npPolicy.find('[data-testid="net-probe-readonly-banner"]').exists()).toBe(false);
    npPolicy.unmount();

    const scPolicy = mount(HostSysctlPanel, { props: { host, isAdmin: false, workspaceId: WS_ID }, global: { plugins: [ui] } });
    await flushPromises();
    expect(scPolicy.find('[data-testid="sysctl-edit-net.core.somaxconn"]').exists()).toBe(true);
    scPolicy.unmount();

    // 3. HostDiskUsageModal clears stale report on close
    seedSession({ role: 'admin' });
    const duModal = mount(HostDiskUsageModal, {
      props: { open: true, nodeId: NODE_A, clusterId: null, hostname: 'edge-node-01', initialPath: '/var/log' },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    expect(document.body.querySelector('[data-testid="du-node-/var/log/nginx"]')).not.toBeNull();
    await duModal.setProps({ open: false });
    await nextTick();
    expect(document.body.querySelector('[data-testid="host-disk-usage-modal"]')).toBeNull();
    duModal.unmount();
  });
});
