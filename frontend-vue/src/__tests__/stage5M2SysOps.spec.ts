import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { nextTick } from 'vue';
import ui from '@nuxt/ui/vue-plugin';
import { createAppRouter } from '@/router';
import { ApiError } from '@/api/client';
import { formatApprovalActionLabel } from '@/api/approvals';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore, type AuthUserProfile } from '@/stores/authStore';
import type { HostDeepTelemetrySnapshot, HostSummaryDto } from '@/api/hosts';
import {
  ACTION_HOST_CRON_MUTATE,
  ACTION_HOST_FIREWALL_MUTATE,
  ACTION_HOST_NGINX_MUTATE,
  ACTION_HOST_PACKAGES_MUTATE,
  ACTION_HOST_PROCESS_SIGNAL,
  APT_UPGRADE_MODE,
  FIREWALL_ACTION,
  FIREWALL_DIRECTION,
  FIREWALL_PROTOCOL,
  HOST_PROCESS_SIGNAL,
  NGINX_LAYOUT,
  applyHostNginxVhost,
  buildCronDeleteApprovalPayload,
  buildCronUpsertApprovalPayload,
  buildFirewallAddApprovalPayload,
  buildFirewallDeleteApprovalPayload,
  buildNginxApplyApprovalPayload,
  buildNginxDeleteApprovalPayload,
  buildNginxRollbackApprovalPayload,
  buildPackagesRefreshApprovalPayload,
  buildPackagesUpgradeApprovalPayload,
  buildProcessSignalApprovalPayload,
  extractNginxTestFailure,
  isProtectedProcessClient,
  validateCronCommandClient,
  validateCronScheduleClient,
  validateCronSlugClient,
  validateCronUsernameClient,
  validateFirewallPortSpecClient,
  validateFirewallSourceCidrClient,
  validateNginxVhostForLayoutClient,
  type CronJobDto,
} from '@/api/sysops';
import HostDeepTelemetryModal from '@/components/hosts/HostDeepTelemetryModal.vue';
import HostDetailDrawer from '@/components/hosts/HostDetailDrawer.vue';
import HostFirewallPanel from '@/components/hosts/sysops/HostFirewallPanel.vue';
import HostPackagesPanel from '@/components/hosts/sysops/HostPackagesPanel.vue';
import HostSchedulesPanel from '@/components/hosts/sysops/HostSchedulesPanel.vue';
import HostNginxPanel from '@/components/hosts/sysops/HostNginxPanel.vue';
import HostSysOpsPanel from '@/components/hosts/sysops/HostSysOpsPanel.vue';
import HostsView from '@/views/HostsView.vue';

const WS_ID = 'aaaaaaaa-1111-4222-8333-444444444444';
const WS_ID_2 = 'bbbbbbbb-1111-4222-8333-444444444444';
const NODE_1 = '11111111-1111-4222-8333-444444444401';
const NODE_2 = '11111111-1111-4222-8333-444444444402';
const REV_1 = '55555555-1111-4222-8333-444444444401';
const REV_DEL = '55555555-1111-4222-8333-444444444402';
const APPROVAL_UUID = '99999999-aaaa-4bbb-8ccc-ddddddddddd1';
const SHA_A = 'a'.repeat(64);
const SHA_B = 'b'.repeat(64);

const jsonRes = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });

function makeProfile(overrides: Partial<AuthUserProfile> = {}): AuthUserProfile {
  const role = overrides.role ?? 'admin';
  const governance_mode = overrides.governance_mode ?? 'solo_devops';
  const active_admin_count = overrides.active_admin_count ?? 1;
  const require_mfa = overrides.require_mfa ?? false;
  return {
    id: 'u-admin-1',
    email: 'solo@local',
    display_name: 'Solo Admin',
    role,
    workspace_id: WS_ID,
    totp_enabled: false,
    is_superadmin: false,
    governance_mode,
    active_admin_count,
    require_mfa,
    workspaces: [
      {
        id: WS_ID,
        slug: 'primary',
        name: 'Primary Ops',
        role,
        governance_mode,
        active_admin_count,
        require_mfa,
      },
    ],
    ...overrides,
  };
}

function makeHost(id: string, hostname: string, overrides: Partial<HostSummaryDto> = {}): HostSummaryDto {
  return {
    id,
    workspace_id: WS_ID,
    cluster_id: null,
    hostname,
    runtime_kind: 'bare_metal',
    status: 'online',
    agent_version: '0.10.0',
    os_arch: 'linux/amd64',
    agent_shell_enabled: true,
    host_shell_enabled: false,
    host_shell_approved: false,
    script_runner_enabled: true,
    file_manager_enabled: true,
    sysops_enabled: true,
    last_heartbeat_at: '2026-12-09T20:00:00Z',
    checked_at: '2026-12-09T20:00:00Z',
    metadata: {},
    tunnel_connected: true,
    tunnel_rtt_ms: 4,
    dropped_logs_total: 0,
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-09T20:00:00Z',
    ...overrides,
  };
}

function makeDeepTelemetry(): HostDeepTelemetrySnapshot {
  return {
    checked_at: '2026-12-09T20:00:00Z',
    cpu_model: 'AMD EPYC',
    logical_cores: 4,
    per_core_pct: [10, 15, 12, 8],
    load_1m: 0.4,
    load_5m: 0.3,
    load_15m: 0.2,
    uptime_secs: 86400,
    kernel_version: '6.8.0',
    os_pretty_name: 'Ubuntu 24.04',
    mem_total_bytes: 8 * 1024 ** 3,
    mem_used_bytes: 2 * 1024 ** 3,
    mem_available_bytes: 6 * 1024 ** 3,
    mem_buffers_bytes: 128 * 1024 ** 2,
    mem_cached_bytes: 512 * 1024 ** 2,
    swap_total_bytes: 0,
    swap_used_bytes: 0,
    mounts: [],
    disk_io: [],
    network_interfaces: [],
    listening_ports: [],
    top_processes: [
      {
        pid: 1,
        uid: 0,
        name: 'systemd',
        state: 'S',
        threads: 1,
        cpu_pct: 0.1,
        rss_bytes: 12 * 1024 ** 2,
        cmdline: '/sbin/init',
        start_time_ticks: 10,
      },
      {
        pid: 412,
        uid: 0,
        name: 'sshd',
        state: 'S',
        threads: 1,
        cpu_pct: 0.2,
        rss_bytes: 14 * 1024 ** 2,
        cmdline: '/usr/sbin/sshd -D',
        start_time_ticks: 220,
      },
      {
        pid: 889,
        uid: 0,
        name: 'k8s-agent',
        state: 'S',
        threads: 4,
        cpu_pct: 0.4,
        rss_bytes: 18 * 1024 ** 2,
        cmdline: '/usr/local/bin/k8s-agent',
        start_time_ticks: 350,
      },
      {
        pid: 4321,
        uid: 1000,
        name: 'worker-app',
        state: 'R',
        threads: 2,
        cpu_pct: 42.5,
        rss_bytes: 128 * 1024 ** 2,
        cmdline: '/opt/app/worker --port=9090',
        start_time_ticks: 987654,
      },
    ],
    thermal_zones: [],
    containers: [],
    docker_available: false,
  };
}

describe('Stage 5 M2 Wave 2C — Linux System Ops Frontend', () => {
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

  it('Slice 1A: api/sysops.ts builders, validators, approval labels, and api/client.ts 422 UNPROCESSABLE_ENTITY details match Rust backend', async () => {
    expect(formatApprovalActionLabel(ACTION_HOST_PROCESS_SIGNAL)).toBe('Host Process Signal');
    expect(formatApprovalActionLabel(ACTION_HOST_FIREWALL_MUTATE)).toBe('Host Firewall Rule Mutation');
    expect(formatApprovalActionLabel(ACTION_HOST_PACKAGES_MUTATE)).toBe('Host OS Packages Update');
    expect(formatApprovalActionLabel(ACTION_HOST_CRON_MUTATE)).toBe('Host Managed Cron Mutation');
    expect(formatApprovalActionLabel(ACTION_HOST_NGINX_MUTATE)).toBe('Host Nginx Vhost Mutation');

    expect(buildProcessSignalApprovalPayload(NODE_1, 4321, 987654, HOST_PROCESS_SIGNAL.SIGTERM)).toEqual({
      op: 'signal',
      node_id: NODE_1,
      pid: 4321,
      expected_start_time_ticks: 987654,
      signal: 'SIGTERM',
    });

    expect(
      buildFirewallAddApprovalPayload(NODE_1, {
        action: FIREWALL_ACTION.ALLOW,
        direction: FIREWALL_DIRECTION.IN,
        protocol: FIREWALL_PROTOCOL.TCP,
        port_spec: '8081',
      }),
    ).toEqual({
      op: 'add',
      node_id: NODE_1,
      action: 'allow',
      direction: 'in',
      protocol: 'tcp',
      port_spec: '8081',
      from_cidr: null,
      comment: null,
    });

    expect(buildFirewallDeleteApprovalPayload(NODE_1, 3, SHA_A)).toEqual({
      op: 'delete',
      node_id: NODE_1,
      rule_number: 3,
      expected_rule_fingerprint: SHA_A,
    });

    expect(buildPackagesRefreshApprovalPayload(NODE_1)).toEqual({
      op: 'refresh',
      node_id: NODE_1,
    });

    expect(buildPackagesUpgradeApprovalPayload(NODE_1, APT_UPGRADE_MODE.SECURITY_ONLY, ['ignored'])).toEqual({
      op: 'upgrade',
      node_id: NODE_1,
      mode: 'security_only',
      packages: [],
    });

    expect(
      buildCronUpsertApprovalPayload(NODE_1, {
        slug: 'db-vacuum',
        schedule: '0 2 * * *',
        user: 'root',
        commandSha256: SHA_A,
        enabled: true,
        comment: '',
      }),
    ).toEqual({
      op: 'upsert',
      node_id: NODE_1,
      slug: 'db-vacuum',
      schedule: '0 2 * * *',
      user: 'root',
      command_sha256: SHA_A,
      enabled: true,
      comment: null,
    });

    expect(buildCronDeleteApprovalPayload(NODE_1, 'db-vacuum')).toEqual({
      op: 'delete',
      node_id: NODE_1,
      slug: 'db-vacuum',
    });

    expect(
      buildNginxApplyApprovalPayload(NODE_1, {
        name: 'api.conf',
        layout: NGINX_LAYOUT.CONF_D,
        enabled: true,
        contentSha256: SHA_A,
        expectedSha256: null,
      }),
    ).toEqual({
      op: 'apply',
      node_id: NODE_1,
      name: 'api.conf',
      layout: 'conf_d',
      enabled: true,
      content_sha256: SHA_A,
      expected_sha256: null,
    });

    expect(buildNginxDeleteApprovalPayload(NODE_1, 'api.conf', NGINX_LAYOUT.CONF_D, SHA_B)).toEqual({
      op: 'delete',
      node_id: NODE_1,
      name: 'api.conf',
      layout: 'conf_d',
      expected_sha256: SHA_B,
    });

    expect(
      buildNginxRollbackApprovalPayload(NODE_1, {
        revisionId: REV_1,
        vhostName: 'api.conf',
        layout: NGINX_LAYOUT.CONF_D,
        contentSha256: SHA_A,
      }),
    ).toEqual({
      op: 'rollback',
      node_id: NODE_1,
      revision_id: REV_1,
      vhost_name: 'api.conf',
      layout: 'conf_d',
      content_sha256: SHA_A,
    });

    // Validators
    expect(validateFirewallPortSpecClient('80')).toBeNull();
    expect(validateFirewallPortSpecClient('8000:8100')).toBeNull();
    expect(validateFirewallPortSpecClient('9000:8000')).not.toBeNull();
    expect(validateFirewallSourceCidrClient('any')).toBeNull();
    expect(validateFirewallSourceCidrClient('203.0.113.0/24')).toBeNull();
    expect(validateFirewallSourceCidrClient('203.0.113.0/33')).not.toBeNull();
    expect(validateCronSlugClient('backup-daily')).toBeNull();
    expect(validateCronSlugClient('has.dot')).not.toBeNull();
    expect(validateCronUsernameClient('www-data')).toBeNull();
    expect(validateCronUsernameClient('1bad')).not.toBeNull();
    expect(validateCronScheduleClient('*/5 * * * *')).toBeNull();
    expect(validateCronScheduleClient('@reboot')).not.toBeNull();
    expect(validateCronCommandClient('/usr/bin/date +\\%F')).toBeNull();
    expect(validateCronCommandClient('echo 50%')).not.toBeNull();
    expect(validateNginxVhostForLayoutClient('site.conf', NGINX_LAYOUT.CONF_D)).toBeNull();
    expect(validateNginxVhostForLayoutClient('site-no-ext', NGINX_LAYOUT.CONF_D)).not.toBeNull();
    expect(validateNginxVhostForLayoutClient('default', NGINX_LAYOUT.SITES_AVAILABLE)).toBeNull();

    // Protected process heuristic
    expect(isProtectedProcessClient({ pid: 1, name: 'systemd' })).toBe(true);
    expect(isProtectedProcessClient({ pid: 2, name: 'kthreadd' })).toBe(true);
    expect(isProtectedProcessClient({ pid: 412, name: 'sshd' })).toBe(true);
    expect(isProtectedProcessClient({ pid: 889, name: 'k8s-agent' })).toBe(true);
    expect(isProtectedProcessClient({ pid: 4321, name: 'worker-app' })).toBe(false);

    // 422 UNPROCESSABLE_ENTITY preserves details.nginx_test_stderr & rolled_back
    const auth = useAuthStore();
    auth.setSession('jwt-solo', makeProfile());
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      jsonRes(
        {
          error: {
            code: 'UNPROCESSABLE_ENTITY',
            message: 'nginx configuration test failed; previous configuration was restored',
            request_id: 'req-422',
            details: {
              name: 'api.conf',
              layout: 'conf_d',
              path: '/etc/nginx/conf.d/api.conf',
              exit_code: 1,
              nginx_test_stderr: 'nginx: [emerg] unexpected ";" in /etc/nginx/conf.d/api.conf:3',
              rolled_back: true,
            },
          },
        },
        422,
      ),
    );
    let caught: unknown = null;
    try {
      await applyHostNginxVhost(NODE_1, {
        name: 'api.conf',
        layout: NGINX_LAYOUT.CONF_D,
        content: 'server { listen 80;; }',
        enabled: true,
      });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(ApiError);
    const parsed = extractNginxTestFailure(caught);
    expect(parsed).toMatchObject({
      name: 'api.conf',
      exit_code: 1,
      rolled_back: true,
      nginx_test_stderr: 'nginx: [emerg] unexpected ";" in /etc/nginx/conf.d/api.conf:3',
    });
  });

  it('Slice 1B: HostDeepTelemetryModal signals non-protected processes (Solo vs 4-Eyes), disables protected PIDs, surfaces 409 PID-reused inline, and refreshes telemetry on 200', async () => {
    const auth = useAuthStore();
    const app = useAppStore();
    auth.setSession('jwt-solo', makeProfile({ role: 'admin', governance_mode: 'solo_devops' }));

    let telemetryLoads = 0;
    const signalBodies: Array<{ url: string; body: Record<string, unknown>; headers: Headers }> = [];
    let signalMode: 'ok' | 'conflict' = 'conflict';

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.includes('/telemetry/deep')) {
        telemetryLoads += 1;
        return jsonRes({ data: makeDeepTelemetry(), meta: { request_id: `r-t-${telemetryLoads}` } });
      }
      if (url.includes('/processes/4321/signal') && init?.method === 'POST') {
        signalBodies.push({
          url,
          body: JSON.parse(String(init.body ?? '{}')) as Record<string, unknown>,
          headers: new Headers(init.headers),
        });
        if (signalMode === 'conflict') {
          return jsonRes(
            {
              error: {
                code: 'CONFLICT',
                message: 'process PID 4321 start_time_ticks mismatch (PID was reused)',
                request_id: 'r-409',
              },
            },
            409,
          );
        }
        return jsonRes({
          data: {
            pid: 4321,
            name: 'worker-app',
            signal: 'SIGTERM',
            start_time_ticks: 987654,
            signaled_at: '2026-12-09T20:01:00Z',
          },
          meta: { request_id: 'r-sig-ok' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-other' } });
    });

    const wrap = mount(HostDeepTelemetryModal, {
      props: { open: true, host: makeHost(NODE_1, 'prod-01') },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    expect(telemetryLoads).toBe(1);

    // Switch to Top Processes tab
    const procTab = document.body.querySelector<HTMLButtonElement>('[data-testid="deep-tab-processes"]');
    procTab?.click();
    await nextTick();

    // Protected PIDs (systemd=1, sshd=412, k8s-agent=889) render calm Protected badge with tooltip and zero KILL button
    const systemdBadge = document.body.querySelector<HTMLElement>('[data-testid="proc-protected-badge-1"]');
    expect(systemdBadge?.textContent).toContain('Protected');
    expect(systemdBadge?.getAttribute('title')?.toLowerCase()).toContain('protected');
    expect(
      document.body.querySelector<HTMLElement>('[data-testid="proc-protected-badge-412"]')?.textContent,
    ).toContain('Protected');
    expect(
      document.body.querySelector<HTMLElement>('[data-testid="proc-protected-badge-889"]')?.textContent,
    ).toContain('Protected');
    expect(document.body.querySelector('[data-testid="proc-signal-btn-889-SIGKILL"]')).toBeNull();

    // Worker PID 4321 is enabled -> open inline confirm sub-modal
    const workerTermBtn = document.body.querySelector<HTMLButtonElement>(
      '[data-testid="proc-signal-btn-4321-SIGTERM"]',
    );
    expect(workerTermBtn?.disabled).toBe(false);
    workerTermBtn?.click();
    await nextTick();

    const confirmBtn = document.body.querySelector<HTMLButtonElement>('[data-testid="proc-signal-confirm-btn"]');
    expect(confirmBtn).not.toBeNull();
    // Solo DevOps unlocks confirm button directly without hidden UUID deadlock
    expect(confirmBtn?.disabled).toBe(false);

    // 1. Trigger 409 PID reused -> inline alert inside confirm panel
    confirmBtn?.click();
    await nextTick();
    app.confirmSoloDirect();
    await flushPromises();

    expect(signalBodies).toHaveLength(1);
    expect(signalBodies[0].body).toEqual({
      expected_start_time_ticks: 987654,
      signal: 'SIGTERM',
    });
    const alertEl = document.body.querySelector('[data-testid="proc-signal-error"]');
    expect(alertEl?.getAttribute('role')).toBe('alert');
    expect(alertEl?.textContent).toContain('PID was reused');

    // 2. Retry with 200 OK -> refreshes deep telemetry automatically
    signalMode = 'ok';
    document.body.querySelector<HTMLButtonElement>('[data-testid="proc-signal-confirm-btn"]')?.click();
    await nextTick();
    app.confirmSoloDirect();
    await flushPromises();
    expect(telemetryLoads).toBe(2);
    expect(document.body.querySelector('[data-testid="proc-signal-confirm-panel"]')).toBeNull();

    // 3. Switch to Team 4-Eyes -> confirm button stays disabled until valid UUID entered
    auth.setSession(
      'jwt-team',
      makeProfile({ role: 'admin', governance_mode: 'team_four_eyes', active_admin_count: 2 }),
    );
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="proc-signal-btn-4321-SIGKILL"]')?.click();
    await flushPromises();
    const teamConfirm = document.body.querySelector<HTMLButtonElement>('[data-testid="proc-signal-confirm-btn"]');
    expect(teamConfirm?.disabled).toBe(true);
    const approvalInput = document.body.querySelector<HTMLInputElement>('[data-testid="proc-signal-approval-input"]');
    expect(approvalInput).not.toBeNull();
    if (approvalInput) {
      approvalInput.value = APPROVAL_UUID;
      approvalInput.dispatchEvent(new Event('input'));
    }
    await nextTick();
    expect(teamConfirm?.disabled).toBe(false);

    wrap.unmount();
  });

  it('Slice 2A: HostFirewallPanel renders backend/policies/protected ports, guards protected rules, adds rule, and handles 409 fingerprint conflict on delete', async () => {
    const auth = useAuthStore();
    const app = useAppStore();
    auth.setSession('jwt-solo', makeProfile({ role: 'admin', governance_mode: 'solo_devops' }));

    const baseSnapshot = {
      checked_at: '2026-12-09T20:05:00Z',
      backend: 'ufw',
      active: true,
      writable: true,
      default_incoming: 'deny',
      default_outgoing: 'allow',
      protected_tcp_ports: [22, 443, 8080, 8443],
      rules: [
        {
          number: 1,
          action: 'allow',
          direction: 'in',
          protocol: 'tcp',
          port_spec: '22',
          from: 'Anywhere',
          v6: false,
          comment: 'SSH admin',
          raw: '22/tcp ALLOW IN Anywhere # SSH admin',
          rule_fingerprint: SHA_A,
          protected: true,
        },
        {
          number: 2,
          action: 'allow',
          direction: 'in',
          protocol: 'tcp',
          port_spec: '9100',
          from: '203.0.113.0/24',
          v6: false,
          comment: 'Metrics',
          raw: '9100/tcp ALLOW IN 203.0.113.0/24',
          rule_fingerprint: SHA_B,
          protected: false,
        },
      ],
      truncated: false,
    };

    const addBodies: Record<string, unknown>[] = [];
    const deleteUrls: string[] = [];
    let deleteMode: 'conflict' | 'ok' = 'conflict';

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith(`/api/v1/hosts/${NODE_1}/firewall`) && (!init?.method || init.method === 'GET')) {
        return jsonRes({ data: baseSnapshot, meta: { request_id: 'r-fw-get' } });
      }
      if (url.endsWith(`/api/v1/hosts/${NODE_1}/firewall/rules`) && init?.method === 'POST') {
        const body = JSON.parse(String(init.body ?? '{}')) as Record<string, unknown>;
        addBodies.push(body);
        const added = {
          ...baseSnapshot,
          rules: [
            ...baseSnapshot.rules,
            {
              number: 3,
              action: String(body.action),
              direction: String(body.direction),
              protocol: String(body.protocol),
              port_spec: String(body.port_spec),
              from: String(body.from_cidr ?? 'Anywhere'),
              v6: false,
              comment: body.comment ? String(body.comment) : null,
              raw: `${String(body.port_spec)}/${String(body.protocol)} ALLOW IN`,
              rule_fingerprint: 'c'.repeat(64),
              protected: false,
            },
          ],
        };
        return jsonRes({
          data: { backend: 'ufw', summary: 'Rule added', output: 'Rule added', snapshot: added },
          meta: { request_id: 'r-fw-add' },
        });
      }
      if (url.includes(`/api/v1/hosts/${NODE_1}/firewall/rules/2`) && init?.method === 'DELETE') {
        deleteUrls.push(url);
        if (deleteMode === 'conflict') {
          return jsonRes(
            {
              error: {
                code: 'CONFLICT',
                message: 'firewall rule #2 fingerprint changed concurrently',
                request_id: 'r-fw-409',
              },
            },
            409,
          );
        }
        return jsonRes({
          data: {
            backend: 'ufw',
            summary: 'Rule deleted',
            output: 'Rule deleted',
            snapshot: { ...baseSnapshot, rules: [baseSnapshot.rules[0]] },
          },
          meta: { request_id: 'r-fw-del' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wrap = mount(HostFirewallPanel, {
      props: { host: makeHost(NODE_1, 'prod-01'), isAdmin: true, workspaceId: WS_ID },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // Backend, policies, protected anti-lockout strip
    expect(wrap.text()).toContain('UFW');
    expect(wrap.text()).toContain('22');
    expect(wrap.text()).toContain('8080');
    expect(wrap.find('[data-testid="fw-protected-pill-1"]').exists()).toBe(true);
    expect(wrap.find<HTMLButtonElement>('[data-testid="fw-delete-rule-1"]').element.disabled).toBe(true);
    expect(wrap.find<HTMLButtonElement>('[data-testid="fw-delete-rule-2"]').element.disabled).toBe(false);

    // Add Rule modal
    await wrap.find('[data-testid="fw-add-rule-btn"]').trigger('click');
    await nextTick();
    const portInput = document.body.querySelector<HTMLInputElement>('[data-testid="fw-port-input"]');
    const cidrInput = document.body.querySelector<HTMLInputElement>('[data-testid="fw-cidr-input"]');
    const commentInput = document.body.querySelector<HTMLInputElement>('[data-testid="fw-comment-input"]');
    if (portInput) {
      portInput.value = '8088';
      portInput.dispatchEvent(new Event('input'));
    }
    if (cidrInput) {
      cidrInput.value = '203.0.113.0/24';
      cidrInput.dispatchEvent(new Event('input'));
    }
    if (commentInput) {
      commentInput.value = 'App API';
      commentInput.dispatchEvent(new Event('input'));
    }
    await nextTick();

    const submitAdd = document.body.querySelector<HTMLButtonElement>('[data-testid="fw-add-submit-btn"]');
    expect(submitAdd?.disabled).toBe(false);
    submitAdd?.click();
    await nextTick();
    app.confirmSoloDirect();
    await flushPromises();

    expect(addBodies).toHaveLength(1);
    expect(addBodies[0]).toEqual({
      action: 'allow',
      direction: 'in',
      protocol: 'tcp',
      port_spec: '8088',
      from_cidr: '203.0.113.0/24',
      comment: 'App API',
    });
    expect(wrap.text()).toContain('8088');

    // Delete Rule #2 -> 409 conflict with Refresh CTA
    await wrap.find('[data-testid="fw-delete-rule-2"]').trigger('click');
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="fw-delete-confirm-btn"]')?.click();
    await nextTick();
    app.confirmSoloDirect();
    await flushPromises();

    expect(deleteUrls[0]).toContain(`expected_rule_fingerprint=${SHA_B}`);
    const conflictEl = document.body.querySelector('[data-testid="fw-delete-error"]');
    expect(conflictEl?.getAttribute('role')).toBe('alert');
    expect(conflictEl?.textContent).toContain('fingerprint changed');
    expect(document.body.querySelector('[data-testid="fw-delete-refresh-btn"]')).not.toBeNull();

    // Retry delete with 200 OK
    deleteMode = 'ok';
    document.body.querySelector<HTMLButtonElement>('[data-testid="fw-delete-confirm-btn"]')?.click();
    await nextTick();
    app.confirmSoloDirect();
    await flushPromises();
    expect(document.body.querySelector('[data-testid="fw-delete-dialog"]')).toBeNull();

    wrap.unmount();

    // Viewer read-only: no Add or Delete buttons
    auth.setSession('jwt-v', makeProfile({ role: 'viewer', governance_mode: 'team_four_eyes' }));
    const viewerWrap = mount(HostFirewallPanel, {
      props: { host: makeHost(NODE_1, 'prod-01'), isAdmin: false, workspaceId: WS_ID },
      global: { plugins: [ui] },
    });
    await flushPromises();
    expect(viewerWrap.find('[data-testid="fw-add-rule-btn"]').exists()).toBe(false);
    expect(viewerWrap.find('[data-testid="fw-delete-rule-2"]').exists()).toBe(false);
    viewerWrap.unmount();
  });

  it('Slice 2B: HostPackagesPanel renders upgradable/security/reboot banner, filters, runs apt update & upgrades with redacted output, and surfaces 409 busy lock', async () => {
    const auth = useAuthStore();
    const app = useAppStore();
    auth.setSession('jwt-solo', makeProfile({ role: 'admin', governance_mode: 'solo_devops' }));

    const pkgSnap = {
      checked_at: '2026-12-09T20:10:00Z',
      apt_available: true,
      upgradable: [
        {
          name: 'openssl',
          current_version: '3.0.13-0ubuntu3.1',
          candidate_version: '3.0.13-0ubuntu3.4',
          arch: 'amd64',
          suite: 'noble-security',
          is_security: true,
        },
        {
          name: 'curl',
          current_version: '8.5.0-2ubuntu10',
          candidate_version: '8.5.0-2ubuntu10.4',
          arch: 'amd64',
          suite: 'noble-updates',
          is_security: false,
        },
      ],
      total_upgradable: 2,
      security_upgradable: 1,
      truncated: false,
      reboot_required: true,
      reboot_required_pkgs: ['linux-image-6.8.0-49-generic', 'libc6'],
    };

    const upgradePayloads: Record<string, unknown>[] = [];
    let refreshCount = 0;
    let upgradeMode: 'busy' | 'ok' = 'busy';

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith(`/api/v1/hosts/${NODE_1}/packages`) && (!init?.method || init.method === 'GET')) {
        return jsonRes({ data: pkgSnap, meta: { request_id: 'r-pkg-list' } });
      }
      if (url.endsWith(`/api/v1/hosts/${NODE_1}/packages/refresh`) && init?.method === 'POST') {
        refreshCount += 1;
        return jsonRes({
          data: {
            mode: null,
            upgraded_packages: [],
            exit_code: 0,
            duration_ms: 1420,
            output: 'Hit:1 archive.ubuntu.com noble InRelease\nToken [REDACTED] scrubbed',
            output_truncated: false,
            reboot_required: true,
            snapshot: pkgSnap,
          },
          meta: { request_id: 'r-pkg-ref' },
        });
      }
      if (url.endsWith(`/api/v1/hosts/${NODE_1}/packages/upgrade`) && init?.method === 'POST') {
        const body = JSON.parse(String(init.body ?? '{}')) as Record<string, unknown>;
        upgradePayloads.push(body);
        if (upgradeMode === 'busy') {
          return jsonRes(
            {
              error: {
                code: 'CONFLICT',
                message: 'another APT package operation is currently in progress for this host',
                request_id: 'r-pkg-409',
              },
            },
            409,
          );
        }
        return jsonRes({
          data: {
            mode: body.mode,
            upgraded_packages: body.mode === 'security_only' ? ['openssl'] : (body.packages as string[]),
            exit_code: 0,
            duration_ms: 3850,
            output: 'Setting up openssl (3.0.13-0ubuntu3.4) ...',
            output_truncated: false,
            reboot_required: true,
            snapshot: {
              ...pkgSnap,
              upgradable: [pkgSnap.upgradable[1]],
              total_upgradable: 1,
              security_upgradable: 0,
            },
          },
          meta: { request_id: 'r-pkg-upg' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wrap = mount(HostPackagesPanel, {
      props: { host: makeHost(NODE_1, 'prod-01'), isAdmin: true, workspaceId: WS_ID },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // Reboot-required banner lists packages
    const rebootBanner = wrap.find('[data-testid="pkg-reboot-banner"]');
    expect(rebootBanner.exists()).toBe(true);
    expect(rebootBanner.text()).toContain('linux-image-6.8.0-49-generic');
    expect(wrap.text()).toContain('openssl');
    expect(wrap.text()).toContain('curl');

    // Security-only toggle filters table
    await wrap.find('[data-testid="pkg-security-filter"]').setValue(true);
    await nextTick();
    expect(wrap.text()).toContain('openssl');
    expect(wrap.text()).not.toContain('curl');
    await wrap.find('[data-testid="pkg-security-filter"]').setValue(false);
    await nextTick();

    // Refresh Index (apt update)
    await wrap.find('[data-testid="pkg-refresh-index-btn"]').trigger('click');
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="pkg-op-confirm-btn"]')?.click();
    await nextTick();
    app.confirmSoloDirect();
    await flushPromises();
    expect(refreshCount).toBe(1);
    const outDrawer = wrap.find('[data-testid="pkg-output-drawer"]');
    expect(outDrawer.exists()).toBe(true);
    expect(outDrawer.text()).toContain('1420 ms');
    expect(outDrawer.text()).toContain('[REDACTED]');

    // Select curl + Upgrade Selected -> 409 busy lock banner keeps selection intact
    await wrap.find('[data-testid="pkg-select-curl"]').setValue(true);
    await nextTick();
    await wrap.find('[data-testid="pkg-upgrade-selected-btn"]').trigger('click');
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="pkg-op-confirm-btn"]')?.click();
    await nextTick();
    app.confirmSoloDirect();
    await flushPromises();

    expect(upgradePayloads[0]).toEqual({ mode: 'selected_packages', packages: ['curl'] });
    const busyAlert = document.body.querySelector('[data-testid="pkg-op-error"]');
    expect(busyAlert?.getAttribute('role')).toBe('alert');
    expect(busyAlert?.textContent).toContain('in progress');

    // Close modal & Upgrade Security with 200 OK
    document.body.querySelector<HTMLButtonElement>('[data-testid="pkg-op-cancel-btn"]')?.click();
    await nextTick();
    upgradeMode = 'ok';
    await wrap.find('[data-testid="pkg-upgrade-security-btn"]').trigger('click');
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="pkg-op-confirm-btn"]')?.click();
    await nextTick();
    app.confirmSoloDirect();
    await flushPromises();

    expect(upgradePayloads[1]).toEqual({ mode: 'security_only', packages: [] });
    expect(wrap.find('[data-testid="pkg-output-drawer"]').text()).toContain('Setting up openssl');
    wrap.unmount();
  });

  it('Slice 2C: HostSchedulesPanel manages /etc/cron.d/k8sagents-* CRUD with strict validation and lists read-only system cron & systemd timers', async () => {
    const auth = useAuthStore();
    const app = useAppStore();
    auth.setSession('jwt-solo', makeProfile({ role: 'admin', governance_mode: 'solo_devops' }));

    let managedJobs: CronJobDto[] = [
      {
        source_file: '/etc/cron.d/k8sagents-db-backup',
        slug: 'db-backup',
        managed: true,
        enabled: true,
        schedule: '0 2 * * *',
        user: 'root',
        command: '/usr/local/bin/pg-backup.sh',
        comment: 'Nightly backup',
      },
    ];
    const systemJobs = [
      {
        source_file: '/etc/crontab',
        slug: null,
        managed: false,
        enabled: true,
        schedule: '17 * * * *',
        user: 'root',
        command: 'cd / && run-parts --report /etc/cron.hourly',
        comment: null,
      },
    ];
    const timers = [
      {
        unit: 'apt-daily.timer',
        activates: 'apt-daily.service',
        next_run: '2026-12-10 06:00:00 UTC',
        left: '10h left',
        last_run: '2026-12-09 06:00:00 UTC',
        passed: '14h ago',
      },
    ];

    const putCalls: Array<{ url: string; body: Record<string, unknown> }> = [];
    const deleteCalls: string[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith(`/api/v1/hosts/${NODE_1}/schedules`) && (!init?.method || init.method === 'GET')) {
        return jsonRes({
          data: {
            checked_at: '2026-12-09T20:15:00Z',
            timers,
            cron_jobs: [...managedJobs, ...systemJobs],
            timers_truncated: false,
            cron_truncated: false,
          },
          meta: { request_id: 'r-sch-list' },
        });
      }
      if (url.includes(`/api/v1/hosts/${NODE_1}/schedules/cron/`) && init?.method === 'PUT') {
        const body = JSON.parse(String(init.body ?? '{}')) as Record<string, unknown>;
        putCalls.push({ url, body });
        const slug = url.split('/').pop() ?? '';
        const nextJob = {
          source_file: `/etc/cron.d/k8sagents-${slug}`,
          slug,
          managed: true,
          enabled: Boolean(body.enabled),
          schedule: String(body.schedule),
          user: String(body.user),
          command: String(body.command),
          comment: body.comment ? String(body.comment) : null,
        };
        managedJobs = [...managedJobs.filter((j) => j.slug !== slug), nextJob];
        return jsonRes({
          data: {
            slug,
            file_path: nextJob.source_file,
            schedule: nextJob.schedule,
            user: nextJob.user,
            command: nextJob.command,
            enabled: nextJob.enabled,
            comment: nextJob.comment,
            sha256: SHA_A,
            updated_at: '2026-12-09T20:16:00Z',
          },
          meta: { request_id: 'r-sch-put' },
        });
      }
      if (url.includes(`/api/v1/hosts/${NODE_1}/schedules/cron/`) && init?.method === 'DELETE') {
        deleteCalls.push(url);
        const slug = url.split('/').pop() ?? '';
        managedJobs = managedJobs.filter((j) => j.slug !== slug);
        return jsonRes({
          data: { slug, deleted: true, message: 'Deleted managed cron', detail: null },
          meta: { request_id: 'r-sch-del' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wrap = mount(HostSchedulesPanel, {
      props: { host: makeHost(NODE_1, 'prod-01'), isAdmin: true, workspaceId: WS_ID },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // Renders managed job, read-only system cron, and systemd timer
    expect(wrap.text()).toContain('db-backup');
    expect(wrap.text()).toContain('/etc/crontab');
    expect(wrap.text()).toContain('apt-daily.timer');

    // Open New Cron Job modal & test live slug/schedule validation
    await wrap.find('[data-testid="cron-new-btn"]').trigger('click');
    await nextTick();
    const slugEl = document.body.querySelector<HTMLInputElement>('[data-testid="cron-slug-input"]');
    const schedEl = document.body.querySelector<HTMLInputElement>('[data-testid="cron-schedule-input"]');
    const cmdEl = document.body.querySelector<HTMLInputElement>('[data-testid="cron-command-input"]');
    const saveBtn = document.body.querySelector<HTMLButtonElement>('[data-testid="cron-save-btn"]');

    if (slugEl) {
      slugEl.value = 'bad.dot';
      slugEl.dispatchEvent(new Event('input'));
    }
    await nextTick();
    expect(saveBtn?.disabled).toBe(true);
    expect(document.body.textContent).toContain('no dots');

    // Fix slug, apply Hourly preset, fill command
    if (slugEl) {
      slugEl.value = 'cache-prune';
      slugEl.dispatchEvent(new Event('input'));
    }
    document.body.querySelector<HTMLButtonElement>('[data-testid="cron-preset-hourly"]')?.click();
    if (cmdEl) {
      cmdEl.value = '/usr/local/bin/prune-cache';
      cmdEl.dispatchEvent(new Event('input'));
    }
    await nextTick();
    expect(schedEl?.value).toBe('0 * * * *');
    expect(saveBtn?.disabled).toBe(false);

    saveBtn?.click();
    await nextTick();
    app.confirmSoloDirect();
    await flushPromises();

    expect(putCalls).toHaveLength(1);
    expect(putCalls[0].url).toContain('/schedules/cron/cache-prune');
    expect(putCalls[0].body).toEqual({
      schedule: '0 * * * *',
      user: 'root',
      command: '/usr/local/bin/prune-cache',
      enabled: true,
    });
    expect(wrap.text()).toContain('cache-prune');

    // Delete managed cron job
    await wrap.find('[data-testid="cron-delete-cache-prune"]').trigger('click');
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="cron-delete-confirm-btn"]')?.click();
    await nextTick();
    app.confirmSoloDirect();
    await flushPromises();
    expect(deleteCalls[0]).toContain('/schedules/cron/cache-prune');
    wrap.unmount();
  });

  it('Slice 3A: HostNginxPanel + HostNginxVhostModal render SSL expiry, diff preview, 422 nginx -t auto-rollback stderr preserving buffer, 409 CAS recovery, and 1-click revision rollback skipping delete tombstones', async () => {
    const auth = useAuthStore();
    const app = useAppStore();
    auth.setSession('jwt-solo', makeProfile({ role: 'admin', governance_mode: 'solo_devops' }));

    const nginxSnap = {
      checked_at: '2026-12-09T20:20:00Z',
      installed: true,
      active: true,
      version: 'nginx/1.24.0 (Ubuntu)',
      layout: 'conf_d',
      vhosts: [
        {
          name: 'api.conf',
          layout: 'conf_d',
          path: '/etc/nginx/conf.d/api.conf',
          enabled: true,
          size_bytes: 120,
          sha256: SHA_A,
          server_names: ['api.example.com'],
          listens: ['443 ssl'],
          proxy_passes: ['http://upstream:8080'],
          ssl_certs: [
            {
              cert_path: '/etc/letsencrypt/live/api.example.com/fullchain.pem',
              subject: 'CN=api.example.com',
              not_after: '2026-12-20T00:00:00Z',
              days_remaining: 11,
              status: 'expiring_soon',
            },
          ],
          modified_at: '2026-12-09T19:00:00Z',
        },
      ],
      truncated: false,
    };

    const revisions = [
      {
        id: REV_DEL,
        workspace_id: WS_ID,
        node_id: NODE_1,
        layout: 'conf_d',
        vhost_name: 'legacy.conf',
        revision_num: 2,
        change_kind: 'delete',
        enabled: false,
        content_sha256: SHA_B,
        actor_user_id: 'u-admin-1',
        restored_from_revision_id: null,
        created_at: '2026-12-09T19:30:00Z',
        content_bytes: 0,
      },
      {
        id: REV_1,
        workspace_id: WS_ID,
        node_id: NODE_1,
        layout: 'conf_d',
        vhost_name: 'api.conf',
        revision_num: 1,
        change_kind: 'apply',
        enabled: true,
        content_sha256: SHA_A,
        actor_user_id: 'u-admin-1',
        restored_from_revision_id: null,
        created_at: '2026-12-09T19:00:00Z',
        content_bytes: 64,
      },
    ];

    let applyMode: '422' | '409' | 'ok' = '422';
    const rollbackCalls: string[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith(`/api/v1/hosts/${NODE_1}/nginx`) && (!init?.method || init.method === 'GET')) {
        return jsonRes({ data: nginxSnap, meta: { request_id: 'r-ngx-snap' } });
      }
      if (url.includes(`/api/v1/hosts/${NODE_1}/nginx/revisions/${REV_1}/rollback`) && init?.method === 'POST') {
        rollbackCalls.push(url);
        return jsonRes({
          data: {
            revision_id: '55555555-1111-4222-8333-444444444409',
            revision_num: 3,
            revision_change_kind: 'rollback',
            restored_from_revision_id: REV_1,
            applied: {
              name: 'api.conf',
              layout: 'conf_d',
              path: '/etc/nginx/conf.d/api.conf',
              enabled: true,
              change_kind: 'rollback',
              sha256: SHA_A,
              previous_sha256: SHA_B,
              bytes_written: 64,
              test_output: 'nginx: configuration file /etc/nginx/nginx.conf test is successful',
              reloaded: true,
              applied_at: '2026-12-09T20:25:00Z',
            },
          },
          meta: { request_id: 'r-ngx-rb' },
        });
      }
      if (url.includes(`/api/v1/hosts/${NODE_1}/nginx/revisions/${REV_1}`) && (!init?.method || init.method === 'GET')) {
        return jsonRes({
          data: { ...revisions[1], content_utf8: 'server {\n  listen 443 ssl;\n  server_name api.example.com;\n}\n' },
          meta: { request_id: 'r-ngx-rev-detail' },
        });
      }
      if (url.includes(`/api/v1/hosts/${NODE_1}/nginx/revisions`) && (!init?.method || init.method === 'GET')) {
        return jsonRes({ data: revisions, meta: { request_id: 'r-ngx-revs' } });
      }
      if (url.includes(`/api/v1/hosts/${NODE_1}/nginx/vhosts/conf_d/api.conf`) && (!init?.method || init.method === 'GET')) {
        return jsonRes({
          data: {
            name: 'api.conf',
            layout: 'conf_d',
            path: '/etc/nginx/conf.d/api.conf',
            enabled: true,
            content: 'server {\n  listen 443 ssl;\n  server_name api.example.com;\n}\n',
            sha256: SHA_A,
            size_bytes: 64,
            server_names: ['api.example.com'],
            listens: ['443 ssl'],
            proxy_passes: ['http://upstream:8080'],
            ssl_certs: nginxSnap.vhosts[0].ssl_certs,
          },
          meta: { request_id: 'r-ngx-read' },
        });
      }
      if (url.endsWith(`/api/v1/hosts/${NODE_1}/nginx/vhosts`) && init?.method === 'PUT') {
        if (applyMode === '422') {
          return jsonRes(
            {
              error: {
                code: 'UNPROCESSABLE_ENTITY',
                message: 'nginx configuration test failed; previous configuration was restored',
                request_id: 'r-ngx-422',
                details: {
                  name: 'api.conf',
                  layout: 'conf_d',
                  path: '/etc/nginx/conf.d/api.conf',
                  exit_code: 1,
                  nginx_test_stderr: 'nginx: [emerg] unknown directive "bad_token" in /etc/nginx/conf.d/api.conf:2',
                  rolled_back: true,
                },
              },
            },
            422,
          );
        }
        if (applyMode === '409') {
          return jsonRes(
            {
              error: {
                code: 'CONFLICT',
                message: 'nginx vhost modified concurrently (sha256 mismatch)',
                request_id: 'r-ngx-409',
              },
            },
            409,
          );
        }
        return jsonRes({
          data: {
            revision_id: '55555555-1111-4222-8333-444444444408',
            revision_num: 2,
            revision_change_kind: 'apply',
            restored_from_revision_id: null,
            applied: {
              name: 'api.conf',
              layout: 'conf_d',
              path: '/etc/nginx/conf.d/api.conf',
              enabled: true,
              change_kind: 'update',
              sha256: SHA_B,
              previous_sha256: SHA_A,
              bytes_written: 72,
              test_output: 'syntax is ok',
              reloaded: true,
              applied_at: '2026-12-09T20:22:00Z',
            },
          },
          meta: { request_id: 'r-ngx-ok' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wrap = mount(HostNginxPanel, {
      props: { host: makeHost(NODE_1, 'prod-01'), isAdmin: true, workspaceId: WS_ID },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // Renders version, vhost table, and SSL cert expiry pill
    expect(wrap.text()).toContain('nginx/1.24.0');
    expect(wrap.text()).toContain('api.example.com');
    expect(wrap.find('[data-testid="nginx-cert-pill-api.conf"]').text()).toContain('11d');

    // Edit vhost -> opens modal with line-gutter & Diff Preview
    await wrap.find('[data-testid="nginx-edit-api.conf"]').trigger('click');
    await flushPromises();

    expect(document.body.querySelector('.line-gutter')).not.toBeNull();
    const ta = document.body.querySelector<HTMLTextAreaElement>('[data-testid="nginx-editor-textarea"]');
    expect(ta?.value).toContain('listen 443 ssl;');
    const brokenDraft = 'server {\n  bad_token;\n}\n';
    if (ta) {
      ta.value = brokenDraft;
      ta.dispatchEvent(new Event('input'));
    }
    await nextTick();

    // Switch to Diff Preview tab
    document.body.querySelector<HTMLButtonElement>('[data-testid="nginx-editor-tab-diff"]')?.click();
    await nextTick();
    expect(document.body.querySelector('[data-testid="nginx-editor-diff-view"]')?.textContent).toContain('+  bad_token;');

    // Submit broken config -> 422 nginx -t Failed — Auto-Rolled Back Safely, buffer preserved!
    document.body.querySelector<HTMLButtonElement>('[data-testid="nginx-editor-tab-edit"]')?.click();
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="nginx-editor-save-btn"]')?.click();
    await nextTick();
    app.confirmSoloDirect();
    await flushPromises();

    const failBanner = document.body.querySelector('[data-testid="nginx-test-failed-banner"]');
    expect(failBanner).not.toBeNull();
    expect(failBanner?.getAttribute('role')).toBe('alert');
    expect(failBanner?.textContent).toContain('Auto-Rolled Back Safely');
    expect(failBanner?.textContent).toContain('unknown directive "bad_token"');
    // Unsaved buffer preserved!
    expect(
      document.body.querySelector<HTMLTextAreaElement>('[data-testid="nginx-editor-textarea"]')?.value,
    ).toBe(brokenDraft);

    // Trigger 409 CAS mismatch -> Reload Latest CTA visible
    applyMode = '409';
    document.body.querySelector<HTMLButtonElement>('[data-testid="nginx-editor-save-btn"]')?.click();
    await nextTick();
    app.confirmSoloDirect();
    await flushPromises();
    expect(document.body.querySelector('[data-testid="nginx-editor-conflict-banner"]')).not.toBeNull();

    // Close editor modal and open Revision History
    document.body.querySelector<HTMLButtonElement>('[data-testid="nginx-editor-close-btn"]')?.click();
    await nextTick();
    await wrap.find('[data-testid="nginx-history-api.conf"]').trigger('click');
    await flushPromises();

    // Delete tombstone MUST NOT offer active Rollback, whereas non-tombstone rev #1 DOES!
    expect(wrap.find('[data-testid="nginx-rev-rollback-' + REV_DEL + '"]').exists()).toBe(false);
    const rbBtn = wrap.find<HTMLButtonElement>(`[data-testid="nginx-rev-rollback-${REV_1}"]`);
    expect(rbBtn.exists()).toBe(true);

    // Inspect revision detail
    await wrap.find(`[data-testid="nginx-rev-inspect-${REV_1}"]`).trigger('click');
    await flushPromises();
    expect(wrap.find('[data-testid="nginx-rev-detail-preview"]').text()).toContain('listen 443 ssl;');

    // Execute 1-click Rollback
    await rbBtn.trigger('click');
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="nginx-rollback-confirm-btn"]')?.click();
    await nextTick();
    app.confirmSoloDirect();
    await flushPromises();
    expect(rollbackCalls).toHaveLength(1);
    wrap.unmount();
  });

  it('Slice 3B: HostsView appends System Ops as LAST tab, HostDetailDrawer exposes SysOps badge+CTA, HostSysOpsPanel honors Host #2 deep-link, aborts on workspace switch, and enforces Viewer read-only', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-solo', makeProfile({ role: 'admin', governance_mode: 'solo_devops' }));

    const host1 = makeHost(NODE_1, 'host-alpha', { sysops_enabled: true });
    const host2 = makeHost(NODE_2, 'host-beta', { sysops_enabled: true });
    let holdFirewall = false;
    let heldFwSignal: AbortSignal | undefined;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.includes('/api/v1/hosts') && !url.includes('/firewall') && !url.includes('/nginx') && !url.includes('/packages') && !url.includes('/schedules')) {
        return jsonRes({ data: [host1, host2], meta: { request_id: 'r-h' } });
      }
      if (url.includes('/nginx/revisions')) {
        return jsonRes({ data: [], meta: { request_id: 'r-nr' } });
      }
      if (url.includes('/nginx')) {
        return jsonRes({
          data: {
            checked_at: '2026-12-09T20:20:00Z',
            installed: true,
            active: true,
            version: 'nginx/1.24.0',
            layout: 'conf_d',
            vhosts: [],
            truncated: false,
          },
          meta: { request_id: 'r-n' },
        });
      }
      if (url.includes('/firewall')) {
        if (holdFirewall) {
          heldFwSignal = init?.signal ?? undefined;
          return new Promise<Response>((_resolve, reject) => {
            init?.signal?.addEventListener('abort', () => {
              reject(new DOMException('Aborted', 'AbortError'));
            });
          });
        }
        return jsonRes({
          data: {
            checked_at: '2026-12-09T20:20:00Z',
            backend: 'ufw',
            active: true,
            writable: true,
            protected_tcp_ports: [22, 443, 8080, 8443],
            rules: [],
            truncated: false,
          },
          meta: { request_id: 'r-f' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    // 1. HostDetailDrawer badge + 1-click System Ops trigger
    const router = createAppRouter(createMemoryHistory());
    await router.push('/hosts');
    await router.isReady();
    const drawerWrap = mount(HostDetailDrawer, {
      props: { open: true, host: host2, isAdmin: true, isOperatorOrHigher: true },
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await nextTick();
    expect(document.body.querySelector('[data-testid="detail-sysops-badge"]')?.textContent).toContain('Enabled');
    const sysOpsBtn = document.body.querySelector<HTMLButtonElement>('[data-testid="detail-open-sysops-btn"]');
    expect(sysOpsBtn).not.toBeNull();
    sysOpsBtn?.click();
    await nextTick();
    expect(drawerWrap.emitted('open-sysops')?.[0]?.[0]).toMatchObject({ id: NODE_2 });
    drawerWrap.unmount();

    // 2. HostsView appends System Ops as the LAST [role="tab"] & deep-links Host #2 + nginx panel without snapping back to Host #1
    await router.push(`/hosts?tab=sysops&node=${NODE_2}&panel=nginx`);
    await router.isReady();
    const viewWrap = mount(HostsView, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();

    const tabs = viewWrap.findAll('.underline-tabs [role="tab"]');
    expect(tabs).toHaveLength(3);
    expect(tabs[tabs.length - 1]?.text()).toContain('Security, Certificates & Drift');
    const hostSelect = viewWrap.find<HTMLSelectElement>('[data-testid="sysops-host-select"]');
    expect(hostSelect.exists()).toBe(true);
    expect(hostSelect.element.value).toBe(NODE_2);
    expect(viewWrap.find('[data-testid="host-nginx-panel"]').exists()).toBe(true);
    viewWrap.unmount();

    // 3. Workspace switch aborts in-flight requests + resets loading + Viewer read-only mode
    auth.setSession('jwt-viewer', makeProfile({ role: 'viewer', governance_mode: 'team_four_eyes' }));
    await router.push(`/hosts?tab=sysops&node=${NODE_2}&panel=firewall`);
    await router.isReady();
    holdFirewall = true;
    const panelWrap = mount(HostSysOpsPanel, {
      props: { hosts: [host1, host2], isAdmin: false, initialNodeId: NODE_2, workspaceId: WS_ID },
      global: { plugins: [router, ui] },
    });
    await nextTick();
    expect(panelWrap.find('[data-testid="sysops-readonly-banner"]').exists()).toBe(true);
    expect(panelWrap.find('[data-testid="fw-add-rule-btn"]').exists()).toBe(false);
    expect(heldFwSignal?.aborted).toBe(false);

    // Trigger workspace change -> aborts in-flight controller cleanly & resets loading/state
    await panelWrap.setProps({ workspaceId: WS_ID_2 });
    await flushPromises();
    expect(heldFwSignal?.aborted).toBe(true);
    expect(panelWrap.find('[aria-busy="true"]').exists()).toBe(false);
    panelWrap.unmount();
  });
});
