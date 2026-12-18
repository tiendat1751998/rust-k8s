import { nextTick } from 'vue';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import ui from '@nuxt/ui/vue-plugin';
import {
  ACTION_HOST_SECURITY_HARDENING,
  canonicalJsonStringify,
  computeCanonicalSha256Hex,
} from '@/api/approvals';
import {
  classifyDriftDiffPath,
  DRIFT_DIFF_CATEGORY,
  DRIFT_DIFF_SEVERITY,
  type DriftBaselineDto,
} from '@/api/devsecops';
import {
  DISCOVERY_ITEM_KIND,
  DISCOVERY_SEVERITY,
  type HostSummaryDto,
} from '@/api/hosts';
import { CAPABILITY, GRANT_EFFECT, RESOURCE_KIND } from '@/api/iam';
import type { ActiveSessionDto } from '@/api/sessions';
import {
  ACTION_VAULT_SECRET_CREATE,
  ACTION_VAULT_SECRET_DELETE,
  ACTION_VAULT_SECRET_ROTATE,
  VAULT_SECRET_KIND,
  type VaultSecretMetadataDto,
} from '@/api/vault';
import { createAppRouter } from '@/router';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore, type WorkspaceRole } from '@/stores/authStore';
import ConfigDriftTab from '@/components/hosts/ConfigDriftTab.vue';
import DiscoveredInfraBanner, {
  COCKPIT_TAB,
} from '@/components/hosts/DiscoveredInfraBanner.vue';
import DriftDiffDrawer from '@/components/hosts/DriftDiffDrawer.vue';
import HostSecurityHardeningPanel from '@/components/hosts/HostSecurityHardeningPanel.vue';
import ActiveSessionsPanel from '@/components/settings/ActiveSessionsPanel.vue';
import GeneralSecurityTab from '@/components/settings/GeneralSecurityTab.vue';
import VaultSecretsPanel from '@/components/settings/VaultSecretsPanel.vue';
import SettingsView from '@/views/SettingsView.vue';

const WS_A = '11000001-1111-4111-8111-111111111101';
const WS_B = '11000002-2222-4222-8222-222222222202';
const NODE_1 = '11111111-1111-4111-8111-111111111101';
const SECRET_1 = '11000010-1111-4111-8111-111111111110';
const SECRET_2 = '11000011-1111-4111-8111-111111111111';
const SESS_CUR = '11000020-1111-4111-8111-111111111120';
const SESS_LAPTOP = '11000021-1111-4111-8111-111111111121';
const SESS_MOBILE = '11000022-1111-4111-8111-111111111122';
const SESS_LEGACY_NULL = '11000023-1111-4111-8111-111111111123';
const BASELINE_1 = '11000030-1111-4111-8111-111111111130';

const SYNTH_JWT = ['jwt', 'stage11', 'defense', 'session'].join('-');
const SYNTH_SECRET_V1 = ['synth', 'stage11', 'dsn', 'value', 'v1'].join('_');
const SYNTH_SECRET_V2 = ['synth', 'stage11', 'dsn', 'value', 'v2'].join('_');
const SYNTH_DRAFT_SECRET = ['synth', 'wip', 'plaintext', 'buffer', '99'].join('_');

function jsonRes(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function seedSession(
  role: WorkspaceRole = 'admin',
  opts: {
    wsId?: string;
    governanceMode?: 'solo_devops' | 'team_four_eyes';
    customPolicyOnly?: boolean;
  } = {},
): void {
  const wsId = opts.wsId ?? WS_A;
  const govMode = opts.governanceMode ?? 'solo_devops';
  const auth = useAuthStore();
  auth.setSession(SYNTH_JWT, {
    id: role === 'admin' ? 'u-admin-11' : 'u-op-11',
    email: `${role}@local`,
    display_name: role === 'admin' ? 'Stage 11 Admin' : 'Stage 11 Operator',
    role,
    workspace_id: wsId,
    totp_enabled: true,
    is_superadmin: false,
    governance_mode: govMode,
    workspaces: [
      { id: WS_A, name: 'Prod Fleet', role, governance_mode: govMode },
      { id: WS_B, name: 'DR Fleet', role, governance_mode: govMode },
    ],
  });
  if (opts.customPolicyOnly) {
    auth.setPermissions({
      workspace_id: wsId,
      user_id: 'u-op-11',
      base_role: 'operator',
      is_superadmin: false,
      custom_policy_only: true,
      allowed_cluster_ids: null,
      allowed_namespaces: null,
      assigned_roles: [],
      effective_capabilities: [CAPABILITY.HOSTS_READ],
      grants: [
        {
          effect: GRANT_EFFECT.ALLOW,
          capability: CAPABILITY.HOSTS_READ,
          resource_kind: RESOURCE_KIND.WILDCARD,
          resource_id: null,
        },
      ],
    });
  } else {
    auth.setPermissions(null);
  }
}

function makeExposedHost(overrides: Partial<HostSummaryDto> = {}): HostSummaryDto {
  return {
    id: NODE_1,
    workspace_id: WS_A,
    cluster_id: null,
    hostname: 'edge-hardening-01',
    runtime_kind: 'kubernetes',
    status: 'online',
    agent_version: '0.11.0',
    os_arch: 'linux/amd64',
    host_shell_enabled: false,
    last_heartbeat_at: '2026-12-17T12:00:00Z',
    checked_at: '2026-12-17T12:00:00Z',
    metadata: {},
    tunnel_connected: true,
    tunnel_rtt_ms: 4,
    dropped_logs_total: 0,
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-17T12:00:00Z',
    discovered_capabilities: {
      k8s_control_plane: true,
      unauth_docker_tcp_2375: true,
      unprotected_redis_6379: true,
      exposed_tmp_http_8765: true,
      unprotected_internal_service_ports: [5000, 4222],
      unprotected_k8s_control_ports: [2379, 2380, 10250],
      ssh_port_22_unthrottled: true,
      hardening_policy_persisted: false,
    },
    ...overrides,
  };
}

function makeSessions(): ActiveSessionDto[] {
  return [
    {
      id: SESS_CUR,
      label: 'Chrome 131 · Linux',
      user_agent_hint: 'Mozilla/5.0 Chrome/131',
      created_ip: '10.10.10.50',
      last_ip: '10.10.10.50',
      totp_verified: true,
      is_current: true,
      created_at: '2026-12-17T08:00:00Z',
      last_used_at: '2026-12-17T15:55:00Z',
      expires_at: '2026-12-24T08:00:00Z',
    },
    {
      id: SESS_LAPTOP,
      label: 'Firefox 134 · Windows',
      user_agent_hint: 'Mozilla/5.0 Firefox/134',
      created_ip: '10.10.10.51',
      last_ip: '10.10.10.52',
      totp_verified: true,
      is_current: false,
      created_at: '2026-12-16T09:00:00Z',
      last_used_at: '2026-12-17T10:00:00Z',
      expires_at: '2026-12-23T09:00:00Z',
    },
    {
      id: SESS_MOBILE,
      label: 'Safari 18 · iOS',
      user_agent_hint: 'Mobile Safari/18',
      created_ip: '10.10.10.99',
      last_ip: '10.10.10.99',
      totp_verified: false,
      is_current: false,
      created_at: '2026-12-15T12:00:00Z',
      last_used_at: '2026-12-16T22:00:00Z',
      expires_at: '2026-12-22T12:00:00Z',
    },
  ];
}

function makeVaultSecret(overrides: Partial<VaultSecretMetadataDto> = {}): VaultSecretMetadataDto {
  return {
    id: SECRET_1,
    secret_ref: `vault:${SECRET_1}`,
    workspace_id: WS_A,
    name: 'prod-pg-primary-dsn',
    secret_kind: VAULT_SECRET_KIND.POSTGRES_DSN,
    scoped_node_id: null,
    key_version: 1,
    secret_hint: 'postgres://***@10.10.10.133:5432/prod',
    created_by: 'u-admin-11',
    created_at: '2026-12-10T00:00:00Z',
    updated_at: '2026-12-10T00:00:00Z',
    rotated_at: null,
    ...overrides,
  };
}

function makeHidsDriftBaseline(): DriftBaselineDto {
  return {
    id: BASELINE_1,
    workspace_id: WS_A,
    target_kind: 'node',
    node_id: NODE_1,
    cluster_id: null,
    target_name: 'edge-hardening-01',
    baseline_sha256: 'a'.repeat(64),
    baseline_json: {
      kernel_release: '6.8.0-49-generic',
      fim_files: {
        '/etc/passwd': {
          present: true,
          sha256: '1'.repeat(64),
          uid: 0,
          gid: 0,
          mode_octal: '0644',
          size_bytes: 2048,
        },
        '/etc/ssh/sshd_config': {
          present: true,
          sha256: '2'.repeat(64),
          uid: 0,
          gid: 0,
          mode_octal: '0600',
          size_bytes: 3400,
        },
      },
      wildcard_listeners: ['0.0.0.0:22', '0.0.0.0:443'],
      privileged_containers: [],
    },
    last_observed_sha256: 'b'.repeat(64),
    last_observed_json: {
      kernel_release: '6.8.0-50-generic',
      fim_files: {
        '/etc/passwd': {
          present: true,
          sha256: '9'.repeat(64),
          uid: 0,
          gid: 0,
          mode_octal: '0644',
          size_bytes: 2110,
        },
        '/etc/ssh/sshd_config': {
          present: true,
          sha256: '2'.repeat(64),
          uid: 0,
          gid: 0,
          mode_octal: '0600',
          size_bytes: 3400,
        },
      },
      wildcard_listeners: ['0.0.0.0:22', '0.0.0.0:443', '0.0.0.0:8765'],
      privileged_containers: ['rogue-debug-priv'],
    },
    last_diff_json: [
      {
        path: 'fim_files./etc/passwd.sha256',
        expected: '1'.repeat(64),
        actual: '9'.repeat(64),
      },
      {
        path: 'wildcard_listeners[2]',
        expected: null,
        actual: '0.0.0.0:8765',
      },
      {
        path: 'privileged_containers[0]',
        expected: null,
        actual: 'rogue-debug-priv',
      },
      {
        path: 'kernel_release',
        expected: '6.8.0-49-generic',
        actual: '6.8.0-50-generic',
      },
    ],
    drift_status: 'drifted',
    last_error: null,
    checked_at: '2026-12-17T15:00:00Z',
    approved_by: 'u-admin-11',
    created_at: '2026-12-10T00:00:00Z',
    updated_at: '2026-12-17T15:00:00Z',
  };
}

describe('Stage 11 — Enterprise Defense-in-Depth & Reboot-Persistent Hardening UI', () => {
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

  it('Class 1 & 3 (HostSecurityHardeningPanel): pre-checks detected exposures, renders 6 .ui-switch controls + posture/report pills, enforces v20 vs v21 4-Eyes parity, and synchronously clears stale async payload on rapid toggles (LES-030)', async () => {
    seedSession('admin', { governanceMode: 'team_four_eyes' });
    const app = useAppStore();
    const postBodies: Record<string, unknown>[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.endsWith(`/api/v1/hosts/${NODE_1}/capability-leases`) && method === 'GET') {
        return jsonRes({
          data: { node_id: NODE_1, active_lease: null, history: [] },
          meta: { request_id: 'r-lease' },
        });
      }
      if (url.includes('/api/v1/approvals') && method === 'GET') {
        return jsonRes({ data: [], meta: { request_id: 'r-apr' } });
      }
      if (url.endsWith(`/api/v1/hosts/${NODE_1}/security-hardening`) && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        postBodies.push(body);
        return jsonRes({
          data: {
            dry_run: Boolean(body.dry_run),
            docker_tcp_2375_closed: true,
            redis_6379_restricted: true,
            firewall_safe_active: true,
            internal_services_locked_down: Boolean(body.lock_down_exposed_internal_services),
            k8s_control_ports_restricted: Boolean(body.restrict_k8s_control_ports_to_lan),
            ssh_port_22_throttled: Boolean(body.throttle_ssh_port_22_bruteforce),
            policy_persisted: !body.dry_run,
            preserved_ports: ['22/tcp', '6443/tcp', '8443/tcp'],
            steps: [
              {
                step: 'persist_hardening_policy_0600',
                status: body.dry_run ? 'would_apply' : 'applied',
                detail: 'Persisted /var/lib/k8s-agent/hardening_policy.json (0600)',
              },
            ],
          },
          meta: { request_id: 'r-hard' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wrap = mount(HostSecurityHardeningPanel, {
      props: { host: makeExposedHost(), isAdmin: true, workspaceId: WS_A },
      global: { plugins: [ui] },
    });
    await flushPromises();

    // Posture indicators show live exposures + Volatile reboot state
    const posture = wrap.find('[data-testid="hardening-posture-strip"]');
    expect(posture.exists()).toBe(true);
    expect(wrap.find('[data-testid="hardening-posture-tmp-8765"]').text()).toContain(':8765');
    expect(wrap.find('[data-testid="hardening-posture-internal-ports"]').text()).toContain('5000');
    expect(wrap.find('[data-testid="hardening-posture-internal-ports"]').text()).toContain('4222');
    expect(wrap.find('[data-testid="hardening-posture-k8s-ports"]').text()).toContain('2379');
    expect(wrap.find('[data-testid="hardening-posture-ssh-22"]').text()).toContain('Unthrottled');
    expect(wrap.find('[data-testid="hardening-posture-persistence"]').text()).toContain('Volatile');

    // All 6 switches use .ui-switch and pre-check matching live exposures
    expect(wrap.findAll('input.ui-switch')).toHaveLength(6);
    expect((wrap.find('[data-testid="hardening-toggle-internal-services"]').element as HTMLInputElement).checked).toBe(true);
    expect((wrap.find('[data-testid="hardening-toggle-k8s-ports"]').element as HTMLInputElement).checked).toBe(true);
    expect((wrap.find('[data-testid="hardening-toggle-ssh-22"]').element as HTMLInputElement).checked).toBe(true);

    // Switch to Apply Live -> v21 canonical 4-Eyes payload parity
    await wrap.find('[data-testid="hardening-mode-apply"]').trigger('click');
    await flushPromises();
    const approvalBar = wrap.findComponent({ name: 'FourEyesApprovalBar' });
    const v21Payload = approvalBar.props('payload') as Record<string, unknown>;
    expect(canonicalJsonStringify(v21Payload)).toBe(
      '{"close_docker_tcp_2375":true,"dry_run":false,"ensure_lan_safe_host_firewall":true,"lock_down_exposed_internal_services":true,"node_id":"11111111-1111-4111-8111-111111111101","restrict_k8s_control_ports_to_lan":true,"restrict_redis_6379_to_local_and_lan":true,"throttle_ssh_port_22_bruteforce":true}',
    );

    // Turning off all 3 Stage 11 switches restores exact v20 payload & SHA-256
    await wrap.find('[data-testid="hardening-toggle-internal-services"]').setValue(false);
    await wrap.find('[data-testid="hardening-toggle-k8s-ports"]').setValue(false);
    await wrap.find('[data-testid="hardening-toggle-ssh-22"]').setValue(false);
    await flushPromises();
    const v20Payload = approvalBar.props('payload') as Record<string, unknown>;
    expect(canonicalJsonStringify(v20Payload)).toBe(
      '{"close_docker_tcp_2375":true,"dry_run":false,"ensure_lan_safe_host_firewall":true,"node_id":"11111111-1111-4111-8111-111111111101","restrict_redis_6379_to_local_and_lan":true}',
    );
    expect(await computeCanonicalSha256Hex(v20Payload)).toBe(
      'd70a197a1fbd4113a148384b691bf282f8b5ed8d4556531b36f2a06317766d89',
    );

    // Class 3 (LES-030): out-of-order delayed WebCrypto SHA-256 must synchronously clear payload to null and ignore stale resolution
    const origDigest = globalThis.crypto.subtle.digest.bind(globalThis.crypto.subtle);
    const pendingDigests: Array<{ resolve: (buf: ArrayBuffer) => void; run: () => Promise<ArrayBuffer> }> = [];
    const digestSpy = vi
      .spyOn(globalThis.crypto.subtle, 'digest')
      .mockImplementation((algo, data) => {
        return new Promise<ArrayBuffer>((resolve) => {
          pendingDigests.push({
            resolve,
            run: () => origDigest(algo, data),
          });
        });
      });

    // Rapid toggle 1 (internal = true) -> approvalPayload MUST synchronously become null before digest resolves
    await wrap.find('[data-testid="hardening-toggle-internal-services"]').setValue(true);
    expect(approvalBar.props('payload')).toBeNull();
    // Rapid toggle 2 (ssh = true) -> supersedes toggle 1
    await wrap.find('[data-testid="hardening-toggle-ssh-22"]').setValue(true);
    expect(approvalBar.props('payload')).toBeNull();
    expect(pendingDigests.length).toBeGreaterThanOrEqual(2);

    // Resolve the LATEST digest first, then the STALE earlier digest -> stale digest MUST NOT overwrite latest
    const staleEntry = pendingDigests[0];
    const latestEntry = pendingDigests[pendingDigests.length - 1];
    latestEntry.resolve(await latestEntry.run());
    await flushPromises();
    expect(approvalBar.props('payload')).toMatchObject({
      lock_down_exposed_internal_services: true,
      throttle_ssh_port_22_bruteforce: true,
    });

    staleEntry.resolve(await staleEntry.run());
    await flushPromises();
    expect(approvalBar.props('payload')).toMatchObject({
      lock_down_exposed_internal_services: true,
      throttle_ssh_port_22_bruteforce: true,
    });
    digestSpy.mockRestore();

    // Execute live apply in solo_devops mode and verify Stage 11 report pills & persisted posture update
    seedSession('admin', { governanceMode: 'solo_devops' });
    await nextTick();
    await wrap.find('[data-testid="hardening-toggle-k8s-ports"]').setValue(true);
    await flushPromises();
    const clickP = wrap.find('[data-testid="hardening-execute-btn"]').trigger('click');
    await nextTick();
    expect(app.stepUpPrompt?.action).toBe(ACTION_HOST_SECURITY_HARDENING);
    app.confirmSoloDirect();
    await clickP;
    await flushPromises();

    expect(postBodies).toHaveLength(1);
    expect(postBodies[0]).toEqual({
      dry_run: false,
      close_docker_tcp_2375: true,
      restrict_redis_6379_to_local_and_lan: true,
      ensure_lan_safe_host_firewall: true,
      lock_down_exposed_internal_services: true,
      restrict_k8s_control_ports_to_lan: true,
      throttle_ssh_port_22_bruteforce: true,
    });
    expect(wrap.find('[data-testid="hardening-report-internal-services"]').text()).toContain('Locked');
    expect(wrap.find('[data-testid="hardening-report-k8s-ports"]').text()).toContain('LAN');
    expect(wrap.find('[data-testid="hardening-report-ssh-22"]').text()).toContain('Throttled');
    expect(wrap.find('[data-testid="hardening-report-persisted"]').text()).toBe('Persisted (0600)');
    expect(wrap.find('[data-testid="hardening-report-persisted"]').classes()).toContain('badge-emerald');
    expect(wrap.find('[data-testid="hardening-posture-persistence"]').text()).toContain('0600 Policy Persisted');

    wrap.unmount();
  });

  it('Class 1 & 2 (HostSecurityHardeningPanel): maps backend agent step statuses (planned, verified, applied, skipped, skipped_unsupported_kernel_module, error -> badge-rose) and Dry-Run Preview vs Not Persisted badges', async () => {
    seedSession('admin', { governanceMode: 'solo_devops' });
    const app = useAppStore();
    let callIdx = 0;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.endsWith(`/api/v1/hosts/${NODE_1}/capability-leases`) && method === 'GET') {
        return jsonRes({
          data: { node_id: NODE_1, active_lease: null, history: [] },
          meta: { request_id: 'r-lease-s' },
        });
      }
      if (url.endsWith(`/api/v1/hosts/${NODE_1}/security-hardening`) && method === 'POST') {
        callIdx += 1;
        if (callIdx === 1) {
          return jsonRes({
            data: {
              dry_run: true,
              docker_tcp_2375_closed: false,
              redis_6379_restricted: false,
              firewall_safe_active: true,
              internal_services_locked_down: false,
              k8s_control_ports_restricted: false,
              ssh_port_22_throttled: false,
              policy_persisted: false,
              preserved_ports: ['22/tcp'],
              steps: [
                {
                  step: 'preserve_management_and_lan_ports',
                  status: 'planned',
                  detail: 'Read-only dry-run plan verified.',
                },
              ],
            },
            meta: { request_id: 'r-dry' },
          });
        }
        return jsonRes({
          data: {
            dry_run: false,
            docker_tcp_2375_closed: true,
            redis_6379_restricted: true,
            firewall_safe_active: true,
            internal_services_locked_down: true,
            k8s_control_ports_restricted: true,
            ssh_port_22_throttled: false,
            policy_persisted: false,
            preserved_ports: ['22/tcp'],
            steps: [
              { step: 'preserve_management_and_lan_ports', status: 'verified', detail: 'Verified INPUT' },
              { step: 'close_docker_tcp_2375_firewall', status: 'applied', detail: 'Applied chain' },
              { step: 'optional_step', status: 'skipped', detail: 'Skipped cleanly' },
              {
                step: 'throttle_ssh_port_22_bruteforce',
                status: 'skipped_unsupported_kernel_module',
                detail: 'xt_hashlimit unsupported',
              },
              { step: 'persist_hardening_policy', status: 'error', detail: 'Disk full writing policy' },
            ],
          },
          meta: { request_id: 'r-err' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wrap = mount(HostSecurityHardeningPanel, {
      props: { host: makeExposedHost(), isAdmin: true, workspaceId: WS_A },
      global: { plugins: [ui] },
    });
    await flushPromises();

    // 1. Dry-run -> 'Dry-Run Preview' + planned step badge-sky
    const dryClick = wrap.find('[data-testid="hardening-execute-btn"]').trigger('click');
    await nextTick();
    app.confirmSoloDirect();
    await dryClick;
    await flushPromises();

    const dryPersistedBadge = wrap.find('[data-testid="hardening-report-persisted"]');
    expect(dryPersistedBadge.text()).toBe('Dry-Run Preview');
    expect(dryPersistedBadge.classes()).toContain('badge-sky');
    const dryStepBadge = wrap.find('tbody tr td:nth-child(2) .badge');
    expect(dryStepBadge.text()).toBe('planned');
    expect(dryStepBadge.classes()).toContain('badge-sky');

    // 2. Live apply with policy_persisted: false + real backend statuses including 'error' -> 'Not Persisted' + badge-rose
    await wrap.find('[data-testid="hardening-mode-apply"]').trigger('click');
    await flushPromises();
    const liveClick = wrap.find('[data-testid="hardening-execute-btn"]').trigger('click');
    await nextTick();
    app.confirmSoloDirect();
    await liveClick;
    await flushPromises();

    const failPersistedBadge = wrap.find('[data-testid="hardening-report-persisted"]');
    expect(failPersistedBadge.text()).toBe('Not Persisted');
    expect(failPersistedBadge.classes()).toContain('badge-rose');

    const stepBadges = wrap.findAll('tbody tr td:nth-child(2) .badge');
    expect(stepBadges).toHaveLength(5);
    expect(stepBadges[0]?.text()).toBe('verified');
    expect(stepBadges[0]?.classes()).toContain('badge-emerald');
    expect(stepBadges[1]?.text()).toBe('applied');
    expect(stepBadges[1]?.classes()).toContain('badge-emerald');
    expect(stepBadges[2]?.text()).toBe('skipped');
    expect(stepBadges[2]?.classes()).toContain('badge-neutral');
    expect(stepBadges[3]?.text()).toBe('skipped_unsupported_kernel_module');
    expect(stepBadges[3]?.classes()).toContain('badge-amber');
    expect(stepBadges[4]?.text()).toBe('error');
    expect(stepBadges[4]?.classes()).toContain('badge-rose');

    wrap.unmount();
  });

  it('Class 1 (DiscoveredInfraBanner): accepts exact backend wire kinds unprotected_internal_services + ssh_port_22_unthrottled + Critical fallback for unprotected_k8s_control_ports', async () => {
    seedSession('admin');
    const router = createAppRouter(createMemoryHistory());
    await router.push('/hosts');
    await router.isReady();

    expect(DISCOVERY_ITEM_KIND.UNPROTECTED_INTERNAL_SERVICES).toBe('unprotected_internal_services');
    expect(DISCOVERY_ITEM_KIND.SSH_PORT_22_UNTHROTTLED).toBe('ssh_port_22_unthrottled');

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith('/api/v1/hosts/discoveries')) {
        return jsonRes({
          data: [
            {
              node_id: NODE_1,
              hostname: 'edge-hardening-01',
              kind: DISCOVERY_ITEM_KIND.EXPOSED_TMP_HTTP_8765,
              severity: DISCOVERY_SEVERITY.CRITICAL,
              title: 'Exposed :8765 /tmp HTTP listener',
              summary: 'Port 8765 exposes host temporary files on wildcard interface.',
              recommended_action: 'apply_host_security_hardening',
              already_onboarded: false,
              hardening_policy_persisted: false,
            },
            {
              node_id: NODE_1,
              hostname: 'edge-hardening-01',
              kind: DISCOVERY_ITEM_KIND.UNPROTECTED_INTERNAL_SERVICES,
              severity: DISCOVERY_SEVERITY.CRITICAL,
              title: 'Unprotected internal service ports on edge-hardening-01',
              summary: 'Internal database/registry/broker ports (5000, 4222) are exposed without LAN firewall restriction.',
              recommended_action: 'apply_host_security_hardening',
              already_onboarded: false,
              hardening_policy_persisted: false,
            },
            {
              node_id: NODE_1,
              hostname: 'edge-hardening-01',
              kind: DISCOVERY_ITEM_KIND.SSH_PORT_22_UNTHROTTLED,
              severity: DISCOVERY_SEVERITY.WARNING,
              title: 'Unthrottled SSH port :22 on edge-hardening-01',
              summary: 'SSH port 22 is exposed without host-level hashlimit/UFW brute-force rate limiting.',
              recommended_action: 'apply_host_security_hardening',
              already_onboarded: false,
              hardening_policy_persisted: false,
            },
          ],
          meta: { request_id: 'r-disc11' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wrap = mount(DiscoveredInfraBanner, {
      props: { hosts: [makeExposedHost()] },
      global: { plugins: [router, ui] },
    });
    await flushPromises();

    // Risk chips + deduplicated items include :8765, unprotected_internal_services (Critical),
    // unprotected_k8s_control_ports fallback (Critical), and ssh_port_22_unthrottled (Warning)
    const chips = wrap.find('[data-testid="discovery-risk-chips"]');
    expect(chips.exists()).toBe(true);
    expect(chips.find('[data-testid="discovery-risk-chip-exposed_tmp_http_8765"]').exists()).toBe(true);
    const internalChip = chips.find('[data-testid="discovery-risk-chip-unprotected_internal_services"]');
    expect(internalChip.exists()).toBe(true);
    expect(internalChip.classes()).toContain('badge-rose');
    const k8sChip = chips.find('[data-testid="discovery-risk-chip-unprotected_k8s_control_ports"]');
    expect(k8sChip.exists()).toBe(true);
    expect(k8sChip.classes()).toContain('badge-rose');
    const sshChip = chips.find('[data-testid="discovery-risk-chip-ssh_port_22_unthrottled"]');
    expect(sshChip.exists()).toBe(true);
    expect(sshChip.classes()).toContain('badge-amber');

    const rows = wrap.findAll('[data-testid="discovery-item-row"]');
    expect(rows).toHaveLength(4);
    expect(wrap.text()).toContain('5000');
    expect(wrap.text()).toContain('2379');
    expect(wrap.text()).toContain('Unthrottled SSH port :22');

    // Fallback unprotected_k8s_control_ports row must carry Critical severity (matching backend)
    const k8sRow = rows.find((r) => r.text().includes('2379'));
    expect(k8sRow?.attributes('data-severity')).toBe(DISCOVERY_SEVERITY.CRITICAL);

    // Every hardening risk row exposes 'Harden Node' button routing to COCKPIT_TAB.HARDENING
    const hardenButtons = wrap.findAll('[data-testid="discovery-action-hardening"]');
    expect(hardenButtons).toHaveLength(4);
    await hardenButtons[0].trigger('click');
    expect(wrap.emitted('open-cockpit')?.[0]).toEqual([
      { nodeId: NODE_1, tab: COCKPIT_TAB.HARDENING },
    ]);

    wrap.unmount();
  });

  it('Class 1, 2 & 3 (ActiveSessionsPanel + SettingsView): renders for all interactive users (non-admin /settings?tab=security with zero admin API calls), guards current session revoke, revokes single & other devices with confirmation', async () => {
    seedSession('operator', { customPolicyOnly: true });
    const router = createAppRouter(createMemoryHistory());
    await router.push('/settings?tab=security');
    await router.isReady();

    let sessionList = makeSessions();
    const deletedIds: string[] = [];
    let revokeOthersCalls = 0;
    const forbiddenAdminHits: string[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (
        url.includes('/api/v1/settings') ||
        url.includes('/api/v1/vault/secrets') ||
        url.includes('/api/v1/workspaces/members') ||
        url.includes('/api/v1/audit')
      ) {
        forbiddenAdminHits.push(url);
        return jsonRes({ error: { code: 'FORBIDDEN', message: 'Admin required', request_id: 'r-403' } }, 403);
      }
      if (url.endsWith('/api/v1/auth/sessions') && method === 'GET') {
        return jsonRes({ data: { sessions: sessionList }, meta: { request_id: 'r-slist' } });
      }
      if (url.endsWith(`/api/v1/auth/sessions/${SESS_LAPTOP}`) && method === 'DELETE') {
        deletedIds.push(SESS_LAPTOP);
        sessionList = sessionList.filter((s) => s.id !== SESS_LAPTOP);
        return jsonRes({ data: { id: SESS_LAPTOP, revoked: true }, meta: { request_id: 'r-sdel' } });
      }
      if (url.endsWith('/api/v1/auth/sessions/revoke-others') && method === 'POST') {
        revokeOthersCalls += 1;
        const removed = sessionList.filter((s) => !s.is_current).length;
        sessionList = sessionList.filter((s) => s.is_current);
        return jsonRes({ data: { revoked_count: removed }, meta: { request_id: 'r-srevall' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const settingsWrap = mount(SettingsView, {
      global: { plugins: [router, ui] },
    });
    await flushPromises();

    // Non-admin custom_policy_only persona sees ActiveSessionsPanel, NEVER sees VaultSecretsPanel, and hits 0 admin APIs
    expect(forbiddenAdminHits).toEqual([]);
    expect(settingsWrap.find('[data-testid="active-sessions-panel"]').exists()).toBe(true);
    expect(settingsWrap.find('[data-testid="vault-secrets-panel"]').exists()).toBe(false);

    const panel = settingsWrap.findComponent(ActiveSessionsPanel);
    expect(panel.find('[data-testid="session-current-badge"]').text()).toContain('Current device');
    expect(panel.text()).toContain('Chrome 131');
    expect(panel.text()).toContain('10.10.10.50');
    expect(panel.text()).toContain('Firefox 134');
    expect(panel.text()).toContain('Safari 18');

    // Adversarial Class 2: current session Revoke button is disabled & clicking it sends 0 DELETE calls
    const currentRevokeBtn = panel.find<HTMLButtonElement>(`[data-testid="session-revoke-${SESS_CUR}"]`);
    expect(currentRevokeBtn.exists()).toBe(true);
    expect(currentRevokeBtn.element.disabled).toBe(true);
    await currentRevokeBtn.trigger('click');
    await flushPromises();
    expect(deletedIds).toEqual([]);

    // Revoke single non-current session (Firefox laptop)
    await panel.find(`[data-testid="session-revoke-${SESS_LAPTOP}"]`).trigger('click');
    await flushPromises();
    expect(deletedIds).toEqual([SESS_LAPTOP]);
    expect(panel.find(`[data-testid="session-row-${SESS_LAPTOP}"]`).exists()).toBe(false);

    // Revoke Other Devices requires confirmation before firing POST
    await panel.find('[data-testid="sessions-revoke-others-btn"]').trigger('click');
    expect(revokeOthersCalls).toBe(0);
    expect(panel.find('[data-testid="sessions-revoke-others-confirm-bar"]').exists()).toBe(true);
    await panel.find('[data-testid="sessions-confirm-revoke-others-btn"]').trigger('click');
    await flushPromises();

    expect(revokeOthersCalls).toBe(1);
    expect(panel.find('[data-testid="sessions-notice"]').text()).toContain('1');
    expect(panel.find(`[data-testid="session-row-${SESS_MOBILE}"]`).exists()).toBe(false);
    expect(panel.find<HTMLButtonElement>('[data-testid="sessions-revoke-others-btn"]').element.disabled).toBe(true);

    settingsWrap.unmount();
  });

  it('Class 1, 2 & 3 (VaultSecretsPanel): supports Create, Step-Up In-Place Rotate (v1 -> v2 preserving vault:<uuid>), Delete, Step-Up cancel fail-closed, and LES-030 workspace-switch secret draft wipe', async () => {
    seedSession('admin');
    const app = useAppStore();
    let secrets: VaultSecretMetadataDto[] = [makeVaultSecret()];
    const createBodies: Record<string, unknown>[] = [];
    const rotateBodies: Array<{ url: string; body: Record<string, unknown> }> = [];
    const deletedIds: string[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.endsWith('/api/v1/vault/secrets') && method === 'GET') {
        return jsonRes({ data: secrets, meta: { request_id: 'r-vlist' } });
      }
      if (url.endsWith('/api/v1/vault/secrets') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        createBodies.push(body);
        const created = makeVaultSecret({
          id: SECRET_2,
          secret_ref: `vault:${SECRET_2}`,
          name: String(body.name ?? 'new-secret'),
          secret_kind: (body.secret_kind as VaultSecretMetadataDto['secret_kind']) ?? VAULT_SECRET_KIND.BEARER_TOKEN,
          secret_hint: '***9999',
          key_version: 1,
          rotated_at: null,
        });
        secrets = [created, ...secrets];
        return jsonRes({ data: created, meta: { request_id: 'r-vcreate' } }, 201);
      }
      if (url.endsWith(`/api/v1/vault/secrets/${SECRET_1}`) && method === 'PUT') {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        rotateBodies.push({ url, body });
        const rotated = makeVaultSecret({
          key_version: 2,
          secret_hint: 'postgres://***@10.10.10.133:5432/prod_v2',
          rotated_at: '2026-12-17T16:00:00Z',
          updated_at: '2026-12-17T16:00:00Z',
        });
        secrets = secrets.map((s) => (s.id === SECRET_1 ? rotated : s));
        return jsonRes({ data: rotated, meta: { request_id: 'r-vrot' } });
      }
      if (url.endsWith(`/api/v1/vault/secrets/${SECRET_2}`) && method === 'DELETE') {
        deletedIds.push(SECRET_2);
        secrets = secrets.filter((s) => s.id !== SECRET_2);
        return jsonRes({ data: { id: SECRET_2, deleted: true }, meta: { request_id: 'r-vdel' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wrap = mount(VaultSecretsPanel, {
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // Lists existing v1 secret
    expect(wrap.find(`[data-testid="vault-version-${SECRET_1}"]`).text()).toBe('v1');
    expect(wrap.text()).toContain('prod-pg-primary-dsn');
    expect(wrap.text()).toContain(`vault:${SECRET_1}`);

    // 1. Create a new secret via Step-Up (`vault.secret.create`)
    await wrap.find('[data-testid="vault-create-open-btn"]').trigger('click');
    await wrap.find('[data-testid="vault-create-name"]').setValue('edge-api-token');
    await wrap.find('[data-testid="vault-create-kind"]').setValue(VAULT_SECRET_KIND.BEARER_TOKEN);
    await wrap.find('[data-testid="vault-create-value"]').setValue(SYNTH_SECRET_V1);
    const createClick = wrap.find('[data-testid="vault-create-submit"]').trigger('click');
    await nextTick();
    expect(app.stepUpPrompt?.action).toBe(ACTION_VAULT_SECRET_CREATE);
    expect(app.stepUpPrompt?.targetId).toBe('edge-api-token');
    app.confirmSoloDirect();
    await createClick;
    await flushPromises();

    expect(createBodies).toHaveLength(1);
    expect(createBodies[0]).toMatchObject({
      name: 'edge-api-token',
      secret_kind: VAULT_SECRET_KIND.BEARER_TOKEN,
      secret_value: SYNTH_SECRET_V1,
    });
    expect(wrap.find(`[data-testid="vault-row-${SECRET_2}"]`).exists()).toBe(true);

    // 2. Step-Up cancel on Rotate fails closed (0 PUT requests)
    await wrap.find(`[data-testid="vault-rotate-btn-${SECRET_1}"]`).trigger('click');
    await nextTick();
    const rotInput = document.body.querySelector<HTMLInputElement>('[data-testid="vault-rotate-value"]');
    expect(rotInput).not.toBeNull();
    if (rotInput) {
      rotInput.value = SYNTH_SECRET_V2;
      rotInput.dispatchEvent(new Event('input'));
    }
    const rotDesc = document.body.querySelector<HTMLInputElement>('[data-testid="vault-rotate-description"]');
    if (rotDesc) {
      rotDesc.value = 'Q4 credential rotation';
      rotDesc.dispatchEvent(new Event('input'));
    }
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="vault-rotate-submit"]')?.click();
    await nextTick();
    expect(app.stepUpPrompt?.action).toBe(ACTION_VAULT_SECRET_ROTATE);
    expect(app.stepUpPrompt?.targetId).toBe(SECRET_1);
    app.cancelStepUp();
    await flushPromises();
    expect(rotateBodies).toHaveLength(0);

    // 3. Re-enter value & confirm Step-Up -> PUT /api/v1/vault/secrets/{id} rotates in-place v1 -> v2 preserving vault:<uuid>
    const rotInput2 = document.body.querySelector<HTMLInputElement>('[data-testid="vault-rotate-value"]');
    if (rotInput2) {
      rotInput2.value = SYNTH_SECRET_V2;
      rotInput2.dispatchEvent(new Event('input'));
    }
    const rotDesc2 = document.body.querySelector<HTMLInputElement>('[data-testid="vault-rotate-description"]');
    if (rotDesc2) {
      rotDesc2.value = 'Q4 credential rotation';
      rotDesc2.dispatchEvent(new Event('input'));
    }
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="vault-rotate-submit"]')?.click();
    await nextTick();
    expect(app.stepUpPrompt?.action).toBe(ACTION_VAULT_SECRET_ROTATE);
    expect(app.stepUpPrompt?.targetId).toBe(SECRET_1);
    app.confirmSoloDirect();
    await flushPromises();

    expect(rotateBodies).toHaveLength(1);
    expect(rotateBodies[0]).toEqual({
      url: `/api/v1/vault/secrets/${SECRET_1}`,
      body: {
        secret_value: SYNTH_SECRET_V2,
        description: 'Q4 credential rotation',
      },
    });
    expect(wrap.find(`[data-testid="vault-version-${SECRET_1}"]`).text()).toBe('v2');
    expect(wrap.text()).toContain(`vault:${SECRET_1}`);
    expect(document.body.querySelector('[data-testid="vault-rotate-modal"]')).toBeNull();

    // 4. Delete newly created secret via Step-Up
    const delClick = wrap.find(`[data-testid="vault-delete-btn-${SECRET_2}"]`).trigger('click');
    await nextTick();
    expect(app.stepUpPrompt?.action).toBe(ACTION_VAULT_SECRET_DELETE);
    expect(app.stepUpPrompt?.targetId).toBe(SECRET_2);
    app.confirmSoloDirect();
    await delClick;
    await flushPromises();
    expect(deletedIds).toEqual([SECRET_2]);

    // 5. Class 2 (LES-030): Workspace switch immediately wipes plaintext secret draft buffers
    await wrap.find('[data-testid="vault-create-open-btn"]').trigger('click');
    await wrap.find('[data-testid="vault-create-name"]').setValue('ws-a-secret');
    await wrap.find('[data-testid="vault-create-value"]').setValue(SYNTH_DRAFT_SECRET);
    await nextTick();
    expect((wrap.find('[data-testid="vault-create-value"]').element as HTMLInputElement).value).toBe(SYNTH_DRAFT_SECRET);

    useAuthStore().setWorkspaceId(WS_B);
    await flushPromises();
    expect(wrap.find('[data-testid="vault-create-form"]').exists()).toBe(false);
    await wrap.find('[data-testid="vault-create-open-btn"]').trigger('click');
    await nextTick();
    expect((wrap.find('[data-testid="vault-create-value"]').element as HTMLInputElement).value).toBe('');
    expect((wrap.find('[data-testid="vault-create-name"]').element as HTMLInputElement).value).toBe('');

    wrap.unmount();

    // 6. GeneralSecurityTab hides VaultSecretsPanel for non-admin users while keeping ActiveSessionsPanel
    seedSession('operator');
    const genOp = mount(GeneralSecurityTab, {
      props: { isAdmin: false, settings: null },
      global: { plugins: [ui] },
    });
    await flushPromises();
    expect(genOp.find('[data-testid="active-sessions-panel"]').exists()).toBe(true);
    expect(genOp.find('[data-testid="vault-secrets-panel"]').exists()).toBe(false);
    genOp.unmount();
  });

  it('Class 1 & 2 (ConfigDriftTab + DriftDiffDrawer): renders HIDS/FIM baseline summary chips and categorizes FIM tamper, wildcard listeners, privileged containers, and config drift', async () => {
    seedSession('admin');
    const baseline = makeHidsDriftBaseline();

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/api/v1/hosts/drift')) {
        return jsonRes({ data: { items: [baseline] }, meta: { request_id: 'r-drift' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const tabWrap = mount(ConfigDriftTab, {
      props: {
        hosts: [makeExposedHost()],
        clusters: [],
        isAdmin: true,
        isOperatorOrHigher: true,
        workspaceId: WS_A,
      },
      global: { plugins: [ui] },
    });
    await flushPromises();

    // HIDS/FIM summary chips rendered on ConfigDriftTab row
    const hidsChips = tabWrap.find('[data-testid="drift-hids-chips"]');
    expect(hidsChips.exists()).toBe(true);
    expect(hidsChips.text()).toContain('FIM Files: 2');
    expect(hidsChips.text()).toContain('Wildcard Listeners: 3');
    expect(hidsChips.text()).toContain('Privileged Containers: 1');
    tabWrap.unmount();

    // DriftDiffDrawer categorizes each diff path with exact severity labels
    const drawerWrap = mount(DriftDiffDrawer, {
      props: {
        open: true,
        baseline,
        isAdmin: true,
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    const drawerText = document.body.querySelector('.drawer-panel')?.textContent ?? '';
    expect(drawerText).toContain('FIM Files: 2');
    expect(drawerText).toContain('Wildcard Listeners: 3');
    expect(drawerText).toContain('Privileged Containers: 1');

    const catBadges = Array.from(
      document.body.querySelectorAll<HTMLElement>('[data-testid="drift-diff-category"]'),
    );
    expect(catBadges.map((el) => el.textContent?.trim())).toEqual([
      'Critical FIM Tamper',
      'Wildcard Port Drift',
      'Privileged Container',
      'Config Drift',
    ]);
    expect(catBadges[0]?.dataset.severity).toBe('critical');
    expect(catBadges[1]?.dataset.severity).toBe('critical');
    expect(catBadges[2]?.dataset.severity).toBe('critical');
    expect(catBadges[3]?.dataset.severity).toBe('warning');

    drawerWrap.unmount();

    // Exact key or '.' / '[' delimiter parity with backend drift.rs:185-192 (no false positives on prefix collisions)
    expect(classifyDriftDiffPath('wildcard_listeners')).toMatchObject({
      category: DRIFT_DIFF_CATEGORY.WILDCARD_PORT,
      severity: DRIFT_DIFF_SEVERITY.CRITICAL,
    });
    expect(classifyDriftDiffPath('wildcard_listeners.0')).toMatchObject({
      category: DRIFT_DIFF_CATEGORY.WILDCARD_PORT,
      severity: DRIFT_DIFF_SEVERITY.CRITICAL,
    });
    expect(classifyDriftDiffPath('wildcard_listeners[2]')).toMatchObject({
      category: DRIFT_DIFF_CATEGORY.WILDCARD_PORT,
      severity: DRIFT_DIFF_SEVERITY.CRITICAL,
    });
    expect(classifyDriftDiffPath('wildcard_listeners_count')).toMatchObject({
      category: DRIFT_DIFF_CATEGORY.CONFIG_DRIFT,
      severity: DRIFT_DIFF_SEVERITY.WARNING,
    });
    expect(classifyDriftDiffPath('privileged_containers')).toMatchObject({
      category: DRIFT_DIFF_CATEGORY.PRIVILEGED_CONTAINER,
      severity: DRIFT_DIFF_SEVERITY.CRITICAL,
    });
    expect(classifyDriftDiffPath('privileged_containers.0')).toMatchObject({
      category: DRIFT_DIFF_CATEGORY.PRIVILEGED_CONTAINER,
      severity: DRIFT_DIFF_SEVERITY.CRITICAL,
    });
    expect(classifyDriftDiffPath('privileged_containers[0]')).toMatchObject({
      category: DRIFT_DIFF_CATEGORY.PRIVILEGED_CONTAINER,
      severity: DRIFT_DIFF_SEVERITY.CRITICAL,
    });
    expect(classifyDriftDiffPath('privileged_containers_policy')).toMatchObject({
      category: DRIFT_DIFF_CATEGORY.CONFIG_DRIFT,
      severity: DRIFT_DIFF_SEVERITY.WARNING,
    });
  });

  it('Class 2 (ActiveSessionsPanel null-safety): handles pre-0028 null label and null last_used_at without NaN sorting, "null" aria-label, or "null" toast', async () => {
    seedSession('operator', { customPolicyOnly: true });
    const legacySessions: ActiveSessionDto[] = [
      {
        id: SESS_LEGACY_NULL,
        label: null,
        user_agent_hint: null,
        created_ip: '10.10.10.88',
        last_ip: null,
        totp_verified: false,
        is_current: false,
        created_at: '2026-12-14T08:00:00Z',
        last_used_at: null,
        expires_at: '2026-12-21T08:00:00Z',
      },
      ...makeSessions(),
    ];
    let sessionsWithNull = legacySessions;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.endsWith('/api/v1/auth/sessions') && method === 'GET') {
        return jsonRes({ data: { sessions: sessionsWithNull }, meta: { request_id: 'r-snull' } });
      }
      if (url.endsWith(`/api/v1/auth/sessions/${SESS_LEGACY_NULL}`) && method === 'DELETE') {
        sessionsWithNull = sessionsWithNull.filter((s) => s.id !== SESS_LEGACY_NULL);
        return jsonRes({
          data: { id: SESS_LEGACY_NULL, revoked: true, terminated_streams: 1 },
          meta: { request_id: 'r-snull-del' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wrap = mount(ActiveSessionsPanel, { global: { plugins: [ui] } });
    await flushPromises();

    // Deterministic ordering: current first, then newest last_used_at/created_at descending -> null-last_used_at oldest row is last
    const renderedIds = wrap
      .findAll('[data-testid^="session-row-"]')
      .map((el) => el.attributes('data-testid'));
    expect(renderedIds).toEqual([
      `session-row-${SESS_CUR}`,
      `session-row-${SESS_LAPTOP}`,
      `session-row-${SESS_MOBILE}`,
      `session-row-${SESS_LEGACY_NULL}`,
    ]);

    const legacyRow = wrap.find(`[data-testid="session-row-${SESS_LEGACY_NULL}"]`);
    expect(legacyRow.text()).toContain('Web Session');
    expect(legacyRow.text()).not.toContain('null');
    expect(legacyRow.text()).not.toContain('Last active --');

    const legacyRevokeBtn = wrap.find(`[data-testid="session-revoke-${SESS_LEGACY_NULL}"]`);
    expect(legacyRevokeBtn.attributes('aria-label')).toBe('Revoke session Web Session');

    await legacyRevokeBtn.trigger('click');
    await flushPromises();
    expect(wrap.find('[data-testid="sessions-notice"]').text()).toBe(
      'Revoked session "Web Session".',
    );
    wrap.unmount();
  });

  it('Class 2 & 3 (Concurrency, Error Recovery & Secret Wipe): prevents double-revoke, recovers from 500 via Retry, aborts on unmount, wipes rotate draft on close/error, and blocks empty/non-admin hardening', async () => {
    seedSession('admin');
    const app = useAppStore();

    // 1. ActiveSessionsPanel: 500 error -> Retry succeeds -> double-click Revoke stays single-flight -> unmount aborts
    let listAttempts = 0;
    let deleteCount = 0;
    const deleteGate: { resolve: ((res: Response) => void) | null } = { resolve: null };
    let capturedAbortSignal: AbortSignal | undefined;

    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.endsWith('/api/v1/auth/sessions') && method === 'GET') {
        listAttempts += 1;
        if (listAttempts === 1) {
          return Promise.resolve(
            jsonRes({ error: { code: 'INTERNAL_ERROR', message: 'Sessions query failed', request_id: 'r-500' } }, 500),
          );
        }
        return Promise.resolve(jsonRes({ data: { sessions: makeSessions() }, meta: { request_id: 'r-ok' } }));
      }
      if (url.endsWith(`/api/v1/auth/sessions/${SESS_LAPTOP}`) && method === 'DELETE') {
        deleteCount += 1;
        capturedAbortSignal = init?.signal ?? undefined;
        return new Promise<Response>((resolve) => {
          deleteGate.resolve = resolve;
        });
      }
      return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-x' } }));
    });

    const sessWrap = mount(ActiveSessionsPanel, { global: { plugins: [ui] } });
    await flushPromises();
    expect(sessWrap.find('[role="alert"]').text()).toContain('Sessions query failed');

    await sessWrap.find('[role="alert"] button').trigger('click');
    await flushPromises();
    expect(sessWrap.find('[role="alert"]').exists()).toBe(false);

    const revBtn = sessWrap.find(`[data-testid="session-revoke-${SESS_LAPTOP}"]`);
    await revBtn.trigger('click');
    await revBtn.trigger('click');
    expect(deleteCount).toBe(1);
    expect(capturedAbortSignal?.aborted).toBe(false);

    sessWrap.unmount();
    expect(capturedAbortSignal?.aborted).toBe(true);
    deleteGate.resolve?.(jsonRes({ data: { id: SESS_LAPTOP, revoked: true }, meta: { request_id: 'r-late' } }));
    await flushPromises();

    // 2. VaultSecretsPanel: close & failed rotate (500) immediately wipe plaintext buffer (LES-030)
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.endsWith('/api/v1/vault/secrets') && method === 'GET') {
        return jsonRes({ data: [makeVaultSecret()], meta: { request_id: 'r-vl' } });
      }
      if (url.endsWith(`/api/v1/vault/secrets/${SECRET_1}`) && method === 'PUT') {
        return jsonRes(
          { error: { code: 'INTERNAL_ERROR', message: 'Vault KMS unavailable', request_id: 'r-v500' } },
          500,
        );
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const vaultWrap = mount(VaultSecretsPanel, {
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    await vaultWrap.find(`[data-testid="vault-rotate-btn-${SECRET_1}"]`).trigger('click');
    await nextTick();
    const rotInput = document.body.querySelector<HTMLInputElement>('[data-testid="vault-rotate-value"]');
    if (rotInput) {
      rotInput.value = SYNTH_DRAFT_SECRET;
      rotInput.dispatchEvent(new Event('input'));
    }
    await nextTick();
    // Close modal -> re-open -> plaintext buffer MUST be wiped
    document.body.querySelector<HTMLButtonElement>('[data-testid="vault-rotate-cancel"]')?.click();
    await nextTick();
    await vaultWrap.find(`[data-testid="vault-rotate-btn-${SECRET_1}"]`).trigger('click');
    await nextTick();
    expect(document.body.querySelector<HTMLInputElement>('[data-testid="vault-rotate-value"]')?.value).toBe('');

    // Submit failing rotate (500) -> alert shown AND plaintext buffer wiped in finally
    const rotInputFail = document.body.querySelector<HTMLInputElement>('[data-testid="vault-rotate-value"]');
    if (rotInputFail) {
      rotInputFail.value = SYNTH_DRAFT_SECRET;
      rotInputFail.dispatchEvent(new Event('input'));
    }
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="vault-rotate-submit"]')?.click();
    await nextTick();
    app.confirmSoloDirect();
    await flushPromises();
    expect(document.body.querySelector('[data-testid="vault-rotate-modal"]')?.textContent).toContain(
      'Vault KMS unavailable',
    );
    expect(document.body.querySelector<HTMLInputElement>('[data-testid="vault-rotate-value"]')?.value).toBe('');
    vaultWrap.unmount();

    // 3. HostSecurityHardeningPanel: non-admin read-only gate & disabling all 6 switches blocks execute
    const roHardWrap = mount(HostSecurityHardeningPanel, {
      props: { host: makeExposedHost(), isAdmin: false, workspaceId: WS_A },
      global: { plugins: [ui] },
    });
    await flushPromises();
    expect(roHardWrap.find('.hardening-readonly-note').exists()).toBe(true);
    expect((roHardWrap.find('[data-testid="hardening-execute-btn"]').element as HTMLButtonElement).disabled).toBe(true);
    roHardWrap.unmount();

    const adminHardWrap = mount(HostSecurityHardeningPanel, {
      props: { host: makeExposedHost(), isAdmin: true, workspaceId: WS_A },
      global: { plugins: [ui] },
    });
    await flushPromises();
    for (const id of [
      'hardening-toggle-docker-2375',
      'hardening-toggle-redis-6379',
      'hardening-toggle-firewall',
      'hardening-toggle-internal-services',
      'hardening-toggle-k8s-ports',
      'hardening-toggle-ssh-22',
    ]) {
      await adminHardWrap.find(`[data-testid="${id}"]`).setValue(false);
    }
    await flushPromises();
    expect((adminHardWrap.find('[data-testid="hardening-execute-btn"]').element as HTMLButtonElement).disabled).toBe(true);
    adminHardWrap.unmount();
  });
});
