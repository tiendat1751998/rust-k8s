import { nextTick } from 'vue';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import ui from '@nuxt/ui/vue-plugin';
import {
  ACTION_BACKUP_ETCD_POLICY_MUTATE,
  ACTION_PLAYBOOK_TRIGGER,
  ACTION_SCRIPT_SCHEDULE_MUTATE,
  buildBackupPolicyEtcdUpsertApprovalPayload,
  buildScriptScheduleMutateApprovalPayload,
} from '@/api/approvals';
import {
  BACKUP_DEST_KIND,
  BACKUP_DRIVER,
  DEFAULT_ETCD_ENDPOINT_HINT,
  isWormDowngrade,
  normalizeX25519PublicKeyToHex64,
  validateDestUri,
  validateDockerVolumeName,
  validateTargetPathOrDb,
  type BackupPolicyDto,
} from '@/api/backups';
import type { HostSummaryDto } from '@/api/hosts';
import { CAPABILITY, GRANT_EFFECT, RESOURCE_KIND, type EffectivePermissionsDto } from '@/api/iam';
import {
  SCHEDULE_MATRIX_ACTION,
  SCHEDULE_SOURCE_KIND,
  type FleetScheduleMatrixResponse,
} from '@/api/observabilityDash';
import { ACTION_SCRIPT_RUN, SCRIPT_SHELL, type ScriptTemplateDto } from '@/api/scripts';
import { clearAllSwrCache } from '@/composables/useSwrQuery';
import BackupPolicyDrawer from '@/components/backups/BackupPolicyDrawer.vue';
import FleetScheduleMatrixTab from '@/components/automation/FleetScheduleMatrixTab.vue';
import ScriptTemplateScheduleModal from '@/components/automation/ScriptTemplateScheduleModal.vue';
import { createAppRouter } from '@/router';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore, type WorkspaceRole } from '@/stores/authStore';

const WS_ID = '11111111-2222-4333-8444-555555559501';
const ADMIN_ID = 'aaaa1111-2222-4333-8444-555555559501';
const CUSTOM_ADMIN_ID = 'aaaa1111-2222-4333-8444-555555559502';
const NODE_1_ID = 'bbbb1111-2222-4333-8444-555555559501';
const NODE_2_ID = 'bbbb1111-2222-4333-8444-555555559502';
const POL_WORM_ID = 'cccc1111-2222-4333-8444-555555559501';
const POL_ETCD_ID = 'cccc1111-2222-4333-8444-555555559502';
const PROBE_ID = 'dddd1111-2222-4333-8444-555555559501';
const TPL_ID = 'eeee1111-2222-4333-8444-555555559501';
const HOST_CRON_ID = 'ffff1111-2222-4333-8444-555555559501';
const APPROVAL_ID = '99991111-2222-4333-8444-555555559599';

const TEST_SESSION_TOKEN = ['tok', 'stage9', 'm95', 'backups'].join('-');
const TEST_STEPUP_TOKEN = ['stepup', 'stage9', 'm95', 'totp'].join('-');
// Synthetic 32-byte key (0x01..0x20) in both lowercase 64-hex and standard Base64
const SYNTHETIC_HEX64 = Array.from({ length: 32 }, (_, i) => (i + 1).toString(16).padStart(2, '0')).join('');
const SYNTHETIC_B64_32 = btoa(
  String.fromCharCode(...Array.from({ length: 32 }, (_, i) => i + 1)),
);

function jsonRes(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function seedSession(opts: {
  id?: string;
  role: WorkspaceRole;
  governanceMode?: 'solo_devops' | 'team_four_eyes';
  permissions?: EffectivePermissionsDto | null;
}): void {
  const auth = useAuthStore();
  const activeWsId = opts.permissions?.workspace_id ?? WS_ID;
  auth.setSession(TEST_SESSION_TOKEN, {
    id: opts.id ?? ADMIN_ID,
    email: `${opts.role}@local`,
    display_name: opts.role.toUpperCase(),
    role: opts.role,
    workspace_id: activeWsId,
    totp_enabled: true,
    is_superadmin: false,
    governance_mode: opts.governanceMode ?? 'solo_devops',
    workspaces: [
      {
        id: activeWsId,
        name: 'DR Core',
        role: opts.role,
        governance_mode: opts.governanceMode ?? 'solo_devops',
      },
    ],
  });
  auth.setPermissions(opts.permissions ?? null);
}

function makeHostList(): HostSummaryDto[] {
  return [
    {
      id: NODE_1_ID,
      workspace_id: WS_ID,
      cluster_id: null,
      hostname: 'k8s-cp-1',
      runtime_kind: 'kubernetes',
      status: 'online',
      agent_version: '0.9.0',
      os_arch: 'linux/amd64',
      host_shell_enabled: false,
      script_runner_enabled: true,
      last_heartbeat_at: '2026-12-13T11:00:00Z',
      checked_at: '2026-12-13T11:00:00Z',
      metadata: {},
      tunnel_connected: true,
      tunnel_rtt_ms: 8,
      dropped_logs_total: 0,
      created_at: '2026-12-10T00:00:00Z',
      updated_at: '2026-12-13T11:00:00Z',
    },
    {
      id: NODE_2_ID,
      workspace_id: WS_ID,
      cluster_id: null,
      hostname: 'docker-worker-2',
      runtime_kind: 'docker',
      status: 'online',
      agent_version: '0.9.0',
      os_arch: 'linux/amd64',
      host_shell_enabled: false,
      script_runner_enabled: true,
      last_heartbeat_at: '2026-12-13T11:00:00Z',
      checked_at: '2026-12-13T11:00:00Z',
      metadata: {},
      tunnel_connected: true,
      tunnel_rtt_ms: 10,
      dropped_logs_total: 0,
      created_at: '2026-12-10T00:00:00Z',
      updated_at: '2026-12-13T11:00:00Z',
    },
  ];
}

function makeWormPolicy(): BackupPolicyDto {
  return {
    id: POL_WORM_ID,
    workspace_id: WS_ID,
    node_id: NODE_1_ID,
    name: 'prod-pg-worm',
    driver: BACKUP_DRIVER.POSTGRES,
    target_path_or_db: 'app_prod',
    secret_ref: 'env:PG_BACKUP_DSN',
    x25519_public_key: SYNTHETIC_HEX64,
    dest_kind: BACKUP_DEST_KIND.S3_WORM,
    dest_uri: 's3://corp-worm/prod',
    cron_expr: '0 2 * * *',
    retention_count: 14,
    enabled: true,
    next_run_at: '2026-12-14T02:00:00Z',
    locked_until: null,
    timeout_secs: 1800,
    bwlimit_kbps: null,
    auto_verify: true,
    retention_policy: {},
    driver_options: {},
    created_at: '2026-12-10T00:00:00Z',
  };
}

function makeScriptTemplate(overrides: Partial<ScriptTemplateDto> = {}): ScriptTemplateDto {
  return {
    id: TPL_ID,
    workspace_id: WS_ID,
    name: 'Nightly Disk Trim',
    description: 'Clean old journal logs',
    shell: SCRIPT_SHELL.BASH,
    script_body: 'journalctl --vacuum-time=7d\n',
    timeout_secs: 60,
    working_dir: '/tmp',
    cron_expr: null,
    cron_enabled: false,
    cron_target_node_ids: [],
    created_by: ADMIN_ID,
    created_at: '2026-12-10T00:00:00Z',
    updated_at: '2026-12-10T00:00:00Z',
    ...overrides,
  };
}

function makeMatrixResponse(): FleetScheduleMatrixResponse {
  return {
    items: [
      {
        id: PROBE_ID,
        source_kind: SCHEDULE_SOURCE_KIND.UPTIME_PROBE,
        name: 'Checkout HTTPS',
        schedule_expr: 'every 60s',
        enabled: true,
        node_id: null,
        hostname: null,
        next_run_at: '2026-12-13T12:01:00Z',
        last_run_at: '2026-12-13T12:00:00Z',
        last_status: 'up',
        detail: 'GET https://checkout.example.com/healthz',
      },
      {
        id: TPL_ID,
        source_kind: SCHEDULE_SOURCE_KIND.SCHEDULED_SCRIPT,
        name: 'Nightly Disk Trim',
        schedule_expr: '0 3 * * *',
        enabled: true,
        node_id: null,
        hostname: '2 nodes',
        next_run_at: '2026-12-14T03:00:00Z',
        last_run_at: '2026-12-13T03:00:00Z',
        last_status: 'succeeded',
        detail: 'bash · 2 targets',
      },
      {
        id: HOST_CRON_ID,
        source_kind: SCHEDULE_SOURCE_KIND.HOST_CRON,
        name: 'logrotate-daily',
        schedule_expr: '0 4 * * *',
        enabled: true,
        node_id: NODE_1_ID,
        hostname: 'k8s-cp-1',
        next_run_at: '2026-12-14T04:00:00Z',
        last_run_at: null,
        last_status: null,
        detail: 'host cron',
      },
      {
        id: POL_ETCD_ID,
        source_kind: SCHEDULE_SOURCE_KIND.BACKUP_POLICY,
        name: 'k8s-etcd-dr',
        schedule_expr: '0 */6 * * *',
        enabled: true,
        node_id: NODE_1_ID,
        hostname: 'k8s-cp-1',
        next_run_at: '2026-12-13T18:00:00Z',
        last_run_at: '2026-12-13T12:00:00Z',
        last_status: 'succeeded',
        detail: `etcd: ${DEFAULT_ETCD_ENDPOINT_HINT}`,
      },
    ],
    counts: {
      total: 4,
      backup_policy: 1,
      cron_playbook: 0,
      uptime_probe: 1,
      host_cron: 1,
      scheduled_script: 1,
    },
    visible_kinds: [
      SCHEDULE_SOURCE_KIND.BACKUP_POLICY,
      SCHEDULE_SOURCE_KIND.UPTIME_PROBE,
      SCHEDULE_SOURCE_KIND.HOST_CRON,
      SCHEDULE_SOURCE_KIND.SCHEDULED_SCRIPT,
    ],
    truncated: false,
  };
}

describe('Stage 9 M9.5: etcd Backups, Named Docker Volumes, S3Standard, Scheduled Scripts & Interactive Schedule Matrix', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    clearAllSwrCache();
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  // =========================================================================
  // Class 1: Validators, Base64->Hex64 Normalization, v15/v17 4-Eyes Parity
  // =========================================================================
  it('C1: normalizes Base64 x25519 key -> lowercase 64-hex for v17 parity and validates etcd/s3_standard/docker_volume_name/WORM downgrade', () => {
    expect(normalizeX25519PublicKeyToHex64(SYNTHETIC_B64_32)).toBe(SYNTHETIC_HEX64);
    expect(normalizeX25519PublicKeyToHex64(SYNTHETIC_HEX64.toUpperCase())).toBe(SYNTHETIC_HEX64);
    expect(normalizeX25519PublicKeyToHex64('0'.repeat(64))).toBeNull();

    // v17 payload succeeds cleanly when normalized from Base64
    const v17 = buildBackupPolicyEtcdUpsertApprovalPayload({
      node_id: NODE_1_ID,
      policy_id: null,
      name: 'etcd-dr',
      driver: BACKUP_DRIVER.ETCD,
      target_path_or_db: DEFAULT_ETCD_ENDPOINT_HINT,
      secret_ref: 'env:ETCD_TLS_BUNDLE',
      x25519_public_key: normalizeX25519PublicKeyToHex64(SYNTHETIC_B64_32)!,
      dest_kind: BACKUP_DEST_KIND.S3_STANDARD,
      dest_uri: 's3://corp-dr/etcd',
      cron_expr: '0 */6 * * *',
    });
    expect(v17.x25519_public_key).toBe(SYNTHETIC_HEX64);
    expect(v17.dest_kind).toBe(BACKUP_DEST_KIND.S3_STANDARD);

    expect(validateTargetPathOrDb(BACKUP_DRIVER.ETCD, DEFAULT_ETCD_ENDPOINT_HINT)).toBeNull();
    expect(validateTargetPathOrDb(BACKUP_DRIVER.ETCD, 'http://127.0.0.1:2379')).toContain('https://');
    expect(validateTargetPathOrDb(BACKUP_DRIVER.ETCD, 'https://8.8.8.8:2379')).toContain('loopback');

    expect(validateDestUri(BACKUP_DEST_KIND.S3_STANDARD, 's3://corp-dr/etcd')).toBeNull();
    expect(validateDestUri(BACKUP_DEST_KIND.S3_STANDARD, '/mnt/nfs')).toContain('s3://');

    expect(validateDockerVolumeName('pgdata_prod-01')).toBeNull();
    expect(validateDockerVolumeName('../escape')).not.toBeNull();

    expect(isWormDowngrade(BACKUP_DEST_KIND.S3_WORM, BACKUP_DEST_KIND.S3_STANDARD)).toBe(true);
    expect(isWormDowngrade(BACKUP_DEST_KIND.S3_WORM, BACKUP_DEST_KIND.LOCAL_NFS)).toBe(true);
    expect(isWormDowngrade(BACKUP_DEST_KIND.S3_STANDARD, BACKUP_DEST_KIND.S3_WORM)).toBe(false);
  });

  it('C1: BackupPolicyDrawer supports etcd (Base64->Hex64 v17 4-Eyes + Step-Up), volume_dir named Docker volume picker, and S3 Standard', async () => {
    seedSession({ role: 'admin', governanceMode: 'team_four_eyes' });
    const appStore = useAppStore();
    vi.spyOn(appStore, 'requestStepUp').mockResolvedValue(TEST_STEPUP_TOKEN);

    const capturedPosts: Array<{ url: string; body: Record<string, unknown>; headers: HeadersInit | undefined }> = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes('/api/v1/workloads/docker/volumes')) {
        return jsonRes({
          data: {
            node_id: NODE_1_ID,
            items: [{ name: 'app_uploads_vol', driver: 'local', mountpoint: '/var/lib/docker/volumes/app_uploads_vol/_data' }],
          },
          meta: {},
        });
      }
      if (url.includes('/api/v1/approvals')) {
        return jsonRes({ data: [], meta: {} });
      }
      if (url.includes('/api/v1/backups/policies') && method === 'POST') {
        capturedPosts.push({
          url,
          body: JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>,
          headers: init?.headers,
        });
        return jsonRes({ data: makeWormPolicy(), meta: {} }, 201);
      }
      return jsonRes({ data: [], meta: {} });
    });

    const selectOption = async (triggerSel: string, optionLabel: string) => {
      const trigger = document.body.querySelector<HTMLElement>(triggerSel);
      expect(trigger).not.toBeNull();
      trigger?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
      await nextTick();
      const option = Array.from(document.body.querySelectorAll<HTMLElement>('[role="option"]')).find(
        (el) => el.textContent?.trim() === optionLabel,
      );
      expect(option).toBeDefined();
      option?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
      await flushPromises();
    };

    const wrapper = mount(BackupPolicyDrawer, {
      props: {
        open: true,
        policy: null,
        hosts: makeHostList(),
        defaultPublicKey: SYNTHETIC_B64_32,
      },
      attachTo: document.body,
      global: {
        plugins: [ui],
      },
    });
    await flushPromises();

    // Switch to volume_dir -> fetches Docker volumes for selected node and populates picker
    await selectOption('[data-testid="policy-driver-select"]', 'Volume Directory');
    expect(
      document.body.querySelector('[data-testid="policy-docker-volume-select"]')?.textContent,
    ).toContain('app_uploads_vol');

    // Switch to etcd -> shows Zero-SSH lease bar + v17 FourEyesApprovalBar with normalized hex64 key
    await selectOption('[data-testid="policy-driver-select"]', 'etcd (Kubernetes Control Plane)');
    expect(document.body.querySelector('[data-testid="policy-etcd-lease-bar"]')).not.toBeNull();
    expect(document.body.textContent).not.toContain('AGENT_ALLOW_ETCD_SNAPSHOT=true');
    const approvalInput = document.body.querySelector<HTMLInputElement>(
      '[data-testid="etcd-four-eyes-approval-input"]',
    );
    expect(approvalInput).not.toBeNull();

    const nameInput = document.body.querySelector<HTMLInputElement>('[data-testid="policy-name-input"]');
    expect(nameInput).not.toBeNull();
    if (nameInput) {
      nameInput.value = 'k8s-etcd-nightly';
      nameInput.dispatchEvent(new Event('input'));
    }
    const legacyEnvInput = document.body.querySelector<HTMLInputElement>('[data-testid="policy-secret-ref-legacy-env"]');
    expect(legacyEnvInput).not.toBeNull();
    if (legacyEnvInput) {
      legacyEnvInput.value = 'env:ETCD_TLS_BUNDLE';
      legacyEnvInput.dispatchEvent(new Event('input'));
    }
    await selectOption('[data-testid="policy-dest-kind-select"]', 'S3 Standard');
    if (approvalInput) {
      approvalInput.value = APPROVAL_ID;
      approvalInput.dispatchEvent(new Event('input'));
    }
    await nextTick();
    document.body
      .querySelector<HTMLFormElement>('#backup-policy-form')
      ?.dispatchEvent(new Event('submit', { cancelable: true, bubbles: true }));
    await flushPromises();

    expect(capturedPosts).toHaveLength(1);
    expect(capturedPosts[0].body.driver).toBe(BACKUP_DRIVER.ETCD);
    expect(capturedPosts[0].body.dest_kind).toBe(BACKUP_DEST_KIND.S3_STANDARD);
    expect(capturedPosts[0].body.x25519_public_key).toBe(SYNTHETIC_HEX64);
    expect(appStore.requestStepUp).toHaveBeenCalledWith(
      expect.objectContaining({ action: ACTION_BACKUP_ETCD_POLICY_MUTATE }),
    );
    wrapper.unmount();
  });

  it('C1: ScriptTemplateScheduleModal submits cron schedule with v15 4-Eyes + Step-Up', async () => {
    seedSession({ role: 'admin', governanceMode: 'team_four_eyes' });
    const appStore = useAppStore();
    vi.spyOn(appStore, 'requestStepUp').mockResolvedValue(TEST_STEPUP_TOKEN);

    const capturedPuts: Array<{ url: string; body: Record<string, unknown> }> = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes('/api/v1/approvals')) {
        return jsonRes({ data: [], meta: {} });
      }
      if (url.includes(`/api/v1/automation/scripts/templates/${TPL_ID}`) && method === 'PUT') {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        capturedPuts.push({ url, body });
        return jsonRes({
          data: makeScriptTemplate({
            cron_expr: String(body.cron_expr ?? ''),
            cron_enabled: Boolean(body.cron_enabled),
            cron_target_node_ids: (body.cron_target_node_ids as string[]) ?? [],
          }),
          meta: {},
        });
      }
      return jsonRes({ data: [], meta: {} });
    });

    const wrapper = mount(ScriptTemplateScheduleModal, {
      props: {
        open: true,
        template: makeScriptTemplate(),
        hosts: makeHostList(),
      },
      global: {
        plugins: [ui],
        stubs: { Teleport: true },
      },
    });
    await flushPromises();

    await wrapper.find('[data-testid="script-sched-cron-input"]').setValue('0 3 * * *');
    await wrapper.find('[data-testid="script-sched-enabled-checkbox"]').setValue(true);
    await wrapper.find(`[data-testid="script-sched-node-${NODE_1_ID}"]`).setValue(true);
    await flushPromises();

    // v15 approval bar is visible and requires ticket in team_four_eyes
    const approvalInput = wrapper.find('[data-testid="script-sched-approval-input"]');
    expect(approvalInput.exists()).toBe(true);
    await approvalInput.setValue(APPROVAL_ID);

    await wrapper.find('form').trigger('submit');
    await flushPromises();

    expect(capturedPuts).toHaveLength(1);
    expect(capturedPuts[0].body.cron_enabled).toBe(true);
    expect(capturedPuts[0].body.cron_expr).toBe('0 3 * * *');
    expect(capturedPuts[0].body.cron_target_node_ids).toEqual([NODE_1_ID]);
    expect(appStore.requestStepUp).toHaveBeenCalledWith(
      expect.objectContaining({ action: ACTION_SCRIPT_SCHEDULE_MUTATE, targetId: TPL_ID }),
    );
    // Sanity check v15 builder directly
    const v15 = buildScriptScheduleMutateApprovalPayload({
      template_id: TPL_ID,
      cron_enabled: true,
      cron_expr: '0 3 * * *',
      target_node_ids: [NODE_2_ID, NODE_1_ID],
      script_sha256: 'a'.repeat(64),
    });
    expect(v15.target_node_ids).toEqual([NODE_1_ID, NODE_2_ID]);
  });

  // =========================================================================
  // Class 2: WORM Downgrade Block, Custom-Policy Admin Block, 0 403 Volume Fetch
  // =========================================================================
  it('C2: BackupPolicyDrawer blocks s3_worm downgrade on edit, skips Docker volume fetch without docker:read, and blocks custom_policy_only admin from etcd', async () => {
    // 1. Restricted backup operator without docker:read -> must NOT fetch Docker volumes
    seedSession({
      id: CUSTOM_ADMIN_ID,
      role: 'operator',
      permissions: {
        workspace_id: WS_ID,
        user_id: CUSTOM_ADMIN_ID,
        base_role: 'operator',
        is_superadmin: false,
        custom_policy_only: true,
        allowed_cluster_ids: null,
        allowed_namespaces: null,
        assigned_roles: [],
        effective_capabilities: [CAPABILITY.BACKUPS_READ, CAPABILITY.BACKUPS_WRITE],
        grants: [
          {
            effect: GRANT_EFFECT.ALLOW,
            capability: CAPABILITY.BACKUPS_WRITE,
            resource_kind: RESOURCE_KIND.WILDCARD,
            resource_id: null,
          },
        ],
      },
    });

    const fetchedUrls: string[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      fetchedUrls.push(typeof input === 'string' ? input : input.toString());
      return jsonRes({ error: { code: 'FORBIDDEN', message: 'Forbidden' } }, 403);
    });

    const selectOption = async (triggerSel: string, optionLabel: string) => {
      const trigger = document.body.querySelector<HTMLElement>(triggerSel);
      expect(trigger).not.toBeNull();
      trigger?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
      await nextTick();
      const option = Array.from(document.body.querySelectorAll<HTMLElement>('[role="option"]')).find(
        (el) => el.textContent?.trim() === optionLabel,
      );
      expect(option).toBeDefined();
      option?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
      await flushPromises();
    };

    const wrapper = mount(BackupPolicyDrawer, {
      props: {
        open: true,
        policy: makeWormPolicy(),
        hosts: makeHostList(),
      },
      attachTo: document.body,
      global: {
        plugins: [ui],
      },
    });
    await flushPromises();

    // WORM immutability: s3_standard option is disabled on an existing s3_worm policy
    const destTrigger = document.body.querySelector<HTMLElement>('[data-testid="policy-dest-kind-select"]');
    expect(destTrigger).not.toBeNull();
    destTrigger?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    await nextTick();
    const stdOpt = Array.from(document.body.querySelectorAll<HTMLElement>('[role="option"]')).find(
      (el) => el.textContent?.trim() === 'S3 Standard',
    );
    expect(stdOpt).toBeDefined();
    expect(stdOpt?.getAttribute('aria-disabled') === 'true' || stdOpt?.hasAttribute('data-disabled')).toBe(true);
    destTrigger?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    await nextTick();
    expect(document.body.textContent).toContain('immutable');

    // Switch to volume_dir without docker:read -> MUST NOT fetch /api/v1/workloads/docker/volumes
    await selectOption('[data-testid="policy-driver-select"]', 'Volume Directory');
    expect(fetchedUrls.some((u) => u.includes('/workloads/docker/volumes'))).toBe(false);

    // 2. Custom-policy-only admin is STILL blocked from etcd driver (unrestricted admin required)
    seedSession({
      id: CUSTOM_ADMIN_ID,
      role: 'admin',
      permissions: {
        workspace_id: WS_ID,
        user_id: CUSTOM_ADMIN_ID,
        base_role: 'admin',
        is_superadmin: false,
        custom_policy_only: true,
        allowed_cluster_ids: null,
        allowed_namespaces: null,
        assigned_roles: [],
        effective_capabilities: [CAPABILITY.BACKUPS_READ, CAPABILITY.BACKUPS_WRITE],
        grants: [],
      },
    });
    await selectOption('[data-testid="policy-driver-select"]', 'etcd (Kubernetes Control Plane)');
    expect(document.body.textContent).toContain('unrestricted');
    const saveBtn = document.body.querySelector<HTMLButtonElement>('[data-testid="policy-save-btn"]');
    expect(saveBtn?.disabled).toBe(true);
    wrapper.unmount();
  });

  // =========================================================================
  // Class 1, 2 & 3: FleetScheduleMatrixTab scheduled_script + Interactive Actions + Busy Lock
  // =========================================================================
  it('C1, C2 & C3: FleetScheduleMatrixTab renders scheduled_script filter, hides host_cron buttons, executes Pause with double-click lock', async () => {
    seedSession({ role: 'admin' });
    const deferred: { resolve: ((res: Response) => void) | null } = { resolve: null };
    let actionCallCount = 0;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes('/api/v1/automation/schedules/matrix')) {
        return jsonRes({ data: makeMatrixResponse(), meta: {} });
      }
      if (
        url.includes(
          `/api/v1/automation/schedules/${SCHEDULE_SOURCE_KIND.UPTIME_PROBE}/${PROBE_ID}/${SCHEDULE_MATRIX_ACTION.PAUSE}`,
        ) &&
        method === 'POST'
      ) {
        actionCallCount += 1;
        return new Promise<Response>((resolve) => {
          deferred.resolve = resolve;
        });
      }
      return jsonRes({ data: {}, meta: {} });
    });

    const router = createAppRouter(createMemoryHistory());
    await router.push('/automation?tab=schedules');
    await router.isReady();

    const wrapper = mount(FleetScheduleMatrixTab, {
      props: { workspaceId: WS_ID },
      global: { plugins: [router, ui] },
    });
    await flushPromises();

    // scheduled_script filter pill exists and displays count
    expect(wrapper.find(`[data-testid="schedule-kind-${SCHEDULE_SOURCE_KIND.SCHEDULED_SCRIPT}"]`).exists()).toBe(true);
    expect(wrapper.text()).toContain('Scheduled Scripts');

    // host_cron MUST NOT render Pause/Resume/Trigger buttons
    expect(wrapper.find(`[data-testid="schedule-pause-${HOST_CRON_ID}"]`).exists()).toBe(false);
    expect(wrapper.find(`[data-testid="schedule-trigger-${HOST_CRON_ID}"]`).exists()).toBe(false);

    // Double-click Pause on uptime_probe fires only 1 POST
    const pauseBtn = wrapper.find(`[data-testid="schedule-pause-${PROBE_ID}"]`);
    expect(pauseBtn.exists()).toBe(true);
    await pauseBtn.trigger('click');
    await nextTick();
    await pauseBtn.trigger('click');
    await nextTick();

    expect(actionCallCount).toBe(1);
    expect((pauseBtn.element as HTMLButtonElement).disabled).toBe(true);

    deferred.resolve?.(
      jsonRes({
        data: {
          source_kind: SCHEDULE_SOURCE_KIND.UPTIME_PROBE,
          id: PROBE_ID,
          action: SCHEDULE_MATRIX_ACTION.PAUSE,
          enabled: false,
          next_run_at: null,
          detail: 'Paused',
        },
        meta: {},
      }),
    );
    await flushPromises();

    expect(wrapper.find('[data-testid="schedule-action-notice"]').text()).toContain('Paused');
    // Mobile card renders action controls alongside desktop table
    expect(wrapper.find(`[data-testid="schedule-mobile-pause-${PROBE_ID}"]`).exists()).toBe(true);
  });

  it('C1, C2 & C3: FleetScheduleMatrixTab resolves scheduled_script via cursor-paginated listScriptTemplates (resume v15 & trigger), uses automation.playbook.trigger, formats object detail cleanly, enforces node IAM, and clears state on workspace switch', async () => {
    seedSession({ role: 'admin', governanceMode: 'team_four_eyes' });
    const appStore = useAppStore();
    vi.spyOn(appStore, 'requestStepUp').mockResolvedValue(TEST_STEPUP_TOKEN);

    const PB_ID = 'aaaa2222-3333-4444-8555-666677779501';
    const OTHER_TPL_ID = 'eeee1111-2222-4333-8444-555555559599';
    const WS_2_ID = '11111111-2222-4333-8444-555555559599';
    const requestedUrls: string[] = [];
    const createdApprovals: Array<Record<string, unknown>> = [];

    const pausedScriptMatrix: FleetScheduleMatrixResponse = {
      items: [
        {
          id: TPL_ID,
          source_kind: SCHEDULE_SOURCE_KIND.SCHEDULED_SCRIPT,
          name: 'Nightly Disk Trim',
          schedule_expr: '0 3 * * *',
          enabled: false,
          node_id: null,
          hostname: '2 nodes',
          next_run_at: null,
          last_run_at: '2026-12-13T03:00:00Z',
          last_status: 'succeeded',
          detail: 'bash · 2 targets',
        },
        {
          id: PB_ID,
          source_kind: SCHEDULE_SOURCE_KIND.CRON_PLAYBOOK,
          name: 'Nightly Container Restart',
          schedule_expr: '0 5 * * *',
          enabled: true,
          node_id: NODE_1_ID,
          hostname: 'k8s-cp-1',
          next_run_at: '2026-12-14T05:00:00Z',
          last_run_at: null,
          last_status: null,
          detail: 'restart_container',
        },
      ],
      counts: {
        total: 2,
        backup_policy: 0,
        cron_playbook: 1,
        uptime_probe: 0,
        host_cron: 0,
        scheduled_script: 1,
      },
      visible_kinds: [
        SCHEDULE_SOURCE_KIND.CRON_PLAYBOOK,
        SCHEDULE_SOURCE_KIND.SCHEDULED_SCRIPT,
      ],
      truncated: false,
    };

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      requestedUrls.push(`${method} ${url}`);
      if (url.includes('/api/v1/automation/schedules/matrix')) {
        return jsonRes({ data: pausedScriptMatrix, meta: {} });
      }
      if (url.includes('/api/v1/automation/scripts/templates') && method === 'GET') {
        if (!url.includes('cursor=page-2')) {
          return jsonRes({
            data: [makeScriptTemplate({ id: OTHER_TPL_ID, name: 'Other Script' })],
            meta: { has_more: true, next_cursor: 'page-2' },
          });
        }
        return jsonRes({
          data: [
            makeScriptTemplate({
              id: TPL_ID,
              cron_expr: '0 3 * * *',
              cron_enabled: false,
              cron_target_node_ids: [NODE_1_ID],
            }),
          ],
          meta: { has_more: false, next_cursor: null },
        });
      }
      if (url.includes('/api/v1/approvals') && method === 'POST') {
        createdApprovals.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>);
        return jsonRes({ data: { id: APPROVAL_ID, status: 'pending' }, meta: {} }, 201);
      }
      if (url.includes('/api/v1/approvals')) {
        return jsonRes({ data: [], meta: {} });
      }
      if (
        url.includes(`/api/v1/automation/schedules/${SCHEDULE_SOURCE_KIND.SCHEDULED_SCRIPT}/${TPL_ID}/resume`) &&
        method === 'POST'
      ) {
        return jsonRes({
          data: {
            source_kind: SCHEDULE_SOURCE_KIND.SCHEDULED_SCRIPT,
            id: TPL_ID,
            action: SCHEDULE_MATRIX_ACTION.RESUME,
            enabled: true,
            next_run_at: '2026-12-14T03:00:00Z',
            detail: null,
          },
          meta: {},
        });
      }
      if (
        url.includes(`/api/v1/automation/schedules/${SCHEDULE_SOURCE_KIND.SCHEDULED_SCRIPT}/${TPL_ID}/trigger`) &&
        method === 'POST'
      ) {
        return jsonRes({
          data: {
            source_kind: SCHEDULE_SOURCE_KIND.SCHEDULED_SCRIPT,
            id: TPL_ID,
            action: SCHEDULE_MATRIX_ACTION.TRIGGER,
            enabled: false,
            next_run_at: null,
            detail: { run_id: 'run-9911', status: 'running' },
          },
          meta: {},
        });
      }
      if (
        url.includes(`/api/v1/automation/schedules/${SCHEDULE_SOURCE_KIND.CRON_PLAYBOOK}/${PB_ID}/trigger`) &&
        method === 'POST'
      ) {
        return jsonRes({
          data: {
            source_kind: SCHEDULE_SOURCE_KIND.CRON_PLAYBOOK,
            id: PB_ID,
            action: SCHEDULE_MATRIX_ACTION.TRIGGER,
            enabled: true,
            next_run_at: '2026-12-14T05:00:00Z',
            detail: { execution_id: 'exec-771', status: 'succeeded' },
          },
          meta: {},
        });
      }
      return jsonRes({ data: {}, meta: {} });
    });

    const router = createAppRouter(createMemoryHistory());
    await router.push('/automation?tab=schedules');
    await router.isReady();

    const wrapper = mount(FleetScheduleMatrixTab, {
      props: { workspaceId: WS_ID, hosts: makeHostList() },
      global: { plugins: [router, ui] },
    });
    await flushPromises();

    // 1. Resume scheduled_script -> cursor-paginates listScriptTemplates, NEVER calls GET /templates/{id}
    await wrapper.find(`[data-testid="schedule-resume-${TPL_ID}"]`).trigger('click');
    await vi.waitFor(() => {
      expect(wrapper.find('[data-testid="schedule-gov-confirm-card"]').exists()).toBe(true);
    });
    expect(requestedUrls.some((u) => u.includes(`/api/v1/automation/scripts/templates/${TPL_ID}`))).toBe(false);
    expect(requestedUrls.some((u) => u.includes('cursor=page-2'))).toBe(true);

    await wrapper.find('[data-testid="schedule-gov-approval-input"]').setValue(APPROVAL_ID);
    await wrapper.find('[data-testid="schedule-gov-confirm-btn"]').trigger('click');
    await flushPromises();
    expect(appStore.requestStepUp).toHaveBeenCalledWith(
      expect.objectContaining({ action: ACTION_SCRIPT_SCHEDULE_MUTATE, targetId: TPL_ID }),
    );
    expect(wrapper.find('[data-testid="schedule-action-notice"]').text()).toContain('Resumed "Nightly Disk Trim"');

    // 2. Trigger scheduled_script -> ACTION_SCRIPT_RUN + human-readable detail object (no [object Object], no "Triggerd")
    await wrapper.find(`[data-testid="schedule-trigger-${TPL_ID}"]`).trigger('click');
    await vi.waitFor(() => {
      expect(wrapper.find('[data-testid="schedule-gov-confirm-card"]').exists()).toBe(true);
    });
    await wrapper.find('[data-testid="schedule-gov-approval-input"]').setValue(APPROVAL_ID);
    await wrapper.find('[data-testid="schedule-gov-confirm-btn"]').trigger('click');
    await flushPromises();
    expect(appStore.requestStepUp).toHaveBeenCalledWith(
      expect.objectContaining({ action: ACTION_SCRIPT_RUN, targetId: WS_ID }),
    );
    const triggerNotice = wrapper.find('[data-testid="schedule-action-notice"]').text();
    expect(triggerNotice).toContain('Triggered "Nightly Disk Trim"');
    expect(triggerNotice).toContain('run_id=run-9911');
    expect(triggerNotice).not.toContain('[object Object]');
    expect(triggerNotice).not.toContain('Triggerd');

    // 3. Trigger cron_playbook -> canonical ACTION_PLAYBOOK_TRIGGER ('automation.playbook.trigger')
    expect(ACTION_PLAYBOOK_TRIGGER).toBe('automation.playbook.trigger');
    await wrapper.find(`[data-testid="schedule-trigger-${PB_ID}"]`).trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="schedule-gov-confirm-card"]').text()).toContain('Trigger Playbook');
    const pbQueueBtn = wrapper.find('[data-testid="four-eyes-request-btn"]');
    expect(pbQueueBtn.exists()).toBe(true);
    await pbQueueBtn.trigger('click');
    await flushPromises();
    expect(createdApprovals).toHaveLength(1);
    expect(createdApprovals[0].action_kind).toBe('automation.playbook.trigger');
    expect(createdApprovals[0].target_id).toBe(PB_ID);

    // Workspace switch MUST clear pendingGov & approval input
    await wrapper.setProps({ workspaceId: WS_2_ID });
    await flushPromises();
    expect(wrapper.find('[data-testid="schedule-gov-confirm-card"]').exists()).toBe(false);

    // 4. Node-scoped custom_policy_only operator granted automation:write ONLY on NODE_2 cannot trigger NODE_1 playbook
    seedSession({
      id: CUSTOM_ADMIN_ID,
      role: 'operator',
      permissions: {
        workspace_id: WS_2_ID,
        user_id: CUSTOM_ADMIN_ID,
        base_role: 'operator',
        is_superadmin: false,
        custom_policy_only: true,
        allowed_cluster_ids: null,
        allowed_namespaces: null,
        assigned_roles: [],
        effective_capabilities: [CAPABILITY.AUTOMATION_READ, CAPABILITY.AUTOMATION_WRITE],
        grants: [
          {
            effect: GRANT_EFFECT.ALLOW,
            capability: CAPABILITY.AUTOMATION_WRITE,
            resource_kind: RESOURCE_KIND.NODE,
            resource_id: NODE_2_ID,
          },
        ],
      },
    });
    await nextTick();
    expect(wrapper.find(`[data-testid="schedule-trigger-${PB_ID}"]`).exists()).toBe(false);
    expect(wrapper.find(`[data-testid="schedule-pause-${PB_ID}"]`).exists()).toBe(false);
  });
});
