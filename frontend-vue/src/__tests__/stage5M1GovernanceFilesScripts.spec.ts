import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { nextTick } from 'vue';
import ui from '@nuxt/ui/vue-plugin';
import { createAppRouter } from '@/router';
import { apiClient } from '@/api/client';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore, type AuthUserProfile } from '@/stores/authStore';
import type { HostSummaryDto } from '@/api/hosts';
import type { WorkspaceSettingsDto } from '@/api/settings';
import type { ScriptTemplateDto } from '@/api/scripts';
import {
  MAX_SCRIPT_BODY_BYTES,
  SCRIPT_RUN_POLL_INTERVAL_MS,
  buildScriptRunApprovalPayload,
} from '@/api/scripts';
import {
  MAX_HOST_FILE_EDIT_BYTES,
  MAX_HOST_FILE_TRANSFER_BYTES,
  buildHostFileMkdirApprovalPayload,
  buildHostFileWriteApprovalPayload,
  joinHostPath,
} from '@/api/hostFiles';
import AppShell from '@/components/layout/AppShell.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import StepUpTotpModal from '@/components/common/StepUpTotpModal.vue';
import GeneralSecurityTab from '@/components/settings/GeneralSecurityTab.vue';
import HostDetailDrawer from '@/components/hosts/HostDetailDrawer.vue';
import HostFileEditorModal from '@/components/hosts/HostFileEditorModal.vue';
import HostFileManagerPanel from '@/components/hosts/HostFileManagerPanel.vue';
import K8sRemediateModal from '@/components/hosts/K8sRemediateModal.vue';
import PromotePgStandbyModal from '@/components/hosts/PromotePgStandbyModal.vue';
import GitOpsWebhooksTab from '@/components/automation/GitOpsWebhooksTab.vue';
import ScriptRunnerPanel from '@/components/automation/ScriptRunnerPanel.vue';
import BindTelegramUidModal from '@/components/settings/BindTelegramUidModal.vue';
import HostsView from '@/views/HostsView.vue';
import AutomationView from '@/views/AutomationView.vue';
import { K8S_REMEDIATION_KIND, RESCUE_MODAL_TARGET } from '@/api/k8sRescue';

const WS_ID = 'aaaaaaaa-1111-4222-8333-444444444444';
const NODE_1 = '11111111-1111-4222-8333-444444444401';
const NODE_2 = '11111111-1111-4222-8333-444444444402';
const PG_CLUSTER_ID = '33333333-1111-4222-8333-444444444401';
const APPROVAL_UUID = '99999999-aaaa-4bbb-8ccc-ddddddddddd1';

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

function makeSettings(overrides: Partial<WorkspaceSettingsDto> = {}): WorkspaceSettingsDto {
  return {
    workspace_id: WS_ID,
    name: 'Primary Ops',
    x25519_public_key: null,
    webhook_url: null,
    webhook_secret_masked: null,
    telegram_bot_token_masked: null,
    telegram_chat_id: null,
    require_mfa: false,
    require_four_eyes: false,
    governance_mode: 'team_four_eyes',
    active_admin_count: 1,
    slo_target_pct: 99.9,
    slo_window_days: 30,
    step_up_ttl_secs: 30,
    ws_ticket_ttl_secs: 30,
    mfa_challenge_ttl_secs: 300,
    mfa_enroll_ttl_secs: 600,
    enroll_token_ttl_secs: 900,
    approval_ttl_secs: 900,
    invite_ttl_secs: 604800,
    api_key_default_ttl_days: 90,
    playbook_default_cooldown_secs: 300,
    terminal_idle_timeout_secs: 600,
    terminal_max_duration_secs: 1800,
    audit_retention_days: 365,
    retention: { raw_metrics_days: 7, metrics_1m_days: 90, audit_events_days: 365 },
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
    agent_version: '0.9.0',
    os_arch: 'linux/amd64',
    agent_shell_enabled: true,
    host_shell_enabled: false,
    host_shell_approved: false,
    script_runner_enabled: true,
    file_manager_enabled: true,
    last_heartbeat_at: '2026-12-09T18:00:00Z',
    checked_at: '2026-12-09T18:00:00Z',
    metadata: {},
    tunnel_connected: true,
    tunnel_rtt_ms: 5,
    dropped_logs_total: 0,
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-09T18:00:00Z',
    ...overrides,
  };
}

describe('Stage 5 M1 Wave 2 — Flexible Governance, Host File Manager & Script Runner', () => {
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

  it('Slice 1A: FourEyesApprovalBar renders Solo DevOps Mode (Audited) for Admin in solo_devops, but enforces 4-Eyes for Operator and team_four_eyes', async () => {
    const auth = useAuthStore();
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      jsonRes({ data: [], meta: { request_id: 'r-1' } }),
    );

    // 1. Admin in solo_devops -> bypass badge, zero approvals lookup, zero dummy UUID emitted
    auth.setSession('jwt-solo', makeProfile({ role: 'admin', governance_mode: 'solo_devops' }));
    const soloWrap = mount(FourEyesApprovalBar, {
      props: {
        modelValue: '',
        actionKind: 'host.file_mutate',
        targetId: NODE_1,
        payload: { op: 'write', node_id: NODE_1, path: '/etc/hosts' },
        mandatory: true,
      },
      global: { plugins: [ui] },
    });
    await flushPromises();
    expect(soloWrap.find('[data-testid="four-eyes-solo-banner"]').exists()).toBe(true);
    expect(soloWrap.text()).toContain('Solo DevOps Mode (Audited)');
    expect(soloWrap.find('[data-testid="four-eyes-request-btn"]').exists()).toBe(false);
    expect(soloWrap.emitted('update:modelValue')).toBeUndefined();
    expect(fetchSpy).not.toHaveBeenCalled();
    soloWrap.unmount();

    // 2. Adversarial: Operator in solo_devops MUST still see 4-Eyes request bar (no bypass!)
    auth.setSession('jwt-op', makeProfile({ role: 'operator', governance_mode: 'solo_devops' }));
    const opWrap = mount(FourEyesApprovalBar, {
      props: {
        modelValue: '',
        actionKind: 'host.k8s_rescue',
        targetId: NODE_1,
        payload: { node_id: NODE_1 },
        mandatory: true,
      },
      global: { plugins: [ui] },
    });
    await flushPromises();
    expect(opWrap.find('[data-testid="four-eyes-solo-banner"]').exists()).toBe(false);
    expect(opWrap.find('[data-testid="four-eyes-request-btn"]').exists()).toBe(true);
    opWrap.unmount();

    // 3. Admin in team_four_eyes -> standard 4-Eyes request bar
    auth.setSession('jwt-team', makeProfile({ role: 'admin', governance_mode: 'team_four_eyes', active_admin_count: 2 }));
    const teamWrap = mount(FourEyesApprovalBar, {
      props: {
        modelValue: '',
        actionKind: 'host.file_mutate',
        targetId: NODE_1,
        payload: { op: 'write', node_id: NODE_1, path: '/etc/hosts' },
        mandatory: true,
      },
      global: { plugins: [ui] },
    });
    await flushPromises();
    expect(teamWrap.find('[data-testid="four-eyes-solo-banner"]').exists()).toBe(false);
    expect(teamWrap.find('[data-testid="four-eyes-request-btn"]').exists()).toBe(true);
    teamWrap.unmount();
  });

  it('Slice 1B: StepUpTotpModal + api/client.ts omits X-Step-Up-Token in Solo direct confirm (!totp_enabled && !require_mfa) and enforces 6-digit TOTP when totp_enabled === true', async () => {
    const auth = useAuthStore();
    const app = useAppStore();
    auth.setSession('jwt-solo', makeProfile({ totp_enabled: false, require_mfa: false, governance_mode: 'solo_devops' }));

    const capturedHeaders: Headers[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (_input, init) => {
      capturedHeaders.push(new Headers(init?.headers));
      return jsonRes({ data: { ok: true }, meta: { request_id: 'r-ok' } });
    });

    const router = createAppRouter(createMemoryHistory());
    await router.push('/hosts');
    await router.isReady();
    const shell = mount(AppShell, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });

    // Trigger Step-Up prompt in Solo DevOps without TOTP/MFA
    const tokenPromise = app.requestStepUp({
      actionSummary: 'Edit /etc/nginx/nginx.conf',
      action: 'host.file_mutate',
      targetId: NODE_1,
    });
    await nextTick();
    expect(document.body.querySelector('#step-up-totp-code')).toBeNull();
    const soloBtn = document.body.querySelector<HTMLButtonElement>('[data-testid="stepup-solo-confirm-btn"]');
    expect(soloBtn).not.toBeNull();
    expect(soloBtn?.textContent).toContain('Confirm & Execute (Solo DevOps)');
    soloBtn?.click();
    const token = await tokenPromise;
    expect(token).toBeTruthy();

    // Sending that token through apiClient.request MUST OMIT X-Step-Up-Token header!
    await apiClient.request('/api/v1/hosts/test/action', {
      method: 'POST',
      stepUpToken: token ?? undefined,
    });
    const lastHeaders = capturedHeaders.at(-1);
    expect(lastHeaders?.has('X-Step-Up-Token')).toBe(false);
    shell.unmount();

    // Now enable TOTP -> StepUpTotpModal MUST enforce 6-digit TOTP even in solo_devops
    auth.setSession('jwt-totp', makeProfile({ totp_enabled: true, require_mfa: false, governance_mode: 'solo_devops' }));
    const totpWrap = mount(StepUpTotpModal, {
      props: { open: true, actionSummary: 'Edit config', action: 'host.file_mutate', targetId: NODE_1 },
      attachTo: document.body,
    });
    await nextTick();
    expect(document.body.querySelector('#step-up-totp-code')).not.toBeNull();
    expect(document.body.querySelector('[data-testid="stepup-solo-confirm-btn"]')).toBeNull();
    totpWrap.unmount();
  });

  it('Slice 1C: GeneralSecurityTab Governance Mode selector allows direct switch when active_admin_count === 1, refreshes authStore, and requires peer 4-Eyes when active_admin_count >= 2', async () => {
    const auth = useAuthStore();
    auth.setSession(
      'jwt-solo',
      makeProfile({
        governance_mode: 'team_four_eyes',
        active_admin_count: 1,
        totp_enabled: false,
        require_mfa: false,
      }),
    );

    const putPayloads: Record<string, unknown>[] = [];
    const putHeaders: Headers[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.includes('/api/v1/settings') && init?.method === 'PUT') {
        const body = JSON.parse(String(init.body ?? '{}')) as Record<string, unknown>;
        putPayloads.push(body);
        putHeaders.push(new Headers(init.headers));
        return jsonRes({
          data: makeSettings({
            governance_mode: 'solo_devops',
            active_admin_count: 1,
            ...body,
          }),
          meta: { request_id: 'r-put' },
        });
      }
      if (url.includes('/api/v1/auth/me')) {
        return jsonRes({
          data: makeProfile({ governance_mode: 'solo_devops', active_admin_count: 1 }),
          meta: { request_id: 'r-me' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const router = createAppRouter(createMemoryHistory());
    await router.push('/settings?tab=general');
    await router.isReady();

    // 1. Single-admin direct switch team_four_eyes -> solo_devops via AppShell
    const app = useAppStore();
    const singleWrap = mount(GeneralSecurityTab, {
      props: {
        isAdmin: true,
        settings: makeSettings({ governance_mode: 'team_four_eyes', active_admin_count: 1 }),
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await nextTick();

    const soloRadio = singleWrap.find<HTMLInputElement>('[data-testid="governance-mode-solo_devops"]');
    expect(soloRadio.exists()).toBe(true);
    await soloRadio.setValue(true);
    await nextTick();

    // Single admin: submit button remains enabled without needing 4-Eyes ticket
    const submitBtn = singleWrap.find<HTMLButtonElement>('button[type="submit"]');
    expect(submitBtn.element.disabled).toBe(false);

    // Trigger submit -> opens Step-Up prompt (eligible for solo transition); resolve via confirmSoloDirect
    const submitPromise = singleWrap.find('form.setting-form').trigger('submit');
    await nextTick();
    expect(app.stepUpPrompt?.allowSoloTransition).toBe(true);
    app.confirmSoloDirect();
    await submitPromise;
    await flushPromises();

    expect(putPayloads).toHaveLength(1);
    expect(putPayloads[0]).toMatchObject({ governance_mode: 'solo_devops' });
    expect(putHeaders[0].has('X-Step-Up-Token')).toBe(false);
    expect(putHeaders[0].has('X-Approval-Request-Id')).toBe(false);
    expect(auth.governanceMode).toBe('solo_devops');
    singleWrap.unmount();

    // 2. Multi-admin (active_admin_count: 2) downgrade team_four_eyes -> solo_devops MUST show mandatory 4-Eyes bar & block submit until approved UUID exists
    auth.setSession(
      'jwt-team',
      makeProfile({
        governance_mode: 'team_four_eyes',
        active_admin_count: 2,
        totp_enabled: true,
      }),
    );
    const multiWrap = mount(GeneralSecurityTab, {
      props: {
        isAdmin: true,
        settings: makeSettings({ governance_mode: 'team_four_eyes', active_admin_count: 2 }),
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await nextTick();
    await multiWrap.find('[data-testid="governance-mode-solo_devops"]').setValue(true);
    await nextTick();
    expect(multiWrap.find('[data-testid="four-eyes-approval-bar"]').exists()).toBe(true);
    expect(multiWrap.find<HTMLButtonElement>('button[type="submit"]').element.disabled).toBe(true);
    await multiWrap.find('[data-testid="approval-request-id-input"]').setValue(APPROVAL_UUID);
    await nextTick();
    expect(multiWrap.find<HTMLButtonElement>('button[type="submit"]').element.disabled).toBe(false);
    multiWrap.unmount();
  });

  it('Slice 1D: HostDetailDrawer enables 1-click Open Host PTY in Solo mode when agent_shell_enabled=true, shows capability badges, and guarded modals execute without X-Approval-Request-Id', async () => {
    const auth = useAuthStore();
    const app = useAppStore();
    auth.setSession('jwt-solo', makeProfile({ governance_mode: 'solo_devops', totp_enabled: false }));

    const host = makeHost(NODE_1, 'edge-solo-01', {
      agent_shell_enabled: true,
      host_shell_approved: false,
      host_shell_enabled: false,
      file_manager_enabled: true,
      script_runner_enabled: true,
    });

    const router = createAppRouter(createMemoryHistory());
    await router.push('/hosts');
    await router.isReady();

    const drawer = mount(HostDetailDrawer, {
      props: {
        open: true,
        host,
        isAdmin: true,
        isOperatorOrHigher: true,
        requireFourEyes: false,
      },
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await nextTick();

    const ptyBtn = document.body.querySelector<HTMLButtonElement>('[data-testid="drawer-open-pty-btn"]');
    expect(ptyBtn).not.toBeNull();
    expect(ptyBtn?.disabled).toBe(false);
    expect(document.body.querySelector('[data-testid="detail-file-manager-badge"]')?.textContent).toContain('Enabled');
    expect(document.body.querySelector('[data-testid="detail-script-runner-badge"]')?.textContent).toContain('Enabled');
    const filesBtn = document.body.querySelector<HTMLButtonElement>('[data-testid="detail-open-files-btn"]');
    expect(filesBtn).not.toBeNull();
    filesBtn?.click();
    expect(drawer.emitted('open-files')?.[0]).toEqual([host]);
    drawer.unmount();

    // K8sRemediateModal & PromotePgStandbyModal must allow submit in Solo mode without sending X-Approval-Request-Id
    const seenCalls: { url: string; headers: Headers }[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      seenCalls.push({ url: String(input), headers: new Headers(init?.headers) });
      if (String(input).includes('/promote')) {
        return jsonRes({
          data: {
            id: PG_CLUSTER_ID,
            workspace_id: WS_ID,
            name: 'pg-prod',
            primary_node_id: NODE_2,
            primary_hostname: 'pg-2',
            standby_node_ids: [NODE_1],
            pg_data_dir: '/var/lib/postgresql/data',
            pg_port: 5432,
            pg_user: 'postgres',
            status: 'healthy',
            created_at: '2026-12-01T00:00:00Z',
            updated_at: '2026-12-09T18:00:00Z',
          },
          meta: { request_id: 'r-pg' },
        });
      }
      return jsonRes({
        data: { succeeded: true, summary: 'Restarted etcd', output: 'ok', duration_ms: 120, dry_run: false },
        meta: { request_id: 'r-k8s' },
      });
    });

    const remModal = mount(K8sRemediateModal, {
      props: {
        open: true,
        host,
        target: {
          kind: RESCUE_MODAL_TARGET.K8S,
          action: { kind: K8S_REMEDIATION_KIND.RESTART_ETCD },
          label: 'Restart etcd',
          description: 'Restart etcd unit',
          requiresFourEyes: true,
        },
        requireFourEyes: true,
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await nextTick();
    const remSubmit = document.body.querySelector<HTMLButtonElement>('[data-testid="k8s-remediate-submit"]');
    expect(remSubmit?.disabled).toBe(false);
    document.body.querySelector('[data-testid="k8s-remediate-form"]')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await nextTick();
    app.confirmSoloDirect();
    await flushPromises();
    const remCall = seenCalls.find((c) => c.url.includes('/k8s-rescue/remediate'));
    expect(remCall).toBeDefined();
    expect(remCall!.headers.has('X-Approval-Request-Id')).toBe(false);
    expect(remCall!.headers.has('X-Step-Up-Token')).toBe(false);
    remModal.unmount();

    const pgModal = mount(PromotePgStandbyModal, {
      props: {
        open: true,
        cluster: {
          id: PG_CLUSTER_ID,
          workspace_id: WS_ID,
          name: 'pg-prod',
          primary_node_id: NODE_1,
          primary_hostname: 'pg-1',
          standby_node_ids: [NODE_2],
          dsn_secret_ref: 'env:PG_HA_DSN',
          pg_data_dir: '/var/lib/postgresql/data',
          max_lag_bytes: 16_777_216,
          status: 'healthy',
          last_telemetry: null,
          last_error: null,
          locked_until: null,
          checked_at: '2026-12-09T18:00:00Z',
          created_at: '2026-12-01T00:00:00Z',
          updated_at: '2026-12-09T18:00:00Z',
        },
        hosts: [host, makeHost(NODE_2, 'pg-2')],
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await nextTick();
    const pgSubmit = document.body.querySelector<HTMLButtonElement>('[data-testid="pg-ha-promote-submit"]');
    expect(pgSubmit?.disabled).toBe(false);
    document.body.querySelector('[data-testid="pg-ha-promote-form"]')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await nextTick();
    app.confirmSoloDirect();
    await flushPromises();
    const promoteCall = seenCalls.find((c) => c.url.includes('/promote'));
    expect(promoteCall).toBeDefined();
    expect(promoteCall!.headers.has('X-Approval-Request-Id')).toBe(false);
    expect(promoteCall!.headers.has('X-Step-Up-Token')).toBe(false);
    pgModal.unmount();
  });

  it('Slice 2: HostFileManagerPanel deep-links /hosts?tab=files&node=..., lists dir in native table cells, previews unified diff, saves with CAS expected_sha256, recovers from 409 Conflict, detects binary Download CTA, and supports mkdir/upload/delete', async () => {
    const auth = useAuthStore();
    const app = useAppStore();
    auth.setSession('jwt-solo', makeProfile({ governance_mode: 'solo_devops', totp_enabled: false }));

    const SHA_V1 = 'a'.repeat(64);
    const SHA_V2 = 'b'.repeat(64);
    const SHA_V3 = 'c'.repeat(64);
    let currentContent = 'worker_processes 1;\n# comment\n';
    let currentSha = SHA_V1;
    let simulateConflict = true;
    const writeBodies: Record<string, unknown>[] = [];
    const writeHeaders: Headers[] = [];
    const mkdirBodies: Record<string, unknown>[] = [];
    const deleteUrls: string[] = [];
    const uploadCalls: { url: string; size: number }[] = [];
    const downloadUrls: string[] = [];

    const host = makeHost(NODE_1, 'edge-files-01', {
      file_manager_enabled: true,
      script_runner_enabled: true,
    });

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const headers = new Headers(init?.headers);
      if (url.includes('/api/v1/hosts?') || url.endsWith('/api/v1/hosts')) {
        return jsonRes({ data: [host], meta: { request_id: 'r-h' } });
      }
      if (url.includes('/api/v1/clusters')) {
        return jsonRes({ data: [], meta: { request_id: 'r-c' } });
      }
      if (url.includes('/api/v1/metrics/overview')) {
        return jsonRes({ data: { nodes: [] }, meta: { request_id: 'r-ov' } });
      }
      if (url.includes('/api/v1/settings')) {
        return jsonRes({ data: makeSettings({ governance_mode: 'solo_devops' }), meta: { request_id: 'r-s' } });
      }
      if (url.includes(`/api/v1/hosts/${NODE_1}/files/content`) && method === 'GET') {
        if (url.includes('app.bin')) {
          return jsonRes({
            data: {
              path: '/etc/app.bin',
              content_utf8: null,
              is_binary: true,
              size_bytes: 4096,
              sha256: SHA_V2,
              mode: 0o644,
              mode_octal: '0644',
              truncated: false,
            },
            meta: { request_id: 'r-bin' },
          });
        }
        return jsonRes({
          data: {
            path: '/etc/nginx.conf',
            content_utf8: currentContent,
            is_binary: false,
            size_bytes: currentContent.length,
            sha256: currentSha,
            mode: 0o644,
            mode_octal: '0644',
            truncated: false,
          },
          meta: { request_id: 'r-read' },
        });
      }
      if (url.includes(`/api/v1/hosts/${NODE_1}/files/content`) && method === 'PUT') {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        writeBodies.push(body);
        writeHeaders.push(headers);
        if (simulateConflict) {
          simulateConflict = false;
          currentContent = 'worker_processes 2;\n# changed on host\n';
          currentSha = SHA_V2;
          return jsonRes(
            {
              error: {
                code: 'CONFLICT',
                message: 'file changed concurrently on host (expected_sha256 mismatch)',
                request_id: 'r-409',
              },
            },
            409,
          );
        }
        currentContent = String(body.content_utf8 ?? '');
        currentSha = SHA_V3;
        return jsonRes({
          data: {
            path: String(body.path),
            bytes_written: currentContent.length,
            sha256: SHA_V3,
            backup_path: '/etc/nginx.conf.bak',
            mode: 0o644,
            mode_octal: '0644',
          },
          meta: { request_id: 'r-wr' },
        });
      }
      if (url.includes(`/api/v1/hosts/${NODE_1}/files/mkdir`) && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        mkdirBodies.push(body);
        return jsonRes({ data: { path: String(body.path), created: true }, meta: { request_id: 'r-mk' } }, 201);
      }
      if (url.includes(`/api/v1/hosts/${NODE_1}/files/upload`) && method === 'POST') {
        const len = init?.body instanceof Blob ? init.body.size : String(init?.body ?? '').length;
        uploadCalls.push({ url, size: len });
        return jsonRes({
          data: {
            path: '/etc/uploaded.conf',
            bytes_written: len,
            sha256: SHA_V3,
            backup_path: null,
            mode: 0o644,
            mode_octal: '0644',
          },
          meta: { request_id: 'r-up' },
        });
      }
      if (url.includes(`/api/v1/hosts/${NODE_1}/files/download`) && method === 'GET') {
        downloadUrls.push(url);
        return new Response(new Uint8Array([0, 1, 2, 3]), {
          status: 200,
          headers: {
            'Content-Type': 'application/octet-stream',
            'Content-Disposition': 'attachment; filename="app.bin"',
            'X-File-Sha256': SHA_V2,
          },
        });
      }
      if (url.includes(`/api/v1/hosts/${NODE_1}/files`) && method === 'DELETE') {
        deleteUrls.push(url);
        return jsonRes({ data: { path: '/etc/old.conf', deleted: true, recursive: false }, meta: { request_id: 'r-del' } });
      }
      if (url.includes(`/api/v1/hosts/${NODE_1}/files`)) {
        return jsonRes({
          data: {
            path: '/etc',
            truncated: false,
            total_entries: 3,
            entries: [
              {
                name: 'conf.d',
                path: '/etc/conf.d',
                kind: 'dir',
                size_bytes: 4096,
                mode: 0o755,
                mode_octal: '0755',
                uid: 0,
                gid: 0,
                owner: 'root',
                group: 'root',
                modified_at: '2026-12-09T17:00:00Z',
                is_symlink: false,
              },
              {
                name: 'nginx.conf',
                path: '/etc/nginx.conf',
                kind: 'file',
                size_bytes: 128,
                mode: 0o644,
                mode_octal: '0644',
                uid: 0,
                gid: 0,
                owner: 'root',
                group: 'root',
                modified_at: '2026-12-09T17:30:00Z',
                is_symlink: false,
              },
              {
                name: 'app.bin',
                path: '/etc/app.bin',
                kind: 'file',
                size_bytes: 4096,
                mode: 0o644,
                mode_octal: '0644',
                uid: 0,
                gid: 0,
                owner: 'root',
                group: 'root',
                modified_at: '2026-12-09T17:31:00Z',
                is_symlink: false,
              },
            ],
          },
          meta: { request_id: 'r-ls' },
        });
      }
      return jsonRes({ data: {}, meta: { request_id: 'r-other' } });
    });

    const router = createAppRouter(createMemoryHistory());
    await router.push(`/hosts?tab=files&node=${NODE_1}&path=/etc`);
    await router.isReady();

    const view = mount(HostsView, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();
    await nextTick();

    // 1. Directory listing renders in native <table> with <td> cells (no flex on <td>)
    const panel = view.find('[data-testid="host-file-manager-panel"]');
    expect(panel.exists()).toBe(true);
    expect(panel.text()).toContain('nginx.conf');
    expect(panel.text()).toContain('0644');
    const tdCells = panel.findAll('table tbody td');
    expect(tdCells.length).toBeGreaterThanOrEqual(5);

    // 2. Open nginx.conf in editor -> check Diff Preview -> trigger 409 Conflict -> Reload Latest -> Save succeeds
    await panel.find('[data-testid="file-edit-nginx.conf"]').trigger('click');
    await flushPromises();
    await nextTick();

    const textarea = document.body.querySelector<HTMLTextAreaElement>('[data-testid="file-editor-textarea"]');
    expect(textarea).not.toBeNull();
    expect(textarea?.value).toContain('worker_processes 1;');

    if (textarea) {
      textarea.value = 'worker_processes 4;\n# comment\n';
      textarea.dispatchEvent(new Event('input'));
    }
    await nextTick();

    // Switch to Unified Diff Preview tab
    document.body.querySelector<HTMLButtonElement>('[data-testid="file-editor-tab-diff"]')?.click();
    await nextTick();
    const diffBox = document.body.querySelector('[data-testid="file-editor-diff-view"]');
    expect(diffBox?.textContent).toContain('-worker_processes 1;');
    expect(diffBox?.textContent).toContain('+worker_processes 4;');

    // Attempt save -> hits 409 Conflict -> shows inline conflict banner with Reload Latest
    document.body.querySelector<HTMLButtonElement>('[data-testid="file-editor-save-btn"]')?.click();
    await nextTick();
    app.confirmSoloDirect();
    await flushPromises();
    await nextTick();

    expect(writeBodies[0]).toMatchObject({
      path: '/etc/nginx.conf',
      expected_sha256: SHA_V1,
      create_backup: true,
    });
    expect(writeHeaders[0].has('X-Step-Up-Token')).toBe(false);
    expect(document.body.querySelector('[data-testid="file-editor-conflict-banner"]')).not.toBeNull();

    // Click Reload Latest -> loads SHA_V2 -> edit & save succeeds with expected_sha256 = SHA_V2
    document.body.querySelector<HTMLButtonElement>('[data-testid="file-editor-reload-btn"]')?.click();
    await flushPromises();
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="file-editor-tab-edit"]')?.click();
    await nextTick();
    const reloadedTa = document.body.querySelector<HTMLTextAreaElement>('[data-testid="file-editor-textarea"]');
    expect(reloadedTa?.value).toContain('worker_processes 2;');
    if (reloadedTa) {
      reloadedTa.value = 'worker_processes auto;\n';
      reloadedTa.dispatchEvent(new Event('input'));
    }
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="file-editor-save-btn"]')?.click();
    await nextTick();
    app.confirmSoloDirect();
    await flushPromises();
    await nextTick();

    expect(writeBodies[1]).toMatchObject({
      path: '/etc/nginx.conf',
      expected_sha256: SHA_V2,
      create_backup: true,
    });
    document.body.querySelector<HTMLButtonElement>('[data-testid="file-editor-close-btn"]')?.click();
    await nextTick();

    // 3. Binary file detection -> shows Download CTA
    const origCreateObjectURL = URL.createObjectURL;
    const origRevokeObjectURL = URL.revokeObjectURL;
    URL.createObjectURL = vi.fn(() => 'blob:mock-bin');
    URL.revokeObjectURL = vi.fn();
    const anchorClickSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
    try {
      await panel.find('[data-testid="file-edit-app.bin"]').trigger('click');
      await flushPromises();
      await nextTick();
      expect(document.body.querySelector('[data-testid="file-editor-binary-state"]')).not.toBeNull();
      document.body.querySelector<HTMLButtonElement>('[data-testid="file-editor-binary-download-btn"]')?.click();
      await flushPromises();
      expect(downloadUrls.some((u) => u.includes('app.bin'))).toBe(true);
      expect(anchorClickSpy).toHaveBeenCalled();
      document.body.querySelector<HTMLButtonElement>('[data-testid="file-editor-close-btn"]')?.click();
      await nextTick();
    } finally {
      anchorClickSpy.mockRestore();
      URL.createObjectURL = origCreateObjectURL;
      URL.revokeObjectURL = origRevokeObjectURL;
    }

    // 4. Mkdir + Delete actions
    await panel.find('[data-testid="files-mkdir-btn"]').trigger('click');
    await nextTick();
    const mkdirInput = document.body.querySelector<HTMLInputElement>('[data-testid="files-mkdir-name-input"]');
    expect(mkdirInput).not.toBeNull();
    if (mkdirInput) {
      mkdirInput.value = 'sites-enabled';
      mkdirInput.dispatchEvent(new Event('input'));
    }
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="files-mkdir-submit-btn"]')?.click();
    await nextTick();
    app.confirmSoloDirect();
    await flushPromises();
    expect(mkdirBodies[0]).toMatchObject({ path: '/etc/sites-enabled' });

    await panel.find('[data-testid="file-delete-nginx.conf"]').trigger('click');
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="files-delete-submit-btn"]')?.click();
    await nextTick();
    app.confirmSoloDirect();
    await flushPromises();
    expect(deleteUrls.some((u) => u.includes('nginx.conf'))).toBe(true);

    // 5. Upload (<= 16 MiB)
    const uploadInput = panel.find<HTMLInputElement>('[data-testid="files-upload-input"]');
    const mockFile = new File(['hello=world\n'], 'uploaded.conf', { type: 'text/plain' });
    Object.defineProperty(uploadInput.element, 'files', { value: [mockFile], configurable: true });
    await uploadInput.trigger('change');
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="files-upload-submit-btn"]')?.click();
    await nextTick();
    app.confirmSoloDirect();
    await flushPromises();
    expect(uploadCalls.length).toBe(1);
    expect(uploadCalls[0].url).toContain('uploaded.conf');

    view.unmount();
  });

  it('Slice 3: ScriptRunnerPanel supports multi-host selection, template CRUD, 202 Accepted + 1s polling to terminal completion, stdout/stderr tabs with truncated badge, Cancel Run, and unmount cleanup', async () => {
    vi.useFakeTimers();
    try {
      const auth = useAuthStore();
      const app = useAppStore();
      auth.setSession('jwt-solo', makeProfile({ governance_mode: 'solo_devops', totp_enabled: false }));

      const RUN_ID_1 = '55555555-1111-4222-8333-444444444401';
      const RUN_ID_2 = '55555555-1111-4222-8333-444444444402';
      const TPL_ID = '66666666-1111-4222-8333-444444444401';

      const hosts = [
        makeHost(NODE_1, 'app-01', { runtime_kind: 'bare_metal', script_runner_enabled: true }),
        makeHost(NODE_2, 'k8s-02', { runtime_kind: 'kubernetes', script_runner_enabled: false }),
      ];

      let templates: ScriptTemplateDto[] = [
        {
          id: TPL_ID,
          workspace_id: WS_ID,
          name: 'Disk Check',
          description: 'Check root filesystem usage',
          shell: 'bash',
          script_body: 'df -h /',
          timeout_secs: 45,
          working_dir: '/tmp',
          created_at: '2026-12-09T12:00:00Z',
          updated_at: '2026-12-09T12:00:00Z',
        },
      ];

      let pollCount = 0;
      let cancelCalls = 0;
      const runPayloads: Record<string, unknown>[] = [];
      const runHeaders: Headers[] = [];
      const templateCreates: Record<string, unknown>[] = [];
      const templateDeletes: string[] = [];

      const makeRunDetail = (id: string, status: string, finished: boolean) => ({
        id,
        workspace_id: WS_ID,
        name: 'Fleet Health Check',
        shell: 'bash',
        script_sha256: 'd'.repeat(64),
        timeout_secs: 60,
        working_dir: '/tmp',
        status,
        target_count: 1,
        succeeded_count: status === 'succeeded' ? 1 : 0,
        failed_count: status === 'failed' ? 1 : 0,
        owner_replica_id: '77777777-1111-4222-8333-444444444401',
        started_at: '2026-12-09T18:00:00Z',
        finished_at: finished ? '2026-12-09T18:00:02Z' : null,
        script_body: 'uname -a',
        targets: [
          {
            id: '88888888-1111-4222-8333-444444444401',
            run_id: id,
            node_id: NODE_1,
            hostname: 'app-01',
            status: finished ? (status === 'cancelled' ? 'cancelled' : 'succeeded') : 'running',
            exit_code: finished && status === 'succeeded' ? 0 : null,
            stdout_text: finished ? 'Linux app-01 6.8.0' : '',
            stderr_text: finished ? 'warn: minor notice' : '',
            stdout_truncated: finished,
            stderr_truncated: false,
            duration_ms: finished ? 142 : null,
            error_message: null,
            started_at: '2026-12-09T18:00:00Z',
            finished_at: finished ? '2026-12-09T18:00:02Z' : null,
          },
        ],
      });

      vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
        const url = String(input);
        const method = init?.method ?? 'GET';
        const headers = new Headers(init?.headers);
        if (url.includes('/api/v1/hosts')) return jsonRes({ data: hosts, meta: { request_id: 'r-h' } });
        if (url.includes('/api/v1/automation/playbooks')) return jsonRes({ data: [], meta: { request_id: 'r-pb' } });
        if (url.includes('/api/v1/backups/policies')) return jsonRes({ data: [], meta: { request_id: 'r-bp' } });
        if (url.includes('/api/v1/audit')) return jsonRes({ data: [], meta: { request_id: 'r-au' } });

        if (url.includes('/api/v1/automation/scripts/templates') && method === 'GET') {
          return jsonRes({ data: templates, meta: { request_id: 'r-tpl-ls' } });
        }
        if (url.includes('/api/v1/automation/scripts/templates') && method === 'POST') {
          const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
          templateCreates.push(body);
          const created: ScriptTemplateDto = {
            id: '66666666-1111-4222-8333-444444444402',
            workspace_id: WS_ID,
            name: String(body.name),
            description: body.description ? String(body.description) : null,
            shell: body.shell === 'sh' ? 'sh' : 'bash',
            script_body: String(body.script_body),
            timeout_secs: Number(body.timeout_secs ?? 60),
            working_dir: body.working_dir ? String(body.working_dir) : null,
            created_at: '2026-12-09T18:00:00Z',
            updated_at: '2026-12-09T18:00:00Z',
          };
          templates = [created, ...templates];
          return jsonRes({ data: created, meta: { request_id: 'r-tpl-new' } }, 201);
        }
        if (url.includes('/api/v1/automation/scripts/templates/') && method === 'DELETE') {
          templateDeletes.push(url);
          templates = templates.filter((t) => !url.includes(t.id));
          return jsonRes({ data: { id: TPL_ID, deleted: true }, meta: { request_id: 'r-tpl-del' } });
        }
        if (url.endsWith('/api/v1/automation/scripts/run') && method === 'POST') {
          const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
          runPayloads.push(body);
          runHeaders.push(headers);
          const runId = runPayloads.length === 1 ? RUN_ID_1 : RUN_ID_2;
          return jsonRes({ data: makeRunDetail(runId, 'running', false), meta: { request_id: 'r-run' } }, 202);
        }
        if (url.includes(`/api/v1/automation/scripts/runs/${RUN_ID_2}/cancel`) && method === 'POST') {
          cancelCalls += 1;
          return jsonRes({ data: makeRunDetail(RUN_ID_2, 'cancelled', true), meta: { request_id: 'r-can' } });
        }
        if (url.includes(`/api/v1/automation/scripts/runs/${RUN_ID_1}`) && method === 'GET') {
          pollCount += 1;
          const done = pollCount >= 2;
          return jsonRes({
            data: makeRunDetail(RUN_ID_1, done ? 'succeeded' : 'running', done),
            meta: { request_id: `r-poll-${pollCount}` },
          });
        }
        if (url.includes(`/api/v1/automation/scripts/runs/${RUN_ID_2}`) && method === 'GET') {
          return jsonRes({
            data: makeRunDetail(RUN_ID_2, cancelCalls > 0 ? 'cancelled' : 'running', cancelCalls > 0),
            meta: { request_id: 'r-poll2' },
          });
        }
        if (url.includes('/api/v1/automation/scripts/runs') && method === 'GET') {
          return jsonRes({
            data: [makeRunDetail(RUN_ID_1, 'succeeded', true)],
            meta: { request_id: 'r-runs-ls' },
          });
        }
        return jsonRes({ data: [], meta: { request_id: 'r-x' } });
      });

      const router = createAppRouter(createMemoryHistory());
      await router.push('/automation?tab=scripts');
      await router.isReady();

      const view = mount(AutomationView, {
        global: { plugins: [router, ui] },
        attachTo: document.body,
      });
      await flushPromises();
      await nextTick();

      const panel = view.find('[data-testid="script-runner-panel"]');
      expect(panel.exists()).toBe(true);
      expect(panel.text()).toContain('app-01');
      expect(panel.text()).toContain('k8s-02');

      // 1. Select All Ready selects only script_runner_enabled + online hosts (app-01)
      await panel.find('[data-testid="scripts-select-ready-btn"]').trigger('click');
      await nextTick();
      expect(panel.find('[data-testid="scripts-run-btn"]').text()).toContain('Run on 1 Host');

      // 2. Load saved template -> populates editor, then Save Template + Delete Template
      await panel.find(`[data-testid="scripts-load-template-${TPL_ID}"]`).trigger('click');
      await nextTick();
      expect(panel.find<HTMLTextAreaElement>('[data-testid="scripts-body-textarea"]').element.value).toBe('df -h /');

      await panel.find('[data-testid="scripts-name-input"]').setValue('Kernel Check');
      await panel.find('[data-testid="scripts-body-textarea"]').setValue('uname -a');
      await panel.find('[data-testid="scripts-save-template-btn"]').trigger('click');
      await flushPromises();
      expect(templateCreates).toHaveLength(1);
      expect(templateCreates[0]).toMatchObject({ name: 'Kernel Check', script_body: 'uname -a' });

      await panel.find(`[data-testid="scripts-delete-template-${TPL_ID}"]`).trigger('click');
      await flushPromises();
      expect(templateDeletes.some((u) => u.includes(TPL_ID))).toBe(true);

      // 3. Execute on selected host -> 202 Accepted -> polls every 1s until terminal succeeded
      await panel.find('[data-testid="scripts-run-btn"]').trigger('click');
      await nextTick();
      app.confirmSoloDirect();
      await flushPromises();
      await nextTick();

      expect(runPayloads[0]).toMatchObject({
        name: 'Kernel Check',
        script_body: 'uname -a',
        node_ids: [NODE_1],
      });
      expect(runHeaders[0].has('X-Step-Up-Token')).toBe(false);
      expect(runHeaders[0].has('X-Approval-Request-Id')).toBe(false);

      // Advance 1s -> poll #1 (still running), advance 1s -> poll #2 (terminal succeeded)
      await vi.advanceTimersByTimeAsync(1000);
      await flushPromises();
      expect(pollCount).toBe(1);
      await vi.advanceTimersByTimeAsync(1000);
      await flushPromises();
      expect(pollCount).toBe(2);

      // Polling MUST stop once terminal!
      await vi.advanceTimersByTimeAsync(3000);
      await flushPromises();
      expect(pollCount).toBe(2);

      // Verify per-host output card stdout/stderr tabs & truncated warning
      expect(panel.text()).toContain('Linux app-01 6.8.0');
      expect(panel.text()).toContain('truncated');
      await panel.find('[data-testid="script-target-stderr-tab-0"]').trigger('click');
      await nextTick();
      expect(panel.text()).toContain('warn: minor notice');

      // 4. Start second run -> click Cancel Run while active -> POST /cancel
      await panel.find('[data-testid="scripts-run-btn"]').trigger('click');
      await nextTick();
      app.confirmSoloDirect();
      await flushPromises();
      await nextTick();

      const cancelBtn = panel.find('[data-testid="scripts-cancel-run-btn"]');
      expect(cancelBtn.exists()).toBe(true);
      await cancelBtn.trigger('click');
      await flushPromises();
      expect(cancelCalls).toBe(1);

      // 5. Unmount while a run is actively polling clears timer & aborts cleanly without extra polls
      const pollsBefore3 = pollCount;
      await panel.find('[data-testid="scripts-run-btn"]').trigger('click');
      await nextTick();
      app.confirmSoloDirect();
      await flushPromises();
      view.unmount();
      await vi.advanceTimersByTimeAsync(5000);
      await flushPromises();
      expect(pollCount).toBe(pollsBefore3);
    } finally {
      vi.useRealTimers();
    }
  });

  it('Review P1 #1 & P3 #2/#3: GitOpsWebhooksTab and BindTelegramUidModal allow Solo DevOps submit without UUID ticket; appStore/authStore invariants hold', async () => {
    const auth = useAuthStore();
    const app = useAppStore();
    const WS_OTHER = 'bbbbbbbb-1111-4222-8333-444444444444';
    const USER_PEER = '22222222-1111-4222-8333-444444444402';
    const WEBHOOK_ID = '44444444-1111-4222-8333-444444444401';
    const SAMPLE_SHA = 'a'.repeat(64);

    auth.accessToken = 'tok-solo';
    auth.workspaceId = WS_ID;
    auth.user = makeProfile({
      role: 'viewer',
      workspaces: [
        { id: WS_ID, name: 'Solo WS', role: 'admin', governance_mode: 'solo_devops', active_admin_count: 1, require_mfa: false },
        { id: WS_OTHER, name: 'Viewer WS', role: 'viewer', governance_mode: 'team_four_eyes', active_admin_count: 2, require_mfa: true },
      ],
    });
    // P3 #3: authStore.role derives from activeWorkspaceSummary
    expect(auth.role).toBe('admin');
    expect(auth.isAdmin).toBe(true);
    expect(auth.canBypassFourEyes).toBe(true);

    // P3 #2: confirmSoloDirect blocked when forceTotp=true; resetWorkspaceContext cancels pending step-up
    const forcedPromise = app.requestStepUp({ actionSummary: 'Strict action', forceTotp: true });
    app.confirmSoloDirect();
    expect(app.stepUpPrompt).not.toBeNull();
    app.resetWorkspaceContext();
    expect(app.stepUpPrompt).toBeNull();
    expect(await forcedPromise).toBeNull();

    const seenCalls: { url: string; headers: Headers }[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof Request ? input.url : String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      const headers = new Headers(init?.headers);
      if (url.includes('/api/v1/automation/gitops/webhooks') && method === 'GET') {
        return jsonRes({
          data: [
            {
              id: WEBHOOK_ID,
              workspace_id: WS_ID,
              name: 'Deploy Prod',
              repo_url: 'https://github.com/org/repo',
              branch_pattern: 'main',
              target_kind: 'playbook',
              target_id: '55555555-1111-4222-8333-444444444401',
              require_approval: true,
              is_enabled: true,
              last_delivery_at: null,
              created_at: '2026-12-09T10:00:00Z',
              updated_at: '2026-12-09T10:00:00Z',
            },
          ],
        });
      }
      if (url.includes(`/api/v1/automation/gitops/webhooks/${WEBHOOK_ID}/execute`) && method === 'POST') {
        seenCalls.push({ url, headers });
        return jsonRes({ data: { status: 'executed', execution_id: 'exec-1', approval_request_id: null } });
      }
      if (url.includes(`/api/v1/automation/telegram/members/${USER_PEER}`) && method === 'PUT') {
        seenCalls.push({ url, headers });
        return jsonRes({
          data: { user_id: USER_PEER, email: 'peer@local', display_name: 'Peer', role: 'operator', telegram_user_id: 987654321 },
        });
      }
      return jsonRes({ data: [] });
    });

    // 1. GitOpsWebhooksTab executes in Solo mode without X-Approval-Request-Id
    const gitopsWrap = mount(GitOpsWebhooksTab, {
      attachTo: document.body,
      props: { isAdmin: true, isOperatorOrHigher: true, workspaceId: WS_ID, playbooks: [] },
      global: { plugins: [ui] },
    });
    await flushPromises();
    await gitopsWrap.find(`[data-testid="gitops-execute-${WEBHOOK_ID}"]`).trigger('click');
    await nextTick();
    const shaInput = document.body.querySelector<HTMLInputElement>('[data-testid="gitops-exec-sha-input"]');
    expect(shaInput).not.toBeNull();
    shaInput!.value = SAMPLE_SHA;
    shaInput!.dispatchEvent(new Event('input'));
    await nextTick();
    const gitopsSubmit = document.body.querySelector<HTMLButtonElement>('[data-testid="gitops-exec-submit-btn"]');
    expect(gitopsSubmit?.disabled).toBe(false);
    gitopsSubmit?.closest('form')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    expect(seenCalls.length).toBe(1);
    expect(seenCalls[0].headers.has('X-Approval-Request-Id')).toBe(false);
    gitopsWrap.unmount();

    // 2. BindTelegramUidModal executes peer bind in Solo mode without X-Approval-Request-Id
    const tgWrap = mount(BindTelegramUidModal, {
      attachTo: document.body,
      props: {
        open: true,
        currentUserId: 'u-admin-1',
        member: {
          user_id: USER_PEER,
          email: 'peer@local',
          display_name: 'Peer',
          role: 'operator',
          is_active: true,
          telegram_user_id: null,
          created_at: '2026-12-09T10:00:00Z',
        },
      },
      global: { plugins: [ui] },
    });
    await nextTick();
    const uidInput = document.body.querySelector<HTMLInputElement>('[data-testid="tg-bind-uid-input"]');
    expect(uidInput).not.toBeNull();
    uidInput!.value = '987654321';
    uidInput!.dispatchEvent(new Event('input'));
    await nextTick();
    const tgSubmit = document.body.querySelector<HTMLButtonElement>('[data-testid="tg-bind-submit-btn"]');
    expect(tgSubmit?.disabled).toBe(false);
    tgSubmit?.closest('form')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    expect(seenCalls.length).toBe(2);
    expect(seenCalls[1].headers.has('X-Approval-Request-Id')).toBe(false);
    tgWrap.unmount();

    // Switching workspace updates role reactively to viewer
    auth.workspaceId = WS_OTHER;
    await nextTick();
    expect(auth.role).toBe('viewer');
    expect(auth.isAdmin).toBe(false);
    expect(auth.canBypassFourEyes).toBe(false);
  });

  it('Review P1 #2, P1 #4, P2 #3 & P2 #7: ScriptRunnerPanel sends working_dir:"" when template dir is cleared, surfaces inline validation errors, enforces Operator read-only, and aborts in-flight run on unmount without starting polling', async () => {
    vi.useFakeTimers();
    try {
      const auth = useAuthStore();
      const app = useAppStore();
      auth.accessToken = 'tok-solo';
      auth.workspaceId = WS_ID;
      auth.user = makeProfile({ role: 'admin', governance_mode: 'solo_devops', totp_enabled: false, require_mfa: false });

      const TPL_ID = '66666666-1111-4222-8333-444444444401';
      const RUN_ID_A = '77777777-1111-4222-8333-444444444401';
      const RUN_ID_B = '77777777-1111-4222-8333-444444444402';
      const sentRunBodies: Record<string, unknown>[] = [];
      let resolveInFlightRun: ((res: Response) => void) | null = null;
      let runReqCount = 0;
      let pollCalls = 0;

      vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
        const url = typeof input === 'string' ? input : input instanceof Request ? input.url : String(input);
        const method = (init?.method ?? 'GET').toUpperCase();
        if (url.includes('/api/v1/automation/scripts/templates') && method === 'GET') {
          return jsonRes({
            data: [
              {
                id: TPL_ID,
                workspace_id: WS_ID,
                name: 'App Check',
                description: null,
                shell: 'bash',
                script_body: 'pwd',
                timeout_secs: 45,
                working_dir: '/opt/app',
                created_by: 'u-admin-1',
                created_at: '2026-12-09T10:00:00Z',
                updated_at: '2026-12-09T10:00:00Z',
              },
            ],
          });
        }
        if (url.includes('/api/v1/automation/scripts/runs') && method === 'GET') {
          if (url.includes(RUN_ID_A)) {
            return jsonRes({
              data: {
                id: RUN_ID_A,
                workspace_id: WS_ID,
                template_id: TPL_ID,
                name: 'App Check',
                shell: 'bash',
                script_sha256: 'b'.repeat(64),
                timeout_secs: 45,
                working_dir: null,
                status: 'succeeded',
                target_count: 1,
                succeeded_count: 1,
                failed_count: 0,
                started_by: 'u-admin-1',
                started_at: '2026-12-09T10:00:00Z',
                finished_at: '2026-12-09T10:00:01Z',
                targets: [],
              },
            });
          }
          if (url.includes(RUN_ID_B)) {
            pollCalls += 1;
          }
          return jsonRes({ data: [] });
        }
        if (url.endsWith('/api/v1/automation/scripts/run') && method === 'POST') {
          runReqCount += 1;
          sentRunBodies.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>);
          if (runReqCount === 1) {
            return jsonRes(
              {
                data: {
                  id: RUN_ID_A,
                  workspace_id: WS_ID,
                  template_id: TPL_ID,
                  name: 'App Check',
                  shell: 'bash',
                  script_sha256: 'b'.repeat(64),
                  timeout_secs: 45,
                  working_dir: null,
                  status: 'succeeded',
                  target_count: 1,
                  succeeded_count: 1,
                  failed_count: 0,
                  started_by: 'u-admin-1',
                  started_at: '2026-12-09T10:00:00Z',
                  finished_at: '2026-12-09T10:00:01Z',
                  targets: [],
                },
              },
              202,
            );
          }
          return new Promise<Response>((resolve) => {
            resolveInFlightRun = resolve;
          });
        }
        return jsonRes({ data: [] });
      });

      const host1 = makeHost(NODE_1, 'app-01');
      const panel = mount(ScriptRunnerPanel, {
        props: { hosts: [host1], isAdmin: true, workspaceId: WS_ID },
        global: { plugins: [ui] },
      });
      await flushPromises();

      // Load template (working_dir='/opt/app'), then clear working_dir -> must send working_dir: ""
      await panel.find(`[data-testid="scripts-load-template-${TPL_ID}"]`).trigger('click');
      await nextTick();
      await panel.find('[data-testid="scripts-cwd-input"]').setValue('');
      await panel.find('[data-testid="scripts-select-ready-btn"]').trigger('click');
      await nextTick();

      // Verify 4-Eyes payload hashes working_dir: null matching Rust validate_optional_working_dir(Some("")) -> Ok(None)
      expect(
        buildScriptRunApprovalPayload({
          shell: 'bash',
          scriptSha256: 'b'.repeat(64),
          timeoutSecs: 45,
          workingDir: '',
          nodeIds: [NODE_1],
        }),
      ).toMatchObject({ working_dir: null });

      // Inline validation errors: timeout > 300, relative working_dir, > 64 KiB body
      await panel.find('[data-testid="scripts-timeout-input"]').setValue(301);
      await nextTick();
      expect(panel.find('[data-testid="scripts-validation-error"]').text()).toContain('Timeout');
      expect((panel.find('[data-testid="scripts-run-btn"]').element as HTMLButtonElement).disabled).toBe(true);
      await panel.find('[data-testid="scripts-timeout-input"]').setValue(45);

      await panel.find('[data-testid="scripts-cwd-input"]').setValue('relative/dir');
      await nextTick();
      expect(panel.find('[data-testid="scripts-validation-error"]').text()).toContain('absolute');
      await panel.find('[data-testid="scripts-cwd-input"]').setValue('');

      await panel.find('[data-testid="scripts-body-textarea"]').setValue('x'.repeat(MAX_SCRIPT_BODY_BYTES + 10));
      await nextTick();
      expect(panel.find('[data-testid="scripts-validation-error"]').text()).toContain('exceeds maximum');
      await panel.find('[data-testid="scripts-body-textarea"]').setValue('pwd');
      await nextTick();
      expect(panel.find('[data-testid="scripts-validation-error"]').exists()).toBe(false);

      // Run #1: verify template_id + working_dir: "" sent over wire
      await panel.find('[data-testid="scripts-run-btn"]').trigger('click');
      await nextTick();
      app.confirmSoloDirect();
      await flushPromises();
      expect(sentRunBodies[0]).toMatchObject({ template_id: TPL_ID, working_dir: '' });

      // Run #2: click Inspect on a history row while POST /run is IN FLIGHT -> button MUST NOT stay stuck disabled!
      await panel.find('[data-testid="scripts-run-btn"]').trigger('click');
      await nextTick();
      app.confirmSoloDirect();
      await flushPromises();
      expect(resolveInFlightRun).not.toBeNull();
      const resolveRun2 = resolveInFlightRun!;
      resolveInFlightRun = null;

      await panel.find(`[data-testid="scripts-inspect-run-${RUN_ID_A}"]`).trigger('click');
      await flushPromises();
      resolveRun2(
        jsonRes(
          {
            data: {
              id: RUN_ID_A,
              workspace_id: WS_ID,
              template_id: TPL_ID,
              name: 'App Check',
              shell: 'bash',
              script_sha256: 'b'.repeat(64),
              timeout_secs: 45,
              working_dir: null,
              status: 'succeeded',
              target_count: 1,
              succeeded_count: 1,
              failed_count: 0,
              started_by: 'u-admin-1',
              started_at: '2026-12-09T10:00:00Z',
              finished_at: '2026-12-09T10:00:01Z',
              targets: [],
            },
          },
          202,
        ),
      );
      await flushPromises();
      await nextTick();
      expect((panel.find('[data-testid="scripts-run-btn"]').element as HTMLButtonElement).disabled).toBe(false);

      // Run #3: switch workspace while POST /run is IN FLIGHT -> resets running=false cleanly
      await panel.find('[data-testid="scripts-run-btn"]').trigger('click');
      await nextTick();
      app.confirmSoloDirect();
      await flushPromises();
      expect(resolveInFlightRun).not.toBeNull();
      const resolveRun3 = resolveInFlightRun!;
      resolveInFlightRun = null;
      await panel.setProps({ workspaceId: 'cccccccc-1111-4222-8333-444444444444' });
      await flushPromises();
      await panel.find('[data-testid="scripts-select-ready-btn"]').trigger('click');
      await nextTick();
      expect((panel.find('[data-testid="scripts-run-btn"]').element as HTMLButtonElement).disabled).toBe(false);
      resolveRun3(jsonRes({ data: { id: RUN_ID_B, status: 'running', targets: [] } }, 202));
      await flushPromises();

      // Run #4: unmount while POST /run is STILL IN FLIGHT, then resolve -> MUST NOT start 1s polling!
      await panel.find('[data-testid="scripts-run-btn"]').trigger('click');
      await nextTick();
      app.confirmSoloDirect();
      await flushPromises();
      expect(resolveInFlightRun).not.toBeNull();
      panel.unmount();

      resolveInFlightRun!(
        jsonRes(
          {
            data: {
              id: RUN_ID_B,
              workspace_id: WS_ID,
              template_id: null,
              name: 'Late Run',
              shell: 'bash',
              script_sha256: 'b'.repeat(64),
              timeout_secs: 45,
              working_dir: null,
              status: 'running',
              target_count: 1,
              succeeded_count: 0,
              failed_count: 0,
              started_by: 'u-admin-1',
              started_at: '2026-12-09T10:00:00Z',
              finished_at: null,
              targets: [],
            },
          },
          202,
        ),
      );
      await flushPromises();
      await vi.advanceTimersByTimeAsync(SCRIPT_RUN_POLL_INTERVAL_MS * 4);
      await flushPromises();
      expect(pollCalls).toBe(0);

      // Operator read-only view hides Run and Save Template buttons
      const opPanel = mount(ScriptRunnerPanel, {
        props: { hosts: [host1], isAdmin: false, workspaceId: WS_ID },
        global: { plugins: [ui] },
      });
      await flushPromises();
      expect(opPanel.find('[data-testid="scripts-run-btn"]').exists()).toBe(false);
      expect(opPanel.find('[data-testid="scripts-save-template-btn"]').exists()).toBe(false);
      opPanel.unmount();
    } finally {
      vi.useRealTimers();
    }
  });

  it('Review P1 #3, P1 #5, P2 #2/#5/#7: Browse Files opens Host #2 (not Host #1), sub-modals render inline errors, and non-Admin / 2 MiB / 16 MiB / trailing-slash normalization guards hold', async () => {
    const auth = useAuthStore();
    const app = useAppStore();
    auth.accessToken = 'tok-solo';
    auth.workspaceId = WS_ID;
    auth.user = makeProfile({ role: 'admin', governance_mode: 'solo_devops', totp_enabled: false, require_mfa: false });

    // P2 #2 trailing-slash normalization in joinHostPath & approval payloads
    expect(joinHostPath('/etc/', 'nginx/')).toBe('/etc/nginx');
    expect(buildHostFileMkdirApprovalPayload(NODE_2, '/etc/conf.d/', null)).toMatchObject({ path: '/etc/conf.d', mode: null });
    expect(
      buildHostFileWriteApprovalPayload({
        nodeId: NODE_2,
        path: '/etc/nginx/nginx.conf/',
        contentSha256: 'c'.repeat(64),
        expectedSha256: '   ',
        createBackup: true,
        mode: undefined,
      }),
    ).toMatchObject({ path: '/etc/nginx/nginx.conf', expected_sha256: null, mode: null });

    const host1 = makeHost(NODE_1, 'app-01');
    const host2 = makeHost(NODE_2, 'app-02');
    const listedNodes: string[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof Request ? input.url : String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes('/api/v1/hosts/metrics/overview')) return jsonRes({ data: { nodes: [] } });
      if (url.includes('/api/v1/hosts') && !url.includes('/files') && !url.includes('/metrics') && method === 'GET') {
        return jsonRes({ data: [host1, host2] });
      }
      if (url.includes('/api/v1/workloads/clusters')) return jsonRes({ data: [] });
      if (url.includes('/api/v1/settings/workspace')) return jsonRes({ data: { require_four_eyes_approval: false } });
      if (url.includes('/files/mkdir') && method === 'POST') {
        return jsonRes({ error: { code: 'FORBIDDEN', message: 'Root /etc is read-only on app-02' } }, 403);
      }
      if (url.includes('/files/upload') && method === 'POST') {
        return jsonRes({ error: { code: 'FORBIDDEN', message: 'Upload denied by root allowlist' } }, 403);
      }
      if (url.includes('/files?') && method === 'DELETE') {
        return jsonRes({ error: { code: 'CONFLICT', message: 'Directory is not empty' } }, 409);
      }
      if (url.includes('/files?') && method === 'GET') {
        const m = /\/hosts\/([^/]+)\/files\?/.exec(url);
        if (m) listedNodes.push(m[1]);
        return jsonRes({
          data: {
            path: '/etc',
            entries: [
              {
                name: 'nginx.conf',
                path: '/etc/nginx.conf',
                kind: 'file',
                size_bytes: 128,
                mode: 420,
                mode_octal: '0644',
                uid: 0,
                gid: 0,
                owner: 'root',
                group: 'root',
                modified_at: '2026-12-09T10:00:00Z',
                is_symlink: false,
                symlink_target: null,
              },
            ],
            truncated: false,
            total_entries: 1,
          },
        });
      }
      if (url.includes('/files/content') && method === 'GET') {
        return jsonRes({
          data: {
            path: '/etc/nginx.conf',
            content_utf8: 'line1\nline2\nline3',
            size_bytes: 17,
            sha256: 'd'.repeat(64),
            mode: 420,
            mode_octal: '0644',
            is_binary: false,
            truncated: false,
          },
        });
      }
      return jsonRes({ data: [] });
    });

    // 1. Open NodeCockpitDrawer for Host #2 and switch to Files & Disk tab -> MUST open NODE_2 (not NODE_1!)
    const router = createAppRouter(createMemoryHistory());
    await router.push('/hosts');
    await router.isReady();

    const hostsView = mount(HostsView, {
      attachTo: document.body,
      global: { plugins: [router, ui] },
    });
    await flushPromises();
    const inspectBtns = hostsView.findAll('button').filter((b) => b.text().trim() === 'Inspect');
    expect(inspectBtns.length).toBeGreaterThanOrEqual(2);
    await inspectBtns[1].trigger('click');
    await flushPromises();
    const cockpitFilesTab = document.body.querySelector<HTMLButtonElement>('[data-testid="cockpit-tab-files"]');
    expect(cockpitFilesTab).not.toBeNull();
    cockpitFilesTab!.click();
    await flushPromises();
    await nextTick();

    const hostSelect = document.body.querySelector<HTMLSelectElement>('[data-testid="files-host-select"]')!;
    expect(hostSelect.value).toBe(NODE_2);
    expect(listedNodes[0]).toBe(NODE_2);

    // 2. P1 #5: mkdir, upload, and delete sub-modals render error INSIDE the modal backdrop!
    document.body.querySelector<HTMLButtonElement>('[data-testid="files-mkdir-btn"]')!.click();
    await nextTick();
    const mkdirInput = document.body.querySelector<HTMLInputElement>('[data-testid="files-mkdir-name-input"]');
    mkdirInput!.value = 'blocked';
    mkdirInput!.dispatchEvent(new Event('input'));
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="files-mkdir-submit-btn"]')?.click();
    await nextTick();
    app.confirmSoloDirect();
    await flushPromises();
    await nextTick();
    expect(document.body.querySelector('[data-testid="files-submodal-error"]')?.textContent).toContain('read-only');
    // Close mkdir modal
    document.body.querySelector<HTMLButtonElement>('button[aria-label="Close modal"]')?.click();
    await nextTick();

    // Delete sub-modal error
    document.body.querySelector<HTMLButtonElement>('[data-testid="file-delete-nginx.conf"]')?.click();
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="files-delete-submit-btn"]')?.click();
    await nextTick();
    app.confirmSoloDirect();
    await flushPromises();
    await nextTick();
    expect(document.body.querySelector('[data-testid="files-submodal-error"]')?.textContent).toContain('not empty');
    document.body.querySelector<HTMLButtonElement>('button[aria-label="Close modal"]')?.click();
    await nextTick();

    // Upload > 16 MiB rejected cleanly
    const oversized = new File([new Uint8Array(16)], 'huge.bin', { type: 'application/octet-stream' });
    Object.defineProperty(oversized, 'size', { value: MAX_HOST_FILE_TRANSFER_BYTES + 1 });
    const uploadInput = document.body.querySelector<HTMLInputElement>('[data-testid="files-upload-input"]')!;
    Object.defineProperty(uploadInput, 'files', { value: [oversized], configurable: true });
    uploadInput.dispatchEvent(new Event('change'));
    await flushPromises();
    expect(document.body.textContent).toContain('exceeds the');

    // Valid small upload fails -> visible submodal error
    const okFile = new File(['hello=1\n'], 'ok.conf', { type: 'text/plain' });
    Object.defineProperty(uploadInput, 'files', { value: [okFile], configurable: true });
    uploadInput.dispatchEvent(new Event('change'));
    await flushPromises();
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="files-upload-submit-btn"]')?.click();
    await nextTick();
    app.confirmSoloDirect();
    await flushPromises();
    await nextTick();
    expect(document.body.querySelector('[data-testid="files-submodal-error"]')?.textContent).toContain('Upload denied');
    hostsView.unmount();

    // 3. Non-Admin guard in HostFileManagerPanel
    const nonAdminFm = mount(HostFileManagerPanel, {
      props: { hosts: [host1], isAdmin: false, workspaceId: WS_ID },
      global: { plugins: [router, ui] },
    });
    expect(nonAdminFm.text()).toContain('requires Workspace Admin permissions');
    nonAdminFm.unmount();

    // 4. P2 #5 (<pre> single-node line gutter) + 2 MiB inline edit cap disables Save
    const editorWrap = mount(HostFileEditorModal, {
      attachTo: document.body,
      props: { open: true, nodeId: NODE_2, hostname: 'app-02', filePath: '/etc/nginx.conf' },
      global: { plugins: [ui] },
    });
    await flushPromises();
    const gutter = document.body.querySelector('pre.line-gutter');
    expect(gutter).not.toBeNull();
    expect(gutter?.textContent).toBe('1\n2\n3');
    const ta = document.body.querySelector<HTMLTextAreaElement>('[data-testid="file-editor-textarea"]');
    expect(ta).not.toBeNull();
    ta!.value = 'a'.repeat(MAX_HOST_FILE_EDIT_BYTES + 10);
    ta!.dispatchEvent(new Event('input'));
    await nextTick();
    const saveBtn = document.body.querySelector<HTMLButtonElement>('[data-testid="file-editor-save-btn"]');
    expect(saveBtn?.disabled).toBe(true);
    editorWrap.unmount();
  });
});
