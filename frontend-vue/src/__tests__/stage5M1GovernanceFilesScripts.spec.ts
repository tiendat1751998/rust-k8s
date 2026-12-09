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
import AppShell from '@/components/layout/AppShell.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import StepUpTotpModal from '@/components/common/StepUpTotpModal.vue';
import GeneralSecurityTab from '@/components/settings/GeneralSecurityTab.vue';
import HostDetailDrawer from '@/components/hosts/HostDetailDrawer.vue';
import K8sRemediateModal from '@/components/hosts/K8sRemediateModal.vue';
import PromotePgStandbyModal from '@/components/hosts/PromotePgStandbyModal.vue';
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
    expect(seenCalls[0].url).toContain('/k8s-rescue/remediate');
    expect(seenCalls[0].headers.has('X-Approval-Request-Id')).toBe(false);
    expect(seenCalls[0].headers.has('X-Step-Up-Token')).toBe(false);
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
    expect(seenCalls[1].url).toContain('/promote');
    expect(seenCalls[1].headers.has('X-Approval-Request-Id')).toBe(false);
    expect(seenCalls[1].headers.has('X-Step-Up-Token')).toBe(false);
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
});
