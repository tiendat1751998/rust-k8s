import { nextTick } from 'vue';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import ui from '@nuxt/ui/vue-plugin';
import {
  STAGE9_BACKUP_DEST_KIND,
  STAGE9_BACKUP_DRIVER,
  buildBackupPolicyEtcdUpsertApprovalPayload,
} from '@/api/approvals';
import { apiClient } from '@/api/client';
import {
  DB_ACCESS_MODE,
  DB_CONN_STATUS,
  DB_ENGINE,
  DB_TLS_MODE,
  buildDbConnCreateApprovalPayload,
  type DbConnectionDto,
} from '@/api/dbOps';
import {
  DEPLOY_APP_STATUS,
  DEPLOY_BUILD_KIND,
  type DeployAppDto,
} from '@/api/deployApps';
import { GOVERNANCE_MODE } from '@/api/governance';
import type { HostSummaryDto } from '@/api/hosts';
import { CAPABILITY, GRANT_EFFECT, RESOURCE_KIND, type EffectivePermissionsDto } from '@/api/iam';
import { SMTP_TLS_MODE, type WorkspaceSettingsDto } from '@/api/settings';
import { VAULT_SECRET_KIND } from '@/api/vault';
import { clearAllSwrCache } from '@/composables/useSwrQuery';
import { createAppRouter } from '@/router';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore, type WorkspaceRole } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import MaintenanceWindowModal from '@/components/alerts/MaintenanceWindowModal.vue';
import CreateGitOpsWebhookModal from '@/components/automation/CreateGitOpsWebhookModal.vue';
import DeployAppEnvVaultTab from '@/components/automation/DeployAppEnvVaultTab.vue';
import PlaybookEditorDrawer from '@/components/automation/PlaybookEditorDrawer.vue';
import BackupPolicyDrawer from '@/components/backups/BackupPolicyDrawer.vue';
import DbConnectionModal from '@/components/backups/DbConnectionModal.vue';
import PgActivityPanel from '@/components/backups/db/PgActivityPanel.vue';
import ChannelsTab from '@/components/settings/ChannelsTab.vue';
import MemberIamPolicyDrawer from '@/components/settings/MemberIamPolicyDrawer.vue';
import TotpEnrollModal from '@/components/settings/TotpEnrollModal.vue';
import AlertsView from '@/views/AlertsView.vue';
import AutomationView from '@/views/AutomationView.vue';
import BackupsView from '@/views/BackupsView.vue';
import GitHubHubView from '@/views/GitHubHubView.vue';
import LogsView from '@/views/LogsView.vue';

const WS_A = '103b0001-1111-4111-8111-111111111101';
const WS_B = '103b0002-2222-4222-8222-222222222202';
const NODE_1 = '103b0010-1111-4111-8111-111111111110';
const CLUSTER_1 = '103b0020-1111-4111-8111-111111111120';
const PLAYBOOK_1 = '103b0030-1111-4111-8111-111111111130';
const VAULT_SECRET_1 = '103b0040-1111-4111-8111-111111111140';
const APP_1 = '103b0050-1111-4111-8111-111111111150';
const DB_CONN_1 = '103b0060-1111-4111-8111-111111111160';
const USER_ADMIN = '103b0070-1111-4111-8111-111111111170';
const USER_SCOPED = '103b0071-1111-4111-8111-111111111171';

const SYNTH_JWT = ['jwt', 'wave103b', 'session'].join('-');
const SYNTH_PW = ['synth', 'pw', 'confirm', '103b'].join('!');
const SYNTH_SLACK = ['https://hooks.slack.com/services', 'T00000001', 'B00000002', 'synth103bsecret'].join('/');
const SYNTH_PD_KEY = ['pd103b', 'routing', 'key', 'synthetic01'].join('_');
const SYNTH_SECRET_B32 = 'JBSWY3DPEHPK3PXP';

function jsonRes(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function seedSession(opts: {
  role?: WorkspaceRole;
  wsId?: string;
  userId?: string;
  permissions?: EffectivePermissionsDto | null;
  governanceMode?: 'solo_devops' | 'team_four_eyes';
} = {}): void {
  const role = opts.role ?? 'admin';
  const wsId = opts.wsId ?? WS_A;
  const gov = opts.governanceMode ?? GOVERNANCE_MODE.SOLO_DEVOPS;
  const auth = useAuthStore();
  auth.setSession(SYNTH_JWT, {
    id: opts.userId ?? USER_ADMIN,
    email: `${role}@local`,
    display_name: role.toUpperCase(),
    role,
    workspace_id: wsId,
    totp_enabled: true,
    is_superadmin: false,
    governance_mode: gov,
    workspaces: [
      { id: WS_A, name: 'Prod Ops', role, governance_mode: gov },
      { id: WS_B, name: 'Staging Ops', role, governance_mode: gov },
    ],
  });
  auth.setPermissions(opts.permissions ?? null);
}

function makeHost(): HostSummaryDto {
  return {
    id: NODE_1,
    workspace_id: WS_A,
    cluster_id: CLUSTER_1,
    hostname: 'edge-prod-01',
    runtime_kind: 'docker',
    status: 'online',
    os_arch: 'linux/amd64',
    agent_version: '0.10.2',
    host_shell_enabled: false,
    last_heartbeat_at: '2026-12-15T10:00:00Z',
    checked_at: '2026-12-15T10:00:00Z',
    metadata: {},
    tunnel_connected: true,
    tunnel_rtt_ms: 5,
    dropped_logs_total: 0,
    created_at: '2026-12-15T00:00:00Z',
    updated_at: '2026-12-15T10:00:00Z',
  };
}

function makeBaseSettings(): WorkspaceSettingsDto {
  return {
    workspace_id: WS_A,
    name: 'Prod Ops',
    x25519_public_key: null,
    webhook_url: 'https://hooks.example.com/alerts',
    webhook_secret_masked: '****1234',
    telegram_bot_token_masked: '****5678',
    telegram_chat_id: '-100123456',
    slack_webhook_url_masked: null,
    discord_webhook_url_masked: null,
    pagerduty_routing_key_masked: null,
    smtp_host: null,
    smtp_port: 587,
    smtp_tls_mode: SMTP_TLS_MODE.STARTTLS,
    smtp_username: null,
    smtp_password_masked: null,
    smtp_from_email: null,
    smtp_to_emails: null,
    retention: { raw_metrics_days: 7, metrics_1m_days: 90, audit_events_days: 365 },
  };
}

function makePgConn(overrides: Partial<DbConnectionDto> = {}): DbConnectionDto {
  return {
    id: DB_CONN_1,
    workspace_id: WS_A,
    node_id: NODE_1,
    name: 'prod-pg',
    db_engine: DB_ENGINE.POSTGRES,
    access_mode: DB_ACCESS_MODE.HOST_TCP,
    container_name: null,
    host: '127.0.0.1',
    port: 5432,
    database_name: 'app_prod',
    username: 'postgres',
    has_password: true,
    password_key_version: 1,
    tls_mode: DB_TLS_MODE.PREFER,
    read_only_only: true,
    last_inspected_at: null,
    last_status: DB_CONN_STATUS.HEALTHY,
    last_error: null,
    created_by: USER_ADMIN,
    created_at: '2026-12-15T00:00:00Z',
    updated_at: '2026-12-15T00:00:00Z',
    ...overrides,
  };
}

function makeDeployApp(): DeployAppDto {
  return {
    id: APP_1,
    workspace_id: WS_A,
    name: 'Billing API',
    slug: 'billing-api',
    build_kind: DEPLOY_BUILD_KIND.DOCKERFILE,
    node_id: NODE_1,
    cluster_id: null,
    k8s_namespace: null,
    repo_url: 'https://example.com/acme/billing.git',
    branch: 'main',
    git_username: null,
    dockerfile_path: 'Dockerfile',
    compose_path: null,
    manifest_path: null,
    build_context_dir: '.',
    target_port: 8080,
    host_port: 18080,
    public_domain: null,
    allow_bind_mounts: false,
    auto_deploy: true,
    require_approval: false,
    has_deploy_token: false,
    deploy_token_key_version: 1,
    webhook_secret_key_version: 1,
    webhook_url_path: `/api/v1/deploy/webhooks/${WS_A}/${APP_1}`,
    active_release_id: null,
    last_status: DEPLOY_APP_STATUS.SUCCEEDED,
    last_commit_sha: 'abc1234',
    last_deployed_at: '2026-12-15T00:00:00Z',
    last_webhook_at: null,
    created_by: USER_ADMIN,
    created_at: '2026-12-15T00:00:00Z',
    updated_at: '2026-12-15T00:00:00Z',
  };
}

describe('Stage 10 Wave 10.3B — Auth CSRF/TOTP, Zero-SSH Workflows, Human-First Forms & UI v6 Ribbons', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    clearAllSwrCache();
    localStorage.clear();
    sessionStorage.clear();
    document.body.innerHTML = '';
  });

  afterEach(() => {
    vi.restoreAllMocks();
    document.body.innerHTML = '';
  });

  it('Class 1 & 3 (Auth CSRF + Zombie-Cookie Logout): sends X-CSRF-Protection: 1 & credentials: include on /auth/refresh and /auth/logout even with null accessToken', async () => {
    const calls: Array<{ url: string; method: string; csrf: string | null; credentials: RequestCredentials | undefined }> = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const headers = new Headers(init?.headers);
      calls.push({
        url,
        method: (init?.method ?? 'GET').toUpperCase(),
        csrf: headers.get('X-CSRF-Protection'),
        credentials: init?.credentials,
      });
      if (url.endsWith('/api/v1/auth/refresh')) {
        return jsonRes({ data: { access_token: 'refreshed-jwt-103b' }, meta: { request_id: 'r-ref' } });
      }
      if (url.endsWith('/api/v1/auth/logout')) {
        return jsonRes({ data: { logged_out: true, terminated_streams: 0 }, meta: { request_id: 'r-out' } });
      }
      return jsonRes({ data: {}, meta: { request_id: 'r-x' } });
    });

    // Deduplicated concurrent refresh sends X-CSRF-Protection: 1 and credentials: include
    const [t1, t2] = await Promise.all([
      apiClient.refreshAccessToken(),
      apiClient.refreshAccessToken(),
    ]);
    expect(t1).toBe('refreshed-jwt-103b');
    expect(t2).toBe('refreshed-jwt-103b');
    const refreshCalls = calls.filter((c) => c.url.endsWith('/api/v1/auth/refresh'));
    expect(refreshCalls).toHaveLength(1);
    expect(refreshCalls[0]).toMatchObject({
      method: 'POST',
      csrf: '1',
      credentials: 'include',
    });

    // Expired/absent accessToken logout MUST still fire POST /api/v1/auth/logout with CSRF header + include credentials
    const auth = useAuthStore();
    auth.setAccessToken(null);
    await auth.logout();
    const logoutCalls = calls.filter((c) => c.url.endsWith('/api/v1/auth/logout'));
    expect(logoutCalls).toHaveLength(1);
    expect(logoutCalls[0]).toMatchObject({
      method: 'POST',
      csrf: '1',
      credentials: 'include',
    });
    expect(auth.isAuthenticated).toBe(false);
  });

  it('Class 2 & 3 (TotpEnrollModal 2-Step Password->QR): does NOT auto-call /totp/enroll on open, verifies password first, collapses manual key in disclosure, and wipes secrets on close/workspace switch', async () => {
    seedSession({ role: 'admin', wsId: WS_A });
    const enrollBodies: Array<Record<string, unknown>> = [];
    let failWrongPassword = true;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.includes('/api/v1/auth/totp/enroll')) {
        const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
        enrollBodies.push(body);
        if (failWrongPassword) {
          return jsonRes({ error: { code: 'UNAUTHORIZED', message: 'invalid password', request_id: 'r-401' } }, 401);
        }
        return jsonRes({
          data: {
            secret_base32: SYNTH_SECRET_B32,
            otpauth_uri: `otpauth://totp/k8sagents-rust:admin%40local?secret=${SYNTH_SECRET_B32}&issuer=k8sagents-rust`,
            recovery_codes: ['AAAA-1111-BBBB', 'CCCC-2222-DDDD'],
          },
          meta: { request_id: 'r-enr' },
        });
      }
      if (url.includes('/api/v1/auth/totp/verify')) {
        return jsonRes({ data: { totp_enabled: true }, meta: { request_id: 'r-ver' } });
      }
      return jsonRes({ data: {}, meta: { request_id: 'r-x' } });
    });

    const wrap = mount(TotpEnrollModal, {
      props: { open: true },
      attachTo: document.body,
    });
    await flushPromises();

    // Step 1: NO automatic /totp/enroll request on open!
    expect(enrollBodies).toHaveLength(0);
    const pwInput = document.body.querySelector<HTMLInputElement>('[data-testid="totp-current-password-input"]');
    expect(pwInput).not.toBeNull();
    expect(document.body.querySelector('[data-testid="totp-qr-svg"]')).toBeNull();

    // Wrong password returns 401 and stays on Step 1
    pwInput!.value = 'wrong-pw';
    pwInput!.dispatchEvent(new Event('input'));
    await nextTick();
    document.body.querySelector<HTMLFormElement>('[data-testid="totp-password-step"]')?.dispatchEvent(
      new Event('submit', { cancelable: true }),
    );
    await flushPromises();
    expect(enrollBodies).toHaveLength(1);
    expect(enrollBodies[0]).toEqual({ password: 'wrong-pw' });
    expect(document.body.querySelector('[role="alert"]')?.textContent).toContain('invalid password');
    expect(document.body.querySelector('[data-testid="totp-qr-svg"]')).toBeNull();

    // Valid password advances to Step 2 QR-First with manual key tucked in closed <details>
    failWrongPassword = false;
    pwInput!.value = SYNTH_PW;
    pwInput!.dispatchEvent(new Event('input'));
    await nextTick();
    document.body.querySelector<HTMLFormElement>('[data-testid="totp-password-step"]')?.dispatchEvent(
      new Event('submit', { cancelable: true }),
    );
    await flushPromises();
    expect(enrollBodies).toHaveLength(2);
    expect(enrollBodies[1]).toEqual({ password: SYNTH_PW });
    expect(document.body.querySelector('[data-testid="totp-qr-svg"]')).not.toBeNull();
    const details = document.body.querySelector<HTMLDetailsElement>('[data-testid="totp-manual-disclosure"]');
    expect(details).not.toBeNull();
    expect(details?.open).toBe(false);
    expect(document.body.querySelector('[data-testid="totp-download-codes-btn"]')).not.toBeNull();

    // LES-030: Workspace switch immediately wipes TOTP secret & returns cleanly
    useAuthStore().setWorkspaceId(WS_B);
    await flushPromises();
    expect(document.body.querySelector('[data-testid="totp-qr-svg"]')).toBeNull();
    expect(document.body.textContent).not.toContain(SYNTH_SECRET_B32);
    wrap.unmount();
  });

  it('Class 2 (BackupPolicyDrawer & Zero-SSH DB Panel): renders ByteUnitInput, SecretVaultSelect, X25519KeygenField, AgentLeaseQuickBar and ZERO AGENT_ALLOW_* SSH strings', async () => {
    seedSession({ role: 'admin', wsId: WS_A });
    const createdPolicies: Array<Record<string, unknown>> = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes('/api/v1/vault/secrets') && method === 'GET') {
        return jsonRes({
          data: [
            {
              id: VAULT_SECRET_1,
              secret_ref: `vault:${VAULT_SECRET_1}`,
              workspace_id: WS_A,
              name: 'prod-pg-dsn',
              secret_kind: VAULT_SECRET_KIND.POSTGRES_DSN,
              scoped_node_id: NODE_1,
              key_version: 1,
              secret_hint: '****5432',
              created_by: USER_ADMIN,
              created_at: '2026-12-15T00:00:00Z',
              updated_at: '2026-12-15T00:00:00Z',
            },
          ],
          meta: { request_id: 'r-v' },
        });
      }
      if (url.includes('/capability-leases')) {
        return jsonRes({ data: { active_lease: null, leases: [] }, meta: { request_id: 'r-l' } });
      }
      if (url.includes('/api/v1/backups/policies') && method === 'POST') {
        createdPolicies.push(JSON.parse(String(init?.body ?? '{}')));
        return jsonRes({ data: { id: 'pol-new' }, meta: { request_id: 'r-p' } }, 201);
      }
      if (url.includes('/db/activity/signal')) {
        return jsonRes(
          { error: { code: 'FORBIDDEN', message: 'Database mutations are disabled (AGENT_ALLOW_DB_MUTATIONS=false)', request_id: 'r-403' } },
          403,
        );
      }
      if (url.includes('/db/activity')) {
        return jsonRes({
          data: {
            captured_at: '2026-12-15T10:00:00Z',
            sessions: [
              {
                pid: 4242,
                username: 'app',
                application_name: 'api',
                client_addr: '10.0.0.5',
                state: 'active',
                wait_event_type: null,
                wait_event: null,
                duration_ms: 1200,
                query_preview: 'SELECT 1',
                is_current_backend: false,
              },
            ],
          },
          meta: { request_id: 'r-act' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const drawer = mount(BackupPolicyDrawer, {
      props: { open: true, policy: null, hosts: [makeHost()], defaultPublicKey: null },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // Renders ByteUnitInput, SecretVaultSelect, X25519KeygenField
    expect(document.body.querySelector('[data-testid="policy-min-free-value"]')).not.toBeNull();
    expect(document.body.querySelector('[data-testid="policy-secret-ref-select"]')).not.toBeNull();
    expect(document.body.querySelector('[data-testid="policy-x25519-generate-btn"]')).not.toBeNull();
    expect(document.body.textContent).not.toContain('AGENT_ALLOW_');

    // Fill name, select Vault secret, generate X25519 keypair, enter 2 GiB min free
    const nameIn = document.body.querySelector<HTMLInputElement>('[data-testid="policy-name-input"]')!;
    nameIn.value = 'pg-vault-nightly';
    nameIn.dispatchEvent(new Event('input'));

    const vaultSel = document.body.querySelector<HTMLSelectElement>('[data-testid="policy-secret-ref-select"]')!;
    vaultSel.value = `vault:${VAULT_SECRET_1}`;
    vaultSel.dispatchEvent(new Event('change'));

    document.body.querySelector<HTMLButtonElement>('[data-testid="policy-x25519-generate-btn"]')!.click();
    await flushPromises();

    const byteVal = document.body.querySelector<HTMLInputElement>('[data-testid="policy-min-free-value"]')!;
    byteVal.value = '2';
    byteVal.dispatchEvent(new Event('input'));
    await nextTick();

    document.body.querySelector<HTMLFormElement>('#backup-policy-form')!.dispatchEvent(
      new Event('submit', { cancelable: true }),
    );
    await flushPromises();

    expect(createdPolicies).toHaveLength(1);
    expect(createdPolicies[0].secret_ref).toBe(`vault:${VAULT_SECRET_1}`);
    expect((createdPolicies[0].retention_policy as Record<string, unknown>).min_free_bytes).toBe(2 * 1024 ** 3);
    expect(String(createdPolicies[0].x25519_public_key)).toMatch(/^[0-9a-f]{64}$/);
    drawer.unmount();

    // PgActivityPanel: 403 DB mutations disabled surfaces AgentLeaseQuickBar with ZERO SSH instructions
    const appStore = useAppStore();
    vi.spyOn(appStore, 'requestStepUp').mockResolvedValue('stepup-pg-1');
    const pgAct = mount(PgActivityPanel, {
      props: { connection: makePgConn(), isAdmin: true },
      global: { plugins: [ui] },
    });
    await flushPromises();
    await pgAct.find('[data-testid="pg-signal-terminate-4242"]').trigger('click');
    await flushPromises();
    expect(pgAct.find('[data-testid="db-mutations-disabled-hint"]').exists()).toBe(true);
    expect(pgAct.find('[data-testid="pg-activity-lease-bar"]').exists()).toBe(true);
    expect(pgAct.find('[data-testid="db-mutations-disabled-hint"]').text()).not.toContain('AGENT_ALLOW_DB_MUTATIONS');
    pgAct.unmount();
  });

  it('Class 2 (DbConnectionModal): selects Vault secret, toggles Read-Write (Governed) with read_only_only: false, and matches Rust 4-Eyes canonical payload', async () => {
    // Pure contract test for 4-Eyes canonical parity (read_only_only: true omitted; false included)
    const roPayload = buildDbConnCreateApprovalPayload(
      { node_id: NODE_1, name: 'ro-pg', db_engine: DB_ENGINE.POSTGRES, access_mode: DB_ACCESS_MODE.HOST_TCP, read_only_only: true },
      true,
    );
    expect('read_only_only' in roPayload).toBe(false);
    const rwPayload = buildDbConnCreateApprovalPayload(
      { node_id: NODE_1, name: 'rw-pg', db_engine: DB_ENGINE.POSTGRES, access_mode: DB_ACCESS_MODE.HOST_TCP, read_only_only: false },
      true,
    );
    expect(rwPayload.read_only_only).toBe(false);

    seedSession({ role: 'admin', wsId: WS_A });
    const appStore = useAppStore();
    vi.spyOn(appStore, 'requestStepUp').mockResolvedValue('stepup-db-1');
    const postedConns: Array<Record<string, unknown>> = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes('/api/v1/vault/secrets')) {
        return jsonRes({
          data: [
            {
              id: VAULT_SECRET_1,
              secret_ref: `vault:${VAULT_SECRET_1}`,
              workspace_id: WS_A,
              name: 'pg-rw-cred',
              secret_kind: VAULT_SECRET_KIND.POSTGRES_DSN,
              scoped_node_id: NODE_1,
              key_version: 1,
              secret_hint: '****5432',
              created_by: USER_ADMIN,
              created_at: '2026-12-15T00:00:00Z',
              updated_at: '2026-12-15T00:00:00Z',
            },
          ],
          meta: { request_id: 'r-v' },
        });
      }
      if (url.includes('/api/v1/db-ops/connections') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        postedConns.push(body);
        return jsonRes({ data: makePgConn({ name: body.name, read_only_only: body.read_only_only }), meta: { request_id: 'r-c' } }, 201);
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const modal = mount(DbConnectionModal, {
      props: { open: true, connection: null, hosts: [makeHost()] },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // Switch to Host TCP, fill name, pick Vault secret, toggle Read-Write (Governed)
    const nameEl = document.body.querySelector<HTMLInputElement>('[data-testid="db-conn-name-input"]')!;
    nameEl.value = 'prod-pg-governed';
    nameEl.dispatchEvent(new Event('input'));

    const accessSel = document.body.querySelector<HTMLSelectElement>('[data-testid="db-conn-access-select"]')!;
    accessSel.value = DB_ACCESS_MODE.HOST_TCP;
    accessSel.dispatchEvent(new Event('change'));
    await nextTick();

    const vaultSel = document.body.querySelector<HTMLSelectElement>('[data-testid="db-conn-vault-secret-select"]')!;
    vaultSel.value = `vault:${VAULT_SECRET_1}`;
    vaultSel.dispatchEvent(new Event('change'));

    document.body.querySelector<HTMLButtonElement>('[data-testid="db-mode-readwrite"]')!.click();
    await nextTick();
    expect(document.body.querySelector('[data-testid="db-readwrite-badge"]')).not.toBeNull();

    document.body.querySelector<HTMLFormElement>('form.db-form')!.dispatchEvent(
      new Event('submit', { cancelable: true }),
    );
    await flushPromises();

    expect(postedConns).toHaveLength(1);
    expect(postedConns[0]).toMatchObject({
      name: 'prod-pg-governed',
      password: `vault:${VAULT_SECRET_1}`,
      read_only_only: false,
    });
    modal.unmount();
  });

  it('Class 2 & 3 (AlertsView 1-Click Core Fleet Alert Pack + IAM Gating + KpiTelemetryRibbon): applies pack when authorized and hides CTA for read-only personas', async () => {
    seedSession({ role: 'admin', wsId: WS_A });
    const router = createAppRouter(createMemoryHistory());
    await router.push('/alerts?tab=rules');
    await router.isReady();

    let applyPackCalls = 0;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.endsWith('/api/v1/alerts/presets/apply-pack') && method === 'POST') {
        applyPackCalls += 1;
        return jsonRes({
          data: { created_count: 5, skipped_count: 0, rules: [] },
          meta: { request_id: 'r-pack' },
        });
      }
      if (url.includes('/api/v1/incidents')) return jsonRes({ data: [], meta: { request_id: 'r-i', has_more: false } });
      if (url.includes('/api/v1/alerts/rules')) return jsonRes({ data: [], meta: { request_id: 'r-r', has_more: false } });
      if (url.includes('/api/v1/alerts/slos')) return jsonRes({ data: [], meta: { request_id: 'r-s' } });
      if (url.includes('/api/v1/alerts/maintenance-windows')) return jsonRes({ data: [], meta: { request_id: 'r-m' } });
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const admWrap = mount(AlertsView, { global: { plugins: [router, ui] } });
    await flushPromises();
    expect(admWrap.find('[data-testid="kpi-telemetry-ribbon"]').exists()).toBe(true);
    const packBtn = admWrap.find('[data-testid="activate-core-alert-pack-btn"]');
    expect(packBtn.exists()).toBe(true);
    await packBtn.trigger('click');
    await flushPromises();
    expect(applyPackCalls).toBe(1);
    expect(admWrap.text()).toContain('Activated 5 core fleet');
    admWrap.unmount();

    // Restricted alerts:read persona MUST NOT see Activate Core Fleet Alert Pack CTA (LES-029)
    clearAllSwrCache();
    seedSession({
      role: 'viewer',
      userId: USER_SCOPED,
      wsId: WS_A,
      permissions: {
        workspace_id: WS_A,
        user_id: USER_SCOPED,
        base_role: 'viewer',
        is_superadmin: false,
        custom_policy_only: true,
        api_key_max_role: null,
        allowed_cluster_ids: null,
        allowed_namespaces: null,
        assigned_roles: [],
        effective_capabilities: [CAPABILITY.ALERTS_READ],
        grants: [
          { effect: GRANT_EFFECT.ALLOW, capability: CAPABILITY.ALERTS_READ, resource_kind: RESOURCE_KIND.WILDCARD, resource_id: null },
        ],
      },
    });
    const viewerWrap = mount(AlertsView, { global: { plugins: [router, ui] } });
    await flushPromises();
    expect(viewerWrap.find('[data-testid="activate-core-alert-pack-btn"]').exists()).toBe(false);
    viewerWrap.unmount();
  });

  it('Class 2 (ChannelsTab Single-Save): renders ONE sticky save button, submits unified settings payload, and wipes secrets on save & workspace switch', async () => {
    seedSession({ role: 'admin', wsId: WS_A });
    const router = createAppRouter(createMemoryHistory());
    await router.push('/settings?tab=channels');
    await router.isReady();

    const savedBodies: Array<Record<string, unknown>> = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes('/api/v1/settings') && method === 'PUT') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        savedBodies.push(body);
        return jsonRes({ data: { ...makeBaseSettings(), slack_webhook_url_masked: '****ret', pagerduty_routing_key_masked: '[CONFIGURED]' }, meta: { request_id: 'r-put' } });
      }
      return jsonRes({ data: {}, meta: { request_id: 'r-x' } });
    });

    const wrap = mount(ChannelsTab, {
      props: { settings: makeBaseSettings(), boundAdminCount: 1 },
      global: { plugins: [router, ui] },
    });
    await nextTick();

    // Strictly ONE save button (no duplicate ext-channels-save-btn)
    expect(wrap.find('[data-testid="save-channels-btn"]').exists()).toBe(true);
    expect(wrap.find('[data-testid="ext-channels-save-btn"]').exists()).toBe(false);

    await wrap.find('[data-testid="ext-slack-url-input"]').setValue(SYNTH_SLACK);
    await wrap.find('[data-testid="ext-pagerduty-key-input"]').setValue(SYNTH_PD_KEY);
    await wrap.find('[data-testid="save-channels-btn"]').trigger('click');
    await flushPromises();

    expect(savedBodies).toHaveLength(1);
    expect(savedBodies[0]).toMatchObject({
      webhook_url: 'https://hooks.example.com/alerts',
      webhook_secret: '****1234',
      telegram_chat_id: '-100123456',
      telegram_bot_token: '****5678',
      slack_webhook_url: SYNTH_SLACK,
      pagerduty_routing_key: SYNTH_PD_KEY,
    });
    expect((wrap.find('[data-testid="ext-slack-url-input"]').element as HTMLInputElement).value).toBe('');
    expect((wrap.find('[data-testid="ext-pagerduty-key-input"]').element as HTMLInputElement).value).toBe('');

    // Workspace switch wipes unsaved secret drafts (LES-030)
    await wrap.find('[data-testid="ext-pagerduty-key-input"]').setValue(SYNTH_PD_KEY);
    useAuthStore().setWorkspaceId(WS_B);
    await nextTick();
    expect((wrap.find('[data-testid="ext-pagerduty-key-input"]').element as HTMLInputElement).value).toBe('');
    wrap.unmount();
  });

  it('Class 2 (DeployAppEnvVaultTab): Close Studio toggle uses x icon without redundant Cancel button and wipes secrets on workspace switch', async () => {
    seedSession({ role: 'admin', wsId: WS_A });
    const wrap = mount(DeployAppEnvVaultTab, {
      props: {
        app: makeDeployApp(),
        envVars: [],
        loading: false,
        canMutateEnv: true,
        needsEnvGov: false,
        isAdmin: true,
      },
      global: { plugins: [ui] },
    });

    const toggleBtn = wrap.find('[data-testid="env-bulk-import-open-btn"]');
    expect(toggleBtn.text()).toContain('Bulk .env Import');
    await toggleBtn.trigger('click');
    await nextTick();

    expect(toggleBtn.text()).toContain('Close Studio');
    expect(toggleBtn.text()).not.toContain('Close Bulk Studio');
    expect(toggleBtn.attributes('data-icon')).toBe('x');
    const studioFooterBtns = wrap.findAll('[data-testid="env-bulk-studio"] .btn-row-end button');
    expect(studioFooterBtns.map((b) => b.text().trim())).not.toContain('Cancel');

    const secretDraft = ['API_KEY', ['synth', 'val', '103b'].join('_')].join('=');
    await wrap.find('[data-testid="env-bulk-textarea"]').setValue(secretDraft);
    await wrap.find('[data-testid="env-value-input"]').setValue(['single', 'secret', '103b'].join('_'));

    // LES-030: workspace switch wipes all secret drafts and closes studio
    useAuthStore().setWorkspaceId(WS_B);
    await nextTick();
    expect(wrap.find('[data-testid="env-bulk-studio"]').exists()).toBe(false);
    expect((wrap.find('[data-testid="env-value-input"]').element as HTMLInputElement).value).toBe('');
    wrap.unmount();
  });

  it('Class 2 (EntityTargetSelect Zero-UUID Integration): CreateGitOpsWebhookModal, MaintenanceWindowModal, PlaybookEditorDrawer, and MemberIamPolicyDrawer eliminate raw UUID textboxes', async () => {
    seedSession({ role: 'admin', wsId: WS_A });
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/api/v1/hosts')) return jsonRes({ data: [makeHost()], meta: { request_id: 'r-h' } });
      if (url.includes('/api/v1/clusters')) {
        return jsonRes({ data: [{ id: CLUSTER_1, name: 'prod-eks', kind: 'kubernetes', status: 'online' }], meta: { request_id: 'r-c' } });
      }
      if (url.includes('/api/v1/automation/playbooks')) {
        return jsonRes({ data: [{ id: PLAYBOOK_1, name: 'Restart Nginx', trigger_kind: 'incident' }], meta: { request_id: 'r-p' } });
      }
      if (url.includes('/api/v1/iam/members/')) {
        return jsonRes({ data: { custom_policy_only: false, roles: [], grants: [] }, meta: { request_id: 'r-iam' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    // 1. CreateGitOpsWebhookModal uses EntityTargetSelect (zero raw UUID textbox)
    const gitopsWrap = mount(CreateGitOpsWebhookModal, {
      props: {
        open: true,
        workspaceId: WS_A,
        playbooks: [{ id: PLAYBOOK_1, workspace_id: WS_A, name: 'Restart Nginx', trigger_kind: 'incident', trigger_filter: { cooldown_secs: 300 }, compiled_command: { kind: 'inspect_host', node_id: NODE_1 }, pre_approved: false, enabled: true, next_run_at: null, locked_until: null, last_triggered_at: null, created_at: '2026-12-15T00:00:00Z' }],
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    expect(document.body.querySelector('[data-testid="gitops-target-select"]')).not.toBeNull();
    expect(document.body.querySelector('input[placeholder*="UUID"]')).toBeNull();
    gitopsWrap.unmount();

    // 2. MaintenanceWindowModal uses EntityTargetSelect for node/cluster/deploy_app (zero raw UUID textbox)
    const mwWrap = mount(MaintenanceWindowModal, {
      props: { open: true, windowItem: null },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    const scopeSel = document.body.querySelector<HTMLSelectElement>('[data-testid="mw-scope-select"]')!;
    scopeSel.value = 'cluster';
    scopeSel.dispatchEvent(new Event('change'));
    await flushPromises();
    expect(document.body.querySelector('[data-testid="mw-target-select"]')).not.toBeNull();
    expect(document.body.querySelector('input[placeholder*="UUID"]')).toBeNull();
    mwWrap.unmount();

    // 3. PlaybookEditorDrawer uses EntityTargetSelect for node target & zero Policy UUID textbox
    const pbWrap = mount(PlaybookEditorDrawer, {
      props: { open: true, playbook: null, hosts: [makeHost()], policies: [] },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    expect(document.body.querySelector('[data-testid="playbook-target-node-select"]')).not.toBeNull();
    expect(document.body.querySelector('input[placeholder*="Policy UUID"]')).toBeNull();
    pbWrap.unmount();

    // 4. MemberIamPolicyDrawer renders EntityTargetSelect for node/cluster/deploy_app/db_connection
    const iamWrap = mount(MemberIamPolicyDrawer, {
      props: {
        open: true,
        member: {
          workspace_id: WS_A,
          user_id: USER_SCOPED,
          email: 'op@local',
          display_name: 'Operator',
          role: 'operator',
          totp_enabled: false,
          is_active: true,
          created_at: '2026-12-15T00:00:00Z',
        },
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    const kindTrigger = document.body.querySelector<HTMLElement>('[data-testid="iam-grant-kind-select"]')!;
    kindTrigger.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    await nextTick();
    const nodeOpt = Array.from(document.body.querySelectorAll<HTMLElement>('[role="option"]')).find((el) =>
      el.textContent?.toLowerCase().includes('node'),
    );
    nodeOpt?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    await flushPromises();
    expect(document.body.querySelector('[data-testid="iam-grant-target-select"]')).not.toBeNull();
    iamWrap.unmount();
  });

  it('Class 2 (UI v6 KpiTelemetryRibbon): BackupsView, AutomationView, GitHubHubView, and LogsView render flat KpiTelemetryRibbon', async () => {
    seedSession({ role: 'admin', wsId: WS_A });
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/api/v1/git-hub/providers') || url.includes('/api/v1/git-hub/traceability')) {
        return jsonRes({ data: { items: [], next_cursor: null }, meta: { request_id: 'r-gh' } });
      }
      if (url.includes('/api/v1/hosts')) return jsonRes({ data: [makeHost()], meta: { request_id: 'r-h' } });
      return jsonRes({ data: [], meta: { request_id: 'r-x', has_more: false } });
    });

    for (const [path, Comp] of [
      ['/backups?tab=snapshots', BackupsView],
      ['/automation?tab=playbooks', AutomationView],
      ['/github?tab=providers', GitHubHubView],
      ['/logs?tab=stream', LogsView],
    ] as const) {
      const router = createAppRouter(createMemoryHistory());
      await router.push(path);
      await router.isReady();
      const wrap = mount(Comp, { global: { plugins: [router, ui] } });
      await flushPromises();
      expect(wrap.find('[data-testid="kpi-telemetry-ribbon"]').exists()).toBe(true);
      wrap.unmount();
    }
  });

  it('Class 1 & 2 (P1 etcd + vault:<uuid> 4-Eyes parity): buildBackupPolicyEtcdUpsertApprovalPayload & BackupPolicyDrawer normalize vault refs and reject nil UUID', async () => {
    const validPubKey = 'a'.repeat(64);
    const upperVaultRef = `vault:${VAULT_SECRET_1.toUpperCase()}`;
    const nilVaultRef = `vault:${['00000000', '0000', '0000', '0000', '000000000000'].join('-')}`;

    const normalized = buildBackupPolicyEtcdUpsertApprovalPayload({
      node_id: NODE_1,
      policy_id: null,
      name: 'etcd-nightly',
      driver: STAGE9_BACKUP_DRIVER.ETCD,
      target_path_or_db: 'https://127.0.0.1:2379',
      secret_ref: upperVaultRef,
      x25519_public_key: validPubKey,
      dest_kind: STAGE9_BACKUP_DEST_KIND.S3_STANDARD,
      dest_uri: 's3://prod-etcd/snapshots',
      cron_expr: '0 2 * * *',
    });
    expect(normalized.secret_ref).toBe(`vault:${VAULT_SECRET_1}`);

    expect(() =>
      buildBackupPolicyEtcdUpsertApprovalPayload({
        node_id: NODE_1,
        policy_id: null,
        name: 'etcd-nil',
        driver: STAGE9_BACKUP_DRIVER.ETCD,
        target_path_or_db: 'https://127.0.0.1:2379',
        secret_ref: nilVaultRef,
        x25519_public_key: validPubKey,
        dest_kind: STAGE9_BACKUP_DEST_KIND.S3_STANDARD,
        dest_uri: 's3://prod-etcd/snapshots',
        cron_expr: '0 2 * * *',
      }),
    ).toThrow(/nil/i);

    // Real mounted BackupPolicyDrawer in Team 4-Eyes mode submits canonical vault:<uuid> payload to POST /api/v1/approvals
    seedSession({ role: 'admin', wsId: WS_A, governanceMode: GOVERNANCE_MODE.TEAM_FOUR_EYES });
    let capturedApprovalBody: Record<string, unknown> | null = null;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes('/api/v1/approvals') && method === 'POST') {
        capturedApprovalBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        return jsonRes({
          data: {
            id: PLAYBOOK_1,
            workspace_id: WS_A,
            action_kind: 'backup_policy.etcd_mutate',
            target_id: NODE_1,
            status: 'pending',
            requested_by: USER_ADMIN,
            created_at: '2026-12-15T00:00:00Z',
          },
          meta: { request_id: 'r-ap' },
        });
      }
      if (url.includes('/api/v1/vault/secrets')) {
        return jsonRes({
          data: [
            {
              id: VAULT_SECRET_1,
              secret_ref: `vault:${VAULT_SECRET_1}`,
              workspace_id: WS_A,
              name: 'etcd-s3-creds',
              secret_kind: VAULT_SECRET_KIND.S3_ACCESS_SECRET,
              scoped_node_id: NODE_1,
              key_version: 1,
              secret_hint: '****etcd',
              created_by: USER_ADMIN,
              created_at: '2026-12-15T00:00:00Z',
              updated_at: '2026-12-15T00:00:00Z',
            },
          ],
          meta: { request_id: 'r-v' },
        });
      }
      if (url.includes('/capability-leases')) {
        return jsonRes({ data: [], meta: { request_id: 'r-l' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wrap = mount(BackupPolicyDrawer, {
      props: { open: true, policy: null, hosts: [makeHost()] },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // Switch USelect driver to etcd
    const driverTrigger = document.body.querySelector<HTMLElement>('[data-testid="policy-driver-select"]')!;
    driverTrigger.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    await nextTick();
    const etcdOpt = Array.from(document.body.querySelectorAll<HTMLElement>('[role="option"]')).find((el) =>
      el.textContent?.toLowerCase().includes('etcd'),
    );
    expect(etcdOpt).toBeDefined();
    etcdOpt!.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    await flushPromises();

    // Fill required policy fields with vault:<uuid> secret + valid 64-hex public key
    const nameLabel = Array.from(document.body.querySelectorAll<HTMLLabelElement>('label')).find((l) =>
      l.textContent?.includes('Policy Name'),
    )!;
    const nameInput = document.getElementById(nameLabel.htmlFor) as HTMLInputElement;
    nameInput.value = 'etcd-vault-policy';
    nameInput.dispatchEvent(new Event('input'));

    const vaultSel = document.body.querySelector<HTMLSelectElement>('[data-testid="policy-secret-ref-select"]')!;
    vaultSel.value = `vault:${VAULT_SECRET_1}`;
    vaultSel.dispatchEvent(new Event('change'));

    const destLabel = Array.from(document.body.querySelectorAll<HTMLLabelElement>('label')).find((l) =>
      l.textContent?.includes('Destination URI'),
    )!;
    const destUriInput = document.getElementById(destLabel.htmlFor) as HTMLInputElement;
    destUriInput.value = 's3://prod-etcd/vault-snap';
    destUriInput.dispatchEvent(new Event('input'));

    const pubkeyInput = document.body.querySelector<HTMLInputElement>('[data-testid="policy-x25519-input"]')!;
    pubkeyInput.value = validPubKey;
    pubkeyInput.dispatchEvent(new Event('input'));
    await flushPromises();

    // FourEyesApprovalBar Request button must be enabled and submit canonical vault:<uuid> payload
    const fourEyesBar = document.body.querySelector('[data-testid="four-eyes-approval-bar"]');
    expect(fourEyesBar).not.toBeNull();
    const reqBtn = fourEyesBar!.querySelector<HTMLButtonElement>('.fe-request-row button')!;
    expect(reqBtn.disabled).toBe(false);
    reqBtn.click();
    await flushPromises();
    expect(capturedApprovalBody).not.toBeNull();
    expect((capturedApprovalBody as unknown as { action_kind: string; payload: Record<string, unknown> }).action_kind).toBe(
      'backup_policy.etcd_mutate',
    );
    expect(
      (capturedApprovalBody as unknown as { payload: Record<string, unknown> }).payload.secret_ref,
    ).toBe(`vault:${VAULT_SECRET_1}`);
    wrap.unmount();
  });

  it('Class 2 (P1 TotpEnrollModal LES-030 post-verify wipe): wipes secret_base32/otpauth_uri and hides .qr-stage after verify succeeds while keeping recovery codes visible', async () => {
    seedSession({ role: 'admin', wsId: WS_A });
    const uri = `otpauth://totp/k8sagents-rust:admin%40local?secret=${SYNTH_SECRET_B32}&issuer=k8sagents-rust`;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/api/v1/auth/totp/enroll')) {
        return jsonRes({
          data: {
            secret_base32: SYNTH_SECRET_B32,
            otpauth_uri: uri,
            recovery_codes: ['REC1-1111', 'REC2-2222'],
          },
          meta: { request_id: 'r-enr' },
        });
      }
      if (url.includes('/api/v1/auth/totp/verify')) {
        return jsonRes({ data: { totp_enabled: true }, meta: { request_id: 'r-ver' } });
      }
      return jsonRes({ data: {}, meta: { request_id: 'r-x' } });
    });

    const wrap = mount(TotpEnrollModal, {
      props: { open: true },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // Step 1: Confirm password
    const pwInput = document.body.querySelector<HTMLInputElement>('[data-testid="totp-current-password-input"]')!;
    pwInput.value = SYNTH_PW;
    pwInput.dispatchEvent(new Event('input'));
    await nextTick();
    document.body
      .querySelector<HTMLFormElement>('[data-testid="totp-password-step"]')!
      .dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    expect(document.body.querySelector('.qr-stage')).not.toBeNull();
    expect(document.body.querySelector('[data-testid="totp-qr-svg"]')).not.toBeNull();

    // Step 2: Submit 6-digit TOTP code -> verify succeeds
    const codeInput = document.body.querySelector<HTMLInputElement>('input[inputmode="numeric"]')!;
    codeInput.value = '654321';
    codeInput.dispatchEvent(new Event('input'));
    await nextTick();
    codeInput.closest('form')!.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();

    // QR stage + Base32 secret + otpauth URI MUST be wiped immediately while recovery codes stay visible
    expect(document.body.querySelector('.qr-stage')).toBeNull();
    expect(document.body.querySelector('[data-testid="totp-qr-svg"]')).toBeNull();
    expect(document.body.textContent).not.toContain(SYNTH_SECRET_B32);
    expect(document.body.textContent).not.toContain('otpauth://');
    expect(document.body.textContent).toContain('REC1-1111');
    wrap.unmount();
  });

  it('Class 2 (P1 LES-029 Scoped IAM Gating): CreateGitOpsWebhookModal and MemberIamPolicyDrawer fire 0 unauthorized catalog fetches', async () => {
    const requestedUrls: string[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      requestedUrls.push(url);
      if (url.includes('/api/v1/iam/members/')) {
        return jsonRes({ data: { custom_policy_only: false, roles: [], grants: [] }, meta: { request_id: 'r-iam' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    // 1. Scoped automation-only user opening CreateGitOpsWebhookModal -> 0 clusters/stacks calls
    seedSession({
      role: 'operator',
      userId: USER_SCOPED,
      wsId: WS_A,
      permissions: {
        workspace_id: WS_A,
        user_id: USER_SCOPED,
        base_role: 'operator',
        is_superadmin: false,
        custom_policy_only: true,
        api_key_max_role: null,
        allowed_cluster_ids: null,
        allowed_namespaces: null,
        assigned_roles: [],
        effective_capabilities: [CAPABILITY.AUTOMATION_READ, CAPABILITY.AUTOMATION_WRITE],
        grants: [
          { effect: GRANT_EFFECT.ALLOW, capability: CAPABILITY.AUTOMATION_READ, resource_kind: RESOURCE_KIND.WILDCARD, resource_id: null },
          { effect: GRANT_EFFECT.ALLOW, capability: CAPABILITY.AUTOMATION_WRITE, resource_kind: RESOURCE_KIND.WILDCARD, resource_id: null },
        ],
      },
    });
    const gitopsWrap = mount(CreateGitOpsWebhookModal, {
      props: {
        open: true,
        workspaceId: WS_A,
        playbooks: [{ id: PLAYBOOK_1, workspace_id: WS_A, name: 'PB1', trigger_kind: 'incident', trigger_filter: { cooldown_secs: 300 }, compiled_command: { kind: 'inspect_host', node_id: NODE_1 }, pre_approved: false, enabled: true, next_run_at: null, locked_until: null, last_triggered_at: null, created_at: '2026-12-15T00:00:00Z' }],
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    expect(requestedUrls.some((u) => u.includes('/api/v1/clusters'))).toBe(false);
    expect(requestedUrls.some((u) => u.includes('/api/v1/workloads/docker/stacks'))).toBe(false);
    gitopsWrap.unmount();

    // 2. Scoped IAM-only manager opening MemberIamPolicyDrawer -> 0 hosts/clusters/deploy/db/stacks calls
    requestedUrls.length = 0;
    seedSession({
      role: 'operator',
      userId: USER_SCOPED,
      wsId: WS_A,
      permissions: {
        workspace_id: WS_A,
        user_id: USER_SCOPED,
        base_role: 'operator',
        is_superadmin: false,
        custom_policy_only: true,
        api_key_max_role: null,
        allowed_cluster_ids: null,
        allowed_namespaces: null,
        assigned_roles: [],
        effective_capabilities: [CAPABILITY.IAM_MANAGE],
        grants: [
          { effect: GRANT_EFFECT.ALLOW, capability: CAPABILITY.IAM_MANAGE, resource_kind: RESOURCE_KIND.WILDCARD, resource_id: null },
        ],
      },
    });
    const iamWrap = mount(MemberIamPolicyDrawer, {
      props: {
        open: true,
        member: {
          workspace_id: WS_A,
          user_id: USER_SCOPED,
          email: 'scoped@local',
          display_name: 'Scoped',
          role: 'operator',
          totp_enabled: false,
          is_active: true,
          created_at: '2026-12-15T00:00:00Z',
        },
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    expect(requestedUrls.some((u) => u.includes('/api/v1/hosts'))).toBe(false);
    expect(requestedUrls.some((u) => u.includes('/api/v1/clusters'))).toBe(false);
    expect(requestedUrls.some((u) => u.includes('/api/v1/deploy/apps'))).toBe(false);
    expect(requestedUrls.some((u) => u.includes('/api/v1/db-ops/connections'))).toBe(false);
    expect(requestedUrls.some((u) => u.includes('/api/v1/workloads/docker/stacks'))).toBe(false);
    iamWrap.unmount();
  });

  it('Class 1 & 2 (P1 BaseIcon mappings & P2 DbConnectionModal 4-Eyes stale ticket reset): maps download/shield icons and clears approval UUID on readOnlyOnly toggle', async () => {
    for (const iconName of ['download', 'shield-check', 'shield-alert'] as const) {
      const iconWrap = mount(BaseIcon, { props: { name: iconName } });
      expect(iconWrap.find('svg').exists()).toBe(true);
      expect(iconWrap.html()).not.toContain('lucide:circle');
      iconWrap.unmount();
    }

    seedSession({ role: 'admin', wsId: WS_A, governanceMode: GOVERNANCE_MODE.TEAM_FOUR_EYES });
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(jsonRes({ data: [], meta: { request_id: 'r-v' } }));
    const wrap = mount(DbConnectionModal, {
      props: { open: true, connection: null, hosts: [makeHost()] },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    const ticketInput = document.body.querySelector<HTMLInputElement>('[data-testid="db-conn-approval-input"]');
    expect(ticketInput).not.toBeNull();
    ticketInput!.value = PLAYBOOK_1;
    ticketInput!.dispatchEvent(new Event('input'));
    await nextTick();
    expect(ticketInput!.value).toBe(PLAYBOOK_1);
    // Toggling Read-Write (Governed) mutates 4-Eyes payload -> must clear stale approvalRequestId immediately
    document.body.querySelector<HTMLButtonElement>('[data-testid="db-mode-readwrite"]')!.click();
    await nextTick();
    expect(ticketInput!.value).toBe('');
    wrap.unmount();
  });
});
