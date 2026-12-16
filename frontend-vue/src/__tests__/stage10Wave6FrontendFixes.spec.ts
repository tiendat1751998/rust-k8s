import { nextTick } from 'vue';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import ui from '@nuxt/ui/vue-plugin';
import {
  ACTION_HOST_CAPABILITY_LEASE_GRANT,
  NODE_LEASE_CAPABILITY,
} from '@/api/approvals';
import { addWorkspaceMember, removeWorkspaceMember } from '@/api/settings';
import type { WorkloadsListResponse, WorkloadSummary } from '@/api/workloads';
import { createAppRouter } from '@/router';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore, type WorkspaceRole } from '@/stores/authStore';
import AgentLeaseQuickBar from '@/components/common/AgentLeaseQuickBar.vue';
import RbacAccessTab from '@/components/settings/RbacAccessTab.vue';
import BackupsView from '@/views/BackupsView.vue';
import WorkloadsView from '@/views/WorkloadsView.vue';

const WS_A = '10600001-1111-4111-8111-111111111101';
const WS_B = '10600002-2222-4222-8222-222222222202';
const NODE_1 = '10600010-1111-4111-8111-111111111110';
const NODE_2 = '10600011-1111-4111-8111-111111111111';
const USER_ADMIN = '10600020-1111-4111-8111-111111111120';
const USER_OP = '10600021-1111-4111-8111-111111111121';
const USER_TARGET = '10600022-1111-4111-8111-111111111122';
const LEASE_1 = '10600030-1111-4111-8111-111111111130';

const SYNTH_JWT = ['jwt', 'wave106', 'session'].join('-');
const SYNTH_LOCAL_PW = ['synth', 'local', 'member', 'pass', '106'].join('-');
const SYNTH_SHORT_PW = ['too', 'short'].join('-');

function jsonRes(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function seedSession(role: WorkspaceRole = 'admin', wsId = WS_A, isSuperadmin = false): void {
  const auth = useAuthStore();
  auth.setSession(SYNTH_JWT, {
    id: role === 'admin' ? USER_ADMIN : USER_OP,
    email: `${role}@local`,
    display_name: role === 'admin' ? 'Workspace Admin' : 'Workspace Operator',
    role,
    workspace_id: wsId,
    totp_enabled: true,
    is_superadmin: isSuperadmin,
    governance_mode: 'solo_devops',
    workspaces: [
      { id: WS_A, name: 'Prod Ops', role, governance_mode: 'solo_devops' },
      { id: WS_B, name: 'Staging Ops', role, governance_mode: 'solo_devops' },
    ],
  });
  auth.setPermissions(null);
}

function makeDockerWorkload(overrides: Partial<WorkloadSummary> = {}): WorkloadSummary {
  return {
    id: `container:${NODE_1}:abcdef0123456789`,
    runtime: 'docker',
    kind: 'Container',
    name: 'healthy-api-gateway',
    namespace: null,
    cluster_id: null,
    node_id: NODE_1,
    node_name: 'edge-docker-01',
    image: 'nginx:1.27-alpine',
    status: 'running',
    replicas_desired: 1,
    replicas_ready: 1,
    created_at: '2026-12-15T10:00:00Z',
    ...overrides,
  };
}

describe('Stage 10 Wave 10.6 — Frontend Fixes & UX Polish', () => {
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

  it('Class 1 (settings.ts API helpers): addWorkspaceMember sends display_name + password and removeWorkspaceMember appends purge_orphan_user=true when requested', async () => {
    seedSession('admin');
    const calls: { url: string; method: string; body: Record<string, unknown> | null }[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : null;
      calls.push({ url, method, body });
      if (method === 'POST' && url.endsWith('/api/v1/workspaces/members')) {
        return jsonRes(
          {
            data: {
              workspace_id: WS_A,
              user_id: USER_TARGET,
              email: String(body?.email ?? ''),
              display_name: String(body?.display_name ?? 'New User'),
              role: String(body?.role ?? 'operator'),
              totp_enabled: false,
              is_active: true,
              created_at: '2026-12-15T12:00:00Z',
            },
            meta: { request_id: 'r-add' },
          },
          201,
        );
      }
      if (method === 'DELETE' && url.includes(`/api/v1/workspaces/members/${USER_TARGET}`)) {
        const purge = url.includes('purge_orphan_user=true');
        return jsonRes({
          data: {
            user_id: USER_TARGET,
            removed: true,
            revoked_sessions: 2,
            user_purged: purge,
            user_deactivated: false,
          },
          meta: { request_id: 'r-del' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    await addWorkspaceMember({
      email: 'new-op@local',
      role: 'operator',
      display_name: 'New Operator',
      password: SYNTH_LOCAL_PW,
    });
    expect(calls[0]?.body).toEqual({
      email: 'new-op@local',
      role: 'operator',
      display_name: 'New Operator',
      password: SYNTH_LOCAL_PW,
    });

    const plainDel = await removeWorkspaceMember(USER_TARGET);
    expect(calls[1]?.url).toBe(`/api/v1/workspaces/members/${USER_TARGET}`);
    expect(plainDel.data.removed).toBe(true);
    expect(plainDel.data.user_purged).toBe(false);

    const purgeDel = await removeWorkspaceMember(USER_TARGET, { purgeOrphanUser: true });
    expect(calls[2]?.url).toBe(`/api/v1/workspaces/members/${USER_TARGET}?purge_orphan_user=true`);
    expect(purgeDel.data.removed).toBe(true);
    expect(purgeDel.data.user_purged).toBe(true);
    expect(purgeDel.data.user_deactivated).toBe(false);
  });

  it('Class 1 & 2 (RbacAccessTab.vue): Superadmin provisions local user with Display Name + Initial Password (maxlength 120/128), rejects < 12 chars client-side, clears password immediately after submit/failure/workspace switch, and hides fields from non-superadmin Workspace Admins & Operators', async () => {
    seedSession('admin', WS_A, true);
    const submittedBodies: Record<string, unknown>[] = [];
    let failNextAdd = false;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.endsWith('/api/v1/workspaces/members') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        submittedBodies.push(body);
        if (failNextAdd) {
          failNextAdd = false;
          return jsonRes(
            { error: { code: 'CONFLICT', message: 'User already exists', request_id: 'r-err' } },
            409,
          );
        }
        return jsonRes(
          {
            data: {
              workspace_id: WS_A,
              user_id: USER_TARGET,
              email: String(body.email ?? ''),
              display_name: String(body.display_name ?? 'Provisioned User'),
              role: String(body.role ?? 'operator'),
              totp_enabled: false,
              is_active: true,
              created_at: '2026-12-15T12:00:00Z',
            },
            meta: { request_id: 'r-add-ok' },
          },
          201,
        );
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wrap = mount(RbacAccessTab, {
      props: { members: [], apiKeys: [], loading: false, error: null },
      global: { plugins: [ui] },
    });
    await flushPromises();

    // Open Add Member form as Platform Superadmin
    await wrap.find('[data-testid="add-member-toggle-btn"]').trigger('click');
    await nextTick();

    const nameInput = wrap.find('[data-testid="rbac-add-display-name"]');
    const pwInput = wrap.find('[data-testid="rbac-add-password"]');
    expect(nameInput.exists()).toBe(true);
    expect(nameInput.attributes('maxlength')).toBe('120');
    expect(pwInput.exists()).toBe(true);
    expect(pwInput.attributes('type')).toBe('password');
    expect(pwInput.attributes('autocomplete')).toBe('new-password');
    expect(pwInput.attributes('maxlength')).toBe('128');

    // Adversarial Class 2: < 12 char password rejected client-side with zero network calls
    await wrap.find('[data-testid="member-email-input"]').setValue('shortpw@local');
    await nameInput.setValue('Short Pw User');
    await pwInput.setValue(SYNTH_SHORT_PW);
    await nextTick();

    const errEl = wrap.find('[data-testid="rbac-add-password-error"]');
    expect(errEl.exists()).toBe(true);
    expect(errEl.text()).toContain('12');
    expect(pwInput.attributes('aria-invalid')).toBe('true');
    const submitBtn = wrap.find<HTMLButtonElement>('[data-testid="member-submit-form"] button[type="submit"]');
    expect(submitBtn.element.disabled).toBe(true);

    await wrap.find('[data-testid="member-submit-form"]').trigger('submit');
    await flushPromises();
    expect(submittedBodies).toHaveLength(0);

    // Valid >= 12 char password submits display_name (trimmed) + password and clears immediately
    await nameInput.setValue('  Jane SRE  ');
    await pwInput.setValue(SYNTH_LOCAL_PW);
    await nextTick();
    expect(wrap.find('[data-testid="rbac-add-password-error"]').exists()).toBe(false);
    expect(submitBtn.element.disabled).toBe(false);

    await wrap.find('[data-testid="member-submit-form"]').trigger('submit');
    await flushPromises();

    expect(submittedBodies).toHaveLength(1);
    expect(submittedBodies[0]).toEqual({
      email: 'shortpw@local',
      role: 'operator',
      display_name: 'Jane SRE',
      password: SYNTH_LOCAL_PW,
    });
    expect(wrap.emitted('reload')).toHaveLength(1);

    // Re-open Add Member: draft password and display name MUST be empty
    await wrap.find('[data-testid="add-member-toggle-btn"]').trigger('click');
    await nextTick();
    expect((wrap.find('[data-testid="rbac-add-password"]').element as HTMLInputElement).value).toBe('');
    expect((wrap.find('[data-testid="rbac-add-display-name"]').element as HTMLInputElement).value).toBe('');

    // Failure path still wipes password & display name in finally
    failNextAdd = true;
    await wrap.find('[data-testid="member-email-input"]').setValue('conflict@local');
    await wrap.find('[data-testid="rbac-add-display-name"]').setValue('Conflict User');
    await wrap.find('[data-testid="rbac-add-password"]').setValue(SYNTH_LOCAL_PW);
    await wrap.find('[data-testid="member-submit-form"]').trigger('submit');
    await flushPromises();
    expect((wrap.find('[data-testid="rbac-add-password"]').element as HTMLInputElement).value).toBe('');
    expect((wrap.find('[data-testid="rbac-add-display-name"]').element as HTMLInputElement).value).toBe('');

    // Workspace switch wipes any in-progress password draft (LES-030)
    await wrap.find('[data-testid="rbac-add-password"]').setValue(SYNTH_LOCAL_PW);
    useAuthStore().setWorkspaceId(WS_B);
    await nextTick();
    expect(wrap.find('[data-testid="member-submit-form"]').exists()).toBe(false);
    await wrap.find('[data-testid="add-member-toggle-btn"]').trigger('click');
    await nextTick();
    expect((wrap.find('[data-testid="rbac-add-password"]').element as HTMLInputElement).value).toBe('');

    // Switching to Invite mode hides local user provisioning fields
    await wrap.find('[data-testid="invite-member-toggle-btn"]').trigger('click');
    await nextTick();
    expect(wrap.find('[data-testid="rbac-add-display-name"]').exists()).toBe(false);
    expect(wrap.find('[data-testid="rbac-add-password"]').exists()).toBe(false);
    wrap.unmount();

    // Non-superadmin Workspace Admin MUST NOT see Display Name or Initial Password fields (Security P1-1)
    seedSession('admin', WS_A, false);
    const wsAdminWrap = mount(RbacAccessTab, {
      props: { members: [], apiKeys: [], loading: false, error: null },
      global: { plugins: [ui] },
    });
    await flushPromises();
    await wsAdminWrap.find('[data-testid="add-member-toggle-btn"]').trigger('click');
    await nextTick();
    expect(wsAdminWrap.find('[data-testid="rbac-add-display-name"]').exists()).toBe(false);
    expect(wsAdminWrap.find('[data-testid="rbac-add-password"]').exists()).toBe(false);
    expect(wsAdminWrap.find('[data-testid="member-submit-form"]').text()).toContain('Existing User Email');
    wsAdminWrap.unmount();

    // Non-admin Operator MUST NOT see Display Name or Initial Password fields
    seedSession('operator', WS_A, false);
    const opWrap = mount(RbacAccessTab, {
      props: { members: [], apiKeys: [], loading: false, error: null },
      global: { plugins: [ui] },
    });
    await flushPromises();
    await opWrap.find('[data-testid="add-member-toggle-btn"]').trigger('click');
    await nextTick();
    expect(opWrap.find('[data-testid="rbac-add-display-name"]').exists()).toBe(false);
    expect(opWrap.find('[data-testid="rbac-add-password"]').exists()).toBe(false);
    opWrap.unmount();
  });

  it('Class 3 (AgentLeaseQuickBar sibling sync): granting or revoking in instance #1 automatically updates sibling instance #2 for the same nodeId without redundant self-fetch or cross-node chatter', async () => {
    seedSession('admin');
    const app = useAppStore();
    let activeLeaseNode1: Record<string, unknown> | null = null;
    let getCountNode1 = 0;
    let getCountNode2 = 0;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.endsWith(`/api/v1/hosts/${NODE_1}/capability-leases`) && method === 'GET') {
        getCountNode1 += 1;
        return jsonRes({
          data: {
            node_id: NODE_1,
            active_lease: activeLeaseNode1,
            history: activeLeaseNode1 ? [activeLeaseNode1] : [],
          },
          meta: { request_id: 'r-lget-1' },
        });
      }
      if (url.endsWith(`/api/v1/hosts/${NODE_2}/capability-leases`) && method === 'GET') {
        getCountNode2 += 1;
        return jsonRes({
          data: { node_id: NODE_2, active_lease: null, history: [] },
          meta: { request_id: 'r-lget-2' },
        });
      }
      if (url.endsWith(`/api/v1/hosts/${NODE_1}/capability-leases`) && method === 'PUT') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        activeLeaseNode1 = {
          id: LEASE_1,
          workspace_id: WS_A,
          node_id: NODE_1,
          capabilities: body.capabilities,
          lease_mode: body.lease_mode,
          reason: body.reason,
          granted_by: USER_ADMIN,
          issued_at: new Date().toISOString(),
          expires_at: new Date(Date.now() + body.ttl_secs * 1000).toISOString(),
          revoked_at: null,
          lease_seq: 7,
          active: true,
        };
        return jsonRes({ data: activeLeaseNode1, meta: { request_id: 'r-lput' } });
      }
      if (url.includes(`/api/v1/hosts/${NODE_1}/capability-leases/`) && method === 'DELETE') {
        activeLeaseNode1 = null;
        return jsonRes({
          data: { id: LEASE_1, node_id: NODE_1, revoked: true },
          meta: { request_id: 'r-ldel' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const barA = mount(AgentLeaseQuickBar, {
      props: {
        nodeId: NODE_1,
        hostname: 'k8smater',
        requiredCapabilities: [NODE_LEASE_CAPABILITY.K8S_CONTROL_PLANE_RESCUE],
        testId: 'lease-bar-a',
      },
      global: { plugins: [ui] },
    });
    const barB = mount(AgentLeaseQuickBar, {
      props: {
        nodeId: NODE_1,
        hostname: 'k8smater',
        requiredCapabilities: [NODE_LEASE_CAPABILITY.K8S_CONTROL_PLANE_RESCUE],
        testId: 'lease-bar-b',
      },
      global: { plugins: [ui] },
    });
    const barOther = mount(AgentLeaseQuickBar, {
      props: {
        nodeId: NODE_2,
        hostname: 'worker-02',
        testId: 'lease-bar-other',
      },
      global: { plugins: [ui] },
    });
    await flushPromises();

    expect(getCountNode1).toBe(2);
    expect(getCountNode2).toBe(1);
    expect(barA.text()).toContain('No active capability lease');
    expect(barB.text()).toContain('No active capability lease');

    // Grant lease in barA -> barB MUST refresh automatically; barA skips redundant self GET; barOther untouched
    await barA.find('[data-testid="lease-grant-jit-btn"]').trigger('click');
    await nextTick();
    await barA.find('[data-testid="lease-reason-input"]').setValue('Sync sibling bars');
    const grantClick = barA.find('[data-testid="lease-submit-btn"]').trigger('click');
    await nextTick();
    expect(app.stepUpPrompt?.action).toBe(ACTION_HOST_CAPABILITY_LEASE_GRANT);
    app.confirmSoloDirect();
    await grantClick;
    await flushPromises();

    expect(barA.text()).toContain('#7');
    expect(barB.text()).toContain('#7');
    expect(barB.text()).toContain('JIT Lease');
    expect(getCountNode1).toBe(3); // +1 for barB only (0 redundant self-fetch on barA)
    expect(getCountNode2).toBe(1); // 0 cross-node fetches

    // Revoke lease in barB -> barA MUST refresh automatically; barB skips redundant self GET
    const revokeClick = barB.find('[data-testid="lease-revoke-btn"]').trigger('click');
    await nextTick();
    app.confirmSoloDirect();
    await revokeClick;
    await flushPromises();

    expect(barB.text()).toContain('No active capability lease');
    expect(barA.text()).toContain('No active capability lease');
    expect(getCountNode1).toBe(4); // +1 for barA only
    expect(getCountNode2).toBe(1);

    barA.unmount();
    barB.unmount();
    barOther.unmount();
  });

  it('Class 1 & 2 (WorkloadsView warnings + BackupsView Vault-first policies empty state): renders non-blocking amber warnings alongside healthy rows and Vault-first backup policy copy', async () => {
    seedSession('admin');
    const router = createAppRouter(createMemoryHistory());
    await router.push('/workloads?tab=containers');
    await router.isReady();

    const workloadsPayload: WorkloadsListResponse = {
      k8s_configured: true,
      items: [makeDockerWorkload()],
      warnings: ['k8s: cluster prod-k8s timed out after 5s; showing healthy Docker & Swarm rows'],
    };

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/api/v1/workloads')) {
        return jsonRes({ data: workloadsPayload, meta: { request_id: 'r-wl' } });
      }
      if (url.includes('/api/v1/backups/runs')) {
        return jsonRes({ data: [], meta: { request_id: 'r-br', has_more: false } });
      }
      if (url.includes('/api/v1/backups/policies')) {
        return jsonRes({ data: [], meta: { request_id: 'r-bp', has_more: false } });
      }
      if (url.includes('/api/v1/backups/storage/summary')) {
        return jsonRes({
          data: { total_bytes_compressed: 0, destinations: [], last_verified_at: null },
          meta: { request_id: 'r-bs' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wlWrap = mount(WorkloadsView, {
      global: { plugins: [router, ui] },
    });
    await flushPromises();

    const warnBanner = wlWrap.find('[data-testid="workloads-runtime-warnings"]');
    expect(warnBanner.exists()).toBe(true);
    expect(warnBanner.text()).toContain('k8s: cluster prod-k8s timed out after 5s');
    expect(wlWrap.find('.alert-banner').exists()).toBe(false);
    expect(wlWrap.text()).toContain('healthy-api-gateway');
    wlWrap.unmount();

    // /backups?tab=policies empty state uses Zero-SSH Vault copy (zero env:* dead-end)
    await router.push('/backups?tab=policies');
    await router.isReady();
    const backupsWrap = mount(BackupsView, {
      global: { plugins: [router, ui] },
    });
    await flushPromises();

    expect(backupsWrap.text()).toContain(
      'Create encrypted backup policies using Zero-SSH Vault secrets (vault:*) and X25519 recipient keys.',
    );
    expect(backupsWrap.text()).not.toContain('env:*');
    backupsWrap.unmount();
  });
});
