import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { nextTick } from 'vue';
import ui from '@nuxt/ui/vue-plugin';
import {
  buildPgPromoteApprovalHelper,
  isPgReplicationSnapshot,
  isPromotePgStandbyResult,
  promotePgHaCluster,
  validateMaxLagBytes,
  validatePgClusterName,
  validatePgDataDir,
  validatePgDsnSecretRef,
  validatePgStandbyNodeIds,
  validatePromoteWaitSecs,
  type PgHaClusterDto,
} from '@/api/pgHa';
import { createAppRouter } from '@/router';
import { useAuthStore } from '@/stores/authStore';
import AppShell from '@/components/layout/AppShell.vue';
import HostsView from '@/views/HostsView.vue';
import PgHaTab from '@/components/hosts/PgHaTab.vue';
import PgHaClusterModal from '@/components/hosts/PgHaClusterModal.vue';
import PromotePgStandbyModal from '@/components/hosts/PromotePgStandbyModal.vue';

const WS_ID = 'aaaaaaaa-1111-2222-3333-444444444444';
const NODE_PRIMARY = '11111111-1111-2222-3333-444444444441';
const NODE_STANDBY_1 = '11111111-1111-2222-3333-444444444442';
const NODE_STANDBY_2 = '11111111-1111-2222-3333-444444444443';
const PG_CLUSTER_ID = '22222222-1111-2222-3333-444444444441';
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

const makeHost = (id: string, hostname: string, online = true) => ({
  id,
  workspace_id: WS_ID,
  cluster_id: null,
  hostname,
  runtime_kind: 'bare_metal' as const,
  status: (online ? 'online' : 'offline') as 'online' | 'offline',
  agent_version: '0.5.0',
  os_arch: 'linux/amd64',
  host_shell_enabled: false,
  last_heartbeat_at: online ? '2026-12-03T04:00:00Z' : null,
  checked_at: online ? '2026-12-03T04:00:00Z' : null,
  metadata: {},
  tunnel_connected: online,
  tunnel_rtt_ms: online ? 3 : null,
  dropped_logs_total: 0,
  created_at: '2026-12-03T00:00:00Z',
  updated_at: '2026-12-03T04:00:00Z',
});

const makePgHaCluster = (overrides: Partial<PgHaClusterDto> = {}): PgHaClusterDto => ({
  id: PG_CLUSTER_ID,
  workspace_id: WS_ID,
  name: 'prod-orders-pg',
  primary_node_id: NODE_PRIMARY,
  primary_hostname: 'pg-primary-01',
  standby_node_ids: [NODE_STANDBY_1],
  dsn_secret_ref: 'env:PG_HA_ADMIN_DSN',
  pg_data_dir: '/var/lib/postgresql/16/main',
  max_lag_bytes: 16_777_216,
  status: 'healthy',
  last_telemetry: {
    is_in_recovery: false,
    pg_version: '16.4',
    current_or_receive_lsn: '0/3000148',
    replay_lsn: '0/3000148',
    replay_lag_bytes: 0,
    wal_receiver_status: null,
    replicas: [
      {
        application_name: 'pg-standby-01',
        client_addr: '10.10.2.12',
        state: 'streaming',
        sync_state: 'async',
        replay_lag_bytes: 0,
      },
    ],
    captured_at: '2026-12-03T04:00:00Z',
  },
  last_error: null,
  locked_until: null,
  checked_at: '2026-12-03T04:00:00Z',
  created_at: '2026-12-03T01:00:00Z',
  updated_at: '2026-12-03T04:00:00Z',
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

describe('Stage 3 M6-C PostgreSQL HA & Guarded Standby Promotion', () => {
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

  it('Class 1: validates PG HA cluster inputs (rejecting raw DSNs & traversal PGDATA), guards telemetry types, and matches Rust 4-Eyes canonical JSON', async () => {
    expect(validatePgClusterName('')).not.toBeNull();
    expect(validatePgClusterName('prod-orders-pg')).toBeNull();

    const badPlainDsn = ['postgres://user', 'secret@host:5432/db'].join(':');
    expect(validatePgDsnSecretRef(badPlainDsn)).not.toBeNull();
    expect(validatePgDsnSecretRef('env:lower_case')).not.toBeNull();
    expect(validatePgDsnSecretRef('env:PG_HA_PROD_DSN')).toBeNull();

    expect(validatePgDataDir('relative/pgdata')).not.toBeNull();
    expect(validatePgDataDir('/var/lib/../secret')).not.toBeNull();
    expect(validatePgDataDir('/var/lib/postgresql/16/main')).toBeNull();
    expect(validatePgDataDir('')).toBeNull();

    expect(validatePgStandbyNodeIds(NODE_PRIMARY, [NODE_PRIMARY])).not.toBeNull();
    expect(validatePgStandbyNodeIds(NODE_PRIMARY, [NODE_STANDBY_1, NODE_STANDBY_1])).not.toBeNull();
    expect(validatePgStandbyNodeIds(NODE_PRIMARY, [NODE_STANDBY_1, NODE_STANDBY_2])).toBeNull();

    expect(validateMaxLagBytes(-1)).not.toBeNull();
    expect(validateMaxLagBytes(16_777_216)).toBeNull();
    expect(validatePromoteWaitSecs(4)).not.toBeNull();
    expect(validatePromoteWaitSecs(121)).not.toBeNull();
    expect(validatePromoteWaitSecs(30)).toBeNull();

    const helper = buildPgPromoteApprovalHelper(
      makePgHaCluster({ pg_data_dir: null }),
      NODE_STANDBY_1,
    );
    expect(helper.action_kind).toBe('pg.promote');
    expect(helper.target_id).toBe(PG_CLUSTER_ID);
    expect(helper.canonical_json).toBe(
      JSON.stringify({
        cluster_id: PG_CLUSTER_ID,
        dsn_secret_ref: 'env:PG_HA_ADMIN_DSN',
        pg_data_dir: null,
        standby_node_id: NODE_STANDBY_1,
      }),
    );

    const snap = makePgHaCluster().last_telemetry;
    expect(isPgReplicationSnapshot(snap)).toBe(true);
    expect(isPromotePgStandbyResult(snap)).toBe(false);

    await expect(
      promotePgHaCluster(PG_CLUSTER_ID, { standby_node_id: NODE_STANDBY_1, wait_secs: 30 }, 'not-uuid'),
    ).rejects.toMatchObject({ code: 'INVALID_INPUT' });
  });

  it('Class 2 & 3: /hosts normalizes ?tab=inventory -> hosts, switches to ?tab=pg-ha, handles empty/error/retry, and refreshes Inspect telemetry without duplicate requests', async () => {
    useAuthStore().setSession('jwt-op', makeUser('operator'));
    const router = createAppRouter(createMemoryHistory());
    await router.push('/hosts?tab=inventory');
    await router.isReady();

    let listAttempts = 0;
    let resolveInspect!: (value: Response) => void;
    let inspectCalls = 0;
    const clustersData: PgHaClusterDto[] = [makePgHaCluster()];

    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.includes('/api/v1/hosts/pg-ha/') && url.endsWith('/inspect') && method === 'POST') {
        inspectCalls += 1;
        return new Promise<Response>((resolve) => {
          resolveInspect = resolve;
        });
      }
      if (url.endsWith('/api/v1/hosts/pg-ha') && method === 'GET') {
        listAttempts += 1;
        if (listAttempts === 1) {
          return Promise.resolve(
            jsonRes({ error: { code: 'INTERNAL_ERROR', message: 'pg-ha query timeout', request_id: 'r-err' } }, 500),
          );
        }
        return Promise.resolve(jsonRes({ data: clustersData, meta: { request_id: 'r-ok' } }));
      }
      if (url.includes('/api/v1/hosts')) {
        return Promise.resolve(
          jsonRes({
            data: [
              makeHost(NODE_PRIMARY, 'pg-primary-01'),
              makeHost(NODE_STANDBY_1, 'pg-standby-01'),
              makeHost(NODE_STANDBY_2, 'pg-standby-02'),
            ],
            meta: { request_id: 'r-h' },
          }),
        );
      }
      if (url.includes('/api/v1/clusters')) {
        return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-c' } }));
      }
      return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-x' } }));
    });

    const wrapper = mount(HostsView, { global: { plugins: [router, ui] }, attachTo: document.body });
    await flushPromises();

    // ?tab=inventory normalized cleanly and UI v6 primary tab bar has 3 operational views
    expect(router.currentRoute.value.query.tab).toBe('hosts');
    const roleTabs = wrapper.findAll('[role="tab"]');
    expect(roleTabs.map((t) => t.text())).toHaveLength(3);
    expect(wrapper.find('[data-testid="hosts-view-inventory"]').exists()).toBe(false);

    // Switch to Clusters & PG HA -> PostgreSQL HA sub-view
    await roleTabs[1].trigger('click');
    await flushPromises();
    await wrapper.find('[data-testid="hosts-subtab-pg-ha"]').trigger('click');
    await flushPromises();

    // First PG HA load fails -> alert banner + Retry restores list
    expect(wrapper.find('[role="alert"]').text()).toContain('pg-ha query timeout');
    await wrapper.find('[data-testid="pg-ha-retry-btn"]').trigger('click');
    await flushPromises();
    expect(wrapper.text()).toContain('prod-orders-pg');
    expect(wrapper.text()).toContain('0/3000148');

    // Operator cannot see Create Cluster or Promote buttons, CAN click Inspect (double-click locked)
    expect(wrapper.find('[data-testid="pg-ha-create-btn"]').exists()).toBe(false);
    expect(wrapper.find(`[data-testid="pg-ha-promote-${PG_CLUSTER_ID}"]`).exists()).toBe(false);

    const inspectBtn = wrapper.find(`[data-testid="pg-ha-inspect-${PG_CLUSTER_ID}"]`);
    await inspectBtn.trigger('click');
    await inspectBtn.trigger('click');
    expect(inspectCalls).toBe(1);

    resolveInspect(
      jsonRes({
        data: makePgHaCluster({
          status: 'degraded',
          last_telemetry: {
            is_in_recovery: false,
            pg_version: '16.4',
            current_or_receive_lsn: '0/3000900',
            replay_lsn: '0/3000148',
            replay_lag_bytes: 33_554_432,
            wal_receiver_status: 'streaming',
            replicas: [
              {
                application_name: 'pg-standby-01',
                client_addr: '10.10.2.12',
                state: 'streaming',
                sync_state: 'async',
                replay_lag_bytes: 33_554_432,
              },
            ],
            captured_at: '2026-12-03T04:05:00Z',
          },
        }),
        meta: { request_id: 'r-insp' },
      }),
    );
    await flushPromises();
    expect(wrapper.text()).toContain('0/3000900');
    expect(wrapper.text()).toContain('32.0 MiB');
    wrapper.unmount();
  });

  it('Class 2 & 3: PgHaClusterModal enforces env:* ref & Step-Up pg.create_cluster, and PromotePgStandbyModal requires 4-Eyes UUID + z-100 below StepUpTotpModal z-[140] + preserves input on 409 Conflict', async () => {
    useAuthStore().setSession('jwt-adm', makeUser('admin'));
    const router = createAppRouter(createMemoryHistory());
    await router.push('/hosts?tab=pg-ha');
    await router.isReady();

    let clusters: PgHaClusterDto[] = [];
    const stepUpPayloads: Record<string, unknown>[] = [];
    const promoteCalls: { headers: Headers; body: Record<string, unknown> }[] = [];
    const createBodies: Record<string, unknown>[] = [];
    const approvalPayloads: Record<string, unknown>[] = [];
    let failFirstPromote409 = true;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const headers = new Headers(init?.headers);

      if (url.includes('/api/v1/auth/step-up') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        stepUpPayloads.push(body);
        return jsonRes({ data: { step_up_token: `sup-${body.action}` }, meta: { request_id: 'r-su' } });
      }
      if (url.endsWith('/api/v1/approvals') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        approvalPayloads.push(body);
        return jsonRes({ data: { id: APPROVAL_UUID, status: 'pending' }, meta: { request_id: 'r-apr' } }, 201);
      }
      if (url.endsWith('/api/v1/hosts/pg-ha') && method === 'POST') {
        expect(headers.get('X-Step-Up-Token')).toBe('sup-pg.create_cluster');
        const body = JSON.parse(String(init?.body ?? '{}'));
        createBodies.push(body);
        const created = makePgHaCluster({
          name: body.name,
          primary_node_id: body.primary_node_id,
          standby_node_ids: body.standby_node_ids,
          dsn_secret_ref: body.dsn_secret_ref,
          pg_data_dir: body.pg_data_dir,
          max_lag_bytes: body.max_lag_bytes,
        });
        clusters = [created];
        return jsonRes({ data: created, meta: { request_id: 'r-create' } }, 201);
      }
      if (url.endsWith(`/api/v1/hosts/pg-ha/${PG_CLUSTER_ID}/promote`) && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        promoteCalls.push({ headers, body });
        if (failFirstPromote409) {
          failFirstPromote409 = false;
          return jsonRes(
            {
              error: {
                code: 'CONFLICT',
                message: 'PG HA cluster failover lock is currently active',
                request_id: 'r-409',
              },
            },
            409,
          );
        }
        const promoted = makePgHaCluster({
          primary_node_id: NODE_STANDBY_1,
          primary_hostname: 'pg-standby-01',
          standby_node_ids: [NODE_PRIMARY],
          status: 'healthy',
          locked_until: null,
          last_telemetry: {
            promoted: true,
            post_promote_in_recovery: false,
            timeline_or_lsn: '0/40000A0',
            message: 'Standby promoted cleanly to read-write primary.',
          },
        });
        clusters = [promoted];
        return jsonRes({ data: promoted, meta: { request_id: 'r-prom' } });
      }
      if (url.endsWith('/api/v1/hosts/pg-ha') && method === 'GET') {
        return jsonRes({ data: clusters, meta: { request_id: 'r-list' } });
      }
      if (url.includes('/api/v1/hosts')) {
        return jsonRes({
          data: [
            makeHost(NODE_PRIMARY, 'pg-primary-01'),
            makeHost(NODE_STANDBY_1, 'pg-standby-01'),
            makeHost(NODE_STANDBY_2, 'pg-standby-02'),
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
    await flushPromises();

    // Empty state renders Create CTA
    expect(shell.text()).toContain('No PostgreSQL HA clusters');
    await shell.find('[data-testid="pg-ha-create-btn"]').trigger('click');
    await nextTick();

    const clusterForm = document.body.querySelector<HTMLFormElement>('[data-testid="pg-ha-cluster-form"]');
    expect(clusterForm).not.toBeNull();

    // Raw plaintext DSN blocks submission
    setDomInput('[data-testid="pg-ha-name-input"]', 'prod-orders-pg');
    setDomInput('[data-testid="pg-ha-dsn-input"]', ['postgres://admin', 'plain@10.0.0.1:5432/app'].join(':'));
    await nextTick();
    expect(
      document.body.querySelector<HTMLButtonElement>('[data-testid="pg-ha-cluster-submit"]')?.disabled,
    ).toBe(true);

    // Fix to env:PG_HA_ADMIN_DSN, pick primary & standby, submit with Step-Up
    setDomInput('[data-testid="pg-ha-dsn-input"]', 'env:PG_HA_ADMIN_DSN');
    const standbyCheck = document.body.querySelector<HTMLInputElement>(
      `[data-testid="pg-ha-standby-${NODE_STANDBY_1}"]`,
    );
    expect(standbyCheck).not.toBeNull();
    if (standbyCheck) {
      standbyCheck.checked = true;
      standbyCheck.dispatchEvent(new Event('change', { bubbles: true }));
    }
    await nextTick();

    clusterForm?.dispatchEvent(new Event('submit', { cancelable: true }));
    await submitStepUpOtp('111222');

    expect(stepUpPayloads[0]).toEqual({
      totp_code: '111222',
      action: 'pg.create_cluster',
      target_id: 'prod-orders-pg',
    });
    expect(createBodies[0]).toMatchObject({
      name: 'prod-orders-pg',
      primary_node_id: NODE_PRIMARY,
      standby_node_ids: [NODE_STANDBY_1],
      dsn_secret_ref: 'env:PG_HA_ADMIN_DSN',
    });
    expect(shell.text()).toContain('prod-orders-pg');

    // Open PromotePgStandbyModal -> verify split-brain warning, canonical JSON helper, z-100 < z-[140], and mandatory UUID
    await shell.find(`[data-testid="pg-ha-promote-${PG_CLUSTER_ID}"]`).trigger('click');
    await nextTick();
    const promoteDialog = document.body.querySelector('[data-testid="pg-ha-promote-dialog"]');
    expect(promoteDialog).not.toBeNull();
    expect(promoteDialog?.textContent?.toLowerCase()).toContain('split-brain');
    expect(promoteDialog?.className).toContain('z-100');

    const submitPromoteBtn = document.body.querySelector<HTMLButtonElement>('[data-testid="pg-ha-promote-submit"]');
    expect(submitPromoteBtn?.disabled).toBe(true);

    // Show canonical 4-Eyes JSON helper & queue 4-Eyes approval via POST /api/v1/approvals
    document.body.querySelector<HTMLButtonElement>('[data-testid="pg-ha-toggle-approval-helper"]')?.click();
    await nextTick();
    expect(document.body.querySelector('[data-testid="pg-ha-approval-helper"]')?.textContent).toContain(
      '"standby_node_id"',
    );
    document.body.querySelector<HTMLButtonElement>('[data-testid="pg-ha-queue-approval-btn"]')?.click();
    await flushPromises();
    expect(approvalPayloads[0]).toMatchObject({
      action_kind: 'pg.promote',
      target_id: PG_CLUSTER_ID,
    });
    expect(
      document.body.querySelector<HTMLInputElement>('[data-testid="pg-ha-approval-id-input"]')?.value,
    ).toBe(APPROVAL_UUID);

    setDomInput('[data-testid="pg-ha-wait-input"]', '45');
    await nextTick();
    expect(submitPromoteBtn?.disabled).toBe(false);

    document.body
      .querySelector<HTMLFormElement>('[data-testid="pg-ha-promote-form"]')
      ?.dispatchEvent(new Event('submit', { cancelable: true }));
    await nextTick();
    const stepUpBackdrop = document.body.querySelector<HTMLElement>('.stepup-backdrop');
    expect(stepUpBackdrop?.className).toContain('z-[140]');
    // Escape cancels StepUpTotpModal while keeping PromotePgStandbyModal open underneath
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    await flushPromises();
    expect(document.body.querySelector('.stepup-backdrop')).toBeNull();
    expect(document.body.querySelector('[data-testid="pg-ha-promote-dialog"]')).not.toBeNull();
    document.body
      .querySelector<HTMLFormElement>('[data-testid="pg-ha-promote-form"]')
      ?.dispatchEvent(new Event('submit', { cancelable: true }));
    await nextTick();
    await submitStepUpOtp('333444');

    // First promote returns 409 Conflict -> modal remains open preserving 4-Eyes UUID + wait_secs
    expect(promoteDialog?.querySelector('[role="alert"]')?.textContent).toContain('failover lock');
    expect(
      document.body.querySelector<HTMLInputElement>('[data-testid="pg-ha-approval-id-input"]')?.value,
    ).toBe(APPROVAL_UUID);
    expect(document.body.querySelector<HTMLInputElement>('[data-testid="pg-ha-wait-input"]')?.value).toBe('45');

    // Retry succeeds -> updates primary to pg-standby-01 & renders PromotePgStandbyResult
    document.body
      .querySelector<HTMLFormElement>('[data-testid="pg-ha-promote-form"]')
      ?.dispatchEvent(new Event('submit', { cancelable: true }));
    await submitStepUpOtp('555666');

    expect(promoteCalls[1].headers.get('X-Approval-Request-Id')).toBe(APPROVAL_UUID);
    expect(promoteCalls[1].headers.get('X-Step-Up-Token')).toBe('sup-pg.promote');
    expect(promoteCalls[1].body).toEqual({ standby_node_id: NODE_STANDBY_1, wait_secs: 45 });
    expect(stepUpPayloads.at(-1)).toEqual({
      totp_code: '555666',
      action: 'pg.promote',
      target_id: PG_CLUSTER_ID,
    });
    expect(shell.text()).toContain('pg-standby-01');
    expect(shell.text()).toContain('0/40000A0');
    shell.unmount();
  });

  it('Class 3: HostsView aborts in-flight listPgHaClusters fetch on unmount and PgHaClusterModal clears dirty inputs on workspace change', async () => {
    useAuthStore().setSession('jwt-adm', makeUser('admin'));
    const router = createAppRouter(createMemoryHistory());
    await router.push('/hosts?tab=pg-ha');
    await router.isReady();

    let pgHaSignal: AbortSignal | undefined;
    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = String(input);
      if (url.endsWith('/api/v1/hosts/pg-ha')) {
        pgHaSignal = init?.signal as AbortSignal | undefined;
        return new Promise<Response>(() => undefined);
      }
      if (url.includes('/api/v1/hosts')) {
        return Promise.resolve(jsonRes({ data: [makeHost(NODE_PRIMARY, 'pg-primary-01')], meta: { request_id: 'r-h' } }));
      }
      if (url.includes('/api/v1/clusters')) {
        return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-c' } }));
      }
      return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-x' } }));
    });

    const hostsWrap = mount(HostsView, { global: { plugins: [router, ui] }, attachTo: document.body });
    await flushPromises();
    expect(pgHaSignal).toBeDefined();
    expect(pgHaSignal?.aborted).toBe(false);
    hostsWrap.unmount();
    expect(pgHaSignal?.aborted).toBe(true);

    const tabWrap = mount(PgHaTab, {
      props: {
        clusters: [],
        hosts: [makeHost(NODE_PRIMARY, 'pg-primary-01')],
        loading: true,
        error: null,
        busyId: null,
        isAdmin: true,
        isOperatorOrHigher: true,
      },
      global: { plugins: [ui] },
    });
    expect(tabWrap.find('.skeleton-card').exists() || tabWrap.findAll('[data-slot="skeleton"], .animate-pulse').length > 0).toBe(true);
    tabWrap.unmount();

    // Direct PgHaClusterModal mount checks workspace reset & prop sync
    const modalWrap = mount(PgHaClusterModal, {
      props: {
        open: true,
        editing: null,
        hosts: [makeHost(NODE_PRIMARY, 'pg-primary-01'), makeHost(NODE_STANDBY_1, 'pg-standby-01')],
        workspaceId: WS_ID,
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await nextTick();
    setDomInput('[data-testid="pg-ha-name-input"]', 'dirty-cluster');
    await modalWrap.setProps({ workspaceId: 'bbbbbbbb-1111-2222-3333-444444444444' });
    await nextTick();
    expect(document.body.querySelector<HTMLInputElement>('[data-testid="pg-ha-name-input"]')?.value).toBe('');
    modalWrap.unmount();

    const directPromote = mount(PromotePgStandbyModal, {
      props: {
        open: true,
        cluster: makePgHaCluster(),
        hosts: [makeHost(NODE_PRIMARY, 'pg-primary-01'), makeHost(NODE_STANDBY_1, 'pg-standby-01')],
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await nextTick();
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    expect(directPromote.emitted('close')).toHaveLength(1);
    directPromote.unmount();
  });

  it('Class 2 & 3: edits PG HA cluster via PUT (pg.update_cluster), deletes via DELETE (pg.delete_cluster), and respects PgHaClusterModal Escape guard', async () => {
    useAuthStore().setSession('jwt-adm', makeUser('admin'));
    const router = createAppRouter(createMemoryHistory());
    await router.push('/hosts?tab=pg-ha');
    await router.isReady();

    let clusters: PgHaClusterDto[] = [makePgHaCluster()];
    const stepUpPayloads: Record<string, unknown>[] = [];
    const updateCalls: { headers: Headers; body: Record<string, unknown> }[] = [];
    const deleteHeaders: Headers[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const headers = new Headers(init?.headers);

      if (url.includes('/api/v1/auth/step-up') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        stepUpPayloads.push(body);
        return jsonRes({ data: { step_up_token: `sup-${body.action}` }, meta: { request_id: 'r-su' } });
      }
      if (url.endsWith(`/api/v1/hosts/pg-ha/${PG_CLUSTER_ID}`) && method === 'PUT') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        updateCalls.push({ headers, body });
        const updated = makePgHaCluster({
          name: body.name,
          max_lag_bytes: body.max_lag_bytes,
          dsn_secret_ref: body.dsn_secret_ref,
        });
        clusters = [updated];
        return jsonRes({ data: updated, meta: { request_id: 'r-put' } });
      }
      if (url.endsWith(`/api/v1/hosts/pg-ha/${PG_CLUSTER_ID}`) && method === 'DELETE') {
        deleteHeaders.push(headers);
        clusters = [];
        return jsonRes({ data: { deleted: true, id: PG_CLUSTER_ID }, meta: { request_id: 'r-del' } });
      }
      if (url.endsWith('/api/v1/hosts/pg-ha') && method === 'GET') {
        return jsonRes({ data: clusters, meta: { request_id: 'r-list' } });
      }
      if (url.includes('/api/v1/hosts')) {
        return jsonRes({
          data: [makeHost(NODE_PRIMARY, 'pg-primary-01'), makeHost(NODE_STANDBY_1, 'pg-standby-01')],
          meta: { request_id: 'r-h' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const shell = mount(AppShell, { global: { plugins: [router, ui] }, attachTo: document.body });
    await flushPromises();

    // Open row dropdown -> Edit Cluster
    const moreBtn = shell.find(`[data-testid="pg-ha-more-${PG_CLUSTER_ID}"]`);
    moreBtn.element.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    await flushPromises();
    await nextTick();
    const editItem = Array.from(document.body.querySelectorAll<HTMLElement>('[role="menuitem"]')).find((el) =>
      el.textContent?.includes('Edit Cluster'),
    );
    expect(editItem).toBeDefined();
    editItem?.click();
    await nextTick();

    expect(document.body.querySelector('[data-testid="pg-ha-cluster-dialog"]')).not.toBeNull();
    setDomInput('[data-testid="pg-ha-name-input"]', 'prod-orders-pg-v2');
    setDomInput('[data-testid="pg-ha-maxlag-input"]', '8388608');
    await nextTick();
    document.body
      .querySelector<HTMLFormElement>('[data-testid="pg-ha-cluster-form"]')
      ?.dispatchEvent(new Event('submit', { cancelable: true }));
    await submitStepUpOtp('222333');

    expect(stepUpPayloads[0]).toEqual({
      totp_code: '222333',
      action: 'pg.update_cluster',
      target_id: PG_CLUSTER_ID,
    });
    expect(updateCalls[0].headers.get('X-Step-Up-Token')).toBe('sup-pg.update_cluster');
    expect(updateCalls[0].body).toMatchObject({
      name: 'prod-orders-pg-v2',
      max_lag_bytes: 8_388_608,
    });
    expect(shell.text()).toContain('prod-orders-pg-v2');

    // Escape closes PgHaClusterModal cleanly when reopened & idle
    moreBtn.element.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    await flushPromises();
    await nextTick();
    Array.from(document.body.querySelectorAll<HTMLElement>('[role="menuitem"]'))
      .find((el) => el.textContent?.includes('Edit Cluster'))
      ?.click();
    await nextTick();
    expect(document.body.querySelector('[data-testid="pg-ha-cluster-dialog"]')).not.toBeNull();
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    await nextTick();
    expect(document.body.querySelector('[data-testid="pg-ha-cluster-dialog"]')).toBeNull();

    // Open row dropdown -> Delete Cluster -> Step-Up pg.delete_cluster
    moreBtn.element.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    await flushPromises();
    await nextTick();
    const deleteItem = Array.from(document.body.querySelectorAll<HTMLElement>('[role="menuitem"]')).find((el) =>
      el.textContent?.includes('Delete Cluster'),
    );
    expect(deleteItem).toBeDefined();
    deleteItem?.click();
    await submitStepUpOtp('444555');

    expect(stepUpPayloads[1]).toEqual({
      totp_code: '444555',
      action: 'pg.delete_cluster',
      target_id: PG_CLUSTER_ID,
    });
    expect(deleteHeaders[0].get('X-Step-Up-Token')).toBe('sup-pg.delete_cluster');
    expect(shell.text()).toContain('No PostgreSQL HA clusters configured');
    shell.unmount();
  });
});
