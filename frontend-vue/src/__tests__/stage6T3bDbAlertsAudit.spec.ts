import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { nextTick } from 'vue';
import ui from '@nuxt/ui/vue-plugin';
import { GOVERNANCE_MODE, SOLO_DIRECT_CONFIRMATION_TOKEN } from '@/api/governance';
import {
  ACTION_DB_CONN_DUMP,
  ACTION_DB_REDIS_MUTATE,
  ACTION_DB_RESTORE_COMMIT,
  ACTION_DB_SESSION_SIGNAL,
  DB_ACCESS_MODE,
  DB_CONN_STATUS,
  DB_ENGINE,
  DB_RESTORE_CHUNK_BYTES,
  DB_TLS_MODE,
  MAX_DB_RESTORE_BYTES,
  PG_SESSION_SIGNAL,
  REDIS_KEY_TYPE,
  REDIS_MUTATE_ACTION,
  buildHostDbRestoreCommitApprovalPayload,
  buildHostDbSessionSignalApprovalPayload,
  buildHostDbStreamDumpApprovalPayload,
  buildHostRedisMutateApprovalPayload,
  buildRfc4180Csv,
  buildTableJsonExport,
  computeDbTargetSha256,
  computeUtf8Sha256Hex,
  dbConnectionToTargetShaInput,
  parseRedisDbIndex,
  validateRestoreFile,
  type DbConnectionDto,
} from '@/api/dbOps';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore, type AuthUserProfile } from '@/stores/authStore';
import {
  ALERT_METRICS,
  HTTP_PROBE_METHOD,
  MUTE_DURATION,
  muteAlertRule,
  validateUptimeProbeUrl,
  type HttpUptimeProbeDto,
} from '@/api/alerts';
import {
  AUDIT_EXPORT_FORMAT,
  CHANNEL_KIND,
  SMTP_TLS_MODE,
  buildAuditExportUrl,
  validateDiscordWebhookUrl,
  validateSlackWebhookUrl,
  validateSmtpConfig,
  type AuditEventDto,
  type WorkspaceSettingsDto,
} from '@/api/settings';
import DbWorkbenchDrawer from '@/components/backups/DbWorkbenchDrawer.vue';
import PgTableExplorer from '@/components/backups/db/PgTableExplorer.vue';
import PgActivityPanel from '@/components/backups/db/PgActivityPanel.vue';
import PgRestoreModal from '@/components/backups/db/PgRestoreModal.vue';
import RedisKeyBrowser from '@/components/backups/db/RedisKeyBrowser.vue';
import AlertRuleModal from '@/components/alerts/AlertRuleModal.vue';
import AlertRulesTab from '@/components/alerts/AlertRulesTab.vue';
import HttpUptimeProbesPanel from '@/components/alerts/HttpUptimeProbesPanel.vue';
import ChannelsTab from '@/components/settings/ChannelsTab.vue';
import AuditDiffDrawer from '@/components/settings/AuditDiffDrawer.vue';
import SettingsView from '@/views/SettingsView.vue';
import { createMemoryHistory } from 'vue-router';
import { createAppRouter } from '@/router';

const WS_ID = '6111aaaa-2222-4333-8444-555555555501';
const NODE_ID = '6222bbbb-2222-4333-8444-555555555501';
const PG_CONN_ID = '6333cccc-2222-4333-8444-555555555501';
const REDIS_CONN_ID = '6333cccc-2222-4333-8444-555555555502';
const RESTORE_UUID = '6444dddd-2222-4333-8444-555555555501';
const APPROVAL_UUID = '6555eeee-2222-4333-8444-555555555501';
const TARGET_SHA_HEX = 'b'.repeat(64);

const jsonRes = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });

function makeProfile(overrides: Partial<AuthUserProfile> = {}): AuthUserProfile {
  const role = overrides.role ?? 'admin';
  const governance_mode = overrides.governance_mode ?? GOVERNANCE_MODE.SOLO_DEVOPS;
  return {
    id: 'u-t3b-admin',
    email: 'ops@example.com',
    display_name: 'Ops Admin',
    role,
    workspace_id: WS_ID,
    totp_enabled: overrides.totp_enabled ?? false,
    is_superadmin: false,
    governance_mode,
    active_admin_count: governance_mode === GOVERNANCE_MODE.SOLO_DEVOPS ? 1 : 2,
    require_mfa: false,
    workspaces: [
      {
        id: WS_ID,
        slug: 'prod',
        name: 'Prod Ops',
        role,
        governance_mode,
        active_admin_count: governance_mode === GOVERNANCE_MODE.SOLO_DEVOPS ? 1 : 2,
        require_mfa: false,
      },
    ],
    ...overrides,
  };
}

function makePgConn(overrides: Partial<DbConnectionDto> = {}): DbConnectionDto {
  return {
    id: PG_CONN_ID,
    workspace_id: WS_ID,
    node_id: NODE_ID,
    name: 'prod-pg16',
    db_engine: DB_ENGINE.POSTGRES,
    access_mode: DB_ACCESS_MODE.DOCKER_CONTAINER,
    container_name: 'postgres_db',
    host: '127.0.0.1',
    port: 5432,
    database_name: 'app_prod',
    username: 'postgres',
    has_password: true,
    password_key_version: 1,
    tls_mode: DB_TLS_MODE.PREFER,
    read_only_only: true,
    last_inspected_at: '2026-12-11T06:00:00Z',
    last_status: DB_CONN_STATUS.HEALTHY,
    last_error: null,
    created_by: 'u-t3b-admin',
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-11T06:00:00Z',
    ...overrides,
  };
}

function makeRedisConn(overrides: Partial<DbConnectionDto> = {}): DbConnectionDto {
  return {
    id: REDIS_CONN_ID,
    workspace_id: WS_ID,
    node_id: NODE_ID,
    name: 'prod-redis8',
    db_engine: DB_ENGINE.REDIS,
    access_mode: DB_ACCESS_MODE.HOST_TCP,
    container_name: null,
    host: '127.0.0.1',
    port: 6379,
    database_name: '0',
    username: null,
    has_password: true,
    password_key_version: 1,
    tls_mode: DB_TLS_MODE.DISABLE,
    read_only_only: true,
    last_inspected_at: '2026-12-11T06:00:00Z',
    last_status: DB_CONN_STATUS.HEALTHY,
    last_error: null,
    created_by: 'u-t3b-admin',
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-11T06:00:00Z',
    ...overrides,
  };
}

describe('Stage 6 Track 3B Wave 3B-4 — DB Workbench, 11-Metric Alerts/Uptime/Channels & Audit Diff', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    useAuthStore().setSession('jwt-t3b-wave4', makeProfile());
    document.body.innerHTML = '';
  });

  afterEach(() => {
    vi.restoreAllMocks();
    document.body.innerHTML = '';
  });

  it('T3B-1: exports RFC 4180 CSV with OWASP formula neutralization, JSON safely, validates restore bounds & canonical 4-Eyes builders', async () => {
    const csv = buildRfc4180Csv(
      ['id', 'note', 'empty', 'formula'],
      [
        ['1', 'plain', null, '=SUM(A1:A2)'],
        ['2', 'contains, comma & "quote"\nnewline', 'ok', '+cmd|calc'],
        ['3', '-neg', '@at', '\ttab'],
      ],
    );
    expect(csv).toBe(
      "id,note,empty,formula\r\n1,plain,,'=SUM(A1:A2)\r\n2,\"contains, comma & \"\"quote\"\"\nnewline\",ok,'+cmd|calc\r\n3,'-neg,'@at,'\ttab\r\n",
    );

    const json = JSON.parse(
      buildTableJsonExport(['id', 'note'], [['1', null], ['2', 'hello']]),
    ) as Array<Record<string, string | null>>;
    expect(json).toEqual([
      { id: '1', note: null },
      { id: '2', note: 'hello' },
    ]);

    expect(validateRestoreFile({ name: 'backup.sql.gz', size: 1024 })).toBeNull();
    expect(validateRestoreFile({ name: 'dump.gz', size: MAX_DB_RESTORE_BYTES })).toBeNull();
    expect(validateRestoreFile({ name: 'dump.sql', size: 1024 })).toMatch(/\.sql\.gz/i);
    expect(validateRestoreFile({ name: 'empty.sql.gz', size: 0 })).toMatch(/empty/i);
    expect(validateRestoreFile({ name: 'huge.sql.gz', size: MAX_DB_RESTORE_BYTES + 1 })).toMatch(/256 MiB/i);

    expect(parseRedisDbIndex('0')).toBe(0);
    expect(parseRedisDbIndex('15')).toBe(15);
    expect(parseRedisDbIndex('16')).toBeNull();
    expect(parseRedisDbIndex('app_prod')).toBeNull();

    const pgConn = makePgConn();
    const pgTargetSha = await computeDbTargetSha256(dbConnectionToTargetShaInput(pgConn));
    const redisTargetSha = await computeDbTargetSha256(dbConnectionToTargetShaInput(makeRedisConn()));

    expect(buildHostDbStreamDumpApprovalPayload(pgConn, pgTargetSha)).toEqual({
      node_id: NODE_ID,
      connection_id: PG_CONN_ID,
      database: 'app_prod',
      access_mode: DB_ACCESS_MODE.DOCKER_CONTAINER,
      target_sha256: pgTargetSha,
    });
    expect(buildHostDbSessionSignalApprovalPayload(pgConn, 8812, PG_SESSION_SIGNAL.CANCEL, pgTargetSha)).toEqual({
      node_id: NODE_ID,
      database: 'app_prod',
      pid: 8812,
      signal: PG_SESSION_SIGNAL.CANCEL,
      target_sha256: pgTargetSha,
    });
    expect(
      buildHostDbRestoreCommitApprovalPayload({
        node_id: NODE_ID,
        restore_id: RESTORE_UUID,
        target_sha256: TARGET_SHA_HEX,
        expected_sha256: 'a'.repeat(64),
        timeout_secs: 300,
      }),
    ).toEqual({
      node_id: NODE_ID,
      restore_id: RESTORE_UUID,
      target_sha256: TARGET_SHA_HEX,
      expected_sha256: 'a'.repeat(64),
      timeout_secs: 300,
    });
    expect(
      buildHostRedisMutateApprovalPayload({
        node_id: NODE_ID,
        redis_db: 0,
        key: 'feature:flag',
        action: REDIS_MUTATE_ACTION.DELETE,
        value_sha256: 'ignored',
        ttl_secs: 60,
        target_sha256: redisTargetSha,
      }),
    ).toEqual({
      node_id: NODE_ID,
      redis_db: 0,
      key: 'feature:flag',
      action: REDIS_MUTATE_ACTION.DELETE,
      value_sha256: null,
      ttl_secs: null,
      target_sha256: redisTargetSha,
    });
  });

  it('T3B-2: PgTableExplorer lists tables, inspects schema/indexes/paginated data, and exports CSV & JSON', async () => {
    const createObjUrl = vi.fn(() => 'blob:pg-export');
    const revokeObjUrl = vi.fn();
    Object.defineProperty(globalThis.URL, 'createObjectURL', { value: createObjUrl, configurable: true });
    Object.defineProperty(globalThis.URL, 'revokeObjectURL', { value: revokeObjUrl, configurable: true });
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});

    const inspectBodies: Array<Record<string, unknown>> = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith(`/api/v1/hosts/${NODE_ID}/db/tables`)) {
        return jsonRes({
          data: {
            database: 'app_prod',
            schemas: ['public', 'audit'],
            tables: [
              { schema: 'public', name: 'orders', table_type: 'BASE TABLE', row_estimate: 500, total_bytes: 65536, index_bytes: 16384 },
              { schema: 'audit', name: 'events', table_type: 'BASE TABLE', row_estimate: 90, total_bytes: 8192, index_bytes: 4096 },
            ],
            truncated: false,
            duration_ms: 12,
          },
          meta: { request_id: 'tbl-1' },
        });
      }
      if (url.endsWith(`/api/v1/hosts/${NODE_ID}/db/tables/inspect`)) {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        inspectBodies.push(body);
        return jsonRes({
          data: {
            schema: 'public',
            table: 'orders',
            row_estimate: 500,
            total_bytes: 65536,
            index_bytes: 16384,
            columns: [
              { name: 'id', data_type: 'uuid', nullable: false, default_expr: 'gen_random_uuid()', is_primary_key: true },
              { name: 'note', data_type: 'text', nullable: true, default_expr: null, is_primary_key: false },
            ],
            indexes: [
              { name: 'orders_pkey', is_unique: true, is_primary: true, definition: 'CREATE UNIQUE INDEX orders_pkey ON public.orders (id)', size_bytes: 16384 },
            ],
            preview_columns: ['id', 'note'],
            preview_rows: [['ord-1', 'priority, "rush"'], ['ord-2', null]],
            preview_truncated: true,
            duration_ms: 15,
          },
          meta: { request_id: 'tbl-2' },
        });
      }
      return jsonRes({ data: {}, meta: { request_id: 'x' } });
    });

    const wrapper = mount(PgTableExplorer, {
      props: { connection: makePgConn() },
      global: { plugins: [ui] },
    });
    await flushPromises();

    expect(wrapper.text()).toContain('public.orders');
    expect(wrapper.text()).toContain('audit.events');

    // Click table to inspect
    await wrapper.find('[data-testid="pg-table-item-public.orders"]').trigger('click');
    await flushPromises();
    expect(inspectBodies[0]).toMatchObject({
      connection_id: PG_CONN_ID,
      schema: 'public',
      table: 'orders',
      preview_limit: 50,
      preview_offset: 0,
    });
    expect(wrapper.text()).toContain('gen_random_uuid()');

    // Indexes tab
    await wrapper.find('[data-testid="pg-detail-tab-indexes"]').trigger('click');
    await nextTick();
    expect(wrapper.text()).toContain('orders_pkey');

    // Data Preview tab + Next Page + Export CSV & JSON
    await wrapper.find('[data-testid="pg-detail-tab-preview"]').trigger('click');
    await nextTick();
    expect(wrapper.text()).toContain('ord-1');
    expect(wrapper.text()).toContain('NULL');

    await wrapper.find('[data-testid="pg-export-csv-btn"]').trigger('click');
    await wrapper.find('[data-testid="pg-export-json-btn"]').trigger('click');
    expect(createObjUrl).toHaveBeenCalledTimes(2);
    expect(revokeObjUrl).toHaveBeenCalledTimes(2);

    await wrapper.find('[data-testid="pg-preview-next-btn"]').trigger('click');
    await flushPromises();
    expect(inspectBodies[1]).toMatchObject({ preview_offset: 50 });

    wrapper.unmount();
  });

  it('T3B-3: PgActivityPanel toggles include_idle, signals with db_ops.session.signal + node:pid target + 4-Eyes payload, and surfaces AGENT_ALLOW_DB_MUTATIONS guidance', async () => {
    const appStore = useAppStore();
    const stepUpSpy = vi.spyOn(appStore, 'requestStepUp').mockResolvedValue(SOLO_DIRECT_CONFIRMATION_TOKEN);

    const activityBodies: Array<Record<string, unknown>> = [];
    const signalBodies: Array<Record<string, unknown>> = [];
    const approvalBodies: Array<Record<string, unknown>> = [];
    let failMutationsDisabled = false;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.includes('/api/v1/approvals') && (init?.method ?? 'GET').toUpperCase() === 'GET') {
        return jsonRes({ data: [], meta: { request_id: 'ap-list' } });
      }
      if (url.endsWith('/api/v1/approvals') && (init?.method ?? 'GET').toUpperCase() === 'POST') {
        approvalBodies.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>);
        return jsonRes({ data: { id: APPROVAL_UUID, status: 'pending' }, meta: { request_id: 'ap-sig' } }, 201);
      }
      if (url.endsWith(`/api/v1/hosts/${NODE_ID}/db/activity`)) {
        activityBodies.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>);
        return jsonRes({
          data: {
            sessions: [
              {
                pid: 8812,
                username: 'app_svc',
                database: 'app_prod',
                application_name: 'worker',
                client_addr: '10.0.0.5',
                state: 'active',
                wait_event_type: 'Lock',
                wait_event: 'relation',
                duration_ms: 4200,
                query_preview: 'UPDATE orders SET status = $1',
                is_current_backend: false,
              },
              {
                pid: 8813,
                username: 'postgres',
                database: 'app_prod',
                application_name: 'k8s-agent',
                client_addr: null,
                state: 'active',
                wait_event_type: null,
                wait_event: null,
                duration_ms: 2,
                query_preview: 'SELECT * FROM pg_stat_activity',
                is_current_backend: true,
              },
            ],
            truncated: false,
            captured_at: '2026-12-11T06:30:00Z',
            duration_ms: 9,
          },
          meta: { request_id: 'act-1' },
        });
      }
      if (url.endsWith(`/api/v1/hosts/${NODE_ID}/db/activity/signal`)) {
        signalBodies.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>);
        if (failMutationsDisabled) {
          return jsonRes(
            {
              error: {
                code: 'FORBIDDEN',
                message: 'Database mutations are disabled on node (AGENT_ALLOW_DB_MUTATIONS=false)',
                request_id: 'act-err',
              },
            },
            403,
          );
        }
        return jsonRes({
          data: { pid: 8812, signal: PG_SESSION_SIGNAL.CANCEL, signaled: true, message: 'pg_cancel_backend returned true' },
          meta: { request_id: 'sig-1' },
        });
      }
      return jsonRes({ data: {}, meta: { request_id: 'x' } });
    });

    const wrapper = mount(PgActivityPanel, {
      props: { connection: makePgConn(), isAdmin: true },
      global: { plugins: [ui] },
    });
    await flushPromises();

    expect(wrapper.text()).toContain('8812');
    expect(wrapper.find('[data-testid="pg-signal-cancel-8813"]').exists()).toBe(false);

    // Toggle include_idle
    const idleToggle = wrapper.find<HTMLInputElement>('[data-testid="pg-include-idle-toggle"]');
    await idleToggle.setValue(true);
    await flushPromises();
    expect(activityBodies.at(-1)).toMatchObject({ connection_id: PG_CONN_ID, include_idle: true });

    // Cancel Query: verifies exact ACTION_DB_SESSION_SIGNAL & node_id:pid target binding
    await wrapper.find('[data-testid="pg-signal-cancel-8812"]').trigger('click');
    await flushPromises();
    expect(stepUpSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        action: ACTION_DB_SESSION_SIGNAL,
        targetId: `${NODE_ID}:8812`,
      }),
    );
    expect(signalBodies[0]).toMatchObject({
      connection_id: PG_CONN_ID,
      pid: 8812,
      signal: PG_SESSION_SIGNAL.CANCEL,
    });
    expect(wrapper.text()).toContain('pg_cancel_backend returned true');

    // Fail-closed DB mutations disabled surfaces Zero-SSH AgentLeaseQuickBar (zero SSH env guidance)
    failMutationsDisabled = true;
    await wrapper.find('[data-testid="pg-signal-terminate-8812"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="db-mutations-disabled-hint"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="pg-activity-lease-bar"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="db-mutations-disabled-hint"]').text()).not.toContain('AGENT_ALLOW_DB_MUTATIONS=true');

    // Team 4-Eyes mode: verify exact action_kind, target_id, and canonical payload
    const expectedPgTargetSha = await computeDbTargetSha256(dbConnectionToTargetShaInput(makePgConn()));
    useAuthStore().setSession('jwt-t3b-team', makeProfile({ governance_mode: GOVERNANCE_MODE.TEAM_FOUR_EYES }));
    await nextTick();
    await wrapper.find('[data-testid="pg-signal-terminate-8812"]').trigger('click');
    await flushPromises();
    await wrapper.find('[data-testid="four-eyes-request-btn"]').trigger('click');
    await flushPromises();
    expect(approvalBodies[0]).toMatchObject({
      action_kind: ACTION_DB_SESSION_SIGNAL,
      target_id: `${NODE_ID}:8812`,
      payload: {
        node_id: NODE_ID,
        database: 'app_prod',
        pid: 8812,
        signal: PG_SESSION_SIGNAL.TERMINATE,
        target_sha256: expectedPgTargetSha,
      },
    });

    wrapper.unmount();
  });

  it('T3B-4: PgRestoreModal runs 2-phase chunked restore (server restore_id/target_sha256, fresh commit step-up, clean commit body, Team 4-Eyes, abort on error/close)', async () => {
    const appStore = useAppStore();
    const stepUpSpy = vi.spyOn(appStore, 'requestStepUp').mockResolvedValue(SOLO_DIRECT_CONFIRMATION_TOKEN);

    const calledPaths: string[] = [];
    const beginBodies: Array<Record<string, unknown>> = [];
    const commitBodies: Array<Record<string, unknown>> = [];
    const commitHeaders: Headers[] = [];
    const approvalBodies: Array<Record<string, unknown>> = [];
    let failSecondChunk = false;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      calledPaths.push(url);
      if (url.includes('/api/v1/approvals') && (init?.method ?? 'GET').toUpperCase() === 'GET') {
        return jsonRes({ data: [], meta: { request_id: 'ap-list' } });
      }
      if (url.endsWith('/api/v1/approvals') && (init?.method ?? 'GET').toUpperCase() === 'POST') {
        approvalBodies.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>);
        return jsonRes({ data: { id: APPROVAL_UUID, status: 'pending' }, meta: { request_id: 'ap-res' } }, 201);
      }
      if (url.endsWith(`/api/v1/hosts/${NODE_ID}/db/restore/begin`)) {
        beginBodies.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>);
        return jsonRes({
          data: {
            restore_id: RESTORE_UUID,
            target_sha256: TARGET_SHA_HEX,
            bytes_received: 0,
            total_expected_bytes: DB_RESTORE_CHUNK_BYTES + 128,
            expires_at: '2026-12-11T07:00:00Z',
          },
          meta: { request_id: 'rb-1' },
        });
      }
      if (url.endsWith(`/api/v1/hosts/${NODE_ID}/db/restore/chunk`)) {
        const chunkCalls = calledPaths.filter((p) => p.endsWith('/restore/chunk')).length;
        if (failSecondChunk && chunkCalls === 2) {
          return jsonRes(
            { error: { code: 'INTERNAL_ERROR', message: 'disk full during chunk write', request_id: 'rc-err' } },
            500,
          );
        }
        return jsonRes({
          data: {
            restore_id: RESTORE_UUID,
            bytes_received: chunkCalls * DB_RESTORE_CHUNK_BYTES,
            total_expected_bytes: DB_RESTORE_CHUNK_BYTES + 128,
            expires_at: '2026-12-11T07:00:00Z',
          },
          meta: { request_id: 'rc-1' },
        });
      }
      if (url.endsWith(`/api/v1/hosts/${NODE_ID}/db/restore/commit`)) {
        commitBodies.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>);
        commitHeaders.push(new Headers(init?.headers));
        return jsonRes({
          data: {
            restore_id: RESTORE_UUID,
            bytes_compressed: DB_RESTORE_CHUNK_BYTES + 128,
            bytes_decompressed: 2_000_000,
            sha256_hex: 'a'.repeat(64),
            exit_code: 0,
            output: 'SET\nCREATE TABLE\n',
            output_truncated: false,
            duration_ms: 410,
          },
          meta: { request_id: 'rcm-1' },
        });
      }
      if (url.endsWith(`/api/v1/hosts/${NODE_ID}/db/restore/abort`)) {
        return jsonRes({ data: { aborted: true, restore_id: RESTORE_UUID }, meta: { request_id: 'rab-1' } });
      }
      return jsonRes({ data: {}, meta: { request_id: 'x' } });
    });

    const payloadBytes = new Uint8Array(DB_RESTORE_CHUNK_BYTES + 128);
    payloadBytes[0] = 0x1f;
    payloadBytes[1] = 0x8b;
    const mockFile = new File([payloadBytes], 'prod_backup.sql.gz', { type: 'application/gzip' });

    const wrapper = mount(PgRestoreModal, {
      props: { open: true, connection: makePgConn() },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await nextTick();

    const fileInput = document.body.querySelector<HTMLInputElement>('[data-testid="pg-restore-file-input"]')!;
    Object.defineProperty(fileInput, 'files', { value: [mockFile], configurable: true });
    fileInput.dispatchEvent(new Event('change'));
    const startBtn = document.body.querySelector<HTMLButtonElement>('[data-testid="pg-restore-start-btn"]')!;
    await vi.waitFor(() => expect(startBtn.disabled).toBe(false));

    // Solo DevOps happy path: Phase 1 (Step-Up node_id) -> 2 chunks -> Phase 2 (fresh Step-Up node_id:restore_id) -> commit
    startBtn.click();
    await vi.waitFor(() => expect(commitBodies).toHaveLength(1));

    expect(stepUpSpy).toHaveBeenNthCalledWith(
      1,
      expect.objectContaining({ action: ACTION_DB_RESTORE_COMMIT, targetId: NODE_ID }),
    );
    expect(stepUpSpy).toHaveBeenNthCalledWith(
      2,
      expect.objectContaining({ action: ACTION_DB_RESTORE_COMMIT, targetId: `${NODE_ID}:${RESTORE_UUID}` }),
    );
    expect(beginBodies[0]).toMatchObject({
      connection_id: PG_CONN_ID,
      total_compressed_bytes: DB_RESTORE_CHUNK_BYTES + 128,
    });
    expect(typeof beginBodies[0].expected_sha256).toBe('string');
    expect((beginBodies[0].expected_sha256 as string).length).toBe(64);
    expect('connection_id' in commitBodies[0]).toBe(false);
    expect(commitBodies[0]).toEqual({
      restore_id: RESTORE_UUID,
      expected_sha256: beginBodies[0].expected_sha256,
      timeout_secs: 300,
    });
    expect(calledPaths.filter((p) => p.endsWith('/restore/chunk'))).toHaveLength(2);
    expect(document.body.textContent).toContain('CREATE TABLE');

    // Team 4-Eyes 2-phase flow: Phase 1 stages -> binds FourEyesApprovalBar to server restore_id & target_sha256 -> Phase 2 commits
    useAuthStore().setSession('jwt-t3b-team', makeProfile({ governance_mode: GOVERNANCE_MODE.TEAM_FOUR_EYES }));
    await nextTick();
    calledPaths.length = 0;
    stepUpSpy.mockClear();

    document.body.querySelector<HTMLButtonElement>('[data-testid="pg-restore-start-btn"]')!.click();
    await vi.waitFor(() =>
      expect(document.body.querySelector('[data-testid="pg-restore-staged-card"]')).not.toBeNull(),
    );
    expect(calledPaths.filter((p) => p.endsWith('/restore/commit'))).toHaveLength(0);

    await flushPromises();
    document.body.querySelector<HTMLButtonElement>('[data-testid="four-eyes-request-btn"]')!.click();
    await vi.waitFor(() => expect(approvalBodies).toHaveLength(1));
    expect(approvalBodies[0]).toMatchObject({
      action_kind: ACTION_DB_RESTORE_COMMIT,
      target_id: `${NODE_ID}:${RESTORE_UUID}`,
      payload: {
        node_id: NODE_ID,
        restore_id: RESTORE_UUID,
        target_sha256: TARGET_SHA_HEX,
        expected_sha256: beginBodies[0].expected_sha256,
        timeout_secs: 300,
      },
    });

    const aprInput = document.body.querySelector<HTMLInputElement>('[data-testid="pg-restore-approval-input"]')!;
    aprInput.value = APPROVAL_UUID;
    aprInput.dispatchEvent(new Event('input'));
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="pg-restore-commit-btn"]')!.click();
    await vi.waitFor(() => expect(commitBodies).toHaveLength(2));
    expect(commitHeaders[1].get('X-Approval-Request-Id')).toBe(APPROVAL_UUID);
    expect(stepUpSpy).toHaveBeenLastCalledWith(
      expect.objectContaining({ action: ACTION_DB_RESTORE_COMMIT, targetId: `${NODE_ID}:${RESTORE_UUID}` }),
    );

    // Close modal while staged -> automatic restore/abort called
    calledPaths.length = 0;
    document.body.querySelector<HTMLButtonElement>('[data-testid="pg-restore-start-btn"]')!.click();
    await vi.waitFor(() =>
      expect(document.body.querySelector('[data-testid="pg-restore-staged-card"]')).not.toBeNull(),
    );
    await wrapper.setProps({ open: false });
    await vi.waitFor(() => expect(calledPaths.filter((p) => p.endsWith('/restore/abort'))).toHaveLength(1));

    // Chunk failure path in Solo DevOps -> automatic restore/abort called
    useAuthStore().setSession('jwt-t3b-solo', makeProfile({ governance_mode: GOVERNANCE_MODE.SOLO_DEVOPS }));
    await wrapper.setProps({ open: true });
    await nextTick();
    const fileInput2 = document.body.querySelector<HTMLInputElement>('[data-testid="pg-restore-file-input"]')!;
    Object.defineProperty(fileInput2, 'files', { value: [mockFile], configurable: true });
    fileInput2.dispatchEvent(new Event('change'));
    const startBtn2 = document.body.querySelector<HTMLButtonElement>('[data-testid="pg-restore-start-btn"]')!;
    await vi.waitFor(() => expect(startBtn2.disabled).toBe(false));
    calledPaths.length = 0;
    failSecondChunk = true;
    startBtn2.click();
    await vi.waitFor(() => expect(calledPaths.filter((p) => p.endsWith('/restore/abort'))).toHaveLength(1));
    await flushPromises();
    expect(document.body.textContent).toContain('disk full during chunk write');

    wrapper.unmount();
  });

  it('T3B-5: RedisKeyBrowser scans with pattern/cursor pagination, inspects hash/zset keys, and binds node:key Step-Up & canonical 4-Eyes value_sha256 payload', async () => {
    const appStore = useAppStore();
    const stepUpSpy = vi.spyOn(appStore, 'requestStepUp').mockResolvedValue(SOLO_DIRECT_CONFIRMATION_TOKEN);

    const mutateBodies: Array<Record<string, unknown>> = [];
    const approvalBodies: Array<Record<string, unknown>> = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.includes('/api/v1/approvals') && (init?.method ?? 'GET').toUpperCase() === 'GET') {
        return jsonRes({ data: [], meta: { request_id: 'ap-list' } });
      }
      if (url.endsWith('/api/v1/approvals') && (init?.method ?? 'GET').toUpperCase() === 'POST') {
        approvalBodies.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>);
        return jsonRes({ data: { id: APPROVAL_UUID, status: 'pending' }, meta: { request_id: 'ap-rd' } }, 201);
      }
      if (url.endsWith(`/api/v1/hosts/${NODE_ID}/db/redis/keys`)) {
        const body = JSON.parse(String(init?.body ?? '{}')) as { cursor?: number; pattern?: string };
        if ((body.cursor ?? 0) === 0) {
          return jsonRes({
            data: {
              cursor: 0,
              next_cursor: 42,
              pattern: body.pattern ?? '*',
              keys: [
                { key: 'user:profile:1', key_type: 'hash', ttl_secs: 3600 },
                { key: 'leaderboard:daily', key_type: 'zset', ttl_secs: -1 },
              ],
              truncated: false,
              duration_ms: 4,
            },
            meta: { request_id: 'rk-1' },
          });
        }
        return jsonRes({
          data: {
            cursor: 42,
            next_cursor: 0,
            pattern: body.pattern ?? '*',
            keys: [{ key: 'feature:flag', key_type: 'string', ttl_secs: 120 }],
            truncated: false,
            duration_ms: 3,
          },
          meta: { request_id: 'rk-2' },
        });
      }
      if (url.endsWith(`/api/v1/hosts/${NODE_ID}/db/redis/key`)) {
        const body = JSON.parse(String(init?.body ?? '{}')) as { key?: string };
        if (body.key === 'user:profile:1') {
          return jsonRes({
            data: {
              key: 'user:profile:1',
              key_type: REDIS_KEY_TYPE.HASH,
              exists: true,
              ttl_secs: 3600,
              total_items: 2,
              string_value: null,
              list_values: [],
              hash_entries: { email: 'ops@example.com', plan: 'enterprise' },
              zset_entries: [],
              truncated: false,
              duration_ms: 2,
            },
            meta: { request_id: 'rg-1' },
          });
        }
        return jsonRes({
          data: {
            key: 'leaderboard:daily',
            key_type: REDIS_KEY_TYPE.ZSET,
            exists: true,
            ttl_secs: -1,
            total_items: 1,
            string_value: null,
            list_values: [],
            hash_entries: {},
            zset_entries: [{ member: 'node-alpha', score: '99.5' }],
            truncated: false,
            duration_ms: 2,
          },
          meta: { request_id: 'rg-2' },
        });
      }
      if (url.endsWith(`/api/v1/hosts/${NODE_ID}/db/redis/mutate`)) {
        mutateBodies.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>);
        return jsonRes({
          data: {
            key: 'feature:flag',
            action: REDIS_MUTATE_ACTION.SET,
            applied: true,
            affected_count: 1,
            ttl_secs: 300,
            duration_ms: 3,
          },
          meta: { request_id: 'rm-1' },
        });
      }
      return jsonRes({ data: {}, meta: { request_id: 'x' } });
    });

    const wrapper = mount(RedisKeyBrowser, {
      props: { connection: makeRedisConn(), isAdmin: true },
      global: { plugins: [ui] },
    });
    await flushPromises();

    expect(wrapper.text()).toContain('user:profile:1');
    expect(wrapper.find('[data-testid="redis-load-more-btn"]').exists()).toBe(true);

    // Load More cursor pagination
    await wrapper.find('[data-testid="redis-load-more-btn"]').trigger('click');
    await flushPromises();
    expect(wrapper.text()).toContain('feature:flag');
    expect(wrapper.find('[data-testid="redis-load-more-btn"]').exists()).toBe(false);

    // Click hash key & zset key
    await wrapper.find('[data-testid="redis-key-row-user:profile:1"]').trigger('click');
    await flushPromises();
    expect(wrapper.text()).toContain('enterprise');

    await wrapper.find('[data-testid="redis-key-row-leaderboard:daily"]').trigger('click');
    await flushPromises();
    expect(wrapper.text()).toContain('node-alpha');
    expect(wrapper.text()).toContain('99.5');

    // Mutate: Set value -> Step-Up bound to node_id:key
    await wrapper.find('[data-testid="redis-mutate-key-input"]').setValue('feature:flag');
    await wrapper.find('[data-testid="redis-mutate-value-input"]').setValue('enabled');
    await wrapper.find('[data-testid="redis-mutate-ttl-input"]').setValue('300');
    await wrapper.find('[data-testid="redis-mutate-submit-btn"]').trigger('click');
    await flushPromises();

    expect(stepUpSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        action: ACTION_DB_REDIS_MUTATE,
        targetId: `${NODE_ID}:feature:flag`,
      }),
    );
    expect(mutateBodies[0]).toMatchObject({
      connection_id: REDIS_CONN_ID,
      key: 'feature:flag',
      action: REDIS_MUTATE_ACTION.SET,
      value: 'enabled',
      ttl_secs: 300,
    });

    // Team 4-Eyes canonical payload includes redis_db, value_sha256 & target_sha256
    useAuthStore().setSession('jwt-t3b-team', makeProfile({ governance_mode: GOVERNANCE_MODE.TEAM_FOUR_EYES }));
    await flushPromises();
    const expectedSha = await computeUtf8Sha256Hex('enabled');
    const expectedRedisTargetSha = await computeDbTargetSha256(dbConnectionToTargetShaInput(makeRedisConn()));
    await wrapper.find('[data-testid="four-eyes-request-btn"]').trigger('click');
    await flushPromises();
    expect(approvalBodies[0]).toMatchObject({
      action_kind: ACTION_DB_REDIS_MUTATE,
      target_id: `${NODE_ID}:feature:flag`,
      payload: {
        node_id: NODE_ID,
        redis_db: 0,
        key: 'feature:flag',
        action: REDIS_MUTATE_ACTION.SET,
        value_sha256: expectedSha,
        ttl_secs: 300,
        target_sha256: expectedRedisTargetSha,
      },
    });

    wrapper.unmount();
  });

  it('T3B-6: DbWorkbenchDrawer binds Stream Download .sql.gz to Admin + Step-Up + Team 4-Eyes canonical payload and exposes PG/Redis subtabs', async () => {
    const appStore = useAppStore();
    const stepUpSpy = vi.spyOn(appStore, 'requestStepUp').mockResolvedValue(SOLO_DIRECT_CONFIRMATION_TOKEN);
    const createObjUrl = vi.fn(() => 'blob:stream-dump');
    const revokeObjUrl = vi.fn();
    Object.defineProperty(globalThis.URL, 'createObjectURL', { value: createObjUrl, configurable: true });
    Object.defineProperty(globalThis.URL, 'revokeObjectURL', { value: revokeObjUrl, configurable: true });
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});

    const streamHeaders: Headers[] = [];
    const approvalBodies: Array<Record<string, unknown>> = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.includes('/api/v1/approvals') && (init?.method ?? 'GET').toUpperCase() === 'GET') {
        return jsonRes({ data: [], meta: { request_id: 'ap-list' } });
      }
      if (url.endsWith('/api/v1/approvals') && (init?.method ?? 'GET').toUpperCase() === 'POST') {
        approvalBodies.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>);
        return jsonRes({ data: { id: APPROVAL_UUID, status: 'pending' }, meta: { request_id: 'ap-sd' } }, 201);
      }
      if (url.endsWith(`/api/v1/hosts/${NODE_ID}/db/dump/stream`)) {
        streamHeaders.push(new Headers(init?.headers));
        return new Response(new Uint8Array([0x1f, 0x8b, 0x08, 0x00]), {
          status: 200,
          headers: {
            'Content-Type': 'application/gzip',
            'Content-Disposition': 'attachment; filename="prod-pg16-stream.sql.gz"',
            'X-Content-Sha256': 'f'.repeat(64),
          },
        });
      }
      return jsonRes({ data: { database: 'app_prod', schemas: [], tables: [], sessions: [], keys: [], cursor: 0, next_cursor: 0, pattern: '*', truncated: false, duration_ms: 1 }, meta: { request_id: 'ok' } });
    });

    const wrapper = mount(DbWorkbenchDrawer, {
      props: {
        open: true,
        connection: makePgConn(),
        policies: [],
        isAdmin: true,
        isOperatorOrHigher: true,
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    expect(document.body.querySelector('[data-testid="db-subtab-tables"]')).not.toBeNull();
    expect(document.body.querySelector('[data-testid="db-subtab-activity"]')).not.toBeNull();

    // Open Dump & Restore tab and trigger Stream Download .sql.gz in Team 4-Eyes mode
    useAuthStore().setSession('jwt-t3b-team', makeProfile({ governance_mode: GOVERNANCE_MODE.TEAM_FOUR_EYES }));
    document.body.querySelector<HTMLButtonElement>('[data-testid="db-subtab-dump"]')!.click();
    await nextTick();
    const streamRadio = document.body.querySelector<HTMLInputElement>('[data-testid="db-dump-dest-stream"]')!;
    streamRadio.checked = true;
    streamRadio.dispatchEvent(new Event('change'));
    await nextTick();

    const expectedStreamTargetSha = await computeDbTargetSha256(dbConnectionToTargetShaInput(makePgConn()));
    await flushPromises();
    document.body.querySelector<HTMLButtonElement>('[data-testid="four-eyes-request-btn"]')!.click();
    await flushPromises();
    expect(approvalBodies[0]).toMatchObject({
      action_kind: ACTION_DB_CONN_DUMP,
      target_id: PG_CONN_ID,
      payload: {
        node_id: NODE_ID,
        connection_id: PG_CONN_ID,
        database: 'app_prod',
        access_mode: DB_ACCESS_MODE.DOCKER_CONTAINER,
        target_sha256: expectedStreamTargetSha,
      },
    });

    const aprInput = document.body.querySelector<HTMLInputElement>('[data-testid="db-dump-approval-input"]')!;
    aprInput.value = APPROVAL_UUID;
    aprInput.dispatchEvent(new Event('input'));
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="db-stream-dump-btn"]')!.click();
    await flushPromises();
    expect(streamHeaders).toHaveLength(1);
    expect(streamHeaders[0].get('X-Approval-Request-Id')).toBe(APPROVAL_UUID);
    expect(stepUpSpy).toHaveBeenCalledWith(
      expect.objectContaining({ action: ACTION_DB_CONN_DUMP, targetId: PG_CONN_ID }),
    );
    expect(createObjUrl).toHaveBeenCalledTimes(1);

    // Open Restore modal button exists
    expect(document.body.querySelector('[data-testid="db-open-restore-btn"]')).not.toBeNull();

    // Switch to Redis connection -> Key Browser tab exists
    await wrapper.setProps({ connection: makeRedisConn() });
    await nextTick();
    expect(document.body.querySelector('[data-testid="db-subtab-redis-keys"]')).not.toBeNull();

    wrapper.unmount();
  });

  it('T3B-7: supports exact 11 BE Alert Metrics, presets, dry-run matches DTO, object channels, duration_minutes mute & click-outside dismiss', async () => {
    const exactElevenMetrics = [
      'cpu_pct',
      'mem_pct',
      'disk_pct',
      'load_1m',
      'node_offline',
      'container_stopped',
      'container_oom',
      'k8s_pod_crashloop',
      'systemd_unit_failed',
      'http_endpoint_down',
      'backup_failed',
    ];
    expect(ALERT_METRICS).toEqual(exactElevenMetrics);
    expect(ALERT_METRICS).toHaveLength(11);

    let dryRunBody: Record<string, unknown> | null = null;
    const muteBodies: Array<Record<string, unknown>> = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith('/api/v1/alerts/presets')) {
        return jsonRes({
          data: [
            {
              id: 'preset-crashloop',
              name: 'K8s Pod CrashLoopBackOff',
              category: 'k8s',
              description: 'Fires when pods enter CrashLoopBackOff',
              metric_name: 'k8s_pod_crashloop',
              operator: 'gte',
              threshold: 1,
              window_secs: 60,
              severity: 'critical',
            },
          ],
          meta: { request_id: 'pr-1' },
        });
      }
      if (url.endsWith('/api/v1/alerts/rules/dry-run')) {
        dryRunBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        return jsonRes({
          data: {
            would_fire: true,
            matched_count: 1,
            matches: [
              {
                target: 'k8s-node-1',
                node_id: NODE_ID,
                value: 3,
                title: 'K8s Pod CrashLoopBackOff on k8s-node-1',
                summary: '3 pods in CrashLoopBackOff',
              },
            ],
            evaluated_at: '2026-12-11T07:00:00Z',
          },
          meta: { request_id: 'dr-1' },
        });
      }
      if (url.endsWith('/api/v1/alerts/rules/rule-mute-1/mute')) {
        muteBodies.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>);
        return jsonRes({ data: { id: 'rule-mute-1', silenced_until: '2026-12-11T08:00:00Z' }, meta: { request_id: 'm-1' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'def' } });
    });

    await muteAlertRule('rule-mute-1', MUTE_DURATION.H1);
    await muteAlertRule('rule-mute-1', MUTE_DURATION.UNMUTE);
    expect(muteBodies).toEqual([{ duration_minutes: 60 }, { duration_minutes: null }]);

    const modal = mount(AlertRuleModal, {
      props: { open: true, rule: null, hosts: [] },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // 1-click preset pre-fills form
    const presetBtn = document.body.querySelector<HTMLButtonElement>('[data-testid="alert-preset-preset-crashloop"]')!;
    expect(presetBtn).not.toBeNull();
    presetBtn.click();
    await nextTick();

    const nameInput = document.body.querySelector<HTMLInputElement>('.rule-dialog input[type="text"]')!;
    expect(nameInput.value).toBe('K8s Pod CrashLoopBackOff');

    // Dry-run preview renders BE `matches` DTO
    document.body.querySelector<HTMLButtonElement>('[data-testid="rule-dry-run-btn"]')!.click();
    await flushPromises();
    expect(dryRunBody).toMatchObject({
      metric_name: 'k8s_pod_crashloop',
      operator: 'gte',
      threshold: 1,
      severity: 'critical',
    });
    expect(document.body.textContent).toContain('k8s-node-1');
    expect(document.body.textContent).toContain('3 pods in CrashLoopBackOff');
    expect(document.body.textContent).toContain('Would Fire');
    modal.unmount();

    // Edit rule with object channel entries ({ kind: 'slack', ... }) checks Slack toggle cleanly
    const objChannelModal = mount(AlertRuleModal, {
      props: {
        open: true,
        rule: {
          id: 'rule-obj-1',
          workspace_id: WS_ID,
          name: 'Backup Failed',
          metric_name: 'backup_failed',
          operator: 'gte',
          threshold: 1,
          window_secs: 60,
          severity: 'critical',
          target_scope: {},
          notify_channels: [{ kind: 'slack', webhook_url: '****1234' }, 'email'],
          silenced_until: null,
          enabled: true,
          created_at: '2026-12-11T00:00:00Z',
          updated_at: '2026-12-11T00:00:00Z',
        },
        hosts: [],
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await nextTick();
    expect(document.body.querySelector<HTMLInputElement>('[data-testid="rule-channel-slack"]')!.checked).toBe(true);
    expect(document.body.querySelector<HTMLInputElement>('[data-testid="rule-channel-email"]')!.checked).toBe(true);
    objChannelModal.unmount();

    // Mute duration menu emits 15m / 1h / 8h / 24h / unmute & dismisses on outside click
    const sampleRule = {
      id: 'rule-mute-1',
      workspace_id: WS_ID,
      name: 'Node Offline',
      metric_name: 'node_offline' as const,
      operator: 'gte' as const,
      threshold: 1,
      window_secs: 60,
      severity: 'warning' as const,
      target_scope: {},
      notify_channels: ['slack' as const],
      silenced_until: null,
      enabled: true,
      created_at: '2026-12-11T00:00:00Z',
      updated_at: '2026-12-11T00:00:00Z',
    };
    const rulesTab = mount(AlertRulesTab, {
      props: {
        rules: [sampleRule],
        loading: false,
        error: null,
        hasMore: false,
        busyId: null,
        isOperatorOrHigher: true,
        search: '',
        severityFilter: 'all',
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await rulesTab.find('[data-testid="rule-mute-menu-btn-rule-mute-1"]').trigger('click');
    await nextTick();
    expect(rulesTab.find('[data-testid="rule-mute-opt-15m"]').exists()).toBe(true);
    expect(rulesTab.find('[data-testid="rule-mute-opt-1h"]').exists()).toBe(true);
    expect(rulesTab.find('[data-testid="rule-mute-opt-8h"]').exists()).toBe(true);
    expect(rulesTab.find('[data-testid="rule-mute-opt-24h"]').exists()).toBe(true);

    // Click outside dismisses mute menu
    document.body.dispatchEvent(new MouseEvent('click', { bubbles: true }));
    await nextTick();
    expect(rulesTab.find('[data-testid="rule-mute-opt-8h"]').exists()).toBe(false);

    // Reopen and pick 8h
    await rulesTab.find('[data-testid="rule-mute-menu-btn-rule-mute-1"]').trigger('click');
    await nextTick();
    await rulesTab.find('[data-testid="rule-mute-opt-8h"]').trigger('click');
    expect(rulesTab.emitted('mute')?.[0]).toEqual([sampleRule, MUTE_DURATION.H8]);
    rulesTab.unmount();
  });

  it('T3B-8: HttpUptimeProbesPanel validates URLs, matches exact BE timeout_ms & HttpUptimeProbeDto on CRUD and /run', async () => {
    expect(validateUptimeProbeUrl('https://api.example.com/healthz')).toBeNull();
    expect(validateUptimeProbeUrl('ftp://api.example.com')).toMatch(/http/i);
    expect(validateUptimeProbeUrl('https://user:pass@api.example.com')).toMatch(/userinfo/i);

    let probeList: HttpUptimeProbeDto[] = [
      {
        id: 'probe-1',
        workspace_id: WS_ID,
        name: 'Public API Health',
        url: 'https://api.example.com/healthz',
        method: HTTP_PROBE_METHOD.GET,
        expected_status: 200,
        interval_secs: 60,
        timeout_ms: 5000,
        enabled: true,
        last_status_code: 200,
        last_latency_ms: 42,
        last_ok: true,
        last_error: null,
        consecutive_failures: 0,
        last_checked_at: '2026-12-11T06:20:00Z',
        created_at: '2026-12-01T00:00:00Z',
        updated_at: '2026-12-11T06:20:00Z',
      },
    ];
    let createdProbeBody: Record<string, unknown> | null = null;
    let deletedId: string | null = null;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.endsWith('/api/v1/alerts/uptime-probes') && method === 'GET') {
        return jsonRes({ data: probeList, meta: { request_id: 'up-list' } });
      }
      if (url.endsWith('/api/v1/alerts/uptime-probes') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        createdProbeBody = body;
        const created: HttpUptimeProbeDto = {
          ...probeList[0],
          id: 'probe-2',
          name: String(body.name ?? ''),
          url: String(body.url ?? ''),
          timeout_ms: Number(body.timeout_ms ?? 5000),
          last_ok: null,
          last_status_code: null,
          last_latency_ms: null,
        };
        probeList = [...probeList, created];
        return jsonRes({ data: created, meta: { request_id: 'up-create' } }, 201);
      }
      if (url.endsWith('/api/v1/alerts/uptime-probes/probe-1/run') && method === 'POST') {
        const updated: HttpUptimeProbeDto = {
          ...probeList[0],
          last_ok: false,
          last_status_code: 503,
          last_latency_ms: 188,
          consecutive_failures: 2,
          last_error: 'HTTP 503 Service Unavailable',
          last_checked_at: '2026-12-11T06:35:00Z',
        };
        probeList = [updated];
        return jsonRes({ data: updated, meta: { request_id: 'up-run' } });
      }
      if (url.endsWith('/api/v1/alerts/uptime-probes/probe-1') && method === 'DELETE') {
        deletedId = 'probe-1';
        probeList = probeList.filter((p) => p.id !== 'probe-1');
        return jsonRes({ data: { id: 'probe-1', deleted: true }, meta: { request_id: 'up-del' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'def' } });
    });

    const panel = mount(HttpUptimeProbesPanel, {
      props: { isOperatorOrHigher: true },
      global: { plugins: [ui] },
    });
    await flushPromises();

    expect(panel.text()).toContain('Public API Health');
    expect(panel.text()).toContain('UP');
    expect(panel.text()).toContain('42 ms');

    // Run Check Now -> receives HttpUptimeProbeDto and updates to DOWN / 503 / 188 ms
    await panel.find('[data-testid="uptime-run-probe-1"]').trigger('click');
    await flushPromises();
    expect(panel.text()).toContain('DOWN');
    expect(panel.text()).toContain('503');
    expect(panel.text()).toContain('188 ms');

    // Create new probe -> strictly timeout_ms (no timeout_secs / failure_threshold)
    await panel.find('[data-testid="uptime-add-btn"]').trigger('click');
    await nextTick();
    await panel.find('[data-testid="uptime-name-input"]').setValue('Checkout API');
    await panel.find('[data-testid="uptime-url-input"]').setValue('https://checkout.example.com/ping');
    await panel.find('form.probe-form').trigger('submit');
    await flushPromises();
    expect(createdProbeBody).toEqual({
      name: 'Checkout API',
      url: 'https://checkout.example.com/ping',
      method: HTTP_PROBE_METHOD.GET,
      expected_status: 200,
      interval_secs: 60,
      timeout_ms: 5000,
      enabled: true,
    });
    expect(panel.text()).toContain('Checkout API');

    // Delete probe-1
    await panel.find('[data-testid="uptime-delete-probe-1"]').trigger('click');
    await flushPromises();
    expect(deletedId).toBe('probe-1');
    panel.unmount();
  });

  it('T3B-9: validates Slack/Discord prefixes & SMTP allowed ports, uses smtp_from_email/smtp_to_emails, wipes secrets, and runs channel tests', async () => {
    const synthSecret = (tag: string): string => ['t3b', 'ch', tag, '112233'].join('_');
    const validSlack = ['https:', '', 'hooks.slack.com', 'services', 'SYNTH', 'DEMO', synthSecret('sl')].join('/');
    const validDiscord = ['https:', '', 'discord.com', 'api', 'webhooks', '10001', synthSecret('dc')].join('/');
    const validDiscordLegacy = ['https:', '', 'discordapp.com', 'api', 'webhooks', '10002', synthSecret('dl')].join('/');

    expect(validateSlackWebhookUrl(validSlack)).toBeNull();
    expect(validateSlackWebhookUrl('https://hooks.example.com/services/invalid')).toMatch(/hooks\.slack\.com\/services\//i);
    expect(validateSlackWebhookUrl('http://hooks.slack.com/services/insecure')).toMatch(/https/i);
    expect(validateDiscordWebhookUrl(validDiscord)).toBeNull();
    expect(validateDiscordWebhookUrl(validDiscordLegacy)).toBeNull();
    expect(validateDiscordWebhookUrl('https://discord.example.com/api/webhooks/1/tok')).toMatch(/discord\.com\/api\/webhooks\//i);
    expect(
      validateSmtpConfig({
        host: 'smtp.example.com',
        port: 587,
        tls_mode: SMTP_TLS_MODE.STARTTLS,
        from: 'alerts@example.com',
        to: ['ops@example.com'],
      }),
    ).toBeNull();
    expect(
      validateSmtpConfig({
        host: 'smtp.example.com',
        port: 2222,
        tls_mode: SMTP_TLS_MODE.STARTTLS,
        from: 'alerts@example.com',
        to: ['ops@example.com'],
      }),
    ).toMatch(/25, 465, 587, or 2525/);

    const savedBodies: Array<Record<string, unknown>> = [];
    const testedPayloads: Array<Record<string, unknown>> = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.endsWith('/api/v1/settings') && method === 'PUT') {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        savedBodies.push(body);
        return jsonRes({
          data: {
            workspace_id: WS_ID,
            name: 'Prod Ops',
            x25519_public_key: null,
            webhook_url: null,
            webhook_secret_masked: null,
            telegram_bot_token_masked: null,
            telegram_chat_id: null,
            slack_webhook_url_masked: '****2233',
            discord_webhook_url_masked: '****2233',
            smtp_host: 'smtp.example.com',
            smtp_port: 587,
            smtp_tls_mode: SMTP_TLS_MODE.STARTTLS,
            smtp_username: 'mailer@example.com',
            smtp_password_masked: '****2233',
            smtp_from_email: 'alerts@example.com',
            smtp_to_emails: ['ops@example.com'],
            retention: { raw_metrics_days: 7, metrics_1m_days: 90, audit_events_days: 365 },
          },
          meta: { request_id: 'set-save' },
        });
      }
      if (url.endsWith('/api/v1/settings/channels/test') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        testedPayloads.push(body);
        return jsonRes({
          data: { channel: String(body.channel ?? ''), ok: true, latency_ms: 64 },
          meta: { request_id: 'ch-test' },
        });
      }
      return jsonRes({ data: {}, meta: { request_id: 'def' } });
    });

    const router = createAppRouter(createMemoryHistory());
    await router.push('/settings?tab=channels');
    await router.isReady();

    const baseSettings: WorkspaceSettingsDto = {
      workspace_id: WS_ID,
      name: 'Prod Ops',
      x25519_public_key: null,
      webhook_url: null,
      webhook_secret_masked: null,
      telegram_bot_token_masked: null,
      telegram_chat_id: null,
      retention: { raw_metrics_days: 7, metrics_1m_days: 90, audit_events_days: 365 },
    };

    const chTab = mount(ChannelsTab, {
      props: { settings: baseSettings, boundAdminCount: 0 },
      global: { plugins: [router, ui] },
    });
    await nextTick();

    const smtpPw = synthSecret('smtp');
    await chTab.find('[data-testid="ext-slack-url-input"]').setValue(validSlack);
    await chTab.find('[data-testid="ext-discord-url-input"]').setValue(validDiscord);
    await chTab.find('[data-testid="ext-smtp-host-input"]').setValue('smtp.example.com');
    await chTab.find('[data-testid="ext-smtp-port-input"]').setValue('587');
    await chTab.find('[data-testid="ext-smtp-from-input"]').setValue('alerts@example.com');
    await chTab.find('[data-testid="ext-smtp-to-input"]').setValue('ops@example.com');
    await chTab.find('[data-testid="ext-smtp-password-input"]').setValue(smtpPw);

    await chTab.find('[data-testid="save-channels-btn"]').trigger('click');
    await flushPromises();

    expect(savedBodies[0]).toMatchObject({
      slack_webhook_url: validSlack,
      discord_webhook_url: validDiscord,
      smtp_host: 'smtp.example.com',
      smtp_port: 587,
      smtp_tls_mode: SMTP_TLS_MODE.STARTTLS,
      smtp_from_email: 'alerts@example.com',
      smtp_to_emails: ['ops@example.com'],
      smtp_password: smtpPw,
    });
    expect('smtp_from' in savedBodies[0]).toBe(false);
    expect('smtp_to' in savedBodies[0]).toBe(false);

    // Raw secrets MUST be wiped from DOM inputs after save (never echoed)
    expect((chTab.find('[data-testid="ext-slack-url-input"]').element as HTMLInputElement).value).toBe('');
    expect((chTab.find('[data-testid="ext-discord-url-input"]').element as HTMLInputElement).value).toBe('');
    expect((chTab.find('[data-testid="ext-smtp-password-input"]').element as HTMLInputElement).value).toBe('');

    // Test delivery for Slack, Discord, and Email (uses smtp_from_email / smtp_to_emails)
    await chTab.setProps({
      settings: {
        ...baseSettings,
        slack_webhook_url_masked: '****2233',
        discord_webhook_url_masked: '****2233',
        smtp_host: 'smtp.example.com',
        smtp_port: 587,
        smtp_tls_mode: SMTP_TLS_MODE.STARTTLS,
        smtp_from_email: 'alerts@example.com',
        smtp_to_emails: ['ops@example.com'],
      },
    });
    await nextTick();
    await chTab.find('[data-testid="ext-test-slack-btn"]').trigger('click');
    await flushPromises();
    await chTab.find('[data-testid="ext-test-discord-btn"]').trigger('click');
    await flushPromises();
    await chTab.find('[data-testid="ext-test-email-btn"]').trigger('click');
    await flushPromises();

    expect(testedPayloads.map((p) => p.channel)).toEqual([
      CHANNEL_KIND.SLACK,
      CHANNEL_KIND.DISCORD,
      CHANNEL_KIND.EMAIL,
    ]);
    expect(testedPayloads[2]).toMatchObject({
      channel: CHANNEL_KIND.EMAIL,
      smtp_from_email: 'alerts@example.com',
      smtp_to_emails: ['ops@example.com'],
    });
    chTab.unmount();
  });

  it('T3B-10: AuditDiffDrawer renders full metadata, side-by-side & unified structured JSON diff, and redacts secrets', async () => {
    const synthSecret = (tag: string): string => ['t3b', 'aud', tag, '445566'].join('_');
    const leakedOld = synthSecret('old_secret');
    const leakedNew = synthSecret('new_secret');

    const auditEv: AuditEventDto = {
      id: 'aud-diff-1',
      workspace_id: WS_ID,
      actor_user_id: 'u-t3b-admin',
      actor_email: 'ops@example.com',
      actor_display_name: 'Ops Admin',
      request_id: 'req-corr-991',
      correlation_id: 'corr-xyz-882',
      step_up: true,
      action: 'settings.updated',
      target_type: 'workspace',
      target_id: WS_ID,
      ip_addr: '203.0.113.42',
      user_agent: 'Mozilla/5.0 OpsConsole/3.0',
      occurred_at: '2026-12-11T06:30:00Z',
      metadata: {
        before: {
          slo_target_pct: 99.5,
          old_flag: true,
          smtp_password: leakedOld,
          unchanged_key: 'keep',
        },
        after: {
          slo_target_pct: 99.9,
          new_flag: 'enabled',
          smtp_password: leakedNew,
          unchanged_key: 'keep',
        },
      },
    };

    const drawer = mount(AuditDiffDrawer, {
      props: { open: true, event: auditEv },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await nextTick();

    const text = document.body.textContent ?? '';
    expect(text).toContain('203.0.113.42');
    expect(text).toContain('Mozilla/5.0 OpsConsole/3.0');
    expect(text).toContain('corr-xyz-882');
    expect(text).toContain('slo_target_pct');
    expect(text).toContain('99.5');
    expect(text).toContain('99.9');
    expect(text).toContain('[REDACTED]');
    expect(text).not.toContain(leakedOld);
    expect(text).not.toContain(leakedNew);

    // Toggle Hide Unchanged & Unified view mode
    document.body.querySelector<HTMLInputElement>('[data-testid="audit-diff-hide-unchanged"]')!.click();
    await nextTick();
    expect(document.body.querySelector('[data-testid="audit-diff-row-unchanged_key"]')).toBeNull();

    document.body.querySelector<HTMLButtonElement>('[data-testid="audit-diff-mode-unified"]')!.click();
    await nextTick();
    expect(document.body.querySelector('[data-testid="audit-diff-unified"]')).not.toBeNull();

    drawer.unmount();
  });

  it('T3B-11: AuditLedgerTab wires date range, actor/action/target filters, CSV/JSONL export, and opens AuditDiffDrawer', async () => {
    const csvUrl = buildAuditExportUrl(AUDIT_EXPORT_FORMAT.CSV, {
      from: '2026-12-01T00:00:00.000Z',
      to: '2026-12-11T23:59:59.000Z',
      action: 'settings.',
      target_type: 'workspace',
      step_up: true,
    });
    expect(csvUrl).toContain('/api/v1/audit/export?');
    expect(csvUrl).toContain('format=csv');
    expect(csvUrl).toContain('action=settings.');
    expect(csvUrl).toContain('target_type=workspace');
    expect(csvUrl).toContain('step_up=true');
    expect(csvUrl).toContain('from=');
    expect(csvUrl).toContain('to=');

    const jsonlUrl = buildAuditExportUrl(AUDIT_EXPORT_FORMAT.JSONL, { q: 'postgres' });
    expect(jsonlUrl).toContain('format=jsonl');
    expect(jsonlUrl).toContain('q=postgres');

    const createObjUrl = vi.fn(() => 'blob:audit-export');
    const revokeObjUrl = vi.fn();
    Object.defineProperty(globalThis.URL, 'createObjectURL', { value: createObjUrl, configurable: true });
    Object.defineProperty(globalThis.URL, 'revokeObjectURL', { value: revokeObjUrl, configurable: true });
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});

    const fetchedAuditUrls: string[] = [];
    const sampleAuditEv: AuditEventDto = {
      id: 'aud-row-1',
      workspace_id: WS_ID,
      actor_user_id: 'u-t3b-admin',
      actor_email: 'ops@example.com',
      actor_display_name: 'Ops Admin',
      request_id: 'req-1',
      step_up: true,
      action: 'settings.updated',
      target_type: 'workspace',
      target_id: WS_ID,
      ip_addr: '198.51.100.7',
      occurred_at: '2026-12-11T06:00:00Z',
      metadata: { before: { require_mfa: false }, after: { require_mfa: true } },
    };

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/api/v1/audit/export')) {
        fetchedAuditUrls.push(url);
        return new Response('id,action\r\naud-row-1,settings.updated\r\n', {
          status: 200,
          headers: {
            'Content-Type': url.includes('format=csv') ? 'text/csv' : 'application/x-ndjson',
            'Content-Disposition': `attachment; filename="audit.${url.includes('format=csv') ? 'csv' : 'jsonl'}"`,
          },
        });
      }
      if (url.includes('/api/v1/audit')) {
        fetchedAuditUrls.push(url);
        return jsonRes({ data: [sampleAuditEv], meta: { request_id: 'aud-list', has_more: false } });
      }
      if (url.includes('/api/v1/settings')) {
        return jsonRes({
          data: {
            workspace_id: WS_ID,
            name: 'Prod Ops',
            x25519_public_key: null,
            webhook_url: null,
            webhook_secret_masked: null,
            telegram_bot_token_masked: null,
            telegram_chat_id: null,
            retention: { raw_metrics_days: 7, metrics_1m_days: 90, audit_events_days: 365 },
          },
          meta: { request_id: 'set-1' },
        });
      }
      if (url.includes('/api/v1/workspaces/members')) {
        return jsonRes({
          data: [
            {
              workspace_id: WS_ID,
              user_id: 'u-t3b-admin',
              email: 'ops@example.com',
              display_name: 'Ops Admin',
              role: 'admin',
              totp_enabled: true,
              is_active: true,
              created_at: '2026-12-01T00:00:00Z',
            },
          ],
          meta: { request_id: 'mem-1', has_more: false },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'def', has_more: false } });
    });

    const router = createAppRouter(createMemoryHistory());
    await router.push('/settings?tab=audit');
    await router.isReady();

    const view = mount(SettingsView, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // Apply action & target_type facet filters + From/To date filters
    await view.find('[data-testid="audit-filter-action"]').setValue('settings.');
    await view.find('[data-testid="audit-filter-target-type"]').setValue('workspace');
    await view.find('[data-testid="audit-filter-from"]').setValue('2026-12-10T00:00');
    await view.find('[data-testid="audit-filter-to"]').setValue('2026-12-11T23:59');
    await flushPromises();

    expect(
      fetchedAuditUrls.some(
        (u) =>
          u.includes('/api/v1/audit?') &&
          u.includes('action=settings.') &&
          u.includes('target_type=workspace') &&
          u.includes('from=') &&
          u.includes('to='),
      ),
    ).toBe(true);

    // Export CSV & JSONL
    await view.find('[data-testid="audit-export-csv-btn"]').trigger('click');
    await flushPromises();
    await view.find('[data-testid="audit-export-jsonl-btn"]').trigger('click');
    await flushPromises();

    expect(fetchedAuditUrls.some((u) => u.includes('/api/v1/audit/export?') && u.includes('format=csv'))).toBe(true);
    expect(fetchedAuditUrls.some((u) => u.includes('/api/v1/audit/export?') && u.includes('format=jsonl'))).toBe(true);
    expect(createObjUrl).toHaveBeenCalledTimes(2);

    // Click inspect button -> opens AuditDiffDrawer with before/after diff
    await view.find('[data-testid="audit-inspect-aud-row-1"]').trigger('click');
    await nextTick();
    expect(document.body.textContent).toContain('require_mfa');

    view.unmount();
  });

  it('T3B-12: aborts in-flight AbortSignals on unmount across DB/Uptime panels and blocks invalid Redis/SMTP inputs client-side', async () => {
    const signals: AbortSignal[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation((_input, init) => {
      if (init?.signal) signals.push(init.signal);
      return new Promise<Response>(() => {});
    });

    const pgTables = mount(PgTableExplorer, { props: { connection: makePgConn() }, global: { plugins: [ui] } });
    const pgAct = mount(PgActivityPanel, { props: { connection: makePgConn(), isAdmin: true }, global: { plugins: [ui] } });
    const rdBrowse = mount(RedisKeyBrowser, { props: { connection: makeRedisConn(), isAdmin: true }, global: { plugins: [ui] } });
    const uptime = mount(HttpUptimeProbesPanel, { props: { isOperatorOrHigher: true }, global: { plugins: [ui] } });
    await nextTick();

    // Adversarial: Redis EXPIRE with invalid 0 TTL keeps submit button disabled
    await rdBrowse.find('[data-testid="redis-action-expire"]').trigger('click');
    await rdBrowse.find('[data-testid="redis-mutate-key-input"]').setValue('cache:key');
    await rdBrowse.find('[data-testid="redis-mutate-ttl-input"]').setValue('0');
    await nextTick();
    expect(
      (rdBrowse.find('[data-testid="redis-mutate-submit-btn"]').element as HTMLButtonElement).disabled,
    ).toBe(true);

    expect(signals.length).toBeGreaterThanOrEqual(4);
    expect(signals.every((s) => !s.aborted)).toBe(true);

    pgTables.unmount();
    pgAct.unmount();
    rdBrowse.unmount();
    uptime.unmount();

    expect(signals.every((s) => s.aborted)).toBe(true);
  });
});
