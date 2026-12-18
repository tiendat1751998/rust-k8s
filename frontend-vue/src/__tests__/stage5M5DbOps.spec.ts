import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { nextTick } from 'vue';
import ui from '@nuxt/ui/vue-plugin';
import { createAppRouter } from '@/router';
import { formatApprovalActionLabel } from '@/api/approvals';
import { GOVERNANCE_MODE, SOLO_DIRECT_CONFIRMATION_TOKEN } from '@/api/governance';
import {
  ACTION_DB_CONN_DELETE,
  ACTION_DB_CONN_DUMP,
  ACTION_DB_CONN_MUTATE,
  DB_ACCESS_MODE,
  DB_CONN_STATUS,
  DB_DUMP_DESTINATION,
  DB_ENGINE,
  DB_TLS_MODE,
  REDIS_READONLY_COMMANDS,
  buildDbConnCreateApprovalPayload,
  buildDbConnDeleteApprovalPayload,
  buildDbConnDumpApprovalPayload,
  buildDbConnUpdateApprovalPayload,
  createDbConnection,
  deleteDbConnection,
  dumpDbConnection,
  updateDbConnection,
  type DbConnectionDto,
  type DbInspectSnapshot,
  type DbQueryOutput,
} from '@/api/dbOps';
import type { BackupPolicyDto } from '@/api/backups';
import type { HostSummaryDto } from '@/api/hosts';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore, type AuthUserProfile } from '@/stores/authStore';
import DbOpsPanel from '@/components/backups/DbOpsPanel.vue';
import DbConnectionModal from '@/components/backups/DbConnectionModal.vue';
import DbWorkbenchDrawer from '@/components/backups/DbWorkbenchDrawer.vue';
import DatabasesCenterView from '@/views/DatabasesCenterView.vue';

const WS_ID = '1111aaaa-2222-4333-8444-555555555501';
const WS_ID_B = '1111aaaa-2222-4333-8444-555555555502';
const NODE_ID = '2222bbbb-2222-4333-8444-555555555501';
const PG_CONN_ID = '3333cccc-2222-4333-8444-555555555501';
const REDIS_CONN_ID = '3333cccc-2222-4333-8444-555555555502';
const APR_UUID = '4444dddd-2222-4333-8444-555555555501';

const synthSecret = (tag: string): string => ['s5m5', 'dbops', tag, '776655'].join('_');

const jsonRes = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });

function makeProfile(overrides: Partial<AuthUserProfile> = {}): AuthUserProfile {
  const role = overrides.role ?? 'admin';
  const governance_mode = overrides.governance_mode ?? GOVERNANCE_MODE.SOLO_DEVOPS;
  const require_mfa = overrides.require_mfa ?? false;
  return {
    id: 'u-m5-db-admin',
    email: 'dba@example.com',
    display_name: 'DB Admin',
    role,
    workspace_id: WS_ID,
    totp_enabled: overrides.totp_enabled ?? false,
    is_superadmin: false,
    governance_mode,
    active_admin_count: governance_mode === GOVERNANCE_MODE.SOLO_DEVOPS ? 1 : 2,
    require_mfa,
    workspaces: [
      {
        id: WS_ID,
        slug: 'prod',
        name: 'Prod DBs',
        role,
        governance_mode,
        active_admin_count: governance_mode === GOVERNANCE_MODE.SOLO_DEVOPS ? 1 : 2,
        require_mfa,
      },
      {
        id: WS_ID_B,
        slug: 'staging',
        name: 'Staging DBs',
        role,
        governance_mode,
        active_admin_count: 1,
        require_mfa: false,
      },
    ],
    ...overrides,
  };
}

function makeHost(): HostSummaryDto {
  return {
    id: NODE_ID,
    workspace_id: WS_ID,
    cluster_id: null,
    hostname: 'db-node-01',
    runtime_kind: 'docker',
    status: 'online',
    agent_version: '0.5.0',
    os_arch: 'linux/amd64',
    host_shell_enabled: false,
    last_heartbeat_at: '2026-12-10T10:00:00Z',
    checked_at: '2026-12-10T10:00:00Z',
    metadata: {},
    tunnel_connected: true,
    tunnel_rtt_ms: 8,
    dropped_logs_total: 0,
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-10T10:00:00Z',
  };
}

function makePgConn(overrides: Partial<DbConnectionDto> = {}): DbConnectionDto {
  return {
    id: PG_CONN_ID,
    workspace_id: WS_ID,
    node_id: NODE_ID,
    name: 'prod-postgres',
    db_engine: DB_ENGINE.POSTGRES,
    access_mode: DB_ACCESS_MODE.DOCKER_CONTAINER,
    container_name: 'postgres_db',
    host: '127.0.0.1',
    port: 5432,
    database_name: 'app_prod',
    username: 'ro_auditor',
    has_password: true,
    password_key_version: 1,
    tls_mode: DB_TLS_MODE.PREFER,
    read_only_only: true,
    last_inspected_at: '2026-12-10T09:30:00Z',
    last_status: DB_CONN_STATUS.HEALTHY,
    last_error: null,
    created_by: 'u-m5-db-admin',
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-10T09:30:00Z',
    ...overrides,
  };
}

function makeRedisConn(overrides: Partial<DbConnectionDto> = {}): DbConnectionDto {
  return {
    id: REDIS_CONN_ID,
    workspace_id: WS_ID,
    node_id: NODE_ID,
    name: 'prod-redis',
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
    last_inspected_at: '2026-12-10T09:30:00Z',
    last_status: DB_CONN_STATUS.HEALTHY,
    last_error: null,
    created_by: 'u-m5-db-admin',
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-10T09:30:00Z',
    ...overrides,
  };
}

function makeS3Policy(): BackupPolicyDto {
  return {
    id: 'pol-s3-1',
    workspace_id: WS_ID,
    node_id: NODE_ID,
    name: 'Daily S3 WORM',
    driver: 'postgres',
    target_path_or_db: 'app_prod',
    secret_ref: 'env:PG_BACKUP_PW',
    x25519_public_key: 'age1mockpubkey000000000000000000000000000000000000000000000000',
    dest_kind: 's3_worm',
    dest_uri: 's3://ops-backups/prod',
    cron_expr: '0 2 * * *',
    retention_count: 30,
    enabled: true,
    next_run_at: '2026-12-11T02:00:00Z',
    locked_until: null,
    timeout_secs: 1800,
    bwlimit_kbps: null,
    auto_verify: true,
    retention_policy: {},
    driver_options: {},
    created_at: '2026-12-01T00:00:00Z',
  };
}

function makePgSnapshot(): DbInspectSnapshot {
  return {
    engine: DB_ENGINE.POSTGRES,
    status: DB_CONN_STATUS.HEALTHY,
    server_version: 'PostgreSQL 16.6 (Debian)',
    db_size_bytes: 2_097_152,
    active_connections: 4,
    idle_connections: 9,
    pg_schemas: ['public', 'audit'],
    pg_tables: [
      { schema: 'public', name: 'orders', row_estimate: 12400, total_bytes: 524_288 },
    ],
    pg_active_queries: [
      { pid: 4201, username: 'ro_auditor', state: 'active', duration_ms: 14, query_preview: 'SELECT count(*) FROM orders' },
    ],
    redis_info_sections: {},
    redis_key_preview: [],
    duration_ms: 28,
    captured_at: '2026-12-10T10:00:00Z',
  };
}

function makeRedisSnapshot(): DbInspectSnapshot {
  return {
    engine: DB_ENGINE.REDIS,
    status: DB_CONN_STATUS.HEALTHY,
    server_version: '7.4.1',
    pg_schemas: [],
    pg_tables: [],
    pg_active_queries: [],
    redis_used_memory_bytes: 8_388_608,
    redis_connected_clients: 17,
    redis_uptime_secs: 86_400,
    redis_total_keys: 412,
    redis_ops_per_sec: 1250,
    redis_info_sections: {
      keyspace: { db0: 'keys=412,expires=19,avg_ttl=320000' },
      stats: { keyspace_hits: '950', keyspace_misses: '50' },
    },
    redis_key_preview: [
      { key: 'session:abc', key_type: 'string', ttl_secs: 3500 },
    ],
    duration_ms: 11,
    captured_at: '2026-12-10T10:00:00Z',
  };
}

describe('Stage 5 M5 Wave 5C — Pillar B: Quick PostgreSQL & Redis DB Ops UI (3-Class Real-JSDOM Matrix)', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    const auth = useAuthStore();
    auth.setSession('jwt-m5-dbops', makeProfile());
  });

  afterEach(() => {
    vi.restoreAllMocks();
    document.body.innerHTML = '';
  });

  // =========================================================================
  // CLASS 1: Contracts, Canonical 4-Eyes Payloads & Happy Paths
  // =========================================================================

  it('C1.1 maps all 3 M5 DB Ops approval action labels, lists exact 19 Redis verbs, and builds 1:1 canonical 4-Eyes payloads', () => {
    expect(formatApprovalActionLabel(ACTION_DB_CONN_MUTATE)).toBe('Mutate DB Connection');
    expect(formatApprovalActionLabel(ACTION_DB_CONN_DELETE)).toBe('Delete DB Connection');
    expect(formatApprovalActionLabel(ACTION_DB_CONN_DUMP)).toBe('Logical Database Dump');
    expect(REDIS_READONLY_COMMANDS).toHaveLength(19);
    expect(REDIS_READONLY_COMMANDS.map((c) => c.value)).toEqual([
      'ping', 'info', 'db_size', 'type', 'ttl', 'pttl', 'get', 'str_len',
      'h_get_all', 'h_keys', 'h_len', 'l_range', 'l_len', 's_members',
      's_card', 'z_range', 'z_card', 'scan', 'slowlog_get',
    ]);

    expect(
      buildDbConnCreateApprovalPayload(
        {
          node_id: NODE_ID,
          name: 'prod-pg',
          db_engine: DB_ENGINE.POSTGRES,
          access_mode: DB_ACCESS_MODE.DOCKER_CONTAINER,
          container_name: 'postgres_db',
          database_name: 'app_prod',
          username: 'ro_user',
        },
        true,
      ),
    ).toEqual({
      name: 'prod-pg',
      node_id: NODE_ID,
      db_engine: 'postgres',
      access_mode: 'docker_container',
      container_name: 'postgres_db',
      host: '127.0.0.1',
      port: 5432,
      database_name: 'app_prod',
      username: 'ro_user',
      tls_mode: 'prefer',
      password_changed: true,
    });

    const pg = makePgConn();
    expect(
      buildDbConnUpdateApprovalPayload(
        PG_CONN_ID,
        {
          node_id: NODE_ID,
          name: 'prod-pg-2',
          db_engine: DB_ENGINE.POSTGRES,
          access_mode: DB_ACCESS_MODE.HOST_TCP,
          host: '127.0.0.1',
          port: 5433,
          database_name: 'app_prod',
          username: 'ro_auditor',
          tls_mode: DB_TLS_MODE.VERIFY_FULL,
        },
        false,
      ),
    ).toEqual({
      conn_id: PG_CONN_ID,
      name: 'prod-pg-2',
      node_id: NODE_ID,
      db_engine: 'postgres',
      access_mode: 'host_tcp',
      container_name: null,
      host: '127.0.0.1',
      port: 5433,
      database_name: 'app_prod',
      username: 'ro_auditor',
      tls_mode: 'verify_full',
      password_changed: false,
    });

    expect(buildDbConnDeleteApprovalPayload(pg)).toEqual({
      conn_id: PG_CONN_ID,
      node_id: NODE_ID,
      name: 'prod-postgres',
      db_engine: 'postgres',
    });

    expect(
      buildDbConnDumpApprovalPayload(pg, DB_DUMP_DESTINATION.S3, 's3://ops-backups/prod/db-dumps'),
    ).toEqual({
      conn_id: PG_CONN_ID,
      node_id: NODE_ID,
      db_engine: 'postgres',
      access_mode: 'docker_container',
      container_name: 'postgres_db',
      host: '127.0.0.1',
      port: 5432,
      database_name: 'app_prod',
      username: 'ro_auditor',
      tls_mode: 'prefer',
      destination: 's3',
      s3_uri: 's3://ops-backups/prod/db-dumps',
    });
  });

  it('C1.2 mounts ?tab=connections Saved Connections tab in DatabasesCenterView and creates a DB connection via DbConnectionModal', async () => {
    const appStore = useAppStore();
    vi.spyOn(appStore, 'requestStepUp').mockResolvedValue(SOLO_DIRECT_CONFIRMATION_TOKEN);

    let createdBody: Record<string, unknown> | null = null;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes('/api/v1/db-ops/connections') && method === 'GET') {
        return jsonRes({ data: [makePgConn(), makeRedisConn()], meta: { request_id: 'db-l' } });
      }
      if (url.includes('/api/v1/db-ops/connections') && method === 'POST') {
        createdBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        return jsonRes({ data: makeRedisConn({ id: 'new-rd', name: 'cache-edge' }), meta: { request_id: 'db-c' } }, 201);
      }
      if (url.includes('/api/v1/hosts')) return jsonRes({ data: [makeHost()], meta: { request_id: 'h1' } });
      if (url.includes('/api/v1/backups/policies')) return jsonRes({ data: [makeS3Policy()], meta: { request_id: 'p1' } });
      return jsonRes({ data: [], meta: { request_id: 'def' } });
    });

    const router = createAppRouter(createMemoryHistory());
    await router.push('/databases?tab=connections');
    await router.isReady();

    const wrapper = mount(DatabasesCenterView, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();

    expect(wrapper.text()).toContain('Saved Connections');
    expect(wrapper.text()).toContain('prod-postgres');
    expect(wrapper.text()).toContain('prod-redis');
    expect(wrapper.text()).toContain('postgres_db');

    // Open + Add DB Connection modal
    await wrapper.find('[data-testid="add-db-conn-btn"]').trigger('click');
    await nextTick();
    await flushPromises();

    const nameIn = document.body.querySelector<HTMLInputElement>('[data-testid="db-conn-name-input"]')!;
    const engineSel = document.body.querySelector<HTMLSelectElement>('[data-testid="db-conn-engine-select"]')!;
    const portIn = document.body.querySelector<HTMLInputElement>('[data-testid="db-conn-port-input"]')!;
    const containerIn = document.body.querySelector<HTMLInputElement>('[data-testid="db-conn-container-input"]')!;
    expect(portIn.value).toBe('5432');

    // Switch engine to Redis -> port auto-defaults to 6379
    engineSel.value = DB_ENGINE.REDIS;
    engineSel.dispatchEvent(new Event('change'));
    await nextTick();
    expect(portIn.value).toBe('6379');

    nameIn.value = 'cache-edge';
    nameIn.dispatchEvent(new Event('input'));
    containerIn.value = 'tiki_redis';
    containerIn.dispatchEvent(new Event('input'));
    await nextTick();

    document.body.querySelector<HTMLButtonElement>('[data-testid="db-conn-save-btn"]')!.click();
    await flushPromises();

    expect(createdBody).toMatchObject({
      name: 'cache-edge',
      db_engine: 'redis',
      access_mode: 'docker_container',
      container_name: 'tiki_redis',
      port: 6379,
      read_only_only: true,
    });
    wrapper.unmount();
  });

  it('C1.3 DbWorkbenchDrawer inspects PG & Redis snapshots, executes PG SQL & Redis 19-cmd console, and downloads .gz dump + S3 dump', async () => {
    const appStore = useAppStore();
    vi.spyOn(appStore, 'requestStepUp').mockResolvedValue(SOLO_DIRECT_CONFIRMATION_TOKEN);

    const createObjUrl = vi.fn(() => 'blob:mock-dump-url');
    const revokeObjUrl = vi.fn();
    Object.defineProperty(globalThis.URL, 'createObjectURL', { value: createObjUrl, configurable: true });
    Object.defineProperty(globalThis.URL, 'revokeObjectURL', { value: revokeObjUrl, configurable: true });
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});

    const pgQueryOut: DbQueryOutput = {
      engine: DB_ENGINE.POSTGRES,
      columns: ['id', 'status'],
      rows: [['101', 'paid'], ['102', 'pending']],
      row_count: 2,
      raw_output: null,
      truncated: true,
      duration_ms: 9,
    };
    const redisQueryOut: DbQueryOutput = {
      engine: DB_ENGINE.REDIS,
      columns: [],
      rows: [],
      row_count: 1,
      raw_output: 'PONG',
      truncated: false,
      duration_ms: 2,
    };

    const dumpSha = 'a'.repeat(64);
    const dumpHeadersBox: { current: Headers | null } = { current: null };
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.includes(`/api/v1/db-ops/connections/${PG_CONN_ID}/inspect`)) {
        return jsonRes({ data: makePgSnapshot(), meta: { request_id: 'pi' } });
      }
      if (url.includes(`/api/v1/db-ops/connections/${REDIS_CONN_ID}/inspect`)) {
        return jsonRes({ data: makeRedisSnapshot(), meta: { request_id: 'ri' } });
      }
      if (url.includes(`/api/v1/db-ops/connections/${PG_CONN_ID}/query`)) {
        return jsonRes({ data: pgQueryOut, meta: { request_id: 'pq' } });
      }
      if (url.includes(`/api/v1/db-ops/connections/${REDIS_CONN_ID}/query`)) {
        return jsonRes({ data: redisQueryOut, meta: { request_id: 'rq' } });
      }
      if (url.includes(`/api/v1/db-ops/connections/${PG_CONN_ID}/dump`)) {
        dumpHeadersBox.current = new Headers(init?.headers);
        const body = JSON.parse(String(init?.body ?? '{}')) as { destination?: string };
        if (body.destination === DB_DUMP_DESTINATION.S3) {
          return jsonRes({
            data: {
              dump_id: 'dump-s3-1',
              engine: DB_ENGINE.POSTGRES,
              filename: 'prod-postgres.sql.gz',
              s3_uri: 's3://ops-backups/prod/db-dumps/prod-postgres.sql.gz',
              s3_key: 'prod/db-dumps/prod-postgres.sql.gz',
              sha256: dumpSha,
              compressed_bytes: 4096,
              truncated: false,
              duration_ms: 88,
            },
            meta: { request_id: 'ds3' },
          });
        }
        return new Response(new Uint8Array([0x1f, 0x8b, 0x08, 0x00]), {
          status: 200,
          headers: {
            'Content-Type': 'application/gzip',
            'Content-Disposition': 'attachment; filename="prod-postgres.sql.gz"',
            'X-Content-Sha256': dumpSha,
          },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'def' } });
    });

    const wrapper = mount(DbWorkbenchDrawer, {
      props: {
        open: true,
        connection: makePgConn(),
        policies: [makeS3Policy()],
        isAdmin: true,
        isOperatorOrHigher: true,
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // PG Inspect
    document.body.querySelector<HTMLButtonElement>('[data-testid="db-inspect-now-btn"]')!.click();
    await flushPromises();
    expect(document.body.textContent).toContain('PostgreSQL 16.6');
    expect(document.body.textContent).toContain('public.orders');
    expect(document.body.textContent).toContain('SELECT count(*) FROM orders');

    // PG Console: quick sample chip + run query
    document.body.querySelector<HTMLButtonElement>('[data-testid="db-subtab-console"]')!.click();
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="pg-chip-tables"]')!.click();
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="db-run-query-btn"]')!.click();
    await flushPromises();
    expect(document.body.textContent).toContain('paid');
    expect(document.body.textContent).toContain('Truncated');

    // Logical Dump (.gz download)
    document.body.querySelector<HTMLButtonElement>('[data-testid="db-subtab-dump"]')!.click();
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="db-start-dump-btn"]')!.click();
    await flushPromises();
    expect(createObjUrl).toHaveBeenCalledTimes(1);
    expect(revokeObjUrl).toHaveBeenCalledWith('blob:mock-dump-url');
    expect(dumpHeadersBox.current?.get('X-Step-Up-Token')).toBeNull();
    expect(document.body.textContent).toContain(dumpSha.slice(0, 16));

    // Logical Dump (S3)
    const s3Radio = document.body.querySelector<HTMLInputElement>('[data-testid="db-dump-dest-s3"]')!;
    s3Radio.checked = true;
    s3Radio.dispatchEvent(new Event('change'));
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="db-start-dump-btn"]')!.click();
    await flushPromises();
    expect(document.body.textContent).toContain('s3://ops-backups/prod/db-dumps/prod-postgres.sql.gz');

    // Switch drawer to Redis connection -> Inspect & 19-cmd Console
    await wrapper.setProps({ connection: makeRedisConn() });
    await flushPromises();
    document.body.querySelector<HTMLButtonElement>('[data-testid="db-subtab-overview"]')!.click();
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="db-inspect-now-btn"]')!.click();
    await flushPromises();
    expect(document.body.textContent).toContain('7.4.1');
    expect(document.body.textContent).toContain('session:abc');
    expect(document.body.textContent).toContain('db0');

    document.body.querySelector<HTMLButtonElement>('[data-testid="db-subtab-console"]')!.click();
    await nextTick();
    const cmdSel = document.body.querySelector<HTMLSelectElement>('[data-testid="redis-cmd-select"]')!;
    expect(cmdSel.options.length).toBe(19);
    document.body.querySelector<HTMLButtonElement>('[data-testid="db-run-query-btn"]')!.click();
    await flushPromises();
    expect(document.body.textContent).toContain('PONG');

    wrapper.unmount();
  });

  // =========================================================================
  // CLASS 2: Adversarial / Failure / RBAC / Secret Wipe / Team 4-Eyes
  // =========================================================================

  it('C2.1 strictly omits X-Step-Up-Token in Solo DevOps (sanitizeStepUpToken) on DB Ops mutating & dump APIs', async () => {
    const seenHeaders: Headers[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      seenHeaders.push(new Headers(init?.headers));
      const url = typeof input === 'string' ? input : input.toString();
      if (url.endsWith('/dump')) {
        return new Response(new Uint8Array([0x1f, 0x8b]), {
          status: 200,
          headers: { 'Content-Type': 'application/gzip', 'X-Content-Sha256': 'b'.repeat(64) },
        });
      }
      return jsonRes({ data: makePgConn(), meta: { request_id: 's1' } });
    });

    await createDbConnection(
      {
        node_id: NODE_ID,
        name: 'pg-solo',
        db_engine: DB_ENGINE.POSTGRES,
        access_mode: DB_ACCESS_MODE.HOST_TCP,
        read_only_only: true,
      },
      SOLO_DIRECT_CONFIRMATION_TOKEN,
    );
    await updateDbConnection(PG_CONN_ID, { name: 'pg-solo-2' }, SOLO_DIRECT_CONFIRMATION_TOKEN);
    await deleteDbConnection(PG_CONN_ID, SOLO_DIRECT_CONFIRMATION_TOKEN);
    await dumpDbConnection(
      PG_CONN_ID,
      { destination: DB_DUMP_DESTINATION.DOWNLOAD },
      SOLO_DIRECT_CONFIRMATION_TOKEN,
    );

    expect(seenHeaders).toHaveLength(4);
    for (const h of seenHeaders) {
      expect(h.get('X-Step-Up-Token')).toBeNull();
      expect(h.get('X-Workspace-Id')).toBe(WS_ID);
    }
  });

  it('C2.2 blocks non-Admin BEFORE requestStepUp on DB conn modal, hides Admin dump tab, shows 400 non-read-only SQL error, and wipes dbPassword on close', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-op', makeProfile({ role: 'operator' }));
    const appStore = useAppStore();
    const stepUpSpy = vi.spyOn(appStore, 'requestStepUp').mockResolvedValue(SOLO_DIRECT_CONFIRMATION_TOKEN);

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.endsWith('/query')) {
        return jsonRes(
          { error: { code: 'INVALID_INPUT', message: "SQL verb 'DROP' is forbidden", request_id: 'e1' } },
          400,
        );
      }
      return jsonRes({ data: [makePgConn()], meta: { request_id: 'l1' } });
    });

    // Panel hides + Add DB Connection, Edit, Delete for non-Admin
    const panel = mount(DbOpsPanel, {
      props: { hosts: [makeHost()], policies: [], isAdmin: false, isOperatorOrHigher: true, workspaceId: WS_ID },
      global: { plugins: [ui] },
    });
    await flushPromises();
    expect(panel.find('[data-testid="add-db-conn-btn"]').exists()).toBe(false);
    expect(panel.find(`[data-testid="delete-db-conn-${PG_CONN_ID}"]`).exists()).toBe(false);
    panel.unmount();

    // Workbench hides Logical Dump for non-Admin & surfaces inline 400 on forbidden SQL while keeping input
    const drawer = mount(DbWorkbenchDrawer, {
      props: {
        open: true,
        connection: makePgConn(),
        policies: [],
        isAdmin: false,
        isOperatorOrHigher: true,
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    expect(document.body.querySelector('[data-testid="db-subtab-dump"]')).toBeNull();

    document.body.querySelector<HTMLButtonElement>('[data-testid="db-subtab-console"]')!.click();
    await nextTick();
    const sqlArea = document.body.querySelector<HTMLTextAreaElement>('[data-testid="pg-sql-textarea"]')!;
    sqlArea.value = 'DROP TABLE orders';
    sqlArea.dispatchEvent(new Event('input'));
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="db-run-query-btn"]')!.click();
    await flushPromises();
    expect(document.body.textContent).toContain("SQL verb 'DROP' is forbidden");
    expect(sqlArea.value).toBe('DROP TABLE orders');
    drawer.unmount();

    // Modal blocks non-Admin before requestStepUp & wipes password on close
    const pwDraft = synthSecret('pg_pw');
    const modal = mount(DbConnectionModal, {
      props: { open: true, connection: null, hosts: [makeHost()] },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    const pwIn = document.body.querySelector<HTMLInputElement>('[data-testid="db-conn-password-input"]')!;
    expect(pwIn.type).toBe('password');
    expect(pwIn.getAttribute('autocomplete')).toBe('off');
    pwIn.value = pwDraft;
    pwIn.dispatchEvent(new Event('input'));
    await nextTick();
    expect(document.body.querySelector<HTMLButtonElement>('[data-testid="db-conn-save-btn"]')?.disabled).toBe(true);
    expect(stepUpSpy).not.toHaveBeenCalled();

    await modal.setProps({ open: false });
    await nextTick();
    await modal.setProps({ open: true });
    await nextTick();
    expect(document.body.querySelector<HTMLInputElement>('[data-testid="db-conn-password-input"]')!.value).toBe('');
    modal.unmount();
  });

  it('C2.3 renders FourEyesApprovalBar in Team 4-Eyes mode for DB connection creation and forwards X-Approval-Request-Id', async () => {
    const auth = useAuthStore();
    auth.setSession(
      'jwt-team-db',
      makeProfile({ role: 'admin', governance_mode: GOVERNANCE_MODE.TEAM_FOUR_EYES }),
    );
    const appStore = useAppStore();
    vi.spyOn(appStore, 'requestStepUp').mockResolvedValue('real-totp-db-tok');

    let capturedApprovalHeader: string | null = null;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes('/api/v1/approvals')) return jsonRes({ data: [], meta: { request_id: 'ap' } });
      if (url.includes('/api/v1/db-ops/connections') && method === 'POST') {
        capturedApprovalHeader = new Headers(init?.headers).get('X-Approval-Request-Id');
        return jsonRes({ data: makePgConn(), meta: { request_id: 'cr' } }, 201);
      }
      return jsonRes({ data: [], meta: { request_id: 'def' } });
    });

    const modal = mount(DbConnectionModal, {
      props: { open: true, connection: null, hosts: [makeHost()] },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    const nameIn = document.body.querySelector<HTMLInputElement>('[data-testid="db-conn-name-input"]')!;
    const containerIn = document.body.querySelector<HTMLInputElement>('[data-testid="db-conn-container-input"]')!;
    nameIn.value = 'team-pg';
    nameIn.dispatchEvent(new Event('input'));
    containerIn.value = 'postgres_db';
    containerIn.dispatchEvent(new Event('input'));
    await flushPromises();

    expect(document.body.querySelector('[data-testid="four-eyes-approval-bar"]')).toBeTruthy();
    const aprIn = document.body.querySelector<HTMLInputElement>('[data-testid="db-conn-approval-input"]')!;
    aprIn.value = APR_UUID;
    aprIn.dispatchEvent(new Event('input'));
    await nextTick();

    document.body.querySelector<HTMLButtonElement>('[data-testid="db-conn-save-btn"]')!.click();
    await flushPromises();
    expect(capturedApprovalHeader).toBe(APR_UUID);
    modal.unmount();
  });

  // =========================================================================
  // CLASS 3: Concurrency / Double-Submit Lock & Stale Fetch Cancellation
  // =========================================================================

  it('C3.1 enforces double-submit lock on Inspect Now and discards stale inspect results on connection switch', async () => {
    let pgInspectCalls = 0;
    const pgInspectResolver: { fn: ((r: Response) => void) | null } = { fn: null };

    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.includes(`/api/v1/db-ops/connections/${PG_CONN_ID}/inspect`)) {
        pgInspectCalls += 1;
        return new Promise<Response>((resolve) => {
          pgInspectResolver.fn = resolve;
        });
      }
      if (url.includes(`/api/v1/db-ops/connections/${REDIS_CONN_ID}/inspect`)) {
        return Promise.resolve(jsonRes({ data: makeRedisSnapshot(), meta: { request_id: 'ri' } }));
      }
      return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'def' } }));
    });

    const drawer = mount(DbWorkbenchDrawer, {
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
    await nextTick();

    const inspectBtn = document.body.querySelector<HTMLButtonElement>('[data-testid="db-inspect-now-btn"]')!;
    inspectBtn.click();
    inspectBtn.click();
    await nextTick();
    expect(pgInspectCalls).toBe(1);

    // Switch connection to Redis while PG inspect is still in-flight
    await drawer.setProps({ connection: makeRedisConn() });
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="db-inspect-now-btn"]')!.click();
    await flushPromises();
    expect(document.body.textContent).toContain('7.4.1');

    // Now resolve stale PG inspect -> must NOT overwrite Redis snapshot
    pgInspectResolver.fn?.(jsonRes({ data: makePgSnapshot(), meta: { request_id: 'stale-pg' } }));
    await flushPromises();
    expect(document.body.textContent).not.toContain('PostgreSQL 16.6');
    expect(document.body.textContent).toContain('7.4.1');

    drawer.unmount();
  });

  it('C3.2 aborts stale workspace connection list fetch on workspace switch in DbOpsPanel', async () => {
    const wsAResolver: { fn: ((r: Response) => void) | null } = { fn: null };
    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const ws = new Headers(init?.headers).get('X-Workspace-Id');
      if (url.includes('/api/v1/db-ops/connections')) {
        if (ws === WS_ID) {
          return new Promise<Response>((resolve) => {
            wsAResolver.fn = resolve;
          });
        }
        return Promise.resolve(
          jsonRes({
            data: [makePgConn({ id: 'stg-pg', workspace_id: WS_ID_B, name: 'staging-pg' })],
            meta: { request_id: 'wsb' },
          }),
        );
      }
      return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'def' } }));
    });

    const auth = useAuthStore();
    const panel = mount(DbOpsPanel, {
      props: { hosts: [makeHost()], policies: [], isAdmin: true, isOperatorOrHigher: true, workspaceId: WS_ID },
      global: { plugins: [ui] },
    });
    await nextTick();

    auth.setWorkspaceId(WS_ID_B);
    await panel.setProps({ workspaceId: WS_ID_B });
    await flushPromises();
    expect(panel.text()).toContain('staging-pg');

    wsAResolver.fn?.(
      jsonRes({
        data: [makePgConn({ id: PG_CONN_ID, workspace_id: WS_ID, name: 'stale-prod-pg' })],
        meta: { request_id: 'wsa' },
      }),
    );
    await flushPromises();
    expect(panel.text()).not.toContain('stale-prod-pg');
    expect(panel.text()).toContain('staging-pg');
    panel.unmount();
  });

  it('C2.4 Edit-mode DbConnectionModal preserves existing databaseName/username in 4-Eyes payload unless clear_* checked and unlocks submitting on workspace switch', async () => {
    const auth = useAuthStore();
    auth.setSession(
      'jwt-team-dbedit',
      makeProfile({ role: 'admin', governance_mode: GOVERNANCE_MODE.TEAM_FOUR_EYES }),
    );
    const appStore = useAppStore();
    vi.spyOn(appStore, 'requestStepUp').mockResolvedValue('real-totp-db-edit');

    const captured: { approvalPayload: Record<string, unknown> | null } = { approvalPayload: null };
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes('/api/v1/approvals') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}')) as { payload?: Record<string, unknown> };
        captured.approvalPayload = body.payload ?? null;
        return jsonRes({ data: { id: APR_UUID, status: 'pending', action_kind: ACTION_DB_CONN_MUTATE, target_id: PG_CONN_ID }, meta: { request_id: 'ap' } }, 201);
      }
      if (url.includes('/api/v1/approvals')) return jsonRes({ data: [], meta: { request_id: 'al' } });
      if (url.includes(`/api/v1/db-ops/connections/${PG_CONN_ID}`) && method === 'PUT') {
        return new Promise<Response>(() => {}); // stays pending to verify unlock on workspace switch
      }
      return jsonRes({ data: [], meta: { request_id: 'd' } });
    });

    const modal = mount(DbConnectionModal, {
      props: { open: true, connection: makePgConn({ database_name: 'app_prod', username: 'ro_auditor' }), hosts: [makeHost()] },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // Clear databaseName & username inputs WITHOUT checking clear_* -> backend keeps existing values!
    const dbIn = document.body.querySelector<HTMLInputElement>('[data-testid="db-conn-dbname-input"]')!;
    const userIn = document.body.querySelector<HTMLInputElement>('[data-testid="db-conn-username-input"]')!;
    dbIn.value = '';
    dbIn.dispatchEvent(new Event('input'));
    userIn.value = '';
    userIn.dispatchEvent(new Event('input'));
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="four-eyes-request-btn"]')!.click();
    await flushPromises();
    expect(captured.approvalPayload?.database_name).toBe('app_prod');
    expect(captured.approvalPayload?.username).toBe('ro_auditor');

    // Submit mid-flight then switch workspace -> submitting must unlock cleanly
    const aprIn = document.body.querySelector<HTMLInputElement>('[data-testid="db-conn-approval-input"]')!;
    aprIn.value = APR_UUID;
    aprIn.dispatchEvent(new Event('input'));
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="db-conn-save-btn"]')!.click();
    await nextTick();
    auth.setWorkspaceId(WS_ID_B);
    await flushPromises();
    // Re-enter valid approval UUID after workspace wipe -> save button must NOT be permanently stuck disabled
    aprIn.value = APR_UUID;
    aprIn.dispatchEvent(new Event('input'));
    await nextTick();
    expect(document.body.querySelector<HTMLButtonElement>('[data-testid="db-conn-save-btn"]')?.disabled).toBe(false);
    modal.unmount();
  });

  it('C3.3 resets stale delete approval UUID when switching target DB connection row in Team 4-Eyes mode', async () => {
    const auth = useAuthStore();
    auth.setSession(
      'jwt-team-dbdel',
      makeProfile({ role: 'admin', governance_mode: GOVERNANCE_MODE.TEAM_FOUR_EYES }),
    );
    const appStore = useAppStore();
    const stepUpSpy = vi.spyOn(appStore, 'requestStepUp').mockResolvedValue('real-totp-del');
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.includes('/api/v1/db-ops/connections')) {
        return jsonRes({ data: [makePgConn(), makeRedisConn()], meta: { request_id: 'l' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'd' } });
    });

    const panel = mount(DbOpsPanel, {
      props: { hosts: [makeHost()], policies: [], isAdmin: true, isOperatorOrHigher: true, workspaceId: WS_ID },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // Open Team 4-Eyes delete card for PG -> enter UUID -> click Delete on Redis row -> must clear UUID & NOT call stepUp!
    await panel.find(`[data-testid="delete-db-conn-${PG_CONN_ID}"]`).trigger('click');
    await flushPromises();
    const delIn = panel.find<HTMLInputElement>('[data-testid="db-delete-approval-input"]');
    await delIn.setValue(APR_UUID);
    expect(delIn.element.value).toBe(APR_UUID);

    await panel.find(`[data-testid="delete-db-conn-${REDIS_CONN_ID}"]`).trigger('click');
    await flushPromises();
    expect(stepUpSpy).not.toHaveBeenCalled();
    expect(panel.find<HTMLInputElement>('[data-testid="db-delete-approval-input"]').element.value).toBe('');
    panel.unmount();
  });

  it('C2.5 dumpDbConnection clears session on failed 401 refresh and retries once on 403 STEP_UP_REQUIRED', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-dump-403', makeProfile({ role: 'admin' }));
    const appStore = useAppStore();
    const stepUpSpy = vi.spyOn(appStore, 'requestStepUp').mockResolvedValue('retried-totp-tok');
    let dumpCalls = 0;
    let retryHeader: string | null = null;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.includes('/dump')) {
        dumpCalls += 1;
        if (dumpCalls === 1) {
          return jsonRes(
            { error: { code: 'STEP_UP_REQUIRED', message: 'Step-Up required' } },
            403,
          );
        }
        retryHeader = new Headers(init?.headers).get('X-Step-Up-Token');
        return new Response(new Uint8Array([31, 139, 8, 0]), {
          status: 200,
          headers: { 'Content-Type': 'application/gzip', 'Content-Disposition': 'attachment; filename="retry.sql.gz"' },
        });
      }
      return jsonRes({ error: { code: 'UNAUTHORIZED', message: 'Refresh rejected' } }, 401);
    });

    const retried = await dumpDbConnection(PG_CONN_ID, { destination: DB_DUMP_DESTINATION.DOWNLOAD });
    expect(stepUpSpy).toHaveBeenCalledTimes(1);
    expect(retryHeader).toBe('retried-totp-tok');
    expect(retried.kind).toBe('download');

    // Now simulate 401 with failed refresh -> session must be cleared
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      jsonRes({ error: { code: 'TOKEN_EXPIRED', message: 'Expired' } }, 401),
    );
    await expect(
      dumpDbConnection(PG_CONN_ID, { destination: DB_DUMP_DESTINATION.DOWNLOAD }),
    ).rejects.toThrow('Expired');
    expect(auth.accessToken).toBeNull();
  });
});
