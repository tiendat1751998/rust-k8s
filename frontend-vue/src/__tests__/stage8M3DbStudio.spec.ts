import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { nextTick } from 'vue';
import ui from '@nuxt/ui/vue-plugin';
import { canonicalJsonStringify, computeCanonicalSha256Hex } from '@/api/approvals';
import { GOVERNANCE_MODE, SOLO_DIRECT_CONFIRMATION_TOKEN } from '@/api/governance';
import {
  ACTION_DB_REDIS_MUTATE,
  ACTION_DB_SESSION_SIGNAL,
  DB_ACCESS_MODE,
  DB_CONN_STATUS,
  DB_ENGINE,
  DB_TLS_MODE,
  PG_SESSION_SIGNAL,
  REDIS_KEY_TYPE,
  REDIS_MUTATE_ACTION,
  buildHostRedisMutateApprovalPayload,
  computeDbTargetSha256,
  computeUtf8Sha256Hex,
  dbConnectionToTargetShaInput,
  type DbConnectionDto,
} from '@/api/dbOps';
import {
  EXPLAIN_MAX_DEPTH,
  MAX_SQL_STUDIO_HISTORY,
  MAX_SQL_STUDIO_TAB_BYTES,
  MAX_SQL_STUDIO_TABS,
  analyzeExplainPlan,
  buildHostRedisStudioMutateApprovalPayload,
  buildPgStudioStorageKey,
  exportRowsToCsv,
  exportRowsToJson,
  flattenExplainPlan,
  isValidRedisDecimalScore,
  isValidRedisStreamEntryId,
  truncateUtf8Bytes,
  type DbExplainResult,
  type DbLocksResult,
  type RedisDiagnosticsResult,
} from '@/api/dbStudio';
import {
  CAPABILITY,
  GRANT_EFFECT,
  RESOURCE_KIND,
  type EffectivePermissionsDto,
} from '@/api/iam';
import { createAppRouter } from '@/router';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore, type AuthUserProfile } from '@/stores/authStore';
import DatabasesCenterView from '@/views/DatabasesCenterView.vue';
import DbWorkbenchDrawer from '@/components/backups/DbWorkbenchDrawer.vue';
import RedisKeyStudioPanel from '@/components/backups/db/RedisKeyStudioPanel.vue';
import RedisCollectionEditor from '@/components/backups/db/RedisCollectionEditor.vue';
import RedisDiagnosticsPanel from '@/components/backups/db/RedisDiagnosticsPanel.vue';
import PgMultiTabSqlStudio from '@/components/backups/db/PgMultiTabSqlStudio.vue';
import PgExplainPlanTree from '@/components/backups/db/PgExplainPlanTree.vue';
import PgLocksInspector from '@/components/backups/db/PgLocksInspector.vue';

const WS_A = '8111aaaa-2222-4333-8444-555555555501';
const WS_B = '8111aaaa-2222-4333-8444-555555555502';
const NODE_ID = '8222bbbb-2222-4333-8444-555555555501';
const PG_CONN_ID = '8333cccc-2222-4333-8444-555555555501';
const REDIS_CONN_ID = '8333cccc-2222-4333-8444-555555555502';
const APPROVAL_UUID = '8444dddd-2222-4333-8444-555555555501';
const USER_C_ID = '8555eeee-2222-4333-8444-555555555503';

const realSetTimeout = globalThis.setTimeout.bind(globalThis);
const realDateNow = Date.now.bind(Date);

async function waitForButtonEnabled(
  wrapper: {
    find: (selector: string) => {
      exists: () => boolean;
      attributes: (name: string) => string | undefined;
    };
  },
  selector: string,
  timeoutMs = 5_000,
): Promise<void> {
  const deadline = realDateNow() + timeoutMs;
  for (;;) {
    await flushPromises();
    await nextTick();
    const btn = wrapper.find(selector);
    if (btn.exists() && btn.attributes('disabled') === undefined) {
      return;
    }
    if (realDateNow() >= deadline) {
      throw new Error(`Timed out after ${timeoutMs}ms waiting for ${selector} to become enabled`);
    }
    await new Promise<void>((resolve) => {
      realSetTimeout(resolve, 10);
    });
  }
}

const jsonRes = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });

function makeProfile(overrides: Partial<AuthUserProfile> = {}): AuthUserProfile {
  const role = overrides.role ?? 'admin';
  const governance_mode = overrides.governance_mode ?? GOVERNANCE_MODE.SOLO_DEVOPS;
  const wsId = overrides.workspace_id ?? WS_A;
  return {
    id: overrides.id ?? 'u-m83-admin',
    email: overrides.email ?? 'dba@example.com',
    display_name: overrides.display_name ?? 'Studio Admin',
    role,
    workspace_id: wsId,
    totp_enabled: overrides.totp_enabled ?? true,
    is_superadmin: overrides.is_superadmin ?? false,
    governance_mode,
    active_admin_count: governance_mode === GOVERNANCE_MODE.SOLO_DEVOPS ? 1 : 2,
    require_mfa: false,
    workspaces: [
      {
        id: WS_A,
        slug: 'prod',
        name: 'Prod Ops',
        role,
        governance_mode,
        active_admin_count: governance_mode === GOVERNANCE_MODE.SOLO_DEVOPS ? 1 : 2,
        require_mfa: false,
      },
      {
        id: WS_B,
        slug: 'staging',
        name: 'Staging Ops',
        role,
        governance_mode,
        active_admin_count: 1,
        require_mfa: false,
      },
    ],
    ...overrides,
  };
}

function makePgConn(overrides: Partial<DbConnectionDto> = {}): DbConnectionDto {
  return {
    id: PG_CONN_ID,
    workspace_id: WS_A,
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
    last_inspected_at: '2026-12-12T06:00:00Z',
    last_status: DB_CONN_STATUS.HEALTHY,
    last_error: null,
    created_by: 'u-m83-admin',
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-12T06:00:00Z',
    ...overrides,
  };
}

function makeRedisConn(overrides: Partial<DbConnectionDto> = {}): DbConnectionDto {
  return {
    id: REDIS_CONN_ID,
    workspace_id: WS_A,
    node_id: NODE_ID,
    name: 'tiki_redis',
    db_engine: DB_ENGINE.REDIS,
    access_mode: DB_ACCESS_MODE.DOCKER_CONTAINER,
    container_name: 'tiki_redis',
    host: '127.0.0.1',
    port: 6379,
    database_name: '0',
    username: null,
    has_password: true,
    password_key_version: 1,
    tls_mode: DB_TLS_MODE.DISABLE,
    read_only_only: true,
    last_inspected_at: '2026-12-12T06:00:00Z',
    last_status: DB_CONN_STATUS.HEALTHY,
    last_error: null,
    created_by: 'u-m83-admin',
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-12T06:00:00Z',
    ...overrides,
  };
}

function makeUserCPerms(withWrite: boolean): EffectivePermissionsDto {
  const grants = [
    {
      effect: GRANT_EFFECT.ALLOW,
      capability: CAPABILITY.REDIS_READ,
      resource_kind: RESOURCE_KIND.DB_CONNECTION,
      resource_id: REDIS_CONN_ID,
    },
    ...(withWrite
      ? [
          {
            effect: GRANT_EFFECT.ALLOW,
            capability: CAPABILITY.REDIS_WRITE,
            resource_kind: RESOURCE_KIND.DB_CONNECTION,
            resource_id: REDIS_CONN_ID,
          },
        ]
      : []),
  ];
  return {
    workspace_id: WS_A,
    user_id: USER_C_ID,
    base_role: 'viewer',
    is_superadmin: false,
    custom_policy_only: true,
    allowed_cluster_ids: null,
    allowed_namespaces: null,
    assigned_roles: [],
    effective_capabilities: withWrite
      ? [CAPABILITY.REDIS_READ, CAPABILITY.REDIS_WRITE]
      : [CAPABILITY.REDIS_READ],
    grants,
  };
}

function makePgScopedPerms(withWrite: boolean): EffectivePermissionsDto {
  return {
    workspace_id: WS_A,
    user_id: USER_C_ID,
    base_role: 'viewer',
    is_superadmin: false,
    custom_policy_only: true,
    allowed_cluster_ids: null,
    allowed_namespaces: null,
    assigned_roles: [],
    effective_capabilities: withWrite
      ? [CAPABILITY.POSTGRES_READ, CAPABILITY.POSTGRES_WRITE]
      : [CAPABILITY.POSTGRES_READ],
    grants: [
      {
        effect: GRANT_EFFECT.ALLOW,
        capability: CAPABILITY.POSTGRES_READ,
        resource_kind: RESOURCE_KIND.DB_CONNECTION,
        resource_id: PG_CONN_ID,
      },
      ...(withWrite
        ? [
            {
              effect: GRANT_EFFECT.ALLOW,
              capability: CAPABILITY.POSTGRES_WRITE,
              resource_kind: RESOURCE_KIND.DB_CONNECTION,
              resource_id: PG_CONN_ID,
            },
          ]
        : []),
    ],
  };
}

function makeSampleExplainResult(): DbExplainResult {
  return {
    analyze: true,
    planning_time_ms: 0.42,
    execution_time_ms: 48.2,
    total_cost: 912.5,
    plan_json: [
      {
        Plan: {
          'Node Type': 'Hash Join',
          'Join Type': 'Inner',
          'Hash Cond': '(o.user_id = u.id)',
          'Startup Cost': 12.5,
          'Total Cost': 912.5,
          'Plan Rows': 1500,
          'Actual Startup Time': 4.0,
          'Actual Total Time': 47.5,
          'Actual Rows': 1500,
          'Actual Loops': 1,
          'Shared Hit Blocks': 40,
          'Shared Read Blocks': 10,
          Plans: [
            {
              'Node Type': 'Seq Scan',
              'Relation Name': 'orders',
              Alias: 'o',
              Filter: "(status = 'pending'::text)",
              'Startup Cost': 0,
              'Total Cost': 820.0,
              'Plan Rows': 4500,
              'Actual Startup Time': 0.2,
              'Actual Total Time': 38.0,
              'Actual Rows': 4200,
              'Actual Loops': 1,
              'Rows Removed by Filter': 12000,
              'Shared Hit Blocks': 120,
              'Shared Read Blocks': 80,
            },
            {
              'Node Type': 'Hash',
              'Startup Cost': 10.0,
              'Total Cost': 10.0,
              'Plan Rows': 200,
              'Actual Startup Time': 1.2,
              'Actual Total Time': 1.5,
              'Actual Rows': 200,
              'Actual Loops': 1,
              'Shared Hit Blocks': 15,
              'Shared Read Blocks': 0,
              Plans: [
                {
                  'Node Type': 'Index Scan',
                  'Relation Name': 'users',
                  'Index Name': 'users_pkey',
                  'Startup Cost': 0.29,
                  'Total Cost': 8.5,
                  'Plan Rows': 200,
                  'Actual Startup Time': 0.1,
                  'Actual Total Time': 0.6,
                  'Actual Rows': 200,
                  'Actual Loops': 1,
                  'Shared Hit Blocks': 15,
                  'Shared Read Blocks': 0,
                },
              ],
            },
          ],
        },
        'Planning Time': 0.42,
        'Execution Time': 48.2,
      },
    ],
    truncated: false,
    duration_ms: 51,
  };
}

function makeSampleDiagnostics(): RedisDiagnosticsResult {
  return {
    server_version: '8.0.1',
    uptime_secs: 172_800,
    used_memory_bytes: 33_554_432,
    used_memory_peak_bytes: 50_331_648,
    used_memory_rss_bytes: 41_943_040,
    maxmemory_bytes: 134_217_728,
    mem_fragmentation_ratio: '1.25',
    connected_clients: 24,
    blocked_clients: 1,
    instantaneous_ops_per_sec: 4820,
    keyspace_hits: 9400,
    keyspace_misses: 600,
    evicted_keys: 12,
    expired_keys: 850,
    total_keys: 12_450,
    slowlog_entries: [
      {
        id: 101,
        timestamp_unix: 1_765_500_100,
        duration_us: 3_500,
        command_preview: 'HGETALL session:alpha',
        client_addr: '10.0.1.10:42100',
        client_name: 'api-gw',
      },
      {
        id: 102,
        timestamp_unix: 1_765_500_200,
        duration_us: 45_000,
        command_preview: 'ZRANGE leaderboard:daily 0 500',
        client_addr: '10.0.1.11:42102',
        client_name: 'rank-svc',
      },
      {
        id: 103,
        timestamp_unix: 1_765_500_300,
        duration_us: 185_000,
        command_preview: 'XRANGE events:orders - +',
        client_addr: '10.0.1.12:42105',
        client_name: null,
      },
    ],
    slowlog_truncated: false,
    captured_at: '2026-12-12T06:30:00Z',
    duration_ms: 9,
  };
}

function makeSampleLocks(): DbLocksResult {
  return {
    locks: [
      {
        pid: 4100,
        usename: 'app_writer',
        datname: 'app_prod',
        state: 'idle in transaction',
        wait_event_type: 'Client',
        wait_event: 'ClientRead',
        blocking_pids: [],
        duration_ms: 19_200,
        query_preview: 'UPDATE orders SET status = $1 WHERE id = $2',
        lock_mode: 'RowExclusiveLock',
        lock_type: 'relation',
        granted: true,
        relation_name: 'public.orders',
        is_current_backend: false,
        is_blocker: true,
      },
      {
        pid: 4105,
        usename: 'checkout_svc',
        datname: 'app_prod',
        state: 'active',
        wait_event_type: 'Lock',
        wait_event: 'transactionid',
        blocking_pids: [4100],
        duration_ms: 11_400,
        query_preview: 'UPDATE orders SET paid = true WHERE id = $1',
        lock_mode: 'ShareLock',
        lock_type: 'transactionid',
        granted: false,
        relation_name: 'public.orders',
        is_current_backend: false,
        is_blocker: false,
      },
      {
        pid: 4199,
        usename: 'postgres',
        datname: 'app_prod',
        state: 'active',
        wait_event_type: null,
        wait_event: null,
        blocking_pids: [],
        duration_ms: 3,
        query_preview: 'SELECT * FROM pg_locks',
        lock_mode: 'AccessShareLock',
        lock_type: 'relation',
        granted: true,
        relation_name: 'pg_catalog.pg_locks',
        is_current_backend: true,
        is_blocker: false,
      },
    ],
    waiting_count: 1,
    blocking_root_pids: [4100],
    truncated: false,
    captured_at: '2026-12-12T06:40:00Z',
    duration_ms: 7,
  };
}

describe('Stage 8 M8.3B — Redis 8 6-Structure Deep Studio, PG16 SQL/EXPLAIN/Locks Studio & User C Zero-403 IAM', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    localStorage.clear();
    sessionStorage.clear();
    useAuthStore().setSession('jwt-m83-admin', makeProfile());
    document.body.innerHTML = '';
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    document.body.innerHTML = '';
  });

  // =========================================================================
  // CLASS 1A: Canonical 4-Eyes Wire Builders (7-key legacy vs 12-key studio) + EXPLAIN/CSV Helpers
  // =========================================================================

  it('C1.1 locks all 16 Redis verbs, delegates 7-key legacy set/delete/expire byte-identically, and emits exact 12-key UTF-8 alphabetical payloads for 13 studio verbs', async () => {
    expect(Object.values(REDIS_MUTATE_ACTION)).toEqual([
      'set',
      'delete',
      'expire',
      'persist',
      'hset',
      'hdel',
      'lpush',
      'rpush',
      'lset',
      'lrem',
      'sadd',
      'srem',
      'zadd',
      'zrem',
      'xadd',
      'xdel',
    ]);

    const targetSha = await computeDbTargetSha256(dbConnectionToTargetShaInput(makeRedisConn()));
    const valSha = await computeUtf8Sha256Hex('{"enabled":true}');
    if (!valSha) throw new Error('WebCrypto SHA-256 required');

    // Legacy 7-key set matches v10_db_redis_mutate_set byte-identically
    const legacyDirect = buildHostRedisMutateApprovalPayload({
      node_id: NODE_ID,
      redis_db: 0,
      key: 'cache:feature:checkout',
      action: REDIS_MUTATE_ACTION.SET,
      value_sha256: valSha,
      ttl_secs: 300,
      target_sha256: targetSha,
    });
    const studioSet = await buildHostRedisStudioMutateApprovalPayload({
      node_id: NODE_ID,
      redis_db: 0,
      key: 'cache:feature:checkout',
      action: REDIS_MUTATE_ACTION.SET,
      value: '{"enabled":true}',
      ttl_secs: 300,
      target_sha256: targetSha,
    });
    expect(Object.keys(studioSet).sort()).toEqual([
      'action',
      'key',
      'node_id',
      'redis_db',
      'target_sha256',
      'ttl_secs',
      'value_sha256',
    ]);
    expect(canonicalJsonStringify(studioSet)).toBe(canonicalJsonStringify(legacyDirect));
    expect(await computeCanonicalSha256Hex(studioSet)).toBe(
      await computeCanonicalSha256Hex(legacyDirect),
    );

    const EXPECTED_12_KEYS = [
      'action',
      'count',
      'field',
      'index',
      'key',
      'node_id',
      'redis_db',
      'score',
      'stream_id',
      'target_sha256',
      'ttl_secs',
      'value_sha256',
    ];

    // hset
    const hsetValSha = await computeUtf8Sha256Hex('enterprise');
    const hsetPayload = await buildHostRedisStudioMutateApprovalPayload({
      node_id: NODE_ID,
      redis_db: 0,
      key: 'user:profile:1',
      action: REDIS_MUTATE_ACTION.HSET,
      field: 'plan',
      value: 'enterprise',
      target_sha256: targetSha,
    });
    expect(Object.keys(hsetPayload)).toEqual(EXPECTED_12_KEYS);
    expect(hsetPayload).toEqual({
      action: 'hset',
      count: null,
      field: 'plan',
      index: null,
      key: 'user:profile:1',
      node_id: NODE_ID,
      redis_db: 0,
      score: null,
      stream_id: null,
      target_sha256: targetSha,
      ttl_secs: null,
      value_sha256: hsetValSha,
    });

    // zadd: decimal-string score trimmed, NEVER parsed to float in JSON
    const zaddValSha = await computeUtf8Sha256Hex('node-alpha');
    const zaddPayload = await buildHostRedisStudioMutateApprovalPayload({
      node_id: NODE_ID,
      redis_db: 0,
      key: 'leaderboard:daily',
      action: REDIS_MUTATE_ACTION.ZADD,
      score: '  99.500  ',
      value: 'node-alpha',
      target_sha256: targetSha,
    });
    expect(Object.keys(zaddPayload)).toEqual(EXPECTED_12_KEYS);
    expect(zaddPayload.score).toBe('99.500');
    expect(typeof zaddPayload.score).toBe('string');
    expect(zaddPayload.value_sha256).toBe(zaddValSha);
    expect(zaddPayload.ttl_secs).toBeNull();
    expect(canonicalJsonStringify(zaddPayload)).toContain('"score":"99.500"');

    // xadd: value_sha256 === sha256Hex(JSON.stringify(stream_fields.map(f => [f.field, f.value])))
    const streamFields = [
      { field: 'event', value: 'order_paid' },
      { field: 'amount', value: '4200' },
    ];
    const xaddExpectedSha = await computeUtf8Sha256Hex(
      JSON.stringify([
        ['event', 'order_paid'],
        ['amount', '4200'],
      ]),
    );
    const xaddPayload = await buildHostRedisStudioMutateApprovalPayload({
      node_id: NODE_ID,
      redis_db: 0,
      key: 'events:orders',
      action: REDIS_MUTATE_ACTION.XADD,
      stream_id: ' * ',
      stream_fields: streamFields,
      target_sha256: targetSha,
    });
    expect(Object.keys(xaddPayload)).toEqual(EXPECTED_12_KEYS);
    expect(xaddPayload).toEqual({
      action: 'xadd',
      count: null,
      field: null,
      index: null,
      key: 'events:orders',
      node_id: NODE_ID,
      redis_db: 0,
      score: null,
      stream_id: '*',
      target_sha256: targetSha,
      ttl_secs: null,
      value_sha256: xaddExpectedSha,
    });

    // persist, hdel, xdel MUST emit value_sha256: null
    const persistPayload = await buildHostRedisStudioMutateApprovalPayload({
      node_id: NODE_ID,
      redis_db: 0,
      key: 'session:sticky',
      action: REDIS_MUTATE_ACTION.PERSIST,
      value: 'ignored-secret',
      ttl_secs: 99,
      target_sha256: targetSha,
    });
    expect(Object.keys(persistPayload)).toEqual(EXPECTED_12_KEYS);
    expect(persistPayload.value_sha256).toBeNull();
    expect(persistPayload.ttl_secs).toBeNull();

    const hdelPayload = await buildHostRedisStudioMutateApprovalPayload({
      node_id: NODE_ID,
      redis_db: 0,
      key: 'user:profile:1',
      action: REDIS_MUTATE_ACTION.HDEL,
      field: 'legacy_flag',
      value: 'ignored',
      target_sha256: targetSha,
    });
    expect(hdelPayload.field).toBe('legacy_flag');
    expect(hdelPayload.value_sha256).toBeNull();

    const xdelPayload = await buildHostRedisStudioMutateApprovalPayload({
      node_id: NODE_ID,
      redis_db: 0,
      key: 'events:orders',
      action: REDIS_MUTATE_ACTION.XDEL,
      stream_id: '1765500000000-0',
      target_sha256: targetSha,
    });
    expect(xdelPayload.stream_id).toBe('1765500000000-0');
    expect(xdelPayload.value_sha256).toBeNull();

    // P0 parity: omitted stream_id on xadd defaults to '*', omitted count on lrem defaults to 1, explicit count: 0 preserved
    const xaddOmittedId = await buildHostRedisStudioMutateApprovalPayload({
      node_id: NODE_ID,
      redis_db: 0,
      key: 'events:orders',
      action: REDIS_MUTATE_ACTION.XADD,
      stream_fields: streamFields,
      target_sha256: targetSha,
    });
    expect(Object.keys(xaddOmittedId)).toEqual(EXPECTED_12_KEYS);
    expect(xaddOmittedId.stream_id).toBe('*');
    expect(xaddOmittedId.count).toBeNull();
    expect(xaddOmittedId.value_sha256).toBe(xaddExpectedSha);

    const lremValSha = await computeUtf8Sha256Hex('job-stale');
    const lremOmittedCount = await buildHostRedisStudioMutateApprovalPayload({
      node_id: NODE_ID,
      redis_db: 0,
      key: 'queue:jobs',
      action: REDIS_MUTATE_ACTION.LREM,
      value: 'job-stale',
      target_sha256: targetSha,
    });
    expect(Object.keys(lremOmittedCount)).toEqual(EXPECTED_12_KEYS);
    expect(lremOmittedCount.count).toBe(1);
    expect(lremOmittedCount.stream_id).toBeNull();
    expect(lremOmittedCount.value_sha256).toBe(lremValSha);

    const lremZeroCount = await buildHostRedisStudioMutateApprovalPayload({
      node_id: NODE_ID,
      redis_db: 0,
      key: 'queue:jobs',
      action: REDIS_MUTATE_ACTION.LREM,
      count: 0,
      value: 'job-stale',
      target_sha256: targetSha,
    });
    expect(lremZeroCount.count).toBe(0);
    expect(lremZeroCount.value_sha256).toBe(lremValSha);

    // P2 client validation parity: score <= 32 chars & finite, stream entry ID rejects '*'
    expect(isValidRedisDecimalScore('-99.500')).toBe(true);
    expect(isValidRedisDecimalScore('1'.repeat(33))).toBe(false);
    expect(isValidRedisDecimalScore('1e999')).toBe(false);
    expect(isValidRedisDecimalScore('Infinity')).toBe(false);
    expect(isValidRedisStreamEntryId('1765500000000-0')).toBe(true);
    expect(isValidRedisStreamEntryId('*')).toBe(false);
    expect(isValidRedisStreamEntryId('bad-id')).toBe(false);

    // UTF-8 safe byte truncation helper
    const emojiBurst = '🚀'.repeat(5_000); // 20,000 UTF-8 bytes
    const truncated = truncateUtf8Bytes(emojiBurst, MAX_SQL_STUDIO_TAB_BYTES);
    expect(new TextEncoder().encode(truncated).length).toBeLessThanOrEqual(MAX_SQL_STUDIO_TAB_BYTES);
    expect(truncated.endsWith('\uFFFD')).toBe(false);
  });

  it('C1.2 analyzes & flattens PG EXPLAIN plans (exclusive time, hottest node, buffers, Seq Scan warning, <= 64 depth cap) and exports RFC 4180 CSV/JSON', () => {
    const sample = makeSampleExplainResult();
    const analysis = analyzeExplainPlan(sample.plan_json);
    expect(analysis).not.toBeNull();
    expect(analysis!.depthTruncated).toBe(false);
    expect(analysis!.totalNodes).toBe(4);
    expect(analysis!.totalBufferHit).toBe(190);
    expect(analysis!.totalBufferRead).toBe(90);
    expect(analysis!.bufferHitRatioPct).toBeCloseTo((190 / 280) * 100, 1);

    const flat = flattenExplainPlan(sample.plan_json);
    expect(flat).toHaveLength(4);
    const joinNode = flat[0];
    const seqNode = flat[1];
    const hashNode = flat[2];
    const idxNode = flat[3];

    // Exclusive time: Hash Join = 47.5*1 - (38.0 + 1.5) = 8.0ms; Seq Scan = 38.0ms (hottest!)
    expect(joinNode.exclusiveTimeMs).toBeCloseTo(8.0, 2);
    expect(seqNode.exclusiveTimeMs).toBeCloseTo(38.0, 2);
    expect(hashNode.exclusiveTimeMs).toBeCloseTo(0.9, 2);
    expect(idxNode.exclusiveTimeMs).toBeCloseTo(0.6, 2);
    expect(analysis!.hottestNodeId).toBe(seqNode.id);
    expect(seqNode.seqScanWarning).toBe(true);
    expect(idxNode.seqScanWarning).toBe(false);

    // Pathological 75-deep nested plan MUST cap at EXPLAIN_MAX_DEPTH (64) without stack overflow
    let deepPlan: Record<string, unknown> = {
      'Node Type': 'Result',
      'Total Cost': 1,
    };
    for (let i = 0; i < 75; i += 1) {
      deepPlan = {
        'Node Type': 'Subquery Scan',
        'Total Cost': i + 2,
        Plans: [deepPlan],
      };
    }
    const capped = analyzeExplainPlan({ Plan: deepPlan });
    expect(capped).not.toBeNull();
    expect(capped!.depthTruncated).toBe(true);
    expect(capped!.maxDepthObserved).toBeLessThanOrEqual(EXPLAIN_MAX_DEPTH);

    const csv = exportRowsToCsv(['id', 'formula'], [['1', '=1+1'], ['2', 'a,"b"']]);
    expect(csv).toBe("id,formula\r\n1,'=1+1\r\n2,\"a,\"\"b\"\"\"\r\n");
    expect(JSON.parse(exportRowsToJson(['id'], [['1'], [null]]))).toEqual([
      { id: '1' },
      { id: null },
    ]);
  });

  // =========================================================================
  // CLASS 1B & 2A: User C Zero-403 IAM Flow & Per-Connection Read vs Write Gating
  // =========================================================================

  it('C1.3 & C2.1: User C (redis:read|write on tiki_redis only) redirects /backups -> /databases with ZERO calls to /backups/runs or /backups/policies, sees NO Add/Edit/Delete controls, and unlocks Redis Studio writes while read-only hides writes', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-user-c', makeProfile({ id: USER_C_ID, role: 'viewer' }));
    auth.setPermissions(makeUserCPerms(true));

    const fetchedUrls: string[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      fetchedUrls.push(url);
      if (url.includes('/api/v1/db-ops/connections')) {
        return jsonRes({ data: [makeRedisConn()], meta: { request_id: 'c-conn' } });
      }
      if (url.endsWith(`/api/v1/hosts/${NODE_ID}/db/redis/keys`)) {
        return jsonRes({
          data: {
            cursor: 0,
            next_cursor: 0,
            pattern: '*',
            keys: [{ key: 'cart:u1', key_type: 'hash', ttl_secs: 600 }],
            truncated: false,
            duration_ms: 2,
          },
          meta: { request_id: 'c-rk' },
        });
      }
      return jsonRes({ error: { code: 'FORBIDDEN', message: 'unexpected 403' } }, 403);
    });

    const router = createAppRouter(createMemoryHistory());
    await router.push('/backups');
    await router.isReady();
    expect(router.currentRoute.value.path).toBe('/databases');

    await router.push('/databases?tab=connections');
    await router.isReady();

    const wrapper = mount(DatabasesCenterView, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // ZERO 403 bursts: never called backups/runs, backups/policies, backups/storage, hosts, pg-ha, or settings
    expect(fetchedUrls.some((u) => u.includes('/backups/runs'))).toBe(false);
    expect(fetchedUrls.some((u) => u.includes('/backups/policies'))).toBe(false);
    expect(fetchedUrls.some((u) => u.includes('/backups/storage'))).toBe(false);
    expect(fetchedUrls.some((u) => u.includes('/api/v1/hosts') && !u.includes('/db/redis/'))).toBe(false);
    expect(fetchedUrls.some((u) => u.includes('/api/v1/settings'))).toBe(false);
    expect(fetchedUrls.some((u) => u.includes('/pg-ha'))).toBe(false);
    expect(fetchedUrls.some((u) => u.includes('/api/v1/db-ops/connections'))).toBe(true);

    // PG HA tab hidden for Redis-only user; Studio Workbench & Saved Connections shown
    const tabLabels = wrapper
      .findAll('.underline-tabs [role="tab"]')
      .map((t) => t.text().replace(/\s*\(\d+\)\s*$/, '').trim());
    expect(tabLabels).toEqual(['Studio Workbench', 'Saved Connections']);
    expect(wrapper.text()).toContain('tiki_redis');

    // No Add / Edit / Delete DB connection controls (db_connections:manage is false)
    expect(wrapper.find('[data-testid="add-db-conn-btn"]').exists()).toBe(false);
    expect(wrapper.find(`[data-testid="edit-db-conn-${REDIS_CONN_ID}"]`).exists()).toBe(false);
    expect(wrapper.find(`[data-testid="delete-db-conn-${REDIS_CONN_ID}"]`).exists()).toBe(false);

    // Open Workbench -> Redis 8 Studio & Logical Dump unlocked for User C (redis:write)
    await wrapper.find(`[data-testid="open-db-workbench-${REDIS_CONN_ID}"]`).trigger('click');
    await flushPromises();
    expect(document.body.querySelector('[data-testid="db-subtab-redis-keys"]')).not.toBeNull();
    expect(document.body.querySelector('[data-testid="db-subtab-redis-diagnostics"]')).not.toBeNull();
    expect(document.body.querySelector('[data-testid="db-subtab-dump"]')).not.toBeNull();

    document.body.querySelector<HTMLButtonElement>('[data-testid="db-subtab-redis-keys"]')!.click();
    await flushPromises();
    expect(document.body.querySelector('[data-testid="redis-studio-new-key-btn"]')).not.toBeNull();

    // Downgrade to read-only redis:read -> write controls & Dump tab MUST disappear
    auth.setPermissions(makeUserCPerms(false));
    await nextTick();
    expect(document.body.querySelector('[data-testid="db-subtab-dump"]')).toBeNull();
    expect(document.body.querySelector('[data-testid="redis-studio-new-key-btn"]')).toBeNull();

    wrapper.unmount();
  });

  // =========================================================================
  // CLASS 1C & 2B: Redis 8 6-Structure Deep Studio, Live PTTL, 4-Eyes Mutations & Diagnostics
  // =========================================================================

  it('C1.4: RedisKeyStudioPanel renders all 6 structures, MEMORY USAGE & live 1s PTTL countdown, executes 12-key 4-Eyes hset & xadd, surfaces fail-closed guidance, and wipes drafts on close', async () => {
    vi.useFakeTimers();
    const auth = useAuthStore();
    auth.setSession('jwt-rd-team', makeProfile({ governance_mode: GOVERNANCE_MODE.TEAM_FOUR_EYES }));
    const appStore = useAppStore();
    vi.spyOn(appStore, 'requestStepUp').mockResolvedValue('real-totp-redis-studio');

    const approvalBodies: Array<Record<string, unknown>> = [];
    const mutateBodies: Array<Record<string, unknown>> = [];
    const mutateHeaders: Headers[] = [];
    let failMutationsDisabled = false;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes('/api/v1/approvals') && method === 'GET') {
        return jsonRes({ data: [], meta: { request_id: 'ap-l' } });
      }
      if (url.endsWith('/api/v1/approvals') && method === 'POST') {
        approvalBodies.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>);
        return jsonRes({ data: { id: APPROVAL_UUID, status: 'pending' }, meta: { request_id: 'ap-c' } }, 201);
      }
      if (url.endsWith(`/api/v1/hosts/${NODE_ID}/db/redis/keys`)) {
        return jsonRes({
          data: {
            cursor: 0,
            next_cursor: 0,
            pattern: '*',
            keys: [
              { key: 'cfg:app', key_type: 'string', ttl_secs: 60 },
              { key: 'user:1', key_type: 'hash', ttl_secs: 120 },
              { key: 'queue:jobs', key_type: 'list', ttl_secs: -1 },
              { key: 'tags:active', key_type: 'set', ttl_secs: -1 },
              { key: 'rank:daily', key_type: 'zset', ttl_secs: -1 },
              { key: 'stream:orders', key_type: 'stream', ttl_secs: -1 },
            ],
            truncated: false,
            duration_ms: 3,
          },
          meta: { request_id: 'rk' },
        });
      }
      if (url.endsWith(`/api/v1/hosts/${NODE_ID}/db/redis/key`)) {
        const body = JSON.parse(String(init?.body ?? '{}')) as { key?: string };
        switch (body.key) {
          case 'cfg:app':
            return jsonRes({
              data: {
                key: 'cfg:app',
                key_type: REDIS_KEY_TYPE.STRING,
                exists: true,
                ttl_secs: 60,
                pttl_ms: 60_000,
                memory_bytes: 2048,
                total_items: 1,
                string_value: '{"feature":"studio"}',
                list_values: [],
                hash_entries: {},
                zset_entries: [],
                stream_entries: [],
                truncated: false,
                duration_ms: 2,
              },
              meta: { request_id: 'k-str' },
            });
          case 'user:1':
            return jsonRes({
              data: {
                key: 'user:1',
                key_type: REDIS_KEY_TYPE.HASH,
                exists: true,
                ttl_secs: 120,
                pttl_ms: 120_000,
                memory_bytes: 4096,
                total_items: 2,
                string_value: null,
                list_values: [],
                hash_entries: { role: 'dba', tier: 'pro' },
                zset_entries: [],
                stream_entries: [],
                next_cursor: 0,
                truncated: false,
                duration_ms: 2,
              },
              meta: { request_id: 'k-hash' },
            });
          case 'queue:jobs':
            return jsonRes({
              data: {
                key: 'queue:jobs',
                key_type: REDIS_KEY_TYPE.LIST,
                exists: true,
                ttl_secs: -1,
                pttl_ms: -1,
                memory_bytes: 1024,
                total_items: 2,
                string_value: null,
                list_values: ['job-alpha', 'job-beta'],
                list_offset: 0,
                hash_entries: {},
                zset_entries: [],
                stream_entries: [],
                truncated: false,
                duration_ms: 2,
              },
              meta: { request_id: 'k-list' },
            });
          case 'tags:active':
            return jsonRes({
              data: {
                key: 'tags:active',
                key_type: REDIS_KEY_TYPE.SET,
                exists: true,
                ttl_secs: -1,
                pttl_ms: -1,
                memory_bytes: 512,
                total_items: 2,
                string_value: null,
                list_values: ['canary', 'edge'],
                hash_entries: {},
                zset_entries: [],
                stream_entries: [],
                next_cursor: 0,
                truncated: false,
                duration_ms: 2,
              },
              meta: { request_id: 'k-set' },
            });
          case 'rank:daily':
            return jsonRes({
              data: {
                key: 'rank:daily',
                key_type: REDIS_KEY_TYPE.ZSET,
                exists: true,
                ttl_secs: -1,
                pttl_ms: -1,
                memory_bytes: 768,
                total_items: 1,
                string_value: null,
                list_values: [],
                hash_entries: {},
                zset_entries: [{ member: 'worker-1', score: '98.75' }],
                stream_entries: [],
                next_cursor: 0,
                truncated: false,
                duration_ms: 2,
              },
              meta: { request_id: 'k-zset' },
            });
          default:
            return jsonRes({
              data: {
                key: 'stream:orders',
                key_type: REDIS_KEY_TYPE.STREAM,
                exists: true,
                ttl_secs: -1,
                pttl_ms: -1,
                memory_bytes: 8192,
                total_items: 1,
                string_value: null,
                list_values: [],
                hash_entries: {},
                zset_entries: [],
                stream_entries: [
                  {
                    id: '1765500000000-0',
                    fields: [
                      { field: 'event', value: 'created' },
                      { field: 'order_id', value: 'ord-99' },
                    ],
                  },
                ],
                truncated: false,
                duration_ms: 2,
              },
              meta: { request_id: 'k-stream' },
            });
        }
      }
      if (url.endsWith(`/api/v1/hosts/${NODE_ID}/db/redis/mutate`)) {
        if (failMutationsDisabled) {
          return jsonRes(
            {
              error: {
                code: 'FORBIDDEN',
                message: 'Database mutations are disabled (AGENT_ALLOW_DB_MUTATIONS=false)',
              },
            },
            403,
          );
        }
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        mutateBodies.push(body);
        mutateHeaders.push(new Headers(init?.headers));
        return jsonRes({
          data: {
            key: String(body.key ?? ''),
            action: body.action,
            applied: true,
            affected_count: 1,
            stream_entry_id: body.action === REDIS_MUTATE_ACTION.XADD ? '1765500001000-0' : null,
            duration_ms: 3,
          },
          meta: { request_id: 'rm' },
        });
      }
      return jsonRes({ data: {}, meta: { request_id: 'x' } });
    });

    const wrapper = mount(RedisKeyStudioPanel, {
      props: { connection: makeRedisConn(), canWriteDb: true, open: true },
      global: { plugins: [ui] },
    });
    await flushPromises();

    // 1. String + MEMORY USAGE + live 1s PTTL countdown
    await wrapper.find('[data-testid="redis-studio-key-cfg:app"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="redis-key-memory-pill"]').text()).toContain('2.0 KiB');
    const pttlBefore = wrapper.find('[data-testid="redis-key-pttl-pill"]').text();
    expect(pttlBefore).toContain('60');
    vi.advanceTimersByTime(3000);
    await nextTick();
    expect(wrapper.find('[data-testid="redis-key-pttl-pill"]').text()).toContain('57');

    // Quick Persist button switches editor action to PERSIST cleanly
    await wrapper.find('[data-testid="redis-quick-persist-btn"]').trigger('click');
    await nextTick();
    expect(wrapper.find('[data-testid="redis-editor-submit-btn"]').text()).toContain('PERSIST');

    // 2. Hash + 12-key 4-Eyes HSET submission
    await wrapper.find('[data-testid="redis-studio-key-user:1"]').trigger('click');
    await flushPromises();
    expect(wrapper.text()).toContain('dba');
    await wrapper.find('[data-testid="redis-editor-field-input"]').setValue('plan');
    await wrapper.find('[data-testid="redis-editor-value-input"]').setValue('enterprise');
    await waitForButtonEnabled(wrapper, '[data-testid="four-eyes-request-btn"]');
    await wrapper.find('[data-testid="four-eyes-request-btn"]').trigger('click');
    await flushPromises();

    const expectedHsetSha = await computeUtf8Sha256Hex('enterprise');
    const expectedTargetSha = await computeDbTargetSha256(
      dbConnectionToTargetShaInput(makeRedisConn()),
    );
    expect(approvalBodies[0]).toMatchObject({
      action_kind: ACTION_DB_REDIS_MUTATE,
      target_id: `${NODE_ID}:user:1`,
      payload: {
        action: 'hset',
        count: null,
        field: 'plan',
        index: null,
        key: 'user:1',
        node_id: NODE_ID,
        redis_db: 0,
        score: null,
        stream_id: null,
        target_sha256: expectedTargetSha,
        ttl_secs: null,
        value_sha256: expectedHsetSha,
      },
    });
    await wrapper.find('[data-testid="redis-studio-approval-input"]').setValue(APPROVAL_UUID);
    await wrapper.find('[data-testid="redis-editor-submit-btn"]').trigger('click');
    await flushPromises();
    expect(mutateBodies[0]).toMatchObject({
      connection_id: REDIS_CONN_ID,
      key: 'user:1',
      action: REDIS_MUTATE_ACTION.HSET,
      field: 'plan',
      value: 'enterprise',
    });
    expect(mutateHeaders[0].get('X-Approval-Request-Id')).toBe(APPROVAL_UUID);

    // 3. List, Set, ZSet viewers
    await wrapper.find('[data-testid="redis-studio-key-queue:jobs"]').trigger('click');
    await flushPromises();
    expect(wrapper.text()).toContain('job-alpha');

    await wrapper.find('[data-testid="redis-studio-key-tags:active"]').trigger('click');
    await flushPromises();
    expect(wrapper.text()).toContain('canary');

    await wrapper.find('[data-testid="redis-studio-key-rank:daily"]').trigger('click');
    await flushPromises();
    expect(wrapper.text()).toContain('worker-1');
    expect(wrapper.text()).toContain('98.75');

    // 4. Stream viewer + 12-key 4-Eyes XADD submission
    await wrapper.find('[data-testid="redis-studio-key-stream:orders"]').trigger('click');
    await flushPromises();
    expect(wrapper.text()).toContain('1765500000000-0');
    expect(wrapper.text()).toContain('ord-99');

    await wrapper.find('[data-testid="redis-stream-field-0"]').setValue('event');
    await wrapper.find('[data-testid="redis-stream-val-0"]').setValue('shipped');
    await waitForButtonEnabled(wrapper, '[data-testid="four-eyes-request-btn"]');
    await wrapper.find('[data-testid="four-eyes-request-btn"]').trigger('click');
    await flushPromises();
    const expectedXaddSha = await computeUtf8Sha256Hex(JSON.stringify([['event', 'shipped']]));
    expect(approvalBodies[1]).toMatchObject({
      action_kind: ACTION_DB_REDIS_MUTATE,
      target_id: `${NODE_ID}:stream:orders`,
      payload: {
        action: 'xadd',
        stream_id: '*',
        value_sha256: expectedXaddSha,
        ttl_secs: null,
      },
    });
    await wrapper.find('[data-testid="redis-studio-approval-input"]').setValue(APPROVAL_UUID);
    await wrapper.find('[data-testid="redis-editor-submit-btn"]').trigger('click');
    await flushPromises();
    expect(mutateBodies[1]).toMatchObject({
      connection_id: REDIS_CONN_ID,
      key: 'stream:orders',
      action: REDIS_MUTATE_ACTION.XADD,
      stream_id: '*',
      stream_fields: [{ field: 'event', value: 'shipped' }],
    });

    // Fail-closed AGENT_ALLOW_DB_MUTATIONS=false guidance
    failMutationsDisabled = true;
    await wrapper.find('[data-testid="redis-stream-field-0"]').setValue('event');
    await wrapper.find('[data-testid="redis-stream-val-0"]').setValue('retry');
    await wrapper.find('[data-testid="redis-studio-approval-input"]').setValue(APPROVAL_UUID);
    await wrapper.find('[data-testid="redis-editor-submit-btn"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="redis-studio-mutations-disabled-hint"]').exists()).toBe(true);

    // Drawer close wipes sensitive mutation drafts
    await wrapper.setProps({ open: false });
    await nextTick();
    await wrapper.setProps({ open: true });
    await nextTick();
    const fieldEl = wrapper.find<HTMLInputElement>('[data-testid="redis-stream-val-0"]');
    if (fieldEl.exists()) {
      expect(fieldEl.element.value).toBe('');
    }

    wrapper.unmount();
  });

  it('C1.5: RedisDiagnosticsPanel renders INFO KPI strip and SLOWLOG table with Emerald/Amber/Rose latency badges', async () => {
    const diagBodies: Array<Record<string, unknown>> = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith(`/api/v1/hosts/${NODE_ID}/db/redis/diagnostics`)) {
        diagBodies.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>);
        return jsonRes({ data: makeSampleDiagnostics(), meta: { request_id: 'rd-diag' } });
      }
      return jsonRes({ data: {}, meta: { request_id: 'x' } });
    });

    const wrapper = mount(RedisDiagnosticsPanel, {
      props: { connection: makeRedisConn() },
      global: { plugins: [ui] },
    });
    await flushPromises();

    expect(diagBodies[0]).toMatchObject({ connection_id: REDIS_CONN_ID, slowlog_count: 32 });
    expect(wrapper.text()).toContain('32.0 MiB');
    expect(wrapper.text()).toContain('1.25');
    expect(wrapper.text()).toContain('4,820');
    expect(wrapper.text()).toContain('94.0%');
    expect(wrapper.text()).toContain('HGETALL session:alpha');
    expect(wrapper.find('[data-testid="slowlog-latency-101"]').classes()).toContain('badge-emerald');
    expect(wrapper.find('[data-testid="slowlog-latency-102"]').classes()).toContain('badge-amber');
    expect(wrapper.find('[data-testid="slowlog-latency-103"]').classes()).toContain('badge-rose');

    wrapper.unmount();
  });

  // =========================================================================
  // CLASS 1D: PG16 Multi-Tab SQL Studio, Sortable Grid, Visual EXPLAIN & Locks Inspector
  // =========================================================================

  it('C1.6: PgMultiTabSqlStudio persists tabs/history in localStorage, sorts/filters/exports grid, and renders Visual EXPLAIN plan tree with Seq Scan & hottest node badges', async () => {
    const createObjUrl = vi.fn(() => 'blob:sql-export');
    const revokeObjUrl = vi.fn();
    Object.defineProperty(globalThis.URL, 'createObjectURL', { value: createObjUrl, configurable: true });
    Object.defineProperty(globalThis.URL, 'revokeObjectURL', { value: revokeObjUrl, configurable: true });
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});

    const explainBodies: Array<Record<string, unknown>> = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith(`/api/v1/db-ops/connections/${PG_CONN_ID}/query`)) {
        return jsonRes({
          data: {
            engine: DB_ENGINE.POSTGRES,
            columns: ['id', 'amount', 'status'],
            rows: [
              ['2', '120', 'pending'],
              ['1', '500', 'paid'],
              ['3', '45', 'paid'],
            ],
            row_count: 3,
            raw_output: null,
            truncated: false,
            duration_ms: 8,
          },
          meta: { request_id: 'pg-q' },
        });
      }
      if (url.endsWith(`/api/v1/hosts/${NODE_ID}/db/explain`)) {
        explainBodies.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>);
        return jsonRes({ data: makeSampleExplainResult(), meta: { request_id: 'pg-ex' } });
      }
      return jsonRes({ data: {}, meta: { request_id: 'x' } });
    });

    const wrapper = mount(PgMultiTabSqlStudio, {
      props: { connection: makePgConn(), canReadDb: true, workspaceId: WS_A },
      global: { plugins: [ui] },
    });
    await flushPromises();

    // Add a 2nd tab, type SQL, execute, verify localStorage persistence
    await wrapper.find('[data-testid="pg-sql-add-tab-btn"]').trigger('click');
    await nextTick();
    expect(wrapper.findAll('[data-testid^="pg-sql-tab-"]')).toHaveLength(2);

    const ta = wrapper.find<HTMLTextAreaElement>('[data-testid="pg-sql-textarea"]');
    await ta.setValue('SELECT id, amount, status FROM orders LIMIT 50');
    await wrapper.find('[data-testid="db-run-query-btn"]').trigger('click');
    await flushPromises();

    const storedRaw = localStorage.getItem(buildPgStudioStorageKey(WS_A, PG_CONN_ID));
    expect(storedRaw).toBeTruthy();
    const parsedStore = JSON.parse(storedRaw!) as { tabs: unknown[]; history: string[] };
    expect(parsedStore.tabs).toHaveLength(2);
    expect(parsedStore.tabs.length).toBeLessThanOrEqual(MAX_SQL_STUDIO_TABS);
    expect(parsedStore.history[0]).toContain('SELECT id, amount, status');
    expect(parsedStore.history.length).toBeLessThanOrEqual(MAX_SQL_STUDIO_HISTORY);

    // Sort by numeric column 'amount' (asc -> desc)
    const amountSortBtn = wrapper.find('[data-testid="pg-grid-sort-amount"]');
    await amountSortBtn.trigger('click');
    await nextTick();
    const ascAmounts = wrapper.findAll('tbody tr').map((tr) => tr.findAll('td')[1].text());
    expect(ascAmounts).toEqual(['45', '120', '500']);

    await amountSortBtn.trigger('click');
    await nextTick();
    const descAmounts = wrapper.findAll('tbody tr').map((tr) => tr.findAll('td')[1].text());
    expect(descAmounts).toEqual(['500', '120', '45']);

    // Filter rows & export CSV/JSON
    await wrapper.find('[data-testid="pg-result-filter-input"]').setValue('paid');
    await nextTick();
    expect(wrapper.findAll('tbody tr')).toHaveLength(2);

    await wrapper.find('[data-testid="pg-studio-export-csv-btn"]').trigger('click');
    await wrapper.find('[data-testid="pg-studio-export-json-btn"]').trigger('click');
    expect(createObjUrl).toHaveBeenCalledTimes(2);
    expect(revokeObjUrl).toHaveBeenCalledTimes(2);

    // Toggle Analyze + Buffers & run EXPLAIN -> mounts Visual Plan Tree
    await wrapper.find('[data-testid="pg-explain-mode-analyze"]').trigger('click');
    await wrapper.find('[data-testid="pg-explain-btn"]').trigger('click');
    await flushPromises();

    expect(explainBodies[0]).toMatchObject({
      connection_id: PG_CONN_ID,
      sql: 'SELECT id, amount, status FROM orders LIMIT 50',
      analyze: true,
    });
    expect(wrapper.findComponent(PgExplainPlanTree).exists()).toBe(true);
    expect(wrapper.find('[data-testid="explain-hottest-badge"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="explain-seqscan-warn"]').exists()).toBe(true);
    expect(wrapper.text()).toContain('orders');

    // Collapsing root node hides descendants and re-expanding restores them
    expect(wrapper.findAll('[role="treeitem"]')).toHaveLength(4);
    await wrapper.find('[data-testid="explain-toggle-plan-node-0"]').trigger('click');
    await nextTick();
    expect(wrapper.findAll('[role="treeitem"]')).toHaveLength(1);
    await wrapper.find('[data-testid="explain-toggle-plan-node-0"]').trigger('click');
    await nextTick();
    expect(wrapper.findAll('[role="treeitem"]')).toHaveLength(4);

    // Keyboard shortcut Ctrl+Shift+Enter triggers EXPLAIN
    await ta.trigger('keydown', { key: 'Enter', ctrlKey: true, shiftKey: true });
    await flushPromises();
    expect(explainBodies).toHaveLength(2);

    // Switch to Raw JSON mode
    await wrapper.find('[data-testid="explain-view-raw-btn"]').trigger('click');
    await nextTick();
    expect(wrapper.find('[data-testid="explain-raw-json-editor"]').exists()).toBe(true);

    wrapper.unmount();

    // Re-mount verifies tabs restored from localStorage
    const remounted = mount(PgMultiTabSqlStudio, {
      props: { connection: makePgConn(), canReadDb: true, workspaceId: WS_A },
      global: { plugins: [ui] },
    });
    await nextTick();
    expect(remounted.findAll('[data-testid^="pg-sql-tab-"]')).toHaveLength(2);
    remounted.unmount();
  });

  it('C1.7 & C2.2: PgLocksInspector renders Root Blocker & Waiting badges, gates Cancel/Terminate by canWriteDb, disables current backend, and signals via ACTION_DB_SESSION_SIGNAL', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-pg-scoped', makeProfile({ id: USER_C_ID, role: 'viewer' }));
    auth.setPermissions(makePgScopedPerms(false));
    const appStore = useAppStore();
    const stepUpSpy = vi.spyOn(appStore, 'requestStepUp').mockResolvedValue(SOLO_DIRECT_CONFIRMATION_TOKEN);

    const locksBodies: Array<Record<string, unknown>> = [];
    const signalBodies: Array<Record<string, unknown>> = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith(`/api/v1/hosts/${NODE_ID}/db/locks`)) {
        locksBodies.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>);
        return jsonRes({ data: makeSampleLocks(), meta: { request_id: 'lk-1' } });
      }
      if (url.endsWith(`/api/v1/hosts/${NODE_ID}/db/activity/signal`)) {
        signalBodies.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>);
        return jsonRes({
          data: { pid: 4100, signal: PG_SESSION_SIGNAL.CANCEL, signaled: true, message: 'canceled' },
          meta: { request_id: 'sig-1' },
        });
      }
      return jsonRes({ data: { sessions: [], truncated: false, captured_at: '2026-12-12T06:40:00Z', duration_ms: 1 }, meta: { request_id: 'act' } });
    });

    // Read-only (canWriteDb = false): Cancel/Terminate buttons MUST NOT render
    const roWrap = mount(PgLocksInspector, {
      props: { connection: makePgConn(), canWriteDb: false },
      global: { plugins: [ui] },
    });
    await flushPromises();
    expect(roWrap.find('[data-testid="lock-root-blocker-4100"]').exists()).toBe(true);
    expect(roWrap.find('[data-testid="lock-waiting-4105"]').text()).toContain('4100');
    expect(roWrap.find('[data-testid="pg-lock-cancel-4100"]').exists()).toBe(false);
    roWrap.unmount();

    // Write-enabled (canWriteDb = true): current backend (4199) disabled/hidden, root blocker (4100) signaled
    auth.setSession('jwt-pg-admin', makeProfile({ governance_mode: GOVERNANCE_MODE.SOLO_DEVOPS }));
    auth.setPermissions(makePgScopedPerms(true));
    const rwWrap = mount(PgLocksInspector, {
      props: { connection: makePgConn(), canWriteDb: true },
      global: { plugins: [ui] },
    });
    await flushPromises();

    expect(rwWrap.find('[data-testid="pg-lock-cancel-4199"]').exists()).toBe(false);
    await rwWrap.find('[data-testid="pg-lock-cancel-4100"]').trigger('click');
    await flushPromises();

    expect(stepUpSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        action: ACTION_DB_SESSION_SIGNAL,
        targetId: `${NODE_ID}:4100`,
      }),
    );
    expect(signalBodies[0]).toMatchObject({
      connection_id: PG_CONN_ID,
      pid: 4100,
      signal: PG_SESSION_SIGNAL.CANCEL,
    });

    // Toggle only_blocking
    await rwWrap.find<HTMLInputElement>('[data-testid="pg-locks-only-blocking-toggle"]').setValue(true);
    await flushPromises();
    expect(locksBodies.at(-1)).toMatchObject({ connection_id: PG_CONN_ID, only_blocking: true });

    // Switch to All Sessions (pg_stat_activity) mounts PgActivityPanel cleanly
    await rwWrap.find('[data-testid="pg-locks-mode-activity"]').trigger('click');
    await flushPromises();
    expect(rwWrap.find('[data-testid="pg-include-idle-toggle"]').exists()).toBe(true);

    rwWrap.unmount();
  });

  // =========================================================================
  // CLASS 3: Concurrency, Double-Submit Guards & AbortController Cleanup
  // =========================================================================

  it('C3.1: enforces double-submit locks on SQL/EXPLAIN and aborts all in-flight AbortControllers on drawer close & workspace switch', async () => {
    const signals: AbortSignal[] = [];
    let explainCalls = 0;

    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      if (init?.signal) signals.push(init.signal);
      const url = String(input);
      if (url.endsWith(`/api/v1/hosts/${NODE_ID}/db/explain`)) {
        explainCalls += 1;
        return new Promise<Response>(() => {});
      }
      if (url.endsWith(`/api/v1/hosts/${NODE_ID}/db/redis/keys`)) {
        return new Promise<Response>(() => {});
      }
      return new Promise<Response>(() => {});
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

    // Open SQL & EXPLAIN Studio -> double-click Explain -> only 1 call
    document.body.querySelector<HTMLButtonElement>('[data-testid="db-subtab-console"]')!.click();
    await nextTick();
    const explainBtn = document.body.querySelector<HTMLButtonElement>('[data-testid="pg-explain-btn"]')!;
    explainBtn.click();
    explainBtn.click();
    await nextTick();
    expect(explainCalls).toBe(1);
    expect(signals.length).toBeGreaterThan(0);
    expect(signals.every((s) => !s.aborted)).toBe(true);

    // Close drawer -> in-flight signal aborted cleanly
    await drawer.setProps({ open: false });
    await nextTick();
    expect(signals.every((s) => s.aborted)).toBe(true);

    // Re-open with Redis -> start SCAN -> switch workspace -> aborted cleanly
    signals.length = 0;
    await drawer.setProps({ open: true, connection: makeRedisConn() });
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="db-subtab-redis-keys"]')!.click();
    await nextTick();
    expect(signals.length).toBeGreaterThan(0);
    expect(signals.every((s) => !s.aborted)).toBe(true);

    useAuthStore().setWorkspaceId(WS_B);
    await nextTick();
    expect(signals.every((s) => s.aborted)).toBe(true);

    drawer.unmount();
  });

  it('C3.2: RedisCollectionEditor synchronously invalidates approvalPayload on edit and drops out-of-order WebCrypto digests', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-rd-race', makeProfile({ governance_mode: GOVERNANCE_MODE.TEAM_FOUR_EYES }));

    const approvalBodies: Array<Record<string, unknown>> = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes('/api/v1/approvals') && method === 'GET') {
        return jsonRes({ data: [], meta: { request_id: 'ap-race-list' } });
      }
      if (url.endsWith('/api/v1/approvals') && method === 'POST') {
        approvalBodies.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>);
        return jsonRes(
          { data: { id: APPROVAL_UUID, status: 'pending' }, meta: { request_id: 'ap-race-create' } },
          201,
        );
      }
      return jsonRes({ data: {}, meta: { request_id: 'x' } });
    });

    const wrapper = mount(RedisCollectionEditor, {
      props: {
        connection: makeRedisConn(),
        keyDetail: {
          key: 'user:1',
          key_type: REDIS_KEY_TYPE.HASH,
          exists: true,
          ttl_secs: 120,
          pttl_ms: 120_000,
          memory_bytes: 1024,
          total_items: 1,
          string_value: null,
          list_values: [],
          hash_entries: { role: 'dba' },
          zset_entries: [],
          stream_entries: [],
          next_cursor: 0,
          truncated: false,
          duration_ms: 1,
        },
        canWriteDb: true,
        open: true,
      },
      global: { plugins: [ui] },
    });

    await waitForButtonEnabled(wrapper, '[data-testid="four-eyes-request-btn"]');

    const origDigest = globalThis.crypto.subtle.digest.bind(globalThis.crypto.subtle);
    const decoder = new TextDecoder();
    const deferred: Array<{ text: string; resolve: () => Promise<void> }> = [];
    const digestSpy = vi.spyOn(globalThis.crypto.subtle, 'digest').mockImplementation((algorithm, data) => {
      const bytes = ArrayBuffer.isView(data)
        ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
        : new Uint8Array(data);
      const copy = new Uint8Array(bytes);
      const text = decoder.decode(copy);
      if (text === '' || text === 'enterprise') {
        return new Promise<ArrayBuffer>((resolve, reject) => {
          deferred.push({
            text,
            resolve: async () => {
              try {
                resolve(await origDigest(algorithm, copy));
              } catch (err) {
                reject(err);
              }
            },
          });
        });
      }
      return origDigest(algorithm, copy);
    });

    try {
      await wrapper.find('[data-testid="redis-editor-field-input"]').setValue('plan');
      expect(wrapper.find('[data-testid="four-eyes-request-btn"]').attributes('disabled')).toBeDefined();
      await wrapper.find('[data-testid="four-eyes-request-btn"]').trigger('click');
      await flushPromises();
      expect(approvalBodies).toHaveLength(0);

      await wrapper.find('[data-testid="redis-editor-value-input"]').setValue('enterprise');
      expect(wrapper.find('[data-testid="four-eyes-request-btn"]').attributes('disabled')).toBeDefined();
      expect(deferred.map((d) => d.text)).toEqual(['', 'enterprise']);

      // Stale edit #1 resolves first -> monotonic payloadSeq guard must discard it and keep button disabled
      await deferred[0].resolve();
      await flushPromises();
      await nextTick();
      expect(wrapper.find('[data-testid="four-eyes-request-btn"]').attributes('disabled')).toBeDefined();
      await wrapper.find('[data-testid="four-eyes-request-btn"]').trigger('click');
      await flushPromises();
      expect(approvalBodies).toHaveLength(0);

      // Fresh edit #2 resolves -> button enables and submits exact fresh payload
      await deferred[1].resolve();
      await waitForButtonEnabled(wrapper, '[data-testid="four-eyes-request-btn"]');
      await wrapper.find('[data-testid="four-eyes-request-btn"]').trigger('click');
      await flushPromises();

      digestSpy.mockRestore();
      const expectedSha = await computeUtf8Sha256Hex('enterprise');
      expect(approvalBodies).toHaveLength(1);
      expect(approvalBodies[0]).toMatchObject({
        action_kind: ACTION_DB_REDIS_MUTATE,
        target_id: `${NODE_ID}:user:1`,
        payload: {
          action: 'hset',
          field: 'plan',
          key: 'user:1',
          value_sha256: expectedSha,
        },
      });
    } finally {
      digestSpy.mockRestore();
      wrapper.unmount();
    }
  });

  // =========================================================================
  // CLASS 2C: Review Hardening — ZSET ZRANGE Pagination, XDEL Validation,
  //           Workspace/Conn Draft Wipe, localStorage Caps & Drawer canReadDb Gate
  // =========================================================================

  it('C2.3: ZSET ZRANGE emits field_pattern=null & paginates list_offset, XDEL rejects *, workspace/conn change wipes drafts while open, and inspectKey error stops PTTL', async () => {
    vi.useFakeTimers();
    const keyReqBodies: Array<Record<string, unknown>> = [];
    let failKeyInspect = false;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith(`/api/v1/hosts/${NODE_ID}/db/redis/keys`)) {
        return jsonRes({
          data: {
            cursor: 0,
            next_cursor: 0,
            pattern: '*',
            keys: [
              { key: 'rank:big', key_type: 'zset', ttl_secs: 60 },
              { key: 'stream:orders', key_type: 'stream', ttl_secs: -1 },
            ],
            truncated: false,
            duration_ms: 2,
          },
          meta: { request_id: 'rk2' },
        });
      }
      if (url.endsWith(`/api/v1/hosts/${NODE_ID}/db/redis/key`)) {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        keyReqBodies.push(body);
        if (failKeyInspect) {
          return jsonRes({ error: { code: 'BAD_GATEWAY', message: 'Redis key timeout' } }, 502);
        }
        if (body.key === 'rank:big') {
          const offset = typeof body.list_offset === 'number' ? body.list_offset : 0;
          return jsonRes({
            data: {
              key: 'rank:big',
              key_type: REDIS_KEY_TYPE.ZSET,
              exists: true,
              ttl_secs: 60,
              pttl_ms: 60_000,
              memory_bytes: 2048,
              total_items: 120,
              string_value: null,
              list_values: [],
              list_offset: offset,
              hash_entries: {},
              zset_entries: Array.from({ length: 50 }, (_, i) => ({
                member: `worker-${offset + i}`,
                score: String(100 + i),
              })),
              stream_entries: [],
              next_cursor: body.zset_use_scan ? 42 : 0,
              truncated: false,
              duration_ms: 2,
            },
            meta: { request_id: 'k-zset-big' },
          });
        }
        return jsonRes({
          data: {
            key: 'stream:orders',
            key_type: REDIS_KEY_TYPE.STREAM,
            exists: true,
            ttl_secs: -1,
            pttl_ms: -1,
            memory_bytes: 1024,
            total_items: 1,
            string_value: null,
            list_values: [],
            hash_entries: {},
            zset_entries: [],
            stream_entries: [{ id: '1765500000000-0', fields: [{ field: 'k', value: 'v' }] }],
            truncated: false,
            duration_ms: 2,
          },
          meta: { request_id: 'k-stream-2' },
        });
      }
      return jsonRes({ data: {}, meta: { request_id: 'ok' } });
    });

    const wrapper = mount(RedisKeyStudioPanel, {
      props: { connection: makeRedisConn(), canWriteDb: true, open: true },
      global: { plugins: [ui] },
    });
    await flushPromises();

    // Select ZSET -> defaults to ZRANGE mode with Prev/Next offset pagination
    await wrapper.find('[data-testid="redis-studio-key-rank:big"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="redis-zset-prev-btn"]').attributes('disabled')).toBeDefined();
    expect(wrapper.find('[data-testid="redis-zset-next-btn"]').attributes('disabled')).toBeUndefined();

    // Next 50 in ZRANGE emits list_offset=50, field_pattern=null, zset_use_scan=false (NEVER field_pattern='*')
    await wrapper.find('[data-testid="redis-zset-next-btn"]').trigger('click');
    await flushPromises();
    expect(keyReqBodies.at(-1)).toMatchObject({
      key: 'rank:big',
      cursor: 0,
      list_offset: 50,
      field_pattern: null,
      zset_use_scan: false,
    });

    // Switch to ZSCAN -> emits zset_use_scan=true; switch back to ZRANGE -> field_pattern=null & list_offset=0
    await wrapper.find('[data-testid="redis-zset-mode-zscan"]').trigger('click');
    await flushPromises();
    expect(keyReqBodies.at(-1)).toMatchObject({
      key: 'rank:big',
      zset_use_scan: true,
      field_pattern: '*',
    });
    await wrapper.find('[data-testid="redis-zset-mode-zrange"]').trigger('click');
    await flushPromises();
    expect(keyReqBodies.at(-1)).toMatchObject({
      key: 'rank:big',
      cursor: 0,
      list_offset: 0,
      field_pattern: null,
      zset_use_scan: false,
    });

    // Switch to stream -> XDEL clears '*' and disables submit until concrete <ms>-<seq> ID is entered
    await wrapper.find('[data-testid="redis-studio-key-stream:orders"]').trigger('click');
    await flushPromises();
    await wrapper.find('[data-testid="redis-studio-verb-xdel"]').trigger('click');
    await nextTick();
    const sidInput = wrapper.find<HTMLInputElement>('[data-testid="redis-editor-stream-id-input"]');
    expect(sidInput.element.value).toBe('');
    await sidInput.setValue('*');
    await nextTick();
    expect(wrapper.find('[data-testid="redis-editor-submit-btn"]').attributes('disabled')).toBeDefined();
    await sidInput.setValue('1765500000000-0');
    await nextTick();
    expect(wrapper.find('[data-testid="redis-editor-submit-btn"]').attributes('disabled')).toBeUndefined();

    // inspectKey error stops PTTL countdown interval cleanly (zero leaked timers)
    const clearIntervalSpy = vi.spyOn(globalThis, 'clearInterval');
    await wrapper.find('[data-testid="redis-studio-key-rank:big"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="redis-key-pttl-pill"]').text()).toContain('60');
    const timersWhileCounting = vi.getTimerCount();
    expect(timersWhileCounting).toBeGreaterThan(0);
    clearIntervalSpy.mockClear();
    failKeyInspect = true;
    await wrapper.find('[data-testid="redis-studio-key-rank:big"]').trigger('click');
    await flushPromises();
    expect(wrapper.text()).toContain('Redis key timeout');
    expect(clearIntervalSpy).toHaveBeenCalledTimes(1);
    expect(vi.getTimerCount()).toBe(timersWhileCounting - 1);

    wrapper.unmount();

    // Direct RedisCollectionEditor test: workspace or connection change while open=true wipes sensitive drafts
    const directEditor = mount(RedisCollectionEditor, {
      props: {
        connection: makeRedisConn(),
        keyDetail: {
          key: 'rank:big',
          key_type: REDIS_KEY_TYPE.ZSET,
          exists: true,
          ttl_secs: -1,
          pttl_ms: -1,
          memory_bytes: 1024,
          total_items: 1,
          string_value: null,
          list_values: [],
          list_offset: 0,
          hash_entries: {},
          zset_entries: [{ member: 'worker-0', score: '100' }],
          stream_entries: [],
          next_cursor: 0,
          truncated: false,
          duration_ms: 1,
        },
        canWriteDb: true,
        open: true,
      },
      global: { plugins: [ui] },
    });
    await nextTick();
    await directEditor.find('[data-testid="redis-editor-value-input"]').setValue('secret-ws-draft');
    await directEditor.find('[data-testid="redis-editor-score-input"]').setValue('77.5');
    useAuthStore().setWorkspaceId(WS_B);
    await nextTick();
    expect(directEditor.find<HTMLInputElement>('[data-testid="redis-editor-value-input"]').element.value).toBe('');
    expect(directEditor.find<HTMLInputElement>('[data-testid="redis-editor-score-input"]').element.value).toBe('0');

    await directEditor.find('[data-testid="redis-editor-value-input"]').setValue('secret-conn-draft');
    await directEditor.setProps({ connection: makeRedisConn({ id: PG_CONN_ID }) });
    await nextTick();
    expect(directEditor.find<HTMLInputElement>('[data-testid="redis-editor-value-input"]').element.value).toBe('');

    directEditor.unmount();
  });

  it('C2.4: PgMultiTabSqlStudio survives corrupted localStorage & QuotaExceededError, enforces <= 16 KiB/tab UTF-8 truncation, and sanitizes export filenames', async () => {
    const key = buildPgStudioStorageKey(WS_A, PG_CONN_ID);
    const enc = new TextEncoder();

    // 1. Corrupted JSON in localStorage hydrates cleanly to default tab without throwing
    localStorage.setItem(key, '{not-valid-json');
    const corruptWrap = mount(PgMultiTabSqlStudio, {
      props: { connection: makePgConn(), canReadDb: true, workspaceId: WS_A },
      global: { plugins: [ui] },
    });
    await nextTick();
    expect(corruptWrap.findAll('[data-testid^="pg-sql-tab-"]')).toHaveLength(1);
    corruptWrap.unmount();

    // 2. Oversized (> 16 KiB) SQL & history in localStorage is UTF-8 truncated on hydrate
    const oversizedSql = 'SELECT ' + '🚀'.repeat(5_000); // > 20,000 UTF-8 bytes
    localStorage.setItem(
      key,
      JSON.stringify({
        tabs: [{ id: 'tab-hyd', title: 'Big Tab', sql: oversizedSql }],
        activeTabId: 'tab-hyd',
        history: [oversizedSql],
      }),
    );
    const hydWrap = mount(PgMultiTabSqlStudio, {
      props: { connection: makePgConn(), canReadDb: true, workspaceId: WS_A },
      global: { plugins: [ui] },
    });
    await nextTick();
    const taHyd = hydWrap.find<HTMLTextAreaElement>('[data-testid="pg-sql-textarea"]');
    expect(enc.encode(taHyd.element.value).length).toBeLessThanOrEqual(MAX_SQL_STUDIO_TAB_BYTES);

    // 3. Typing > 16 KiB persists truncated <= 16 KiB UTF-8 bytes in localStorage
    await taHyd.setValue('SELECT ' + 'x'.repeat(24_000));
    await nextTick();
    const persisted = JSON.parse(localStorage.getItem(key)!) as { tabs: Array<{ sql: string }> };
    expect(enc.encode(persisted.tabs[0].sql).length).toBeLessThanOrEqual(MAX_SQL_STUDIO_TAB_BYTES);
    hydWrap.unmount();

    // 4. Throwing QuotaExceededError on setItem keeps editor + query execution working + sanitized download filename
    const downloadedNames: string[] = [];
    Object.defineProperty(globalThis.URL, 'createObjectURL', { value: vi.fn(() => 'blob:q'), configurable: true });
    Object.defineProperty(globalThis.URL, 'revokeObjectURL', { value: vi.fn(), configurable: true });
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      downloadedNames.push(this.download);
    });
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new DOMException('Quota exceeded', 'QuotaExceededError');
    });
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      if (String(input).endsWith(`/api/v1/db-ops/connections/${PG_CONN_ID}/query`)) {
        return jsonRes({
          data: {
            engine: DB_ENGINE.POSTGRES,
            columns: ['ok'],
            rows: [['1']],
            row_count: 1,
            raw_output: null,
            truncated: false,
            duration_ms: 2,
          },
          meta: { request_id: 'q-quota' },
        });
      }
      return jsonRes({ data: {}, meta: { request_id: 'x' } });
    });

    const quotaWrap = mount(PgMultiTabSqlStudio, {
      props: {
        connection: makePgConn({ name: 'prod / db:16?*' }),
        canReadDb: true,
        workspaceId: WS_A,
      },
      global: { plugins: [ui] },
    });
    await nextTick();
    await quotaWrap.find('[data-testid="pg-sql-add-tab-btn"]').trigger('click');
    await quotaWrap.find<HTMLTextAreaElement>('[data-testid="pg-sql-textarea"]').setValue('SELECT 1 AS ok');
    await quotaWrap.find('[data-testid="db-run-query-btn"]').trigger('click');
    await flushPromises();
    expect(quotaWrap.findAll('tbody tr')).toHaveLength(1);
    await quotaWrap.find('[data-testid="pg-studio-export-csv-btn"]').trigger('click');
    await quotaWrap.find('[data-testid="pg-studio-export-json-btn"]').trigger('click');
    expect(downloadedNames).toEqual(['prod_db_16-query.csv', 'prod_db_16-query.json']);
    quotaWrap.unmount();
  });

  it('C2.5: DbWorkbenchDrawer hides all read Studio subtabs when canReadDb=false and resets activeSubTab to Overview on mid-session revocation', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-noread', makeProfile({ id: USER_C_ID, role: 'viewer' }));
    // Grant only redis:read on REDIS_CONN_ID -> PG connection has canReadDb === false!
    auth.setPermissions(makeUserCPerms(false));

    const fetched: string[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      fetched.push(String(input));
      return jsonRes({
        data: { cursor: 0, next_cursor: 0, pattern: '*', keys: [], truncated: false, duration_ms: 1 },
        meta: { request_id: 'nr' },
      });
    });

    // PG connection with canReadDb=false: CONSOLE, TABLES, ACTIVITY, DUMP MUST all be hidden
    const pgDrawer = mount(DbWorkbenchDrawer, {
      props: { open: true, connection: makePgConn(), policies: [] },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    expect(document.body.querySelector('[data-testid="db-subtab-overview"]')).not.toBeNull();
    expect(document.body.querySelector('[data-testid="db-subtab-console"]')).toBeNull();
    expect(document.body.querySelector('[data-testid="db-subtab-tables"]')).toBeNull();
    expect(document.body.querySelector('[data-testid="db-subtab-activity"]')).toBeNull();
    expect(document.body.querySelector('[data-testid="db-subtab-dump"]')).toBeNull();
    expect(fetched).toHaveLength(0);
    pgDrawer.unmount();

    // Redis connection starts with redis:read -> enter Redis 8 Studio -> revoke redis:read -> resets to Overview!
    const rdDrawer = mount(DbWorkbenchDrawer, {
      props: { open: true, connection: makeRedisConn(), policies: [] },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    document.body.querySelector<HTMLButtonElement>('[data-testid="db-subtab-redis-keys"]')!.click();
    await flushPromises();
    expect(document.body.querySelector('[data-testid="db-subtab-redis-keys"]')?.getAttribute('aria-selected')).toBe('true');

    // Revoke all grants mid-session
    auth.setPermissions({
      workspace_id: WS_A,
      user_id: USER_C_ID,
      base_role: 'viewer',
      is_superadmin: false,
      custom_policy_only: true,
      allowed_cluster_ids: null,
      allowed_namespaces: null,
      assigned_roles: [],
      effective_capabilities: [],
      grants: [],
    });
    await nextTick();
    expect(document.body.querySelector('[data-testid="db-subtab-redis-keys"]')).toBeNull();
    expect(document.body.querySelector('[data-testid="db-subtab-redis-diagnostics"]')).toBeNull();
    expect(document.body.querySelector('[data-testid="db-subtab-console"]')).toBeNull();
    expect(document.body.querySelector('[data-testid="db-subtab-overview"]')?.getAttribute('aria-selected')).toBe('true');

    rdDrawer.unmount();
  });
});
