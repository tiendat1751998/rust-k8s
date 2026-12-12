import { apiClient, type ApiEnvelope } from '@/api/client';
import {
  REDIS_MUTATE_ACTION,
  buildHostRedisMutateApprovalPayload,
  computeUtf8Sha256Hex,
  type DbAccessMode,
  type DbEngine,
  type DbTlsMode,
  type RedisMutateAction,
  type RedisStreamFieldDto,
} from '@/api/dbOps';

export { buildRfc4180Csv as exportRowsToCsv, buildTableJsonExport as exportRowsToJson } from '@/api/dbOps';

const enc = encodeURIComponent;
const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder();

export const EXPLAIN_MAX_DEPTH = 64;
export const MAX_EXPLAIN_NODES = 2_000;
export const SEQ_SCAN_WARN_ROWS = 1_000;
export const SEQ_SCAN_DISCARD_MIN_ROWS = 100;
export const SEQ_SCAN_DISCARD_RATIO = 0.5;
export const MAX_SQL_STUDIO_TABS = 10;
export const MAX_SQL_STUDIO_TAB_BYTES = 16_384;
export const MAX_SQL_STUDIO_HISTORY = 50;
export const REDIS_SLOWLOG_COUNT_OPTIONS = [16, 32, 64, 128] as const;
export const DEFAULT_REDIS_SLOWLOG_COUNT = 32;
export const REDIS_PTTL_TICK_MS = 1_000;

export function truncateUtf8Bytes(raw: string, maxBytes: number): string {
  if (maxBytes <= 0 || raw.length === 0) return '';
  const encoded = utf8Encoder.encode(raw);
  if (encoded.byteLength <= maxBytes) return raw;
  let end = maxBytes;
  while (end > 0 && (encoded[end] & 0xc0) === 0x80) {
    end -= 1;
  }
  return utf8Decoder.decode(encoded.subarray(0, end));
}

export const EXPLAIN_HEAT = {
  COOL: 'cool',
  WARM: 'warm',
  HOT: 'hot',
} as const;
export type ExplainHeatLevel = (typeof EXPLAIN_HEAT)[keyof typeof EXPLAIN_HEAT];

export const PG_STUDIO_TAB_STORAGE_PREFIX = 'k8sagents_pg_studio_tabs';

export function buildPgStudioStorageKey(workspaceId: string, connectionId: string): string {
  return `${PG_STUDIO_TAB_STORAGE_PREFIX}:${workspaceId.trim()}:${connectionId.trim()}`;
}

export interface DbTargetDto {
  engine: DbEngine;
  access_mode: DbAccessMode;
  container_name?: string | null;
  host?: string | null;
  port?: number | null;
  database?: string | null;
  redis_db?: number | null;
  tls_mode?: DbTlsMode;
}

export interface DbInlineCredentialsDto {
  username?: string | null;
  password?: string | null;
}

export interface HostRedisDiagnosticsRequest {
  connection_id?: string | null;
  target?: DbTargetDto | null;
  credentials?: DbInlineCredentialsDto | null;
  slowlog_count?: number;
}

export interface RedisSlowlogEntryDto {
  id: number;
  timestamp_unix: number;
  duration_us: number;
  command_preview: string;
  client_addr?: string | null;
  client_name?: string | null;
}

export interface RedisDiagnosticsResult {
  server_version?: string | null;
  uptime_secs?: number | null;
  used_memory_bytes?: number | null;
  used_memory_peak_bytes?: number | null;
  used_memory_rss_bytes?: number | null;
  maxmemory_bytes?: number | null;
  mem_fragmentation_ratio?: string | null;
  connected_clients?: number | null;
  blocked_clients?: number | null;
  instantaneous_ops_per_sec?: number | null;
  keyspace_hits?: number | null;
  keyspace_misses?: number | null;
  evicted_keys?: number | null;
  expired_keys?: number | null;
  total_keys?: number | null;
  slowlog_entries: RedisSlowlogEntryDto[];
  slowlog_truncated: boolean;
  captured_at: string;
  duration_ms: number;
}

export interface HostDbExplainRequest {
  connection_id?: string | null;
  target?: DbTargetDto | null;
  credentials?: DbInlineCredentialsDto | null;
  sql: string;
  analyze?: boolean;
  timeout_ms?: number | null;
}

export interface DbExplainResult {
  analyze: boolean;
  planning_time_ms?: number | null;
  execution_time_ms?: number | null;
  total_cost?: number | null;
  plan_json: unknown;
  truncated: boolean;
  duration_ms: number;
}

export interface HostDbLocksRequest {
  connection_id?: string | null;
  target?: DbTargetDto | null;
  credentials?: DbInlineCredentialsDto | null;
  only_blocking?: boolean;
}

export interface PgLockSessionDto {
  pid: number;
  usename?: string | null;
  datname?: string | null;
  state?: string | null;
  wait_event_type?: string | null;
  wait_event?: string | null;
  blocking_pids: number[];
  duration_ms: number;
  query_preview: string;
  lock_mode?: string | null;
  lock_type?: string | null;
  granted: boolean;
  relation_name?: string | null;
  is_current_backend: boolean;
  is_blocker: boolean;
}

export interface DbLocksResult {
  locks: PgLockSessionDto[];
  waiting_count: number;
  blocking_root_pids: number[];
  truncated: boolean;
  captured_at: string;
  duration_ms: number;
}

export function getHostRedisDiagnostics(
  hostId: string,
  payload: HostRedisDiagnosticsRequest,
  signal?: AbortSignal,
): Promise<ApiEnvelope<RedisDiagnosticsResult>> {
  return apiClient.request<RedisDiagnosticsResult>(
    `/api/v1/hosts/${enc(hostId.trim())}/db/redis/diagnostics`,
    {
      method: 'POST',
      body: JSON.stringify(payload),
      signal,
    },
  );
}

export function explainHostDbQuery(
  hostId: string,
  payload: HostDbExplainRequest,
  signal?: AbortSignal,
): Promise<ApiEnvelope<DbExplainResult>> {
  return apiClient.request<DbExplainResult>(`/api/v1/hosts/${enc(hostId.trim())}/db/explain`, {
    method: 'POST',
    body: JSON.stringify(payload),
    signal,
  });
}

export function listHostDbLocks(
  hostId: string,
  payload: HostDbLocksRequest,
  signal?: AbortSignal,
): Promise<ApiEnvelope<DbLocksResult>> {
  return apiClient.request<DbLocksResult>(`/api/v1/hosts/${enc(hostId.trim())}/db/locks`, {
    method: 'POST',
    body: JSON.stringify(payload),
    signal,
  });
}

const LEGACY_REDIS_MUTATE_ACTIONS = new Set<RedisMutateAction>([
  REDIS_MUTATE_ACTION.SET,
  REDIS_MUTATE_ACTION.DELETE,
  REDIS_MUTATE_ACTION.EXPIRE,
]);

const VALUE_HASHED_STUDIO_ACTIONS = new Set<RedisMutateAction>([
  REDIS_MUTATE_ACTION.HSET,
  REDIS_MUTATE_ACTION.LPUSH,
  REDIS_MUTATE_ACTION.RPUSH,
  REDIS_MUTATE_ACTION.LSET,
  REDIS_MUTATE_ACTION.LREM,
  REDIS_MUTATE_ACTION.SADD,
  REDIS_MUTATE_ACTION.SREM,
  REDIS_MUTATE_ACTION.ZADD,
  REDIS_MUTATE_ACTION.ZREM,
]);

const DECIMAL_SCORE_RE = /^[+-]?(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?$/;
const REDIS_STREAM_ENTRY_ID_RE = /^[0-9]{1,20}-[0-9]{1,20}$/;

export function isValidRedisDecimalScore(raw: string): boolean {
  const clean = raw.trim();
  return (
    clean.length > 0 &&
    clean.length <= 32 &&
    DECIMAL_SCORE_RE.test(clean) &&
    Number.isFinite(Number(clean))
  );
}

export function isValidRedisStreamEntryId(raw: string): boolean {
  return REDIS_STREAM_ENTRY_ID_RE.test(raw.trim());
}

export function isLegacyRedisMutateAction(action: RedisMutateAction): boolean {
  return LEGACY_REDIS_MUTATE_ACTIONS.has(action);
}

export interface HostRedisStudioMutateApprovalInput {
  node_id: string;
  redis_db: number | null;
  key: string;
  action: RedisMutateAction;
  value?: string | null;
  value_sha256?: string | null;
  ttl_secs?: number | null;
  field?: string | null;
  index?: number | null;
  count?: number | null;
  score?: string | null;
  stream_id?: string | null;
  stream_fields?: readonly RedisStreamFieldDto[] | null;
  target_sha256: string;
}

async function resolveSha256OrThrow(raw: string): Promise<string> {
  const sha = await computeUtf8Sha256Hex(raw);
  if (!sha) {
    throw new Error('WebCrypto SHA-256 unavailable to compute Redis studio value digest.');
  }
  return sha;
}

/**
 * 1:1 parity with Wave 8.3A Rust `redis_mutate_approval_payload`:
 * - Legacy `set | delete | expire` -> exact 7-key builder (byte-identical to `v10_db_redis_mutate_set`).
 * - 13 studio verbs -> exact 12-key UTF-8 alphabetical object with `ttl_secs: null` and decimal-string `score`.
 */
export async function buildHostRedisStudioMutateApprovalPayload(
  input: HostRedisStudioMutateApprovalInput,
): Promise<Record<string, unknown>> {
  if (isLegacyRedisMutateAction(input.action)) {
    let valueSha: string | null = null;
    if (input.action === REDIS_MUTATE_ACTION.SET) {
      if (input.value_sha256) {
        valueSha = input.value_sha256;
      } else if (input.value !== undefined && input.value !== null) {
        valueSha = await resolveSha256OrThrow(input.value);
      }
    }
    return buildHostRedisMutateApprovalPayload({
      node_id: input.node_id,
      redis_db: input.redis_db,
      key: input.key,
      action: input.action,
      value_sha256: valueSha,
      ttl_secs: input.ttl_secs ?? null,
      target_sha256: input.target_sha256,
    });
  }

  let valueSha: string | null = null;
  if (input.action === REDIS_MUTATE_ACTION.XADD) {
    if (input.value_sha256) {
      valueSha = input.value_sha256;
    } else {
      const pairs = (input.stream_fields ?? []).map((f) => [f.field, f.value]);
      valueSha = await resolveSha256OrThrow(JSON.stringify(pairs));
    }
  } else if (VALUE_HASHED_STUDIO_ACTIONS.has(input.action)) {
    if (input.value_sha256) {
      valueSha = input.value_sha256;
    } else if (input.value !== undefined && input.value !== null) {
      valueSha = await resolveSha256OrThrow(input.value);
    }
  }

  const trimmedScore =
    input.action === REDIS_MUTATE_ACTION.ZADD && input.score !== undefined && input.score !== null
      ? input.score.trim() || null
      : null;

  const trimmedStreamId =
    input.action === REDIS_MUTATE_ACTION.XADD
      ? input.stream_id?.trim() || '*'
      : input.action === REDIS_MUTATE_ACTION.XDEL
        ? input.stream_id?.trim() || null
        : null;

  const normalizedField =
    (input.action === REDIS_MUTATE_ACTION.HSET || input.action === REDIS_MUTATE_ACTION.HDEL) &&
    input.field !== undefined &&
    input.field !== null
      ? input.field
      : null;

  const normalizedIndex =
    input.action === REDIS_MUTATE_ACTION.LSET &&
    input.index !== undefined &&
    input.index !== null
      ? input.index
      : null;

  const normalizedCount =
    input.action === REDIS_MUTATE_ACTION.LREM ? (input.count ?? 1) : null;

  return {
    action: input.action,
    count: normalizedCount,
    field: normalizedField,
    index: normalizedIndex,
    key: input.key,
    node_id: input.node_id,
    redis_db: input.redis_db ?? null,
    score: trimmedScore,
    stream_id: trimmedStreamId,
    target_sha256: input.target_sha256,
    ttl_secs: null,
    value_sha256: valueSha,
  };
}

export interface ExplainPlanFlatNode {
  id: string;
  parentId: string | null;
  depth: number;
  hasChildren: boolean;
  childCount: number;
  nodeType: string;
  relationName: string | null;
  schema: string | null;
  alias: string | null;
  indexName: string | null;
  joinType: string | null;
  filter: string | null;
  indexCond: string | null;
  hashCond: string | null;
  startupCost: number | null;
  totalCost: number | null;
  planRows: number | null;
  actualRows: number | null;
  actualLoops: number;
  actualTotalTimeMs: number | null;
  inclusiveTimeMs: number | null;
  exclusiveTimeMs: number | null;
  exclusiveTimeSharePct: number | null;
  rowsRemovedByFilter: number | null;
  sharedHitBlocks: number;
  sharedReadBlocks: number;
  bufferHitRatioPct: number | null;
  seqScanWarning: boolean;
  isHottest: boolean;
  heat: ExplainHeatLevel;
}

export interface ExplainPlanAnalysis {
  nodes: ExplainPlanFlatNode[];
  totalNodes: number;
  maxDepthObserved: number;
  depthTruncated: boolean;
  planningTimeMs: number | null;
  executionTimeMs: number | null;
  totalInclusiveTimeMs: number | null;
  totalCost: number | null;
  totalBufferHit: number;
  totalBufferRead: number;
  bufferHitRatioPct: number | null;
  hottestNodeId: string | null;
  seqScanWarningCount: number;
}

function asObj(raw: unknown): Record<string, unknown> | null {
  return raw && typeof raw === 'object' && !Array.isArray(raw)
    ? (raw as Record<string, unknown>)
    : null;
}

function numOrNull(obj: Record<string, unknown>, key: string): number | null {
  const val = obj[key];
  return typeof val === 'number' && Number.isFinite(val) ? val : null;
}

function strOrNull(obj: Record<string, unknown>, key: string): string | null {
  const val = obj[key];
  return typeof val === 'string' && val.trim().length > 0 ? val : null;
}

function extractRootPlanEnvelope(planJson: unknown): {
  root: Record<string, unknown>;
  planningTimeMs: number | null;
  executionTimeMs: number | null;
} | null {
  const first = Array.isArray(planJson) ? planJson[0] : planJson;
  const env = asObj(first);
  if (!env) return null;
  const innerPlan = asObj(env.Plan);
  if (innerPlan) {
    return {
      root: innerPlan,
      planningTimeMs: numOrNull(env, 'Planning Time'),
      executionTimeMs: numOrNull(env, 'Execution Time'),
    };
  }
  if (typeof env['Node Type'] === 'string') {
    return { root: env, planningTimeMs: null, executionTimeMs: null };
  }
  return null;
}

function computeSeqScanWarning(
  nodeType: string,
  actualRows: number | null,
  planRows: number | null,
  rowsRemovedByFilter: number | null,
): boolean {
  if (nodeType !== 'Seq Scan') return false;
  const rows = actualRows ?? planRows ?? 0;
  if (rows >= SEQ_SCAN_WARN_ROWS) return true;
  if (rowsRemovedByFilter !== null && rowsRemovedByFilter >= SEQ_SCAN_WARN_ROWS) return true;
  if (rowsRemovedByFilter !== null && rowsRemovedByFilter >= SEQ_SCAN_DISCARD_MIN_ROWS) {
    const inspected = rowsRemovedByFilter + Math.max(0, rows);
    if (inspected > 0 && rowsRemovedByFilter / inspected >= SEQ_SCAN_DISCARD_RATIO) {
      return true;
    }
  }
  return false;
}

export function analyzeExplainPlan(
  planJson: unknown,
  maxDepth = EXPLAIN_MAX_DEPTH,
): ExplainPlanAnalysis | null {
  const envelope = extractRootPlanEnvelope(planJson);
  if (!envelope) return null;

  const capDepth = Math.max(1, Math.min(EXPLAIN_MAX_DEPTH, Math.floor(maxDepth)));
  const nodes: ExplainPlanFlatNode[] = [];
  let seqId = 0;
  let maxDepthObserved = 0;
  let depthTruncated = false;
  let totalBufferHit = 0;
  let totalBufferRead = 0;

  function visit(
    rawNode: Record<string, unknown>,
    parentId: string | null,
    depth: number,
  ): number {
    if (nodes.length >= MAX_EXPLAIN_NODES) {
      depthTruncated = true;
      return 0;
    }
    const id = `plan-node-${seqId++}`;
    if (depth > maxDepthObserved) maxDepthObserved = depth;

    const rawChildren = Array.isArray(rawNode.Plans)
      ? rawNode.Plans.map(asObj).filter((item): item is Record<string, unknown> => item !== null)
      : [];

    const nodeType = strOrNull(rawNode, 'Node Type') ?? 'Unknown';
    const actualLoopsRaw = numOrNull(rawNode, 'Actual Loops');
    const actualLoops = actualLoopsRaw !== null && actualLoopsRaw > 0 ? actualLoopsRaw : 1;
    const actualTotalTimeMs = numOrNull(rawNode, 'Actual Total Time');
    const inclusiveTimeMs = actualTotalTimeMs !== null ? actualTotalTimeMs * actualLoops : null;
    const actualRows = numOrNull(rawNode, 'Actual Rows');
    const planRows = numOrNull(rawNode, 'Plan Rows');
    const rowsRemovedByFilter = numOrNull(rawNode, 'Rows Removed by Filter');
    const sharedHitBlocks = Math.max(0, numOrNull(rawNode, 'Shared Hit Blocks') ?? 0);
    const sharedReadBlocks = Math.max(0, numOrNull(rawNode, 'Shared Read Blocks') ?? 0);
    const totalBlocks = sharedHitBlocks + sharedReadBlocks;
    const bufferHitRatioPct = totalBlocks > 0 ? (sharedHitBlocks / totalBlocks) * 100 : null;

    totalBufferHit += sharedHitBlocks;
    totalBufferRead += sharedReadBlocks;

    const canDescend = depth < capDepth;
    if (!canDescend && rawChildren.length > 0) {
      depthTruncated = true;
    }

    const entry: ExplainPlanFlatNode = {
      id,
      parentId,
      depth,
      hasChildren: canDescend && rawChildren.length > 0,
      childCount: canDescend ? rawChildren.length : 0,
      nodeType,
      relationName: strOrNull(rawNode, 'Relation Name'),
      schema: strOrNull(rawNode, 'Schema'),
      alias: strOrNull(rawNode, 'Alias'),
      indexName: strOrNull(rawNode, 'Index Name'),
      joinType: strOrNull(rawNode, 'Join Type'),
      filter: strOrNull(rawNode, 'Filter'),
      indexCond: strOrNull(rawNode, 'Index Cond'),
      hashCond: strOrNull(rawNode, 'Hash Cond'),
      startupCost: numOrNull(rawNode, 'Startup Cost'),
      totalCost: numOrNull(rawNode, 'Total Cost'),
      planRows,
      actualRows,
      actualLoops,
      actualTotalTimeMs,
      inclusiveTimeMs,
      exclusiveTimeMs: null,
      exclusiveTimeSharePct: null,
      rowsRemovedByFilter,
      sharedHitBlocks,
      sharedReadBlocks,
      bufferHitRatioPct,
      seqScanWarning: computeSeqScanWarning(nodeType, actualRows, planRows, rowsRemovedByFilter),
      isHottest: false,
      heat: EXPLAIN_HEAT.COOL,
    };

    nodes.push(entry);

    let childInclusiveSum = 0;
    if (canDescend) {
      for (const child of rawChildren) {
        childInclusiveSum += visit(child, id, depth + 1);
      }
    }

    if (inclusiveTimeMs !== null) {
      entry.exclusiveTimeMs = Math.max(0, inclusiveTimeMs - childInclusiveSum);
      return inclusiveTimeMs;
    }
    return 0;
  }

  visit(envelope.root, null, 0);

  const rootNode = nodes[0] ?? null;
  const totalInclusiveTimeMs =
    rootNode?.inclusiveTimeMs ?? envelope.executionTimeMs ?? null;
  const totalCost = rootNode?.totalCost ?? null;

  let hottestNodeId: string | null = null;
  let bestScore = -1;
  let seqScanWarningCount = 0;

  for (const node of nodes) {
    if (node.seqScanWarning) seqScanWarningCount += 1;
    if (node.exclusiveTimeMs !== null) {
      if (totalInclusiveTimeMs !== null && totalInclusiveTimeMs > 0) {
        node.exclusiveTimeSharePct = Math.min(
          100,
          Math.max(0, (node.exclusiveTimeMs / totalInclusiveTimeMs) * 100),
        );
      }
      if (node.exclusiveTimeMs > bestScore) {
        bestScore = node.exclusiveTimeMs;
        hottestNodeId = node.id;
      }
    } else if (node.totalCost !== null && totalInclusiveTimeMs === null) {
      if (node.totalCost > bestScore) {
        bestScore = node.totalCost;
        hottestNodeId = node.id;
      }
    }
  }

  for (const node of nodes) {
    node.isHottest = node.id === hottestNodeId;
    const share = node.exclusiveTimeSharePct;
    if (share !== null) {
      if (share >= 50 || (node.isHottest && share >= 35)) {
        node.heat = EXPLAIN_HEAT.HOT;
      } else if (share >= 20) {
        node.heat = EXPLAIN_HEAT.WARM;
      } else {
        node.heat = EXPLAIN_HEAT.COOL;
      }
    } else if (node.isHottest) {
      node.heat = EXPLAIN_HEAT.WARM;
    }
  }

  const grandTotalBlocks = totalBufferHit + totalBufferRead;

  return {
    nodes,
    totalNodes: nodes.length,
    maxDepthObserved,
    depthTruncated,
    planningTimeMs: envelope.planningTimeMs,
    executionTimeMs: envelope.executionTimeMs,
    totalInclusiveTimeMs,
    totalCost,
    totalBufferHit,
    totalBufferRead,
    bufferHitRatioPct: grandTotalBlocks > 0 ? (totalBufferHit / grandTotalBlocks) * 100 : null,
    hottestNodeId,
    seqScanWarningCount,
  };
}

export function flattenExplainPlan(
  planJson: unknown,
  maxDepth = EXPLAIN_MAX_DEPTH,
): ExplainPlanFlatNode[] {
  return analyzeExplainPlan(planJson, maxDepth)?.nodes ?? [];
}

export function formatRedisPttlDisplay(pttlMs: number | null | undefined, ttlSecs: number): string {
  const effectiveMs =
    pttlMs !== null && pttlMs !== undefined
      ? pttlMs
      : ttlSecs >= 0
        ? ttlSecs * 1000
        : ttlSecs;
  if (effectiveMs === -1) return 'No expiry';
  if (effectiveMs === -2 || effectiveMs <= 0) return 'Expired';
  const totalSecs = Math.ceil(effectiveMs / 1000);
  if (totalSecs <= 60) return `${totalSecs}s`;
  if (totalSecs < 3600) return `${Math.floor(totalSecs / 60)}m ${totalSecs % 60}s`;
  const hrs = Math.floor(totalSecs / 3600);
  const mins = Math.floor((totalSecs % 3600) / 60);
  return `${hrs}h ${mins}m`;
}
