import { computeCanonicalSha256Hex } from '@/api/approvals';
import type { BackupPolicyDto } from '@/api/backups';
import {
  ApiError, apiClient, requireWorkspaceId,
  type ApiEnvelope, type ApiErrorEnvelope, type RequestOptions,
} from '@/api/client';
import { sanitizeStepUpToken } from '@/api/dockerOps';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';

const enc = encodeURIComponent;

export const DB_ENGINE = { POSTGRES: 'postgres', REDIS: 'redis' } as const;
export type DbEngine = (typeof DB_ENGINE)[keyof typeof DB_ENGINE];

export const DB_ACCESS_MODE = { DOCKER_CONTAINER: 'docker_container', HOST_TCP: 'host_tcp' } as const;
export type DbAccessMode = (typeof DB_ACCESS_MODE)[keyof typeof DB_ACCESS_MODE];

export const DB_TLS_MODE = {
  DISABLE: 'disable', PREFER: 'prefer', REQUIRE: 'require',
  VERIFY_CA: 'verify_ca', VERIFY_FULL: 'verify_full', TLS: 'tls',
} as const;
export type DbTlsMode = (typeof DB_TLS_MODE)[keyof typeof DB_TLS_MODE];

export const DB_CONN_STATUS = { HEALTHY: 'healthy', UNREACHABLE: 'unreachable', UNKNOWN: 'unknown' } as const;
export type DbConnectionStatus = (typeof DB_CONN_STATUS)[keyof typeof DB_CONN_STATUS];

export const DB_DUMP_DESTINATION = { DOWNLOAD: 'download', S3: 's3' } as const;
export type DbDumpDestination = (typeof DB_DUMP_DESTINATION)[keyof typeof DB_DUMP_DESTINATION];

export const REDIS_CMD = {
  PING: 'ping', INFO: 'info', DB_SIZE: 'db_size', TYPE: 'type', TTL: 'ttl', PTTL: 'pttl',
  GET: 'get', STR_LEN: 'str_len', H_GET_ALL: 'h_get_all', H_KEYS: 'h_keys', H_LEN: 'h_len',
  L_RANGE: 'l_range', L_LEN: 'l_len', S_MEMBERS: 's_members', S_CARD: 's_card',
  Z_RANGE: 'z_range', Z_CARD: 'z_card', SCAN: 'scan', SLOWLOG_GET: 'slowlog_get',
} as const;
export type RedisReadOnlyCommand = (typeof REDIS_CMD)[keyof typeof REDIS_CMD];

export interface RedisCommandMeta { value: RedisReadOnlyCommand; label: string; argsHint: string }

export const REDIS_READONLY_COMMANDS: readonly RedisCommandMeta[] = [
  { value: REDIS_CMD.PING, label: 'PING', argsHint: 'Optional message (e.g. hello)' },
  { value: REDIS_CMD.INFO, label: 'INFO', argsHint: 'Optional section (memory, stats, keyspace)' },
  { value: REDIS_CMD.DB_SIZE, label: 'DBSIZE', argsHint: 'No arguments' },
  { value: REDIS_CMD.TYPE, label: 'TYPE', argsHint: 'key' },
  { value: REDIS_CMD.TTL, label: 'TTL', argsHint: 'key' },
  { value: REDIS_CMD.PTTL, label: 'PTTL', argsHint: 'key' },
  { value: REDIS_CMD.GET, label: 'GET', argsHint: 'key' },
  { value: REDIS_CMD.STR_LEN, label: 'STRLEN', argsHint: 'key' },
  { value: REDIS_CMD.H_GET_ALL, label: 'HGETALL', argsHint: 'key' },
  { value: REDIS_CMD.H_KEYS, label: 'HKEYS', argsHint: 'key' },
  { value: REDIS_CMD.H_LEN, label: 'HLEN', argsHint: 'key' },
  { value: REDIS_CMD.L_RANGE, label: 'LRANGE', argsHint: 'key start stop (0<=start<=stop, <=200)' },
  { value: REDIS_CMD.L_LEN, label: 'LLEN', argsHint: 'key' },
  { value: REDIS_CMD.S_MEMBERS, label: 'SMEMBERS', argsHint: 'key' },
  { value: REDIS_CMD.S_CARD, label: 'SCARD', argsHint: 'key' },
  { value: REDIS_CMD.Z_RANGE, label: 'ZRANGE', argsHint: 'key start stop [WITHSCORES]' },
  { value: REDIS_CMD.Z_CARD, label: 'ZCARD', argsHint: 'key' },
  { value: REDIS_CMD.SCAN, label: 'SCAN', argsHint: 'cursor [MATCH pattern] [COUNT 1..100]' },
  { value: REDIS_CMD.SLOWLOG_GET, label: 'SLOWLOG GET', argsHint: 'Optional count (1..50)' },
] as const;

export const PG_TLS_MODE_OPTIONS: readonly { value: DbTlsMode; label: string }[] = [
  { value: DB_TLS_MODE.DISABLE, label: 'disable' },
  { value: DB_TLS_MODE.PREFER, label: 'prefer' },
  { value: DB_TLS_MODE.REQUIRE, label: 'require' },
  { value: DB_TLS_MODE.VERIFY_CA, label: 'verify-ca' },
  { value: DB_TLS_MODE.VERIFY_FULL, label: 'verify-full' },
] as const;

export const REDIS_TLS_MODE_OPTIONS: readonly { value: DbTlsMode; label: string }[] = [
  { value: DB_TLS_MODE.DISABLE, label: 'disable' },
  { value: DB_TLS_MODE.TLS, label: 'tls' },
] as const;

export const ACTION_DB_CONN_MUTATE = 'db_ops.conn.mutate';
export const ACTION_DB_CONN_DELETE = 'db_ops.conn.delete';
export const ACTION_DB_CONN_DUMP = 'db_ops.conn.dump';
export const ACTION_DB_SESSION_SIGNAL = 'db_ops.session.signal';
export const ACTION_DB_RESTORE_COMMIT = 'db_ops.restore.commit';
export const ACTION_DB_REDIS_MUTATE = 'db_ops.redis.mutate';

export const DEFAULT_PG_PORT = 5432;
export const DEFAULT_REDIS_PORT = 6379;
export const DEFAULT_DB_HOST = '127.0.0.1'; // hardcode-allow: RFC 1122 IPv4 loopback default matching backend db_ops Ipv4Addr::LOCALHOST

export const MAX_DB_TABLE_PREVIEW_ROWS = 200;
export const DEFAULT_DB_TABLE_PREVIEW_ROWS = 50;
export const MAX_DB_RESTORE_BYTES = 256 * 1024 * 1024;
export const DB_RESTORE_CHUNK_BYTES = 512 * 1024;
export const MIN_DB_RESTORE_TIMEOUT_SECS = 15;
export const MAX_DB_RESTORE_TIMEOUT_SECS = 300;
export const MAX_REDIS_BROWSE_COUNT = 200;
export const DEFAULT_REDIS_BROWSE_COUNT = 50;
export const MAX_REDIS_GET_ITEMS = 200;
export const MAX_REDIS_KEY_BYTES = 512;
export const MAX_REDIS_MUTATE_VALUE_BYTES = 65_536;
export const MAX_REDIS_TTL_SECS = 315_360_000;

export const PG_SESSION_SIGNAL = {
  CANCEL: 'cancel',
  TERMINATE: 'terminate',
} as const;
export type PgSessionSignalKind = (typeof PG_SESSION_SIGNAL)[keyof typeof PG_SESSION_SIGNAL];

export const REDIS_KEY_TYPE = {
  STRING: 'string',
  HASH: 'hash',
  LIST: 'list',
  SET: 'set',
  ZSET: 'zset',
  STREAM: 'stream',
  NONE: 'none',
  OTHER: 'other',
} as const;
export type RedisKeyType = (typeof REDIS_KEY_TYPE)[keyof typeof REDIS_KEY_TYPE];

export const REDIS_MUTATE_ACTION = {
  SET: 'set',
  DELETE: 'delete',
  EXPIRE: 'expire',
  PERSIST: 'persist',
  HSET: 'hset',
  HDEL: 'hdel',
  LPUSH: 'lpush',
  RPUSH: 'rpush',
  LSET: 'lset',
  LREM: 'lrem',
  SADD: 'sadd',
  SREM: 'srem',
  ZADD: 'zadd',
  ZREM: 'zrem',
  XADD: 'xadd',
  XDEL: 'xdel',
} as const;
export type RedisMutateAction = (typeof REDIS_MUTATE_ACTION)[keyof typeof REDIS_MUTATE_ACTION];

export interface DbOpsCallOptions { approvalRequestId?: string; signal?: AbortSignal }

export interface DbConnectionDto {
  id: string; workspace_id: string; node_id: string; name: string; db_engine: DbEngine;
  access_mode: DbAccessMode; container_name: string | null; host: string; port: number;
  database_name: string | null; username: string | null; has_password: boolean;
  password_key_version: number; tls_mode: DbTlsMode; read_only_only: boolean;
  last_inspected_at: string | null; last_status: DbConnectionStatus; last_error: string | null;
  created_by: string | null; created_at: string; updated_at: string;
}

export interface CreateDbConnectionRequest {
  node_id: string; name: string; db_engine: DbEngine; access_mode: DbAccessMode;
  container_name?: string | null; host?: string | null; port?: number | null;
  database_name?: string | null; username?: string | null; password?: string | null;
  tls_mode?: DbTlsMode; read_only_only?: boolean;
}

export interface UpdateDbConnectionRequest {
  node_id?: string; name?: string; access_mode?: DbAccessMode; container_name?: string | null;
  host?: string; port?: number; database_name?: string; clear_database_name?: boolean;
  username?: string; clear_username?: boolean; password?: string; clear_password?: boolean;
  tls_mode?: DbTlsMode; read_only_only?: boolean;
}

export interface PgTableStatDto { schema: string; name: string; row_estimate: number; total_bytes: number }
export interface PgActiveQueryDto { pid: number; username: string; state: string; duration_ms: number; query_preview: string }
export interface RedisKeyPreviewDto { key: string; key_type: string; ttl_secs: number }

export interface DbInspectSnapshot {
  engine: DbEngine; status: DbConnectionStatus; server_version: string;
  db_size_bytes?: number | null; active_connections?: number | null; idle_connections?: number | null;
  pg_schemas: string[]; pg_tables: PgTableStatDto[]; pg_active_queries: PgActiveQueryDto[];
  redis_used_memory_bytes?: number | null; redis_connected_clients?: number | null;
  redis_uptime_secs?: number | null; redis_total_keys?: number | null; redis_ops_per_sec?: number | null;
  redis_info_sections: Record<string, Record<string, string>>; redis_key_preview: RedisKeyPreviewDto[];
  duration_ms: number; captured_at: string;
}

export interface DbQueryHttpRequest { sql?: string; redis_command?: RedisReadOnlyCommand; redis_args?: string[] }

export interface DbQueryOutput {
  engine: DbEngine; columns: string[]; rows: (string | null)[][]; row_count: number;
  raw_output?: string | null; truncated: boolean; duration_ms: number;
}

export interface DbDumpHttpRequest { destination: DbDumpDestination; s3_uri?: string; timeout_secs?: number }

export interface DbDumpS3Response {
  dump_id: string; engine: DbEngine; filename: string; s3_uri: string; s3_key: string;
  sha256: string; compressed_bytes: number; truncated: boolean; duration_ms: number;
}

export type DbDumpResult =
  | { kind: 's3'; meta: DbDumpS3Response }
  | { kind: 'download'; blob: Blob; filename: string; sha256: string | null; compressedBytes: number };

export interface DbConnSpecInput {
  node_id: string; name: string; db_engine: DbEngine; access_mode: DbAccessMode;
  container_name?: string | null; host?: string | null; port?: number | null;
  database_name?: string | null; username?: string | null; tls_mode?: DbTlsMode;
  read_only_only?: boolean;
}

export const defaultPortForEngine = (engine: DbEngine): number =>
  engine === DB_ENGINE.REDIS ? DEFAULT_REDIS_PORT : DEFAULT_PG_PORT;

export const defaultTlsForEngine = (engine: DbEngine): DbTlsMode =>
  engine === DB_ENGINE.REDIS ? DB_TLS_MODE.DISABLE : DB_TLS_MODE.PREFER;

export const dbEngineLabel = (engine: DbEngine): string => (engine === DB_ENGINE.REDIS ? 'Redis' : 'PostgreSQL');

export const dbAccessModeLabel = (mode: DbAccessMode): string =>
  mode === DB_ACCESS_MODE.DOCKER_CONTAINER ? 'Docker Container' : 'Host TCP';

export function parseRedisArgsLine(raw: string): string[] {
  const args: string[] = [];
  const re = /"([^"\\]*(?:\\.[^"\\]*)*)"|'([^']*)'|(\S+)/g;
  let match: RegExpExecArray | null;
  while ((match = re.exec(raw)) !== null) {
    if (match[1] !== undefined) args.push(match[1].replace(/\\"/g, '"'));
    else if (match[2] !== undefined) args.push(match[2]);
    else if (match[3] !== undefined) args.push(match[3]);
  }
  return args;
}

export function resolveDefaultDumpS3Uri(policies: readonly BackupPolicyDto[], nodeId: string): string | null {
  const s3Policies = policies.filter((p) => p.enabled && p.dest_kind === 's3_worm' && p.dest_uri);
  if (s3Policies.length === 0) return null;
  const preferred = s3Policies.find((p) => p.node_id === nodeId) ?? s3Policies[0];
  const base = preferred.dest_uri.trim().replace(/\/+$/, '');
  return base ? `${base}/db-dumps` : null;
}

function normalizeConnSpec(input: DbConnSpecInput): Record<string, unknown> {
  const isDocker = input.access_mode === DB_ACCESS_MODE.DOCKER_CONTAINER;
  return {
    name: input.name.trim(), node_id: input.node_id.trim(), db_engine: input.db_engine,
    access_mode: input.access_mode, container_name: isDocker ? input.container_name?.trim() || null : null,
    host: input.host?.trim() || DEFAULT_DB_HOST, port: input.port ?? defaultPortForEngine(input.db_engine),
    database_name: input.database_name?.trim() || null, username: input.username?.trim() || null,
    tls_mode: input.tls_mode ?? DB_TLS_MODE.PREFER,
    ...(input.read_only_only === false ? { read_only_only: false } : {}),
  };
}

/** 1:1 parity with `crates/control-plane/src/db_ops/mod.rs:549-617`. */
export const buildDbConnCreateApprovalPayload = (input: DbConnSpecInput, passwordChanged: boolean): Record<string, unknown> => ({
  ...normalizeConnSpec(input), password_changed: Boolean(passwordChanged),
});

export const buildDbConnUpdateApprovalPayload = (
  connId: string, input: DbConnSpecInput, passwordChanged: boolean,
): Record<string, unknown> => ({
  conn_id: connId.trim(), ...normalizeConnSpec(input), password_changed: Boolean(passwordChanged),
});

export const buildDbConnDeleteApprovalPayload = (
  conn: Pick<DbConnectionDto, 'id' | 'node_id' | 'name' | 'db_engine'>,
): Record<string, unknown> => ({ conn_id: conn.id, node_id: conn.node_id, name: conn.name, db_engine: conn.db_engine });

export const buildDbConnDumpApprovalPayload = (
  conn: DbConnectionDto, destination: DbDumpDestination, s3Uri?: string | null,
): Record<string, unknown> => ({
  conn_id: conn.id, node_id: conn.node_id, db_engine: conn.db_engine, access_mode: conn.access_mode,
  container_name: conn.container_name, host: conn.host, port: conn.port, database_name: conn.database_name,
  username: conn.username, tls_mode: conn.tls_mode, destination,
  s3_uri: destination === DB_DUMP_DESTINATION.S3 ? s3Uri?.trim().replace(/\/+$/, '') || null : null,
});

export interface DbTargetSha256Input {
  node_id: string;
  access_mode: DbAccessMode;
  container_name?: string | null;
  database?: string | null;
  host?: string | null;
  port?: number | null;
  redis_db?: number | null;
}

export function dbConnectionToTargetShaInput(
  conn: Pick<
    DbConnectionDto,
    'node_id' | 'db_engine' | 'access_mode' | 'container_name' | 'host' | 'port' | 'database_name'
  >,
): DbTargetSha256Input {
  const isRedis = conn.db_engine === DB_ENGINE.REDIS;
  return {
    node_id: conn.node_id,
    access_mode: conn.access_mode,
    container_name: conn.container_name ?? null,
    database: isRedis ? null : (conn.database_name ?? null),
    host: conn.host ?? null,
    port: conn.port ?? null,
    redis_db: isRedis ? parseRedisDbIndex(conn.database_name) : null,
  };
}

/** 1:1 parity with Rust `compute_db_target_sha256` (`Option<String>.as_deref().map(str::trim)`). */
export async function computeDbTargetSha256(target: DbTargetSha256Input): Promise<string> {
  const digest = await computeCanonicalSha256Hex({
    access_mode: target.access_mode,
    container_name: target.container_name?.trim() ?? null,
    database: target.database?.trim() ?? null,
    host: target.host?.trim() ?? null,
    node_id: target.node_id,
    port: target.port ?? null,
    redis_db: target.redis_db ?? null,
  });
  if (!digest) {
    throw new Error('WebCrypto SHA-256 unavailable to compute DB target digest.');
  }
  return digest;
}

export const buildHostDbStreamDumpApprovalPayload = (
  conn: Pick<DbConnectionDto, 'id' | 'node_id' | 'database_name' | 'access_mode'>,
  targetSha256: string,
): Record<string, unknown> => ({
  node_id: conn.node_id,
  connection_id: conn.id ?? null,
  database: conn.database_name ?? null,
  access_mode: conn.access_mode ?? DB_ACCESS_MODE.HOST_TCP,
  target_sha256: targetSha256,
});

export const buildHostDbSessionSignalApprovalPayload = (
  conn: Pick<DbConnectionDto, 'node_id' | 'database_name'>,
  pid: number,
  signal: PgSessionSignalKind,
  targetSha256: string,
): Record<string, unknown> => ({
  node_id: conn.node_id,
  database: conn.database_name ?? null,
  pid,
  signal,
  target_sha256: targetSha256,
});

export const buildHostDbRestoreCommitApprovalPayload = (input: {
  node_id: string;
  restore_id: string;
  target_sha256: string;
  expected_sha256: string;
  timeout_secs?: number | null;
}): Record<string, unknown> => ({
  node_id: input.node_id,
  restore_id: input.restore_id,
  target_sha256: input.target_sha256,
  expected_sha256: input.expected_sha256,
  timeout_secs: input.timeout_secs ?? null,
});

export const buildHostRedisMutateApprovalPayload = (input: {
  node_id: string;
  redis_db: number | null;
  key: string;
  action: RedisMutateAction;
  value_sha256: string | null;
  ttl_secs: number | null;
  target_sha256: string;
}): Record<string, unknown> => ({
  node_id: input.node_id,
  redis_db: input.redis_db,
  key: input.key,
  action: input.action,
  value_sha256: input.action === REDIS_MUTATE_ACTION.SET ? input.value_sha256 : null,
  ttl_secs: input.action === REDIS_MUTATE_ACTION.DELETE ? null : input.ttl_secs,
  target_sha256: input.target_sha256,
});

export function parseRedisDbIndex(databaseName: string | null | undefined): number | null {
  const clean = databaseName?.trim() ?? '';
  if (!/^\d+$/.test(clean)) return null;
  const parsed = Number.parseInt(clean, 10);
  return Number.isInteger(parsed) && parsed >= 0 && parsed <= 15 ? parsed : null;
}

function govOpts(
  method: string,
  opts: {
    body?: unknown; stepUpToken?: string; callOpts?: DbOpsCallOptions;
    stepUpMeta?: { action: string; targetId: string; summary: string };
  } = {},
): RequestOptions {
  const cleanStepUp = sanitizeStepUpToken(opts.stepUpToken);
  const apr = opts.callOpts?.approvalRequestId?.trim();
  return {
    method,
    ...(opts.body !== undefined ? { body: JSON.stringify(opts.body) } : {}),
    signal: opts.callOpts?.signal,
    ...(cleanStepUp ? { stepUpToken: cleanStepUp } : {}),
    ...(apr ? { approvalRequestId: apr } : {}),
    ...(opts.stepUpMeta
      ? { stepUpAction: opts.stepUpMeta.action, stepUpTargetId: opts.stepUpMeta.targetId, stepUpSummary: opts.stepUpMeta.summary }
      : {}),
  };
}

export function listDbConnections(
  params: { cursor?: string; limit?: number; db_engine?: DbEngine } = {}, signal?: AbortSignal,
): Promise<ApiEnvelope<DbConnectionDto[]>> {
  const qs = new URLSearchParams();
  if (params.cursor) qs.set('cursor', params.cursor);
  if (params.limit !== undefined) qs.set('limit', String(Math.max(1, Math.min(100, params.limit))));
  if (params.db_engine) qs.set('db_engine', params.db_engine);
  const q = qs.toString();
  return apiClient.request<DbConnectionDto[]>(`/api/v1/db-ops/connections${q ? `?${q}` : ''}`, { method: 'GET', signal });
}

export const getDbConnection = (connId: string, signal?: AbortSignal): Promise<ApiEnvelope<DbConnectionDto>> =>
  apiClient.request<DbConnectionDto>(`/api/v1/db-ops/connections/${enc(connId.trim())}`, { method: 'GET', signal });

export function createDbConnection(
  payload: CreateDbConnectionRequest, stepUpToken?: string, opts: DbOpsCallOptions = {},
): Promise<ApiEnvelope<DbConnectionDto>> {
  const cleanName = payload.name.trim();
  return apiClient.request<DbConnectionDto>('/api/v1/db-ops/connections', govOpts('POST', {
    body: { ...payload, read_only_only: payload.read_only_only ?? true }, stepUpToken, callOpts: opts,
    stepUpMeta: { action: ACTION_DB_CONN_MUTATE, targetId: cleanName, summary: `Create DB Connection (${cleanName})` },
  }));
}

export function updateDbConnection(
  connId: string, payload: UpdateDbConnectionRequest, stepUpToken?: string, opts: DbOpsCallOptions = {},
): Promise<ApiEnvelope<DbConnectionDto>> {
  const id = connId.trim();
  return apiClient.request<DbConnectionDto>(`/api/v1/db-ops/connections/${enc(id)}`, govOpts('PUT', {
    body: payload, stepUpToken, callOpts: opts,
    stepUpMeta: { action: ACTION_DB_CONN_MUTATE, targetId: id, summary: `Update DB Connection (${payload.name?.trim() || id.slice(0, 8)})` },
  }));
}

export function deleteDbConnection(
  connId: string, stepUpToken?: string, opts: DbOpsCallOptions = {},
): Promise<ApiEnvelope<{ deleted: boolean; id: string }>> {
  const id = connId.trim();
  return apiClient.request<{ deleted: boolean; id: string }>(`/api/v1/db-ops/connections/${enc(id)}`, govOpts('DELETE', {
    stepUpToken, callOpts: opts,
    stepUpMeta: { action: ACTION_DB_CONN_DELETE, targetId: id, summary: `Delete DB Connection (${id.slice(0, 8)})` },
  }));
}

export const inspectDbConnection = (connId: string, signal?: AbortSignal): Promise<ApiEnvelope<DbInspectSnapshot>> =>
  apiClient.request<DbInspectSnapshot>(`/api/v1/db-ops/connections/${enc(connId.trim())}/inspect`, { method: 'POST', signal });

export const queryDbConnection = (
  connId: string, payload: DbQueryHttpRequest, signal?: AbortSignal,
): Promise<ApiEnvelope<DbQueryOutput>> =>
  apiClient.request<DbQueryOutput>(`/api/v1/db-ops/connections/${enc(connId.trim())}/query`, {
    method: 'POST', body: JSON.stringify(payload), signal,
  });

function parseDumpFilename(raw: string | null): string {
  if (!raw) return 'database-dump.gz';
  return raw.match(/filename="([^"]+)"/i)?.[1] || raw.match(/filename=([^;\s]+)/i)?.[1] || 'database-dump.gz';
}

export async function dumpDbConnection(
  connId: string, payload: DbDumpHttpRequest, stepUpToken?: string,
  opts: DbOpsCallOptions = {}, retriedRefresh = false, retriedStepUp = false,
): Promise<DbDumpResult> {
  const id = connId.trim();
  const path = `/api/v1/db-ops/connections/${enc(id)}/dump`;
  const bodyObj: DbDumpHttpRequest = {
    destination: payload.destination,
    ...(payload.destination === DB_DUMP_DESTINATION.S3 && payload.s3_uri?.trim() ? { s3_uri: payload.s3_uri.trim() } : {}),
    ...(payload.timeout_secs !== undefined ? { timeout_secs: payload.timeout_secs } : {}),
  };
  if (payload.destination === DB_DUMP_DESTINATION.S3) {
    const env = await apiClient.request<DbDumpS3Response>(path, govOpts('POST', {
      body: bodyObj, stepUpToken, callOpts: opts,
      stepUpMeta: { action: ACTION_DB_CONN_DUMP, targetId: id, summary: `Logical DB Dump to S3 (${id.slice(0, 8)})` },
    }));
    return { kind: 's3', meta: env.data };
  }

  const auth = useAuthStore();
  const headers = new Headers({ 'Content-Type': 'application/json', 'X-Workspace-Id': requireWorkspaceId() });
  if (auth.accessToken) headers.set('Authorization', `Bearer ${auth.accessToken}`);
  const cleanStepUp = sanitizeStepUpToken(stepUpToken);
  if (cleanStepUp) headers.set('X-Step-Up-Token', cleanStepUp);
  if (opts.approvalRequestId?.trim()) headers.set('X-Approval-Request-Id', opts.approvalRequestId.trim());

  const response = await fetch(path, {
    method: 'POST', credentials: 'same-origin', headers, body: JSON.stringify(bodyObj), signal: opts.signal,
  });
  if (response.ok) {
    if ((response.headers.get('Content-Type') ?? '').includes('application/json')) {
      return { kind: 's3', meta: ((await response.json()) as ApiEnvelope<DbDumpS3Response>).data };
    }
    const blob = await response.blob();
    return {
      kind: 'download', blob, filename: parseDumpFilename(response.headers.get('Content-Disposition')),
      sha256: response.headers.get('X-Content-Sha256'), compressedBytes: blob.size,
    };
  }

  const text = await response.text();
  let errBody: ApiErrorEnvelope['error'] | null = null;
  try {
    const parsed = JSON.parse(text) as ApiErrorEnvelope;
    if (parsed && typeof parsed === 'object' && 'error' in parsed) errBody = parsed.error;
  } catch { /* non-JSON error */ }
  const apiErr = new ApiError({
    status: response.status, code: errBody?.code || 'INTERNAL_ERROR',
    message: errBody?.message || `Logical dump failed with status ${response.status}`,
    requestId: errBody?.request_id, details: errBody?.details,
  });
  if (response.status === 401 && !retriedRefresh && (apiErr.code === 'TOKEN_EXPIRED' || apiErr.code === 'UNAUTHORIZED')) {
    const refreshed = await apiClient.refreshAccessToken();
    if (refreshed) return dumpDbConnection(connId, payload, stepUpToken, opts, true, retriedStepUp);
    auth.clearSession();
    throw apiErr;
  }
  if (response.status === 403 && apiErr.code === 'STEP_UP_REQUIRED' && !retriedStepUp) {
    const nextToken = await useAppStore().requestStepUp({
      actionSummary: `Logical DB Dump (${id.slice(0, 8)})`,
      resourceId: id,
      action: ACTION_DB_CONN_DUMP,
      targetId: id,
      forceTotp: true,
    });
    if (!nextToken) throw apiErr;
    return dumpDbConnection(connId, payload, nextToken, opts, retriedRefresh, true);
  }
  throw apiErr;
}

// ---------------------------------------------------------------------------
// Stage 6 Track 3B — Interactive PG16 & Redis 8 Workbench DTOs & API Client
// ---------------------------------------------------------------------------

export interface PgTableListEntryDto {
  schema: string;
  name: string;
  table_type: string;
  row_estimate: number;
  total_bytes: number;
  index_bytes: number;
}

export interface DbTablesListResult {
  database: string;
  schemas: string[];
  tables: PgTableListEntryDto[];
  truncated: boolean;
  duration_ms: number;
}

export interface PgTableColumnDto {
  name: string;
  data_type: string;
  nullable: boolean;
  default_expr?: string | null;
  is_primary_key: boolean;
}

export interface PgTableIndexDto {
  name: string;
  is_unique: boolean;
  is_primary: boolean;
  definition: string;
  size_bytes: number;
}

export interface DbTableDetailResult {
  schema: string;
  table: string;
  row_estimate: number;
  total_bytes: number;
  index_bytes: number;
  columns: PgTableColumnDto[];
  indexes: PgTableIndexDto[];
  preview_columns: string[];
  preview_rows: (string | null)[][];
  preview_truncated: boolean;
  duration_ms: number;
}

export interface PgSessionActivityDto {
  pid: number;
  username: string;
  database: string;
  application_name: string;
  client_addr?: string | null;
  state: string;
  wait_event_type?: string | null;
  wait_event?: string | null;
  duration_ms: number;
  query_preview: string;
  is_current_backend: boolean;
}

export interface PgDatabaseLiveStatsDto {
  database_size_bytes: number;
  cache_hit_ratio_pct?: number | null;
  xact_commit: number;
  xact_rollback: number;
  deadlocks: number;
  temp_bytes: number;
  active_connections: number;
  idle_connections: number;
  idle_in_tx_connections: number;
  max_connections: number;
}

export interface DbActivityListResult {
  sessions: PgSessionActivityDto[];
  truncated: boolean;
  captured_at: string;
  duration_ms: number;
  db_stats?: PgDatabaseLiveStatsDto | null;
}

export interface DbSignalSessionResult {
  pid: number;
  signal: PgSessionSignalKind;
  signaled: boolean;
  message: string;
}

export interface DbRestoreStagedResult {
  restore_id: string;
  target_sha256?: string;
  bytes_received: number;
  total_expected_bytes: number;
  expires_at: string;
}

export interface DbRestoreCommittedResult {
  restore_id: string;
  bytes_compressed: number;
  bytes_decompressed: number;
  sha256_hex: string;
  exit_code: number;
  output: string;
  output_truncated: boolean;
  duration_ms: number;
}

export interface RedisBrowseKeysResult {
  cursor: number;
  next_cursor: number;
  pattern: string;
  keys: RedisKeyPreviewDto[];
  truncated: boolean;
  duration_ms: number;
}

export interface RedisScoredMemberDto {
  member: string;
  score: string;
}

export interface RedisStreamFieldDto {
  field: string;
  value: string;
}

export interface RedisStreamEntryDto {
  id: string;
  fields: RedisStreamFieldDto[];
}

export interface RedisGetKeyResult {
  key: string;
  key_type: RedisKeyType;
  exists: boolean;
  ttl_secs: number;
  pttl_ms?: number | null;
  memory_bytes?: number | null;
  total_items: number;
  string_value?: string | null;
  list_values: string[];
  hash_entries: Record<string, string>;
  zset_entries: RedisScoredMemberDto[];
  stream_entries?: RedisStreamEntryDto[];
  next_cursor?: number;
  list_offset?: number;
  truncated: boolean;
  duration_ms: number;
}

export interface RedisMutateKeyResult {
  key: string;
  action: RedisMutateAction;
  applied: boolean;
  affected_count: number;
  ttl_secs?: number | null;
  stream_entry_id?: string | null;
  duration_ms: number;
}

const CSV_FORMULA_PREFIX_RE = /^[=+\-@\t\r\n]/;

export function formatCsvCell(value: string | null | undefined): string {
  if (value === null || value === undefined) return '';
  let str = String(value);
  if (CSV_FORMULA_PREFIX_RE.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function buildRfc4180Csv(
  columns: readonly string[],
  rows: readonly (readonly (string | null)[])[],
): string {
  const lines: string[] = [];
  lines.push(columns.map((c) => formatCsvCell(c)).join(','));
  for (const row of rows) {
    lines.push(columns.map((_, idx) => formatCsvCell(row[idx] ?? null)).join(','));
  }
  return `${lines.join('\r\n')}\r\n`;
}

export function buildTableJsonExport(
  columns: readonly string[],
  rows: readonly (readonly (string | null)[])[],
): string {
  const records = rows.map((row) => {
    const obj: Record<string, string | null> = {};
    columns.forEach((col, idx) => {
      obj[col] = row[idx] ?? null;
    });
    return obj;
  });
  return JSON.stringify(records, null, 2);
}

export function validateRestoreFile(file: { name: string; size: number }): string | null {
  const lower = file.name.trim().toLowerCase();
  if (!lower.endsWith('.sql.gz') && !lower.endsWith('.gz')) {
    return 'Restore archive must have a .sql.gz or .gz extension.';
  }
  if (!Number.isFinite(file.size) || file.size <= 0) {
    return 'Restore archive is empty (0 bytes).';
  }
  if (file.size > MAX_DB_RESTORE_BYTES) {
    return 'Restore archive exceeds the 256 MiB maximum compressed size.';
  }
  return null;
}

export function bytesToBase64(bytes: Uint8Array): string {
  const BLOCK = 0x8000;
  let binary = '';
  for (let i = 0; i < bytes.length; i += BLOCK) {
    const slice = bytes.subarray(i, Math.min(bytes.length, i + BLOCK));
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

export async function readBlobAsUint8Array(blob: Blob): Promise<Uint8Array> {
  if (typeof blob.arrayBuffer === 'function') {
    return new Uint8Array(await blob.arrayBuffer());
  }
  return new Promise<Uint8Array>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const res = reader.result;
      resolve(res instanceof ArrayBuffer ? new Uint8Array(res) : new Uint8Array());
    };
    reader.onerror = () => reject(reader.error ?? new Error('Failed to read archive data.'));
    reader.readAsArrayBuffer(blob);
  });
}

export async function computeBlobSha256Hex(blob: Blob): Promise<string | null> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) return null;
  try {
    const bytes = await readBlobAsUint8Array(blob);
    const copy = new Uint8Array(bytes.byteLength);
    copy.set(bytes);
    const digest = await subtle.digest('SHA-256', copy.buffer);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  } catch {
    return null;
  }
}

export async function computeUtf8Sha256Hex(raw: string): Promise<string | null> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) return null;
  try {
    const encoded = new TextEncoder().encode(raw);
    const copy = new Uint8Array(encoded.byteLength);
    copy.set(encoded);
    const digest = await subtle.digest('SHA-256', copy.buffer);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  } catch {
    return null;
  }
}

export function isDbMutationsDisabledError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err ?? '');
  const lower = msg.toLowerCase();
  return (
    lower.includes('agent_allow_db_mutations') ||
    lower.includes('db_mutations_disabled') ||
    lower.includes('database mutations are disabled') ||
    lower.includes('db mutations are disabled')
  );
}

export function validateRedisKeyInput(raw: string): string | null {
  if (!raw || raw.length === 0) return 'Redis key is required.';
  if (new TextEncoder().encode(raw).length > MAX_REDIS_KEY_BYTES) {
    return `Redis key exceeds ${MAX_REDIS_KEY_BYTES} bytes.`;
  }
  if (/[\0\r\n]/.test(raw)) {
    return 'Redis key cannot contain NUL or newline characters.';
  }
  return null;
}

export function listHostDbTables(
  hostId: string,
  payload: { connection_id: string; schema?: string; search?: string },
  signal?: AbortSignal,
): Promise<ApiEnvelope<DbTablesListResult>> {
  return apiClient.request<DbTablesListResult>(`/api/v1/hosts/${enc(hostId.trim())}/db/tables`, {
    method: 'POST',
    body: JSON.stringify(payload),
    signal,
  });
}

export function inspectHostDbTable(
  hostId: string,
  payload: {
    connection_id: string;
    schema: string;
    table: string;
    preview_limit?: number;
    preview_offset?: number;
  },
  signal?: AbortSignal,
): Promise<ApiEnvelope<DbTableDetailResult>> {
  return apiClient.request<DbTableDetailResult>(
    `/api/v1/hosts/${enc(hostId.trim())}/db/tables/inspect`,
    {
      method: 'POST',
      body: JSON.stringify(payload),
      signal,
    },
  );
}

export function listHostDbActivity(
  hostId: string,
  payload: { connection_id: string; include_idle?: boolean },
  signal?: AbortSignal,
): Promise<ApiEnvelope<DbActivityListResult>> {
  return apiClient.request<DbActivityListResult>(
    `/api/v1/hosts/${enc(hostId.trim())}/db/activity`,
    {
      method: 'POST',
      body: JSON.stringify(payload),
      signal,
    },
  );
}

export function signalHostDbSession(
  hostId: string,
  payload: { connection_id: string; pid: number; signal: PgSessionSignalKind },
  stepUpToken?: string,
  opts: DbOpsCallOptions = {},
): Promise<ApiEnvelope<DbSignalSessionResult>> {
  const cleanHost = hostId.trim();
  return apiClient.request<DbSignalSessionResult>(
    `/api/v1/hosts/${enc(cleanHost)}/db/activity/signal`,
    govOpts('POST', {
      body: payload,
      stepUpToken,
      callOpts: opts,
      stepUpMeta: {
        action: ACTION_DB_SESSION_SIGNAL,
        targetId: `${cleanHost}:${payload.pid}`,
        summary: `${payload.signal === PG_SESSION_SIGNAL.TERMINATE ? 'Terminate' : 'Cancel'} PG Session PID ${payload.pid}`,
      },
    }),
  );
}

export async function streamHostDbDump(
  hostId: string,
  payload: { connection_id: string; timeout_secs?: number },
  stepUpToken?: string,
  opts: DbOpsCallOptions = {},
  retriedRefresh = false,
  retriedStepUp = false,
): Promise<Extract<DbDumpResult, { kind: 'download' }>> {
  const cleanHost = hostId.trim();
  const path = `/api/v1/hosts/${enc(cleanHost)}/db/dump/stream`;
  const auth = useAuthStore();
  const headers = new Headers({
    'Content-Type': 'application/json',
    'X-Workspace-Id': requireWorkspaceId(),
  });
  if (auth.accessToken) headers.set('Authorization', `Bearer ${auth.accessToken}`);
  const cleanStepUp = sanitizeStepUpToken(stepUpToken);
  if (cleanStepUp) headers.set('X-Step-Up-Token', cleanStepUp);
  if (opts.approvalRequestId?.trim()) {
    headers.set('X-Approval-Request-Id', opts.approvalRequestId.trim());
  }

  const response = await fetch(path, {
    method: 'POST',
    credentials: 'same-origin',
    headers,
    body: JSON.stringify(payload),
    signal: opts.signal,
  });

  if (response.ok) {
    const blob = await response.blob();
    return {
      kind: 'download',
      blob,
      filename: parseDumpFilename(response.headers.get('Content-Disposition')),
      sha256: response.headers.get('X-Content-Sha256'),
      compressedBytes: blob.size,
    };
  }

  const text = await response.text();
  let errBody: ApiErrorEnvelope['error'] | null = null;
  try {
    const parsed = JSON.parse(text) as ApiErrorEnvelope;
    if (parsed && typeof parsed === 'object' && 'error' in parsed) errBody = parsed.error;
  } catch { /* non-JSON error */ }
  const apiErr = new ApiError({
    status: response.status,
    code: errBody?.code || 'INTERNAL_ERROR',
    message: errBody?.message || `Streaming DB dump failed with status ${response.status}`,
    requestId: errBody?.request_id,
    details: errBody?.details,
  });
  if (
    response.status === 401 &&
    !retriedRefresh &&
    (apiErr.code === 'TOKEN_EXPIRED' || apiErr.code === 'UNAUTHORIZED')
  ) {
    const refreshed = await apiClient.refreshAccessToken();
    if (refreshed) {
      return streamHostDbDump(hostId, payload, stepUpToken, opts, true, retriedStepUp);
    }
    auth.clearSession();
    throw apiErr;
  }
  if (response.status === 403 && apiErr.code === 'STEP_UP_REQUIRED' && !retriedStepUp) {
    const stepUpTarget = payload.connection_id?.trim() || cleanHost;
    const nextToken = await useAppStore().requestStepUp({
      actionSummary: `Stream PG Dump (${stepUpTarget.slice(0, 8)})`,
      resourceId: stepUpTarget,
      action: ACTION_DB_CONN_DUMP,
      targetId: stepUpTarget,
      forceTotp: true,
    });
    if (!nextToken) throw apiErr;
    return streamHostDbDump(hostId, payload, nextToken, opts, retriedRefresh, true);
  }
  throw apiErr;
}

export function beginHostDbRestore(
  hostId: string,
  payload: {
    connection_id: string;
    total_compressed_bytes: number;
    expected_sha256: string;
  },
  stepUpToken?: string,
  opts: DbOpsCallOptions = {},
): Promise<ApiEnvelope<DbRestoreStagedResult>> {
  const cleanHost = hostId.trim();
  return apiClient.request<DbRestoreStagedResult>(
    `/api/v1/hosts/${enc(cleanHost)}/db/restore/begin`,
    govOpts('POST', {
      body: payload,
      stepUpToken,
      callOpts: opts,
      stepUpMeta: {
        action: ACTION_DB_RESTORE_COMMIT,
        targetId: cleanHost,
        summary: `Stage PG Restore (${cleanHost.slice(0, 8)})`,
      },
    }),
  );
}

export function uploadHostDbRestoreChunk(
  hostId: string,
  payload: { restore_id: string; offset: number; data_b64: string },
  opts: DbOpsCallOptions = {},
): Promise<ApiEnvelope<DbRestoreStagedResult>> {
  return apiClient.request<DbRestoreStagedResult>(
    `/api/v1/hosts/${enc(hostId.trim())}/db/restore/chunk`,
    {
      method: 'POST',
      body: JSON.stringify(payload),
      signal: opts.signal,
    },
  );
}

export function commitHostDbRestore(
  hostId: string,
  payload: {
    restore_id: string;
    expected_sha256: string;
    timeout_secs?: number;
  },
  stepUpToken?: string,
  opts: DbOpsCallOptions = {},
): Promise<ApiEnvelope<DbRestoreCommittedResult>> {
  const cleanHost = hostId.trim();
  const body = {
    restore_id: payload.restore_id,
    expected_sha256: payload.expected_sha256,
    ...(payload.timeout_secs !== undefined ? { timeout_secs: payload.timeout_secs } : {}),
  };
  return apiClient.request<DbRestoreCommittedResult>(
    `/api/v1/hosts/${enc(cleanHost)}/db/restore/commit`,
    govOpts('POST', {
      body,
      stepUpToken,
      callOpts: opts,
      stepUpMeta: {
        action: ACTION_DB_RESTORE_COMMIT,
        targetId: `${cleanHost}:${payload.restore_id}`,
        summary: `Commit PG Restore (${payload.restore_id.slice(0, 8)})`,
      },
    }),
  );
}

export function abortHostDbRestore(
  hostId: string,
  payload: { restore_id: string },
  opts: DbOpsCallOptions = {},
): Promise<ApiEnvelope<{ aborted: boolean; restore_id: string }>> {
  return apiClient.request<{ aborted: boolean; restore_id: string }>(
    `/api/v1/hosts/${enc(hostId.trim())}/db/restore/abort`,
    {
      method: 'POST',
      body: JSON.stringify(payload),
      signal: opts.signal,
    },
  );
}

export function browseHostRedisKeys(
  hostId: string,
  payload: { connection_id: string; cursor?: number; pattern?: string; count?: number },
  signal?: AbortSignal,
): Promise<ApiEnvelope<RedisBrowseKeysResult>> {
  return apiClient.request<RedisBrowseKeysResult>(
    `/api/v1/hosts/${enc(hostId.trim())}/db/redis/keys`,
    {
      method: 'POST',
      body: JSON.stringify(payload),
      signal,
    },
  );
}

export function getHostRedisKey(
  hostId: string,
  payload: {
    connection_id: string;
    key: string;
    max_items?: number;
    cursor?: number;
    list_offset?: number;
    field_pattern?: string | null;
    stream_start?: string | null;
    stream_end?: string | null;
    stream_reverse?: boolean;
    zset_use_scan?: boolean;
  },
  signal?: AbortSignal,
): Promise<ApiEnvelope<RedisGetKeyResult>> {
  return apiClient.request<RedisGetKeyResult>(
    `/api/v1/hosts/${enc(hostId.trim())}/db/redis/key`,
    {
      method: 'POST',
      body: JSON.stringify(payload),
      signal,
    },
  );
}

export function mutateHostRedisKey(
  hostId: string,
  payload: {
    connection_id: string;
    key: string;
    action: RedisMutateAction;
    value?: string;
    ttl_secs?: number;
    field?: string | null;
    index?: number | null;
    count?: number | null;
    score?: string | null;
    stream_id?: string | null;
    stream_fields?: RedisStreamFieldDto[] | null;
  },
  stepUpToken?: string,
  opts: DbOpsCallOptions = {},
): Promise<ApiEnvelope<RedisMutateKeyResult>> {
  const cleanHost = hostId.trim();
  return apiClient.request<RedisMutateKeyResult>(
    `/api/v1/hosts/${enc(cleanHost)}/db/redis/mutate`,
    govOpts('POST', {
      body: payload,
      stepUpToken,
      callOpts: opts,
      stepUpMeta: {
        action: ACTION_DB_REDIS_MUTATE,
        targetId: `${cleanHost}:${payload.key}`,
        summary: `Redis ${payload.action.toUpperCase()} ${payload.key}`,
      },
    }),
  );
}
