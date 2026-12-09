import { ApiError, apiClient, type ApiEnvelope } from '@/api/client';
import {
  APPROVAL_UUID_REGEX,
  buildApprovalHelper,
  type ApprovalHelperBundle,
} from '@/api/approvals';

export const MAX_PG_REPLICAS = 32;
export const MAX_PG_DATA_DIR_LEN = 512;
export const DEFAULT_MAX_LAG_BYTES = 16_777_216;
export const MIN_PG_PROMOTE_WAIT_SECS = 5;
export const MAX_PG_PROMOTE_WAIT_SECS = 120;
export const DEFAULT_PROMOTE_WAIT_SECS = 30;
export const PG_DSN_SECRET_REF_REGEX = /^env:[A-Z0-9_]+$/;
export const ACTION_PG_PROMOTE = 'pg.promote';

export const PG_HA_STATUS = {
  UNKNOWN: 'unknown',
  HEALTHY: 'healthy',
  DEGRADED: 'degraded',
  UNREACHABLE: 'unreachable',
  FAILOVER_IN_PROGRESS: 'failover_in_progress',
} as const;

export type PgHaClusterStatus = (typeof PG_HA_STATUS)[keyof typeof PG_HA_STATUS];

export interface PgReplicaPeerStat {
  application_name: string;
  client_addr: string | null;
  state: string;
  sync_state: string;
  replay_lag_bytes: number;
}

export interface PgReplicationSnapshot {
  is_in_recovery: boolean;
  pg_version: string | null;
  current_or_receive_lsn: string;
  replay_lsn: string | null;
  replay_lag_bytes: number;
  wal_receiver_status: string | null;
  replicas: PgReplicaPeerStat[];
  captured_at: string;
}

export interface PromotePgStandbyResult {
  promoted: boolean;
  post_promote_in_recovery: boolean;
  timeline_or_lsn: string | null;
  message: string;
}

export type PgHaTelemetry =
  | PgReplicationSnapshot
  | PromotePgStandbyResult
  | Record<string, unknown>;

export interface PgHaClusterDto {
  id: string;
  workspace_id: string;
  name: string;
  primary_node_id: string;
  primary_hostname: string;
  standby_node_ids: string[];
  dsn_secret_ref: string;
  pg_data_dir: string | null;
  max_lag_bytes: number;
  status: PgHaClusterStatus | string;
  last_telemetry: PgHaTelemetry | null;
  last_error: string | null;
  locked_until: string | null;
  checked_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface CreatePgHaClusterRequest {
  name: string;
  primary_node_id: string;
  standby_node_ids?: string[];
  dsn_secret_ref: string;
  pg_data_dir?: string | null;
  max_lag_bytes?: number;
}

export interface UpdatePgHaClusterRequest {
  name?: string;
  primary_node_id?: string;
  standby_node_ids?: string[];
  dsn_secret_ref?: string;
  pg_data_dir?: string | null;
  max_lag_bytes?: number;
}

export interface PromotePgHaClusterRequest {
  standby_node_id: string;
  wait_secs?: number;
}

export interface DeletePgHaClusterResponse {
  deleted: boolean;
  id: string;
}

function hasControlChar(raw: string): boolean {
  for (let i = 0; i < raw.length; i += 1) {
    const code = raw.charCodeAt(i);
    if (code <= 0x1f || (code >= 0x7f && code <= 0x9f)) {
      return true;
    }
  }
  return false;
}

export function isPgReplicationSnapshot(
  telemetry: PgHaTelemetry | null | undefined,
): telemetry is PgReplicationSnapshot {
  return (
    telemetry !== null &&
    telemetry !== undefined &&
    typeof telemetry === 'object' &&
    'current_or_receive_lsn' in telemetry &&
    typeof telemetry.current_or_receive_lsn === 'string'
  );
}

export function isPromotePgStandbyResult(
  telemetry: PgHaTelemetry | null | undefined,
): telemetry is PromotePgStandbyResult {
  return (
    telemetry !== null &&
    telemetry !== undefined &&
    typeof telemetry === 'object' &&
    'promoted' in telemetry &&
    typeof telemetry.promoted === 'boolean'
  );
}

export function isPgClusterLocked(
  cluster: Pick<PgHaClusterDto, 'locked_until' | 'status'>,
  nowMs = Date.now(),
): boolean {
  if (cluster.status === PG_HA_STATUS.FAILOVER_IN_PROGRESS) return true;
  if (!cluster.locked_until) return false;
  const parsed = Date.parse(cluster.locked_until);
  return Number.isFinite(parsed) && parsed > nowMs;
}

export function validatePgClusterName(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 128 || hasControlChar(trimmed)) {
    return 'Cluster name must be 1..=128 printable characters.';
  }
  return null;
}

export function validatePgDsnSecretRef(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) {
    return 'DSN secret reference is required (must match env:KEY).';
  }
  if (trimmed.length > 128 || !PG_DSN_SECRET_REF_REGEX.test(trimmed)) {
    return 'DSN secret reference must use env:<UPPER_SNAKE_CASE> (max 128 chars; raw DSNs forbidden).';
  }
  return null;
}

export function validatePgDataDir(raw: string | null | undefined): string | null {
  const trimmed = (raw ?? '').trim();
  if (!trimmed) return null;
  if (trimmed.length > MAX_PG_DATA_DIR_LEN) {
    return `PGDATA path exceeds ${MAX_PG_DATA_DIR_LEN} characters.`;
  }
  if (hasControlChar(trimmed) || trimmed.includes('\\')) {
    return 'PGDATA path contains forbidden characters.';
  }
  if (!trimmed.startsWith('/')) {
    return 'PGDATA path must be an absolute POSIX path starting with "/".';
  }
  if (trimmed.split('/').some((seg) => seg === '..')) {
    return 'PGDATA path must not contain ".." traversal segments.';
  }
  return null;
}

export function validatePgStandbyNodeIds(
  primaryNodeId: string,
  standbyNodeIds: string[],
): string | null {
  if (standbyNodeIds.length > MAX_PG_REPLICAS) {
    return `Standby nodes exceed limit of ${MAX_PG_REPLICAS}.`;
  }
  const seen = new Set<string>();
  for (const id of standbyNodeIds) {
    if (id === primaryNodeId) {
      return 'Primary node cannot also be listed as a standby node.';
    }
    if (seen.has(id)) {
      return 'Standby node list contains duplicate hosts.';
    }
    seen.add(id);
  }
  return null;
}

export function validateMaxLagBytes(raw: number | string): string | null {
  const num = typeof raw === 'number' ? raw : Number(raw);
  if (!Number.isFinite(num) || !Number.isInteger(num) || num < 0) {
    return 'Max lag threshold must be a non-negative integer in bytes.';
  }
  return null;
}

export function validatePromoteWaitSecs(raw: number | string): string | null {
  const num = typeof raw === 'number' ? raw : Number(raw);
  if (
    !Number.isFinite(num) ||
    !Number.isInteger(num) ||
    num < MIN_PG_PROMOTE_WAIT_SECS ||
    num > MAX_PG_PROMOTE_WAIT_SECS
  ) {
    return `Promotion wait timeout must be between ${MIN_PG_PROMOTE_WAIT_SECS} and ${MAX_PG_PROMOTE_WAIT_SECS} seconds.`;
  }
  return null;
}

export function buildPgPromoteApprovalPayload(
  cluster: Pick<PgHaClusterDto, 'id' | 'dsn_secret_ref' | 'pg_data_dir'>,
  standbyNodeId: string,
): Record<string, unknown> {
  return {
    cluster_id: cluster.id,
    standby_node_id: standbyNodeId,
    dsn_secret_ref: cluster.dsn_secret_ref,
    pg_data_dir: cluster.pg_data_dir ?? null,
  };
}

export function buildPgPromoteApprovalHelper(
  cluster: Pick<PgHaClusterDto, 'id' | 'dsn_secret_ref' | 'pg_data_dir'>,
  standbyNodeId: string,
): ApprovalHelperBundle {
  return buildApprovalHelper(
    ACTION_PG_PROMOTE,
    cluster.id,
    buildPgPromoteApprovalPayload(cluster, standbyNodeId),
  );
}

export async function listPgHaClusters(
  signal?: AbortSignal,
): Promise<ApiEnvelope<PgHaClusterDto[]>> {
  return apiClient.request<PgHaClusterDto[]>('/api/v1/hosts/pg-ha', {
    method: 'GET',
    signal,
  });
}

export async function getPgHaCluster(
  id: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<PgHaClusterDto>> {
  return apiClient.request<PgHaClusterDto>(
    `/api/v1/hosts/pg-ha/${encodeURIComponent(id)}`,
    { method: 'GET', signal },
  );
}

export async function createPgHaCluster(
  req: CreatePgHaClusterRequest,
  stepUpToken?: string,
): Promise<ApiEnvelope<PgHaClusterDto>> {
  const cleanName = req.name.trim();
  return apiClient.request<PgHaClusterDto>('/api/v1/hosts/pg-ha', {
    method: 'POST',
    body: JSON.stringify({
      ...req,
      name: cleanName,
      dsn_secret_ref: req.dsn_secret_ref.trim(),
      pg_data_dir: req.pg_data_dir?.trim() ? req.pg_data_dir.trim() : null,
    }),
    stepUpToken,
    stepUpAction: 'pg.create_cluster',
    stepUpTargetId: cleanName,
    stepUpSummary: `Register PostgreSQL HA cluster ${cleanName}`,
  });
}

export async function updatePgHaCluster(
  id: string,
  req: UpdatePgHaClusterRequest,
  stepUpToken?: string,
): Promise<ApiEnvelope<PgHaClusterDto>> {
  return apiClient.request<PgHaClusterDto>(
    `/api/v1/hosts/pg-ha/${encodeURIComponent(id)}`,
    {
      method: 'PUT',
      body: JSON.stringify({
        ...req,
        name: req.name !== undefined ? req.name.trim() : undefined,
        dsn_secret_ref:
          req.dsn_secret_ref !== undefined ? req.dsn_secret_ref.trim() : undefined,
        pg_data_dir:
          req.pg_data_dir !== undefined
            ? req.pg_data_dir?.trim()
              ? req.pg_data_dir.trim()
              : null
            : undefined,
      }),
      stepUpToken,
      stepUpAction: 'pg.update_cluster',
      stepUpTargetId: id,
      stepUpSummary: `Update PostgreSQL HA cluster ${req.name?.trim() || id}`,
    },
  );
}

export async function deletePgHaCluster(
  id: string,
  clusterName?: string,
  stepUpToken?: string,
): Promise<ApiEnvelope<DeletePgHaClusterResponse>> {
  return apiClient.request<DeletePgHaClusterResponse>(
    `/api/v1/hosts/pg-ha/${encodeURIComponent(id)}`,
    {
      method: 'DELETE',
      stepUpToken,
      stepUpAction: 'pg.delete_cluster',
      stepUpTargetId: id,
      stepUpSummary: `Delete PostgreSQL HA cluster ${clusterName || id}`,
    },
  );
}

export async function inspectPgHaCluster(
  id: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<PgHaClusterDto>> {
  return apiClient.request<PgHaClusterDto>(
    `/api/v1/hosts/pg-ha/${encodeURIComponent(id)}/inspect`,
    {
      method: 'POST',
      signal,
    },
  );
}

export async function promotePgHaCluster(
  id: string,
  req: PromotePgHaClusterRequest,
  approvalRequestId?: string,
  stepUpToken?: string,
): Promise<ApiEnvelope<PgHaClusterDto>> {
  const cleanApprovalId = approvalRequestId?.trim() ?? '';
  if (cleanApprovalId && !APPROVAL_UUID_REGEX.test(cleanApprovalId)) {
    throw new ApiError({
      status: 400,
      code: 'INVALID_INPUT',
      message: 'Mandatory 4-Eyes X-Approval-Request-Id must be a valid UUID.',
      requestId: 'client-validation',
    });
  }
  return apiClient.request<PgHaClusterDto>(
    `/api/v1/hosts/pg-ha/${encodeURIComponent(id)}/promote`,
    {
      method: 'POST',
      body: JSON.stringify(req),
      ...(cleanApprovalId ? { approvalRequestId: cleanApprovalId } : {}),
      stepUpToken,
      stepUpAction: ACTION_PG_PROMOTE,
      stepUpTargetId: id,
      stepUpSummary: `Promote standby ${req.standby_node_id} on PG HA cluster ${id}`,
    },
  );
}
