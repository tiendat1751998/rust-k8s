import { apiClient, ApiError, type ApiEnvelope } from '@/api/client';

export type LogLevel = 'ERROR' | 'WARN' | 'INFO' | 'DEBUG';

export interface LogEntry {
  ts: string;
  node: string;
  source: string;
  level: LogLevel | string;
  line: string;
}

export interface LogBatchFrame {
  type: 'log_batch';
  seq: number;
  dropped: number;
  items: LogEntry[];
}

export interface LogHistogramBucket {
  bucket_at: string;
  error_count: number;
  warn_count: number;
  info_count: number;
}

export interface LogSourceInfoDto {
  path: string;
  active_bytes: number;
  rotated_segments: number;
  rotated_bytes: number;
}

export type LogArchiveCodec = 'gzip' | 'zstd';

export interface LogArchiveDto {
  id: string;
  workspace_id: string;
  node_id: string;
  source: string;
  bucket: string;
  object_key: string;
  codec: LogArchiveCodec;
  min_ts: string;
  max_ts: string;
  line_count: number;
  raw_bytes: number;
  compressed_bytes: number;
  sha256_hex: string;
  created_at: string;
}

export interface ArchiveLogLineDto {
  line_number: number;
  line: string;
}

export interface ArchiveQueryResponse {
  archive_id: string;
  node_id: string;
  source: string;
  bucket: string;
  object_key: string;
  codec: LogArchiveCodec;
  total_matched: number;
  truncated: boolean;
  items: ArchiveLogLineDto[];
}

export interface QueryLogsParams {
  node_id: string;
  source?: string;
  q?: string;
  limit?: number;
  since?: string;
  until?: string;
  include_rotated?: boolean;
}

export interface HistogramParams {
  node_id: string;
  source?: string;
  q?: string;
  window_secs?: number;
  bucket_secs?: number;
  since?: string;
  until?: string;
  include_rotated?: boolean;
}

export interface ListLogArchivesParams {
  node_id?: string;
  source?: string;
  since?: string;
  until?: string;
  limit?: number;
  cursor?: string;
}

export interface QueryLogArchiveParams {
  q?: string;
  level?: string;
  limit?: number;
}

const HAS_TZ_RE = /(Z|[+-]\d{2}:?\d{2})$/i;

function normalizeIsoBound(raw: string | null | undefined, label: 'since' | 'until'): string | undefined {
  const trimmed = raw?.trim();
  if (!trimmed) return undefined;
  const ms = Date.parse(trimmed);
  if (Number.isNaN(ms)) {
    throw new ApiError({
      status: 400,
      code: 'INVALID_INPUT',
      message: `Invalid "${label}" timestamp — expected ISO-8601 UTC format (e.g. 2026-12-01T10:00:00Z).`,
    });
  }
  return HAS_TZ_RE.test(trimmed) ? trimmed : new Date(ms).toISOString();
}

export function validateTimeWindow(
  since?: string | null,
  until?: string | null,
): { sinceIso?: string; untilIso?: string } {
  const sinceIso = normalizeIsoBound(since, 'since');
  const untilIso = normalizeIsoBound(until, 'until');
  if (sinceIso && untilIso && Date.parse(untilIso) < Date.parse(sinceIso)) {
    throw new ApiError({
      status: 400,
      code: 'INVALID_INPUT',
      message: 'End time (until) must be greater than or equal to start time (since).',
    });
  }
  return { sinceIso, untilIso };
}

export async function queryLogs(
  params: QueryLogsParams,
  signal?: AbortSignal,
): Promise<ApiEnvelope<LogEntry[]>> {
  const { sinceIso, untilIso } = validateTimeWindow(params.since, params.until);
  const clamped = Math.min(100, Math.max(1, Math.trunc(params.limit ?? 100)));
  const qs = new URLSearchParams({
    node_id: params.node_id,
    limit: String(clamped),
  });
  if (params.source && params.source !== 'all') qs.set('source', params.source);
  if (params.q?.trim()) qs.set('q', params.q.trim());
  if (sinceIso) qs.set('since', sinceIso);
  if (untilIso) qs.set('until', untilIso);
  if (params.include_rotated !== undefined) {
    qs.set('include_rotated', String(params.include_rotated));
  }
  return apiClient.request<LogEntry[]>(`/api/v1/logs/query?${qs.toString()}`, {
    method: 'GET',
    signal,
  });
}

export async function queryLogHistogram(
  params: HistogramParams,
  signal?: AbortSignal,
): Promise<ApiEnvelope<LogHistogramBucket[]>> {
  const { sinceIso, untilIso } = validateTimeWindow(params.since, params.until);
  const qs = new URLSearchParams({ node_id: params.node_id });
  if (params.source && params.source !== 'all') qs.set('source', params.source);
  if (params.q?.trim()) qs.set('q', params.q.trim());
  if (params.window_secs !== undefined) qs.set('window_secs', String(params.window_secs));
  if (params.bucket_secs !== undefined) qs.set('bucket_secs', String(params.bucket_secs));
  if (sinceIso) qs.set('since', sinceIso);
  if (untilIso) qs.set('until', untilIso);
  if (params.include_rotated !== undefined) {
    qs.set('include_rotated', String(params.include_rotated));
  }
  return apiClient.request<LogHistogramBucket[]>(`/api/v1/logs/histogram?${qs.toString()}`, {
    method: 'GET',
    signal,
  });
}

export const fetchLogHistogram = queryLogHistogram;

export async function listLogSources(
  nodeId: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<LogSourceInfoDto[]>> {
  const cleanNode = nodeId.trim();
  if (!cleanNode) {
    throw new ApiError({
      status: 400,
      code: 'INVALID_INPUT',
      message: 'node_id is required to list log sources.',
    });
  }
  const qs = new URLSearchParams({ node_id: cleanNode });
  return apiClient.request<LogSourceInfoDto[]>(`/api/v1/logs/sources?${qs.toString()}`, {
    method: 'GET',
    signal,
  });
}

export async function listLogArchives(
  params: ListLogArchivesParams = {},
  signal?: AbortSignal,
): Promise<ApiEnvelope<LogArchiveDto[]>> {
  const { sinceIso, untilIso } = validateTimeWindow(params.since, params.until);
  const qs = new URLSearchParams();
  if (params.node_id && params.node_id !== 'all') qs.set('node_id', params.node_id.trim());
  if (params.source && params.source !== 'all' && params.source.trim()) {
    qs.set('source', params.source.trim());
  }
  if (sinceIso) qs.set('since', sinceIso);
  if (untilIso) qs.set('until', untilIso);
  if (params.limit !== undefined) {
    qs.set('limit', String(Math.min(100, Math.max(1, Math.trunc(params.limit)))));
  }
  if (params.cursor?.trim()) qs.set('cursor', params.cursor.trim());
  const suffix = qs.toString();
  return apiClient.request<LogArchiveDto[]>(
    `/api/v1/logs/archives${suffix ? `?${suffix}` : ''}`,
    { method: 'GET', signal },
  );
}

export async function shipLogArchives(
  nodeId: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<LogArchiveDto[]>> {
  const cleanNode = nodeId.trim();
  if (!cleanNode) {
    throw new ApiError({
      status: 400,
      code: 'INVALID_INPUT',
      message: 'Select a target node before shipping rotated log archives.',
    });
  }
  return apiClient.request<LogArchiveDto[]>('/api/v1/logs/archives/ship', {
    method: 'POST',
    body: JSON.stringify({ node_id: cleanNode }),
    signal,
  });
}

export async function queryLogArchive(
  archiveId: string,
  params: QueryLogArchiveParams = {},
  signal?: AbortSignal,
): Promise<ApiEnvelope<ArchiveQueryResponse>> {
  const cleanId = archiveId.trim();
  if (!cleanId) {
    throw new ApiError({
      status: 400,
      code: 'INVALID_INPUT',
      message: 'archive_id is required.',
    });
  }
  const qs = new URLSearchParams();
  if (params.q?.trim()) qs.set('q', params.q.trim());
  const normalizedLevel = params.level?.trim().toLowerCase();
  if (normalizedLevel && normalizedLevel !== 'all') {
    qs.set('level', normalizedLevel);
  }
  if (params.limit !== undefined) {
    qs.set('limit', String(Math.min(200, Math.max(1, Math.trunc(params.limit)))));
  }
  const suffix = qs.toString();
  return apiClient.request<ArchiveQueryResponse>(
    `/api/v1/logs/archives/${encodeURIComponent(cleanId)}/query${suffix ? `?${suffix}` : ''}`,
    { method: 'GET', signal },
  );
}
