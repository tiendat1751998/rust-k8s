import { apiClient, type ApiEnvelope } from '@/api/client';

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

export interface QueryLogsParams {
  node_id: string;
  source?: string;
  q?: string;
  limit?: number;
}

export interface HistogramParams {
  node_id: string;
  source?: string;
  q?: string;
  window_secs?: number;
  bucket_secs?: number;
}

export async function queryLogs(
  params: QueryLogsParams,
  signal?: AbortSignal,
): Promise<ApiEnvelope<LogEntry[]>> {
  const clamped = Math.min(100, Math.max(1, Math.trunc(params.limit ?? 100)));
  const qs = new URLSearchParams({
    node_id: params.node_id,
    limit: String(clamped),
  });
  if (params.source && params.source !== 'all') qs.set('source', params.source);
  if (params.q?.trim()) qs.set('q', params.q.trim());
  return apiClient.request<LogEntry[]>(`/api/v1/logs/query?${qs.toString()}`, {
    method: 'GET',
    signal,
  });
}

export async function fetchLogHistogram(
  params: HistogramParams,
  signal?: AbortSignal,
): Promise<ApiEnvelope<LogHistogramBucket[]>> {
  const qs = new URLSearchParams({ node_id: params.node_id });
  if (params.source && params.source !== 'all') qs.set('source', params.source);
  if (params.q?.trim()) qs.set('q', params.q.trim());
  if (params.window_secs !== undefined) qs.set('window_secs', String(params.window_secs));
  if (params.bucket_secs !== undefined) qs.set('bucket_secs', String(params.bucket_secs));
  return apiClient.request<LogHistogramBucket[]>(`/api/v1/logs/histogram?${qs.toString()}`, {
    method: 'GET',
    signal,
  });
}
