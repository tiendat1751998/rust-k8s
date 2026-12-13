import { apiClient, type ApiEnvelope } from '@/api/client';
import type { NginxCertStatusDto, NginxVhostLayout } from '@/api/sysopsNginx';

export type { NginxCertStatusDto } from '@/api/sysopsNginx';

export const NGINX_LOG_KIND = {
  ACCESS: 'access',
  ERROR: 'error',
} as const;
export type NginxLogKind = (typeof NGINX_LOG_KIND)[keyof typeof NGINX_LOG_KIND];

export const NGINX_STATUS_CLASS = {
  ALL: 'all',
  S2XX: '2xx',
  S3XX: '3xx',
  S4XX: '4xx',
  S5XX: '5xx',
} as const;
export type NginxStatusClass = (typeof NGINX_STATUS_CLASS)[keyof typeof NGINX_STATUS_CLASS];

export const SCHEDULE_SOURCE_KIND = {
  BACKUP_POLICY: 'backup_policy',
  CRON_PLAYBOOK: 'cron_playbook',
  UPTIME_PROBE: 'uptime_probe',
  HOST_CRON: 'host_cron',
  SCHEDULED_SCRIPT: 'scheduled_script',
} as const;
export type ScheduleSourceKind = (typeof SCHEDULE_SOURCE_KIND)[keyof typeof SCHEDULE_SOURCE_KIND];

export const SCHEDULE_MATRIX_ACTION = {
  PAUSE: 'pause',
  RESUME: 'resume',
  TRIGGER: 'trigger',
} as const;
export type ScheduleMatrixAction =
  (typeof SCHEDULE_MATRIX_ACTION)[keyof typeof SCHEDULE_MATRIX_ACTION];

export const DASHBOARD_TIME_RANGES = ['15m', '1h', '6h', '24h', '7d', '30d'] as const;
export type DashboardTimeRange = (typeof DASHBOARD_TIME_RANGES)[number];

export const NGINX_TRAFFIC_WINDOWS = [
  { secs: 60, label: '1m' },
  { secs: 300, label: '5m' },
  { secs: 900, label: '15m' },
  { secs: 3600, label: '1h' },
] as const;

export const MAX_NGINX_LOG_LIMIT = 200;
export const DEFAULT_NGINX_LOG_LIMIT = 100;
export const MIN_NGINX_TRAFFIC_WINDOW_SECS = 60;
export const MAX_NGINX_TRAFFIC_WINDOW_SECS = 86_400;

const DASHBOARD_TIME_RANGE_SET = new Set<string>(DASHBOARD_TIME_RANGES);

export function isDashboardTimeRange(raw: unknown): raw is DashboardTimeRange {
  return typeof raw === 'string' && DASHBOARD_TIME_RANGE_SET.has(raw);
}

export interface NginxTopPathDto {
  path: string;
  requests: number;
  error_count: number;
}

export interface NginxUpstreamProbeDto {
  target: string;
  reachable: boolean;
  latency_ms: number | null;
  error: string | null;
}

export interface NginxVhostTrafficDto {
  vhost_name: string;
  layout: NginxVhostLayout | string;
  enabled: boolean;
  server_names: string[];
  access_log_path: string | null;
  error_log_path: string | null;
  requests_total: number;
  rps: number;
  count_2xx: number;
  count_3xx: number;
  count_4xx: number;
  count_5xx: number;
  error_rate_pct: number;
  server_error_rate_pct: number;
  bytes_sent_total: number;
  bandwidth_bytes_sec: number;
  latency_p50_ms: number | null;
  latency_p95_ms: number | null;
  latency_p99_ms: number | null;
  top_paths: NginxTopPathDto[];
  ssl_certs: NginxCertStatusDto[];
  min_cert_days_remaining: number | null;
  upstreams: NginxUpstreamProbeDto[];
}

export interface HostNginxTrafficSummaryDto {
  total_requests: number;
  total_rps: number;
  error_rate_pct: number;
  server_error_rate_pct: number;
  total_bandwidth_bytes_sec: number;
  upstreams_total: number;
  upstreams_healthy: number;
  vhosts_total: number;
}

export interface HostNginxTrafficSnapshot {
  checked_at: string;
  installed: boolean;
  active: boolean;
  window_secs: number;
  summary: HostNginxTrafficSummaryDto;
  vhosts: NginxVhostTrafficDto[];
  default_unmatched: NginxVhostTrafficDto | null;
  lines_parsed: number;
  bytes_scanned: number;
  truncated: boolean;
  upstreams_truncated: boolean;
}

export interface HostNginxTrafficQuery {
  window_secs?: number;
  probe_upstreams?: boolean;
}

export interface NginxLogEntryDto {
  ts: string | null;
  vhost_name: string | null;
  domain: string | null;
  log_kind: NginxLogKind;
  status: number | null;
  method: string | null;
  path: string | null;
  bytes_sent: number | null;
  latency_ms: number | null;
  remote_addr: string | null;
  raw_line: string;
}

export interface HostNginxLogsResult {
  checked_at: string;
  log_kind: NginxLogKind;
  entries: NginxLogEntryDto[];
  bytes_scanned: number;
  truncated: boolean;
}

export interface HostNginxLogsQuery {
  vhost?: string;
  domain?: string;
  log_kind?: NginxLogKind;
  status_class?: NginxStatusClass;
  search?: string;
  limit?: number;
}

export interface FleetScheduleItemDto {
  id: string;
  source_kind: ScheduleSourceKind;
  name: string;
  schedule_expr: string;
  enabled: boolean;
  node_id: string | null;
  hostname: string | null;
  next_run_at: string | null;
  last_run_at: string | null;
  last_status: string | null;
  detail: string | null;
}

export interface FleetScheduleCountsDto {
  total: number;
  backup_policy: number;
  cron_playbook: number;
  uptime_probe: number;
  host_cron: number;
  scheduled_script?: number;
}

export interface ScheduleMatrixActionResponse {
  source_kind: ScheduleSourceKind;
  id: string;
  action: ScheduleMatrixAction;
  enabled: boolean;
  next_run_at: string | null;
  detail?: Record<string, unknown> | string | null;
}

export interface ScheduleMatrixActionOptions {
  stepUpToken?: string;
  approvalRequestId?: string;
  stepUpAction?: string;
  stepUpTargetId?: string;
  stepUpSummary?: string;
  signal?: AbortSignal;
}

export interface FleetScheduleMatrixResponse {
  items: FleetScheduleItemDto[];
  counts: FleetScheduleCountsDto;
  visible_kinds: ScheduleSourceKind[];
  truncated: boolean;
}

export async function fetchHostNginxTraffic(
  nodeId: string,
  query: HostNginxTrafficQuery = {},
  signal?: AbortSignal,
): Promise<ApiEnvelope<HostNginxTrafficSnapshot>> {
  const params = new URLSearchParams();
  if (typeof query.window_secs === 'number' && Number.isFinite(query.window_secs)) {
    const clamped = Math.min(
      MAX_NGINX_TRAFFIC_WINDOW_SECS,
      Math.max(MIN_NGINX_TRAFFIC_WINDOW_SECS, Math.trunc(query.window_secs)),
    );
    params.set('window_secs', String(clamped));
  }
  if (typeof query.probe_upstreams === 'boolean') {
    params.set('probe_upstreams', String(query.probe_upstreams));
  }
  const qs = params.toString();
  return apiClient.request<HostNginxTrafficSnapshot>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/nginx/traffic${qs ? `?${qs}` : ''}`,
    { method: 'GET', signal },
  );
}

export async function queryHostNginxLogs(
  nodeId: string,
  query: HostNginxLogsQuery = {},
  signal?: AbortSignal,
): Promise<ApiEnvelope<HostNginxLogsResult>> {
  const params = new URLSearchParams();
  if (query.vhost?.trim()) params.set('vhost', query.vhost.trim());
  if (query.domain?.trim()) params.set('domain', query.domain.trim());
  if (query.log_kind) params.set('log_kind', query.log_kind);
  if (query.status_class) params.set('status_class', query.status_class);
  if (query.search?.trim()) params.set('search', query.search.trim());
  if (typeof query.limit === 'number' && Number.isFinite(query.limit)) {
    const clamped = Math.min(MAX_NGINX_LOG_LIMIT, Math.max(1, Math.trunc(query.limit)));
    params.set('limit', String(clamped));
  }
  const qs = params.toString();
  return apiClient.request<HostNginxLogsResult>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/nginx/traffic/logs${qs ? `?${qs}` : ''}`,
    { method: 'GET', signal },
  );
}

export async function fetchFleetScheduleMatrix(
  signal?: AbortSignal,
): Promise<ApiEnvelope<FleetScheduleMatrixResponse>> {
  return apiClient.request<FleetScheduleMatrixResponse>('/api/v1/automation/schedules/matrix', {
    method: 'GET',
    signal,
  });
}

export async function executeScheduleMatrixAction(
  sourceKind: ScheduleSourceKind,
  id: string,
  action: ScheduleMatrixAction,
  opts?: ScheduleMatrixActionOptions,
): Promise<ApiEnvelope<ScheduleMatrixActionResponse>> {
  return apiClient.request<ScheduleMatrixActionResponse>(
    `/api/v1/automation/schedules/${encodeURIComponent(sourceKind)}/${encodeURIComponent(id)}/${encodeURIComponent(action)}`,
    {
      method: 'POST',
      signal: opts?.signal,
      ...(opts?.stepUpToken ? { stepUpToken: opts.stepUpToken } : {}),
      ...(opts?.approvalRequestId?.trim() ? { approvalRequestId: opts.approvalRequestId.trim() } : {}),
      ...(opts?.stepUpAction ? { stepUpAction: opts.stepUpAction } : {}),
      ...(opts?.stepUpTargetId ? { stepUpTargetId: opts.stepUpTargetId } : {}),
      ...(opts?.stepUpSummary ? { stepUpSummary: opts.stepUpSummary } : {}),
    },
  );
}
