import { apiClient, type ApiEnvelope } from '@/api/client';

export const MIN_WINDOW_SECS = 15;
export const MAX_WINDOW_SECS = 86_400;
export const MIN_ESCALATION_MINS = 1;
export const MAX_ESCALATION_MINS = 1_440;

export const METRIC_KIND = {
  CPU_PCT: 'cpu_pct',
  MEM_PCT: 'mem_pct',
  DISK_PCT: 'disk_pct',
  LOAD_1M: 'load_1m',
  NODE_OFFLINE: 'node_offline',
  CONTAINER_STOPPED: 'container_stopped',
  CONTAINER_OOM: 'container_oom',
  K8S_POD_CRASHLOOP: 'k8s_pod_crashloop',
  SYSTEMD_UNIT_FAILED: 'systemd_unit_failed',
  HTTP_ENDPOINT_DOWN: 'http_endpoint_down',
  BACKUP_FAILED: 'backup_failed',
} as const;
export type MetricKind = (typeof METRIC_KIND)[keyof typeof METRIC_KIND];

export type AlertOperator = 'gt' | 'gte' | 'lt' | 'lte' | 'eq';
export type AlertSeverity = 'info' | 'warning' | 'critical';
export type IncidentStatus = 'open' | 'acknowledged' | 'resolved';

export const ALERT_METRICS: readonly MetricKind[] = [
  METRIC_KIND.CPU_PCT,
  METRIC_KIND.MEM_PCT,
  METRIC_KIND.DISK_PCT,
  METRIC_KIND.LOAD_1M,
  METRIC_KIND.NODE_OFFLINE,
  METRIC_KIND.CONTAINER_STOPPED,
  METRIC_KIND.CONTAINER_OOM,
  METRIC_KIND.K8S_POD_CRASHLOOP,
  METRIC_KIND.SYSTEMD_UNIT_FAILED,
  METRIC_KIND.HTTP_ENDPOINT_DOWN,
  METRIC_KIND.BACKUP_FAILED,
];
export const ALERT_OPERATORS: readonly AlertOperator[] = ['gt', 'gte', 'lt', 'lte', 'eq'];
export const ALERT_SEVERITIES: readonly AlertSeverity[] = ['critical', 'warning', 'info'];

export const ALERT_METRIC_LABELS: Record<MetricKind, string> = {
  cpu_pct: 'CPU %',
  mem_pct: 'Memory %',
  disk_pct: 'Disk %',
  load_1m: 'Load 1m',
  node_offline: 'Node Offline',
  container_stopped: 'Container Stopped',
  container_oom: 'Container OOM',
  k8s_pod_crashloop: 'K8s Pod CrashLoop',
  systemd_unit_failed: 'Systemd Unit Failed',
  http_endpoint_down: 'HTTP Endpoint Down',
  backup_failed: 'Backup Failed',
};

export function alertMetricDisplayLabel(metric: string): string {
  const key = metric.trim().toLowerCase() as MetricKind;
  if (key in ALERT_METRIC_LABELS) return ALERT_METRIC_LABELS[key];
  return metric;
}

export const MUTE_DURATION = {
  M15: '15m',
  H1: '1h',
  H8: '8h',
  H24: '24h',
  UNMUTE: 'unmute',
} as const;
export type MuteDurationOption = (typeof MUTE_DURATION)[keyof typeof MUTE_DURATION];

export const MUTE_DURATION_MINUTES: Record<Exclude<MuteDurationOption, 'unmute'>, number> = {
  '15m': 15,
  '1h': 60,
  '8h': 480,
  '24h': 1_440,
};

export const PROBE_STATUS = {
  UP: 'up',
  DOWN: 'down',
  UNKNOWN: 'unknown',
} as const;
export type UptimeProbeStatus = (typeof PROBE_STATUS)[keyof typeof PROBE_STATUS];

export const HTTP_PROBE_METHOD = {
  GET: 'GET',
  HEAD: 'HEAD',
} as const;
export type HttpProbeMethod = (typeof HTTP_PROBE_METHOD)[keyof typeof HTTP_PROBE_METHOD];

export interface WebhookChannelConfig {
  kind: 'webhook';
  url: string;
  secret?: string | null;
}

export interface TelegramChannelConfig {
  kind: 'telegram';
  chat_id: string;
  bot_token?: string | null;
}

export interface SlackChannelConfig {
  kind: 'slack';
  webhook_url?: string;
}

export interface DiscordChannelConfig {
  kind: 'discord';
  webhook_url?: string;
}

export interface EmailChannelConfig {
  kind: 'email';
  to_emails?: string[];
}

export type NotifyChannelConfig =
  | 'webhook'
  | 'telegram'
  | 'slack'
  | 'discord'
  | 'email'
  | WebhookChannelConfig
  | TelegramChannelConfig
  | SlackChannelConfig
  | DiscordChannelConfig
  | EmailChannelConfig;

export interface AlertRuleTargetScope {
  node_id?: string | null;
  cluster_id?: string | null;
  node_ids?: string[] | null;
}

export interface AlertRuleDto {
  id: string;
  workspace_id: string;
  name: string;
  metric_name: MetricKind;
  operator: AlertOperator;
  threshold: number;
  window_secs: number;
  severity: AlertSeverity;
  target_scope: AlertRuleTargetScope;
  notify_channels: NotifyChannelConfig[];
  escalation_after_mins?: number | null;
  escalation_channels?: unknown[];
  silenced_until: string | null;
  enabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface CreateAlertRuleRequest {
  name: string;
  metric_name: MetricKind;
  operator: AlertOperator;
  threshold: number;
  window_secs: number;
  severity: AlertSeverity;
  target_scope?: AlertRuleTargetScope;
  notify_channels?: NotifyChannelConfig[];
  escalation_after_mins?: number | null;
  escalation_channels?: unknown[];
  silenced_until?: string | null;
  enabled?: boolean;
}

export interface UpdateAlertRuleRequest {
  name?: string;
  metric_name?: MetricKind;
  operator?: AlertOperator;
  threshold?: number;
  window_secs?: number;
  severity?: AlertSeverity;
  target_scope?: AlertRuleTargetScope;
  notify_channels?: NotifyChannelConfig[];
  escalation_after_mins?: number | null;
  escalation_channels?: unknown[];
  silenced_until?: string | null;
  enabled?: boolean;
}

export interface IncidentDto {
  id: string;
  workspace_id: string;
  rule_id: string | null;
  node_id: string | null;
  fingerprint: string;
  severity: AlertSeverity;
  status: IncidentStatus;
  title: string;
  summary: string;
  acknowledged_by: string | null;
  opened_at: string;
  resolved_at: string | null;
  escalated_at?: string | null;
}

export interface SloSummaryDto {
  target_id: string;
  target_pct: number;
  window_days?: number;
  actual_pct: number | null;
  error_budget_remaining_pct: number | null;
  measured_samples: number;
}

export interface ListIncidentsFilter {
  cursor?: string;
  limit?: number;
  status?: IncidentStatus;
  severity?: AlertSeverity;
  node_id?: string;
  q?: string;
}

export interface ListRulesFilter {
  cursor?: string;
  limit?: number;
  enabled?: boolean;
  severity?: AlertSeverity;
  q?: string;
}

export function isMaskedSecretPlaceholder(raw: string): boolean {
  const trimmed = raw.trim();
  return trimmed === '[REDACTED]' || trimmed.startsWith('****');
}

export async function listIncidents(
  filter: ListIncidentsFilter = {},
  signal?: AbortSignal,
): Promise<ApiEnvelope<IncidentDto[]>> {
  const params = new URLSearchParams();
  if (filter.cursor) params.set('cursor', filter.cursor);
  params.set('limit', String(Math.min(100, Math.max(1, filter.limit ?? 100))));
  if (filter.status) params.set('status', filter.status);
  if (filter.severity) params.set('severity', filter.severity);
  if (filter.node_id) params.set('node_id', filter.node_id);
  if (filter.q) params.set('q', filter.q);
  return apiClient.request<IncidentDto[]>(`/api/v1/incidents?${params.toString()}`, { method: 'GET', signal });
}

export async function ackIncident(id: string): Promise<ApiEnvelope<IncidentDto>> {
  return apiClient.request<IncidentDto>(`/api/v1/incidents/${encodeURIComponent(id)}/ack`, { method: 'POST' });
}

export async function resolveIncident(id: string): Promise<ApiEnvelope<IncidentDto>> {
  return apiClient.request<IncidentDto>(`/api/v1/incidents/${encodeURIComponent(id)}/resolve`, { method: 'POST' });
}

export async function listAlertRules(
  filter: ListRulesFilter = {},
  signal?: AbortSignal,
): Promise<ApiEnvelope<AlertRuleDto[]>> {
  const params = new URLSearchParams();
  if (filter.cursor) params.set('cursor', filter.cursor);
  params.set('limit', String(Math.min(100, Math.max(1, filter.limit ?? 100))));
  if (filter.enabled !== undefined) params.set('enabled', String(filter.enabled));
  if (filter.severity) params.set('severity', filter.severity);
  if (filter.q) params.set('q', filter.q);
  return apiClient.request<AlertRuleDto[]>(`/api/v1/alerts/rules?${params.toString()}`, { method: 'GET', signal });
}

export async function createAlertRule(payload: CreateAlertRuleRequest): Promise<ApiEnvelope<AlertRuleDto>> {
  return apiClient.request<AlertRuleDto>('/api/v1/alerts/rules', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function updateAlertRule(
  id: string,
  payload: UpdateAlertRuleRequest,
): Promise<ApiEnvelope<AlertRuleDto>> {
  return apiClient.request<AlertRuleDto>(`/api/v1/alerts/rules/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(payload),
  });
}

export async function deleteAlertRule(id: string): Promise<ApiEnvelope<{ id: string; deleted: boolean }>> {
  return apiClient.request<{ id: string; deleted: boolean }>(`/api/v1/alerts/rules/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}

export async function listSlos(signal?: AbortSignal): Promise<ApiEnvelope<SloSummaryDto[]>> {
  return apiClient.request<SloSummaryDto[]>('/api/v1/alerts/slos', { method: 'GET', signal });
}

export interface AlertRulePresetDto {
  id: string;
  name: string;
  description?: string | null;
  category?: string | null;
  metric_name: MetricKind;
  operator: AlertOperator;
  threshold: number;
  window_secs: number;
  severity: AlertSeverity;
  notify_channels?: NotifyChannelConfig[];
}

export interface AlertDryRunMatchDto {
  target: string;
  node_id?: string | null;
  value: number;
  title: string;
  summary: string;
}

export interface AlertRuleDryRunResultDto {
  would_fire: boolean;
  matched_count: number;
  matches: AlertDryRunMatchDto[];
  evaluated_at: string;
}

export interface HttpUptimeProbeDto {
  id: string;
  workspace_id: string;
  name: string;
  url: string;
  method: HttpProbeMethod;
  expected_status: number;
  interval_secs: number;
  timeout_ms: number;
  enabled: boolean;
  last_status_code: number | null;
  last_latency_ms: number | null;
  last_ok: boolean | null;
  last_error: string | null;
  consecutive_failures: number;
  last_checked_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface CreateUptimeProbeRequest {
  name: string;
  url: string;
  method?: HttpProbeMethod;
  expected_status?: number;
  interval_secs?: number;
  timeout_ms?: number;
  enabled?: boolean;
}

export type UpdateUptimeProbeRequest = Partial<CreateUptimeProbeRequest>;

export const MIN_PROBE_INTERVAL_SECS = 10;
export const MAX_PROBE_INTERVAL_SECS = 3600;
export const MIN_PROBE_TIMEOUT_MS = 500;
export const MAX_PROBE_TIMEOUT_MS = 30_000;
export const MIN_PROBE_STATUS_CODE = 100;
export const MAX_PROBE_STATUS_CODE = 599;

export function deriveUptimeProbeStatus(lastOk: boolean | null | undefined): UptimeProbeStatus {
  if (lastOk === true) return PROBE_STATUS.UP;
  if (lastOk === false) return PROBE_STATUS.DOWN;
  return PROBE_STATUS.UNKNOWN;
}

export function validateUptimeProbeUrl(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 2048) {
    return 'Probe URL must be 1 to 2048 characters.';
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return 'Probe URL must be a valid http:// or https:// URL.';
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return 'Probe URL must use http:// or https://.';
  }
  if (parsed.username || parsed.password) {
    return 'Probe URL must not contain embedded userinfo credentials.';
  }
  if (!parsed.hostname) {
    return 'Probe URL must include a valid hostname.';
  }
  return null;
}

export async function listAlertPresets(
  signal?: AbortSignal,
): Promise<ApiEnvelope<AlertRulePresetDto[]>> {
  return apiClient.request<AlertRulePresetDto[]>('/api/v1/alerts/presets', {
    method: 'GET',
    signal,
  });
}

export async function dryRunAlertRule(
  payload: CreateAlertRuleRequest,
  signal?: AbortSignal,
): Promise<ApiEnvelope<AlertRuleDryRunResultDto>> {
  return apiClient.request<AlertRuleDryRunResultDto>('/api/v1/alerts/rules/dry-run', {
    method: 'POST',
    body: JSON.stringify(payload),
    signal,
  });
}

export async function muteAlertRule(
  id: string,
  duration: MuteDurationOption,
  signal?: AbortSignal,
): Promise<ApiEnvelope<AlertRuleDto>> {
  const durationMinutes =
    duration === MUTE_DURATION.UNMUTE ? null : MUTE_DURATION_MINUTES[duration];
  return apiClient.request<AlertRuleDto>(`/api/v1/alerts/rules/${encodeURIComponent(id)}/mute`, {
    method: 'POST',
    body: JSON.stringify({ duration_minutes: durationMinutes }),
    signal,
  });
}

export async function listUptimeProbes(
  signal?: AbortSignal,
): Promise<ApiEnvelope<HttpUptimeProbeDto[]>> {
  return apiClient.request<HttpUptimeProbeDto[]>('/api/v1/alerts/uptime-probes', {
    method: 'GET',
    signal,
  });
}

export async function createUptimeProbe(
  payload: CreateUptimeProbeRequest,
  signal?: AbortSignal,
): Promise<ApiEnvelope<HttpUptimeProbeDto>> {
  return apiClient.request<HttpUptimeProbeDto>('/api/v1/alerts/uptime-probes', {
    method: 'POST',
    body: JSON.stringify(payload),
    signal,
  });
}

export async function updateUptimeProbe(
  id: string,
  payload: UpdateUptimeProbeRequest,
  signal?: AbortSignal,
): Promise<ApiEnvelope<HttpUptimeProbeDto>> {
  return apiClient.request<HttpUptimeProbeDto>(
    `/api/v1/alerts/uptime-probes/${encodeURIComponent(id)}`,
    {
      method: 'PATCH',
      body: JSON.stringify(payload),
      signal,
    },
  );
}

export async function deleteUptimeProbe(
  id: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<{ id: string; deleted: boolean }>> {
  return apiClient.request<{ id: string; deleted: boolean }>(
    `/api/v1/alerts/uptime-probes/${encodeURIComponent(id)}`,
    {
      method: 'DELETE',
      signal,
    },
  );
}

export async function runUptimeProbe(
  id: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<HttpUptimeProbeDto>> {
  return apiClient.request<HttpUptimeProbeDto>(
    `/api/v1/alerts/uptime-probes/${encodeURIComponent(id)}/run`,
    {
      method: 'POST',
      signal,
    },
  );
}
