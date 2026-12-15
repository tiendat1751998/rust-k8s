import { apiClient, type ApiEnvelope } from '@/api/client';

export const MIN_WINDOW_SECS = 15;
export const MAX_WINDOW_SECS = 86_400;
export const MIN_ESCALATION_MINS = 1;
export const MAX_ESCALATION_MINS = 1_440;
export const MIN_RESOLVE_CONSECUTIVE_CYCLES = 1;
export const MAX_RESOLVE_CONSECUTIVE_CYCLES = 20;
export const DEFAULT_RESOLVE_CONSECUTIVE_CYCLES = 2;
export const MASKED_CONFIGURED_PLACEHOLDER = '[CONFIGURED]' as const;
export const MIN_PAGERDUTY_ROUTING_KEY_LEN = 8;
export const MAX_PAGERDUTY_ROUTING_KEY_LEN = 128;
const PAGERDUTY_ROUTING_KEY_RE = /^[A-Za-z0-9_-]{8,128}$/;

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

export interface PagerDutyChannelConfig {
  kind: 'pagerduty';
  routing_key?: string;
}

export type NotifyChannelConfig =
  | 'webhook'
  | 'telegram'
  | 'slack'
  | 'discord'
  | 'email'
  | 'pagerduty'
  | WebhookChannelConfig
  | TelegramChannelConfig
  | SlackChannelConfig
  | DiscordChannelConfig
  | EmailChannelConfig
  | PagerDutyChannelConfig;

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
  resolve_consecutive_cycles?: number;
  notify_on_resolve?: boolean;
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
  resolve_consecutive_cycles?: number;
  notify_on_resolve?: boolean;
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
  resolve_consecutive_cycles?: number;
  notify_on_resolve?: boolean;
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
  recovery_streak?: number;
  auto_resolved?: boolean;
  resolved_value?: number | null;
  duration_secs?: number | null;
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
  return (
    trimmed === '[REDACTED]' ||
    trimmed === MASKED_CONFIGURED_PLACEHOLDER ||
    trimmed.startsWith('****')
  );
}

export function validatePagerDutyRoutingKey(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return 'PagerDuty routing key is required.';
  if (isMaskedSecretPlaceholder(trimmed)) return null;
  if (!PAGERDUTY_ROUTING_KEY_RE.test(trimmed)) {
    return `PagerDuty routing key must be ${MIN_PAGERDUTY_ROUTING_KEY_LEN}–${MAX_PAGERDUTY_ROUTING_KEY_LEN} ASCII letters, digits, underscores, or hyphens.`;
  }
  return null;
}

export function formatIncidentDuration(secs: number | null | undefined): string {
  if (secs === null || secs === undefined || !Number.isFinite(secs) || secs < 0) {
    return '--';
  }
  const whole = Math.floor(secs);
  if (whole < 60) return `${whole}s`;
  const totalMins = Math.floor(whole / 60);
  const remSecs = whole % 60;
  if (totalMins < 60) {
    return remSecs > 0 ? `${totalMins}m ${remSecs}s` : `${totalMins}m`;
  }
  const hours = Math.floor(totalMins / 60);
  const remMins = totalMins % 60;
  if (hours < 24) {
    return remMins > 0 ? `${hours}h ${remMins}m` : `${hours}h`;
  }
  const days = Math.floor(hours / 24);
  const remHours = hours % 24;
  return remHours > 0 ? `${days}d ${remHours}h` : `${days}d`;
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

export const UPTIME_FAILURE_KIND = {
  INVALID_URL: 'invalid_url',
  SSRF_BLOCKED: 'ssrf_blocked',
  DNS_ERROR: 'dns_error',
  TIMEOUT: 'timeout',
  CONNECT_ERROR: 'connect_error',
  TLS_ERROR: 'tls_error',
  TLS_EXPIRY: 'tls_expiry',
  STATUS_MISMATCH: 'status_mismatch',
  BODY_MISMATCH: 'body_mismatch',
  BODY_READ_ERROR: 'body_read_error',
} as const;
export type UptimeFailureKind = (typeof UPTIME_FAILURE_KIND)[keyof typeof UPTIME_FAILURE_KIND];

export interface UptimeSampleDto {
  ts: string;
  ok: boolean;
  status_code: number | null;
  latency_ms: number | null;
  tls_expiry_days: number | null;
  failure_kind: UptimeFailureKind | null;
}

export interface HttpUptimeProbeDto {
  id: string;
  workspace_id: string;
  name: string;
  url: string;
  method: HttpProbeMethod;
  expected_status: number;
  expected_body_contains?: string | null;
  request_header_names?: string[];
  interval_secs: number;
  timeout_ms: number;
  enabled: boolean;
  last_status_code: number | null;
  last_latency_ms: number | null;
  last_ok: boolean | null;
  last_error: string | null;
  consecutive_failures: number;
  last_checked_at: string | null;
  tls_expiry_days?: number | null;
  tls_warn_days?: number;
  recent_samples?: UptimeSampleDto[];
  created_at: string;
  updated_at: string;
}

export interface CreateUptimeProbeRequest {
  name: string;
  url: string;
  method?: HttpProbeMethod;
  expected_status?: number;
  expected_body_contains?: string | null;
  request_headers?: Record<string, string> | null;
  interval_secs?: number;
  timeout_ms?: number;
  tls_warn_days?: number;
  enabled?: boolean;
}

export type UpdateUptimeProbeRequest = Partial<CreateUptimeProbeRequest>;

export const MIN_PROBE_INTERVAL_SECS = 10;
export const MAX_PROBE_INTERVAL_SECS = 3600;
export const MIN_PROBE_TIMEOUT_MS = 500;
export const MAX_PROBE_TIMEOUT_MS = 30_000;
export const MIN_PROBE_STATUS_CODE = 100;
export const MAX_PROBE_STATUS_CODE = 599;
export const MAX_UPTIME_BODY_LEN = 1024;
export const MAX_UPTIME_REQUEST_HEADERS = 16;
export const MIN_UPTIME_TLS_WARN_DAYS = 1;
export const MAX_UPTIME_TLS_WARN_DAYS = 365;
export const DEFAULT_UPTIME_TLS_WARN_DAYS = 14;

export const FORBIDDEN_UPTIME_HEADER_NAMES: ReadonlySet<string> = new Set([
  'host',
  'content-length',
  'transfer-encoding',
  'connection',
  'keep-alive',
  'te',
  'trailer',
  'upgrade',
  'proxy-authorization',
  'proxy-authenticate',
  'proxy-connection',
  'forwarded',
  'x-forwarded-for',
  'x-forwarded-host',
  'x-forwarded-proto',
  'x-real-ip',
]);

const HTTP_HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,64}$/;

export interface UptimeHeaderEntryDraft {
  name: string;
  value: string;
}

export interface UptimeProbeDeepValidationInput {
  method: HttpProbeMethod;
  expected_body_contains: string;
  tls_warn_days: number;
  headers: readonly UptimeHeaderEntryDraft[];
}

export function validateUptimeProbeDeepFields(input: UptimeProbeDeepValidationInput): string | null {
  const body = input.expected_body_contains.trim();
  if (body) {
    if (input.method !== HTTP_PROBE_METHOD.GET) {
      return 'Expected body substring is only supported for GET probes.';
    }
    if (body.length > MAX_UPTIME_BODY_LEN) {
      return `Expected body substring must be at most ${MAX_UPTIME_BODY_LEN} characters.`;
    }
  }
  if (
    !Number.isInteger(input.tls_warn_days) ||
    input.tls_warn_days < MIN_UPTIME_TLS_WARN_DAYS ||
    input.tls_warn_days > MAX_UPTIME_TLS_WARN_DAYS
  ) {
    return `TLS expiry warning threshold must be ${MIN_UPTIME_TLS_WARN_DAYS}–${MAX_UPTIME_TLS_WARN_DAYS} days.`;
  }
  const activeHeaders = input.headers.filter((h) => h.name.trim() || h.value.trim());
  if (activeHeaders.length > MAX_UPTIME_REQUEST_HEADERS) {
    return `At most ${MAX_UPTIME_REQUEST_HEADERS} custom request headers are allowed.`;
  }
  const seen = new Set<string>();
  for (const hdr of activeHeaders) {
    const cleanName = hdr.name.trim();
    const cleanValue = hdr.value;
    if (!cleanName || !HTTP_HEADER_NAME_RE.test(cleanName)) {
      return `Invalid HTTP header name "${cleanName || '(empty)'}".`;
    }
    const lower = cleanName.toLowerCase();
    if (FORBIDDEN_UPTIME_HEADER_NAMES.has(lower)) {
      return `Header "${cleanName}" is forbidden for SSRF and transport safety.`;
    }
    if (seen.has(lower)) {
      return `Duplicate header name "${cleanName}".`;
    }
    seen.add(lower);
    if (!cleanValue.trim()) {
      return `Header "${cleanName}" requires a value.`;
    }
    if (/[\r\n]/.test(cleanValue)) {
      return `Header "${cleanName}" must not contain CR/LF characters.`;
    }
    if (isMaskedSecretPlaceholder(cleanValue)) {
      return `Header "${cleanName}" cannot use a masked secret placeholder; enter the real value or omit headers to preserve existing ones.`;
    }
  }
  return null;
}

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

export interface ApplyCoreAlertPackResponse {
  created_count: number;
  skipped_count: number;
  rules: AlertRuleDto[];
}

export async function listAlertPresets(
  signal?: AbortSignal,
): Promise<ApiEnvelope<AlertRulePresetDto[]>> {
  return apiClient.request<AlertRulePresetDto[]>('/api/v1/alerts/presets', {
    method: 'GET',
    signal,
  });
}

export async function applyCoreAlertPack(
  signal?: AbortSignal,
): Promise<ApiEnvelope<ApplyCoreAlertPackResponse>> {
  return apiClient.request<ApplyCoreAlertPackResponse>('/api/v1/alerts/presets/apply-pack', {
    method: 'POST',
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
