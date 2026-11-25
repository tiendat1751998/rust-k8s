import { apiClient, type ApiEnvelope } from '@/api/client';

export const MIN_WINDOW_SECS = 15;
export const MAX_WINDOW_SECS = 86_400;

export type AlertOperator = 'gt' | 'gte' | 'lt' | 'lte' | 'eq';
export type MetricKind = 'cpu_pct' | 'mem_pct' | 'disk_pct' | 'load_1m' | 'node_offline';
export type AlertSeverity = 'info' | 'warning' | 'critical';
export type IncidentStatus = 'open' | 'acknowledged' | 'resolved';

export const ALERT_METRICS: readonly MetricKind[] = ['cpu_pct', 'mem_pct', 'disk_pct', 'load_1m', 'node_offline'];
export const ALERT_OPERATORS: readonly AlertOperator[] = ['gt', 'gte', 'lt', 'lte', 'eq'];
export const ALERT_SEVERITIES: readonly AlertSeverity[] = ['critical', 'warning', 'info'];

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

export type NotifyChannelConfig = 'webhook' | 'telegram' | WebhookChannelConfig | TelegramChannelConfig;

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
