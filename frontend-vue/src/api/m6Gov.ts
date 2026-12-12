import { buildApprovalHelper, type ApprovalHelperBundle } from '@/api/approvals';
import { ApiError, apiClient, type ApiEnvelope } from '@/api/client';

export const ACTION_GITOPS_CREATE_WEBHOOK = 'gitops.create_webhook';
export const ACTION_GITOPS_DELETE_WEBHOOK = 'gitops.delete_webhook';
export const ACTION_GITOPS_SYNC = 'gitops.sync';
export const ACTION_MEMBER_BIND_TELEGRAM = 'member.bind_telegram';

export const MAX_GITOPS_WEBHOOK_NAME_LEN = 128;
export const SHA256_HEX_REGEX = /^[0-9a-f]{64}$/i;

export const RCA_STATUS = {
  QUEUED: 'queued',
  RUNNING: 'running',
  COMPLETED: 'completed',
  FAILED: 'failed',
} as const;
export type IncidentRcaStatus = (typeof RCA_STATUS)[keyof typeof RCA_STATUS];

export const RCA_ENGINE = {
  DETERMINISTIC: 'deterministic',
  LLM: 'llm',
} as const;
export type IncidentRcaEngine = (typeof RCA_ENGINE)[keyof typeof RCA_ENGINE];

export const RCA_TIMELINE_KIND = {
  INCIDENT: 'incident_opened',
  METRIC_SAMPLE: 'metric_sample',
  OTEL_SPAN: 'otel_error_span',
  AUDIT_EVENT: 'audit_event',
  CONFIG_DRIFT: 'config_drift',
  FAILED_BACKUP: 'failed_backup',
  SIBLING_INCIDENT: 'sibling_incident',
} as const;

export const GITOPS_TARGET_KIND = {
  DOCKER_STACK: 'docker_stack',
  K8S_CLUSTER: 'k8s_cluster',
  PLAYBOOK: 'playbook',
} as const;
export type GitopsTargetKind = (typeof GITOPS_TARGET_KIND)[keyof typeof GITOPS_TARGET_KIND];

export interface IncidentRcaTimelineEntry {
  ts: string;
  kind: string;
  severity?: string;
  fingerprint?: string;
  title?: string;
  summary?: string;
  service?: string;
  span?: string;
  http_status?: number | null;
  duration_us?: number;
  action?: string;
  target_type?: string;
  target_id?: string;
  run_id?: string;
  error?: string;
}

export interface IncidentRcaMetricSample {
  recorded_at: string;
  cpu_pct?: number | null;
  mem_used_bytes?: number | null;
  mem_total_bytes?: number | null;
  load_1m?: number | null;
}

export interface IncidentRcaOtelSpan {
  trace_id?: string;
  span_id?: string;
  service_name?: string;
  span_name?: string;
  status_code?: string;
  http_status?: number | null;
  duration_us?: number;
  started_at?: string;
}

export interface IncidentRcaAuditEvent {
  occurred_at: string;
  action: string;
  target_type: string;
  target_id: string;
  metadata?: Record<string, unknown> | null;
}

export interface IncidentRcaDriftSnapshot {
  drift_status: string;
  checked_at?: string | null;
  last_diff_json?: unknown;
  last_error?: string | null;
}

export interface IncidentRcaFailedBackup {
  run_id: string;
  started_at: string;
  error_message: string;
}

export interface IncidentRcaSiblingIncident {
  id: string;
  fingerprint: string;
  severity: string;
  title: string;
  opened_at: string;
}

export interface IncidentRcaEvidence {
  incident?: {
    title?: string;
    summary?: string;
    severity?: string;
    fingerprint?: string;
    node_id?: string | null;
    opened_at?: string;
  };
  metrics_samples?: IncidentRcaMetricSample[];
  otel_spans?: IncidentRcaOtelSpan[];
  audit_events?: IncidentRcaAuditEvent[];
  config_drift?: IncidentRcaDriftSnapshot | null;
  failed_backups?: IncidentRcaFailedBackup[];
  sibling_incidents?: IncidentRcaSiblingIncident[];
  signals?: string[];
}

export interface IncidentRcaReportDto {
  id: string;
  workspace_id: string;
  incident_id: string;
  status: IncidentRcaStatus | string;
  engine: IncidentRcaEngine | string | null;
  root_cause_summary: string | null;
  timeline_json: IncidentRcaTimelineEntry[] | null;
  evidence_json: IncidentRcaEvidence | null;
  remediation_steps: string[] | null;
  error_message: string | null;
  locked_until: string | null;
  requested_by: string | null;
  created_at: string;
  completed_at: string | null;
}

export const WORKSPACE_ROLE = {
  ADMIN: 'admin',
  OPERATOR: 'operator',
  VIEWER: 'viewer',
} as const;

export const ALERT_SEVERITY_LEVEL = {
  CRITICAL: 'critical',
  WARNING: 'warning',
  INFO: 'info',
} as const;

export interface GitopsWebhookDto {
  id: string;
  workspace_id: string;
  name: string;
  target_kind: GitopsTargetKind | string;
  target_id: string;
  require_approval: boolean;
  is_enabled: boolean;
  created_by: string;
  last_delivery_at: string | null;
  last_status: string | null;
  last_error: string | null;
  created_at: string;
  updated_at: string;
  webhook_secret?: string | null;
}

export interface CreateGitopsWebhookRequest {
  name: string;
  target_kind: GitopsTargetKind | string;
  target_id: string;
  require_approval: boolean;
  is_enabled: boolean;
}

export interface GitopsIngestResponse {
  webhook_id: string;
  workspace_id: string;
  status: string;
  target_kind: string;
  target_id: string;
  approval_request_id?: string | null;
}

export interface GitopsSyncApprovalHelper {
  action_kind: string;
  target_id: string;
  payload_sha256: string;
}

export interface TelegramMemberDto {
  user_id: string;
  email: string;
  display_name: string;
  role: string;
  is_active: boolean;
  telegram_user_id: number | null;
  created_at: string;
}

export interface ValidationOutcome<T> {
  ok: boolean;
  value: T;
  error: string | null;
}

export function validateTelegramUserId(raw: string | number | null | undefined): ValidationOutcome<number | null> {
  if (raw === null || raw === undefined) {
    return { ok: true, value: null, error: null };
  }
  const text = String(raw).trim();
  if (!text) {
    return { ok: true, value: null, error: null };
  }
  if (!/^\d+$/.test(text)) {
    return {
      ok: false,
      value: null,
      error: 'Telegram User ID must be a positive integer (e.g. 123456789).',
    };
  }
  const parsed = Number(text);
  if (!Number.isSafeInteger(parsed) || parsed <= 0) {
    return {
      ok: false,
      value: null,
      error: 'Telegram User ID must be a positive integer (> 0).',
    };
  }
  return { ok: true, value: parsed, error: null };
}

export function validateSha256Hex(raw: string): ValidationOutcome<string> {
  const trimmed = raw.trim().toLowerCase();
  if (!SHA256_HEX_REGEX.test(trimmed)) {
    return {
      ok: false,
      value: '',
      error: 'Payload SHA-256 digest must be exactly 64 hexadecimal characters.',
    };
  }
  return { ok: true, value: trimmed, error: null };
}

export function buildGitopsIngestPath(workspaceId: string, webhookId: string): string {
  return `/api/v1/automation/gitops/webhooks/${encodeURIComponent(workspaceId.trim())}/${encodeURIComponent(webhookId.trim())}/ingest`;
}

export function buildGitopsIngestUrl(origin: string, workspaceId: string, webhookId: string): string {
  const cleanOrigin = origin.trim().replace(/\/+$/, '');
  const path = buildGitopsIngestPath(workspaceId, webhookId);
  return cleanOrigin ? `${cleanOrigin}${path}` : path;
}

export function buildGitopsCurlSnippet(
  origin: string,
  workspaceId: string,
  webhookId: string,
  webhookSecret?: string | null,
): string {
  const url = buildGitopsIngestUrl(origin, workspaceId, webhookId);
  const secretPlaceholder = webhookSecret?.trim() || '<WEBHOOK_SECRET>';
  return [
    `PAYLOAD='{"ref":"refs/heads/main","after":"0000000000000000000000000000000000000000"}'`,
    `SIG=$(printf '%s' "$PAYLOAD" | openssl dgst -sha256 -hmac '${secretPlaceholder}' | awk '{print $NF}')`,
    `curl -sS -X POST '${url}' \\`,
    `  -H 'Content-Type: application/json' \\`,
    `  -H "X-Hub-Signature-256: sha256=$SIG" \\`,
    `  -d "$PAYLOAD"`,
  ].join('\n');
}

export function buildGitopsSyncApprovalHelper(
  webhookId: string,
  payloadSha256Hex: string,
): GitopsSyncApprovalHelper {
  return {
    action_kind: ACTION_GITOPS_SYNC,
    target_id: webhookId.trim(),
    payload_sha256: payloadSha256Hex.trim().toLowerCase(),
  };
}

export interface GitopsDeleteWebhookApprovalPayload extends Record<string, unknown> {
  target_id: string;
  target_kind: GitopsTargetKind | string;
  webhook_id: string;
}

export function buildGitOpsDeleteWebhookApprovalPayload(params: {
  targetId: string;
  targetKind: GitopsTargetKind | string;
  webhookId: string;
}): GitopsDeleteWebhookApprovalPayload {
  return {
    target_id: params.targetId.trim(),
    target_kind: params.targetKind.trim(),
    webhook_id: params.webhookId.trim(),
  };
}

export function buildTelegramBindApprovalPayload(
  userId: string,
  telegramUserId: number | null,
): { user_id: string; telegram_user_id: number | null } {
  return {
    user_id: userId,
    telegram_user_id: telegramUserId,
  };
}

export function buildTelegramBindApprovalHelper(
  userId: string,
  telegramUserId: number | null,
): ApprovalHelperBundle {
  return buildApprovalHelper(
    ACTION_MEMBER_BIND_TELEGRAM,
    userId,
    buildTelegramBindApprovalPayload(userId, telegramUserId),
  );
}

export async function computeRawPayloadSha256Hex(rawText: string): Promise<string | null> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) return null;
  try {
    const bytes = new TextEncoder().encode(rawText);
    const digest = await subtle.digest('SHA-256', bytes);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  } catch {
    return null;
  }
}

export async function getIncidentRca(
  incidentId: string,
  signal?: AbortSignal,
): Promise<IncidentRcaReportDto | null> {
  try {
    const env = await apiClient.request<IncidentRcaReportDto>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}/rca`,
      { method: 'GET', signal },
    );
    return env.data ?? null;
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) {
      return null;
    }
    throw err;
  }
}

export async function triggerIncidentRca(
  incidentId: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<IncidentRcaReportDto>> {
  return apiClient.request<IncidentRcaReportDto>(
    `/api/v1/incidents/${encodeURIComponent(incidentId)}/rca`,
    { method: 'POST', signal },
  );
}

export async function listGitOpsWebhooks(
  signal?: AbortSignal,
): Promise<ApiEnvelope<GitopsWebhookDto[]>> {
  return apiClient.request<GitopsWebhookDto[]>('/api/v1/automation/gitops/webhooks', {
    method: 'GET',
    signal,
  });
}

export async function createGitOpsWebhook(
  req: CreateGitopsWebhookRequest,
): Promise<ApiEnvelope<GitopsWebhookDto>> {
  const cleanName = req.name.trim();
  return apiClient.request<GitopsWebhookDto>('/api/v1/automation/gitops/webhooks', {
    method: 'POST',
    body: JSON.stringify({
      ...req,
      name: cleanName,
    }),
    stepUpAction: ACTION_GITOPS_CREATE_WEBHOOK,
    stepUpTargetId: cleanName,
    stepUpSummary: `Create GitOps webhook "${cleanName}"`,
  });
}

export async function deleteGitOpsWebhook(
  id: string,
  approvalRequestId?: string,
): Promise<ApiEnvelope<{ deleted: boolean; id: string }>> {
  const cleanId = id.trim();
  return apiClient.request<{ deleted: boolean; id: string }>(
    `/api/v1/automation/gitops/webhooks/${encodeURIComponent(cleanId)}`,
    {
      method: 'DELETE',
      stepUpAction: ACTION_GITOPS_DELETE_WEBHOOK,
      stepUpTargetId: cleanId,
      stepUpSummary: `Delete GitOps webhook "${cleanId}"`,
      approvalRequestId: approvalRequestId?.trim() || undefined,
    },
  );
}

export async function executeGitOpsWebhook(
  id: string,
  payloadSha256Hex: string,
  approvalRequestId?: string,
): Promise<ApiEnvelope<GitopsIngestResponse>> {
  const normalizedSha = validateSha256Hex(payloadSha256Hex);
  if (!normalizedSha.ok) {
    throw new ApiError({
      status: 400,
      code: 'INVALID_INPUT',
      message: normalizedSha.error ?? 'Invalid SHA-256 digest',
    });
  }
  const cleanApprovalId = approvalRequestId?.trim() || undefined;
  return apiClient.request<GitopsIngestResponse>(
    `/api/v1/automation/gitops/webhooks/${encodeURIComponent(id)}/execute`,
    {
      method: 'POST',
      body: JSON.stringify({ payload_sha256: normalizedSha.value }),
      approvalRequestId: cleanApprovalId,
    },
  );
}

export async function listTelegramMembers(
  signal?: AbortSignal,
): Promise<ApiEnvelope<TelegramMemberDto[]>> {
  return apiClient.request<TelegramMemberDto[]>('/api/v1/automation/telegram/members', {
    method: 'GET',
    signal,
  });
}

export async function bindTelegramMember(
  userId: string,
  telegramUserId: number | null,
  approvalRequestId?: string,
): Promise<ApiEnvelope<TelegramMemberDto>> {
  const cleanUid = userId.trim();
  return apiClient.request<TelegramMemberDto>(
    `/api/v1/automation/telegram/members/${encodeURIComponent(cleanUid)}`,
    {
      method: 'PUT',
      body: JSON.stringify({ telegram_user_id: telegramUserId }),
      stepUpAction: ACTION_MEMBER_BIND_TELEGRAM,
      stepUpTargetId: cleanUid,
      stepUpSummary:
        telegramUserId === null
          ? `Unbind Telegram 4-Eyes UID for member ${cleanUid}`
          : `Bind Telegram UID ${telegramUserId} for member ${cleanUid}`,
      approvalRequestId: approvalRequestId?.trim() || undefined,
    },
  );
}
