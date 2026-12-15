import {
  apiClient,
  requireWorkspaceId,
  type ApiEnvelope,
  type BlobDownloadResult,
} from '@/api/client';
import type { GovernanceMode } from '@/api/governance';
import type { WorkspaceRole } from '@/stores/authStore';
import { formatChronoUtcRfc3339 } from '@/utils/format';

export const ACTION_APIKEY_CREATE = 'apikey.create' as const;

export const CHANNEL_KIND = {
  WEBHOOK: 'webhook',
  TELEGRAM: 'telegram',
  SLACK: 'slack',
  DISCORD: 'discord',
  EMAIL: 'email',
  PAGERDUTY: 'pagerduty',
} as const;
export type ChannelKind = (typeof CHANNEL_KIND)[keyof typeof CHANNEL_KIND];

export const SMTP_TLS_MODE = {
  STARTTLS: 'starttls',
  SMTPS: 'smtps',
} as const;
export type SmtpTlsMode = (typeof SMTP_TLS_MODE)[keyof typeof SMTP_TLS_MODE];

export const AUDIT_EXPORT_FORMAT = {
  CSV: 'csv',
  JSONL: 'jsonl',
} as const;
export type AuditExportFormat = (typeof AUDIT_EXPORT_FORMAT)[keyof typeof AUDIT_EXPORT_FORMAT];

export interface RetentionPolicySummary {
  raw_metrics_days: number;
  metrics_1m_days: number;
  audit_events_days: number;
}

export type Tier3NumericKey =
  | 'step_up_ttl_secs'
  | 'ws_ticket_ttl_secs'
  | 'mfa_challenge_ttl_secs'
  | 'mfa_enroll_ttl_secs'
  | 'enroll_token_ttl_secs'
  | 'approval_ttl_secs'
  | 'invite_ttl_secs'
  | 'api_key_default_ttl_days'
  | 'playbook_default_cooldown_secs'
  | 'terminal_idle_timeout_secs'
  | 'terminal_max_duration_secs'
  | 'audit_retention_days';

export type Tier3Category = 'security' | 'operations';
export type Tier3DowngradeRule = 'increase' | 'decrease' | 'none';

export interface Tier3FieldSpec {
  key: Tier3NumericKey;
  category: Tier3Category;
  label: string;
  unit: 'secs' | 'days';
  min: number;
  max: number;
  defaultValue: number;
  downgradeOn: Tier3DowngradeRule;
  hint: string;
}

export const TIER3_SETTINGS_SPECS: readonly Tier3FieldSpec[] = [
  {
    key: 'step_up_ttl_secs',
    category: 'security',
    label: 'Step-Up TOTP TTL',
    unit: 'secs',
    min: 15,
    max: 900,
    defaultValue: 30,
    downgradeOn: 'increase',
    hint: 'Range 15–900s. Increasing relaxes security (requires Step-Up).',
  },
  {
    key: 'ws_ticket_ttl_secs',
    category: 'security',
    label: 'WebSocket Ticket TTL',
    unit: 'secs',
    min: 10,
    max: 300,
    defaultValue: 30,
    downgradeOn: 'increase',
    hint: 'Range 10–300s. Increasing relaxes security (requires Step-Up).',
  },
  {
    key: 'mfa_challenge_ttl_secs',
    category: 'security',
    label: 'MFA Challenge TTL',
    unit: 'secs',
    min: 60,
    max: 900,
    defaultValue: 300,
    downgradeOn: 'increase',
    hint: 'Range 60–900s. Increasing relaxes security (requires Step-Up).',
  },
  {
    key: 'mfa_enroll_ttl_secs',
    category: 'security',
    label: 'MFA Enrollment TTL',
    unit: 'secs',
    min: 60,
    max: 3600,
    defaultValue: 600,
    downgradeOn: 'increase',
    hint: 'Range 60–3600s. Increasing relaxes security (requires Step-Up).',
  },
  {
    key: 'enroll_token_ttl_secs',
    category: 'security',
    label: 'Agent Enroll Token TTL',
    unit: 'secs',
    min: 60,
    max: 86400,
    defaultValue: 900,
    downgradeOn: 'increase',
    hint: 'Range 60–86400s. Increasing relaxes security (requires Step-Up).',
  },
  {
    key: 'invite_ttl_secs',
    category: 'security',
    label: 'Workspace Invite TTL',
    unit: 'secs',
    min: 60,
    max: 2592000,
    defaultValue: 604800,
    downgradeOn: 'increase',
    hint: 'Range 60–2592000s. Increasing relaxes security (requires Step-Up).',
  },
  {
    key: 'api_key_default_ttl_days',
    category: 'security',
    label: 'Default API Key TTL',
    unit: 'days',
    min: 1,
    max: 3650,
    defaultValue: 90,
    downgradeOn: 'increase',
    hint: 'Range 1–3650 days. Increasing relaxes security (requires Step-Up).',
  },
  {
    key: 'audit_retention_days',
    category: 'security',
    label: 'Audit Retention',
    unit: 'days',
    min: 1,
    max: 3650,
    defaultValue: 365,
    downgradeOn: 'decrease',
    hint: 'Range 1–3650 days. Decreasing relaxes audit retention (requires Step-Up).',
  },
  {
    key: 'approval_ttl_secs',
    category: 'operations',
    label: '4-Eyes Approval TTL',
    unit: 'secs',
    min: 60,
    max: 86400,
    defaultValue: 900,
    downgradeOn: 'none',
    hint: 'Range 60–86400s. Operational policy (no Step-Up required).',
  },
  {
    key: 'playbook_default_cooldown_secs',
    category: 'operations',
    label: 'Playbook Cooldown',
    unit: 'secs',
    min: 60,
    max: 86400,
    defaultValue: 300,
    downgradeOn: 'none',
    hint: 'Range 60–86400s. Operational policy (no Step-Up required).',
  },
  {
    key: 'terminal_idle_timeout_secs',
    category: 'operations',
    label: 'Terminal Idle Timeout',
    unit: 'secs',
    min: 30,
    max: 86400,
    defaultValue: 600,
    downgradeOn: 'increase',
    hint: 'Range 30–86400s. Increasing relaxes session lock (requires Step-Up).',
  },
  {
    key: 'terminal_max_duration_secs',
    category: 'operations',
    label: 'Terminal Max Duration',
    unit: 'secs',
    min: 60,
    max: 86400,
    defaultValue: 1800,
    downgradeOn: 'increase',
    hint: 'Range 60–86400s and >= idle timeout. Increasing requires Step-Up.',
  },
] as const;

export const TIER3_SETTINGS_DEFAULTS: Record<Tier3NumericKey, number> = {
  step_up_ttl_secs: 30,
  ws_ticket_ttl_secs: 30,
  mfa_challenge_ttl_secs: 300,
  mfa_enroll_ttl_secs: 600,
  enroll_token_ttl_secs: 900,
  approval_ttl_secs: 900,
  invite_ttl_secs: 604800,
  api_key_default_ttl_days: 90,
  playbook_default_cooldown_secs: 300,
  terminal_idle_timeout_secs: 600,
  terminal_max_duration_secs: 1800,
  audit_retention_days: 365,
};

export interface WorkspaceSettingsDto {
  workspace_id: string;
  name: string;
  x25519_public_key: string | null;
  webhook_url: string | null;
  webhook_secret_masked: string | null;
  telegram_bot_token_masked: string | null;
  telegram_chat_id: string | null;
  slack_webhook_url_masked?: string | null;
  discord_webhook_url_masked?: string | null;
  pagerduty_routing_key_masked?: string | null;
  smtp_host?: string | null;
  smtp_port?: number | null;
  smtp_tls_mode?: SmtpTlsMode | null;
  smtp_username?: string | null;
  smtp_password_masked?: string | null;
  smtp_from_email?: string | null;
  smtp_to_emails?: string[] | null;
  require_mfa?: boolean;
  require_four_eyes?: boolean;
  governance_mode?: GovernanceMode;
  active_admin_count?: number;
  slo_target_pct?: number;
  slo_window_days?: number;
  step_up_ttl_secs?: number;
  ws_ticket_ttl_secs?: number;
  mfa_challenge_ttl_secs?: number;
  mfa_enroll_ttl_secs?: number;
  enroll_token_ttl_secs?: number;
  approval_ttl_secs?: number;
  invite_ttl_secs?: number;
  api_key_default_ttl_days?: number;
  playbook_default_cooldown_secs?: number;
  terminal_idle_timeout_secs?: number;
  terminal_max_duration_secs?: number;
  audit_retention_days?: number;
  retention: RetentionPolicySummary;
}

export interface UpdateWorkspaceSettingsRequest {
  name?: string;
  x25519_public_key?: string | null;
  webhook_url?: string | null;
  webhook_secret?: string | null;
  telegram_bot_token?: string | null;
  telegram_chat_id?: string | null;
  slack_webhook_url?: string | null;
  discord_webhook_url?: string | null;
  pagerduty_routing_key?: string | null;
  smtp_host?: string | null;
  smtp_port?: number | null;
  smtp_tls_mode?: SmtpTlsMode | null;
  smtp_username?: string | null;
  smtp_password?: string | null;
  smtp_from_email?: string | null;
  smtp_to_emails?: string[] | null;
  require_mfa?: boolean;
  require_four_eyes?: boolean;
  governance_mode?: GovernanceMode;
  slo_target_pct?: number;
  slo_window_days?: number;
  step_up_ttl_secs?: number;
  ws_ticket_ttl_secs?: number;
  mfa_challenge_ttl_secs?: number;
  mfa_enroll_ttl_secs?: number;
  enroll_token_ttl_secs?: number;
  approval_ttl_secs?: number;
  invite_ttl_secs?: number;
  api_key_default_ttl_days?: number;
  playbook_default_cooldown_secs?: number;
  terminal_idle_timeout_secs?: number;
  terminal_max_duration_secs?: number;
  audit_retention_days?: number;
}

export interface TestChannelRequest {
  channel: ChannelKind;
  webhook_url?: string;
  webhook_secret?: string;
  telegram_bot_token?: string;
  telegram_chat_id?: string;
  slack_webhook_url?: string;
  discord_webhook_url?: string;
  pagerduty_routing_key?: string;
  smtp_host?: string;
  smtp_port?: number;
  smtp_tls_mode?: SmtpTlsMode;
  smtp_username?: string;
  smtp_password?: string;
  smtp_from_email?: string;
  smtp_to_emails?: string[];
}

export interface ChannelTestOutcome {
  channel: ChannelKind;
  ok: boolean;
  latency_ms: number;
}

export interface TotpEnrollResponse {
  secret_base32: string;
  otpauth_uri: string;
  recovery_codes: string[];
}

export interface TotpVerifyRequest {
  code: string;
  disable?: boolean;
  password?: string;
}

export interface TotpVerifyResponse {
  totp_enabled: boolean;
}

export interface WorkspaceMemberDto {
  workspace_id: string;
  user_id: string;
  email: string;
  display_name: string;
  role: WorkspaceRole;
  totp_enabled: boolean;
  is_active: boolean;
  created_at: string;
}

export interface AddWorkspaceMemberRequest {
  email?: string;
  user_id?: string;
  role: WorkspaceRole;
  display_name?: string;
  password?: string;
}

export interface InviteWorkspaceMemberRequest {
  email: string;
  role: WorkspaceRole;
  expires_in_secs?: number;
}

export interface InviteWorkspaceMemberResponse {
  invited: boolean;
  invitation_id: string;
  workspace_id: string;
  role: WorkspaceRole;
  expires_at: string;
  token: string;
}

export interface ApiKeySummaryDto {
  id: string;
  label: string;
  user_id: string;
  workspace_id: string;
  key_preview: string;
  max_role?: WorkspaceRole | null;
  allowed_cidrs?: string[] | null;
  rotated_from_id?: string | null;
  last_used_at?: string | null;
  expires_at: string;
  revoked_at: string | null;
  created_at: string;
}

export interface CreateApiKeyRequest {
  label: string;
  expires_at?: string;
  max_role?: WorkspaceRole | null;
  allowed_cidrs?: string[] | null;
}

export interface CreatedApiKeyDto {
  id: string;
  label: string;
  api_key: string;
  workspace_id: string;
  max_role?: WorkspaceRole | null;
  allowed_cidrs?: string[] | null;
  expires_at: string;
  created_at: string;
}

export interface AuditEventDto {
  id: string;
  workspace_id: string;
  actor_user_id: string | null;
  actor_email: string | null;
  actor_display_name: string | null;
  request_id: string | null;
  step_up: boolean;
  action: string;
  target_type: string;
  target_id: string;
  metadata: Record<string, unknown>;
  ip_addr: string | null;
  user_agent?: string | null;
  correlation_id?: string | null;
  occurred_at: string;
}

export interface ListMembersFilter {
  cursor?: string;
  limit?: number;
  role?: WorkspaceRole;
  q?: string;
}

export interface ListAuditFilter {
  cursor?: string;
  limit?: number;
  step_up?: boolean;
  action?: string;
  actor_user_id?: string;
  target_type?: string;
  from?: string;
  to?: string;
  q?: string;
}

export const ALLOWED_SMTP_PORTS = [25, 465, 587, 2525] as const;
const SLACK_WEBHOOK_PREFIX = 'https://hooks.slack.com/services/';
const DISCORD_WEBHOOK_PREFIX = 'https://discord.com/api/webhooks/';
const DISCORD_LEGACY_WEBHOOK_PREFIX = 'https://discordapp.com/api/webhooks/';
const SIMPLE_EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function validateHttpsWebhookUrl(raw: string, label: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 2048) {
    return `${label} webhook URL must be 1 to 2048 characters.`;
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return `${label} webhook URL must be a valid HTTPS URL.`;
  }
  if (parsed.protocol !== 'https:') {
    return `${label} webhook URL must use https://.`;
  }
  if (parsed.username || parsed.password) {
    return `${label} webhook URL must not contain userinfo credentials.`;
  }
  if (!parsed.hostname || parsed.pathname.length < 2) {
    return `${label} webhook URL must include a valid host and path.`;
  }
  return null;
}

export function validateSlackWebhookUrl(raw: string): string | null {
  const baseErr = validateHttpsWebhookUrl(raw, 'Slack');
  if (baseErr) return baseErr;
  const trimmed = raw.trim();
  if (!trimmed.startsWith(SLACK_WEBHOOK_PREFIX) || trimmed.length <= SLACK_WEBHOOK_PREFIX.length) {
    return `Slack webhook URL must start with ${SLACK_WEBHOOK_PREFIX}`;
  }
  return null;
}

export function validateDiscordWebhookUrl(raw: string): string | null {
  const baseErr = validateHttpsWebhookUrl(raw, 'Discord');
  if (baseErr) return baseErr;
  const trimmed = raw.trim();
  const validPrefix =
    (trimmed.startsWith(DISCORD_WEBHOOK_PREFIX) && trimmed.length > DISCORD_WEBHOOK_PREFIX.length) ||
    (trimmed.startsWith(DISCORD_LEGACY_WEBHOOK_PREFIX) &&
      trimmed.length > DISCORD_LEGACY_WEBHOOK_PREFIX.length);
  if (!validPrefix) {
    return `Discord webhook URL must start with ${DISCORD_WEBHOOK_PREFIX} or ${DISCORD_LEGACY_WEBHOOK_PREFIX}`;
  }
  return null;
}

export interface SmtpConfigValidationInput {
  host: string;
  port: number;
  tls_mode: SmtpTlsMode;
  from: string;
  to: readonly string[];
}

export function parseEmailRecipientList(raw: string): string[] {
  return raw
    .split(/[,\n;]+/)
    .map((entry) => entry.trim())
    .filter(Boolean);
}

export function validateSmtpConfig(input: SmtpConfigValidationInput): string | null {
  const host = input.host.trim();
  if (!host || host.length > 255 || /\s|[:/]/.test(host)) {
    return 'SMTP host must be a valid hostname without scheme or spaces.';
  }
  if (
    !Number.isInteger(input.port) ||
    !(ALLOWED_SMTP_PORTS as readonly number[]).includes(input.port)
  ) {
    return 'SMTP port must be one of 25, 465, 587, or 2525.';
  }
  if (input.tls_mode !== SMTP_TLS_MODE.STARTTLS && input.tls_mode !== SMTP_TLS_MODE.SMTPS) {
    return 'SMTP TLS mode must be STARTTLS or SMTPS.';
  }
  if (!SIMPLE_EMAIL_RE.test(input.from.trim())) {
    return 'SMTP From address must be a valid email address.';
  }
  if (input.to.length === 0) {
    return 'At least one SMTP recipient email address is required.';
  }
  for (const addr of input.to) {
    if (!SIMPLE_EMAIL_RE.test(addr.trim())) {
      return `Invalid recipient email address: "${addr}".`;
    }
  }
  return null;
}

export function parseTier3Integer(raw: string): number | null {
  const trimmed = String(raw).trim();
  if (!trimmed) return null;
  const n = Number(trimmed);
  return Number.isFinite(n) ? n : Number.NaN;
}

export function validateTier3FieldValue(spec: Tier3FieldSpec, raw: string): string | null {
  const val = parseTier3Integer(raw);
  if (val === null) {
    return `${spec.label} is required (${spec.min}–${spec.max}).`;
  }
  if (!Number.isInteger(val) || val < spec.min || val > spec.max) {
    return `${spec.label} must be an integer between ${spec.min} and ${spec.max}.`;
  }
  return null;
}

export async function getWorkspaceSettings(signal?: AbortSignal): Promise<ApiEnvelope<WorkspaceSettingsDto>> {
  return apiClient.request<WorkspaceSettingsDto>('/api/v1/settings', { method: 'GET', signal });
}

export async function updateWorkspaceSettings(
  payload: UpdateWorkspaceSettingsRequest,
  stepUpToken?: string,
  approvalRequestId?: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<WorkspaceSettingsDto>> {
  return apiClient.request<WorkspaceSettingsDto>('/api/v1/settings', {
    method: 'PUT',
    body: JSON.stringify(payload),
    signal,
    stepUpToken,
    approvalRequestId,
    stepUpAction: 'settings.security_downgrade',
    stepUpTargetId: requireWorkspaceId(),
  });
}

export async function testNotificationChannel(
  payload: TestChannelRequest,
): Promise<ApiEnvelope<ChannelTestOutcome>> {
  return apiClient.request<ChannelTestOutcome>('/api/v1/settings/channels/test', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export interface TotpEnrollRequest {
  password?: string;
}

export async function enrollTotp(
  payload?: TotpEnrollRequest,
): Promise<ApiEnvelope<TotpEnrollResponse>> {
  const hasPassword = typeof payload?.password === 'string' && payload.password.length > 0;
  return apiClient.request<TotpEnrollResponse>('/api/v1/auth/totp/enroll', {
    method: 'POST',
    ...(hasPassword ? { body: JSON.stringify({ password: payload.password }) } : {}),
  });
}

export async function verifyTotp(payload: TotpVerifyRequest): Promise<ApiEnvelope<TotpVerifyResponse>> {
  return apiClient.request<TotpVerifyResponse>('/api/v1/auth/totp/verify', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function listWorkspaceMembers(
  filter: ListMembersFilter = {},
  signal?: AbortSignal,
): Promise<ApiEnvelope<WorkspaceMemberDto[]>> {
  const params = new URLSearchParams();
  if (filter.cursor) params.set('cursor', filter.cursor);
  params.set('limit', String(Math.min(100, Math.max(1, filter.limit ?? 100))));
  if (filter.role) params.set('role', filter.role);
  if (filter.q) params.set('q', filter.q);
  return apiClient.request<WorkspaceMemberDto[]>(`/api/v1/workspaces/members?${params.toString()}`, {
    method: 'GET',
    signal,
  });
}

export async function addWorkspaceMember(
  payload: AddWorkspaceMemberRequest,
  stepUpToken?: string,
): Promise<ApiEnvelope<WorkspaceMemberDto>> {
  const targetId = payload.user_id?.trim() || payload.email?.trim().toLowerCase();
  return apiClient.request<WorkspaceMemberDto>('/api/v1/workspaces/members', {
    method: 'POST',
    body: JSON.stringify(payload),
    stepUpToken,
    ...(payload.role === 'admin' && targetId
      ? { stepUpAction: 'member.add_admin', stepUpTargetId: targetId }
      : {}),
  });
}

export async function inviteWorkspaceMember(
  payload: InviteWorkspaceMemberRequest,
  stepUpToken?: string,
): Promise<ApiEnvelope<InviteWorkspaceMemberResponse>> {
  const normalizedEmail = payload.email.trim().toLowerCase();
  return apiClient.request<InviteWorkspaceMemberResponse>('/api/v1/members/invite', {
    method: 'POST',
    body: JSON.stringify(payload),
    stepUpToken,
    ...(payload.role === 'admin' && normalizedEmail
      ? { stepUpAction: 'member.invite_admin', stepUpTargetId: normalizedEmail }
      : {}),
  });
}

export async function updateWorkspaceMemberRole(
  userId: string,
  role: WorkspaceRole,
  stepUpToken?: string,
): Promise<ApiEnvelope<WorkspaceMemberDto>> {
  return apiClient.request<WorkspaceMemberDto>(
    `/api/v1/workspaces/members/${encodeURIComponent(userId)}`,
    {
      method: 'PATCH',
      body: JSON.stringify({ role }),
      stepUpToken,
      ...(role === 'admin'
        ? { stepUpAction: 'member.promote_admin', stepUpTargetId: userId }
        : {}),
    },
  );
}

export interface RemoveWorkspaceMemberOptions {
  purgeOrphanUser?: boolean;
}

export interface RemoveWorkspaceMemberResponse {
  user_id: string;
  removed: boolean;
  revoked_sessions: number;
  user_purged?: boolean;
  user_deactivated?: boolean;
}

export async function removeWorkspaceMember(
  userId: string,
  opts?: RemoveWorkspaceMemberOptions,
): Promise<ApiEnvelope<RemoveWorkspaceMemberResponse>> {
  const qs = opts?.purgeOrphanUser === true ? '?purge_orphan_user=true' : '';
  return apiClient.request<RemoveWorkspaceMemberResponse>(
    `/api/v1/workspaces/members/${encodeURIComponent(userId)}${qs}`,
    { method: 'DELETE' },
  );
}

export async function listApiKeys(signal?: AbortSignal): Promise<ApiEnvelope<ApiKeySummaryDto[]>> {
  return apiClient.request<ApiKeySummaryDto[]>('/api/v1/auth/api-keys', { method: 'GET', signal });
}

export interface CreateApiKeyOptions {
  stepUpToken?: string;
  approvalRequestId?: string;
  signal?: AbortSignal;
}

export type ApiKeyCreateApprovalPayload = {
  label: string;
  expires_at: string | null;
  max_role: string | null;
  allowed_cidrs: string[] | null;
};

function normalizeApiKeyMaxRole(maxRole?: string | null): string | null {
  const clean = maxRole?.trim().toLowerCase() ?? '';
  return clean || null;
}

function normalizeApiKeyAllowedCidrs(allowedCidrs?: readonly string[] | null): string[] | null {
  if (!allowedCidrs || allowedCidrs.length === 0) return null;
  const unique = Array.from(
    new Set(allowedCidrs.map((cidr) => cidr.trim()).filter((cidr) => cidr.length > 0)),
  ).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return unique.length > 0 ? unique : null;
}

export function buildApiKeyCreateApprovalPayload(
  label: string,
  expiresAtIso?: string | null,
  maxRole?: string | null,
  allowedCidrs?: readonly string[] | null,
): ApiKeyCreateApprovalPayload {
  const cleanExp = expiresAtIso?.trim() ?? '';
  return {
    label: label.trim(),
    expires_at: cleanExp ? formatChronoUtcRfc3339(cleanExp) : null,
    max_role: normalizeApiKeyMaxRole(maxRole),
    allowed_cidrs: normalizeApiKeyAllowedCidrs(allowedCidrs),
  };
}

export async function createApiKey(
  payload: CreateApiKeyRequest,
  opts?: CreateApiKeyOptions,
): Promise<ApiEnvelope<CreatedApiKeyDto>> {
  const cleanLabel = payload.label.trim();
  const cleanExp = payload.expires_at?.trim() ?? '';
  const normalizedMaxRole = normalizeApiKeyMaxRole(payload.max_role) as WorkspaceRole | null;
  const normalizedCidrs = normalizeApiKeyAllowedCidrs(payload.allowed_cidrs);
  const body: CreateApiKeyRequest = {
    label: cleanLabel,
    ...(cleanExp ? { expires_at: formatChronoUtcRfc3339(cleanExp) } : {}),
    ...(normalizedMaxRole ? { max_role: normalizedMaxRole } : {}),
    ...(normalizedCidrs ? { allowed_cidrs: normalizedCidrs } : {}),
  };
  return apiClient.request<CreatedApiKeyDto>('/api/v1/auth/api-keys', {
    method: 'POST',
    body: JSON.stringify(body),
    signal: opts?.signal,
    stepUpToken: opts?.stepUpToken,
    approvalRequestId: opts?.approvalRequestId?.trim() || undefined,
    stepUpAction: ACTION_APIKEY_CREATE,
    stepUpTargetId: cleanLabel,
    stepUpSummary: `Create API Key (${cleanLabel})`,
  });
}

export async function revokeApiKey(id: string): Promise<ApiEnvelope<{ id: string; revoked: boolean }>> {
  return apiClient.request<{ id: string; revoked: boolean }>(
    `/api/v1/auth/api-keys/${encodeURIComponent(id)}`,
    { method: 'DELETE' },
  );
}

function appendAuditFilterParams(
  params: URLSearchParams,
  filter: Omit<ListAuditFilter, 'cursor' | 'limit'>,
): void {
  if (filter.step_up !== undefined) params.set('step_up', String(filter.step_up));
  if (filter.action?.trim()) params.set('action', filter.action.trim());
  if (filter.actor_user_id?.trim()) params.set('actor_user_id', filter.actor_user_id.trim());
  if (filter.target_type?.trim()) params.set('target_type', filter.target_type.trim());
  if (filter.from?.trim()) params.set('from', filter.from.trim());
  if (filter.to?.trim()) params.set('to', filter.to.trim());
  if (filter.q?.trim()) params.set('q', filter.q.trim());
}

export async function listAuditEvents(
  filter: ListAuditFilter = {},
  signal?: AbortSignal,
): Promise<ApiEnvelope<AuditEventDto[]>> {
  const params = new URLSearchParams();
  if (filter.cursor) params.set('cursor', filter.cursor);
  params.set('limit', String(Math.min(100, Math.max(1, filter.limit ?? 50))));
  appendAuditFilterParams(params, filter);
  return apiClient.request<AuditEventDto[]>(`/api/v1/audit?${params.toString()}`, {
    method: 'GET',
    signal,
  });
}

export function buildAuditExportUrl(
  format: AuditExportFormat,
  filter: Omit<ListAuditFilter, 'cursor' | 'limit'> = {},
): string {
  const params = new URLSearchParams();
  params.set('format', format);
  appendAuditFilterParams(params, filter);
  return `/api/v1/audit/export?${params.toString()}`;
}

export async function exportAuditEvents(
  format: AuditExportFormat,
  filter: Omit<ListAuditFilter, 'cursor' | 'limit'> = {},
  signal?: AbortSignal,
): Promise<BlobDownloadResult> {
  return apiClient.requestBlob(buildAuditExportUrl(format, filter), {
    method: 'GET',
    signal,
  });
}
