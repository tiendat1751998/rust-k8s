import { apiClient, requireWorkspaceId, type ApiEnvelope } from '@/api/client';
import type { WorkspaceRole } from '@/stores/authStore';

export type ChannelKind = 'webhook' | 'telegram';

export interface RetentionPolicySummary {
  raw_metrics_days: number;
  metrics_1m_days: number;
  audit_events_days: number;
}

export interface WorkspaceSettingsDto {
  workspace_id: string;
  name: string;
  x25519_public_key: string | null;
  webhook_url: string | null;
  webhook_secret_masked: string | null;
  telegram_bot_token_masked: string | null;
  telegram_chat_id: string | null;
  require_mfa?: boolean;
  require_four_eyes?: boolean;
  slo_target_pct?: number;
  slo_window_days?: number;
  retention: RetentionPolicySummary;
}

export interface UpdateWorkspaceSettingsRequest {
  name?: string;
  x25519_public_key?: string | null;
  webhook_url?: string | null;
  webhook_secret?: string | null;
  telegram_bot_token?: string | null;
  telegram_chat_id?: string | null;
  require_mfa?: boolean;
  require_four_eyes?: boolean;
  slo_target_pct?: number;
  slo_window_days?: number;
}

export interface TestChannelRequest {
  channel: ChannelKind;
  webhook_url?: string;
  webhook_secret?: string;
  telegram_bot_token?: string;
  telegram_chat_id?: string;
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
  expires_at: string;
  revoked_at: string | null;
  created_at: string;
}

export interface CreateApiKeyRequest {
  label: string;
  expires_at?: string;
}

export interface CreatedApiKeyDto {
  id: string;
  label: string;
  api_key: string;
  workspace_id: string;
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
  q?: string;
}

export async function getWorkspaceSettings(signal?: AbortSignal): Promise<ApiEnvelope<WorkspaceSettingsDto>> {
  return apiClient.request<WorkspaceSettingsDto>('/api/v1/settings', { method: 'GET', signal });
}

export async function updateWorkspaceSettings(
  payload: UpdateWorkspaceSettingsRequest,
  stepUpToken?: string,
): Promise<ApiEnvelope<WorkspaceSettingsDto>> {
  const isDowngrade = payload.require_four_eyes === false || payload.require_mfa === false;
  return apiClient.request<WorkspaceSettingsDto>('/api/v1/settings', {
    method: 'PUT',
    body: JSON.stringify(payload),
    stepUpToken,
    ...(isDowngrade
      ? { stepUpAction: 'settings.security_downgrade', stepUpTargetId: requireWorkspaceId() }
      : {}),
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

export async function enrollTotp(): Promise<ApiEnvelope<TotpEnrollResponse>> {
  return apiClient.request<TotpEnrollResponse>('/api/v1/auth/totp/enroll', { method: 'POST' });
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

export async function removeWorkspaceMember(
  userId: string,
): Promise<ApiEnvelope<{ user_id: string; removed: boolean; revoked_sessions: number }>> {
  return apiClient.request<{ user_id: string; removed: boolean; revoked_sessions: number }>(
    `/api/v1/workspaces/members/${encodeURIComponent(userId)}`,
    { method: 'DELETE' },
  );
}

export async function listApiKeys(signal?: AbortSignal): Promise<ApiEnvelope<ApiKeySummaryDto[]>> {
  return apiClient.request<ApiKeySummaryDto[]>('/api/v1/auth/api-keys', { method: 'GET', signal });
}

export async function createApiKey(payload: CreateApiKeyRequest): Promise<ApiEnvelope<CreatedApiKeyDto>> {
  return apiClient.request<CreatedApiKeyDto>('/api/v1/auth/api-keys', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function revokeApiKey(id: string): Promise<ApiEnvelope<{ id: string; revoked: boolean }>> {
  return apiClient.request<{ id: string; revoked: boolean }>(
    `/api/v1/auth/api-keys/${encodeURIComponent(id)}`,
    { method: 'DELETE' },
  );
}

export async function listAuditEvents(
  filter: ListAuditFilter = {},
  signal?: AbortSignal,
): Promise<ApiEnvelope<AuditEventDto[]>> {
  const params = new URLSearchParams();
  if (filter.cursor) params.set('cursor', filter.cursor);
  params.set('limit', String(Math.min(100, Math.max(1, filter.limit ?? 50))));
  if (filter.step_up !== undefined) params.set('step_up', String(filter.step_up));
  if (filter.action) params.set('action', filter.action);
  if (filter.actor_user_id) params.set('actor_user_id', filter.actor_user_id);
  if (filter.target_type) params.set('target_type', filter.target_type);
  if (filter.q) params.set('q', filter.q);
  return apiClient.request<AuditEventDto[]>(`/api/v1/audit?${params.toString()}`, {
    method: 'GET',
    signal,
  });
}
