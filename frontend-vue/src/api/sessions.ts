import { apiClient, type ApiEnvelope } from '@/api/client';

export interface ActiveSessionDto {
  id: string;
  label: string | null;
  user_agent_hint?: string | null;
  created_ip?: string | null;
  last_ip?: string | null;
  totp_verified: boolean;
  is_current: boolean;
  created_at: string;
  last_used_at: string | null;
  expires_at: string;
}

export interface ListActiveSessionsResponse {
  sessions: ActiveSessionDto[];
}

export interface RevokeSessionResponse {
  id: string;
  revoked: boolean;
  terminated_streams?: number;
}

export interface RevokeOtherSessionsResponse {
  revoked_count: number;
  terminated_streams?: number;
}

export async function listActiveSessions(
  signal?: AbortSignal,
): Promise<ApiEnvelope<ListActiveSessionsResponse>> {
  return apiClient.request<ListActiveSessionsResponse>('/api/v1/auth/sessions', {
    method: 'GET',
    signal,
  });
}

export async function revokeSession(
  id: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<RevokeSessionResponse>> {
  return apiClient.request<RevokeSessionResponse>(
    `/api/v1/auth/sessions/${encodeURIComponent(id)}`,
    {
      method: 'DELETE',
      headers: { 'X-CSRF-Protection': '1' },
      signal,
    },
  );
}

export async function revokeOtherSessions(
  signal?: AbortSignal,
): Promise<ApiEnvelope<RevokeOtherSessionsResponse>> {
  return apiClient.request<RevokeOtherSessionsResponse>('/api/v1/auth/sessions/revoke-others', {
    method: 'POST',
    headers: { 'X-CSRF-Protection': '1' },
    signal,
  });
}
