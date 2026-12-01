import { apiClient, type ApiEnvelope } from '@/api/client';

export type ApprovalActionStatus =
  | 'pending'
  | 'approved'
  | 'rejected'
  | 'consumed'
  | 'expired';

export interface ChangeRequestDto {
  id: string;
  workspace_id: string;
  action_kind: string;
  target_id: string;
  payload_sha256: string;
  requested_by: string;
  approved_by: string | null;
  status: ApprovalActionStatus;
  reason: string | null;
  created_at: string;
  decided_at: string | null;
  expires_at: string;
}

export interface ListApprovalsFilter {
  status?: ApprovalActionStatus;
  limit?: number;
  cursor?: string;
}

export async function listApprovals(
  filter: ListApprovalsFilter = {},
  signal?: AbortSignal,
): Promise<ApiEnvelope<ChangeRequestDto[]>> {
  const params = new URLSearchParams();
  if (filter.cursor) params.set('cursor', filter.cursor);
  params.set('limit', String(Math.min(100, Math.max(1, filter.limit ?? 50))));
  if (filter.status) params.set('status', filter.status);
  return apiClient.request<ChangeRequestDto[]>(`/api/v1/approvals?${params.toString()}`, {
    method: 'GET',
    signal,
  });
}

export async function approveApproval(id: string): Promise<ApiEnvelope<ChangeRequestDto>> {
  return apiClient.request<ChangeRequestDto>(
    `/api/v1/approvals/${encodeURIComponent(id)}/approve`,
    { method: 'POST' },
  );
}

export async function rejectApproval(
  id: string,
  reason?: string,
): Promise<ApiEnvelope<ChangeRequestDto>> {
  const cleanReason = reason?.trim();
  return apiClient.request<ChangeRequestDto>(
    `/api/v1/approvals/${encodeURIComponent(id)}/reject`,
    {
      method: 'POST',
      body: cleanReason ? JSON.stringify({ reason: cleanReason }) : undefined,
    },
  );
}
