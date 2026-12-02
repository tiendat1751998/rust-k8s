import { ApiError, apiClient, type ApiEnvelope } from '@/api/client';

export const APPROVAL_UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function isFourEyesApprovalRequiredError(err: unknown): boolean {
  if (!(err instanceof ApiError)) return false;
  if (err.code === 'APPROVAL_REQUIRED') return true;
  const msg = err.message.toLowerCase();
  return (
    (err.status === 403 || err.status === 409) &&
    (msg.includes('4-eyes approval') || msg.includes('x-approval-request-id'))
  );
}

export interface ApprovalHelperBundle {
  action_kind: string;
  target_id: string;
  canonical_json: string;
}

export function validateOptionalApprovalUuid(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  return APPROVAL_UUID_REGEX.test(trimmed)
    ? null
    : '4-Eyes approval request ID must be a valid UUID.';
}

export function canonicalizeJsonValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => canonicalizeJsonValue(item));
  }
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    const keys = Object.keys(value as Record<string, unknown>).sort();
    for (const k of keys) {
      const v = (value as Record<string, unknown>)[k];
      if (v !== undefined) {
        out[k] = canonicalizeJsonValue(v);
      }
    }
    return out;
  }
  return value;
}

export function canonicalJsonStringify(value: unknown): string {
  return JSON.stringify(canonicalizeJsonValue(value));
}

export function buildApprovalHelper(
  actionKind: string,
  targetId: string,
  payload: Record<string, unknown>,
): ApprovalHelperBundle {
  return {
    action_kind: actionKind,
    target_id: targetId,
    canonical_json: canonicalJsonStringify(payload),
  };
}

export async function computeCanonicalSha256Hex(value: unknown): Promise<string | null> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) return null;
  try {
    const bytes = new TextEncoder().encode(canonicalJsonStringify(value));
    const digest = await subtle.digest('SHA-256', bytes);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  } catch {
    return null;
  }
}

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

export interface CreateApprovalRequest {
  action_kind: string;
  target_id: string;
  payload_sha256?: string;
  payload?: Record<string, unknown>;
  reason?: string;
  ttl_secs?: number;
}

export async function createApproval(
  payload: CreateApprovalRequest,
  signal?: AbortSignal,
): Promise<ApiEnvelope<ChangeRequestDto>> {
  return apiClient.request<ChangeRequestDto>('/api/v1/approvals', {
    method: 'POST',
    body: JSON.stringify(payload),
    signal,
  });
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
