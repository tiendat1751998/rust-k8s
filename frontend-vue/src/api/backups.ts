import { apiClient, type ApiEnvelope } from '@/api/client';

export const SECRET_REF_REGEX = /^env:[A-Z0-9_]+$/;

export type BackupDriver = 'postgres' | 'volume_dir';
export type BackupDestKind = 's3_worm' | 'local_nfs';
export type BackupTriggerKind = 'cron' | 'manual' | 'verify' | 'restore';
export type BackupRunStatus = 'queued' | 'running' | 'succeeded' | 'failed';

export interface BackupPolicyDto {
  id: string;
  workspace_id: string;
  node_id: string;
  name: string;
  driver: BackupDriver;
  target_path_or_db: string;
  secret_ref: string;
  x25519_public_key: string;
  dest_kind: BackupDestKind;
  dest_uri: string;
  cron_expr: string;
  retention_count: number;
  enabled: boolean;
  next_run_at: string;
  locked_until: string | null;
  created_at: string;
}

export interface CreateBackupPolicyRequest {
  node_id: string;
  name: string;
  driver: BackupDriver;
  target_path_or_db: string;
  secret_ref: string;
  x25519_public_key: string;
  dest_kind: BackupDestKind;
  dest_uri: string;
  cron_expr: string;
  retention_count?: number;
  enabled?: boolean;
}

export interface UpdateBackupPolicyRequest {
  node_id?: string;
  name?: string;
  driver?: BackupDriver;
  target_path_or_db?: string;
  secret_ref?: string;
  x25519_public_key?: string;
  dest_kind?: BackupDestKind;
  dest_uri?: string;
  cron_expr?: string;
  retention_count?: number;
  enabled?: boolean;
}

export interface BackupRunDto {
  id: string;
  workspace_id: string;
  policy_id: string;
  node_id: string;
  trigger_kind: BackupTriggerKind;
  status: BackupRunStatus;
  artifact_uri: string | null;
  sha256_manifest: string | null;
  bytes_uncompressed: number | null;
  bytes_compressed: number | null;
  error_message: string | null;
  started_at: string;
  finished_at: string | null;
}

export interface VerifyRunResponse {
  verified: boolean;
  run: BackupRunDto;
  object_lock_mode: string | null;
  object_lock_retain_until: string | null;
}

export interface RestoreSubmission {
  dry_run: boolean;
  secret_ref?: string;
  x25519_private_key: string;
}

export interface RestoreRunResponse {
  run: BackupRunDto;
  dry_run: boolean;
  message: string | null;
  detail: Record<string, unknown> | null;
}

export interface ListBackupPoliciesFilter {
  cursor?: string;
  limit?: number;
  node_id?: string;
  enabled?: boolean;
}

export interface ListBackupRunsFilter {
  cursor?: string;
  limit?: number;
  policy_id?: string;
  node_id?: string;
  status?: BackupRunStatus;
  trigger_kind?: BackupTriggerKind;
}

export function validateSecretRef(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return 'Secret reference is required (e.g. env:PG_BACKUP_DSN).';
  if (trimmed.includes('://') || trimmed.includes('@')) {
    return 'Never paste raw DSNs or credentials here; use an env:VAR_NAME reference.';
  }
  if (!SECRET_REF_REGEX.test(trimmed) || trimmed.length > 132) {
    return 'Secret reference must strictly match ^env:[A-Z0-9_]+$ (e.g. env:PG_BACKUP_DSN).';
  }
  return null;
}

export function validateX25519KeyInput(raw: string, label = 'X25519 key'): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return `${label} is required.`;
  if (trimmed.includes('BEGIN') || trimmed.includes('PRIVATE KEY')) {
    return `${label} must be a raw 32-byte hex or base64 key (PEM blocks are rejected).`;
  }
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    return /^0{64}$/.test(trimmed) ? `${label} must not be all-zero.` : null;
  }
  try {
    const normalized = trimmed.replace(/-/g, '+').replace(/_/g, '/');
    const pad = normalized.length % 4 === 0 ? '' : '='.repeat(4 - (normalized.length % 4));
    const bin = atob(`${normalized}${pad}`);
    if (bin.length !== 32) return `${label} must decode to exactly 32 bytes (64 hex or base64).`;
    let nonZero = false;
    for (let i = 0; i < bin.length; i += 1) {
      if (bin.charCodeAt(i) !== 0) {
        nonZero = true;
        break;
      }
    }
    return nonZero ? null : `${label} must not be all-zero.`;
  } catch {
    return `${label} must be 64-char hex or base64 encoding 32 bytes.`;
  }
}

export function validateCronFiveFields(raw: string): string | null {
  const parts = raw.trim().split(/\s+/).filter(Boolean);
  return parts.length === 5 ? null : 'Cron schedule must have exactly 5 UTC fields (e.g. 0 2 * * *).';
}

export function validateDestUri(destKind: BackupDestKind, raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.includes('..')) return 'Destination URI/path is required and cannot contain "..".';
  if (destKind === 's3_worm' && !trimmed.startsWith('s3://')) return 'S3 WORM destination must start with s3://.';
  if (destKind === 'local_nfs' && trimmed.includes('://')) return 'Local NFS destination must be a filesystem path.';
  return null;
}

export async function listBackupPolicies(
  filter: ListBackupPoliciesFilter = {},
  signal?: AbortSignal,
): Promise<ApiEnvelope<BackupPolicyDto[]>> {
  const params = new URLSearchParams();
  if (filter.cursor) params.set('cursor', filter.cursor);
  params.set('limit', String(Math.min(100, Math.max(1, filter.limit ?? 100))));
  if (filter.node_id) params.set('node_id', filter.node_id);
  if (filter.enabled !== undefined) params.set('enabled', String(filter.enabled));
  return apiClient.request<BackupPolicyDto[]>(`/api/v1/backups/policies?${params.toString()}`, { method: 'GET', signal });
}

export async function createBackupPolicy(payload: CreateBackupPolicyRequest): Promise<ApiEnvelope<BackupPolicyDto>> {
  return apiClient.request<BackupPolicyDto>('/api/v1/backups/policies', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function updateBackupPolicy(
  id: string,
  payload: UpdateBackupPolicyRequest,
): Promise<ApiEnvelope<BackupPolicyDto>> {
  return apiClient.request<BackupPolicyDto>(`/api/v1/backups/policies/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(payload),
  });
}

export async function deleteBackupPolicy(
  id: string,
  stepUpToken?: string,
): Promise<ApiEnvelope<{ deleted: boolean; id: string }>> {
  return apiClient.request<{ deleted: boolean; id: string }>(
    `/api/v1/backups/policies/${encodeURIComponent(id)}`,
    { method: 'DELETE', stepUpToken, stepUpAction: 'backup_policy.delete', stepUpTargetId: id },
  );
}

export async function triggerBackupPolicy(id: string): Promise<ApiEnvelope<BackupRunDto>> {
  return apiClient.request<BackupRunDto>(`/api/v1/backups/policies/${encodeURIComponent(id)}/trigger`, {
    method: 'POST',
  });
}

export async function listBackupRuns(
  filter: ListBackupRunsFilter = {},
  signal?: AbortSignal,
): Promise<ApiEnvelope<BackupRunDto[]>> {
  const params = new URLSearchParams();
  if (filter.cursor) params.set('cursor', filter.cursor);
  params.set('limit', String(Math.min(100, Math.max(1, filter.limit ?? 100))));
  if (filter.policy_id) params.set('policy_id', filter.policy_id);
  if (filter.node_id) params.set('node_id', filter.node_id);
  if (filter.status) params.set('status', filter.status);
  if (filter.trigger_kind) params.set('trigger_kind', filter.trigger_kind);
  return apiClient.request<BackupRunDto[]>(`/api/v1/backups/runs?${params.toString()}`, { method: 'GET', signal });
}

export async function verifyBackupRun(id: string): Promise<ApiEnvelope<VerifyRunResponse>> {
  return apiClient.request<VerifyRunResponse>(`/api/v1/backups/runs/${encodeURIComponent(id)}/verify`, {
    method: 'POST',
  });
}

export async function restoreBackupRun(
  id: string,
  payload: RestoreSubmission,
  stepUpToken?: string,
): Promise<ApiEnvelope<RestoreRunResponse>> {
  return apiClient.request<RestoreRunResponse>(`/api/v1/backups/runs/${encodeURIComponent(id)}/restore`, {
    method: 'POST',
    body: JSON.stringify(payload),
    stepUpToken,
    stepUpAction: 'backup.restore',
    stepUpTargetId: id,
  });
}
