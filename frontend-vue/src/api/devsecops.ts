import { buildApprovalHelper, type ApprovalHelperBundle } from '@/api/approvals';
import { apiClient, type ApiEnvelope } from '@/api/client';
import type { WorkspaceRole } from '@/stores/authStore';
import { formatChronoUtcRfc3339 } from '@/utils/format';

export const MIN_TOKEN_GRACE_SECS = 60;
export const MAX_TOKEN_GRACE_SECS = 86_400;
export const DEFAULT_TOKEN_GRACE_SECS = 3_600;
export const MAX_CERT_ENDPOINT_NAME_LEN = 128;
export const MAX_CERT_ENDPOINT_URL_LEN = 512;

export const TOKEN_GRACE_PRESETS: readonly { label: string; secs: number }[] = [
  { label: '15m', secs: 900 },
  { label: '1h', secs: 3_600 },
  { label: '6h', secs: 21_600 },
  { label: '24h', secs: 86_400 },
];

export type CertSourceKind = 'node_cert' | 'cluster' | 'endpoint';
export type CertStatus = 'ok' | 'warning' | 'critical' | 'error' | 'unknown';

export interface CertRadarItemDto {
  source_kind: CertSourceKind | string;
  source_id: string;
  label: string;
  url?: string | null;
  serial?: string | null;
  issuer?: string | null;
  subject?: string | null;
  not_after?: string | null;
  days_remaining?: number | null;
  status: CertStatus | string;
  last_checked_at?: string | null;
  last_error?: string | null;
}

export interface CertRadarSummaryDto {
  total: number;
  ok: number;
  warning: number;
  critical: number;
  error: number;
  unknown: number;
}

export interface CertRadarListResponse {
  items: CertRadarItemDto[];
  summary: CertRadarSummaryDto;
}

export interface CreateCertEndpointRequest {
  name: string;
  url: string;
}

export interface CertRadarEndpointDto {
  id: string;
  workspace_id: string;
  name: string;
  url: string;
  last_serial?: string | null;
  last_issuer?: string | null;
  last_subject?: string | null;
  last_not_after?: string | null;
  days_remaining?: number | null;
  status: CertStatus | string;
  last_checked_at?: string | null;
  last_error?: string | null;
  created_at: string;
  updated_at: string;
}

export interface CertRadarScanSummary {
  workspace_id: string;
  checked_endpoints: number;
  evaluated_sources: number;
  ok: number;
  warning: number;
  critical: number;
  error: number;
  incidents_opened_or_updated: number;
  incidents_resolved: number;
}

export type DriftTargetKind = 'node' | 'cluster';
export type DriftStatus = 'in_sync' | 'drifted' | 'pending' | 'error';

export interface FimFileDigest {
  present: boolean;
  sha256?: string | null;
  uid?: number | null;
  gid?: number | null;
  mode_octal?: string | null;
  size_bytes?: number | null;
}

export interface HostBaselineSnapshotDto {
  kernel_release?: string;
  os_arch?: string;
  sysctl?: Record<string, string>;
  systemd_units?: Record<string, string>;
  docker_server_version?: string | null;
  docker_storage_driver?: string | null;
  docker_cgroup_driver?: string | null;
  fim_files?: Record<string, FimFileDigest>;
  wildcard_listeners?: string[];
  privileged_containers?: string[];
  [key: string]: unknown;
}

export const DRIFT_DIFF_CATEGORY = {
  FIM_TAMPER: 'fim_tamper',
  WILDCARD_PORT: 'wildcard_port',
  PRIVILEGED_CONTAINER: 'privileged_container',
  CONFIG_DRIFT: 'config_drift',
} as const;

export type DriftDiffCategory =
  (typeof DRIFT_DIFF_CATEGORY)[keyof typeof DRIFT_DIFF_CATEGORY];

export const DRIFT_DIFF_SEVERITY = {
  CRITICAL: 'critical',
  WARNING: 'warning',
} as const;

export type DriftDiffSeverity =
  (typeof DRIFT_DIFF_SEVERITY)[keyof typeof DRIFT_DIFF_SEVERITY];

export interface DriftDiffClassification {
  category: DriftDiffCategory;
  label: string;
  severity: DriftDiffSeverity;
}

export interface HidsBaselineSummary {
  hasAny: boolean;
  fimFileCount: number | null;
  wildcardListenerCount: number | null;
  privilegedContainerCount: number | null;
}

export interface DriftDiffEntry {
  path: string;
  expected: unknown;
  actual: unknown;
}

export interface DriftBaselineDto {
  id: string;
  workspace_id: string;
  target_kind: DriftTargetKind | string;
  node_id?: string | null;
  cluster_id?: string | null;
  target_name: string;
  baseline_sha256: string;
  baseline_json: HostBaselineSnapshotDto;
  last_observed_sha256?: string | null;
  last_observed_json?: HostBaselineSnapshotDto | null;
  last_diff_json?: DriftDiffEntry[] | null;
  drift_status: DriftStatus | string;
  last_error?: string | null;
  checked_at?: string | null;
  approved_by?: string | null;
  created_at: string;
  updated_at: string;
}

export interface CheckDriftRequest {
  target_kind: DriftTargetKind;
  target_id: string;
}

export interface AcceptDriftBaselineRequest {
  expected_observed_sha256?: string;
}

export interface RotateHostTokenRequest {
  grace_secs: number;
}

export interface RotateHostTokenResponse {
  node_id: string;
  workspace_id: string;
  agent_token: string;
  grace_secs: number;
  prev_token_expires_at: string;
  pushed_to_agent: boolean;
  push_message?: string | null;
}

export interface RevokePrevHostTokenResponse {
  node_id: string;
  revoked: boolean;
  had_prev_token: boolean;
}

export interface RotateApiKeyRequest {
  grace_secs: number;
  expires_at?: string | null;
}

export interface RotatedApiKeyResponse {
  id: string;
  rotated_from_id: string;
  label: string;
  api_key: string;
  workspace_id: string;
  max_role?: WorkspaceRole | null;
  allowed_cidrs?: string[] | null;
  grace_secs: number;
  grace_expires_at: string;
  expires_at: string;
  created_at: string;
}

export function validateCertEndpointName(rawName: string): string | null {
  const trimmed = rawName.trim();
  if (!trimmed) return 'Endpoint name is required.';
  if (trimmed.length > MAX_CERT_ENDPOINT_NAME_LEN) {
    return `Endpoint name must be at most ${MAX_CERT_ENDPOINT_NAME_LEN} characters.`;
  }
  if (/[\u0000-\u001f\u007f]/.test(trimmed)) {
    return 'Endpoint name cannot contain control characters.';
  }
  return null;
}

export function validateHttpsEndpointUrl(rawUrl: string): string | null {
  const trimmed = rawUrl.trim();
  if (!trimmed) return 'HTTPS endpoint URL is required.';
  if (!trimmed.startsWith('https://')) {
    return 'Endpoint URL must start with https://.';
  }
  if (trimmed.length > MAX_CERT_ENDPOINT_URL_LEN) {
    return `Endpoint URL must be <= ${MAX_CERT_ENDPOINT_URL_LEN} bytes.`;
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'https:' || !parsed.hostname) {
      return 'Endpoint URL must be a valid https:// URL.';
    }
  } catch {
    return 'Endpoint URL must be a valid https:// URL.';
  }
  return null;
}

export function validateGraceSecs(rawValue: number): string | null {
  if (
    !Number.isInteger(rawValue) ||
    rawValue < MIN_TOKEN_GRACE_SECS ||
    rawValue > MAX_TOKEN_GRACE_SECS
  ) {
    return `Grace window must be an integer between ${MIN_TOKEN_GRACE_SECS} and ${MAX_TOKEN_GRACE_SECS} seconds.`;
  }
  return null;
}

export function parseDriftDiffEntries(raw: unknown): DriftDiffEntry[] {
  if (!Array.isArray(raw)) return [];
  const entries: DriftDiffEntry[] = [];
  for (const item of raw) {
    if (item && typeof item === 'object' && 'path' in item) {
      const rec = item as { path?: unknown; expected?: unknown; actual?: unknown };
      if (typeof rec.path === 'string') {
        entries.push({
          path: rec.path,
          expected: rec.expected ?? null,
          actual: rec.actual ?? null,
        });
      }
    }
  }
  return entries;
}

export function classifyDriftDiffPath(path: string): DriftDiffClassification {
  const norm = path.trim();
  if (norm === 'fim_files' || norm.startsWith('fim_files.')) {
    return {
      category: DRIFT_DIFF_CATEGORY.FIM_TAMPER,
      label: 'Critical FIM Tamper',
      severity: DRIFT_DIFF_SEVERITY.CRITICAL,
    };
  }
  if (
    norm === 'wildcard_listeners' ||
    norm.startsWith('wildcard_listeners.') ||
    norm.startsWith('wildcard_listeners[')
  ) {
    return {
      category: DRIFT_DIFF_CATEGORY.WILDCARD_PORT,
      label: 'Wildcard Port Drift',
      severity: DRIFT_DIFF_SEVERITY.CRITICAL,
    };
  }
  if (
    norm === 'privileged_containers' ||
    norm.startsWith('privileged_containers.') ||
    norm.startsWith('privileged_containers[')
  ) {
    return {
      category: DRIFT_DIFF_CATEGORY.PRIVILEGED_CONTAINER,
      label: 'Privileged Container',
      severity: DRIFT_DIFF_SEVERITY.CRITICAL,
    };
  }
  return {
    category: DRIFT_DIFF_CATEGORY.CONFIG_DRIFT,
    label: 'Config Drift',
    severity: DRIFT_DIFF_SEVERITY.WARNING,
  };
}

export function extractHidsBaselineSummary(
  snapshot: HostBaselineSnapshotDto | null | undefined,
): HidsBaselineSummary {
  if (!snapshot || typeof snapshot !== 'object') {
    return {
      hasAny: false,
      fimFileCount: null,
      wildcardListenerCount: null,
      privilegedContainerCount: null,
    };
  }
  const fimFileCount =
    snapshot.fim_files && typeof snapshot.fim_files === 'object' && !Array.isArray(snapshot.fim_files)
      ? Object.keys(snapshot.fim_files).length
      : null;
  const wildcardListenerCount = Array.isArray(snapshot.wildcard_listeners)
    ? snapshot.wildcard_listeners.length
    : null;
  const privilegedContainerCount = Array.isArray(snapshot.privileged_containers)
    ? snapshot.privileged_containers.length
    : null;
  return {
    hasAny:
      fimFileCount !== null ||
      wildcardListenerCount !== null ||
      privilegedContainerCount !== null,
    fimFileCount,
    wildcardListenerCount,
    privilegedContainerCount,
  };
}

export function buildDriftAcceptApprovalPayload(
  baselineId: string,
  observedSha256: string,
): { baseline_id: string; observed_sha256: string } {
  return {
    baseline_id: baselineId,
    observed_sha256: observedSha256,
  };
}

export function buildDriftAcceptApprovalHelper(
  baselineId: string,
  observedSha256: string,
): ApprovalHelperBundle {
  return buildApprovalHelper(
    'drift.accept_baseline',
    baselineId,
    buildDriftAcceptApprovalPayload(baselineId, observedSha256),
  );
}

export function buildHostRotateTokenApprovalPayload(
  nodeId: string,
  graceSecs: number,
): { node_id: string; grace_secs: number } {
  return {
    node_id: nodeId,
    grace_secs: graceSecs,
  };
}

export function buildHostRotateTokenApprovalHelper(
  nodeId: string,
  graceSecs: number,
): ApprovalHelperBundle {
  return buildApprovalHelper(
    'host.rotate_token',
    nodeId,
    buildHostRotateTokenApprovalPayload(nodeId, graceSecs),
  );
}

export function buildApiKeyRotateApprovalPayload(
  apiKeyId: string,
  graceSecs: number,
  expiresAt?: string | null,
): { api_key_id: string; grace_secs: number; expires_at: string | null } {
  const cleanExp = expiresAt?.trim() ?? '';
  return {
    api_key_id: apiKeyId,
    grace_secs: graceSecs,
    expires_at: cleanExp ? formatChronoUtcRfc3339(cleanExp) : null,
  };
}

export function buildApiKeyRotateApprovalHelper(
  apiKeyId: string,
  graceSecs: number,
  expiresAt?: string | null,
): ApprovalHelperBundle {
  return buildApprovalHelper(
    'apikey.rotate',
    apiKeyId,
    buildApiKeyRotateApprovalPayload(apiKeyId, graceSecs, expiresAt),
  );
}

export async function listCertRadar(
  signal?: AbortSignal,
): Promise<ApiEnvelope<CertRadarListResponse>> {
  return apiClient.request<CertRadarListResponse>('/api/v1/alerts/certs', {
    method: 'GET',
    signal,
  });
}

export async function createCertEndpoint(
  payload: CreateCertEndpointRequest,
): Promise<ApiEnvelope<CertRadarEndpointDto>> {
  return apiClient.request<CertRadarEndpointDto>('/api/v1/alerts/certs/endpoints', {
    method: 'POST',
    body: JSON.stringify({
      name: payload.name.trim(),
      url: payload.url.trim(),
    }),
  });
}

export async function deleteCertEndpoint(
  id: string,
): Promise<ApiEnvelope<{ id: string; deleted: boolean }>> {
  return apiClient.request<{ id: string; deleted: boolean }>(
    `/api/v1/alerts/certs/endpoints/${encodeURIComponent(id)}`,
    { method: 'DELETE' },
  );
}

export async function scanCertRadar(): Promise<ApiEnvelope<CertRadarScanSummary>> {
  return apiClient.request<CertRadarScanSummary>('/api/v1/alerts/certs/scan', {
    method: 'POST',
  });
}

export async function listDriftBaselines(
  signal?: AbortSignal,
): Promise<ApiEnvelope<{ items: DriftBaselineDto[] }>> {
  return apiClient.request<{ items: DriftBaselineDto[] }>('/api/v1/hosts/drift', {
    method: 'GET',
    signal,
  });
}

export async function checkDrift(
  payload: CheckDriftRequest,
): Promise<ApiEnvelope<DriftBaselineDto>> {
  return apiClient.request<DriftBaselineDto>('/api/v1/hosts/drift/check', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function acceptDriftBaseline(
  id: string,
  payload: AcceptDriftBaselineRequest,
  stepUpToken?: string,
  approvalRequestId?: string,
): Promise<ApiEnvelope<DriftBaselineDto>> {
  return apiClient.request<DriftBaselineDto>(
    `/api/v1/hosts/drift/${encodeURIComponent(id)}/accept`,
    {
      method: 'POST',
      body: JSON.stringify(payload),
      stepUpToken,
      approvalRequestId,
      stepUpAction: 'drift.accept_baseline',
      stepUpTargetId: id,
      stepUpSummary: `Accept Drift Baseline (${id.slice(0, 8)})`,
    },
  );
}

export async function deleteDriftBaseline(
  id: string,
): Promise<ApiEnvelope<{ id: string; deleted: boolean }>> {
  return apiClient.request<{ id: string; deleted: boolean }>(
    `/api/v1/hosts/drift/${encodeURIComponent(id)}`,
    { method: 'DELETE' },
  );
}

export async function rotateHostToken(
  nodeId: string,
  graceSecs: number,
  stepUpToken?: string,
  approvalRequestId?: string,
): Promise<ApiEnvelope<RotateHostTokenResponse>> {
  return apiClient.request<RotateHostTokenResponse>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/rotate-token`,
    {
      method: 'POST',
      body: JSON.stringify({ grace_secs: graceSecs }),
      stepUpToken,
      approvalRequestId,
      stepUpAction: 'host.rotate_token',
      stepUpTargetId: nodeId,
      stepUpSummary: `Rotate Agent Token (${nodeId.slice(0, 8)})`,
    },
  );
}

export async function revokePrevHostToken(
  nodeId: string,
  stepUpToken?: string,
): Promise<ApiEnvelope<RevokePrevHostTokenResponse>> {
  return apiClient.request<RevokePrevHostTokenResponse>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/revoke-prev-token`,
    {
      method: 'POST',
      stepUpToken,
      stepUpAction: 'host.revoke_prev_token',
      stepUpTargetId: nodeId,
      stepUpSummary: `Cut Off Previous Agent Token (${nodeId.slice(0, 8)})`,
    },
  );
}

export async function rotateApiKey(
  keyId: string,
  payload: RotateApiKeyRequest,
  stepUpToken?: string,
  approvalRequestId?: string,
): Promise<ApiEnvelope<RotatedApiKeyResponse>> {
  const cleanExp = payload.expires_at?.trim() ?? '';
  const body: { grace_secs: number; expires_at?: string } = {
    grace_secs: payload.grace_secs,
  };
  if (cleanExp) {
    body.expires_at = formatChronoUtcRfc3339(cleanExp);
  }
  return apiClient.request<RotatedApiKeyResponse>(
    `/api/v1/auth/api-keys/${encodeURIComponent(keyId)}/rotate`,
    {
      method: 'POST',
      body: JSON.stringify(body),
      stepUpToken,
      approvalRequestId,
      stepUpAction: 'apikey.rotate',
      stepUpTargetId: keyId,
      stepUpSummary: `Rotate API Key (${keyId.slice(0, 8)})`,
    },
  );
}
