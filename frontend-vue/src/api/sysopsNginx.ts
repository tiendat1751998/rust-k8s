import { ApiError, apiClient, type ApiEnvelope } from '@/api/client';
import type { SysOpsMutationOptions } from '@/api/sysops';

export const ACTION_HOST_NGINX_MUTATE = 'host.nginx_mutate';

export const DEFAULT_NGINX_CLIENT_MAX_BODY_SIZE_MB = 64;
export const MIN_NGINX_CLIENT_MAX_BODY_SIZE_MB = 1;
export const MAX_NGINX_CLIENT_MAX_BODY_SIZE_MB = 1024;
export const MAX_NGINX_SERVER_NAMES = 16;
export const MIN_NGINX_RATE_LIMIT_RPS = 1;
export const MAX_NGINX_RATE_LIMIT_RPS = 100_000;
export const AGENT_ALLOW_CERTBOT_ENV = 'AGENT_ALLOW_CERTBOT';
export const MAX_NGINX_VHOST_BYTES = 256 * 1024;

export const NGINX_LAYOUT = {
  SITES_AVAILABLE: 'sites_available',
  CONF_D: 'conf_d',
} as const;

export type NginxVhostLayout =
  (typeof NGINX_LAYOUT)[keyof typeof NGINX_LAYOUT];

export const NGINX_CHANGE_KIND = {
  CREATE: 'create',
  UPDATE: 'update',
  ENABLE: 'enable',
  DISABLE: 'disable',
  DELETE: 'delete',
  ROLLBACK: 'rollback',
} as const;

export type NginxRevisionChangeKind =
  (typeof NGINX_CHANGE_KIND)[keyof typeof NGINX_CHANGE_KIND];

export const NGINX_STORED_REVISION_KIND = {
  APPLY: 'apply',
  ROLLBACK: 'rollback',
  DELETE: 'delete',
  SNAPSHOT: 'snapshot',
} as const;

export type NginxStoredRevisionKind =
  (typeof NGINX_STORED_REVISION_KIND)[keyof typeof NGINX_STORED_REVISION_KIND];

export const NGINX_CERT_HEALTH = {
  OK: 'ok',
  EXPIRING_SOON: 'expiring_soon',
  CRITICAL: 'critical',
  EXPIRED: 'expired',
  INVALID: 'invalid',
  MISSING: 'missing',
} as const;

export type NginxCertHealthStatus =
  (typeof NGINX_CERT_HEALTH)[keyof typeof NGINX_CERT_HEALTH];

export interface NginxCertStatusDto {
  cert_path: string;
  subject?: string | null;
  not_after?: string | null;
  days_remaining?: number | null;
  status: NginxCertHealthStatus;
}

export interface NginxVhostSummaryDto {
  name: string;
  layout: NginxVhostLayout;
  path: string;
  enabled: boolean;
  size_bytes: number;
  sha256: string;
  server_names: string[];
  listens: string[];
  proxy_passes: string[];
  ssl_certs: NginxCertStatusDto[];
  modified_at?: string | null;
}

export interface HostNginxSnapshot {
  checked_at: string;
  installed: boolean;
  active: boolean;
  version?: string | null;
  layout: NginxVhostLayout;
  vhosts: NginxVhostSummaryDto[];
  truncated: boolean;
}

export interface HostNginxVhostContentDto {
  name: string;
  layout: NginxVhostLayout;
  path: string;
  enabled: boolean;
  content: string;
  sha256: string;
  size_bytes: number;
  server_names: string[];
  listens: string[];
  proxy_passes: string[];
  ssl_certs: NginxCertStatusDto[];
}

export interface ApplyHostNginxVhostRequest {
  name: string;
  layout?: NginxVhostLayout | null;
  content: string;
  enabled: boolean;
  expected_sha256?: string | null;
}

export interface HostNginxVhostAppliedDto {
  name: string;
  layout: NginxVhostLayout;
  path: string;
  enabled: boolean;
  change_kind: NginxRevisionChangeKind;
  sha256: string;
  previous_sha256?: string | null;
  bytes_written: number;
  test_output: string;
  reloaded: boolean;
  applied_at: string;
}

export interface HostNginxVhostDeletedDto {
  name: string;
  layout: NginxVhostLayout;
  path: string;
  previous_sha256: string;
  test_output: string;
  reloaded: boolean;
  deleted_at: string;
}

export interface NginxVhostApplyResponse {
  revision_id: string;
  revision_num: number;
  revision_change_kind: NginxStoredRevisionKind;
  restored_from_revision_id?: string | null;
  applied: HostNginxVhostAppliedDto;
}

export interface NginxVhostDeleteResponse {
  revision_id: string;
  revision_num: number;
  snapshot_revision_id?: string | null;
  deleted: HostNginxVhostDeletedDto;
}

export interface NginxRevisionSummaryDto {
  id: string;
  workspace_id: string;
  node_id: string;
  layout: NginxVhostLayout;
  vhost_name: string;
  revision_num: number;
  change_kind: NginxStoredRevisionKind;
  enabled: boolean;
  content_sha256: string;
  actor_user_id?: string | null;
  restored_from_revision_id?: string | null;
  created_at: string;
  content_bytes: number;
}

export interface NginxRevisionDetailDto {
  id: string;
  workspace_id: string;
  node_id: string;
  layout: NginxVhostLayout;
  vhost_name: string;
  revision_num: number;
  change_kind: NginxStoredRevisionKind;
  enabled: boolean;
  content_sha256: string;
  actor_user_id?: string | null;
  restored_from_revision_id?: string | null;
  created_at: string;
  content_utf8: string;
}

export interface NginxConfigTestFailedDetails {
  name: string;
  layout: string;
  path: string;
  exit_code: number;
  nginx_test_stderr: string;
  rolled_back: boolean;
  restore_error: string | null;
}

export interface NginxReverseProxySpec {
  vhost_filename: string;
  server_names: string[];
  upstream_url: string;
  enable_websocket: boolean;
  client_max_body_size_mb: number;
  force_https_redirect: boolean;
  enable_tls: boolean;
  ssl_cert_path?: string | null;
  ssl_key_path?: string | null;
  extra_security_headers: boolean;
  rate_limit_rps?: number | null;
}

export interface NginxWizardPreviewResponse {
  vhost_filename: string;
  rendered_config?: string;
  content?: string;
  sha256?: string;
}

export type NginxWizardApplyRequest = NginxReverseProxySpec;

export interface IssueNginxTlsCertRequest {
  domain: string;
  email: string;
  staging: boolean;
}

export interface IssueNginxTlsCertResult {
  domain: string;
  cert_path: string;
  key_path: string;
  output: string;
  renewed: boolean;
}

const IPV4_RE =
  /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;

const RESERVED_LOCAL_TLDS = new Set([
  'localhost',
  'localdomain',
  'local',
  'internal',
  'arpa',
  'invalid',
  'test',
]);

export function extractNginxTestFailure(err: unknown): NginxConfigTestFailedDetails | null {
  if (!(err instanceof ApiError) || !err.details || typeof err.details !== 'object') {
    return null;
  }
  const d = err.details;
  if (typeof d.nginx_test_stderr !== 'string') {
    return null;
  }
  return {
    name: typeof d.name === 'string' ? d.name : '',
    layout: typeof d.layout === 'string' ? d.layout : '',
    path: typeof d.path === 'string' ? d.path : '',
    exit_code: typeof d.exit_code === 'number' ? d.exit_code : 1,
    nginx_test_stderr: d.nginx_test_stderr,
    rolled_back: Boolean(d.rolled_back),
    restore_error: typeof d.restore_error === 'string' ? d.restore_error : null,
  };
}

export function validateNginxVhostForLayoutClient(
  name: string,
  layout?: NginxVhostLayout | null,
): string | null {
  const trimmed = name.trim();
  if (
    !trimmed ||
    trimmed.length > 128 ||
    trimmed.startsWith('.') ||
    trimmed.includes('..') ||
    trimmed.includes('/') ||
    trimmed.includes('\\') ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(trimmed)
  ) {
    return 'Vhost name must start with alphanumeric and use only letters, digits, ., _, or -.';
  }
  if (layout === NGINX_LAYOUT.CONF_D && !trimmed.endsWith('.conf')) {
    return 'Nginx conf.d vhost files must end with .conf.';
  }
  return null;
}

export function validateRfcFqdnClient(raw: string): string | null {
  const val = raw.trim();
  if (
    !val ||
    val.length > 253 ||
    val.startsWith('-') ||
    val.endsWith('-') ||
    val.startsWith('.') ||
    val.endsWith('.') ||
    !val.includes('.') ||
    /[\s\x00-\x1f\x7f]/.test(val) ||
    IPV4_RE.test(val) ||
    val.includes(':')
  ) {
    return `Invalid public FQDN "${raw}".`;
  }
  const labels = val.split('.');
  for (const label of labels) {
    if (
      !label ||
      label.length > 63 ||
      !/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(label) ||
      label.toLowerCase().startsWith('xn--')
    ) {
      return `Invalid DNS label "${label}" in "${raw}".`;
    }
  }
  const tld = labels[labels.length - 1]?.toLowerCase() ?? '';
  if (tld.length < 2 || /^\d+$/.test(tld) || RESERVED_LOCAL_TLDS.has(tld)) {
    return `Invalid or reserved top-level domain ".${tld}" in "${raw}".`;
  }
  return null;
}

export function validateNginxServerNameClient(raw: string): string | null {
  const val = raw.trim();
  if (val.startsWith('*.')) {
    return validateRfcFqdnClient(val.slice(2));
  }
  return validateRfcFqdnClient(val);
}

export function validateNginxUpstreamUrlClient(raw: string): string | null {
  const val = raw.trim();
  if (!val) return 'Upstream URL is required.';
  if (/[\s;{}#'"\x00-\x1f\x7f]/.test(val)) {
    return 'Upstream URL contains forbidden characters.';
  }
  if (!/^https?:\/\/[^/\s]+/i.test(val)) {
    return 'Upstream URL must start with http:// or https://.';
  }
  try {
    const parsed = new URL(val);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return 'Upstream URL must use http:// or https://.';
    }
    if (!parsed.hostname) return 'Upstream URL requires a host.';
  } catch {
    return 'Upstream URL is not a valid URL.';
  }
  return null;
}

export function validateCertbotEmailClient(raw: string): string | null {
  const val = raw.trim();
  if (val.length < 3 || val.length > 254 || val.startsWith('-') || /[\s\x00-\x1f\x7f]/.test(val)) {
    return 'Enter a valid contact email address.';
  }
  const parts = val.split('@');
  if (parts.length !== 2) return 'Contact email must contain exactly one "@".';
  const [local, domain] = parts;
  if (
    !local ||
    local.length > 64 ||
    local.startsWith('.') ||
    local.startsWith('-') ||
    local.endsWith('.') ||
    local.includes('..') ||
    !/^[A-Za-z0-9._+-]+$/.test(local)
  ) {
    return 'Contact email local part contains invalid characters.';
  }
  return validateRfcFqdnClient(domain);
}

export function isCertbotDisabledError(err: unknown): boolean {
  if (!(err instanceof ApiError)) return false;
  if (err.status !== 403 && err.code !== 'FORBIDDEN') return false;
  const msg = err.message.toLowerCase();
  return msg.includes('agent_allow_certbot') || msg.includes('certbot');
}

export function buildNginxApplyApprovalPayload(
  nodeId: string,
  opts: {
    name: string;
    layout?: NginxVhostLayout | null;
    enabled: boolean;
    contentSha256: string;
    expectedSha256?: string | null;
  },
): Record<string, unknown> {
  return {
    op: 'apply',
    node_id: nodeId,
    name: opts.name.trim(),
    layout: opts.layout ?? null,
    enabled: Boolean(opts.enabled),
    content_sha256: opts.contentSha256,
    expected_sha256: opts.expectedSha256?.trim() || null,
  };
}

export function buildNginxDeleteApprovalPayload(
  nodeId: string,
  name: string,
  layout: NginxVhostLayout,
  expectedSha256?: string | null,
): Record<string, unknown> {
  return {
    op: 'delete',
    node_id: nodeId,
    name: name.trim(),
    layout,
    expected_sha256: expectedSha256?.trim() || null,
  };
}

export function buildNginxRollbackApprovalPayload(
  nodeId: string,
  opts: {
    revisionId: string;
    vhostName: string;
    layout: NginxVhostLayout;
    contentSha256: string;
  },
): Record<string, unknown> {
  return {
    op: 'rollback',
    node_id: nodeId,
    revision_id: opts.revisionId.trim(),
    vhost_name: opts.vhostName.trim(),
    layout: opts.layout,
    content_sha256: opts.contentSha256.trim(),
  };
}

export function buildNginxWizardApplyApprovalPayload(
  nodeId: string,
  spec: NginxReverseProxySpec,
  contentSha256: string,
): Record<string, unknown> {
  return {
    op: 'wizard_apply',
    node_id: nodeId,
    name: spec.vhost_filename.trim(),
    server_names: spec.server_names.map((s) => s.trim()).filter(Boolean),
    upstream_url: spec.upstream_url.trim(),
    enable_tls: Boolean(spec.enable_tls),
    content_sha256: contentSha256.trim(),
  };
}

export function buildNginxCertbotApprovalPayload(
  nodeId: string,
  req: IssueNginxTlsCertRequest,
): Record<string, unknown> {
  return {
    op: 'certbot_issue',
    node_id: nodeId,
    domain: req.domain.trim().toLowerCase(),
    email: req.email.trim(),
    staging: Boolean(req.staging),
  };
}

function buildNginxWizardBody(spec: NginxReverseProxySpec): NginxReverseProxySpec {
  return {
    vhost_filename: spec.vhost_filename.trim(),
    server_names: spec.server_names.map((s) => s.trim()).filter(Boolean),
    upstream_url: spec.upstream_url.trim(),
    enable_websocket: Boolean(spec.enable_websocket),
    client_max_body_size_mb: Math.trunc(spec.client_max_body_size_mb),
    force_https_redirect: Boolean(spec.enable_tls && spec.force_https_redirect),
    enable_tls: Boolean(spec.enable_tls),
    ...(spec.ssl_cert_path?.trim() ? { ssl_cert_path: spec.ssl_cert_path.trim() } : {}),
    ...(spec.ssl_key_path?.trim() ? { ssl_key_path: spec.ssl_key_path.trim() } : {}),
    extra_security_headers: Boolean(spec.extra_security_headers),
    ...(spec.rate_limit_rps !== undefined && spec.rate_limit_rps !== null
      ? { rate_limit_rps: Math.trunc(spec.rate_limit_rps) }
      : {}),
  };
}

export async function inspectHostNginx(
  nodeId: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<HostNginxSnapshot>> {
  return apiClient.request<HostNginxSnapshot>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/nginx`,
    { method: 'GET', signal },
  );
}

export async function readHostNginxVhost(
  nodeId: string,
  layout: NginxVhostLayout,
  name: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<HostNginxVhostContentDto>> {
  return apiClient.request<HostNginxVhostContentDto>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/nginx/vhosts/${encodeURIComponent(layout)}/${encodeURIComponent(name)}`,
    { method: 'GET', signal },
  );
}

export async function applyHostNginxVhost(
  nodeId: string,
  req: ApplyHostNginxVhostRequest,
  opts?: SysOpsMutationOptions,
): Promise<ApiEnvelope<NginxVhostApplyResponse>> {
  const expected = req.expected_sha256?.trim();
  const body: Record<string, unknown> = {
    name: req.name.trim(),
    content: req.content,
    enabled: Boolean(req.enabled),
    ...(req.layout ? { layout: req.layout } : {}),
    ...(expected ? { expected_sha256: expected } : {}),
  };
  return apiClient.request<NginxVhostApplyResponse>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/nginx/vhosts`,
    {
      method: 'PUT',
      body: JSON.stringify(body),
      signal: opts?.signal,
      stepUpToken: opts?.stepUpToken,
      approvalRequestId: opts?.approvalRequestId?.trim() || undefined,
      stepUpAction: ACTION_HOST_NGINX_MUTATE,
      stepUpTargetId: nodeId,
      stepUpSummary: `Apply Nginx Vhost (${req.name.trim()})`,
    },
  );
}

export async function deleteHostNginxVhost(
  nodeId: string,
  layout: NginxVhostLayout,
  name: string,
  expectedSha256?: string | null,
  opts?: SysOpsMutationOptions,
): Promise<ApiEnvelope<NginxVhostDeleteResponse>> {
  const params = new URLSearchParams();
  const expected = expectedSha256?.trim();
  if (expected) params.set('expected_sha256', expected);
  const qs = params.toString();
  return apiClient.request<NginxVhostDeleteResponse>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/nginx/vhosts/${encodeURIComponent(layout)}/${encodeURIComponent(name)}${qs ? `?${qs}` : ''}`,
    {
      method: 'DELETE',
      signal: opts?.signal,
      stepUpToken: opts?.stepUpToken,
      approvalRequestId: opts?.approvalRequestId?.trim() || undefined,
      stepUpAction: ACTION_HOST_NGINX_MUTATE,
      stepUpTargetId: nodeId,
      stepUpSummary: `Delete Nginx Vhost (${name})`,
    },
  );
}

export async function listHostNginxRevisions(
  nodeId: string,
  filter?: { vhost_name?: string; layout?: NginxVhostLayout; limit?: number },
  signal?: AbortSignal,
): Promise<ApiEnvelope<NginxRevisionSummaryDto[]>> {
  const params = new URLSearchParams();
  if (filter?.vhost_name?.trim()) params.set('vhost_name', filter.vhost_name.trim());
  if (filter?.layout) params.set('layout', filter.layout);
  if (filter?.limit !== undefined) {
    params.set('limit', String(Math.min(100, Math.max(1, Math.trunc(filter.limit)))));
  }
  const qs = params.toString();
  return apiClient.request<NginxRevisionSummaryDto[]>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/nginx/revisions${qs ? `?${qs}` : ''}`,
    { method: 'GET', signal },
  );
}

export async function getHostNginxRevision(
  nodeId: string,
  revisionId: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<NginxRevisionDetailDto>> {
  return apiClient.request<NginxRevisionDetailDto>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/nginx/revisions/${encodeURIComponent(revisionId)}`,
    { method: 'GET', signal },
  );
}

export async function rollbackHostNginxRevision(
  nodeId: string,
  revisionId: string,
  expectedSha256?: string | null,
  opts?: SysOpsMutationOptions,
): Promise<ApiEnvelope<NginxVhostApplyResponse>> {
  const expected = expectedSha256?.trim();
  const body = expected ? JSON.stringify({ expected_sha256: expected }) : undefined;
  return apiClient.request<NginxVhostApplyResponse>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/nginx/revisions/${encodeURIComponent(revisionId)}/rollback`,
    {
      method: 'POST',
      body,
      signal: opts?.signal,
      stepUpToken: opts?.stepUpToken,
      approvalRequestId: opts?.approvalRequestId?.trim() || undefined,
      stepUpAction: ACTION_HOST_NGINX_MUTATE,
      stepUpTargetId: nodeId,
      stepUpSummary: `Rollback Nginx Revision (${revisionId.slice(0, 8)})`,
    },
  );
}

export async function previewHostNginxWizard(
  nodeId: string,
  spec: NginxReverseProxySpec,
  signal?: AbortSignal,
): Promise<ApiEnvelope<NginxWizardPreviewResponse>> {
  const body = buildNginxWizardBody(spec);
  return apiClient.request<NginxWizardPreviewResponse>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/nginx/wizard/preview`,
    {
      method: 'POST',
      body: JSON.stringify(body),
      signal,
    },
  );
}

export async function applyHostNginxWizard(
  nodeId: string,
  req: NginxReverseProxySpec,
  opts?: SysOpsMutationOptions,
): Promise<ApiEnvelope<NginxVhostApplyResponse>> {
  const body = buildNginxWizardBody(req);
  return apiClient.request<NginxVhostApplyResponse>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/nginx/wizard/apply`,
    {
      method: 'POST',
      body: JSON.stringify(body),
      signal: opts?.signal,
      stepUpToken: opts?.stepUpToken,
      approvalRequestId: opts?.approvalRequestId?.trim() || undefined,
      stepUpAction: ACTION_HOST_NGINX_MUTATE,
      stepUpTargetId: nodeId,
      stepUpSummary: `Apply Nginx Proxy Wizard (${body.vhost_filename})`,
    },
  );
}

export async function issueHostNginxCertbot(
  nodeId: string,
  req: IssueNginxTlsCertRequest,
  opts?: SysOpsMutationOptions,
): Promise<ApiEnvelope<IssueNginxTlsCertResult>> {
  const domain = req.domain.trim().toLowerCase();
  const body: IssueNginxTlsCertRequest = {
    domain,
    email: req.email.trim(),
    staging: Boolean(req.staging),
  };
  return apiClient.request<IssueNginxTlsCertResult>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/nginx/certbot`,
    {
      method: 'POST',
      body: JSON.stringify(body),
      signal: opts?.signal,
      stepUpToken: opts?.stepUpToken,
      approvalRequestId: opts?.approvalRequestId?.trim() || undefined,
      stepUpAction: ACTION_HOST_NGINX_MUTATE,
      stepUpTargetId: nodeId,
      stepUpSummary: `Issue TLS Certificate via Certbot (${domain})`,
    },
  );
}
