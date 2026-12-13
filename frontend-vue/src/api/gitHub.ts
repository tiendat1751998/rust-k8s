import { apiClient, type ApiEnvelope, type RequestOptions } from '@/api/client';

const enc = encodeURIComponent;

export const GIT_PROVIDER_KIND = {
  GITHUB: 'github',
  GITLAB: 'gitlab',
  GITEA: 'gitea',
} as const;
export type GitProviderKind = (typeof GIT_PROVIDER_KIND)[keyof typeof GIT_PROVIDER_KIND];

export const GIT_DELIVERY_STATUS = {
  RECEIVED: 'received',
  MATCHED: 'matched',
  DEPLOY_QUEUED: 'deploy_queued',
  APPROVAL_PENDING: 'approval_pending',
  IGNORED: 'ignored',
  DUPLICATE: 'duplicate',
  FAILED: 'failed',
} as const;
export type GitDeliveryStatus = (typeof GIT_DELIVERY_STATUS)[keyof typeof GIT_DELIVERY_STATUS];

export const GIT_PR_STATE = {
  OPEN: 'open',
  CLOSED: 'closed',
  MERGED: 'merged',
  ALL: 'all',
} as const;
export type GitPrState = (typeof GIT_PR_STATE)[keyof typeof GIT_PR_STATE];
export type GitPullRequestState =
  | typeof GIT_PR_STATE.OPEN
  | typeof GIT_PR_STATE.CLOSED
  | typeof GIT_PR_STATE.MERGED;

export const GIT_TRACEABILITY_SYNC_STATE = {
  IN_SYNC: 'in_sync',
  BEHIND: 'behind',
  DEPLOYING: 'deploying',
  FAILED: 'failed',
  NEVER_DEPLOYED: 'never_deployed',
  UNLINKED: 'unlinked',
} as const;
export type GitTraceabilitySyncState =
  (typeof GIT_TRACEABILITY_SYNC_STATE)[keyof typeof GIT_TRACEABILITY_SYNC_STATE];

export const ACTION_GIT_PROVIDER_MUTATE = 'git_provider.mutate' as const;
export const ACTION_GIT_PROVIDER_DELETE = 'git_provider.delete' as const;

export const DEFAULT_GITHUB_API_BASE_URL = 'https://api.github.com'; // hardcode-allow: standard public GitHub REST API base URL
export const DEFAULT_GITLAB_API_BASE_URL = 'https://gitlab.com/api/v4'; // hardcode-allow: standard public GitLab REST API base URL
export const DEFAULT_GIT_WEBHOOK_EVENTS: readonly string[] = ['pull_request', 'push'];
export const AVAILABLE_GIT_WEBHOOK_EVENTS: readonly string[] = [
  'push',
  'pull_request',
  'release',
  'deployment',
];

const REPO_SEGMENT_RE = /^[A-Za-z0-9._-]+$/;
const REPO_FORBIDDEN_CHARS_RE = /[?#%@\\\s]/;
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const MAX_REPO_FULL_NAME_LEN = 256;
const MIN_REPO_SEGMENTS = 2;
const MAX_REPO_SEGMENTS = 6;
export const MIN_GIT_WEBHOOK_SECRET_LEN = 16;
export const MAX_GIT_WEBHOOK_SECRET_LEN = 256;

export interface GitProviderDto {
  id: string;
  workspace_id: string;
  name: string;
  provider_kind: GitProviderKind;
  api_base_url: string;
  account_login: string | null;
  has_auth_token: boolean;
  auth_token_key_version: number;
  webhook_secret_key_version: number;
  webhook_ingest_path: string;
  last_verified_at: string | null;
  last_error: string | null;
  created_by: string | null;
  created_at: string;
  updated_at: string;
  webhook_secret?: string;
}

export interface CreateGitProviderRequest {
  name: string;
  provider_kind: GitProviderKind;
  api_base_url?: string | null;
  auth_token: string;
  webhook_secret?: string | null;
}

export interface UpdateGitProviderRequest {
  name?: string | null;
  api_base_url?: string | null;
  auth_token?: string | null;
  rotate_webhook_secret?: boolean;
  webhook_secret?: string | null;
}

export interface VerifyGitProviderResponse {
  provider_id: string;
  reachable: boolean;
  account_login: string | null;
  latency_ms: number;
  verified_at: string;
  error: string | null;
}

export interface GitCursorListResponse<T> {
  items: T[];
  next_cursor: string | null;
}

export interface GitPagedListResponse<T> {
  items: T[];
  page: number;
  per_page: number;
  has_more: boolean;
}

export interface GitRepoDto {
  id: string;
  full_name: string;
  name: string;
  default_branch: string;
  private: boolean;
  html_url: string;
  clone_url: string;
  description: string | null;
  updated_at: string | null;
}

export interface GitBranchDto {
  name: string;
  commit_sha: string;
  protected: boolean;
}

export interface GitCommitDto {
  sha: string;
  short_sha: string;
  message: string;
  author_name: string | null;
  author_login: string | null;
  committed_at: string | null;
  html_url: string | null;
}

export interface GitPullRequestDto {
  number: number;
  title: string;
  state: GitPullRequestState;
  author_login: string | null;
  head_branch: string;
  head_sha: string | null;
  base_branch: string;
  draft: boolean;
  html_url: string | null;
  created_at: string | null;
  updated_at: string | null;
}

export interface RegisterGitWebhookRequest {
  repo_full_name: string;
  events?: string[] | null;
  active?: boolean | null;
}

export interface RegisterGitWebhookResponse {
  provider_id: string;
  repo_full_name: string;
  remote_hook_id: string;
  callback_url: string;
  events: string[];
  active: boolean;
  already_existed: boolean;
}

export interface GitWebhookDeliveryDto {
  id: string;
  workspace_id: string;
  provider_id: string;
  external_delivery_id: string | null;
  event_kind: string;
  repo_full_name: string | null;
  ref_name: string | null;
  commit_sha: string | null;
  actor_login: string | null;
  signature_valid: boolean;
  linked_deploy_app_id: string | null;
  linked_release_id: string | null;
  status: GitDeliveryStatus;
  payload_summary_json: Record<string, unknown>;
  received_at: string;
}

export interface GitTraceabilityReleaseDto {
  id: string;
  status: string;
  commit_sha: string | null;
  branch: string | null;
  target_slot: string | null;
  triggered_by: string | null;
  triggered_by_email: string | null;
  started_at: string;
  finished_at: string | null;
}

export interface GitTraceabilityRowDto {
  app_id: string;
  app_name: string;
  node_id: string | null;
  cluster_id: string | null;
  branch: string;
  auto_deploy: boolean;
  active_slot: string | null;
  git_provider_id: string | null;
  git_provider_name: string | null;
  provider_kind: GitProviderKind | null;
  repo_full_name: string | null;
  latest_delivery_id: string | null;
  latest_delivery_commit_sha: string | null;
  latest_delivery_actor: string | null;
  latest_delivery_at: string | null;
  latest_release: GitTraceabilityReleaseDto | null;
  recent_releases: GitTraceabilityReleaseDto[];
  sync_state: GitTraceabilitySyncState;
}

export interface GitHubCallOptions {
  stepUpToken?: string;
  approvalRequestId?: string;
  signal?: AbortSignal;
}

function cmpAscii(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function resolveGitProviderApiBaseUrl(
  kind: GitProviderKind,
  raw?: string | null,
): string {
  const cleaned = (raw ?? '').trim().replace(/\/+$/, '');
  if (cleaned) return cleaned;
  if (kind === GIT_PROVIDER_KIND.GITHUB) return DEFAULT_GITHUB_API_BASE_URL;
  if (kind === GIT_PROVIDER_KIND.GITLAB) return DEFAULT_GITLAB_API_BASE_URL;
  return '';
}

export function extractUrlOrigin(raw: string | null | undefined): string | null {
  const cleaned = (raw ?? '').trim();
  if (!cleaned) return null;
  try {
    const parsed = new URL(cleaned);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return null;
    }
    return parsed.origin.toLowerCase();
  } catch {
    return null;
  }
}

export function safeExternalHttpUrl(raw: string | null | undefined): string | null {
  const cleaned = (raw ?? '').trim();
  if (!cleaned) return null;
  try {
    const parsed = new URL(cleaned);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return null;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

export function validateOptionalWebhookSecret(raw?: string | null): string | null {
  const trimmed = (raw ?? '').trim();
  if (!trimmed) return null;
  if (
    trimmed.length < MIN_GIT_WEBHOOK_SECRET_LEN ||
    trimmed.length > MAX_GIT_WEBHOOK_SECRET_LEN ||
    CONTROL_CHAR_RE.test(trimmed)
  ) {
    return `Webhook signing secret must be ${MIN_GIT_WEBHOOK_SECRET_LEN}–${MAX_GIT_WEBHOOK_SECRET_LEN} printable characters (or leave blank to auto-generate).`;
  }
  return null;
}

export function validateRepoFullName(
  raw: string,
  providerKind?: GitProviderKind | null,
): string | null {
  const trimmed = raw.trim();
  if (!trimmed) {
    return 'Repository full name is required (e.g. owner/repo).';
  }
  if (trimmed.length > MAX_REPO_FULL_NAME_LEN) {
    return `Repository full name must be at most ${MAX_REPO_FULL_NAME_LEN} characters.`;
  }
  if (trimmed.includes('..') || REPO_FORBIDDEN_CHARS_RE.test(trimmed)) {
    return 'Repository full name contains invalid characters (no "..", "?", "#", "%", "@", "\\", or whitespace).';
  }
  const segments = trimmed.split('/');
  const maxSegments =
    providerKind === GIT_PROVIDER_KIND.GITHUB || providerKind === GIT_PROVIDER_KIND.GITEA
      ? MIN_REPO_SEGMENTS
      : MAX_REPO_SEGMENTS;
  if (segments.length < MIN_REPO_SEGMENTS || segments.length > maxSegments) {
    return maxSegments === MIN_REPO_SEGMENTS
      ? 'Repository full name must be strictly two segments (owner/repo) for GitHub and Gitea.'
      : `Repository full name must contain ${MIN_REPO_SEGMENTS} to ${MAX_REPO_SEGMENTS} slash-separated segments (e.g. owner/repo).`;
  }
  for (const seg of segments) {
    if (!seg || seg === '.' || !REPO_SEGMENT_RE.test(seg)) {
      return 'Each repository path segment must match ^[A-Za-z0-9._-]+$ and cannot be "." or "..".';
    }
  }
  return null;
}

export function normalizeWebhookEvents(events?: readonly string[] | null): string[] {
  if (!events || events.length === 0) {
    return [...DEFAULT_GIT_WEBHOOK_EVENTS];
  }
  const normalized = Array.from(
    new Set(events.map((ev) => ev.trim().toLowerCase()).filter((ev) => ev.length > 0)),
  ).sort(cmpAscii);
  return normalized.length > 0 ? normalized : [...DEFAULT_GIT_WEBHOOK_EVENTS];
}

export async function sha256Hex(raw: string): Promise<string> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('WebCrypto SHA-256 is unavailable in this browser context.');
  }
  const bytes = new TextEncoder().encode(raw);
  const digest = await subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function buildGitWebhookIngestUrl(origin: string, ingestPath: string): string {
  const cleanOrigin = origin.trim().replace(/\/+$/, '');
  const cleanPath = ingestPath.trim();
  if (!cleanPath) return '';
  if (!cleanOrigin) return cleanPath;
  return cleanPath.startsWith('/') ? `${cleanOrigin}${cleanPath}` : `${cleanOrigin}/${cleanPath}`;
}

export async function buildGitProviderCreateApprovalPayload(input: {
  name: string;
  provider_kind: GitProviderKind;
  api_base_url?: string | null;
  auth_token: string;
  webhook_secret?: string | null;
}): Promise<{
  api_base_url: string;
  auth_token_sha256: string;
  name: string;
  op: 'create';
  provider_kind: GitProviderKind;
  webhook_secret_sha256: string | null;
}> {
  const resolvedUrl = resolveGitProviderApiBaseUrl(input.provider_kind, input.api_base_url);
  const tokenHash = await sha256Hex(input.auth_token.trim());
  const cleanWhSecret = input.webhook_secret?.trim() || '';
  const webhookSecretHash = cleanWhSecret ? await sha256Hex(cleanWhSecret) : null;
  return {
    api_base_url: resolvedUrl,
    auth_token_sha256: tokenHash,
    name: input.name.trim(),
    op: 'create',
    provider_kind: input.provider_kind,
    webhook_secret_sha256: webhookSecretHash,
  };
}

export async function buildGitProviderUpdateApprovalPayload(input: {
  provider_id: string;
  provider_kind: GitProviderKind;
  existing_name: string;
  existing_api_base_url: string;
  name?: string | null;
  api_base_url?: string | null;
  auth_token?: string | null;
  rotate_webhook_secret?: boolean;
  webhook_secret?: string | null;
}): Promise<{
  api_base_url: string;
  auth_token_sha256: string | null;
  name: string;
  op: 'update';
  provider_id: string;
  webhook_secret_rotated: boolean;
  webhook_secret_sha256: string | null;
}> {
  const effectiveName = input.name?.trim() || input.existing_name.trim();
  const effectiveUrl = resolveGitProviderApiBaseUrl(
    input.provider_kind,
    input.api_base_url?.trim() ? input.api_base_url : input.existing_api_base_url,
  );
  const cleanToken = input.auth_token?.trim() || '';
  const tokenHash = cleanToken ? await sha256Hex(cleanToken) : null;
  const cleanWhSecret =
    input.rotate_webhook_secret === false ? '' : (input.webhook_secret?.trim() || '');
  const webhookSecretRotated =
    input.rotate_webhook_secret === false
      ? false
      : Boolean(input.rotate_webhook_secret || cleanWhSecret.length > 0);
  const webhookSecretHash =
    webhookSecretRotated && cleanWhSecret ? await sha256Hex(cleanWhSecret) : null;
  return {
    api_base_url: effectiveUrl,
    auth_token_sha256: tokenHash,
    name: effectiveName,
    op: 'update',
    provider_id: input.provider_id.trim(),
    webhook_secret_rotated: webhookSecretRotated,
    webhook_secret_sha256: webhookSecretHash,
  };
}

export function buildGitProviderDeleteApprovalPayload(input: {
  provider_id: string;
  name: string;
}): {
  name: string;
  op: 'delete';
  provider_id: string;
} {
  return {
    name: input.name.trim(),
    op: 'delete',
    provider_id: input.provider_id.trim(),
  };
}

export function buildGitWebhookRegisterApprovalPayload(input: {
  provider_id: string;
  repo_full_name: string;
  events?: readonly string[] | null;
  active?: boolean | null;
}): {
  active: boolean;
  events: string[];
  op: 'register_webhook';
  provider_id: string;
  repo_full_name: string;
} {
  return {
    active: input.active ?? true,
    events: normalizeWebhookEvents(input.events),
    op: 'register_webhook',
    provider_id: input.provider_id.trim(),
    repo_full_name: input.repo_full_name.trim(),
  };
}

export function gitProviderKindLabel(kind: GitProviderKind | null | undefined): string {
  switch (kind) {
    case GIT_PROVIDER_KIND.GITHUB:
      return 'GitHub';
    case GIT_PROVIDER_KIND.GITLAB:
      return 'GitLab';
    case GIT_PROVIDER_KIND.GITEA:
      return 'Gitea';
    default:
      return 'Git';
  }
}

export function gitProviderKindBadgeClass(kind: GitProviderKind | null | undefined): string {
  switch (kind) {
    case GIT_PROVIDER_KIND.GITHUB:
      return 'badge-sky';
    case GIT_PROVIDER_KIND.GITLAB:
      return 'badge-amber';
    case GIT_PROVIDER_KIND.GITEA:
      return 'badge-teal';
    default:
      return 'badge-neutral';
  }
}

export function gitDeliveryStatusLabel(status: GitDeliveryStatus): string {
  switch (status) {
    case GIT_DELIVERY_STATUS.RECEIVED:
      return 'Received';
    case GIT_DELIVERY_STATUS.MATCHED:
      return 'Matched';
    case GIT_DELIVERY_STATUS.DEPLOY_QUEUED:
      return 'Deploy Queued';
    case GIT_DELIVERY_STATUS.APPROVAL_PENDING:
      return 'Approval Pending';
    case GIT_DELIVERY_STATUS.IGNORED:
      return 'Ignored';
    case GIT_DELIVERY_STATUS.DUPLICATE:
      return 'Duplicate';
    case GIT_DELIVERY_STATUS.FAILED:
      return 'Failed';
    default:
      return status;
  }
}

export function gitDeliveryStatusBadgeClass(status: GitDeliveryStatus): string {
  switch (status) {
    case GIT_DELIVERY_STATUS.DEPLOY_QUEUED:
    case GIT_DELIVERY_STATUS.MATCHED:
      return 'badge-emerald';
    case GIT_DELIVERY_STATUS.APPROVAL_PENDING:
    case GIT_DELIVERY_STATUS.RECEIVED:
      return 'badge-amber';
    case GIT_DELIVERY_STATUS.FAILED:
      return 'badge-rose';
    default:
      return 'badge-neutral';
  }
}

export function gitPrStateLabel(state: GitPrState): string {
  switch (state) {
    case GIT_PR_STATE.OPEN:
      return 'Open';
    case GIT_PR_STATE.MERGED:
      return 'Merged';
    case GIT_PR_STATE.CLOSED:
      return 'Closed';
    default:
      return 'All';
  }
}

export function gitPrStateBadgeClass(state: GitPullRequestState): string {
  switch (state) {
    case GIT_PR_STATE.OPEN:
      return 'badge-emerald';
    case GIT_PR_STATE.MERGED:
      return 'badge-sky';
    default:
      return 'badge-neutral';
  }
}

export function gitSyncStateLabel(state: GitTraceabilitySyncState): string {
  switch (state) {
    case GIT_TRACEABILITY_SYNC_STATE.IN_SYNC:
      return 'In Sync';
    case GIT_TRACEABILITY_SYNC_STATE.BEHIND:
      return 'Behind';
    case GIT_TRACEABILITY_SYNC_STATE.DEPLOYING:
      return 'Deploying';
    case GIT_TRACEABILITY_SYNC_STATE.FAILED:
      return 'Failed';
    case GIT_TRACEABILITY_SYNC_STATE.NEVER_DEPLOYED:
      return 'Never Deployed';
    case GIT_TRACEABILITY_SYNC_STATE.UNLINKED:
      return 'Unlinked';
    default:
      return state;
  }
}

export function gitSyncStateBadgeClass(state: GitTraceabilitySyncState): string {
  switch (state) {
    case GIT_TRACEABILITY_SYNC_STATE.IN_SYNC:
      return 'badge-emerald';
    case GIT_TRACEABILITY_SYNC_STATE.BEHIND:
      return 'badge-amber';
    case GIT_TRACEABILITY_SYNC_STATE.DEPLOYING:
      return 'badge-sky';
    case GIT_TRACEABILITY_SYNC_STATE.FAILED:
      return 'badge-rose';
    default:
      return 'badge-neutral';
  }
}

function buildGovernanceRequestOpts(
  method: 'POST' | 'PUT' | 'DELETE',
  body: unknown,
  opts: GitHubCallOptions | undefined,
  stepUpMeta: { action: string; targetId?: string; summary: string },
): RequestOptions {
  return {
    method,
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    signal: opts?.signal,
    stepUpToken: opts?.stepUpToken,
    approvalRequestId: opts?.approvalRequestId?.trim() || undefined,
    stepUpAction: stepUpMeta.action,
    ...(stepUpMeta.targetId ? { stepUpTargetId: stepUpMeta.targetId } : {}),
    stepUpSummary: stepUpMeta.summary,
  };
}

export function listGitProviders(
  params: { cursor?: string; limit?: number } = {},
  signal?: AbortSignal,
): Promise<ApiEnvelope<GitCursorListResponse<GitProviderDto>>> {
  const qs = new URLSearchParams();
  if (params.cursor) qs.set('cursor', params.cursor);
  if (params.limit !== undefined) qs.set('limit', String(Math.max(1, Math.min(100, params.limit))));
  const q = qs.toString();
  return apiClient.request<GitCursorListResponse<GitProviderDto>>(
    `/api/v1/git-hub/providers${q ? `?${q}` : ''}`,
    { method: 'GET', signal },
  );
}

export function getGitProvider(
  id: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<GitProviderDto>> {
  return apiClient.request<GitProviderDto>(`/api/v1/git-hub/providers/${enc(id.trim())}`, {
    method: 'GET',
    signal,
  });
}

export function createGitProvider(
  payload: CreateGitProviderRequest,
  opts?: GitHubCallOptions,
): Promise<ApiEnvelope<GitProviderDto>> {
  const cleanName = payload.name.trim();
  return apiClient.request<GitProviderDto>(
    '/api/v1/git-hub/providers',
    buildGovernanceRequestOpts('POST', payload, opts, {
      action: ACTION_GIT_PROVIDER_MUTATE,
      targetId: cleanName,
      summary: `Create Git Provider (${cleanName})`,
    }),
  );
}

export function updateGitProvider(
  id: string,
  payload: UpdateGitProviderRequest,
  opts?: GitHubCallOptions,
): Promise<ApiEnvelope<GitProviderDto>> {
  const cleanId = id.trim();
  return apiClient.request<GitProviderDto>(
    `/api/v1/git-hub/providers/${enc(cleanId)}`,
    buildGovernanceRequestOpts('PUT', payload, opts, {
      action: ACTION_GIT_PROVIDER_MUTATE,
      targetId: cleanId,
      summary: `Update Git Provider (${payload.name?.trim() || cleanId.slice(0, 8)})`,
    }),
  );
}

export function deleteGitProvider(
  id: string,
  opts?: GitHubCallOptions,
): Promise<ApiEnvelope<{ deleted: boolean; id: string }>> {
  const cleanId = id.trim();
  return apiClient.request<{ deleted: boolean; id: string }>(
    `/api/v1/git-hub/providers/${enc(cleanId)}`,
    buildGovernanceRequestOpts('DELETE', undefined, opts, {
      action: ACTION_GIT_PROVIDER_DELETE,
      targetId: cleanId,
      summary: `Delete Git Provider (${cleanId.slice(0, 8)})`,
    }),
  );
}

export function verifyGitProvider(
  id: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<VerifyGitProviderResponse>> {
  return apiClient.request<VerifyGitProviderResponse>(
    `/api/v1/git-hub/providers/${enc(id.trim())}/verify`,
    { method: 'POST', signal },
  );
}

export function listGitRepos(
  providerId: string,
  params: { page?: number; per_page?: number; search?: string } = {},
  signal?: AbortSignal,
): Promise<ApiEnvelope<GitPagedListResponse<GitRepoDto>>> {
  const qs = new URLSearchParams();
  qs.set('page', String(Math.max(1, params.page ?? 1)));
  qs.set('per_page', String(Math.max(1, Math.min(100, params.per_page ?? 30))));
  if (params.search?.trim()) qs.set('search', params.search.trim());
  return apiClient.request<GitPagedListResponse<GitRepoDto>>(
    `/api/v1/git-hub/providers/${enc(providerId.trim())}/repos?${qs.toString()}`,
    { method: 'GET', signal },
  );
}

export function listGitBranches(
  providerId: string,
  repoFullName: string,
  params: { page?: number; per_page?: number } = {},
  signal?: AbortSignal,
): Promise<ApiEnvelope<GitPagedListResponse<GitBranchDto>>> {
  const qs = new URLSearchParams();
  qs.set('repo', repoFullName.trim());
  qs.set('page', String(Math.max(1, params.page ?? 1)));
  qs.set('per_page', String(Math.max(1, Math.min(100, params.per_page ?? 30))));
  return apiClient.request<GitPagedListResponse<GitBranchDto>>(
    `/api/v1/git-hub/providers/${enc(providerId.trim())}/branches?${qs.toString()}`,
    { method: 'GET', signal },
  );
}

export function listGitCommits(
  providerId: string,
  repoFullName: string,
  params: { branch?: string; page?: number; per_page?: number } = {},
  signal?: AbortSignal,
): Promise<ApiEnvelope<GitPagedListResponse<GitCommitDto>>> {
  const qs = new URLSearchParams();
  qs.set('repo', repoFullName.trim());
  if (params.branch?.trim()) qs.set('branch', params.branch.trim());
  qs.set('page', String(Math.max(1, params.page ?? 1)));
  qs.set('per_page', String(Math.max(1, Math.min(100, params.per_page ?? 30))));
  return apiClient.request<GitPagedListResponse<GitCommitDto>>(
    `/api/v1/git-hub/providers/${enc(providerId.trim())}/commits?${qs.toString()}`,
    { method: 'GET', signal },
  );
}

export function listGitPullRequests(
  providerId: string,
  repoFullName: string,
  params: { state?: GitPrState; page?: number; per_page?: number } = {},
  signal?: AbortSignal,
): Promise<ApiEnvelope<GitPagedListResponse<GitPullRequestDto>>> {
  const qs = new URLSearchParams();
  qs.set('repo', repoFullName.trim());
  if (params.state) qs.set('state', params.state);
  qs.set('page', String(Math.max(1, params.page ?? 1)));
  qs.set('per_page', String(Math.max(1, Math.min(100, params.per_page ?? 30))));
  return apiClient.request<GitPagedListResponse<GitPullRequestDto>>(
    `/api/v1/git-hub/providers/${enc(providerId.trim())}/pulls?${qs.toString()}`,
    { method: 'GET', signal },
  );
}

export function registerGitWebhook(
  providerId: string,
  payload: RegisterGitWebhookRequest,
  opts?: GitHubCallOptions,
): Promise<ApiEnvelope<RegisterGitWebhookResponse>> {
  const cleanProviderId = providerId.trim();
  const cleanRepo = payload.repo_full_name.trim();
  const normalizedBody: RegisterGitWebhookRequest = {
    repo_full_name: cleanRepo,
    events: normalizeWebhookEvents(payload.events),
    active: payload.active ?? true,
  };
  return apiClient.request<RegisterGitWebhookResponse>(
    `/api/v1/git-hub/providers/${enc(cleanProviderId)}/webhooks/register`,
    buildGovernanceRequestOpts('POST', normalizedBody, opts, {
      action: ACTION_GIT_PROVIDER_MUTATE,
      targetId: `${cleanProviderId}:${cleanRepo}`,
      summary: `Register Git Webhook (${cleanRepo})`,
    }),
  );
}

export function listGitWebhookDeliveries(
  params: {
    provider_id?: string;
    repo?: string;
    status?: GitDeliveryStatus;
    cursor?: string;
    limit?: number;
  } = {},
  signal?: AbortSignal,
): Promise<ApiEnvelope<GitCursorListResponse<GitWebhookDeliveryDto>>> {
  const qs = new URLSearchParams();
  if (params.provider_id?.trim()) qs.set('provider_id', params.provider_id.trim());
  if (params.repo?.trim()) qs.set('repo', params.repo.trim());
  if (params.status) qs.set('status', params.status);
  if (params.cursor) qs.set('cursor', params.cursor);
  if (params.limit !== undefined) qs.set('limit', String(Math.max(1, Math.min(100, params.limit))));
  const q = qs.toString();
  return apiClient.request<GitCursorListResponse<GitWebhookDeliveryDto>>(
    `/api/v1/git-hub/deliveries${q ? `?${q}` : ''}`,
    { method: 'GET', signal },
  );
}

export interface ReplayDeliveryReleaseDto {
  app_id: string;
  app_slug: string;
  release_id: string;
  release_number: number;
  branch: string;
  commit_sha: string | null;
  trigger_source: string;
}

export interface ReplayGitWebhookDeliveryResponse {
  delivery_id: string;
  provider_id: string;
  trigger_source: string;
  triggered_releases: ReplayDeliveryReleaseDto[];
  skipped_unauthorized_count: number;
  skipped_conflict_count: number;
  matched_count: number;
}

export interface ReplayGitWebhookDeliveryOptions extends GitHubCallOptions {
  linkedDeployAppId?: string | null;
}

const REPLAYABLE_EVENT_KINDS: ReadonlySet<string> = new Set(['push', 'tag_push']);

export function isDeliveryReplayable(delivery: GitWebhookDeliveryDto): boolean {
  if (!delivery.signature_valid) return false;
  if (!REPLAYABLE_EVENT_KINDS.has(delivery.event_kind.trim().toLowerCase())) return false;
  const summary = delivery.payload_summary_json;
  if (
    summary &&
    typeof summary === 'object' &&
    (summary as Record<string, unknown>).ref_deleted === true
  ) {
    return false;
  }
  return true;
}

export function replayGitWebhookDelivery(
  deliveryId: string,
  opts?: ReplayGitWebhookDeliveryOptions,
): Promise<ApiEnvelope<ReplayGitWebhookDeliveryResponse>> {
  const cleanId = deliveryId.trim();
  const linkedAppId = opts?.linkedDeployAppId?.trim() || undefined;
  return apiClient.request<ReplayGitWebhookDeliveryResponse>(
    `/api/v1/git-hub/deliveries/${enc(cleanId)}/replay`,
    buildGovernanceRequestOpts('POST', undefined, opts, {
      action: 'deploy.app.trigger',
      ...(linkedAppId ? { targetId: linkedAppId } : {}),
      summary: `Replay Git Webhook Delivery (${cleanId.slice(0, 8)})`,
    }),
  );
}

export function listGitTraceability(
  params: {
    provider_id?: string;
    app_id?: string;
    repo?: string;
    cursor?: string;
    limit?: number;
  } = {},
  signal?: AbortSignal,
): Promise<ApiEnvelope<GitCursorListResponse<GitTraceabilityRowDto>>> {
  const qs = new URLSearchParams();
  if (params.provider_id?.trim()) qs.set('provider_id', params.provider_id.trim());
  if (params.app_id?.trim()) qs.set('app_id', params.app_id.trim());
  if (params.repo?.trim()) qs.set('repo', params.repo.trim());
  if (params.cursor) qs.set('cursor', params.cursor);
  if (params.limit !== undefined) qs.set('limit', String(Math.max(1, Math.min(100, params.limit))));
  const q = qs.toString();
  return apiClient.request<GitCursorListResponse<GitTraceabilityRowDto>>(
    `/api/v1/git-hub/traceability${q ? `?${q}` : ''}`,
    { method: 'GET', signal },
  );
}
