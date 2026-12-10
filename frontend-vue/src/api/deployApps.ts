import { apiClient, type ApiEnvelope, type RequestOptions } from '@/api/client';
import { sanitizeStepUpToken } from '@/api/dockerOps';

const enc = encodeURIComponent;

export const DEPLOY_BUILD_KIND = { DOCKERFILE: 'dockerfile', COMPOSE: 'compose', K8S_MANIFEST: 'k8s_manifest' } as const;
export type DeployBuildKind = (typeof DEPLOY_BUILD_KIND)[keyof typeof DEPLOY_BUILD_KIND];

export const DEPLOY_APP_STATUS = {
  IDLE: 'idle', QUEUED: 'queued', BUILDING: 'building', DEPLOYING: 'deploying',
  SUCCEEDED: 'succeeded', FAILED: 'failed', ROLLED_BACK: 'rolled_back',
} as const;
export type DeployAppLastStatus = (typeof DEPLOY_APP_STATUS)[keyof typeof DEPLOY_APP_STATUS];

export const DEPLOY_RELEASE_STATUS = {
  QUEUED: 'queued', BUILDING: 'building', DEPLOYING: 'deploying',
  SUCCEEDED: 'succeeded', FAILED: 'failed', ROLLED_BACK: 'rolled_back',
} as const;
export type DeployReleaseStatus = (typeof DEPLOY_RELEASE_STATUS)[keyof typeof DEPLOY_RELEASE_STATUS];

export const DEPLOY_TRIGGER_KIND = { MANUAL: 'manual', WEBHOOK: 'webhook', ROLLBACK: 'rollback' } as const;
export type DeployTriggerKind = (typeof DEPLOY_TRIGGER_KIND)[keyof typeof DEPLOY_TRIGGER_KIND];

export const ACTION_DEPLOY_APP_MUTATE = 'deploy.app.mutate';
export const ACTION_DEPLOY_APP_DELETE = 'deploy.app.delete';
export const ACTION_DEPLOY_APP_TRIGGER = 'deploy.app.trigger';
export const ACTION_DEPLOY_APP_ROLLBACK = 'deploy.app.rollback';

export const DEPLOY_POLL_INTERVAL_MS = 2000;
export const DEFAULT_DEPLOY_BRANCH = 'main';
export const DEFAULT_DEPLOY_CONTEXT_DIR = '.';
export const DEFAULT_DOCKERFILE_PATH = 'Dockerfile';
export const DEFAULT_COMPOSE_PATH = 'docker-compose.yml';
export const KUBE_SYSTEM_NS = 'kube-system';
export const MAX_DEPLOY_SLUG_LEN = 48;
export const MAX_DEPLOY_ENV_VARS = 128;

export interface DeployCallOptions { approvalRequestId?: string; signal?: AbortSignal }

export interface DeployAppDto {
  id: string; workspace_id: string; name: string; slug: string; build_kind: DeployBuildKind;
  node_id: string | null; cluster_id: string | null; k8s_namespace: string | null;
  repo_url: string; branch: string; git_username: string | null;
  dockerfile_path: string | null; compose_path: string | null; manifest_path: string | null;
  build_context_dir: string; target_port: number | null; host_port: number | null;
  public_domain: string | null; allow_bind_mounts: boolean; auto_deploy: boolean;
  require_approval: boolean; has_deploy_token: boolean; deploy_token_key_version: number;
  webhook_secret_key_version: number; webhook_url_path: string; active_release_id: string | null;
  last_status: DeployAppLastStatus; last_commit_sha: string | null; last_deployed_at: string | null;
  last_webhook_at: string | null; created_by: string | null; created_at: string; updated_at: string;
  webhook_secret?: string | null;
}

export interface CreateDeployAppRequest {
  name: string; slug: string; build_kind: DeployBuildKind;
  node_id?: string | null; cluster_id?: string | null; k8s_namespace?: string | null;
  repo_url: string; branch?: string | null; git_username?: string | null; deploy_token?: string | null;
  dockerfile_path?: string | null; compose_path?: string | null; manifest_path?: string | null;
  build_context_dir?: string | null; target_port?: number | null; host_port?: number | null;
  public_domain?: string | null; allow_bind_mounts?: boolean; auto_deploy?: boolean; require_approval?: boolean;
}

export interface UpdateDeployAppRequest {
  name?: string; node_id?: string | null; cluster_id?: string | null; k8s_namespace?: string | null;
  repo_url?: string; branch?: string; git_username?: string; clear_git_username?: boolean;
  deploy_token?: string; clear_deploy_token?: boolean; dockerfile_path?: string; compose_path?: string;
  manifest_path?: string; build_context_dir?: string; target_port?: number | null; clear_ports?: boolean;
  host_port?: number | null; public_domain?: string; clear_public_domain?: boolean;
  allow_bind_mounts?: boolean; auto_deploy?: boolean; require_approval?: boolean;
}

export interface DeployEnvVarDto {
  id: string; app_id: string; env_key: string; value: string | null; has_value: boolean;
  is_secret: boolean; is_build_arg: boolean; key_version: number; created_at: string; updated_at: string;
}

export interface DeployEnvVarEntryInput {
  key: string; value?: string | null; is_secret: boolean; is_build_arg: boolean;
}

export interface DeployReleaseDto {
  id: string; workspace_id: string; app_id: string; release_number: number;
  trigger_kind: DeployTriggerKind; status: DeployReleaseStatus; branch: string;
  commit_sha: string | null; image_tag: string | null; rollback_from_release_id: string | null;
  has_log: boolean; log_truncated: boolean; error_message: string | null;
  duration_ms: number | null; triggered_by: string | null; started_at: string; finished_at: string | null;
}

export interface DeployReleaseLogDto {
  release_id: string; app_id: string; release_number: number; status: DeployReleaseStatus;
  build_log: string; log_truncated: boolean; error_message: string | null; duration_ms: number | null;
}

export interface TriggerDeployRequest { branch?: string; commit_sha?: string; registry_ids?: string[] }

export interface DeployAppSpecInput {
  slug: string; build_kind: DeployBuildKind;
  node_id?: string | null; cluster_id?: string | null; k8s_namespace?: string | null;
  repo_url: string; branch?: string | null; dockerfile_path?: string | null;
  compose_path?: string | null; manifest_path?: string | null; build_context_dir?: string | null;
  allow_bind_mounts?: boolean; auto_deploy?: boolean; require_approval?: boolean;
  target_port?: number | null; host_port?: number | null;
}

export const deriveDeploySlug = (name: string): string =>
  name.trim().toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '')
    .slice(0, MAX_DEPLOY_SLUG_LEN).replace(/-+$/g, '');

export const isActiveDeployReleaseStatus = (status: DeployReleaseStatus | DeployAppLastStatus): boolean =>
  status === DEPLOY_RELEASE_STATUS.QUEUED ||
  status === DEPLOY_RELEASE_STATUS.BUILDING ||
  status === DEPLOY_RELEASE_STATUS.DEPLOYING;

export const isKubeSystemNs = (ns: string | null | undefined): boolean =>
  (ns ?? '').trim().toLowerCase() === KUBE_SYSTEM_NS;

export const isPrivilegedDeployConfig = (spec: { allow_bind_mounts?: boolean; k8s_namespace?: string | null }): boolean =>
  Boolean(spec.allow_bind_mounts) || isKubeSystemNs(spec.k8s_namespace);

export function canRollbackDeployRelease(
  app: Pick<DeployAppDto, 'build_kind'>,
  release: Pick<DeployReleaseDto, 'status' | 'image_tag' | 'commit_sha'>,
): boolean {
  if (release.status !== DEPLOY_RELEASE_STATUS.SUCCEEDED) return false;
  return app.build_kind === DEPLOY_BUILD_KIND.DOCKERFILE ? Boolean(release.image_tag) : Boolean(release.commit_sha);
}

export const buildDeployWebhookUrl = (origin: string, workspaceId: string, appId: string): string =>
  `${origin.trim().replace(/\/+$/, '')}/api/v1/deploy/webhooks/${enc(workspaceId.trim())}/${enc(appId.trim())}`;

export function deployBuildKindLabel(kind: DeployBuildKind): string {
  if (kind === DEPLOY_BUILD_KIND.COMPOSE) return 'Compose';
  if (kind === DEPLOY_BUILD_KIND.K8S_MANIFEST) return 'K8s';
  return 'Dockerfile';
}

export const deployBuildKindBadgeClass = (kind: DeployBuildKind): string =>
  kind === DEPLOY_BUILD_KIND.K8S_MANIFEST ? 'badge-k8s' : 'badge-docker';

export function deployStatusBadgeClass(status: DeployAppLastStatus | DeployReleaseStatus): string {
  switch (status) {
    case DEPLOY_APP_STATUS.SUCCEEDED: return 'badge-emerald';
    case DEPLOY_APP_STATUS.QUEUED:
    case DEPLOY_APP_STATUS.BUILDING:
    case DEPLOY_APP_STATUS.DEPLOYING: return 'badge-amber';
    case DEPLOY_APP_STATUS.FAILED: return 'badge-rose';
    case DEPLOY_APP_STATUS.ROLLED_BACK: return 'badge-sky';
    default: return 'badge-neutral';
  }
}

function normalizeSpecFields(input: DeployAppSpecInput): Record<string, unknown> {
  const isDf = input.build_kind === DEPLOY_BUILD_KIND.DOCKERFILE;
  const isCmp = input.build_kind === DEPLOY_BUILD_KIND.COMPOSE;
  const isK8s = input.build_kind === DEPLOY_BUILD_KIND.K8S_MANIFEST;
  return {
    slug: input.slug.trim(),
    build_kind: input.build_kind,
    node_id: input.node_id?.trim() || null,
    cluster_id: isK8s ? input.cluster_id?.trim() || null : null,
    k8s_namespace: isK8s ? input.k8s_namespace?.trim().toLowerCase() || null : null,
    repo_url: input.repo_url.trim(),
    branch: input.branch?.trim() || DEFAULT_DEPLOY_BRANCH,
    dockerfile_path: isDf ? input.dockerfile_path?.trim() || DEFAULT_DOCKERFILE_PATH : null,
    compose_path: isCmp ? input.compose_path?.trim() || DEFAULT_COMPOSE_PATH : null,
    manifest_path: isK8s ? input.manifest_path?.trim() || null : null,
    build_context_dir: input.build_context_dir?.trim() || DEFAULT_DEPLOY_CONTEXT_DIR,
    allow_bind_mounts: isK8s ? false : Boolean(input.allow_bind_mounts),
    auto_deploy: Boolean(input.auto_deploy),
    require_approval: Boolean(input.require_approval),
    target_port: input.target_port ?? null,
    host_port: input.host_port ?? null,
  };
}

/** 1:1 parity with `crates/control-plane/src/deploy/spec.rs:582-686` & `apps.rs:571,645`. */
export const buildDeployAppCreateApprovalPayload = (input: DeployAppSpecInput): Record<string, unknown> =>
  normalizeSpecFields(input);

export const buildDeployAppUpdateApprovalPayload = (appId: string, input: DeployAppSpecInput): Record<string, unknown> => ({
  app_id: appId.trim(),
  ...normalizeSpecFields(input),
});

export const buildDeployAppDeleteApprovalPayload = (appId: string): Record<string, unknown> => ({ app_id: appId.trim() });

export const buildDeployAppRotateWebhookApprovalPayload = (appId: string): Record<string, unknown> => ({
  app_id: appId.trim(),
  op: 'rotate_webhook_secret',
});

export function buildDeployEnvMutateApprovalPayload(
  appId: string,
  keys: readonly string[],
  op: 'upsert' | 'delete',
): Record<string, unknown> {
  const sorted = Array.from(new Set(keys.map((k) => k.trim()).filter(Boolean)))
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return { app_id: appId.trim(), op, keys: sorted };
}

export function buildDeployTriggerApprovalPayload(
  app: DeployAppDto,
  branch?: string | null,
  commitSha?: string | null,
  registryIds: readonly string[] = [],
): Record<string, unknown> {
  const sortedRegs = [...registryIds].map((r) => r.trim()).filter(Boolean)
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return {
    app_id: app.id, repo_url: app.repo_url, branch: branch?.trim() || app.branch,
    commit_sha: commitSha?.trim() || null, build_kind: app.build_kind, node_id: app.node_id,
    cluster_id: app.cluster_id, k8s_namespace: app.k8s_namespace, dockerfile_path: app.dockerfile_path,
    compose_path: app.compose_path, manifest_path: app.manifest_path,
    build_context_dir: app.build_context_dir, allow_bind_mounts: app.allow_bind_mounts, registry_ids: sortedRegs,
  };
}

export const buildDeployRollbackApprovalPayload = (
  app: DeployAppDto,
  release: Pick<DeployReleaseDto, 'id' | 'commit_sha' | 'image_tag'>,
): Record<string, unknown> => ({
  app_id: app.id, release_id: release.id, commit_sha: release.commit_sha ?? null,
  image_tag: release.image_tag ?? null, repo_url: app.repo_url, build_kind: app.build_kind,
  node_id: app.node_id, cluster_id: app.cluster_id, k8s_namespace: app.k8s_namespace,
  dockerfile_path: app.dockerfile_path, compose_path: app.compose_path, manifest_path: app.manifest_path,
  build_context_dir: app.build_context_dir, allow_bind_mounts: app.allow_bind_mounts,
});

function govOpts(
  method: string,
  opts: {
    body?: unknown; stepUpToken?: string; callOpts?: DeployCallOptions;
    stepUpMeta?: { action: string; targetId: string; summary: string };
  } = {},
): RequestOptions {
  const cleanStepUp = sanitizeStepUpToken(opts.stepUpToken);
  const apr = opts.callOpts?.approvalRequestId?.trim();
  return {
    method,
    ...(opts.body !== undefined ? { body: JSON.stringify(opts.body) } : {}),
    signal: opts.callOpts?.signal,
    ...(cleanStepUp ? { stepUpToken: cleanStepUp } : {}),
    ...(apr ? { approvalRequestId: apr } : {}),
    ...(opts.stepUpMeta
      ? { stepUpAction: opts.stepUpMeta.action, stepUpTargetId: opts.stepUpMeta.targetId, stepUpSummary: opts.stepUpMeta.summary }
      : {}),
  };
}

export function listDeployApps(
  params: { cursor?: string; limit?: number; build_kind?: DeployBuildKind } = {},
  signal?: AbortSignal,
): Promise<ApiEnvelope<DeployAppDto[]>> {
  const qs = new URLSearchParams();
  if (params.cursor) qs.set('cursor', params.cursor);
  if (params.limit !== undefined) qs.set('limit', String(Math.max(1, Math.min(100, params.limit))));
  if (params.build_kind) qs.set('build_kind', params.build_kind);
  const q = qs.toString();
  return apiClient.request<DeployAppDto[]>(`/api/v1/deploy/apps${q ? `?${q}` : ''}`, { method: 'GET', signal });
}

export const getDeployApp = (appId: string, signal?: AbortSignal): Promise<ApiEnvelope<DeployAppDto>> =>
  apiClient.request<DeployAppDto>(`/api/v1/deploy/apps/${enc(appId.trim())}`, { method: 'GET', signal });

export function createDeployApp(
  payload: CreateDeployAppRequest, stepUpToken?: string, opts: DeployCallOptions = {},
): Promise<ApiEnvelope<DeployAppDto>> {
  const slug = payload.slug.trim();
  return apiClient.request<DeployAppDto>('/api/v1/deploy/apps', govOpts('POST', {
    body: payload, stepUpToken, callOpts: opts,
    stepUpMeta: isPrivilegedDeployConfig(payload)
      ? { action: ACTION_DEPLOY_APP_MUTATE, targetId: slug, summary: `Create Privileged Deploy App (${slug})` }
      : undefined,
  }));
}

export function updateDeployApp(
  appId: string, payload: UpdateDeployAppRequest, stepUpToken?: string, opts: DeployCallOptions = {},
): Promise<ApiEnvelope<DeployAppDto>> {
  const id = appId.trim();
  return apiClient.request<DeployAppDto>(`/api/v1/deploy/apps/${enc(id)}`, govOpts('PUT', {
    body: payload, stepUpToken, callOpts: opts,
    stepUpMeta: { action: ACTION_DEPLOY_APP_MUTATE, targetId: id, summary: `Update Deploy App (${payload.name?.trim() || id.slice(0, 8)})` },
  }));
}

export function deleteDeployApp(
  appId: string, stepUpToken?: string, opts: DeployCallOptions = {},
): Promise<ApiEnvelope<{ deleted: boolean; id: string }>> {
  const id = appId.trim();
  return apiClient.request<{ deleted: boolean; id: string }>(`/api/v1/deploy/apps/${enc(id)}`, govOpts('DELETE', {
    stepUpToken, callOpts: opts,
    stepUpMeta: { action: ACTION_DEPLOY_APP_DELETE, targetId: id, summary: `Delete Deploy App (${id.slice(0, 8)})` },
  }));
}

export function rotateDeployWebhookSecret(
  appId: string, stepUpToken?: string, opts: DeployCallOptions = {},
): Promise<ApiEnvelope<DeployAppDto>> {
  const id = appId.trim();
  return apiClient.request<DeployAppDto>(`/api/v1/deploy/apps/${enc(id)}/rotate-webhook-secret`, govOpts('POST', {
    stepUpToken, callOpts: opts,
    stepUpMeta: { action: ACTION_DEPLOY_APP_MUTATE, targetId: id, summary: `Rotate Webhook Secret (${id.slice(0, 8)})` },
  }));
}

export const listDeployEnvVars = (appId: string, signal?: AbortSignal): Promise<ApiEnvelope<DeployEnvVarDto[]>> =>
  apiClient.request<DeployEnvVarDto[]>(`/api/v1/deploy/apps/${enc(appId.trim())}/env`, { method: 'GET', signal });

export function upsertDeployEnvVars(
  appId: string, entries: DeployEnvVarEntryInput[], stepUpToken?: string, opts: DeployCallOptions = {},
): Promise<ApiEnvelope<DeployEnvVarDto[]>> {
  const id = appId.trim();
  return apiClient.request<DeployEnvVarDto[]>(`/api/v1/deploy/apps/${enc(id)}/env`, govOpts('PUT', {
    body: { entries }, stepUpToken, callOpts: opts,
    stepUpMeta: { action: ACTION_DEPLOY_APP_MUTATE, targetId: id, summary: `Update Deploy Env Vault (${id.slice(0, 8)})` },
  }));
}

export function deleteDeployEnvVar(
  appId: string, envKey: string, stepUpToken?: string, opts: DeployCallOptions = {},
): Promise<ApiEnvelope<{ deleted: boolean; app_id: string; env_key: string }>> {
  const id = appId.trim();
  return apiClient.request<{ deleted: boolean; app_id: string; env_key: string }>(
    `/api/v1/deploy/apps/${enc(id)}/env/${enc(envKey.trim())}`,
    govOpts('DELETE', {
      stepUpToken, callOpts: opts,
      stepUpMeta: { action: ACTION_DEPLOY_APP_MUTATE, targetId: id, summary: `Delete Env Var ${envKey.trim()}` },
    }),
  );
}

export function triggerDeployApp(
  appId: string, payload: TriggerDeployRequest = {}, stepUpToken?: string, opts: DeployCallOptions = {},
): Promise<ApiEnvelope<DeployReleaseDto>> {
  const id = appId.trim();
  const body: TriggerDeployRequest = {
    ...(payload.branch?.trim() ? { branch: payload.branch.trim() } : {}),
    ...(payload.commit_sha?.trim() ? { commit_sha: payload.commit_sha.trim() } : {}),
    ...(payload.registry_ids?.length ? { registry_ids: payload.registry_ids } : {}),
  };
  return apiClient.request<DeployReleaseDto>(`/api/v1/deploy/apps/${enc(id)}/deploy`, govOpts('POST', {
    body, stepUpToken, callOpts: opts,
    stepUpMeta: { action: ACTION_DEPLOY_APP_TRIGGER, targetId: id, summary: `Trigger Deploy (${id.slice(0, 8)})` },
  }));
}

export function rollbackDeployRelease(
  appId: string, releaseId: string, stepUpToken?: string, opts: DeployCallOptions = {},
): Promise<ApiEnvelope<DeployReleaseDto>> {
  const id = appId.trim();
  const rid = releaseId.trim();
  return apiClient.request<DeployReleaseDto>(`/api/v1/deploy/apps/${enc(id)}/rollback/${enc(rid)}`, govOpts('POST', {
    stepUpToken, callOpts: opts,
    stepUpMeta: { action: ACTION_DEPLOY_APP_ROLLBACK, targetId: `${id}:${rid}`, summary: `Rollback Release (${rid.slice(0, 8)})` },
  }));
}

export function listDeployReleases(
  appId: string, params: { cursor?: string; limit?: number } = {}, signal?: AbortSignal,
): Promise<ApiEnvelope<DeployReleaseDto[]>> {
  const qs = new URLSearchParams();
  if (params.cursor) qs.set('cursor', params.cursor);
  if (params.limit !== undefined) qs.set('limit', String(Math.max(1, Math.min(100, params.limit))));
  const q = qs.toString();
  return apiClient.request<DeployReleaseDto[]>(`/api/v1/deploy/apps/${enc(appId.trim())}/releases${q ? `?${q}` : ''}`, { method: 'GET', signal });
}

export const getDeployReleaseLog = (
  appId: string, releaseId: string, signal?: AbortSignal,
): Promise<ApiEnvelope<DeployReleaseLogDto>> =>
  apiClient.request<DeployReleaseLogDto>(
    `/api/v1/deploy/apps/${enc(appId.trim())}/releases/${enc(releaseId.trim())}/log`,
    { method: 'GET', signal },
  );
