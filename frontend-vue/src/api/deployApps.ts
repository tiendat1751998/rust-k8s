import { apiClient, type ApiEnvelope, type RequestOptions } from '@/api/client';
import { sanitizeStepUpToken } from '@/api/dockerOps';

const enc = encodeURIComponent;

export const DEPLOY_BUILD_KIND = { DOCKERFILE: 'dockerfile', COMPOSE: 'compose', K8S_MANIFEST: 'k8s_manifest' } as const;
export type DeployBuildKind = (typeof DEPLOY_BUILD_KIND)[keyof typeof DEPLOY_BUILD_KIND];

export const DEPLOY_APP_STATUS = {
  IDLE: 'idle', QUEUED: 'queued', BUILDING: 'building', DEPLOYING: 'deploying',
  SUCCEEDED: 'succeeded', FAILED: 'failed', ROLLED_BACK: 'rolled_back', CANCELLED: 'cancelled',
} as const;
export type DeployAppLastStatus = (typeof DEPLOY_APP_STATUS)[keyof typeof DEPLOY_APP_STATUS];

export const DEPLOY_RELEASE_STATUS = {
  QUEUED: 'queued', BUILDING: 'building', DEPLOYING: 'deploying',
  SUCCEEDED: 'succeeded', FAILED: 'failed', ROLLED_BACK: 'rolled_back', CANCELLED: 'cancelled',
} as const;
export type DeployReleaseStatus = (typeof DEPLOY_RELEASE_STATUS)[keyof typeof DEPLOY_RELEASE_STATUS];

export const DEPLOY_TRIGGER_KIND = { MANUAL: 'manual', WEBHOOK: 'webhook', ROLLBACK: 'rollback' } as const;
export type DeployTriggerKind = (typeof DEPLOY_TRIGGER_KIND)[keyof typeof DEPLOY_TRIGGER_KIND];

export const DEPLOY_HEALTHCHECK_KIND = {
  HTTP: 'http',
  TCP: 'tcp',
  CONTAINER: 'container',
} as const;
export type HealthcheckKind = (typeof DEPLOY_HEALTHCHECK_KIND)[keyof typeof DEPLOY_HEALTHCHECK_KIND];

export const DEPLOY_SLOT = {
  BLUE: 'blue',
  GREEN: 'green',
} as const;
export type DeploySlot = (typeof DEPLOY_SLOT)[keyof typeof DEPLOY_SLOT];

export const DEPLOY_STREAM_PHASE = {
  CLONE: 'clone',
  BUILD: 'build',
  HEALTHCHECK: 'healthcheck',
  PROXY_CUTOVER: 'proxy_cutover',
  SWAP: 'swap',
  DRAIN: 'drain',
  DONE: 'done',
} as const;
export type DeployStreamPhase = (typeof DEPLOY_STREAM_PHASE)[keyof typeof DEPLOY_STREAM_PHASE];

export const ACTION_DEPLOY_APP_MUTATE = 'deploy.app.mutate';
export const ACTION_DEPLOY_APP_DELETE = 'deploy.app.delete';
export const ACTION_DEPLOY_APP_TRIGGER = 'deploy.app.trigger';
export const ACTION_DEPLOY_APP_ROLLBACK = 'deploy.app.rollback';

export const DEPLOY_POLL_INTERVAL_MS = 2000;
export const DEFAULT_DEPLOY_BRANCH = 'main';
export const DEFAULT_DEPLOY_CONTEXT_DIR = '.';
export const DEFAULT_DOCKERFILE_PATH = 'Dockerfile';
export const DEFAULT_COMPOSE_PATH = 'docker-compose.yml';
export const DEFAULT_DEPLOY_HEALTHCHECK_PATH = '/healthz';
export const DEFAULT_DEPLOY_HEALTHCHECK_TIMEOUT_SECS = 15;
export const MIN_DEPLOY_HEALTHCHECK_TIMEOUT_SECS = 1;
export const MAX_DEPLOY_HEALTHCHECK_TIMEOUT_SECS = 120;
export const MIN_DEPLOY_MEMORY_MB = 64;
export const MAX_DEPLOY_MEMORY_MB = 65_536;
export const MIN_DEPLOY_CPU_MILLICORES = 100;
export const MAX_DEPLOY_CPU_MILLICORES = 64_000;
export const MAX_DEPLOY_VOLUME_BINDINGS = 32;
export const KUBE_SYSTEM_NS = 'kube-system';
export const MAX_DEPLOY_SLUG_LEN = 48;
export const MAX_DEPLOY_ENV_VARS = 128;
export const MAX_DEPLOY_WATCH_PATHS = 16;
export const MAX_DEPLOY_WATCH_PATH_LEN = 128;
export const MAX_DEPLOY_TAG_PATTERN_LEN = 128;

export const ENV_DIFF_STATUS = {
  ADDED: 'added',
  UPDATED: 'updated',
  UNCHANGED: 'unchanged',
} as const;
export type EnvDiffStatus = (typeof ENV_DIFF_STATUS)[keyof typeof ENV_DIFF_STATUS];

export const FORBIDDEN_DEPLOY_PROXY_ENV_KEYS: ReadonlySet<string> = new Set([
  'HTTP_PROXY',
  'HTTPS_PROXY',
  'ALL_PROXY',
  'NO_PROXY',
  'FTP_PROXY',
]);
const DEPLOY_ENV_KEY_RE = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;

export interface DeployVolumeBinding {
  source: string;
  target: string;
  read_only: boolean;
}

export interface DeployRuntimeContainerDto {
  id: string;
  names: string[];
  image: string;
  state: string;
  status: string;
  ports: string[];
  created_at?: string | null;
  labels?: Record<string, string>;
}

export interface DeployAppRuntimeDto {
  app_id: string;
  slug: string;
  node_id?: string | null;
  build_kind?: DeployBuildKind;
  active_slot?: DeploySlot | null;
  active_upstream_port?: number | null;
  nginx_vhost_filename?: string | null;
  public_domain?: string | null;
  containers: DeployRuntimeContainerDto[];
  checked_at?: string | null;
}

export interface GitDeployTeardownResultDto {
  removed_containers: number;
  removed_nginx_vhost: boolean;
  warnings: string[];
}

export interface DeleteDeployAppResponse {
  deleted: boolean;
  id: string;
  teardown?: GitDeployTeardownResultDto | null;
}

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
  healthcheck_kind?: HealthcheckKind;
  healthcheck_path?: string;
  healthcheck_timeout_secs?: number;
  nginx_auto_proxy?: boolean;
  active_slot?: DeploySlot | null;
  active_upstream_port?: number | null;
  nginx_vhost_filename?: string | null;
  memory_mb?: number | null;
  clear_memory_mb?: boolean;
  cpu_millicores?: number | null;
  clear_cpu_millicores?: boolean;
  docker_network?: string | null;
  clear_docker_network?: boolean;
  volume_bindings?: DeployVolumeBinding[];
  allow_existing_volumes?: boolean;
  git_provider_id?: string | null;
  repo_full_name?: string | null;
  watch_paths?: string[];
  tag_pattern?: string | null;
}

export interface CreateDeployAppRequest {
  name: string; slug: string; build_kind: DeployBuildKind;
  node_id?: string | null; cluster_id?: string | null; k8s_namespace?: string | null;
  repo_url: string; branch?: string | null; git_username?: string | null; deploy_token?: string | null;
  dockerfile_path?: string | null; compose_path?: string | null; manifest_path?: string | null;
  build_context_dir?: string | null; target_port?: number | null; host_port?: number | null;
  public_domain?: string | null; allow_bind_mounts?: boolean; auto_deploy?: boolean; require_approval?: boolean;
  healthcheck_kind?: HealthcheckKind;
  healthcheck_path?: string;
  healthcheck_timeout_secs?: number;
  nginx_auto_proxy?: boolean;
  memory_mb?: number | null;
  clear_memory_mb?: boolean;
  cpu_millicores?: number | null;
  clear_cpu_millicores?: boolean;
  docker_network?: string | null;
  clear_docker_network?: boolean;
  volume_bindings?: DeployVolumeBinding[];
  allow_existing_volumes?: boolean;
  git_provider_id?: string | null;
  repo_full_name?: string | null;
  watch_paths?: string[];
  tag_pattern?: string | null;
}

export interface UpdateDeployAppRequest {
  name?: string; node_id?: string | null; cluster_id?: string | null; k8s_namespace?: string | null;
  repo_url?: string; branch?: string; git_username?: string; clear_git_username?: boolean;
  deploy_token?: string; clear_deploy_token?: boolean; dockerfile_path?: string; compose_path?: string;
  manifest_path?: string; build_context_dir?: string; target_port?: number | null; clear_ports?: boolean;
  host_port?: number | null; public_domain?: string; clear_public_domain?: boolean;
  allow_bind_mounts?: boolean; auto_deploy?: boolean; require_approval?: boolean;
  healthcheck_kind?: HealthcheckKind;
  healthcheck_path?: string;
  healthcheck_timeout_secs?: number;
  nginx_auto_proxy?: boolean;
  memory_mb?: number | null;
  clear_memory_mb?: boolean;
  cpu_millicores?: number | null;
  clear_cpu_millicores?: boolean;
  docker_network?: string | null;
  clear_docker_network?: boolean;
  volume_bindings?: DeployVolumeBinding[];
  allow_existing_volumes?: boolean;
  git_provider_id?: string | null;
  repo_full_name?: string | null;
  clear_git_provider?: boolean;
  watch_paths?: string[];
  tag_pattern?: string;
  clear_tag_pattern?: boolean;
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

export interface OptionalFieldDiffDto {
  from: string | null;
  to: string | null;
  changed: boolean;
}

export interface DeployReleaseDiffDto {
  app_id: string;
  base_release: DeployReleaseDto | null;
  target_release: DeployReleaseDto;
  commit_changed: boolean;
  git_ref_changed: boolean;
  image_tag_diff: OptionalFieldDiffDto;
  active_slot_diff: OptionalFieldDiffDto;
  build_log_line_delta: number;
  current_env_key_count: number;
  env_keys_added: string[];
  env_keys_removed: string[];
  env_keys_value_changed: string[];
}

export interface TriggerDeployRequest { branch?: string; commit_sha?: string; registry_ids?: string[] }

export interface DeployAppSpecInput {
  slug: string; build_kind: DeployBuildKind;
  node_id?: string | null; cluster_id?: string | null; k8s_namespace?: string | null;
  repo_url: string; branch?: string | null; dockerfile_path?: string | null;
  compose_path?: string | null; manifest_path?: string | null; build_context_dir?: string | null;
  allow_bind_mounts?: boolean; allow_existing_volumes?: boolean; nginx_auto_proxy?: boolean;
  public_domain?: string | null; volume_bindings?: DeployVolumeBinding[];
  docker_network?: string | null;
  memory_mb?: number | null;
  cpu_millicores?: number | null;
  healthcheck_kind?: HealthcheckKind | null;
  healthcheck_path?: string | null;
  healthcheck_timeout_secs?: number | null;
  auto_deploy?: boolean; require_approval?: boolean;
  target_port?: number | null; host_port?: number | null;
  git_provider_id?: string | null;
  repo_full_name?: string | null;
  watch_paths?: string[];
  tag_pattern?: string | null;
}

export interface DeployAppUpdateClearFlags {
  clear_memory_mb?: boolean;
  clear_cpu_millicores?: boolean;
  clear_docker_network?: boolean;
  clear_git_provider?: boolean;
  clear_tag_pattern?: boolean;
}

export function normalizeWatchPathClient(raw: string): string {
  let s = raw.trim();
  while (s.startsWith('./')) {
    s = s.slice(2);
  }
  return s;
}

export function validateWatchPathsClient(paths: readonly string[]): string | null {
  if (paths.length > MAX_DEPLOY_WATCH_PATHS) {
    return `At most ${MAX_DEPLOY_WATCH_PATHS} watch path patterns are allowed.`;
  }
  for (const raw of paths) {
    const clean = normalizeWatchPathClient(raw);
    if (!clean || clean.length > MAX_DEPLOY_WATCH_PATH_LEN) {
      return `Watch path "${raw}" must be 1–${MAX_DEPLOY_WATCH_PATH_LEN} characters.`;
    }
    if (
      clean.startsWith('/') ||
      clean.startsWith('~') ||
      clean.includes('..') ||
      clean.includes('\\') ||
      /[\x00-\x1f\x7f]/.test(clean)
    ) {
      return `Watch path "${raw}" must be a relative repository path without leading "/", "~", "\\", or "..".`;
    }
  }
  return null;
}

export function validateTagPatternClient(raw: string | null | undefined): string | null {
  const clean = (raw ?? '').trim();
  if (!clean) return null;
  if (
    clean.length > MAX_DEPLOY_TAG_PATTERN_LEN ||
    /\s/.test(clean) ||
    clean.includes('..') ||
    clean.includes('\\') ||
    /[\x00-\x1f\x7f]/.test(clean)
  ) {
    return `Tag pattern must be 1–${MAX_DEPLOY_TAG_PATTERN_LEN} non-whitespace characters without ".." or "\\".`;
  }
  return null;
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

export const isPrivilegedDeployConfig = (spec: {
  allow_bind_mounts?: boolean;
  allow_existing_volumes?: boolean;
  nginx_auto_proxy?: boolean;
  host_port?: number | null;
  k8s_namespace?: string | null;
}): boolean =>
  Boolean(spec.allow_bind_mounts) ||
  Boolean(spec.allow_existing_volumes) ||
  Boolean(spec.nginx_auto_proxy) ||
  (typeof spec.host_port === 'number' && Number.isFinite(spec.host_port) && spec.host_port > 0 && spec.host_port < 1024) ||
  isKubeSystemNs(spec.k8s_namespace);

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

function insertStage6ApprovalFields(
  obj: Record<string, unknown>,
  spec: {
    allow_existing_volumes?: boolean;
    nginx_auto_proxy?: boolean;
    public_domain?: string | null;
    volume_bindings?: readonly DeployVolumeBinding[];
    docker_network?: string | null;
    memory_mb?: number | null;
    cpu_millicores?: number | null;
    healthcheck_kind?: HealthcheckKind | null;
    healthcheck_path?: string | null;
    healthcheck_timeout_secs?: number | null;
  },
): void {
  if (spec.allow_existing_volumes) {
    obj.allow_existing_volumes = true;
  }
  if (spec.nginx_auto_proxy) {
    obj.nginx_auto_proxy = true;
  }
  const normalizedDomain = spec.public_domain?.trim().toLowerCase() || null;
  if (normalizedDomain) {
    obj.public_domain = normalizedDomain;
  }
  if (spec.volume_bindings && spec.volume_bindings.length > 0) {
    obj.volume_bindings = spec.volume_bindings.map((v) => ({
      source: v.source.trim(),
      target: v.target.trim(),
      read_only: Boolean(v.read_only),
    }));
  }
  const normalizedNetwork = spec.docker_network?.trim() || null;
  if (normalizedNetwork) {
    obj.docker_network = normalizedNetwork;
  }
  if (typeof spec.memory_mb === 'number' && Number.isFinite(spec.memory_mb)) {
    obj.memory_mb = spec.memory_mb;
  }
  if (typeof spec.cpu_millicores === 'number' && Number.isFinite(spec.cpu_millicores)) {
    obj.cpu_millicores = spec.cpu_millicores;
  }
  const hcKind = spec.healthcheck_kind ?? DEPLOY_HEALTHCHECK_KIND.TCP;
  if (hcKind !== DEPLOY_HEALTHCHECK_KIND.TCP) {
    obj.healthcheck_kind = hcKind;
  }
  const hcPath = spec.healthcheck_path?.trim() || DEFAULT_DEPLOY_HEALTHCHECK_PATH;
  if (hcPath !== DEFAULT_DEPLOY_HEALTHCHECK_PATH) {
    obj.healthcheck_path = hcPath;
  }
  const hcTimeout =
    typeof spec.healthcheck_timeout_secs === 'number' && Number.isFinite(spec.healthcheck_timeout_secs)
      ? spec.healthcheck_timeout_secs
      : DEFAULT_DEPLOY_HEALTHCHECK_TIMEOUT_SECS;
  if (hcTimeout !== DEFAULT_DEPLOY_HEALTHCHECK_TIMEOUT_SECS) {
    obj.healthcheck_timeout_secs = hcTimeout;
  }
}

function normalizeSpecFields(input: DeployAppSpecInput): Record<string, unknown> {
  const isDf = input.build_kind === DEPLOY_BUILD_KIND.DOCKERFILE;
  const isCmp = input.build_kind === DEPLOY_BUILD_KIND.COMPOSE;
  const isK8s = input.build_kind === DEPLOY_BUILD_KIND.K8S_MANIFEST;
  const obj: Record<string, unknown> = {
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
    target_port: isK8s ? null : (input.target_port ?? null),
    host_port: isK8s ? null : (input.host_port ?? null),
  };
  insertStage6ApprovalFields(obj, {
    allow_existing_volumes: isK8s ? false : input.allow_existing_volumes,
    nginx_auto_proxy: isK8s ? false : input.nginx_auto_proxy,
    public_domain: input.public_domain,
    volume_bindings: isK8s ? undefined : input.volume_bindings,
    docker_network: isK8s ? null : input.docker_network,
    memory_mb: isK8s ? null : input.memory_mb,
    cpu_millicores: isK8s ? null : input.cpu_millicores,
    healthcheck_kind: input.healthcheck_kind,
    healthcheck_path: input.healthcheck_path,
    healthcheck_timeout_secs: input.healthcheck_timeout_secs,
  });
  const normalizedGitProviderId = input.git_provider_id?.trim() || null;
  if (normalizedGitProviderId) {
    obj.git_provider_id = normalizedGitProviderId;
  }
  const normalizedRepoFullName = input.repo_full_name?.trim() || null;
  if (normalizedRepoFullName) {
    obj.repo_full_name = normalizedRepoFullName;
  }
  if (Array.isArray(input.watch_paths) && input.watch_paths.length > 0) {
    const seenPaths = new Set<string>();
    const normalizedPaths: string[] = [];
    for (const rawPath of input.watch_paths) {
      const cleanPath = normalizeWatchPathClient(rawPath);
      if (cleanPath && !seenPaths.has(cleanPath)) {
        seenPaths.add(cleanPath);
        normalizedPaths.push(cleanPath);
      }
    }
    if (normalizedPaths.length > 0) {
      obj.watch_paths = normalizedPaths;
    }
  }
  const normalizedTagPattern = input.tag_pattern?.trim() || null;
  if (normalizedTagPattern) {
    obj.tag_pattern = normalizedTagPattern;
  }
  return obj;
}

/** 1:1 parity with `crates/control-plane/src/deploy/spec.rs:759-986` & `apps.rs:434,610`. */
export const buildDeployAppCreateApprovalPayload = (input: DeployAppSpecInput): Record<string, unknown> =>
  normalizeSpecFields(input);

export function buildDeployAppUpdateApprovalPayload(
  appId: string,
  input: DeployAppSpecInput,
  clear?: DeployAppUpdateClearFlags,
): Record<string, unknown> {
  const payload: Record<string, unknown> = {
    app_id: appId.trim(),
    ...normalizeSpecFields(input),
  };
  if (clear?.clear_memory_mb) {
    payload.clear_memory_mb = true;
  }
  if (clear?.clear_cpu_millicores) {
    payload.clear_cpu_millicores = true;
  }
  if (clear?.clear_docker_network) {
    payload.clear_docker_network = true;
  }
  if (clear?.clear_git_provider) {
    payload.clear_git_provider = true;
    delete payload.git_provider_id;
    delete payload.repo_full_name;
  }
  if (clear?.clear_tag_pattern) {
    payload.clear_tag_pattern = true;
    delete payload.tag_pattern;
  }
  return payload;
}

export function isDeployVolumeBindMount(source: string): boolean {
  const s = source.trim();
  return s.startsWith('/') || s.startsWith('.') || s.startsWith('~') || s.includes('/') || s.includes('\\');
}

export function validateDeployHealthcheckPathClient(path: string): string | null {
  const t = path.trim();
  if (!t || t.length > 256 || !t.startsWith('/') || t.includes('..') || t.includes('\\') || /[\s#\x00-\x1f\x7f]/.test(t)) {
    return 'Healthcheck path must start with / and contain no whitespace, "..", or "#".';
  }
  return null;
}

export function validateDeployDockerNetworkClient(raw: string): string | null {
  const t = raw.trim();
  if (!t) return null;
  if (t.length > 128 || /[\s\x00-\x1f\x7f]/.test(t)) {
    return 'Docker network must be 1-128 chars with no whitespace.';
  }
  const lower = t.toLowerCase();
  if (
    lower === 'host' ||
    lower.startsWith('host:') ||
    lower.startsWith('container:') ||
    lower.startsWith('ns:') ||
    lower.startsWith('service:')
  ) {
    return `Docker network "${t}" is forbidden for security isolation.`;
  }
  if (lower !== 'bridge' && lower !== 'none' && !/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$/.test(t)) {
    return 'Docker network name must match ^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$.';
  }
  return null;
}

export function validateDeployVolumeBindingClient(
  binding: DeployVolumeBinding,
  allowBindMounts: boolean,
): string | null {
  const src = binding.source.trim();
  const tgt = binding.target.trim();
  if (!src) return 'Volume source is required.';
  if (!tgt || !tgt.startsWith('/') || tgt.includes('..') || /[\s\x00-\x1f\x7f]/.test(tgt)) {
    return 'Volume target must be an absolute container path starting with /.';
  }
  if (isDeployVolumeBindMount(src)) {
    if (!allowBindMounts) {
      return `Host bind mount "${src}" requires "Allow Host Bind Mounts" (Admin-Only).`;
    }
    if (!src.startsWith('/') || src.includes('..') || /[\s\x00-\x1f\x7f]/.test(src)) {
      return 'Host bind mount source must be a normalized absolute path without "..".';
    }
  } else if (!/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$/.test(src)) {
    return `Named volume "${src}" must match ^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$.`;
  }
  return null;
}

export const buildDeployAppDeleteApprovalPayload = (
  appId: string,
  opts?: { teardownRuntime?: boolean; removeNginxVhost?: boolean },
): Record<string, unknown> => {
  if (opts?.teardownRuntime || opts?.removeNginxVhost) {
    return {
      app_id: appId.trim(),
      teardown_runtime: Boolean(opts.teardownRuntime),
      remove_nginx_vhost: Boolean(opts.removeNginxVhost),
    };
  }
  return { app_id: appId.trim() };
};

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
  const payload: Record<string, unknown> = {
    app_id: app.id, repo_url: app.repo_url, branch: branch?.trim() || app.branch,
    commit_sha: commitSha?.trim() || null, build_kind: app.build_kind, node_id: app.node_id,
    cluster_id: app.cluster_id, k8s_namespace: app.k8s_namespace, dockerfile_path: app.dockerfile_path,
    compose_path: app.compose_path, manifest_path: app.manifest_path,
    build_context_dir: app.build_context_dir, allow_bind_mounts: app.allow_bind_mounts,
    target_port: app.target_port ?? null, host_port: app.host_port ?? null, registry_ids: sortedRegs,
  };
  insertStage6ApprovalFields(payload, app);
  return payload;
}

export function buildDeployRollbackApprovalPayload(
  app: DeployAppDto,
  release: Pick<DeployReleaseDto, 'id' | 'commit_sha' | 'image_tag'>,
): Record<string, unknown> {
  const payload: Record<string, unknown> = {
    app_id: app.id, release_id: release.id, commit_sha: release.commit_sha ?? null,
    image_tag: release.image_tag ?? null, repo_url: app.repo_url, build_kind: app.build_kind,
    node_id: app.node_id, cluster_id: app.cluster_id, k8s_namespace: app.k8s_namespace,
    dockerfile_path: app.dockerfile_path, compose_path: app.compose_path, manifest_path: app.manifest_path,
    build_context_dir: app.build_context_dir, allow_bind_mounts: app.allow_bind_mounts,
    target_port: app.target_port ?? null, host_port: app.host_port ?? null,
  };
  insertStage6ApprovalFields(payload, app);
  return payload;
}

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
  appId: string,
  stepUpToken?: string,
  opts: DeployCallOptions & { teardownRuntime?: boolean; removeNginxVhost?: boolean } = {},
): Promise<ApiEnvelope<DeleteDeployAppResponse>> {
  const id = appId.trim();
  const qs = new URLSearchParams();
  if (opts.teardownRuntime) qs.set('teardown_runtime', 'true');
  if (opts.removeNginxVhost) qs.set('remove_nginx_vhost', 'true');
  const query = qs.toString();
  return apiClient.request<DeleteDeployAppResponse>(
    `/api/v1/deploy/apps/${enc(id)}${query ? `?${query}` : ''}`,
    govOpts('DELETE', {
      stepUpToken,
      callOpts: opts,
      stepUpMeta: { action: ACTION_DEPLOY_APP_DELETE, targetId: id, summary: `Delete Deploy App (${id.slice(0, 8)})` },
    }),
  );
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

export const buildDeployReleaseStreamUrl = (appId: string, releaseId: string): string =>
  `/api/v1/deploy/apps/${enc(appId.trim())}/releases/${enc(releaseId.trim())}/stream`;

export function cancelDeployRelease(
  appId: string,
  releaseId: string,
  opts: { signal?: AbortSignal } = {},
): Promise<ApiEnvelope<DeployReleaseDto | { cancelled: boolean }>> {
  return apiClient.request<DeployReleaseDto | { cancelled: boolean }>(
    `/api/v1/deploy/apps/${enc(appId.trim())}/releases/${enc(releaseId.trim())}/cancel`,
    { method: 'POST', signal: opts.signal },
  );
}

export const getDeployAppRuntime = (
  appId: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<DeployAppRuntimeDto>> =>
  apiClient.request<DeployAppRuntimeDto>(
    `/api/v1/deploy/apps/${enc(appId.trim())}/runtime`,
    { method: 'GET', signal },
  );

export function getDeployReleaseDiff(
  appId: string,
  releaseId: string,
  compareToId?: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<DeployReleaseDiffDto>> {
  const qs = compareToId?.trim() ? `?compare_to=${enc(compareToId.trim())}` : '';
  return apiClient.request<DeployReleaseDiffDto>(
    `/api/v1/deploy/apps/${enc(appId.trim())}/releases/${enc(releaseId.trim())}/diff${qs}`,
    { method: 'GET', signal },
  );
}

export interface ParsedDotEnvEntry {
  key: string;
  value: string;
  line: number;
  is_secret: boolean;
  is_build_arg: boolean;
}

export interface DotEnvParseResult {
  entries: ParsedDotEnvEntry[];
  errors: string[];
  warnings: string[];
}

export interface DotEnvDiffRow {
  key: string;
  status: EnvDiffStatus;
  is_secret: boolean;
  is_build_arg: boolean;
  existing_is_secret: boolean | null;
}

function unquoteDotEnvValue(rawVal: string): string {
  const trimmed = rawVal.trim();
  if (trimmed.length >= 2 && trimmed.startsWith('"') && trimmed.endsWith('"')) {
    return trimmed
      .slice(1, -1)
      .replace(/\\n/g, '\n')
      .replace(/\\r/g, '\r')
      .replace(/\\t/g, '\t')
      .replace(/\\"/g, '"')
      .replace(/\\\\/g, '\\');
  }
  if (trimmed.length >= 2 && trimmed.startsWith("'") && trimmed.endsWith("'")) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

export function parseDotEnvText(
  raw: string,
  opts: { defaultSecret?: boolean } = {},
): DotEnvParseResult {
  const defaultSecret = opts.defaultSecret ?? true;
  const lines = raw.split(/\r?\n/);
  const errors: string[] = [];
  const warnings: string[] = [];
  const byKey = new Map<string, ParsedDotEnvEntry>();

  for (let i = 0; i < lines.length; i += 1) {
    const lineNum = i + 1;
    let line = lines[i].trim();
    if (!line || line.startsWith('#')) continue;
    if (line.startsWith('export ') || line.startsWith('export\t')) {
      line = line.slice(6).trim();
    }
    const eqIdx = line.indexOf('=');
    if (eqIdx <= 0) {
      errors.push(`Line ${lineNum}: expected KEY=VALUE format.`);
      continue;
    }
    const key = line.slice(0, eqIdx).trim();
    const rawVal = line.slice(eqIdx + 1);
    if (!DEPLOY_ENV_KEY_RE.test(key)) {
      errors.push(`Line ${lineNum}: invalid environment variable key "${key}".`);
      continue;
    }
    if (FORBIDDEN_DEPLOY_PROXY_ENV_KEYS.has(key.toUpperCase())) {
      errors.push(`Line ${lineNum}: proxy override key "${key}" is forbidden.`);
      continue;
    }
    if (byKey.has(key)) {
      warnings.push(`Line ${lineNum}: duplicate key "${key}" overwrote earlier value.`);
    }
    byKey.set(key, {
      key,
      value: unquoteDotEnvValue(rawVal),
      line: lineNum,
      is_secret: defaultSecret,
      is_build_arg: false,
    });
  }

  const entries = Array.from(byKey.values());
  if (entries.length > MAX_DEPLOY_ENV_VARS) {
    errors.push(`Batch exceeds maximum of ${MAX_DEPLOY_ENV_VARS} environment variables.`);
  }
  return { entries, errors, warnings };
}

export function computeDotEnvDiff(
  parsed: readonly ParsedDotEnvEntry[],
  existing: readonly DeployEnvVarDto[],
): DotEnvDiffRow[] {
  const existingMap = new Map(existing.map((v) => [v.env_key, v]));
  return parsed.map((entry) => {
    const prev = existingMap.get(entry.key);
    if (!prev) {
      return {
        key: entry.key,
        status: ENV_DIFF_STATUS.ADDED,
        is_secret: entry.is_secret,
        is_build_arg: entry.is_build_arg,
        existing_is_secret: null,
      };
    }
    const unchanged =
      !prev.is_secret &&
      !entry.is_secret &&
      prev.value === entry.value &&
      prev.is_build_arg === entry.is_build_arg;
    return {
      key: entry.key,
      status: unchanged ? ENV_DIFF_STATUS.UNCHANGED : ENV_DIFF_STATUS.UPDATED,
      is_secret: entry.is_secret,
      is_build_arg: entry.is_build_arg,
      existing_is_secret: prev.is_secret,
    };
  });
}

export function exportMaskSafeEnvTemplate(existing: readonly DeployEnvVarDto[]): string {
  const lines = [
    '# Mask-safe .env key template (secret values are intentionally omitted)',
  ];
  const sorted = [...existing].sort((a, b) => a.env_key.localeCompare(b.env_key));
  for (const item of sorted) {
    if (item.is_secret) {
      lines.push(`# secret (write-only)`);
      lines.push(`${item.env_key}=`);
    } else {
      const val = item.value ?? '';
      const needsQuotes = /[\s#"'\\]/.test(val);
      const formatted = needsQuotes ? `"${val.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"` : val;
      lines.push(`${item.env_key}=${formatted}`);
    }
  }
  return `${lines.join('\n')}\n`;
}
