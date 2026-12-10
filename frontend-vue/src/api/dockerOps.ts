import { apiClient, type ApiEnvelope } from '@/api/client';
import { isSoloDirectConfirmationToken } from '@/api/governance';
import { normalizeSortedRegistryIds, type DockerStackDto } from '@/api/workloads';
import { buildWsUrl } from '@/utils/format';

export const DOCKER_PULL_POLICY = {
  MISSING: 'missing',
  ALWAYS: 'always',
  NEVER: 'never',
} as const;
export type DockerPullPolicy = (typeof DOCKER_PULL_POLICY)[keyof typeof DOCKER_PULL_POLICY];

export const DOCKER_RESTART_POLICY = {
  NO: 'no',
  ALWAYS: 'always',
  UNLESS_STOPPED: 'unless_stopped',
  ON_FAILURE: 'on_failure',
} as const;
export type DockerRestartPolicy =
  (typeof DOCKER_RESTART_POLICY)[keyof typeof DOCKER_RESTART_POLICY];

export const DOCKER_PORT_PROTOCOL = {
  TCP: 'tcp',
  UDP: 'udp',
} as const;
export type DockerPortProtocol =
  (typeof DOCKER_PORT_PROTOCOL)[keyof typeof DOCKER_PORT_PROTOCOL];

export const DOCKER_MOUNT_KIND = {
  VOLUME: 'volume',
  BIND: 'bind',
} as const;
export type DockerMountKind = (typeof DOCKER_MOUNT_KIND)[keyof typeof DOCKER_MOUNT_KIND];

export const DOCKER_STACK_KIND = {
  STRUCTURED: 'structured',
  COMPOSE_YAML: 'compose_yaml',
} as const;
export type DockerStackKind = (typeof DOCKER_STACK_KIND)[keyof typeof DOCKER_STACK_KIND];

export const COMPOSE_ACTION = {
  UP: 'up',
  PULL: 'pull',
  DOWN: 'down',
  PS: 'ps',
  LOGS: 'logs',
} as const;
export type ComposeActionKind = (typeof COMPOSE_ACTION)[keyof typeof COMPOSE_ACTION];

export const COMPOSE_DEPLOY_STATUS = {
  RUNNING: 'running',
  SUCCEEDED: 'succeeded',
  FAILED: 'failed',
} as const;
export type ComposeDeployStatus =
  (typeof COMPOSE_DEPLOY_STATUS)[keyof typeof COMPOSE_DEPLOY_STATUS];

export const COMPOSE_ENV_MODE = {
  KEEP: 'keep',
  REPLACE: 'replace',
  CLEAR: 'clear',
} as const;
export type ComposeEnvUpdateMode = (typeof COMPOSE_ENV_MODE)[keyof typeof COMPOSE_ENV_MODE];

export const CONTAINER_SHELL_PRESET = {
  AUTO: 'auto',
  BASH: 'bash',
  SH: 'sh',
  ASH: 'ash',
  ZSH: 'zsh',
} as const;
export type ContainerShellPreset =
  (typeof CONTAINER_SHELL_PRESET)[keyof typeof CONTAINER_SHELL_PRESET];

export interface ContainerShellPresetOption {
  value: ContainerShellPreset;
  label: string;
  displayCmd: string;
}

export const CONTAINER_SHELL_PRESET_OPTIONS: readonly ContainerShellPresetOption[] = [
  { value: CONTAINER_SHELL_PRESET.AUTO, label: 'Auto (/bin/bash → /bin/sh)', displayCmd: '/bin/bash → /bin/sh' },
  { value: CONTAINER_SHELL_PRESET.BASH, label: '/bin/bash', displayCmd: '/bin/bash -i' },
  { value: CONTAINER_SHELL_PRESET.SH, label: '/bin/sh', displayCmd: '/bin/sh -i' },
  { value: CONTAINER_SHELL_PRESET.ASH, label: '/bin/ash', displayCmd: '/bin/ash -i' },
  { value: CONTAINER_SHELL_PRESET.ZSH, label: '/bin/zsh', displayCmd: '/bin/zsh -i' },
] as const;

export const ACTION_DOCKER_CONTAINER_BIND_MOUNT = 'docker.container.bind_mount';
export const ACTION_DOCKER_STACK_BIND_MOUNT = 'docker.stack.bind_mount';
export const ACTION_DOCKER_STACK_REMOVE_VOLUMES = 'docker.stack.remove_volumes';

export const MAX_COMPOSE_ENV_BYTES = 65_536;
export const MAX_CONTAINER_ENV_VARS = 128;
export const MAX_CONTAINER_PORTS = 64;
export const MAX_CONTAINER_MOUNTS = 32;
export const MAX_CONTAINER_RETRIES_ON_FAILURE = 100;
export const DEFAULT_CONTAINER_STOP_TIMEOUT_SECS = 10;
export const MAX_CONTAINER_STOP_TIMEOUT_SECS = 120;
export const DEFAULT_COMPOSE_LOG_TAIL_LINES = 200;
export const MAX_COMPOSE_LOG_TAIL_LINES = 1000;

export interface ContainerPortBinding {
  host_ip?: string;
  host_port?: number;
  container_port: number;
  protocol?: DockerPortProtocol;
}

export interface ContainerEnvSecretInput {
  key: string;
  value: string;
}

export interface ContainerMountSpec {
  kind: DockerMountKind;
  source: string;
  target: string;
  read_only?: boolean;
}

export interface CreateContainerRequest {
  node_id: string;
  name: string;
  image: string;
  pull_policy?: DockerPullPolicy;
  restart_policy?: DockerRestartPolicy;
  restart_max_retries?: number | null;
  env?: ContainerEnvSecretInput[];
  ports?: ContainerPortBinding[];
  mounts?: ContainerMountSpec[];
  allow_bind_mounts?: boolean;
  network?: string | null;
  extra_networks?: string[];
  cmd?: string[];
  entrypoint?: string[];
  working_dir?: string | null;
  hostname?: string | null;
  labels?: Record<string, string>;
  memory_limit_bytes?: number | null;
  nano_cpus?: number | null;
  start?: boolean;
  registry_id?: string | null;
}

export interface CreateContainerResult {
  id: string;
  name: string;
  image: string;
  started: boolean;
  state: string;
  warnings: string[];
}

export interface RecreateContainerRequest {
  node_id?: string | null;
  new_image?: string | null;
  pull_image?: boolean;
  stop_timeout_secs?: number;
  registry_id?: string | null;
  allow_bind_mounts?: boolean;
}

export interface RecreateContainerResult {
  old_container_id: string;
  new_container_id?: string | null;
  name: string;
  image: string;
  recreated: boolean;
  rolled_back: boolean;
  was_running: boolean;
  failure_reason?: string | null;
  rollback_error?: string | null;
  warnings: string[];
}

export interface ComposeEnvEntryInput {
  key: string;
  value?: string | null;
}

export interface UpsertComposeStackRequest {
  node_id: string;
  name: string;
  compose_yaml: string;
  env_mode?: ComposeEnvUpdateMode;
  env_entries?: ComposeEnvEntryInput[];
  deploy?: boolean;
  registry_ids?: string[];
}

export interface ComposeValidationDto {
  service_names: string[];
  images: string[];
  bind_sources: string[];
}

export interface ComposeServiceStatus {
  service: string;
  container_name: string;
  container_id?: string | null;
  image: string;
  state: string;
  status: string;
  ports: string[];
  health?: string | null;
}

export interface ComposeStackActionResult {
  stack_name: string;
  action: ComposeActionKind;
  status: ComposeDeployStatus;
  exit_code: number;
  output: string;
  truncated: boolean;
  services: ComposeServiceStatus[];
  compose_sha256?: string | null;
  duration_ms: number;
}

export interface ComposeStudioUpsertResponse {
  stack: DockerStackDto;
  result?: ComposeStackActionResult | null;
  validation: ComposeValidationDto;
}

export interface ComposeStackActionRequest {
  service?: string | null;
  tail_lines?: number | null;
  remove_volumes?: boolean;
  remove_files?: boolean;
  registry_ids?: string[];
}

export interface ComposeDeployLogDto {
  id: string;
  name: string;
  stack_kind: DockerStackKind;
  status: string;
  last_deploy_status: ComposeDeployStatus | null;
  last_deploy_log: string | null;
  last_deployed_at: string | null;
  env_keys: string[];
  has_env: boolean;
}

export interface DockerOpsCallOptions {
  approvalRequestId?: string;
  signal?: AbortSignal;
}

export interface ContainerExecWsUrlOptions {
  workspaceId: string;
  containerId: string;
  nodeId?: string | null;
  runtime?: 'docker' | 'k8s';
  shellPreset?: ContainerShellPreset;
  cmd?: string;
  cols?: number;
  rows?: number;
  namespace?: string | null;
  clusterId?: string | null;
  container?: string | null;
  approvalRequestId?: string | null;
}

/**
 * Strips empty tokens and `SOLO_DIRECT_CONFIRMATION_TOKEN` so `X-Step-Up-Token`
 * is strictly omitted in Solo DevOps mode and only carries real TOTP step-up tokens.
 */
export function sanitizeStepUpToken(token?: string | null): string | undefined {
  const trimmed = token?.trim();
  if (!trimmed || isSoloDirectConfirmationToken(trimmed)) {
    return undefined;
  }
  return trimmed;
}

export function isComposeYamlStack(
  stack: Pick<DockerStackDto, 'stack_kind'> | null | undefined,
): boolean {
  return stack?.stack_kind === DOCKER_STACK_KIND.COMPOSE_YAML;
}

export function shellPresetDisplayCmd(preset: ContainerShellPreset): string {
  const match = CONTAINER_SHELL_PRESET_OPTIONS.find((opt) => opt.value === preset);
  return match?.displayCmd ?? '/bin/bash → /bin/sh';
}

export function buildContainerExecWsUrl(opts: ContainerExecWsUrlOptions): string {
  const params = new URLSearchParams({
    workspace_id: opts.workspaceId.trim(),
    cols: String(Math.max(20, Math.min(500, Math.round(opts.cols ?? 120)))),
    rows: String(Math.max(10, Math.min(200, Math.round(opts.rows ?? 36)))),
  });
  if (opts.nodeId?.trim()) params.set('node_id', opts.nodeId.trim());
  if (opts.namespace?.trim()) params.set('namespace', opts.namespace.trim());
  if (opts.clusterId?.trim()) params.set('cluster_id', opts.clusterId.trim());
  if (opts.container?.trim()) params.set('container', opts.container.trim());
  if (opts.approvalRequestId?.trim()) {
    params.set('approval_request_id', opts.approvalRequestId.trim());
  }

  const explicitCmd = opts.cmd?.trim();
  if (explicitCmd) {
    params.set('cmd', explicitCmd);
  } else {
    const preset = opts.shellPreset ?? CONTAINER_SHELL_PRESET.AUTO;
    if (
      preset === CONTAINER_SHELL_PRESET.AUTO ||
      preset === CONTAINER_SHELL_PRESET.BASH ||
      preset === CONTAINER_SHELL_PRESET.SH
    ) {
      params.set('shell', preset);
    } else if (preset === CONTAINER_SHELL_PRESET.ASH) {
      params.set('cmd', '/bin/ash -i');
    } else if (preset === CONTAINER_SHELL_PRESET.ZSH) {
      params.set('cmd', '/bin/zsh -i');
    }
  }

  const encodedId = encodeURIComponent(opts.containerId.trim());
  const runtimePath = opts.runtime === 'k8s' ? 'k8s' : 'docker';
  return buildWsUrl(`/api/v1/workloads/${runtimePath}/${encodedId}/exec?${params.toString()}`);
}

export function buildCreateContainerBindApprovalPayload(
  req: CreateContainerRequest,
): Record<string, unknown> {
  const mounts = (req.mounts ?? []).map((m) => ({
    kind: m.kind,
    source: m.source.trim(),
    target: m.target.trim(),
    read_only: Boolean(m.read_only),
  }));
  const ports = (req.ports ?? []).map((p) => ({
    ...(p.host_ip?.trim() ? { host_ip: p.host_ip.trim() } : {}),
    ...(p.host_port !== undefined ? { host_port: p.host_port } : {}),
    container_port: p.container_port,
    protocol: p.protocol ?? DOCKER_PORT_PROTOCOL.TCP,
  }));
  return {
    node_id: req.node_id,
    name: req.name.trim(),
    image: req.image.trim(),
    pull_policy: req.pull_policy ?? DOCKER_PULL_POLICY.MISSING,
    restart_policy: req.restart_policy ?? DOCKER_RESTART_POLICY.NO,
    restart_max_retries: req.restart_max_retries ?? null,
    mounts,
    ports,
    network: req.network?.trim() || null,
    extra_networks: req.extra_networks ?? [],
    cmd: req.cmd ?? [],
    entrypoint: req.entrypoint ?? [],
    working_dir: req.working_dir?.trim() || null,
    hostname: req.hostname?.trim() || null,
    labels: req.labels ?? {},
    memory_limit_bytes: req.memory_limit_bytes ?? null,
    nano_cpus: req.nano_cpus ?? null,
    start: req.start ?? true,
    env_keys: (req.env ?? []).map((e) => e.key.trim()).filter(Boolean),
    registry_id: req.registry_id || null,
  };
}

export function buildRecreateContainerBindApprovalPayload(opts: {
  nodeId: string;
  containerId: string;
  newImage?: string | null;
  pullImage: boolean;
  stopTimeoutSecs: number;
  registryId?: string | null;
  allowBindMounts: boolean;
}): Record<string, unknown> {
  return {
    node_id: opts.nodeId,
    container_id: opts.containerId,
    new_image: opts.newImage?.trim() || null,
    pull_image: opts.pullImage,
    stop_timeout_secs: opts.stopTimeoutSecs,
    registry_id: opts.registryId || null,
    allow_bind_mounts: opts.allowBindMounts,
  };
}

export function buildComposeDownVolumesApprovalPayload(opts: {
  nodeId: string;
  stackId: string;
  specSha256: string;
  removeFiles: boolean;
}): Record<string, unknown> {
  return {
    node_id: opts.nodeId,
    stack_id: opts.stackId,
    action: COMPOSE_ACTION.DOWN,
    spec_sha256: opts.specSha256,
    bind_sources: [],
    service: null,
    remove_volumes: true,
    remove_files: Boolean(opts.removeFiles),
    registry_ids: [],
  };
}

export function extractRecreateResultFromDetails(
  details: Record<string, unknown> | null | undefined,
): RecreateContainerResult | null {
  if (!details || typeof details !== 'object') return null;
  if (
    typeof details.old_container_id !== 'string' ||
    typeof details.name !== 'string' ||
    typeof details.image !== 'string' ||
    typeof details.recreated !== 'boolean' ||
    typeof details.rolled_back !== 'boolean'
  ) {
    return null;
  }
  return {
    old_container_id: details.old_container_id,
    new_container_id: typeof details.new_container_id === 'string' ? details.new_container_id : null,
    name: details.name,
    image: details.image,
    recreated: details.recreated,
    rolled_back: details.rolled_back,
    was_running: Boolean(details.was_running),
    failure_reason: typeof details.failure_reason === 'string' ? details.failure_reason : null,
    rollback_error: typeof details.rollback_error === 'string' ? details.rollback_error : null,
    warnings: Array.isArray(details.warnings)
      ? details.warnings.filter((w): w is string => typeof w === 'string')
      : [],
  };
}

const DOTENV_KEY_RE = /^[A-Za-z_][A-Za-z0-9_]{0,255}$/;

export function parseDotenvLines(raw: string): {
  entries: ComposeEnvEntryInput[];
  error: string | null;
} {
  const entries: ComposeEnvEntryInput[] = [];
  const seen = new Set<string>();
  const lines = raw.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const withoutExport = trimmed.startsWith('export ') ? trimmed.slice(7).trimStart() : trimmed;
    const eq = withoutExport.indexOf('=');
    if (eq <= 0) {
      return { entries: [], error: `.env line ${i + 1} must be formatted KEY=VALUE.` };
    }
    const key = withoutExport.slice(0, eq).trim();
    const val = withoutExport.slice(eq + 1);
    if (!DOTENV_KEY_RE.test(key)) {
      return { entries: [], error: `Invalid .env variable name "${key}" on line ${i + 1}.` };
    }
    if (seen.has(key)) {
      return { entries: [], error: `Duplicate .env variable "${key}" on line ${i + 1}.` };
    }
    seen.add(key);
    entries.push({ key, value: val });
  }
  return { entries, error: null };
}

export async function createDockerContainer(
  payload: CreateContainerRequest,
  stepUpToken?: string,
  opts: DockerOpsCallOptions = {},
): Promise<ApiEnvelope<CreateContainerResult>> {
  const cleanName = payload.name.trim();
  const cleanMounts = (payload.mounts ?? []).map((m) => ({
    kind: m.kind,
    source: m.source.trim(),
    target: m.target.trim(),
    read_only: Boolean(m.read_only),
  }));
  const hasBinds = cleanMounts.some((m) => m.kind === DOCKER_MOUNT_KIND.BIND);
  const body: CreateContainerRequest = {
    node_id: payload.node_id,
    name: cleanName,
    image: payload.image.trim(),
    pull_policy: payload.pull_policy ?? DOCKER_PULL_POLICY.MISSING,
    restart_policy: payload.restart_policy ?? DOCKER_RESTART_POLICY.NO,
    ...(payload.restart_max_retries !== undefined && payload.restart_max_retries !== null
      ? { restart_max_retries: payload.restart_max_retries }
      : {}),
    env: (payload.env ?? []).map((e) => ({ key: e.key.trim(), value: e.value })),
    ports: (payload.ports ?? []).map((p) => ({
      ...(p.host_ip?.trim() ? { host_ip: p.host_ip.trim() } : {}),
      ...(p.host_port !== undefined ? { host_port: p.host_port } : {}),
      container_port: p.container_port,
      protocol: p.protocol ?? DOCKER_PORT_PROTOCOL.TCP,
    })),
    mounts: cleanMounts,
    allow_bind_mounts: Boolean(payload.allow_bind_mounts || hasBinds),
    ...(payload.network?.trim() ? { network: payload.network.trim() } : {}),
    ...(payload.extra_networks && payload.extra_networks.length > 0
      ? { extra_networks: payload.extra_networks }
      : {}),
    ...(payload.cmd && payload.cmd.length > 0 ? { cmd: payload.cmd } : {}),
    ...(payload.entrypoint && payload.entrypoint.length > 0
      ? { entrypoint: payload.entrypoint }
      : {}),
    ...(payload.working_dir?.trim() ? { working_dir: payload.working_dir.trim() } : {}),
    ...(payload.hostname?.trim() ? { hostname: payload.hostname.trim() } : {}),
    ...(payload.labels && Object.keys(payload.labels).length > 0
      ? { labels: payload.labels }
      : {}),
    ...(payload.memory_limit_bytes ? { memory_limit_bytes: payload.memory_limit_bytes } : {}),
    ...(payload.nano_cpus ? { nano_cpus: payload.nano_cpus } : {}),
    start: payload.start ?? true,
    ...(payload.registry_id ? { registry_id: payload.registry_id } : {}),
  };

  const cleanStepUp = sanitizeStepUpToken(stepUpToken);
  return apiClient.request<CreateContainerResult>('/api/v1/workloads/docker/containers', {
    method: 'POST',
    body: JSON.stringify(body),
    signal: opts.signal,
    ...(cleanStepUp ? { stepUpToken: cleanStepUp } : {}),
    ...(opts.approvalRequestId?.trim()
      ? { approvalRequestId: opts.approvalRequestId.trim() }
      : {}),
    ...(hasBinds
      ? {
          stepUpAction: ACTION_DOCKER_CONTAINER_BIND_MOUNT,
          stepUpTargetId: `${payload.node_id}:${cleanName}`,
          stepUpSummary: `Create Container with Bind Mounts (${cleanName})`,
        }
      : {}),
  });
}

export async function recreateDockerContainer(
  containerId: string,
  payload: RecreateContainerRequest = {},
  stepUpToken?: string,
  opts: DockerOpsCallOptions = {},
): Promise<ApiEnvelope<RecreateContainerResult>> {
  const cleanId = containerId.trim();
  const body: RecreateContainerRequest = {
    ...(payload.node_id ? { node_id: payload.node_id } : {}),
    ...(payload.new_image?.trim() ? { new_image: payload.new_image.trim() } : {}),
    pull_image: payload.pull_image ?? true,
    stop_timeout_secs: Math.max(
      1,
      Math.min(
        MAX_CONTAINER_STOP_TIMEOUT_SECS,
        Math.round(payload.stop_timeout_secs ?? DEFAULT_CONTAINER_STOP_TIMEOUT_SECS),
      ),
    ),
    ...(payload.registry_id ? { registry_id: payload.registry_id } : {}),
    allow_bind_mounts: Boolean(payload.allow_bind_mounts),
  };

  const cleanStepUp = sanitizeStepUpToken(stepUpToken);
  const stepUpTargetId =
    cleanId.includes(':') || !payload.node_id?.trim()
      ? cleanId
      : `${payload.node_id.trim()}:${cleanId}`;
  return apiClient.request<RecreateContainerResult>(
    `/api/v1/workloads/docker/containers/${encodeURIComponent(cleanId)}/recreate`,
    {
      method: 'POST',
      body: JSON.stringify(body),
      signal: opts.signal,
      ...(cleanStepUp ? { stepUpToken: cleanStepUp } : {}),
      ...(opts.approvalRequestId?.trim()
        ? { approvalRequestId: opts.approvalRequestId.trim() }
        : {}),
      ...(body.allow_bind_mounts
        ? {
            stepUpAction: ACTION_DOCKER_CONTAINER_BIND_MOUNT,
            stepUpTargetId,
            stepUpSummary: `Recreate Container with Bind Mounts (${stepUpTargetId})`,
          }
        : {}),
    },
  );
}

export async function upsertComposeStack(
  payload: UpsertComposeStackRequest,
  stepUpToken?: string,
  opts: DockerOpsCallOptions = {},
): Promise<ApiEnvelope<ComposeStudioUpsertResponse>> {
  const cleanName = payload.name.trim();
  const envMode = payload.env_mode ?? COMPOSE_ENV_MODE.KEEP;
  const envEntries =
    envMode === COMPOSE_ENV_MODE.REPLACE
      ? (payload.env_entries ?? []).map((e) => ({
          key: e.key.trim(),
          ...(e.value !== undefined ? { value: e.value } : {}),
        }))
      : [];
  const registryIds = normalizeSortedRegistryIds(payload.registry_ids ?? []);
  const body: UpsertComposeStackRequest = {
    node_id: payload.node_id,
    name: cleanName,
    compose_yaml: payload.compose_yaml,
    env_mode: envMode,
    env_entries: envEntries,
    deploy: Boolean(payload.deploy),
    registry_ids: registryIds,
  };

  const cleanStepUp = sanitizeStepUpToken(stepUpToken);
  return apiClient.request<ComposeStudioUpsertResponse>('/api/v1/workloads/docker/stacks/compose', {
    method: 'POST',
    body: JSON.stringify(body),
    signal: opts.signal,
    ...(cleanStepUp ? { stepUpToken: cleanStepUp } : {}),
    ...(opts.approvalRequestId?.trim()
      ? { approvalRequestId: opts.approvalRequestId.trim() }
      : {}),
    stepUpAction: ACTION_DOCKER_STACK_BIND_MOUNT,
    stepUpTargetId: `${payload.node_id}:${cleanName}`,
    stepUpSummary: `Compose Stack Upsert (${cleanName})`,
  });
}

export async function runComposeStackAction(
  stackId: string,
  action: ComposeActionKind,
  payload: ComposeStackActionRequest = {},
  stepUpToken?: string,
  opts: DockerOpsCallOptions = {},
): Promise<ApiEnvelope<ComposeStackActionResult>> {
  const cleanStackId = stackId.trim();
  const isDown = action === COMPOSE_ACTION.DOWN;
  const body: ComposeStackActionRequest = {
    ...(payload.service?.trim() ? { service: payload.service.trim() } : {}),
    ...(payload.tail_lines !== undefined && payload.tail_lines !== null
      ? {
          tail_lines: Math.max(
            1,
            Math.min(MAX_COMPOSE_LOG_TAIL_LINES, Math.round(payload.tail_lines)),
          ),
        }
      : {}),
    ...(isDown && payload.remove_volumes ? { remove_volumes: true } : {}),
    ...(isDown && payload.remove_files ? { remove_files: true } : {}),
    ...(payload.registry_ids && payload.registry_ids.length > 0
      ? { registry_ids: normalizeSortedRegistryIds(payload.registry_ids) }
      : {}),
  };

  const cleanStepUp = sanitizeStepUpToken(stepUpToken);
  return apiClient.request<ComposeStackActionResult>(
    `/api/v1/workloads/docker/stacks/${encodeURIComponent(cleanStackId)}/compose/${encodeURIComponent(action)}`,
    {
      method: 'POST',
      body: JSON.stringify(body),
      signal: opts.signal,
      ...(cleanStepUp ? { stepUpToken: cleanStepUp } : {}),
      ...(opts.approvalRequestId?.trim()
        ? { approvalRequestId: opts.approvalRequestId.trim() }
        : {}),
      ...(isDown && payload.remove_volumes
        ? {
            stepUpAction: ACTION_DOCKER_STACK_REMOVE_VOLUMES,
            stepUpTargetId: cleanStackId,
            stepUpSummary: 'Compose Down & Remove Volumes',
          }
        : action === COMPOSE_ACTION.UP
          ? {
              stepUpAction: ACTION_DOCKER_STACK_BIND_MOUNT,
              stepUpTargetId: cleanStackId,
              stepUpSummary: 'Compose Stack Up (Bind Mounts)',
            }
          : {}),
    },
  );
}

export async function getComposeDeployLog(
  stackId: string,
  params: { signal?: AbortSignal } = {},
): Promise<ApiEnvelope<ComposeDeployLogDto>> {
  return apiClient.request<ComposeDeployLogDto>(
    `/api/v1/workloads/docker/stacks/${encodeURIComponent(stackId.trim())}/deploy-log`,
    { method: 'GET', signal: params.signal },
  );
}
