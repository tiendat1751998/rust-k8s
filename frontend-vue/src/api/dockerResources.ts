import { apiClient, type ApiEnvelope } from '@/api/client';

export const DOCKER_NAME_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$/;
export const MAX_COMPOSE_YAML_BYTES = 262_144;
export const MAX_DOCKER_STOP_TIMEOUT_SECS = 120;
export const MAX_DOCKER_LOG_TAIL_LINES = 500;

const DOCKER_MOUNT_KIND_VALUE = {
  VOLUME: 'volume',
  BIND: 'bind',
} as const;

const FILTER_ALL = 'all' as const;

export interface CommandOutcomeDto {
  ok: boolean;
  message: string;
  detail?: string | null;
}

export interface DockerContainerLogsDto {
  container_id: string;
  lines: string[];
  truncated: boolean;
}

export type DockerMountKind = 'volume' | 'bind';
export type StackStatus =
  | 'pending'
  | 'reconciling'
  | 'running'
  | 'degraded'
  | 'failed'
  | 'stopped'
  | 'removed'
  | string;

export interface DockerMountSpec {
  kind: DockerMountKind;
  source: string;
  target: string;
  read_only: boolean;
}

export interface DockerPortPublishSpec {
  host_ip?: string | null;
  host_port?: number | null;
  container_port: number;
  protocol: string;
}

export interface DockerStackServiceSpec {
  image: string;
  command: string[];
  environment: Record<string, string>;
  ports: DockerPortPublishSpec[];
  volumes: DockerMountSpec[];
  networks: string[];
  restart_policy?: string | null;
  replicas: number;
  labels: Record<string, string>;
  memory_limit_bytes?: number | null;
  nano_cpus?: number | null;
}

export interface DockerStackVolumeSpec {
  driver?: string | null;
  driver_opts: Record<string, string>;
  labels: Record<string, string>;
  external: boolean;
}

export interface DockerStackNetworkSpec {
  driver?: string | null;
  internal: boolean;
  attachable: boolean;
  labels: Record<string, string>;
  external: boolean;
}

export interface DockerStackSpec {
  services: Record<string, DockerStackServiceSpec>;
  volumes: Record<string, DockerStackVolumeSpec>;
  networks: Record<string, DockerStackNetworkSpec>;
}

export interface ComposeStudioNormalizedSpec {
  compose_studio?: boolean;
  services?: string[];
}

export type DockerStackNormalizedSpec = DockerStackSpec | ComposeStudioNormalizedSpec;

export function isStructuredStackSpec(
  spec: DockerStackNormalizedSpec | null | undefined,
): spec is DockerStackSpec {
  return Boolean(spec && spec.services && !Array.isArray(spec.services));
}

export interface DockerStackDto {
  id: string;
  workspace_id: string;
  node_id: string;
  name: string;
  stack_kind?: 'structured' | 'compose_yaml';
  compose_yaml: string;
  normalized_spec: DockerStackNormalizedSpec;
  spec_sha256: string;
  status: StackStatus;
  services_count: number;
  env_keys?: string[];
  has_env?: boolean;
  last_deploy_status?: 'running' | 'succeeded' | 'failed' | null;
  last_deployed_at?: string | null;
  last_error: string | null;
  last_reconciled_at: string | null;
  locked_until: string | null;
  created_at: string;
  updated_at: string;
}

export interface DockerStackServiceStatus {
  name: string;
  image: string;
  desired_replicas: number;
  running_replicas: number;
  status: string;
  container_ids: string[];
}

export interface DockerStackInspectReport {
  stack_name: string;
  spec_sha256: string;
  services: DockerStackServiceStatus[];
  status: string;
}

export interface DockerStackGetResponse extends DockerStackDto {
  live?: DockerStackInspectReport | null;
}

export interface StackServiceDiff {
  added: string[];
  removed: string[];
  changed: string[];
  unchanged: string[];
}

export interface PreviewStackRequest {
  node_id: string;
  name: string;
  compose_yaml: string;
}

export interface PreviewStackResponse {
  node_id: string;
  name: string;
  spec: DockerStackSpec;
  spec_sha256: string;
  has_bind_mounts: boolean;
  services_count: number;
  existing_stack_id: string | null;
  existing_spec_sha256: string | null;
  diff: StackServiceDiff;
}

export interface DeployStackRequest {
  node_id: string;
  name: string;
  compose_yaml: string;
  registry_ids?: string[];
}

export interface ReconcileStackRequest {
  registry_ids?: string[];
}

export interface DeployStackResponse {
  stack: DockerStackDto;
  report: DockerStackInspectReport;
}

export interface DockerStackRemovedReport {
  stack_name: string;
  removed_containers: number;
  removed_networks: number;
  removed_volumes: number;
}

export interface ListStacksFilter {
  cursor?: string;
  limit?: number;
  node_id?: string;
  status?: string;
}

export interface DockerNodeResourceList<T> {
  node_id: string;
  items: T[];
  truncated?: boolean;
  total_count?: number;
}

export interface DockerVolumeDto {
  name: string;
  driver: string;
  mountpoint: string;
  created_at?: string | null;
  labels: Record<string, string>;
  scope: string;
}

export interface CreateDockerVolumeRequest {
  node_id?: string;
  name: string;
  driver?: string;
  labels?: Record<string, string>;
}

export interface DockerNetworkDto {
  id: string;
  name: string;
  driver: string;
  scope: string;
  internal: boolean;
  attachable: boolean;
  containers_count: number;
  labels: Record<string, string>;
}

export interface CreateDockerNetworkRequest {
  node_id?: string;
  name: string;
  driver?: 'bridge' | 'overlay';
  internal?: boolean;
  attachable?: boolean;
  labels?: Record<string, string>;
}

export interface DockerImageDto {
  id: string;
  repo_tags: string[];
  size_bytes: number;
  created_at: number;
}

export interface PullDockerImageRequest {
  node_id?: string;
  image: string;
  registry_id?: string | null;
}

export interface PruneDockerImagesRequest {
  node_id?: string;
  dangling_only?: boolean;
}

export interface DockerPruneReport {
  removed_count: number;
  reclaimed_bytes: number;
  removed_ids: string[];
}

export function isReservedNetworkName(raw: string): boolean {
  const norm = raw.trim().toLowerCase();
  return norm === 'bridge' || norm === 'host' || norm === 'none';
}

export function validateDockerResourceName(raw: string, label = 'Name'): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return `${label} is required.`;
  if (!DOCKER_NAME_REGEX.test(trimmed)) {
    return `${label} must match ^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$ (1–63 chars).`;
  }
  return null;
}

export function parseKeyValueLines(raw: string): {
  labels: Record<string, string>;
  error: string | null;
} {
  const labels: Record<string, string> = {};
  const lines = raw.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i].trim();
    if (!line) continue;
    const eq = line.indexOf('=');
    if (eq <= 0) {
      return {
        labels: {},
        error: `Label line ${i + 1} ("${line}") must be formatted key=value.`,
      };
    }
    const key = line.slice(0, eq).trim();
    const val = line.slice(eq + 1).trim();
    if (!key) {
      return { labels: {}, error: `Label line ${i + 1} has an empty key.` };
    }
    labels[key] = val;
  }
  return { labels, error: null };
}

export function stackHasBindMounts(spec: DockerStackNormalizedSpec | null | undefined): boolean {
  if (!isStructuredStackSpec(spec)) return false;
  return Object.values(spec.services).some((svc) =>
    svc.volumes?.some((mount) => mount.kind === DOCKER_MOUNT_KIND_VALUE.BIND),
  );
}

export function normalizeSortedRegistryIds(ids: string[]): string[] {
  return Array.from(new Set(ids.map((id) => id.trim()).filter(Boolean))).sort();
}

export function buildDockerContainerRemovePayload(
  nodeId: string,
  containerId: string,
  force: boolean,
): Record<string, unknown> {
  return {
    node_id: nodeId,
    container_id: containerId,
    force: Boolean(force),
  };
}

export async function listDockerStacks(
  filter: ListStacksFilter = {},
  signal?: AbortSignal,
): Promise<ApiEnvelope<DockerStackDto[]>> {
  const params = new URLSearchParams();
  if (filter.cursor) params.set('cursor', filter.cursor);
  if (filter.limit !== undefined) {
    params.set('limit', String(Math.min(100, Math.max(1, filter.limit))));
  }
  if (filter.node_id) params.set('node_id', filter.node_id);
  if (filter.status && filter.status !== FILTER_ALL) params.set('status', filter.status);
  const qs = params.toString();
  return apiClient.request<DockerStackDto[]>(
    `/api/v1/workloads/docker/stacks${qs ? `?${qs}` : ''}`,
    { method: 'GET', signal },
  );
}

export async function previewDockerStack(
  payload: PreviewStackRequest,
  signal?: AbortSignal,
): Promise<ApiEnvelope<PreviewStackResponse>> {
  return apiClient.request<PreviewStackResponse>('/api/v1/workloads/docker/stacks/preview', {
    method: 'POST',
    body: JSON.stringify({
      node_id: payload.node_id,
      name: payload.name.trim(),
      compose_yaml: payload.compose_yaml,
    }),
    signal,
  });
}

export async function deployDockerStack(
  payload: DeployStackRequest,
  stepUpToken?: string,
  approvalRequestId?: string,
): Promise<ApiEnvelope<DeployStackResponse>> {
  const cleanName = payload.name.trim();
  const registryIds = normalizeSortedRegistryIds(payload.registry_ids ?? []);
  return apiClient.request<DeployStackResponse>('/api/v1/workloads/docker/stacks', {
    method: 'POST',
    body: JSON.stringify({
      node_id: payload.node_id,
      name: cleanName,
      compose_yaml: payload.compose_yaml,
      registry_ids: registryIds,
    }),
    stepUpToken,
    approvalRequestId,
    stepUpAction: 'stack.deploy_bind_mounts',
    stepUpTargetId: `${payload.node_id}:${cleanName}`,
    stepUpSummary: `Deploy Compose Stack with Bind Mounts (${cleanName})`,
  });
}

export async function getDockerStack(
  id: string,
  live = false,
  signal?: AbortSignal,
): Promise<ApiEnvelope<DockerStackGetResponse>> {
  const qs = live ? '?live=true' : '';
  return apiClient.request<DockerStackGetResponse>(
    `/api/v1/workloads/docker/stacks/${encodeURIComponent(id)}${qs}`,
    { method: 'GET', signal },
  );
}

export async function reconcileDockerStack(
  id: string,
  payload: ReconcileStackRequest = {},
  stepUpToken?: string,
  approvalRequestId?: string,
): Promise<ApiEnvelope<DeployStackResponse>> {
  const registryIds = normalizeSortedRegistryIds(payload.registry_ids ?? []);
  return apiClient.request<DeployStackResponse>(
    `/api/v1/workloads/docker/stacks/${encodeURIComponent(id)}/reconcile`,
    {
      method: 'POST',
      body: JSON.stringify({ registry_ids: registryIds }),
      stepUpToken,
      approvalRequestId,
      stepUpAction: 'stack.deploy_bind_mounts',
      stepUpTargetId: id,
      stepUpSummary: 'Reconcile Compose Stack with Bind Mounts',
    },
  );
}

export async function deleteDockerStack(
  id: string,
  removeVolumes = false,
  stepUpToken?: string,
  approvalRequestId?: string,
): Promise<ApiEnvelope<DockerStackRemovedReport>> {
  return apiClient.request<DockerStackRemovedReport>(
    `/api/v1/workloads/docker/stacks/${encodeURIComponent(id)}?remove_volumes=${removeVolumes ? 'true' : 'false'}`,
    {
      method: 'DELETE',
      stepUpToken,
      approvalRequestId,
      ...(removeVolumes
        ? {
            stepUpAction: 'stack.remove_volumes',
            stepUpTargetId: id,
            stepUpSummary: 'Delete Compose Stack & Remove Volumes',
          }
        : {}),
    },
  );
}

export async function listDockerVolumes(
  nodeId?: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<DockerNodeResourceList<DockerVolumeDto>>> {
  const qs = nodeId ? `?node_id=${encodeURIComponent(nodeId)}` : '';
  return apiClient.request<DockerNodeResourceList<DockerVolumeDto>>(
    `/api/v1/workloads/docker/volumes${qs}`,
    { method: 'GET', signal },
  );
}

export async function createDockerVolume(
  payload: CreateDockerVolumeRequest,
): Promise<ApiEnvelope<DockerVolumeDto>> {
  const body: CreateDockerVolumeRequest = {
    name: payload.name.trim(),
    ...(payload.node_id ? { node_id: payload.node_id } : {}),
    ...(payload.driver?.trim() ? { driver: payload.driver.trim() } : {}),
    ...(payload.labels && Object.keys(payload.labels).length > 0 ? { labels: payload.labels } : {}),
  };
  return apiClient.request<DockerVolumeDto>('/api/v1/workloads/docker/volumes', {
    method: 'POST',
    body: JSON.stringify(body),
  });
}

export async function deleteDockerVolume(
  name: string,
  opts: {
    nodeId?: string;
    force?: boolean;
    stepUpToken?: string;
    approvalRequestId?: string;
  } = {},
): Promise<ApiEnvelope<{ removed: boolean; name: string }>> {
  const cleanName = name.trim();
  const params = new URLSearchParams();
  if (opts.nodeId) params.set('node_id', opts.nodeId);
  if (opts.force) params.set('force', 'true');
  const qs = params.toString();
  return apiClient.request<{ removed: boolean; name: string }>(
    `/api/v1/workloads/docker/volumes/${encodeURIComponent(cleanName)}${qs ? `?${qs}` : ''}`,
    {
      method: 'DELETE',
      stepUpToken: opts.stepUpToken,
      approvalRequestId: opts.approvalRequestId,
      stepUpAction: 'volume.remove',
      stepUpTargetId: opts.nodeId ? `${opts.nodeId}:${cleanName}` : cleanName,
      stepUpSummary: `Remove Docker Volume (${cleanName})`,
    },
  );
}

export async function pruneDockerVolumes(
  nodeId?: string,
  stepUpToken?: string,
  approvalRequestId?: string,
): Promise<ApiEnvelope<DockerPruneReport>> {
  return apiClient.request<DockerPruneReport>('/api/v1/workloads/docker/volumes/prune', {
    method: 'POST',
    body: JSON.stringify(nodeId ? { node_id: nodeId } : {}),
    stepUpToken,
    approvalRequestId,
    stepUpAction: 'volume.prune',
    stepUpTargetId: nodeId,
    stepUpSummary: 'Prune Unused Docker Volumes',
  });
}

export async function listDockerNetworks(
  nodeId?: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<DockerNodeResourceList<DockerNetworkDto>>> {
  const qs = nodeId ? `?node_id=${encodeURIComponent(nodeId)}` : '';
  return apiClient.request<DockerNodeResourceList<DockerNetworkDto>>(
    `/api/v1/workloads/docker/networks${qs}`,
    { method: 'GET', signal },
  );
}

export async function createDockerNetwork(
  payload: CreateDockerNetworkRequest,
): Promise<ApiEnvelope<DockerNetworkDto>> {
  const body: CreateDockerNetworkRequest = {
    name: payload.name.trim(),
    ...(payload.node_id ? { node_id: payload.node_id } : {}),
    ...(payload.driver ? { driver: payload.driver } : {}),
    internal: Boolean(payload.internal),
    attachable: Boolean(payload.attachable),
    ...(payload.labels && Object.keys(payload.labels).length > 0 ? { labels: payload.labels } : {}),
  };
  return apiClient.request<DockerNetworkDto>('/api/v1/workloads/docker/networks', {
    method: 'POST',
    body: JSON.stringify(body),
  });
}

export async function deleteDockerNetwork(
  idOrName: string,
  nodeId?: string,
): Promise<ApiEnvelope<{ removed: boolean; id_or_name: string }>> {
  const qs = nodeId ? `?node_id=${encodeURIComponent(nodeId)}` : '';
  return apiClient.request<{ removed: boolean; id_or_name: string }>(
    `/api/v1/workloads/docker/networks/${encodeURIComponent(idOrName.trim())}${qs}`,
    { method: 'DELETE' },
  );
}

export async function pruneDockerNetworks(
  nodeId?: string,
  stepUpToken?: string,
  approvalRequestId?: string,
): Promise<ApiEnvelope<DockerPruneReport>> {
  return apiClient.request<DockerPruneReport>('/api/v1/workloads/docker/networks/prune', {
    method: 'POST',
    body: JSON.stringify(nodeId ? { node_id: nodeId } : {}),
    stepUpToken,
    approvalRequestId,
    stepUpAction: 'network.prune',
    stepUpTargetId: nodeId,
    stepUpSummary: 'Prune Unused Docker Networks',
  });
}

export async function listDockerImages(
  nodeId?: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<DockerNodeResourceList<DockerImageDto>>> {
  const qs = nodeId ? `?node_id=${encodeURIComponent(nodeId)}` : '';
  return apiClient.request<DockerNodeResourceList<DockerImageDto>>(
    `/api/v1/workloads/docker/images${qs}`,
    { method: 'GET', signal },
  );
}

export async function pullDockerImage(
  payload: PullDockerImageRequest,
): Promise<ApiEnvelope<DockerImageDto>> {
  const body: PullDockerImageRequest = {
    image: payload.image.trim(),
    ...(payload.node_id ? { node_id: payload.node_id } : {}),
    ...(payload.registry_id ? { registry_id: payload.registry_id } : {}),
  };
  return apiClient.request<DockerImageDto>('/api/v1/workloads/docker/images/pull', {
    method: 'POST',
    body: JSON.stringify(body),
  });
}

export function buildDockerImagePullStreamUrl(): string {
  return '/api/v1/workloads/docker/images/pull/stream';
}

export async function deleteDockerImage(
  imageId: string,
  opts: {
    nodeId?: string;
    force?: boolean;
    stepUpToken?: string;
    approvalRequestId?: string;
  } = {},
): Promise<ApiEnvelope<{ removed: boolean; image_id: string }>> {
  const cleanId = imageId.trim();
  const params = new URLSearchParams();
  if (opts.nodeId) params.set('node_id', opts.nodeId);
  if (opts.force) params.set('force', 'true');
  const qs = params.toString();
  return apiClient.request<{ removed: boolean; image_id: string }>(
    `/api/v1/workloads/docker/images/${encodeURIComponent(cleanId)}${qs ? `?${qs}` : ''}`,
    {
      method: 'DELETE',
      stepUpToken: opts.stepUpToken,
      approvalRequestId: opts.approvalRequestId,
      stepUpAction: 'image.remove',
      stepUpTargetId: opts.nodeId ? `${opts.nodeId}:${cleanId}` : cleanId,
      stepUpSummary: `Remove Docker Image (${cleanId.slice(0, 24)})`,
    },
  );
}

export async function pruneDockerImages(
  payload: PruneDockerImagesRequest = {},
  stepUpToken?: string,
  approvalRequestId?: string,
): Promise<ApiEnvelope<DockerPruneReport>> {
  return apiClient.request<DockerPruneReport>('/api/v1/workloads/docker/images/prune', {
    method: 'POST',
    body: JSON.stringify({
      ...(payload.node_id ? { node_id: payload.node_id } : {}),
      dangling_only: Boolean(payload.dangling_only),
    }),
    stepUpToken,
    approvalRequestId,
    stepUpAction: 'image.prune',
    stepUpTargetId: payload.node_id,
    stepUpSummary: 'Prune Docker Images',
  });
}

export async function startDockerContainer(
  compositeId: string,
): Promise<ApiEnvelope<CommandOutcomeDto>> {
  return apiClient.request<CommandOutcomeDto>(
    `/api/v1/workloads/docker/containers/${encodeURIComponent(compositeId)}/start`,
    { method: 'POST' },
  );
}

export async function stopDockerContainer(
  compositeId: string,
  timeoutSecs?: number,
): Promise<ApiEnvelope<CommandOutcomeDto>> {
  const qs =
    timeoutSecs !== undefined
      ? `?timeout_secs=${Math.max(1, Math.min(MAX_DOCKER_STOP_TIMEOUT_SECS, Math.round(timeoutSecs)))}`
      : '';
  return apiClient.request<CommandOutcomeDto>(
    `/api/v1/workloads/docker/containers/${encodeURIComponent(compositeId)}/stop${qs}`,
    { method: 'POST' },
  );
}

export async function removeDockerContainer(
  compositeId: string,
  opts: {
    force?: boolean;
    stepUpToken?: string;
    approvalRequestId?: string;
  } = {},
): Promise<ApiEnvelope<CommandOutcomeDto>> {
  const qs = opts.force ? '?force=true' : '';
  return apiClient.request<CommandOutcomeDto>(
    `/api/v1/workloads/docker/containers/${encodeURIComponent(compositeId)}${qs}`,
    {
      method: 'DELETE',
      stepUpToken: opts.stepUpToken,
      approvalRequestId: opts.approvalRequestId,
      stepUpAction: 'docker.container.remove',
      stepUpTargetId: compositeId,
      stepUpSummary: `Remove Docker Container (${compositeId})`,
    },
  );
}

export async function fetchDockerContainerLogs(
  compositeId: string,
  tail = 200,
  signal?: AbortSignal,
): Promise<ApiEnvelope<DockerContainerLogsDto>> {
  const safeTail = Math.max(1, Math.min(MAX_DOCKER_LOG_TAIL_LINES, Math.round(tail)));
  return apiClient.request<DockerContainerLogsDto>(
    `/api/v1/workloads/docker/containers/${encodeURIComponent(compositeId)}/logs?tail=${safeTail}`,
    { method: 'GET', signal },
  );
}
