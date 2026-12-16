import { apiClient, requireWorkspaceId, type ApiEnvelope } from '@/api/client';
import { NIL_CLUSTER_UUID } from '@/api/k8sExtended';
import { useAuthStore } from '@/stores/authStore';

export const WORKLOAD_RUNTIME = {
  K8S: 'k8s',
  DOCKER: 'docker',
  SWARM: 'swarm',
} as const;

export const WORKLOAD_HEALTH = {
  RUNNING: 'running',
  STOPPED: 'stopped',
  DEGRADED: 'degraded',
} as const;

export type WorkloadHealth = (typeof WORKLOAD_HEALTH)[keyof typeof WORKLOAD_HEALTH];

const RUNNING_WORKLOAD_STATUSES = new Set([
  'ready',
  'running',
  'available',
  'active',
  'clusterip',
  'succeeded',
  'completed',
  'healthy',
  'up',
]);

const STOPPED_WORKLOAD_STATUSES = new Set([
  'stopped',
  'exited',
  'created',
  'paused',
  'dead',
  'removing',
  'restarting',
  'updating',
  'pending',
  'inactive',
  'scaled_to_zero',
]);

export function classifyWorkloadHealth(status: string | null | undefined): WorkloadHealth {
  const norm = (status ?? '').trim().toLowerCase();
  if (!norm) return WORKLOAD_HEALTH.STOPPED;
  if (RUNNING_WORKLOAD_STATUSES.has(norm) || norm.startsWith('up ')) {
    return WORKLOAD_HEALTH.RUNNING;
  }
  if (
    STOPPED_WORKLOAD_STATUSES.has(norm) ||
    norm.startsWith('exited') ||
    norm.startsWith('stopped') ||
    norm.startsWith('paused') ||
    norm.startsWith('created') ||
    norm.startsWith('updating') ||
    norm.startsWith('pending')
  ) {
    return WORKLOAD_HEALTH.STOPPED;
  }
  return WORKLOAD_HEALTH.DEGRADED;
}

export const WORKLOAD_KIND = {
  DEPLOYMENT: 'deployment',
  POD: 'pod',
  CONTAINER: 'container',
  SERVICE: 'service',
  CONFIGMAP: 'configmap',
} as const;

export const K8S_EXPLORER_KIND = {
  DEPLOYMENT: 'deployment',
  POD: 'pod',
  STATEFULSET: 'statefulset',
  DAEMONSET: 'daemonset',
  JOB: 'job',
  CRONJOB: 'cronjob',
  SERVICE: 'service',
  INGRESS: 'ingress',
  PVC: 'pvc',
  CONFIGMAP: 'configmap',
  NAMESPACE: 'namespace',
  NODE: 'node',
  EVENT: 'event',
} as const;

export type K8sExplorerKind = (typeof K8S_EXPLORER_KIND)[keyof typeof K8S_EXPLORER_KIND];

export const K8S_EXPLORER_KINDS_LIST: readonly { kind: K8sExplorerKind; label: string }[] = [
  { kind: K8S_EXPLORER_KIND.POD, label: 'Pods' },
  { kind: K8S_EXPLORER_KIND.DEPLOYMENT, label: 'Deployments' },
  { kind: K8S_EXPLORER_KIND.STATEFULSET, label: 'StatefulSets' },
  { kind: K8S_EXPLORER_KIND.DAEMONSET, label: 'DaemonSets' },
  { kind: K8S_EXPLORER_KIND.JOB, label: 'Jobs' },
  { kind: K8S_EXPLORER_KIND.CRONJOB, label: 'CronJobs' },
  { kind: K8S_EXPLORER_KIND.SERVICE, label: 'Services' },
  { kind: K8S_EXPLORER_KIND.INGRESS, label: 'Ingresses' },
  { kind: K8S_EXPLORER_KIND.PVC, label: 'PVCs' },
  { kind: K8S_EXPLORER_KIND.CONFIGMAP, label: 'ConfigMaps' },
  { kind: K8S_EXPLORER_KIND.NAMESPACE, label: 'Namespaces' },
  { kind: K8S_EXPLORER_KIND.NODE, label: 'Nodes' },
  { kind: K8S_EXPLORER_KIND.EVENT, label: 'Events' },
] as const;

const K8S_EXPLORER_CANONICAL_MAP: Record<K8sExplorerKind, string> = {
  [K8S_EXPLORER_KIND.DEPLOYMENT]: 'deployment',
  [K8S_EXPLORER_KIND.POD]: 'pod',
  [K8S_EXPLORER_KIND.STATEFULSET]: 'stateful_set',
  [K8S_EXPLORER_KIND.DAEMONSET]: 'daemon_set',
  [K8S_EXPLORER_KIND.JOB]: 'job',
  [K8S_EXPLORER_KIND.CRONJOB]: 'cron_job',
  [K8S_EXPLORER_KIND.SERVICE]: 'service',
  [K8S_EXPLORER_KIND.INGRESS]: 'ingress',
  [K8S_EXPLORER_KIND.PVC]: 'pvc',
  [K8S_EXPLORER_KIND.CONFIGMAP]: 'config_map',
  [K8S_EXPLORER_KIND.NAMESPACE]: 'namespace',
  [K8S_EXPLORER_KIND.NODE]: 'node',
  [K8S_EXPLORER_KIND.EVENT]: 'event',
};

export function k8sExplorerCanonicalKind(kind: K8sExplorerKind): string {
  return K8S_EXPLORER_CANONICAL_MAP[kind] ?? kind;
}

export function normalizeK8sExplorerKind(raw: string): K8sExplorerKind {
  const norm = raw.trim().toLowerCase();
  if (norm === 'stateful_set' || norm === K8S_EXPLORER_KIND.STATEFULSET) return K8S_EXPLORER_KIND.STATEFULSET;
  if (norm === 'daemon_set' || norm === K8S_EXPLORER_KIND.DAEMONSET) return K8S_EXPLORER_KIND.DAEMONSET;
  if (norm === 'cron_job' || norm === K8S_EXPLORER_KIND.CRONJOB) return K8S_EXPLORER_KIND.CRONJOB;
  if (norm === 'config_map' || norm === K8S_EXPLORER_KIND.CONFIGMAP) return K8S_EXPLORER_KIND.CONFIGMAP;
  for (const val of Object.values(K8S_EXPLORER_KIND)) {
    if (norm === val) return val;
  }
  return K8S_EXPLORER_KIND.POD;
}

export function isClusterScopedExplorerKind(kind: K8sExplorerKind): boolean {
  return kind === K8S_EXPLORER_KIND.NODE || kind === K8S_EXPLORER_KIND.NAMESPACE;
}

export interface K8sExplorerItemDto {
  cluster_id: string;
  kind: string;
  namespace: string | null;
  name: string;
  status: string;
  summary: string;
  created_at: string | null;
  unschedulable: boolean | null;
  containers: string[];
  node_name: string | null;
  reason: string | null;
  message: string | null;
  event_type: string | null;
  count: number | null;
  involved_object: string | null;
}

export interface K8sExplorerListResponse {
  cluster_id: string;
  kind: string;
  items: K8sExplorerItemDto[];
}

export interface K8sEventsListResponse {
  cluster_id: string;
  items: K8sExplorerItemDto[];
}

export interface K8sNodeCordonResponse {
  cluster_id: string;
  node: string;
  unschedulable: boolean;
}

export {
  APPROVAL_UUID_REGEX,
  buildApprovalHelper,
  canonicalJsonStringify,
  canonicalizeJsonValue,
  computeCanonicalSha256Hex,
  validateOptionalApprovalUuid,
  type ApprovalHelperBundle,
} from '@/api/approvals';
export * from '@/api/dockerResources';
export * from '@/api/k8sExtended';

export interface WorkloadSummary {
  id: string;
  runtime: 'k8s' | 'docker' | 'swarm' | string;
  kind: string;
  name: string;
  namespace: string | null;
  cluster_id?: string | null;
  node_id: string | null;
  node_name: string | null;
  image: string | null;
  status: string;
  replicas_desired: number | null;
  replicas_ready: number | null;
  created_at: string | null;
}

export interface WorkloadsListResponse {
  k8s_configured: boolean;
  items: WorkloadSummary[];
  warnings?: string[];
}

export interface WorkloadDetail {
  id: string;
  runtime: string;
  kind: string;
  name: string;
  namespace: string | null;
  status: string;
  env: string[];
  events: Record<string, unknown>[];
  masked_manifest: Record<string, unknown>;
}

export interface ListWorkloadsFilter {
  runtime?: 'all' | 'k8s' | 'docker' | 'swarm';
  namespace?: string;
  kind?: string;
  node_id?: string;
  cluster_id?: string;
  all?: boolean;
  cursor?: string;
  limit?: number;
}

export function extractRawWorkloadId(item: Pick<WorkloadSummary, 'id' | 'runtime' | 'node_id'>): string {
  if (item.runtime === 'docker' && item.id.startsWith('container:')) {
    const prefix = item.node_id ? `container:${item.node_id}:` : null;
    if (prefix && item.id.startsWith(prefix)) {
      return item.id.slice(prefix.length);
    }
    const parts = item.id.split(':');
    return parts.length >= 3 ? parts.slice(2).join(':') : item.id;
  }
  if (item.runtime === 'swarm' && item.id.startsWith('service:')) {
    const prefix = item.node_id ? `service:${item.node_id}:` : null;
    if (prefix && item.id.startsWith(prefix)) {
      return item.id.slice(prefix.length);
    }
    const parts = item.id.split(':');
    return parts.length >= 3 ? parts.slice(2).join(':') : item.id;
  }
  return item.id;
}

export async function listWorkloads(
  filter: ListWorkloadsFilter = {},
  signal?: AbortSignal,
): Promise<ApiEnvelope<WorkloadsListResponse>> {
  const params = new URLSearchParams();
  if (filter.runtime) params.set('runtime', filter.runtime);
  if (filter.namespace && filter.namespace !== 'all') params.set('namespace', filter.namespace);
  if (filter.kind) params.set('kind', filter.kind);
  if (filter.node_id) params.set('node_id', filter.node_id);
  if (filter.cluster_id && filter.cluster_id !== 'all') params.set('cluster_id', filter.cluster_id);
  if (filter.all !== undefined) params.set('all', String(filter.all));
  if (filter.cursor) params.set('cursor', filter.cursor);
  if (filter.limit !== undefined) params.set('limit', String(filter.limit));
  const qs = params.toString();
  return apiClient.request<WorkloadsListResponse>(
    `/api/v1/workloads${qs ? `?${qs}` : ''}`,
    { method: 'GET', signal },
  );
}

export async function inspectWorkload(
  item: WorkloadSummary,
  clusterId?: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<WorkloadDetail>> {
  const rawId = extractRawWorkloadId(item);
  const params = new URLSearchParams();
  if (item.namespace) params.set('namespace', item.namespace);
  if (item.kind) params.set('kind', item.kind);
  if (item.node_id) params.set('node_id', item.node_id);
  if (clusterId && clusterId !== 'all') params.set('cluster_id', clusterId);
  const qs = params.toString();
  return apiClient.request<WorkloadDetail>(
    `/api/v1/workloads/${encodeURIComponent(item.runtime)}/${encodeURIComponent(rawId)}${qs ? `?${qs}` : ''}`,
    { method: 'GET', signal },
  );
}

export async function scaleWorkload(
  item: WorkloadSummary,
  replicas: number,
  clusterId?: string,
): Promise<ApiEnvelope<Record<string, unknown>>> {
  const rawId = extractRawWorkloadId(item);
  const payload: {
    replicas: number;
    namespace?: string;
    node_id?: string;
    cluster_id?: string;
  } = { replicas };
  if (item.namespace) payload.namespace = item.namespace;
  if (item.node_id) payload.node_id = item.node_id;
  if (clusterId && clusterId !== 'all') payload.cluster_id = clusterId;
  return apiClient.request<Record<string, unknown>>(
    `/api/v1/workloads/${encodeURIComponent(item.runtime)}/${encodeURIComponent(rawId)}/scale`,
    { method: 'POST', body: JSON.stringify(payload) },
  );
}

export async function restartWorkload(
  item: WorkloadSummary,
  clusterId?: string,
): Promise<ApiEnvelope<Record<string, unknown>>> {
  const rawId = extractRawWorkloadId(item);
  const params = new URLSearchParams();
  if (item.namespace) params.set('namespace', item.namespace);
  if (item.node_id) params.set('node_id', item.node_id);
  if (clusterId && clusterId !== 'all') params.set('cluster_id', clusterId);
  const qs = params.toString();
  return apiClient.request<Record<string, unknown>>(
    `/api/v1/workloads/${encodeURIComponent(item.runtime)}/${encodeURIComponent(rawId)}/restart${qs ? `?${qs}` : ''}`,
    { method: 'POST' },
  );
}

export async function rollbackK8sWorkload(
  item: WorkloadSummary,
  revision?: number,
  clusterId?: string,
): Promise<ApiEnvelope<Record<string, unknown>>> {
  const payload: {
    revision?: number;
    namespace?: string;
    cluster_id?: string;
  } = {};
  if (revision !== undefined) payload.revision = revision;
  if (item.namespace) payload.namespace = item.namespace;
  if (clusterId && clusterId !== 'all') payload.cluster_id = clusterId;
  return apiClient.request<Record<string, unknown>>(
    `/api/v1/workloads/k8s/${encodeURIComponent(item.id)}/rollback`,
    { method: 'POST', body: JSON.stringify(payload) },
  );
}

export async function streamPodLogsSse(
  opts: {
    namespace: string;
    pod: string;
    clusterId?: string;
    container?: string;
    tailLines?: number;
    follow?: boolean;
    previous?: boolean;
    timestamps?: boolean;
  },
  onLine: (line: string) => void,
  signal: AbortSignal,
): Promise<void> {
  const auth = useAuthStore();
  const workspaceId = requireWorkspaceId(auth.workspaceId);
  const params = new URLSearchParams({
    tail_lines: String(opts.tailLines ?? 100),
    follow: String(opts.follow ?? true),
  });
  if (opts.clusterId && opts.clusterId !== 'all') {
    params.set('cluster_id', opts.clusterId);
  }
  if (opts.container?.trim()) {
    params.set('container', opts.container.trim());
  }
  if (opts.previous) {
    params.set('previous', 'true');
  }
  if (opts.timestamps !== undefined) {
    params.set('timestamps', opts.timestamps ? 'true' : 'false');
  }
  const headers = new Headers({
    Accept: 'text/event-stream',
    'X-Workspace-Id': workspaceId,
  });
  if (auth.accessToken) {
    headers.set('Authorization', `Bearer ${auth.accessToken}`);
  }
  const url = `/api/v1/workloads/k8s/pods/${encodeURIComponent(opts.namespace)}/${encodeURIComponent(opts.pod)}/logs?${params.toString()}`;
  const resp = await fetch(url, { method: 'GET', headers, signal, credentials: 'include' });
  if (!resp.ok || !resp.body) {
    throw new Error(`Pod log stream failed (${resp.status})`);
  }
  const reader = resp.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    const lines = buffer.split('\n');
    buffer = lines.pop() ?? '';
    for (const raw of lines) {
      const trimmed = raw.replace(/\r$/, '');
      if (trimmed.startsWith('data:')) {
        onLine(trimmed.slice(5).trimStart());
      }
    }
  }
}

export function dockerCompositeContainerId(
  item: Pick<WorkloadSummary, 'id' | 'runtime' | 'node_id'>,
): string {
  const raw = extractRawWorkloadId(item);
  return item.node_id ? `${item.node_id}:${raw}` : raw;
}

export function isElevatedK8sDelete(kind: K8sExplorerKind, namespace?: string | null): boolean {
  if (isClusterScopedExplorerKind(kind)) return true;
  return (namespace ?? '').trim().toLowerCase() === 'kube-system';
}

export function buildK8sDeleteTargetId(
  clusterId: string | undefined,
  kind: K8sExplorerKind,
  namespace: string | null | undefined,
  name: string,
): string {
  const cid = clusterId && clusterId !== 'all' ? clusterId : NIL_CLUSTER_UUID;
  const effNs = isClusterScopedExplorerKind(kind) ? '_' : (namespace?.trim() || 'default');
  return `${cid}:${k8sExplorerCanonicalKind(kind)}:${effNs}:${name}`;
}

export function buildK8sDeleteApprovalPayload(
  clusterId: string | undefined,
  kind: K8sExplorerKind,
  namespace: string | null | undefined,
  name: string,
): Record<string, unknown> {
  const cid = clusterId && clusterId !== 'all' ? clusterId : NIL_CLUSTER_UUID;
  const effNs = isClusterScopedExplorerKind(kind) ? '_' : (namespace?.trim() || 'default');
  return {
    action: 'delete',
    cluster_id: cid,
    kind: k8sExplorerCanonicalKind(kind),
    namespace: effNs,
    name,
  };
}

export function buildK8sNodeCordonApprovalPayload(
  action: 'cordon' | 'uncordon',
  clusterId: string | undefined,
  nodeName: string,
): Record<string, unknown> {
  const cid = clusterId && clusterId !== 'all' ? clusterId : NIL_CLUSTER_UUID;
  return {
    action,
    cluster_id: cid,
    node: nodeName,
  };
}

export const MAX_K8S_EXPLORER_LIMIT = 200;

export function buildK8sPodExecApprovalPayload(
  clusterId: string,
  container?: string,
): Record<string, unknown> {
  return {
    action: 'exec',
    cluster_id: clusterId,
    cmd: ['/bin/sh', '-i'],
    container: container?.trim() || null,
  };
}

export async function listK8sExplorerResources(
  params: {
    cluster_id?: string;
    namespace?: string;
    kind?: K8sExplorerKind;
    limit?: number;
  } = {},
  signal?: AbortSignal,
): Promise<ApiEnvelope<K8sExplorerListResponse>> {
  const qs = new URLSearchParams();
  if (params.cluster_id && params.cluster_id !== 'all') qs.set('cluster_id', params.cluster_id);
  if (params.namespace && params.namespace !== 'all') qs.set('namespace', params.namespace);
  if (params.kind) qs.set('kind', k8sExplorerCanonicalKind(params.kind));
  if (params.limit !== undefined) qs.set('limit', String(Math.min(MAX_K8S_EXPLORER_LIMIT, Math.max(1, Math.round(params.limit)))));
  const query = qs.toString();
  return apiClient.request<K8sExplorerListResponse>(
    `/api/v1/workloads/k8s/resources${query ? `?${query}` : ''}`,
    { method: 'GET', signal },
  );
}

export async function listK8sEvents(
  params: {
    cluster_id?: string;
    namespace?: string;
    limit?: number;
  } = {},
  signal?: AbortSignal,
): Promise<ApiEnvelope<K8sEventsListResponse>> {
  const qs = new URLSearchParams();
  if (params.cluster_id && params.cluster_id !== 'all') qs.set('cluster_id', params.cluster_id);
  if (params.namespace && params.namespace !== 'all') qs.set('namespace', params.namespace);
  if (params.limit !== undefined) qs.set('limit', String(Math.min(MAX_K8S_EXPLORER_LIMIT, Math.max(1, Math.round(params.limit)))));
  const query = qs.toString();
  return apiClient.request<K8sEventsListResponse>(
    `/api/v1/workloads/k8s/events${query ? `?${query}` : ''}`,
    { method: 'GET', signal },
  );
}

export async function deleteK8sExplorerResource(
  kind: K8sExplorerKind,
  namespace: string | null | undefined,
  name: string,
  opts: {
    clusterId?: string;
    stepUpToken?: string;
    approvalRequestId?: string;
  } = {},
): Promise<ApiEnvelope<Record<string, unknown>>> {
  const canonicalKind = k8sExplorerCanonicalKind(kind);
  const effNs = isClusterScopedExplorerKind(kind) ? '_' : (namespace?.trim() || 'default');
  const qs = new URLSearchParams();
  if (opts.clusterId && opts.clusterId !== 'all') qs.set('cluster_id', opts.clusterId);
  const query = qs.toString();
  const elevated = isElevatedK8sDelete(kind, namespace);
  return apiClient.request<Record<string, unknown>>(
    `/api/v1/workloads/k8s/resources/${encodeURIComponent(canonicalKind)}/${encodeURIComponent(effNs)}/${encodeURIComponent(name)}${query ? `?${query}` : ''}`,
    {
      method: 'DELETE',
      stepUpToken: opts.stepUpToken,
      approvalRequestId: opts.approvalRequestId,
      ...(elevated
        ? {
            stepUpAction: 'k8s.resource.delete',
            stepUpTargetId: buildK8sDeleteTargetId(opts.clusterId, kind, namespace, name),
            stepUpSummary: `Delete ${canonicalKind} ${effNs}/${name}`,
          }
        : {}),
    },
  );
}

export async function cordonK8sNode(
  nodeName: string,
  opts: {
    clusterId?: string;
    stepUpToken?: string;
    approvalRequestId?: string;
  } = {},
): Promise<ApiEnvelope<K8sNodeCordonResponse>> {
  const qs = new URLSearchParams();
  if (opts.clusterId && opts.clusterId !== 'all') qs.set('cluster_id', opts.clusterId);
  const query = qs.toString();
  return apiClient.request<K8sNodeCordonResponse>(
    `/api/v1/workloads/k8s/nodes/${encodeURIComponent(nodeName)}/cordon${query ? `?${query}` : ''}`,
    {
      method: 'POST',
      stepUpToken: opts.stepUpToken,
      approvalRequestId: opts.approvalRequestId,
      stepUpAction: 'host.drain',
      stepUpTargetId: nodeName,
      stepUpSummary: `Cordon Kubernetes Node (${nodeName})`,
    },
  );
}

export async function uncordonK8sNode(
  nodeName: string,
  opts: {
    clusterId?: string;
    stepUpToken?: string;
    approvalRequestId?: string;
  } = {},
): Promise<ApiEnvelope<K8sNodeCordonResponse>> {
  const qs = new URLSearchParams();
  if (opts.clusterId && opts.clusterId !== 'all') qs.set('cluster_id', opts.clusterId);
  const query = qs.toString();
  return apiClient.request<K8sNodeCordonResponse>(
    `/api/v1/workloads/k8s/nodes/${encodeURIComponent(nodeName)}/uncordon${query ? `?${query}` : ''}`,
    {
      method: 'POST',
      stepUpToken: opts.stepUpToken,
      approvalRequestId: opts.approvalRequestId,
      stepUpAction: 'host.drain',
      stepUpTargetId: nodeName,
      stepUpSummary: `Uncordon Kubernetes Node (${nodeName})`,
    },
  );
}
