import { apiClient, requireWorkspaceId, type ApiEnvelope } from '@/api/client';
import { useAuthStore } from '@/stores/authStore';

export interface WorkloadSummary {
  id: string;
  runtime: 'k8s' | 'docker' | 'swarm' | string;
  kind: string;
  name: string;
  namespace: string | null;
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

export async function applyK8sManifest(payload: {
  manifest: string;
  namespace?: string;
  cluster_id?: string;
}): Promise<ApiEnvelope<Record<string, unknown>>> {
  const body: { manifest: string; namespace?: string; cluster_id?: string } = {
    manifest: payload.manifest,
  };
  if (payload.namespace && payload.namespace !== 'all') body.namespace = payload.namespace;
  if (payload.cluster_id && payload.cluster_id !== 'all') body.cluster_id = payload.cluster_id;
  return apiClient.request<Record<string, unknown>>('/api/v1/workloads/k8s/apply', {
    method: 'POST',
    body: JSON.stringify(body),
  });
}

export async function streamPodLogsSse(
  opts: {
    namespace: string;
    pod: string;
    clusterId?: string;
    tailLines?: number;
    follow?: boolean;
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
  const headers = new Headers({
    Accept: 'text/event-stream',
    'X-Workspace-Id': workspaceId,
  });
  if (auth.accessToken) {
    headers.set('Authorization', `Bearer ${auth.accessToken}`);
  }
  const url = `/api/v1/workloads/k8s/pods/${encodeURIComponent(opts.namespace)}/${encodeURIComponent(opts.pod)}/logs?${params.toString()}`;
  const resp = await fetch(url, { method: 'GET', headers, signal, credentials: 'same-origin' });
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
