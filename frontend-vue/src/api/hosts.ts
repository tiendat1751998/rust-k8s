import {
  buildApprovalHelper,
  type ApprovalHelperBundle,
} from '@/api/approvals';
import { apiClient, type ApiEnvelope } from '@/api/client';
import type { NodeStatus, RuntimeKind } from '@/api/telemetry';

export type ClusterKind = 'kubernetes' | 'docker_swarm';
export type ClusterStatus = 'healthy' | 'degraded' | 'unreachable' | 'unknown';
export type ClusterConnectionMode = 'direct' | 'agent_tunnel';
export type ClusterAuthMode = 'kubeconfig' | 'eks_sts' | 'in_cluster_sa';

export const DEFAULT_IN_CLUSTER_ENDPOINT = 'https://kubernetes.default.svc:443';

export interface HostSummaryDto {
  id: string;
  workspace_id: string;
  cluster_id: string | null;
  hostname: string;
  runtime_kind: RuntimeKind;
  status: NodeStatus;
  agent_version: string | null;
  os_arch: string | null;
  host_shell_enabled: boolean;
  last_heartbeat_at: string | null;
  checked_at: string | null;
  metadata: Record<string, unknown>;
  tunnel_connected: boolean;
  tunnel_rtt_ms: number | null;
  dropped_logs_total: number | null;
  created_at: string;
  updated_at: string;
}

export interface ConnectedAgentDto {
  node_id: string;
  hostname: string;
  runtime_kind: RuntimeKind;
  status: NodeStatus;
  rtt_ms: number | null;
  dropped_logs_total: number;
  host_shell_enabled: boolean;
  docker_available: boolean | null;
  swarm_active: boolean | null;
  agent_version: string | null;
  os_arch: string | null;
  connected_at: string;
  last_heartbeat_at: string | null;
}

export interface IssueAgentTokenRequest {
  hostname: string;
  runtime_kind: RuntimeKind;
  cluster_id?: string | null;
}

export interface IssuedAgentTokenResponse {
  node_id: string;
  workspace_id: string;
  hostname: string;
  runtime_kind: RuntimeKind;
  cluster_id: string | null;
  token: string;
  enroll_snippet: string;
  created_at: string;
}

export interface DrainOutcomeDto {
  node_id: string;
  hostname: string;
  runtime_kind: RuntimeKind;
  cordoned: boolean;
  evicted_pods: number;
  skipped_pods: number;
}

export interface ClusterSummaryDto {
  id: string;
  name: string;
  kind: ClusterKind;
  auth_mode?: ClusterAuthMode;
  connection_mode?: ClusterConnectionMode;
  relay_node_id?: string | null;
  eks_cluster_name?: string | null;
  aws_region?: string | null;
  api_endpoint: string | null;
  has_credentials: boolean;
  status: ClusterStatus;
  checked_at: string | null;
  last_error: string | null;
  created_at: string;
  updated_at: string;
}

export interface CreateClusterRequest {
  name: string;
  kind: ClusterKind;
  auth_mode?: ClusterAuthMode;
  connection_mode?: ClusterConnectionMode;
  relay_node_id?: string | null;
  api_endpoint?: string | null;
  endpoint_url?: string | null;
  kubeconfig?: string | null;
  bearer_token?: string | null;
  eks_cluster_name?: string | null;
  aws_region?: string | null;
  eks_assume_role_arn?: string | null;
  eks_external_id?: string | null;
  ca_cert_pem?: string | null;
}

export interface UpdateClusterRequest {
  name?: string | null;
  auth_mode?: ClusterAuthMode | null;
  connection_mode?: ClusterConnectionMode | null;
  relay_node_id?: string | null;
  api_endpoint?: string | null;
  endpoint_url?: string | null;
  kubeconfig?: string | null;
  bearer_token?: string | null;
  eks_cluster_name?: string | null;
  aws_region?: string | null;
  eks_assume_role_arn?: string | null;
  eks_external_id?: string | null;
  ca_cert_pem?: string | null;
  clear_credentials?: boolean;
}

export interface ListHostsFilter {
  cursor?: string;
  limit?: number;
  status?: NodeStatus;
  runtime_kind?: RuntimeKind;
  cluster_id?: string;
  q?: string;
}

export function extractKubeconfigServer(rawKubeconfig: string | null | undefined): string | null {
  const trimmed = rawKubeconfig?.trim();
  if (!trimmed) return null;

  if (trimmed.startsWith('{')) {
    try {
      const parsed = JSON.parse(trimmed) as {
        clusters?: Array<{ cluster?: { server?: unknown } }>;
      };
      if (Array.isArray(parsed.clusters)) {
        for (const entry of parsed.clusters) {
          if (typeof entry?.cluster?.server === 'string' && entry.cluster.server.trim()) {
            return entry.cluster.server.trim();
          }
        }
      }
    } catch {
      // Fall through to line-based extraction for YAML/malformed input.
    }
  }

  for (const line of trimmed.split(/\r?\n/)) {
    const match = line.trim().match(/^(?:-\s*)?server\s*:\s*(.+)$/);
    if (!match?.[1]) continue;
    let raw = match[1].trim();
    if (
      (raw.startsWith('"') && raw.indexOf('"', 1) > 1) ||
      (raw.startsWith("'") && raw.indexOf("'", 1) > 1)
    ) {
      const quote = raw[0];
      raw = raw.slice(1, raw.indexOf(quote, 1)).trim();
    } else {
      raw = raw.replace(/\s+#.*$/, '').trim();
    }
    if (raw) return raw;
  }
  return null;
}

export function normalizeClusterEndpointPreview(
  rawEndpoint: string | null | undefined,
  authMode: ClusterAuthMode,
  kind: 'kubernetes' | 'docker_swarm' = 'kubernetes',
  rawKubeconfig?: string | null,
): string | null {
  let trimmed = rawEndpoint?.trim() ?? '';
  if (!trimmed && kind === 'kubernetes' && authMode === 'kubeconfig') {
    trimmed = extractKubeconfigServer(rawKubeconfig) ?? '';
  }
  if (!trimmed) {
    return kind === 'kubernetes' && authMode === 'in_cluster_sa'
      ? DEFAULT_IN_CLUSTER_ENDPOINT
      : null;
  }
  if (kind === 'docker_swarm') {
    return trimmed;
  }
  try {
    const parsed = new URL(trimmed);
    const defaultPort = authMode === 'kubeconfig' ? '6443' : '443';
    const port = parsed.port || defaultPort;
    const path = parsed.pathname && parsed.pathname !== '/' ? parsed.pathname.replace(/\/+$/, '') : '';
    return `${parsed.protocol}//${parsed.hostname}:${port}${path}`;
  } catch {
    return trimmed;
  }
}

export function buildClusterMutateApprovalHelper(opts: {
  mode: 'create' | 'update';
  cluster_id?: string;
  name: string;
  kind?: 'kubernetes' | 'docker_swarm';
  kubeconfig?: string | null;
  connection_mode: ClusterConnectionMode;
  relay_node_id: string | null;
  auth_mode: ClusterAuthMode;
  api_endpoint: string | null;
}): ApprovalHelperBundle {
  const cleanName = opts.name.trim();
  const normalizedEp = normalizeClusterEndpointPreview(
    opts.api_endpoint,
    opts.auth_mode,
    opts.kind ?? 'kubernetes',
    opts.kubeconfig,
  );
  const relayNodeId = opts.connection_mode === 'agent_tunnel' ? opts.relay_node_id : null;
  if (opts.mode === 'update') {
    const cid = (opts.cluster_id ?? '').trim();
    return buildApprovalHelper('cluster.mutate', cid, {
      cluster_id: cid,
      name: cleanName,
      connection_mode: opts.connection_mode,
      relay_node_id: relayNodeId,
      auth_mode: opts.auth_mode,
      api_endpoint: normalizedEp,
    });
  }
  return buildApprovalHelper('cluster.mutate', cleanName, {
    name: cleanName,
    connection_mode: opts.connection_mode,
    relay_node_id: relayNodeId,
    auth_mode: opts.auth_mode,
    api_endpoint: normalizedEp,
  });
}

export async function listHosts(
  filter: ListHostsFilter = {},
  signal?: AbortSignal,
): Promise<ApiEnvelope<HostSummaryDto[]>> {
  const params = new URLSearchParams();
  if (filter.cursor) params.set('cursor', filter.cursor);
  if (filter.limit !== undefined) params.set('limit', String(filter.limit));
  if (filter.status) params.set('status', filter.status);
  if (filter.runtime_kind) params.set('runtime_kind', filter.runtime_kind);
  if (filter.cluster_id) params.set('cluster_id', filter.cluster_id);
  if (filter.q) params.set('q', filter.q);
  const qs = params.toString();
  return apiClient.request<HostSummaryDto[]>(
    `/api/v1/hosts${qs ? `?${qs}` : ''}`,
    { method: 'GET', signal },
  );
}

export async function getHost(
  hostId: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<HostSummaryDto>> {
  return apiClient.request<HostSummaryDto>(
    `/api/v1/hosts/${encodeURIComponent(hostId)}`,
    { method: 'GET', signal },
  );
}

export async function listConnectedAgents(
  signal?: AbortSignal,
): Promise<ApiEnvelope<ConnectedAgentDto[]>> {
  return apiClient.request<ConnectedAgentDto[]>('/api/v1/agents', {
    method: 'GET',
    signal,
  });
}

export async function issueAgentToken(
  payload: IssueAgentTokenRequest,
): Promise<ApiEnvelope<IssuedAgentTokenResponse>> {
  return apiClient.request<IssuedAgentTokenResponse>('/api/v1/agents/tokens', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function drainHost(
  hostId: string,
  stepUpToken?: string,
): Promise<ApiEnvelope<DrainOutcomeDto>> {
  return apiClient.request<DrainOutcomeDto>(
    `/api/v1/hosts/${encodeURIComponent(hostId)}/drain`,
    { method: 'POST', stepUpToken, stepUpAction: 'host.drain', stepUpTargetId: hostId },
  );
}

export async function deleteHost(
  hostId: string,
  stepUpToken?: string,
): Promise<ApiEnvelope<{ id: string; deleted: boolean }>> {
  return apiClient.request<{ id: string; deleted: boolean }>(
    `/api/v1/hosts/${encodeURIComponent(hostId)}`,
    { method: 'DELETE', stepUpToken, stepUpAction: 'host.delete', stepUpTargetId: hostId },
  );
}

export async function listClusters(
  limit = 100,
  signal?: AbortSignal,
): Promise<ApiEnvelope<ClusterSummaryDto[]>> {
  const params = new URLSearchParams({ limit: String(limit) });
  return apiClient.request<ClusterSummaryDto[]>(
    `/api/v1/clusters?${params.toString()}`,
    { method: 'GET', signal },
  );
}

export async function createCluster(
  payload: CreateClusterRequest,
  stepUpToken?: string,
  approvalRequestId?: string,
): Promise<ApiEnvelope<ClusterSummaryDto>> {
  const isTunnel = payload.connection_mode === 'agent_tunnel';
  const cleanName = payload.name.trim();
  return apiClient.request<ClusterSummaryDto>('/api/v1/clusters', {
    method: 'POST',
    body: JSON.stringify(payload),
    stepUpToken,
    approvalRequestId,
    ...(isTunnel
      ? {
          stepUpAction: 'cluster.mutate',
          stepUpTargetId: cleanName,
          stepUpSummary: `Register Tunnel Relay Cluster (${cleanName})`,
        }
      : {}),
  });
}

export async function updateCluster(
  clusterId: string,
  payload: UpdateClusterRequest,
  stepUpToken?: string,
  approvalRequestId?: string,
): Promise<ApiEnvelope<ClusterSummaryDto>> {
  return apiClient.request<ClusterSummaryDto>(`/api/v1/clusters/${encodeURIComponent(clusterId)}`, {
    method: 'PUT',
    body: JSON.stringify(payload),
    stepUpToken,
    approvalRequestId,
    stepUpAction: 'cluster.mutate',
    stepUpTargetId: clusterId,
    stepUpSummary: `Update Cluster Topology (${payload.name?.trim() || clusterId.slice(0, 8)})`,
  });
}

export async function testCluster(
  clusterId: string,
): Promise<ApiEnvelope<{ cluster: ClusterSummaryDto; server_version: string | null }>> {
  return apiClient.request<{ cluster: ClusterSummaryDto; server_version: string | null }>(
    `/api/v1/clusters/${encodeURIComponent(clusterId)}/test`,
    { method: 'POST' },
  );
}

export async function deleteCluster(
  clusterId: string,
  stepUpToken?: string,
): Promise<ApiEnvelope<{ id: string; deleted: boolean }>> {
  return apiClient.request<{ id: string; deleted: boolean }>(
    `/api/v1/clusters/${encodeURIComponent(clusterId)}`,
    { method: 'DELETE', stepUpToken, stepUpAction: 'cluster.delete', stepUpTargetId: clusterId },
  );
}
