import { apiClient, type ApiEnvelope } from '@/api/client';
import type { NodeStatus, RuntimeKind } from '@/api/telemetry';

export type ClusterKind = 'kubernetes' | 'docker_swarm';
export type ClusterStatus = 'healthy' | 'degraded' | 'unreachable' | 'unknown';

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
  api_endpoint?: string | null;
  kubeconfig?: string | null;
  bearer_token?: string | null;
}

export interface ListHostsFilter {
  cursor?: string;
  limit?: number;
  status?: NodeStatus;
  runtime_kind?: RuntimeKind;
  cluster_id?: string;
  q?: string;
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
): Promise<ApiEnvelope<ClusterSummaryDto>> {
  return apiClient.request<ClusterSummaryDto>('/api/v1/clusters', {
    method: 'POST',
    body: JSON.stringify(payload),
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
