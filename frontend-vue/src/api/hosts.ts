import {
  ACTION_HOST_CAPABILITY_LEASE_GRANT,
  ACTION_HOST_SECURITY_HARDENING,
  NODE_LEASE_MODE,
  buildApprovalHelper,
  type ApprovalHelperBundle,
  type NodeLeaseCapability,
  type NodeLeaseMode,
} from '@/api/approvals';
import { apiClient, type ApiEnvelope } from '@/api/client';
import type { FimFileDigest, HostBaselineSnapshotDto } from '@/api/devsecops';
import {
  remediateK8sNode,
  type K8sFindingSeverity,
  type K8sNodeHealthSnapshot,
  type K8sRemediationAction,
} from '@/api/k8sRescue';
import type { NodeStatus, RuntimeKind } from '@/api/telemetry';

export { remediateK8sNode, type FimFileDigest, type HostBaselineSnapshotDto };

export type ClusterKind = 'kubernetes' | 'docker_swarm';
export type ClusterStatus = 'healthy' | 'degraded' | 'unreachable' | 'unknown';
export type ClusterConnectionMode = 'direct' | 'agent_tunnel';
export type ClusterAuthMode =
  | 'kubeconfig'
  | 'eks_sts'
  | 'in_cluster_sa'
  | 'host_local_kubeconfig';

export const DEFAULT_IN_CLUSTER_ENDPOINT = 'https://kubernetes.default.svc:443';
export const ACTION_AGENT_TOKEN_ISSUE = 'agent.token.issue' as const;
export const ACTION_HOST_ENROLL_TOKEN = 'host.enroll_token' as const;
export const ACTION_HOST_CAPABILITY_LEASE_REVOKE = 'host.capability_lease.revoke' as const;

export const MIN_LEASE_TTL_SECS = 60;
export const MAX_JIT_LEASE_TTL_SECS = 86_400;
export const MAX_WORKSPACE_MANAGED_LEASE_TTL_SECS = 365 * 86_400;
export const DEFAULT_JIT_LEASE_TTL_SECS = 4 * 3_600;
export const DEFAULT_MANAGED_LEASE_TTL_SECS = 30 * 86_400;
export const HOSTS_PAGE_MAX_LIMIT = 100;
const HOSTS_PAGE_MIN_LIMIT = 1;
const DEFAULT_ALL_HOSTS_MAX_PAGES = 2;
const MAX_ALL_HOSTS_PAGES = 5;

export interface NodeDiscoveredCapabilities {
  k8s_control_plane?: boolean;
  k8s_worker?: boolean;
  k8s_apiserver_healthy?: boolean;
  etcd_corrupt_detected?: boolean;
  kubeconfig_present?: boolean;
  docker_available?: boolean;
  docker_swarm_manager?: boolean;
  unauth_docker_tcp_2375?: boolean;
  postgres_listening?: boolean;
  redis_listening?: boolean;
  unprotected_redis_6379?: boolean;
  nginx_active?: boolean;
  ufw_installed?: boolean;
  ufw_active?: boolean;
  exposed_tmp_http_8765?: boolean;
  unprotected_internal_service_ports?: number[];
  unprotected_k8s_control_ports?: number[];
  ssh_port_22_unthrottled?: boolean;
  hardening_policy_persisted?: boolean;
}

export interface ActiveCapabilityLeaseSummary {
  id: string;
  lease_mode: NodeLeaseMode;
  capabilities: NodeLeaseCapability[];
  expires_at: string;
  lease_seq: number;
}

export interface HostSummaryDto {
  id: string;
  workspace_id: string;
  cluster_id: string | null;
  hostname: string;
  runtime_kind: RuntimeKind;
  status: NodeStatus;
  agent_version: string | null;
  os_arch: string | null;
  agent_shell_enabled?: boolean;
  host_shell_enabled: boolean;
  host_shell_approved?: boolean;
  script_runner_enabled?: boolean;
  file_manager_enabled?: boolean;
  sysops_enabled?: boolean;
  last_heartbeat_at: string | null;
  checked_at: string | null;
  metadata: Record<string, unknown>;
  agent_x25519_pubkey_hex?: string | null;
  vault_ready?: boolean;
  discovered_capabilities?: NodeDiscoveredCapabilities;
  mtls_subject_dn?: string | null;
  active_capability_lease?: ActiveCapabilityLeaseSummary | null;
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
    const defaultPort =
      authMode === 'kubeconfig' || authMode === 'host_local_kubeconfig' ? '6443' : '443';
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
  if (filter.limit !== undefined && Number.isFinite(filter.limit)) {
    const clampedLimit = Math.min(
      HOSTS_PAGE_MAX_LIMIT,
      Math.max(HOSTS_PAGE_MIN_LIMIT, Math.trunc(filter.limit)),
    );
    params.set('limit', String(clampedLimit));
  }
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

export async function listAllWorkspaceHosts(
  signal?: AbortSignal,
  maxPages = DEFAULT_ALL_HOSTS_MAX_PAGES,
): Promise<ApiEnvelope<HostSummaryDto[]>> {
  const clampedMaxPages = Number.isFinite(maxPages)
    ? Math.min(MAX_ALL_HOSTS_PAGES, Math.max(1, Math.trunc(maxPages)))
    : DEFAULT_ALL_HOSTS_MAX_PAGES;

  if (signal?.aborted) {
    return { data: [], meta: { request_id: '' } };
  }

  const combined: HostSummaryDto[] = [];
  const seenIds = new Set<string>();
  let cursor: string | undefined;
  let finalMeta: ApiEnvelope<HostSummaryDto[]>['meta'] = { request_id: '' };

  for (let page = 1; page <= clampedMaxPages; page += 1) {
    if (signal?.aborted) break;
    const res = await listHosts(
      cursor ? { cursor, limit: HOSTS_PAGE_MAX_LIMIT } : { limit: HOSTS_PAGE_MAX_LIMIT },
      signal,
    );
    finalMeta = res.meta;
    for (const host of Array.isArray(res.data) ? res.data : []) {
      if (!seenIds.has(host.id)) {
        seenIds.add(host.id);
        combined.push(host);
      }
    }
    const nextCursor = res.meta?.next_cursor?.trim() ?? '';
    if (!nextCursor || nextCursor === cursor || page >= clampedMaxPages || signal?.aborted) {
      break;
    }
    cursor = nextCursor;
  }

  return { data: combined, meta: finalMeta };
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

export interface IssueAgentTokenOptions {
  stepUpToken?: string;
  approvalRequestId?: string;
  signal?: AbortSignal;
}

export function buildAgentTokenIssueApprovalPayload(opts: {
  hostname: string;
  runtime_kind: RuntimeKind;
  cluster_id?: string | null;
}): { hostname: string; runtime_kind: RuntimeKind; cluster_id: string | null } {
  const cleanClusterId = opts.cluster_id?.trim() ?? '';
  return {
    hostname: opts.hostname.trim().toLowerCase(),
    runtime_kind: opts.runtime_kind,
    cluster_id: cleanClusterId || null,
  };
}

export async function issueAgentToken(
  payload: IssueAgentTokenRequest,
  opts?: IssueAgentTokenOptions,
): Promise<ApiEnvelope<IssuedAgentTokenResponse>> {
  const cleanHostname = payload.hostname.trim();
  const normalizedTarget = cleanHostname.toLowerCase();
  return apiClient.request<IssuedAgentTokenResponse>('/api/v1/agents/tokens', {
    method: 'POST',
    body: JSON.stringify({
      hostname: cleanHostname,
      runtime_kind: payload.runtime_kind,
      cluster_id: payload.cluster_id?.trim() || null,
    }),
    signal: opts?.signal,
    stepUpToken: opts?.stepUpToken,
    approvalRequestId: opts?.approvalRequestId?.trim() || undefined,
    stepUpAction: ACTION_AGENT_TOKEN_ISSUE,
    stepUpTargetId: normalizedTarget,
    stepUpSummary: `Enroll Agent Host (${normalizedTarget})`,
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

export interface HostShellApprovalResponse {
  node_id: string;
  host_shell_approved: boolean;
  host_shell_enabled: boolean;
}

export const LISTENING_PROTO = {
  TCP: 'tcp',
  TCP6: 'tcp6',
  UDP: 'udp',
  UDP6: 'udp6',
} as const;

export type ListeningProto = (typeof LISTENING_PROTO)[keyof typeof LISTENING_PROTO];

export interface HostMountTelemetryDto {
  device: string;
  mount_point: string;
  fs_type: string;
  read_only: boolean;
  total_bytes: number;
  used_bytes: number;
  available_bytes: number;
  inodes_total: number;
  inodes_used: number;
}

export interface HostDiskIoDto {
  device: string;
  reads_completed: number;
  writes_completed: number;
  read_bytes: number;
  write_bytes: number;
  io_ms: number;
}

export interface HostNicTelemetryDto {
  name: string;
  oper_state: string;
  mtu: number;
  speed_mbps?: number | null;
  rx_bytes: number;
  tx_bytes: number;
  rx_packets: number;
  tx_packets: number;
  rx_errs: number;
  tx_errs: number;
  rx_drop: number;
  tx_drop: number;
}

export interface HostListeningPortDto {
  protocol: ListeningProto | string;
  bind_addr: string;
  port: number;
  inode: number;
}

export interface HostProcessTelemetryDto {
  pid: number;
  uid: number;
  name: string;
  state: string;
  threads: number;
  cpu_pct: number;
  rss_bytes: number;
  cmdline: string;
  start_time_ticks?: number | null;
}

export interface HostThermalZoneDto {
  label: string;
  temp_celsius: number;
}

export interface ContainerLiveStatsDto {
  container_id: string;
  name: string;
  image: string;
  state: string;
  cpu_pct: number;
  mem_usage_bytes: number;
  mem_limit_bytes: number;
  net_rx_bytes: number;
  net_tx_bytes: number;
  block_read_bytes: number;
  block_write_bytes: number;
  pids: number;
}

export interface HostDeepTelemetrySnapshot {
  checked_at: string;
  cpu_model: string;
  logical_cores: number;
  per_core_pct: number[];
  load_1m: number;
  load_5m: number;
  load_15m: number;
  uptime_secs: number;
  kernel_version: string;
  os_pretty_name: string;
  mem_total_bytes: number;
  mem_used_bytes: number;
  mem_available_bytes: number;
  mem_buffers_bytes: number;
  mem_cached_bytes: number;
  swap_total_bytes: number;
  swap_used_bytes: number;
  mounts: HostMountTelemetryDto[];
  disk_io: HostDiskIoDto[];
  network_interfaces: HostNicTelemetryDto[];
  listening_ports: HostListeningPortDto[];
  top_processes: HostProcessTelemetryDto[];
  thermal_zones: HostThermalZoneDto[];
  containers: ContainerLiveStatsDto[];
  docker_available: boolean;
}

export interface SystemdUnitSummaryDto {
  unit: string;
  load_state: string;
  active_state: string;
  sub_state: string;
  description: string;
  denied: boolean;
  mutation_allowed: boolean;
}

export interface SystemdUnitsSnapshot {
  checked_at: string;
  total_matched: number;
  truncated: boolean;
  units: SystemdUnitSummaryDto[];
}

export interface K8sClusterDiscoverySnapshot {
  checked_at: string;
  kubeconfig_found: boolean;
  source_path?: string | null;
  api_server_url?: string | null;
  ca_cert_pem?: string | null;
  apiserver_port_listening: boolean;
  detected_lan_ip?: string | null;
  suggested_cluster_name: string;
  notes: string[];
}

export const CLUSTER_DOCTOR_FINDING_CODE = {
  CONTROL_PLANE_API_UNREACHABLE: 'control_plane_api_unreachable',
  ETCD_QUORUM_RISK: 'etcd_quorum_risk',
  PKI_EXPIRY_DRIFT: 'pki_expiry_drift',
  SWAP_ACTIVE: 'swap_active',
  DISK_PRESSURE: 'disk_pressure',
  CONTROL_PLANE_SERVICE_INACTIVE: 'control_plane_service_inactive',
  CNI_OR_COREDNS_UNHEALTHY: 'cni_or_coredns_unhealthy',
  NODE_UNREACHABLE: 'node_unreachable',
  CLUSTER_HEALTHY: 'cluster_healthy',
} as const;

export type ClusterDoctorFindingCode =
  (typeof CLUSTER_DOCTOR_FINDING_CODE)[keyof typeof CLUSTER_DOCTOR_FINDING_CODE];

export const RUNBOOK_STEP_KIND = {
  PRE_CHECK: 'pre_check',
  GUARDED_ACTION: 'guarded_action',
  POST_CHECK: 'post_check',
} as const;

export type RunbookStepKind =
  (typeof RUNBOOK_STEP_KIND)[keyof typeof RUNBOOK_STEP_KIND];

export interface ClusterDoctorRequest {
  cluster_id?: string | null;
  node_ids?: string[];
}

export interface ClusterDoctorFindingDto {
  code: ClusterDoctorFindingCode | string;
  severity: K8sFindingSeverity | string;
  title: string;
  detail: string;
  affected_nodes: string[];
}

export interface GuidedRunbookStepDto {
  step_order: number;
  step_kind: RunbookStepKind | string;
  title: string;
  description: string;
  target_node_id?: string | null;
  target_hostname?: string | null;
  remediation_action?: K8sRemediationAction | null;
  systemd_unit?: string | null;
  requires_step_up: boolean;
  requires_four_eyes: boolean;
}

export interface GuidedRunbookDto {
  summary: string;
  steps: GuidedRunbookStepDto[];
}

export interface ClusterDoctorNodeReport {
  node_id: string;
  hostname: string;
  reachable: boolean;
  error?: string | null;
  snapshot?: K8sNodeHealthSnapshot | null;
}

export interface ClusterApiPlaneSummary {
  cluster_id: string;
  api_plane_reachable: boolean;
  error?: string | null;
  not_ready_nodes: string[];
  unhealthy_pods: string[];
  warning_events: string[];
}

export interface ClusterDoctorReportDto {
  checked_at: string;
  cluster_id?: string | null;
  total_nodes: number;
  reachable_nodes: number;
  unreachable_nodes: number;
  api_plane?: ClusterApiPlaneSummary | null;
  nodes: ClusterDoctorNodeReport[];
  findings: ClusterDoctorFindingDto[];
  runbook: GuidedRunbookDto;
}

export function buildHostShellApprovalPayload(
  nodeId: string,
  approved: boolean,
): { node_id: string; approved: boolean } {
  return { node_id: nodeId, approved };
}

export function buildHostPtyApprovalPayload(nodeId: string): { node_id: string } {
  return { node_id: nodeId };
}

export async function approveHostShell(
  nodeId: string,
  approved: boolean,
  stepUpToken?: string,
  approvalRequestId?: string,
  reason?: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<HostShellApprovalResponse>> {
  const cleanReason = reason?.trim();
  return apiClient.request<HostShellApprovalResponse>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/shell-approval`,
    {
      method: 'PATCH',
      body: JSON.stringify({
        approved,
        ...(cleanReason ? { reason: cleanReason } : {}),
      }),
      signal,
      stepUpToken,
      approvalRequestId: approvalRequestId?.trim() || undefined,
      stepUpAction: 'host.shell_approval',
      stepUpTargetId: nodeId,
      stepUpSummary: approved ? 'Approve Host Shell (PTY)' : 'Revoke Host Shell (PTY)',
    },
  );
}

export async function fetchHostDeepTelemetry(
  nodeId: string,
  opts?: {
    process_limit?: number;
    include_containers?: boolean;
    signal?: AbortSignal;
  },
): Promise<ApiEnvelope<HostDeepTelemetrySnapshot>> {
  const params = new URLSearchParams();
  if (opts?.process_limit !== undefined) {
    params.set('process_limit', String(Math.min(50, Math.max(1, Math.trunc(opts.process_limit)))));
  }
  if (opts?.include_containers !== undefined) {
    params.set('include_containers', String(Boolean(opts.include_containers)));
  }
  const qs = params.toString();
  return apiClient.request<HostDeepTelemetrySnapshot>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/telemetry/deep${qs ? `?${qs}` : ''}`,
    { method: 'GET', signal: opts?.signal },
  );
}

export async function fetchHostSystemdUnits(
  nodeId: string,
  opts?: { search?: string; limit?: number; signal?: AbortSignal },
): Promise<ApiEnvelope<SystemdUnitsSnapshot>> {
  const params = new URLSearchParams();
  const cleanSearch = opts?.search?.trim();
  if (cleanSearch) params.set('search', cleanSearch);
  if (opts?.limit !== undefined) {
    params.set('limit', String(Math.min(300, Math.max(1, Math.trunc(opts.limit)))));
  }
  const qs = params.toString();
  return apiClient.request<SystemdUnitsSnapshot>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/systemd/units${qs ? `?${qs}` : ''}`,
    { method: 'GET', signal: opts?.signal },
  );
}

export async function discoverHostK8sCluster(
  nodeId: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<K8sClusterDiscoverySnapshot>> {
  return apiClient.request<K8sClusterDiscoverySnapshot>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/k8s-discovery`,
    { method: 'GET', signal },
  );
}

export async function runClusterDoctor(
  payload: ClusterDoctorRequest = {},
  signal?: AbortSignal,
): Promise<ApiEnvelope<ClusterDoctorReportDto>> {
  const body: ClusterDoctorRequest = {};
  if (payload.cluster_id) body.cluster_id = payload.cluster_id;
  if (payload.node_ids && payload.node_ids.length > 0) body.node_ids = payload.node_ids;
  return apiClient.request<ClusterDoctorReportDto>('/api/v1/hosts/cluster-doctor', {
    method: 'POST',
    body: JSON.stringify(body),
    signal,
  });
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

// =============================================================================
// Stage 10 Zero-SSH Capability Leases, Discoveries, Hardening & mTLS Enroll
// =============================================================================

export interface NodeCapabilityLeaseDto {
  id: string;
  workspace_id: string;
  node_id: string;
  capabilities: NodeLeaseCapability[];
  lease_mode: NodeLeaseMode;
  reason: string;
  granted_by: string | null;
  issued_at: string;
  expires_at: string;
  revoked_at: string | null;
  lease_seq: number;
  active: boolean;
}

export interface ListNodeCapabilityLeasesResponse {
  node_id: string;
  active_lease: NodeCapabilityLeaseDto | null;
  history: NodeCapabilityLeaseDto[];
}

export interface GrantNodeCapabilityLeaseRequest {
  capabilities: NodeLeaseCapability[];
  lease_mode: NodeLeaseMode;
  ttl_secs: number;
  reason?: string;
}

export interface RevokeNodeCapabilityLeaseResponse {
  id: string;
  node_id: string;
  revoked: boolean;
}

export interface HostSecurityHardeningRequest {
  dry_run: boolean;
  close_docker_tcp_2375: boolean;
  restrict_redis_6379_to_local_and_lan: boolean;
  ensure_lan_safe_host_firewall: boolean;
  lock_down_exposed_internal_services?: boolean;
  restrict_k8s_control_ports_to_lan?: boolean;
  throttle_ssh_port_22_bruteforce?: boolean;
}

export interface HardeningStepOutcome {
  step: string;
  status: string;
  detail: string;
}

export interface HostSecurityHardeningReport {
  dry_run: boolean;
  docker_tcp_2375_closed: boolean;
  redis_6379_restricted: boolean;
  firewall_safe_active: boolean;
  internal_services_locked_down?: boolean;
  k8s_control_ports_restricted?: boolean;
  ssh_port_22_throttled?: boolean;
  policy_persisted?: boolean;
  preserved_ports: string[];
  steps: HardeningStepOutcome[];
}

export const DISCOVERY_ITEM_KIND = {
  K8S_ETCD_CORRUPT: 'k8s_etcd_corrupt',
  UNAUTH_DOCKER_TCP_2375: 'unauth_docker_tcp_2375',
  UNPROTECTED_REDIS_6379: 'unprotected_redis_6379',
  EXPOSED_TMP_HTTP_8765: 'exposed_tmp_http_8765',
  UNPROTECTED_INTERNAL_SERVICES: 'unprotected_internal_services',
  UNPROTECTED_K8S_CONTROL_PORTS: 'unprotected_k8s_control_ports',
  SSH_PORT_22_UNTHROTTLED: 'ssh_port_22_unthrottled',
  K8S_CLUSTER_READY_TO_ONBOARD: 'k8s_cluster_ready_to_onboard',
  SWARM_MANAGER_ACTIVE: 'swarm_manager_active',
  LOCAL_POSTGRES_DETECTED: 'local_postgres_detected',
  LOCAL_REDIS_DETECTED: 'local_redis_detected',
} as const;

export type DiscoveryItemKind =
  (typeof DISCOVERY_ITEM_KIND)[keyof typeof DISCOVERY_ITEM_KIND];

export const DISCOVERY_SEVERITY = {
  CRITICAL: 'critical',
  WARNING: 'warning',
  INFO: 'info',
} as const;

export type DiscoverySeverity =
  (typeof DISCOVERY_SEVERITY)[keyof typeof DISCOVERY_SEVERITY];

export interface HostDiscoveryItemDto {
  node_id: string;
  hostname: string;
  kind: DiscoveryItemKind;
  severity: DiscoverySeverity;
  title: string;
  summary: string;
  recommended_action: string;
  already_onboarded: boolean;
  hardening_policy_persisted?: boolean;
}

export const ONBOARD_DISCOVERED_TARGET = {
  K8S_HOST_LOCAL: 'k8s_host_local',
  DOCKER_SWARM: 'docker_swarm',
} as const;

export type OnboardDiscoveredTarget =
  (typeof ONBOARD_DISCOVERED_TARGET)[keyof typeof ONBOARD_DISCOVERED_TARGET];

export interface OnboardDiscoveredRequest {
  target: OnboardDiscoveredTarget;
  cluster_name?: string | null;
  worker_node_ids?: string[];
}

export interface OnboardDiscoveredResponse {
  cluster_id: string;
  cluster_name: string;
  kind: ClusterKind;
  connection_mode: ClusterConnectionMode;
  auth_mode: ClusterAuthMode;
  relay_node_id: string | null;
  created: boolean;
  bound_node_ids: string[];
}

export interface IssueEnrollTokenRequest {
  node_name?: string | null;
}

export interface IssueEnrollTokenResponse {
  token: string;
  workspace_id: string;
  node_name: string | null;
  expires_at: string;
}

export interface CommandVerifyKeyResponse {
  command_verify_pubkey_hex: string;
}

export function normalizeOnboardWorkerIds(
  target: OnboardDiscoveredTarget,
  masterNodeId: string,
  workerNodeIds: readonly string[] = [],
): string[] {
  if (target !== ONBOARD_DISCOVERED_TARGET.K8S_HOST_LOCAL) {
    return [];
  }
  const cleanMaster = masterNodeId.trim().toLowerCase();
  const deduped = new Set<string>();
  for (const raw of workerNodeIds) {
    const clean = raw.trim().toLowerCase();
    if (clean && clean !== cleanMaster) {
      deduped.add(clean);
    }
  }
  return Array.from(deduped).sort();
}

export function buildOnboardDiscoveredApprovalPayload(opts: {
  node_id: string;
  target: OnboardDiscoveredTarget;
  cluster_name?: string | null;
  worker_node_ids?: readonly string[];
}): Record<string, unknown> {
  const cleanNodeId = opts.node_id.trim().toLowerCase();
  const cleanName = opts.cluster_name?.trim() || null;
  return {
    node_id: cleanNodeId,
    target: opts.target,
    cluster_name: cleanName,
    worker_node_ids: normalizeOnboardWorkerIds(opts.target, cleanNodeId, opts.worker_node_ids),
  };
}

export async function listHostCapabilityLeases(
  nodeId: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<ListNodeCapabilityLeasesResponse>> {
  return apiClient.request<ListNodeCapabilityLeasesResponse>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/capability-leases`,
    { method: 'GET', signal },
  );
}

export async function grantHostCapabilityLease(
  nodeId: string,
  payload: GrantNodeCapabilityLeaseRequest,
  opts?: {
    stepUpToken?: string;
    approvalRequestId?: string;
    signal?: AbortSignal;
  },
): Promise<ApiEnvelope<NodeCapabilityLeaseDto>> {
  return apiClient.request<NodeCapabilityLeaseDto>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/capability-leases`,
    {
      method: 'PUT',
      body: JSON.stringify({
        capabilities: Array.from(new Set(payload.capabilities)).sort(),
        lease_mode: payload.lease_mode,
        ttl_secs: Math.trunc(payload.ttl_secs),
        reason: (payload.reason ?? '').trim(),
      }),
      signal: opts?.signal,
      stepUpToken: opts?.stepUpToken,
      approvalRequestId: opts?.approvalRequestId?.trim() || undefined,
      stepUpAction: ACTION_HOST_CAPABILITY_LEASE_GRANT,
      stepUpTargetId: nodeId,
      stepUpSummary: `Grant ${payload.lease_mode === NODE_LEASE_MODE.JIT ? 'JIT' : 'Workspace-Managed'} Lease (${nodeId.slice(0, 8)})`,
    },
  );
}

export async function revokeHostCapabilityLease(
  nodeId: string,
  leaseId: string,
  opts?: { stepUpToken?: string; signal?: AbortSignal },
): Promise<ApiEnvelope<RevokeNodeCapabilityLeaseResponse>> {
  return apiClient.request<RevokeNodeCapabilityLeaseResponse>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/capability-leases/${encodeURIComponent(leaseId)}`,
    {
      method: 'DELETE',
      signal: opts?.signal,
      stepUpToken: opts?.stepUpToken,
      stepUpAction: ACTION_HOST_CAPABILITY_LEASE_REVOKE,
      stepUpTargetId: leaseId,
      stepUpSummary: `Revoke Capability Lease (${leaseId.slice(0, 8)})`,
    },
  );
}

export async function applyHostSecurityHardening(
  nodeId: string,
  payload: HostSecurityHardeningRequest,
  opts?: {
    stepUpToken?: string;
    approvalRequestId?: string;
    signal?: AbortSignal;
  },
): Promise<ApiEnvelope<HostSecurityHardeningReport>> {
  const body: HostSecurityHardeningRequest = {
    dry_run: Boolean(payload.dry_run),
    close_docker_tcp_2375: Boolean(payload.close_docker_tcp_2375),
    restrict_redis_6379_to_local_and_lan: Boolean(
      payload.restrict_redis_6379_to_local_and_lan,
    ),
    ensure_lan_safe_host_firewall: Boolean(payload.ensure_lan_safe_host_firewall),
    ...(payload.lock_down_exposed_internal_services
      ? { lock_down_exposed_internal_services: true }
      : {}),
    ...(payload.restrict_k8s_control_ports_to_lan
      ? { restrict_k8s_control_ports_to_lan: true }
      : {}),
    ...(payload.throttle_ssh_port_22_bruteforce
      ? { throttle_ssh_port_22_bruteforce: true }
      : {}),
  };
  return apiClient.request<HostSecurityHardeningReport>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/security-hardening`,
    {
      method: 'POST',
      body: JSON.stringify(body),
      signal: opts?.signal,
      stepUpToken: opts?.stepUpToken,
      approvalRequestId: opts?.approvalRequestId?.trim() || undefined,
      stepUpAction: ACTION_HOST_SECURITY_HARDENING,
      stepUpTargetId: nodeId,
      stepUpSummary: payload.dry_run
        ? `Dry-Run Host Security Hardening (${nodeId.slice(0, 8)})`
        : `Apply Host Security Hardening (${nodeId.slice(0, 8)})`,
    },
  );
}

export async function listHostDiscoveries(
  signal?: AbortSignal,
): Promise<ApiEnvelope<HostDiscoveryItemDto[]>> {
  return apiClient.request<HostDiscoveryItemDto[]>('/api/v1/hosts/discoveries', {
    method: 'GET',
    signal,
  });
}

export async function onboardDiscoveredHost(
  nodeId: string,
  payload: OnboardDiscoveredRequest,
  opts?: {
    stepUpToken?: string;
    approvalRequestId?: string;
    signal?: AbortSignal;
  },
): Promise<ApiEnvelope<OnboardDiscoveredResponse>> {
  const cleanName = payload.cluster_name?.trim() || null;
  const workerIds = normalizeOnboardWorkerIds(
    payload.target,
    nodeId,
    payload.worker_node_ids ?? [],
  );
  return apiClient.request<OnboardDiscoveredResponse>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/onboard-discovered`,
    {
      method: 'POST',
      body: JSON.stringify({
        target: payload.target,
        ...(cleanName ? { cluster_name: cleanName } : {}),
        ...(workerIds.length > 0 ? { worker_node_ids: workerIds } : {}),
      }),
      signal: opts?.signal,
      stepUpToken: opts?.stepUpToken,
      approvalRequestId: opts?.approvalRequestId?.trim() || undefined,
      stepUpAction: 'cluster.mutate',
      stepUpTargetId: nodeId,
      stepUpSummary: `Onboard Zero-SSH Cluster (${cleanName || nodeId.slice(0, 8)})`,
    },
  );
}

export async function issueEnrollToken(
  payload: IssueEnrollTokenRequest = {},
  opts?: { workspaceId?: string; stepUpToken?: string; signal?: AbortSignal },
): Promise<ApiEnvelope<IssueEnrollTokenResponse>> {
  const cleanNodeName = payload.node_name?.trim() || null;
  return apiClient.request<IssueEnrollTokenResponse>('/api/v1/hosts/enroll-tokens', {
    method: 'POST',
    body: JSON.stringify(cleanNodeName ? { node_name: cleanNodeName } : {}),
    signal: opts?.signal,
    stepUpToken: opts?.stepUpToken,
    stepUpAction: ACTION_HOST_ENROLL_TOKEN,
    stepUpTargetId: opts?.workspaceId,
    stepUpSummary: cleanNodeName
      ? `Issue SPIFFE mTLS Enroll Token (${cleanNodeName})`
      : 'Issue SPIFFE mTLS Enroll Token',
  });
}

export async function getAgentCommandVerifyKey(
  signal?: AbortSignal,
): Promise<ApiEnvelope<CommandVerifyKeyResponse>> {
  return apiClient.request<CommandVerifyKeyResponse>('/api/v1/agents/command-verify-key', {
    method: 'GET',
    signal,
  });
}
