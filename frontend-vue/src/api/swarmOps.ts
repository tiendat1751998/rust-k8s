import {
  ACTION_SWARM_NODE_AVAILABILITY,
  SWARM_NODE_AVAILABILITY,
  type SwarmNodeAvailability,
} from '@/api/approvals';
import { apiClient, type ApiEnvelope } from '@/api/client';
import { sanitizeStepUpToken } from '@/api/dockerOps';
import type { SseStartOutcome, useSseStream } from '@/composables/useSseStream';

export const SWARM_LOG_BUFFER_MAX_LINES = 2_000;
export const SWARM_LOG_TAIL_BOUNDS = {
  MIN: 10,
  DEFAULT: 200,
  MAX: 5_000,
} as const;

export const SWARM_NODE_ROLE = {
  MANAGER: 'manager',
  WORKER: 'worker',
} as const;
export type SwarmNodeRole = (typeof SWARM_NODE_ROLE)[keyof typeof SWARM_NODE_ROLE];

export const SWARM_NODE_STATE = {
  READY: 'ready',
  DOWN: 'down',
  DISCONNECTED: 'disconnected',
  UNKNOWN: 'unknown',
} as const;
export type SwarmNodeState = (typeof SWARM_NODE_STATE)[keyof typeof SWARM_NODE_STATE];

export const SWARM_TASK_STATE = {
  NEW: 'new',
  ALLOCATED: 'allocated',
  PENDING: 'pending',
  ASSIGNED: 'assigned',
  ACCEPTED: 'accepted',
  PREPARING: 'preparing',
  READY: 'ready',
  STARTING: 'starting',
  RUNNING: 'running',
  COMPLETE: 'complete',
  SHUTDOWN: 'shutdown',
  FAILED: 'failed',
  REJECTED: 'rejected',
  REMOVE: 'remove',
  ORPHANED: 'orphaned',
} as const;
export type SwarmTaskState = (typeof SWARM_TASK_STATE)[keyof typeof SWARM_TASK_STATE];

export interface SwarmNodeSummary {
  id: string;
  hostname: string;
  role: string;
  availability: string;
  state: string;
  addr: string | null;
  engine_version: string | null;
  is_leader: boolean;
}

export interface SwarmNodesListResponse {
  docker_available: boolean;
  swarm_active: boolean;
  items: SwarmNodeSummary[];
}

export interface SwarmTaskSummary {
  id: string;
  service_id: string;
  node_id: string | null;
  node_hostname: string | null;
  slot: number | null;
  desired_state: string;
  current_state: string;
  message: string | null;
  error: string | null;
  container_id: string | null;
  image: string;
  updated_at: string | null;
}

export interface SwarmServiceTasksResponse {
  node_id: string;
  service_id: string;
  tasks: SwarmTaskSummary[];
}

export interface SwarmEnvSecretInput {
  key: string;
  value: string;
}

export interface SwarmRegistryAuthInput {
  server_address: string;
  username?: string;
  secret: string;
  tls_verify?: boolean;
}

export interface UpdateSwarmServiceRequest {
  node_id?: string;
  image?: string;
  replicas?: number;
  force_update?: boolean;
  rollback?: boolean;
  env?: SwarmEnvSecretInput[];
  labels?: Record<string, string>;
  registry_id?: string;
  registry?: SwarmRegistryAuthInput;
}

export interface SwarmServiceUpdatedResponse {
  node_id: string;
  service_id: string;
  warnings: string[];
}

export interface SetSwarmNodeAvailabilityRequest {
  node_id?: string;
  availability: SwarmNodeAvailability;
}

export interface SwarmNodeAvailabilityResponse {
  node_id: string;
  target_node: string;
  availability: SwarmNodeAvailability;
  maintenance_window_id?: string | null;
  cancelled_auto_windows: number;
}

export function isSwarmAvailabilityPrivileged(availability: SwarmNodeAvailability): boolean {
  return (
    availability === SWARM_NODE_AVAILABILITY.DRAIN ||
    availability === SWARM_NODE_AVAILABILITY.PAUSE
  );
}

export async function listSwarmNodes(
  nodeId?: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<SwarmNodesListResponse>> {
  const cleanNode = nodeId?.trim();
  const qs = cleanNode ? `?node_id=${encodeURIComponent(cleanNode)}` : '';
  return apiClient.request<SwarmNodesListResponse>(`/api/v1/workloads/swarm/nodes${qs}`, {
    method: 'GET',
    signal,
  });
}

export async function listSwarmTasks(
  serviceId: string,
  nodeId?: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<SwarmServiceTasksResponse>> {
  const cleanNode = nodeId?.trim();
  const qs = cleanNode ? `?node_id=${encodeURIComponent(cleanNode)}` : '';
  return apiClient.request<SwarmServiceTasksResponse>(
    `/api/v1/workloads/swarm/services/${encodeURIComponent(serviceId.trim())}/tasks${qs}`,
    { method: 'GET', signal },
  );
}

export async function updateSwarmService(
  serviceId: string,
  payload: UpdateSwarmServiceRequest,
  signal?: AbortSignal,
): Promise<ApiEnvelope<SwarmServiceUpdatedResponse>> {
  const body: UpdateSwarmServiceRequest = payload.rollback
    ? {
        ...(payload.node_id?.trim() ? { node_id: payload.node_id.trim() } : {}),
        rollback: true,
      }
    : {
        ...(payload.node_id?.trim() ? { node_id: payload.node_id.trim() } : {}),
        ...(payload.image?.trim() ? { image: payload.image.trim() } : {}),
        ...(payload.replicas !== undefined ? { replicas: Math.max(0, Math.trunc(payload.replicas)) } : {}),
        ...(payload.force_update ? { force_update: true } : {}),
        ...(payload.env && payload.env.length > 0 ? { env: payload.env } : {}),
        ...(payload.labels && Object.keys(payload.labels).length > 0 ? { labels: payload.labels } : {}),
        ...(payload.registry_id?.trim() ? { registry_id: payload.registry_id.trim() } : {}),
        ...(payload.registry ? { registry: payload.registry } : {}),
      };
  return apiClient.request<SwarmServiceUpdatedResponse>(
    `/api/v1/workloads/swarm/services/${encodeURIComponent(serviceId.trim())}/update`,
    {
      method: 'POST',
      body: JSON.stringify(body),
      signal,
    },
  );
}

export function buildSwarmServiceLogsStreamUrl(
  serviceId: string,
  opts: { nodeId?: string; tailLines?: number; follow?: boolean } = {},
): string {
  const params = new URLSearchParams();
  if (opts.nodeId?.trim()) params.set('node_id', opts.nodeId.trim());
  const tail = Math.max(
    SWARM_LOG_TAIL_BOUNDS.MIN,
    Math.min(SWARM_LOG_TAIL_BOUNDS.MAX, Math.trunc(opts.tailLines ?? SWARM_LOG_TAIL_BOUNDS.DEFAULT)),
  );
  params.set('tail_lines', String(tail));
  if (opts.follow !== undefined) params.set('follow', String(opts.follow));
  return `/api/v1/workloads/swarm/services/${encodeURIComponent(serviceId.trim())}/logs/stream?${params.toString()}`;
}

export function streamSwarmServiceLogs(
  stream: ReturnType<typeof useSseStream>,
  serviceId: string,
  opts: { nodeId?: string; tailLines?: number; follow?: boolean } = {},
): Promise<SseStartOutcome> {
  return stream.start({
    url: buildSwarmServiceLogsStreamUrl(serviceId, opts),
    method: 'GET',
  });
}

export async function setSwarmNodeAvailability(
  swarmNodeId: string,
  payload: SetSwarmNodeAvailabilityRequest,
  opts: {
    stepUpToken?: string;
    approvalRequestId?: string;
    signal?: AbortSignal;
  } = {},
): Promise<ApiEnvelope<SwarmNodeAvailabilityResponse>> {
  const cleanTarget = swarmNodeId.trim();
  const cleanManager = payload.node_id?.trim();
  const privileged = isSwarmAvailabilityPrivileged(payload.availability);
  const cleanStepUp = sanitizeStepUpToken(opts.stepUpToken);
  const cleanApproval = opts.approvalRequestId?.trim();
  return apiClient.request<SwarmNodeAvailabilityResponse>(
    `/api/v1/workloads/swarm/nodes/${encodeURIComponent(cleanTarget)}/availability`,
    {
      method: 'POST',
      body: JSON.stringify({
        ...(cleanManager ? { node_id: cleanManager } : {}),
        availability: payload.availability,
      }),
      signal: opts.signal,
      ...(privileged && cleanStepUp ? { stepUpToken: cleanStepUp } : {}),
      ...(privileged && cleanApproval ? { approvalRequestId: cleanApproval } : {}),
      ...(privileged
        ? {
            stepUpAction: ACTION_SWARM_NODE_AVAILABILITY,
            stepUpTargetId: cleanManager ? `${cleanManager}:${cleanTarget}` : cleanTarget,
            stepUpSummary: `Set Swarm node ${cleanTarget} availability to ${payload.availability}`,
          }
        : {}),
    },
  );
}
