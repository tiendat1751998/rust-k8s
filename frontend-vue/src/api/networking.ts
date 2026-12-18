import { apiClient, type ApiEnvelope } from '@/api/client';
import type { NetProbeKind, NetProbeResult, TcpSocketSummary } from '@/api/hostDiagnostics';
import type { NginxVhostTrafficDto } from '@/api/observabilityDash';
import type { NodeStatus } from '@/api/telemetry';

export const MIN_FLEET_NETWORKING_WINDOW_SECS = 300;
export const DEFAULT_FLEET_NETWORKING_WINDOW_SECS = 900;
export const MAX_FLEET_NETWORKING_WINDOW_SECS = 3_600;
export const MAX_MESH_PROBE_PAIRS = 16;

export const NETWORKING_WINDOW_OPTIONS: readonly { label: string; secs: number }[] = [
  { label: '5m', secs: 300 },
  { label: '15m', secs: 900 },
  { label: '1h', secs: 3_600 },
];

export interface FleetNodeNetworkingDto {
  node_id: string;
  hostname: string;
  status: NodeStatus;
  vhosts: NginxVhostTrafficDto[];
  total_rps: number;
  error_5xx_rate_pct: number;
  total_bytes_sent: number;
  min_ssl_expiry_days: number | null;
  socket_summary: TcpSocketSummary | null;
  ufw_active: boolean;
  hardening_policy_persisted: boolean;
  listening_tcp_ports: number[];
}

export interface FleetNetworkingOverviewDto {
  window_secs: number;
  nodes: FleetNodeNetworkingDto[];
  total_vhosts: number;
  total_rps: number;
  avg_5xx_rate_pct: number;
  total_established_sockets: number;
  total_listening_sockets: number;
  warnings: string[];
  collected_at: string;
}

export interface MeshProbePairSpec {
  source_node_id: string;
  probe_kind: NetProbeKind;
  target: string;
  port?: number | null;
  timeout_ms?: number | null;
  allow_private_targets?: boolean;
}

export interface MeshProbeBatchRequest {
  probes: MeshProbePairSpec[];
}

export interface MeshProbePairResultDto {
  source_node_id: string;
  source_hostname: string;
  probe_kind: NetProbeKind;
  target: string;
  port?: number | null;
  ok: boolean;
  result?: NetProbeResult | null;
  error?: string | null;
}

export interface MeshProbeBatchResponse {
  results: MeshProbePairResultDto[];
  warnings: string[];
}

export function getNetworkingOverview(
  windowSecs?: number,
  signal?: AbortSignal,
): Promise<ApiEnvelope<FleetNetworkingOverviewDto>> {
  const qs = new URLSearchParams();
  if (typeof windowSecs === 'number' && Number.isFinite(windowSecs)) {
    const clamped = Math.min(
      MAX_FLEET_NETWORKING_WINDOW_SECS,
      Math.max(MIN_FLEET_NETWORKING_WINDOW_SECS, Math.trunc(windowSecs)),
    );
    qs.set('window_secs', String(clamped));
  }
  const q = qs.toString();
  return apiClient.request<FleetNetworkingOverviewDto>(
    `/api/v1/networking/overview${q ? `?${q}` : ''}`,
    { method: 'GET', signal },
  );
}

export function runNetworkingMeshProbe(
  body: MeshProbeBatchRequest,
  signal?: AbortSignal,
): Promise<ApiEnvelope<MeshProbeBatchResponse>> {
  const probes: MeshProbePairSpec[] = body.probes.slice(0, MAX_MESH_PROBE_PAIRS).map((spec) => ({
    source_node_id: spec.source_node_id.trim(),
    probe_kind: spec.probe_kind,
    target: spec.target.trim(),
    ...(spec.port !== undefined && spec.port !== null ? { port: Math.trunc(spec.port) } : {}),
    ...(spec.timeout_ms !== undefined && spec.timeout_ms !== null
      ? { timeout_ms: Math.trunc(spec.timeout_ms) }
      : {}),
    ...(spec.allow_private_targets ? { allow_private_targets: true } : {}),
  }));
  return apiClient.request<MeshProbeBatchResponse>('/api/v1/networking/mesh-probe', {
    method: 'POST',
    body: JSON.stringify({ probes }),
    signal,
  });
}
