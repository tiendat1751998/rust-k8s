import { apiClient, type ApiEnvelope } from '@/api/client';

export type NodeStatus = 'online' | 'degraded' | 'offline';
export type RuntimeKind = 'bare_metal' | 'docker' | 'docker_swarm' | 'kubernetes';
export type MetricsRange = '15m' | '1h' | '6h' | '24h' | '7d' | '30d';

export interface NodeMetricsSummary {
  node_id: string;
  hostname: string;
  runtime_kind: RuntimeKind | string;
  status: NodeStatus | string;
  cpu_pct: number | null;
  mem_used_bytes: number | null;
  mem_total_bytes: number | null;
  disk_used_bytes: number | null;
  disk_total_bytes: number | null;
  net_rx_bytes_sec: number | null;
  net_tx_bytes_sec: number | null;
  load_1m: number | null;
  tunnel_rtt_ms: number | null;
  checked_at: string | null;
}

export interface OverviewMetricsResponse {
  total_nodes: number;
  online_nodes: number;
  degraded_nodes: number;
  offline_nodes: number;
  avg_cpu_pct: number | null;
  total_mem_used_bytes: number | null;
  total_mem_total_bytes: number | null;
  checked_at: string | null;
  nodes: NodeMetricsSummary[];
}

export interface NodeMetricPoint {
  ts: string;
  cpu_pct: number;
  cpu_max_pct: number | null;
  mem_used_bytes: number;
  mem_max_bytes: number | null;
  mem_total_bytes: number | null;
  disk_used_bytes: number;
  disk_total_bytes: number | null;
  net_rx_bytes_sec: number | null;
  net_tx_bytes_sec: number | null;
  load_1m: number | null;
  sample_count: number;
}

export interface NodeMetricsSeriesResponse {
  node_id: string;
  range: MetricsRange | string;
  source_table: 'node_metrics_raw' | 'node_metrics_1m' | string;
  tier: 'raw' | 'rollup1m' | string;
  points: NodeMetricPoint[];
}

export interface ControlPlaneMetricsSnapshot {
  agentsConnected: number | null;
  tunnelHubUp: boolean | null;
  ready: boolean | null;
}

export async function fetchOverviewMetrics(
  signal?: AbortSignal,
): Promise<ApiEnvelope<OverviewMetricsResponse>> {
  return apiClient.request<OverviewMetricsResponse>('/api/v1/metrics/overview', {
    method: 'GET',
    signal,
  });
}

export async function fetchNodeMetricsSeries(
  nodeId: string,
  range: MetricsRange,
  signal?: AbortSignal,
): Promise<ApiEnvelope<NodeMetricsSeriesResponse>> {
  const params = new URLSearchParams({ range });
  return apiClient.request<NodeMetricsSeriesResponse>(
    `/api/v1/metrics/nodes/${encodeURIComponent(nodeId)}?${params.toString()}`,
    { method: 'GET', signal },
  );
}

function parsePrometheusGauge(text: string, metricName: string): number | null {
  const re = new RegExp(`^${metricName}\\s+([0-9.eE+-]+)$`, 'm');
  const match = re.exec(text);
  if (!match) return null;
  const parsed = Number.parseFloat(match[1]);
  return Number.isFinite(parsed) ? parsed : null;
}

export async function fetchPrometheusMetricsSnapshot(
  signal?: AbortSignal,
): Promise<ControlPlaneMetricsSnapshot | null> {
  try {
    const response = await fetch('/metrics', { method: 'GET', signal });
    if (!response.ok) return null;
    const text = await response.text();
    const agents = parsePrometheusGauge(text, 'control_plane_tunnel_agents_connected');
    const hub = parsePrometheusGauge(text, 'control_plane_tunnel_hub_up');
    const ready = parsePrometheusGauge(text, 'control_plane_ready');
    return {
      agentsConnected: agents,
      tunnelHubUp: hub === null ? null : hub >= 1,
      ready: ready === null ? null : ready >= 1,
    };
  } catch {
    return null;
  }
}

export async function fetchOpenIncidentsCount(signal?: AbortSignal): Promise<number> {
  const res = await apiClient.request<{ id: string }[]>(
    '/api/v1/incidents?status=open&limit=100',
    { method: 'GET', signal },
  );
  return Array.isArray(res.data) ? res.data.length : 0;
}
