import { apiClient, ApiError, type ApiEnvelope } from '@/api/client';
import { isAbortError } from '@/utils/format';

const MAX_FLEET_FALLBACK_NODES = 20;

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

export interface TopNodeMetricEntry {
  node_id: string;
  hostname: string;
  runtime_kind: RuntimeKind | string;
  status: NodeStatus | string;
  value: number;
  max_value: number | null;
}

export interface FleetTopNodesDto {
  cpu_pct: TopNodeMetricEntry[];
  mem_pct: TopNodeMetricEntry[];
  disk_pct: TopNodeMetricEntry[];
  net_bytes_sec: TopNodeMetricEntry[];
}

export interface FleetMetricsSeriesResponse {
  range: MetricsRange | string;
  source_table: 'node_metrics_raw' | 'node_metrics_1m' | string;
  tier: 'raw' | 'rollup1m' | string;
  node_count?: number;
  points: NodeMetricPoint[];
  top_nodes?: FleetTopNodesDto;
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

interface FleetBucketAccum {
  tsMs: number;
  cpuSum: number;
  cpuCount: number;
  cpuMax: number | null;
  memUsedSum: number;
  memMaxSum: number;
  hasMemMax: boolean;
  memTotalSum: number;
  hasMemTotal: boolean;
  diskUsedSum: number;
  diskTotalSum: number;
  hasDiskTotal: boolean;
  netRxSum: number;
  hasNetRx: boolean;
  netTxSum: number;
  hasNetTx: boolean;
  loadSum: number;
  loadCount: number;
  sampleCount: number;
}

export function aggregateFleetMetricPoints(seriesList: NodeMetricPoint[][]): NodeMetricPoint[] {
  const buckets = new Map<number, FleetBucketAccum>();
  for (const series of seriesList) {
    for (const pt of series) {
      const parsedMs = Date.parse(pt.ts);
      if (!Number.isFinite(parsedMs)) continue;
      // Align points to 10-second buckets so multi-node samples collected moments apart aggregate cleanly.
      const bucketMs = Math.floor(parsedMs / 10_000) * 10_000;
      let acc = buckets.get(bucketMs);
      if (!acc) {
        acc = {
          tsMs: bucketMs,
          cpuSum: 0,
          cpuCount: 0,
          cpuMax: null,
          memUsedSum: 0,
          memMaxSum: 0,
          hasMemMax: false,
          memTotalSum: 0,
          hasMemTotal: false,
          diskUsedSum: 0,
          diskTotalSum: 0,
          hasDiskTotal: false,
          netRxSum: 0,
          hasNetRx: false,
          netTxSum: 0,
          hasNetTx: false,
          loadSum: 0,
          loadCount: 0,
          sampleCount: 0,
        };
        buckets.set(bucketMs, acc);
      }
      if (Number.isFinite(pt.cpu_pct)) {
        acc.cpuSum += pt.cpu_pct;
        acc.cpuCount += 1;
      }
      if (pt.cpu_max_pct !== null && Number.isFinite(pt.cpu_max_pct)) {
        acc.cpuMax = acc.cpuMax === null ? pt.cpu_max_pct : Math.max(acc.cpuMax, pt.cpu_max_pct);
      }
      if (Number.isFinite(pt.mem_used_bytes)) {
        acc.memUsedSum += pt.mem_used_bytes;
      }
      if (pt.mem_max_bytes !== null && Number.isFinite(pt.mem_max_bytes)) {
        acc.memMaxSum += pt.mem_max_bytes;
        acc.hasMemMax = true;
      }
      if (pt.mem_total_bytes !== null && Number.isFinite(pt.mem_total_bytes)) {
        acc.memTotalSum += pt.mem_total_bytes;
        acc.hasMemTotal = true;
      }
      if (Number.isFinite(pt.disk_used_bytes)) {
        acc.diskUsedSum += pt.disk_used_bytes;
      }
      if (pt.disk_total_bytes !== null && Number.isFinite(pt.disk_total_bytes)) {
        acc.diskTotalSum += pt.disk_total_bytes;
        acc.hasDiskTotal = true;
      }
      if (pt.net_rx_bytes_sec !== null && Number.isFinite(pt.net_rx_bytes_sec)) {
        acc.netRxSum += pt.net_rx_bytes_sec;
        acc.hasNetRx = true;
      }
      if (pt.net_tx_bytes_sec !== null && Number.isFinite(pt.net_tx_bytes_sec)) {
        acc.netTxSum += pt.net_tx_bytes_sec;
        acc.hasNetTx = true;
      }
      if (pt.load_1m !== null && Number.isFinite(pt.load_1m)) {
        acc.loadSum += pt.load_1m;
        acc.loadCount += 1;
      }
      acc.sampleCount += Number.isFinite(pt.sample_count) ? pt.sample_count : 1;
    }
  }

  return Array.from(buckets.values())
    .sort((a, b) => a.tsMs - b.tsMs)
    .map((acc) => ({
      ts: new Date(acc.tsMs).toISOString(),
      cpu_pct: acc.cpuCount > 0 ? acc.cpuSum / acc.cpuCount : 0,
      cpu_max_pct: acc.cpuMax,
      mem_used_bytes: acc.memUsedSum,
      mem_max_bytes: acc.hasMemMax ? acc.memMaxSum : null,
      mem_total_bytes: acc.hasMemTotal ? acc.memTotalSum : null,
      disk_used_bytes: acc.diskUsedSum,
      disk_total_bytes: acc.hasDiskTotal ? acc.diskTotalSum : null,
      net_rx_bytes_sec: acc.hasNetRx ? acc.netRxSum : null,
      net_tx_bytes_sec: acc.hasNetTx ? acc.netTxSum : null,
      load_1m: acc.loadCount > 0 ? acc.loadSum / acc.loadCount : null,
      sample_count: acc.sampleCount,
    }));
}

async function aggregateFleetFallback(
  range: MetricsRange,
  fallbackNodeIds: string[],
  signal?: AbortSignal,
): Promise<ApiEnvelope<FleetMetricsSeriesResponse>> {
  const uniqueIds = Array.from(new Set(fallbackNodeIds.map((id) => id.trim()).filter(Boolean))).slice(
    0,
    MAX_FLEET_FALLBACK_NODES,
  );
  if (uniqueIds.length === 0) {
    return {
      data: {
        range,
        source_table: 'node_metrics_raw',
        tier: 'raw',
        node_count: 0,
        points: [],
      },
      meta: { request_id: '' },
    };
  }

  const responses = await Promise.all(
    uniqueIds.map((id) =>
      fetchNodeMetricsSeries(id, range, signal).catch((err) => {
        if (isAbortError(err)) throw err;
        return null;
      }),
    ),
  );
  const valid = responses.filter(
    (res): res is ApiEnvelope<NodeMetricsSeriesResponse> =>
      Boolean(res?.data && Array.isArray(res.data.points)),
  );
  const first = valid[0]?.data;
  const points =
    valid.length === 1
      ? valid[0].data.points
      : aggregateFleetMetricPoints(valid.map((res) => res.data.points));

  return {
    data: {
      range,
      source_table: first?.source_table ?? 'node_metrics_raw',
      tier: first?.tier ?? 'raw',
      node_count: valid.length,
      points,
    },
    meta: valid[0]?.meta ?? { request_id: '' },
  };
}

export async function getFleetMetrics(
  range: MetricsRange,
  signal?: AbortSignal,
  fallbackNodeIds: string[] = [],
): Promise<ApiEnvelope<FleetMetricsSeriesResponse>> {
  const params = new URLSearchParams({ range });
  try {
    const res = await apiClient.request<FleetMetricsSeriesResponse>(
      `/api/v1/metrics/fleet?${params.toString()}`,
      { method: 'GET', signal },
    );
    if (res.data && Array.isArray(res.data.points)) {
      return res;
    }
    return aggregateFleetFallback(range, fallbackNodeIds, signal);
  } catch (err) {
    if (isAbortError(err)) {
      throw err;
    }
    if (err instanceof ApiError && err.status === 404) {
      return aggregateFleetFallback(range, fallbackNodeIds, signal);
    }
    throw err;
  }
}

interface ReadyzPayload {
  status?: unknown;
  checks?: {
    tunnel_hub?: unknown;
  } | null;
}

export async function fetchReadinessSnapshot(
  signal?: AbortSignal,
): Promise<ControlPlaneMetricsSnapshot | null> {
  try {
    const response = await fetch('/readyz', { method: 'GET', signal });
    if (!response.ok && response.status !== 503) return null;
    const body = (await response.json()) as ReadyzPayload | null;
    if (!body || typeof body !== 'object' || typeof body.status !== 'string') {
      return null;
    }
    return {
      agentsConnected: null,
      tunnelHubUp: body.checks?.tunnel_hub === 'ok',
      ready: body.status === 'ready',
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
