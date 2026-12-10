import { apiClient, ApiError, type ApiEnvelope } from '@/api/client';
import { validateTimeWindow } from '@/api/logs';

export type TraceStatusCode = 'unset' | 'ok' | 'error';

export interface TraceSummaryDto {
  trace_id: string;
  root_span_name: string;
  service_name: string;
  http_method: string | null;
  http_route: string | null;
  http_status: number | null;
  status_code: TraceStatusCode | string;
  started_at: string;
  duration_us: number;
  span_count: number;
}

export interface OtelSpanDto {
  trace_id: string;
  span_id: string;
  parent_span_id: string | null;
  service_name: string;
  span_name: string;
  started_at: string;
  offset_us: number;
  duration_us: number;
  http_method: string | null;
  http_route: string | null;
  http_status: number | null;
  status_code: TraceStatusCode | string;
  attributes: Record<string, unknown>;
}

export interface TraceWaterfallDto {
  trace_id: string;
  started_at: string;
  total_duration_us: number;
  span_count: number;
  spans: OtelSpanDto[];
}

export interface ListTracesParams {
  since?: string;
  until?: string;
  status?: 'all' | TraceStatusCode | string;
  min_duration_ms?: number;
  route?: string;
  q?: string;
  limit?: number;
  cursor?: string;
  include_internal?: boolean;
}

export function formatShortTraceId(traceId: string | null | undefined): string {
  const clean = (traceId ?? '').trim();
  if (!clean) return '--';
  if (clean.length <= 16) return clean;
  return `${clean.slice(0, 8)}…${clean.slice(-6)}`;
}

export interface WaterfallRow {
  span: OtelSpanDto;
  depth: number;
  offsetPct: number;
  widthPct: number;
  isError: boolean;
}

export async function listOtelTraces(
  params: ListTracesParams = {},
  signal?: AbortSignal,
): Promise<ApiEnvelope<TraceSummaryDto[]>> {
  const { sinceIso, untilIso } = validateTimeWindow(params.since, params.until);
  const qs = new URLSearchParams();
  if (sinceIso) qs.set('since', sinceIso);
  if (untilIso) qs.set('until', untilIso);
  const normStatus = params.status?.trim().toLowerCase();
  if (normStatus && normStatus !== 'all') {
    qs.set('status', normStatus);
  }
  if (
    params.min_duration_ms !== undefined &&
    params.min_duration_ms !== null &&
    Number.isFinite(params.min_duration_ms) &&
    params.min_duration_ms > 0
  ) {
    qs.set('min_duration_ms', String(Math.trunc(params.min_duration_ms)));
  }
  if (params.route?.trim()) qs.set('route', params.route.trim());
  if (params.q?.trim()) qs.set('q', params.q.trim());
  if (params.limit !== undefined) {
    qs.set('limit', String(Math.min(100, Math.max(1, Math.trunc(params.limit)))));
  }
  if (params.cursor?.trim()) qs.set('cursor', params.cursor.trim());
  qs.set('include_internal', params.include_internal ? 'true' : 'false');
  const suffix = qs.toString();
  return apiClient.request<TraceSummaryDto[]>(
    `/api/v1/logs/traces${suffix ? `?${suffix}` : ''}`,
    { method: 'GET', signal },
  );
}

export async function getOtelTrace(
  traceId: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<TraceWaterfallDto>> {
  const cleanTraceId = traceId.trim();
  if (!cleanTraceId) {
    throw new ApiError({
      status: 400,
      code: 'INVALID_INPUT',
      message: 'trace_id is required.',
    });
  }
  return apiClient.request<TraceWaterfallDto>(
    `/api/v1/logs/traces/${encodeURIComponent(cleanTraceId)}`,
    { method: 'GET', signal },
  );
}

function safeUs(value: number | null | undefined): number {
  return typeof value === 'number' && Number.isFinite(value) && value > 0 ? value : 0;
}

function toWaterfallRow(
  span: OtelSpanDto,
  depth: number,
  maxDuration: number,
): WaterfallRow {
  const safeOffset = safeUs(span.offset_us);
  const safeDuration = safeUs(span.duration_us);
  const rawOffsetPct =
    maxDuration > 0 ? Math.min(98.5, Math.max(0, (safeOffset / maxDuration) * 100)) : 0;
  const rawWidthPct =
    maxDuration > 0
      ? Math.min(100 - rawOffsetPct, Math.max(0, (safeDuration / maxDuration) * 100))
      : 100;
  const offsetPct = Number.isFinite(rawOffsetPct) ? Number(rawOffsetPct.toFixed(2)) : 0;
  const boundedWidth = Number.isFinite(rawWidthPct) ? Number(rawWidthPct.toFixed(2)) : 100;
  return {
    span,
    depth: Math.min(depth, 8),
    offsetPct,
    widthPct: Math.max(boundedWidth, 1.5),
    isError:
      span.status_code === 'error' ||
      (span.http_status !== null && span.http_status >= 500),
  };
}

export function buildWaterfallRows(
  spans: OtelSpanDto[],
  totalDurationUs: number,
): WaterfallRow[] {
  if (!Array.isArray(spans) || spans.length === 0) return [];

  const spanIds = new Set(spans.map((s) => s.span_id));
  const childrenByParent = new Map<string, OtelSpanDto[]>();
  const roots: OtelSpanDto[] = [];

  for (const span of spans) {
    const parentId = span.parent_span_id;
    if (!parentId || parentId === span.span_id || !spanIds.has(parentId)) {
      roots.push(span);
    } else {
      const list = childrenByParent.get(parentId) ?? [];
      list.push(span);
      childrenByParent.set(parentId, list);
    }
  }

  const byStart = (a: OtelSpanDto, b: OtelSpanDto) =>
    safeUs(a.offset_us) - safeUs(b.offset_us) ||
    a.started_at.localeCompare(b.started_at) ||
    a.span_id.localeCompare(b.span_id);

  roots.sort(byStart);
  for (const list of childrenByParent.values()) {
    list.sort(byStart);
  }

  const maxDuration = Math.max(
    safeUs(totalDurationUs),
    ...spans.map((s) => safeUs(s.offset_us) + safeUs(s.duration_us)),
  );

  const rows: WaterfallRow[] = [];
  const visited = new Set<string>();
  const stack: { span: OtelSpanDto; depth: number }[] = [];

  for (let i = roots.length - 1; i >= 0; i -= 1) {
    stack.push({ span: roots[i], depth: 0 });
  }

  while (stack.length > 0) {
    const current = stack.pop();
    if (!current || visited.has(current.span.span_id)) continue;
    visited.add(current.span.span_id);

    rows.push(toWaterfallRow(current.span, current.depth, maxDuration));

    const children = childrenByParent.get(current.span.span_id) ?? [];
    for (let i = children.length - 1; i >= 0; i -= 1) {
      if (!visited.has(children[i].span_id)) {
        stack.push({ span: children[i], depth: current.depth + 1 });
      }
    }
  }

  // Fallback for any disconnected cycle nodes
  for (const span of spans) {
    if (!visited.has(span.span_id)) {
      rows.push(toWaterfallRow(span, 0, maxDuration));
    }
  }

  return rows;
}
