import { computed, onUnmounted, ref, watch } from 'vue';
import { apiClient, ApiError, requireWorkspaceId } from '@/api/client';
import {
  queryLogHistogram,
  queryLogs,
  validateTimeWindow,
  type LogBatchFrame,
  type LogEntry,
  type LogHistogramBucket,
} from '@/api/logs';
import { useAuthStore } from '@/stores/authStore';
import { buildWsUrl, isAbortError } from '@/utils/format';

export const MAX_LOG_BUFFER = 10_000;
const MAX_ALL_NODES_STREAMS = 6;
export const LOG_RECONNECT_BACKOFF_MS: readonly number[] = [
  1000, 2000, 4000, 8000, 15000, 30000,
];
export const LOG_RECONNECT_MAX_ATTEMPTS = 8;
const LOG_RECONNECT_JITTER_RATIO = 0.2;
const LOG_RECONNECT_MIN_DELAY_MS = 200;

const STREAM_STATE = {
  IDLE: 'idle',
  CONNECTING: 'connecting',
  LIVE: 'live',
  RECONNECTING: 'reconnecting',
  CLOSED: 'closed',
  ERROR: 'error',
} as const;

export interface IndexedLogEntry extends LogEntry {
  id: number;
}

export type StreamConnectionState = (typeof STREAM_STATE)[keyof typeof STREAM_STATE];

interface LiveTailParams {
  workspaceId: string;
  nodeIds: string[];
  source?: string;
  filter?: string;
}

export function useLogStream() {
  const auth = useAuthStore();
  let nextRowId = 1;

  const entries = ref<IndexedLogEntry[]>([]);
  const histogram = ref<LogHistogramBucket[]>([]);
  const connectionState = ref<StreamConnectionState>(STREAM_STATE.IDLE);
  const errorMessage = ref<string | null>(null);
  const loadingHistory = ref(false);
  const droppedCount = ref(0);
  const tailPaused = ref(false);
  const hoverPaused = ref(false);
  const pendingWhilePaused = ref(0);
  const reconnectAttempt = ref(0);

  const activeSockets: WebSocket[] = [];
  let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  let lastLiveParams: LiveTailParams | null = null;
  let queryAbort: AbortController | null = null;
  let histAbort: AbortController | null = null;
  let streamEpoch = 0;
  let disposed = false;

  const isAutoScrollPaused = computed(() => tailPaused.value || hoverPaused.value);

  function clearReconnectTimer(): void {
    if (reconnectTimer !== null) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
  }

  function detachAndCloseSockets(): void {
    clearReconnectTimer();
    while (activeSockets.length > 0) {
      const ws = activeSockets.pop();
      if (!ws) continue;
      ws.onopen = null;
      ws.onmessage = null;
      ws.onerror = null;
      ws.onclose = null;
      if (ws.readyState === 0 || ws.readyState === 1) {
        ws.close();
      }
    }
  }

  function closeSockets(): void {
    streamEpoch += 1;
    lastLiveParams = null;
    reconnectAttempt.value = 0;
    detachAndCloseSockets();
    if (
      connectionState.value === STREAM_STATE.CONNECTING ||
      connectionState.value === STREAM_STATE.LIVE ||
      connectionState.value === STREAM_STATE.RECONNECTING
    ) {
      connectionState.value = STREAM_STATE.CLOSED;
    }
  }

  function resetState(): void {
    closeSockets();
    queryAbort?.abort();
    queryAbort = null;
    histAbort?.abort();
    histAbort = null;
    entries.value = [];
    histogram.value = [];
    connectionState.value = STREAM_STATE.IDLE;
    errorMessage.value = null;
    loadingHistory.value = false;
    droppedCount.value = 0;
    pendingWhilePaused.value = 0;
  }

  function computeReconnectDelayMs(attemptIdx: number): number {
    const baseMs =
      LOG_RECONNECT_BACKOFF_MS[Math.min(attemptIdx, LOG_RECONNECT_BACKOFF_MS.length - 1)];
    const jitter = 1 + (Math.random() * 2 - 1) * LOG_RECONNECT_JITTER_RATIO;
    return Math.max(LOG_RECONNECT_MIN_DELAY_MS, Math.round(baseMs * jitter));
  }

  function scheduleReconnect(expectedEpoch: number): void {
    if (
      disposed ||
      expectedEpoch !== streamEpoch ||
      !lastLiveParams ||
      lastLiveParams.workspaceId !== auth.workspaceId
    ) {
      return;
    }
    if (reconnectTimer !== null) return;

    if (reconnectAttempt.value >= LOG_RECONNECT_MAX_ATTEMPTS) {
      detachAndCloseSockets();
      connectionState.value = STREAM_STATE.ERROR;
      errorMessage.value =
        'Live log stream disconnected after maximum reconnect attempts — click Retry.';
      return;
    }

    const delayMs = computeReconnectDelayMs(reconnectAttempt.value);
    reconnectAttempt.value += 1;
    connectionState.value = STREAM_STATE.RECONNECTING;
    errorMessage.value = null;

    reconnectTimer = setTimeout(() => {
      reconnectTimer = null;
      if (
        disposed ||
        expectedEpoch !== streamEpoch ||
        !lastLiveParams ||
        lastLiveParams.workspaceId !== auth.workspaceId
      ) {
        return;
      }
      void reconnectLiveTail(expectedEpoch);
    }, delayMs);
  }

  async function reconnectLiveTail(expectedEpoch: number): Promise<void> {
    const params = lastLiveParams;
    if (
      disposed ||
      expectedEpoch !== streamEpoch ||
      !params ||
      params.workspaceId !== auth.workspaceId ||
      params.nodeIds.length === 0
    ) {
      return;
    }
    detachAndCloseSockets();
    try {
      await Promise.all(
        params.nodeIds.map((nodeId) =>
          openNodeStream({
            nodeId,
            source: params.source,
            filter: params.filter,
            epoch: expectedEpoch,
          }),
        ),
      );
    } catch (err) {
      if (disposed || expectedEpoch !== streamEpoch) return;
      detachAndCloseSockets();
      if (err instanceof ApiError && err.status >= 400 && err.status < 500) {
        connectionState.value = STREAM_STATE.ERROR;
        errorMessage.value = err.message;
        return;
      }
      scheduleReconnect(expectedEpoch);
    }
  }

  function appendBatch(items: LogEntry[]): void {
    if (items.length === 0) return;
    const stamped: IndexedLogEntry[] = items.map((item) => ({
      ...item,
      id: nextRowId++,
    }));
    const merged = entries.value.length + stamped.length > MAX_LOG_BUFFER
      ? entries.value
          .slice(entries.value.length + stamped.length - MAX_LOG_BUFFER)
          .concat(stamped)
      : entries.value.concat(stamped);
    entries.value = merged;

    if (isAutoScrollPaused.value) {
      pendingWhilePaused.value += stamped.length;
    }
  }

  function clearBuffer(): void {
    entries.value = [];
    droppedCount.value = 0;
    pendingWhilePaused.value = 0;
  }

  function resumeAutoScroll(): void {
    tailPaused.value = false;
    hoverPaused.value = false;
    pendingWhilePaused.value = 0;
  }

  function setHoverPaused(val: boolean): void {
    hoverPaused.value = val;
    if (!val && !tailPaused.value) {
      pendingWhilePaused.value = 0;
    }
  }

  function toggleTailPaused(): void {
    tailPaused.value = !tailPaused.value;
    if (!tailPaused.value && !hoverPaused.value) {
      pendingWhilePaused.value = 0;
    }
  }

  async function openNodeStream(opts: {
    nodeId: string;
    source?: string;
    filter?: string;
    tailLines?: number;
    epoch: number;
  }): Promise<void> {
    const workspaceId = requireWorkspaceId(auth.workspaceId);
    const ticket = await apiClient.getWsTicket('logs', opts.nodeId);
    if (disposed || opts.epoch !== streamEpoch || auth.workspaceId !== workspaceId) return;

    const params = new URLSearchParams({
      workspace_id: workspaceId,
      node_id: opts.nodeId,
      tail_lines: String(opts.tailLines ?? 100),
    });
    if (opts.source && opts.source !== 'all') params.set('source', opts.source);
    if (opts.filter?.trim()) params.set('filter', opts.filter.trim());

    const ws = new WebSocket(
      buildWsUrl(`/api/v1/logs/stream?${params.toString()}`),
      ['k8sagents-v1', `k8sagents-ticket.${ticket}`],
    );
    activeSockets.push(ws);

    ws.onopen = () => {
      if (!disposed && opts.epoch === streamEpoch) {
        const expectedCount = lastLiveParams?.nodeIds.length ?? 1;
        const allOpen =
          activeSockets.length === expectedCount &&
          activeSockets.every((s) => s.readyState === 1);
        if (allOpen) {
          reconnectAttempt.value = 0;
        }
        if (reconnectTimer === null) {
          connectionState.value = STREAM_STATE.LIVE;
          errorMessage.value = null;
        }
      }
    };

    ws.onmessage = (event: MessageEvent) => {
      if (disposed || opts.epoch !== streamEpoch || typeof event.data !== 'string') return;
      try {
        const frame = JSON.parse(event.data) as Partial<LogBatchFrame>;
        if (frame.type === 'log_batch') {
          if (typeof frame.dropped === 'number' && frame.dropped > 0) {
            droppedCount.value += frame.dropped;
          }
          if (Array.isArray(frame.items) && frame.items.length > 0) {
            appendBatch(frame.items);
          }
        }
      } catch {
        // Ignore malformed non-JSON WS text frames safely.
      }
    };

    ws.onerror = () => {
      if (!disposed && opts.epoch === streamEpoch) {
        scheduleReconnect(opts.epoch);
      }
    };

    ws.onclose = () => {
      if (!disposed && opts.epoch === streamEpoch) {
        scheduleReconnect(opts.epoch);
      }
    };
  }

  async function startLiveTail(opts: {
    nodeIds: string[];
    source?: string;
    filter?: string;
  }): Promise<void> {
    const epoch = ++streamEpoch;
    detachAndCloseSockets();
    queryAbort?.abort();
    errorMessage.value = null;
    loadingHistory.value = false;
    reconnectAttempt.value = 0;

    const targets = opts.nodeIds.filter(Boolean).slice(0, MAX_ALL_NODES_STREAMS);
    if (targets.length === 0) {
      lastLiveParams = null;
      connectionState.value = STREAM_STATE.IDLE;
      return;
    }

    connectionState.value = STREAM_STATE.CONNECTING;
    try {
      const workspaceId = requireWorkspaceId(auth.workspaceId);
      lastLiveParams = {
        workspaceId,
        nodeIds: targets,
        source: opts.source,
        filter: opts.filter,
      };
      await Promise.all(
        targets.map((nodeId) =>
          openNodeStream({
            nodeId,
            source: opts.source,
            filter: opts.filter,
            epoch,
          }),
        ),
      );
    } catch (err) {
      if (disposed || epoch !== streamEpoch) return;
      detachAndCloseSockets();
      connectionState.value = STREAM_STATE.ERROR;
      errorMessage.value =
        err instanceof ApiError
          ? err.message
          : 'Failed to open live log stream — verify node tunnel health.';
    }
  }

  async function loadRingHistory(opts: {
    nodeIds: string[];
    source?: string;
    q?: string;
    limit?: number;
    since?: string;
    until?: string;
    includeRotated?: boolean;
  }): Promise<void> {
    const epoch = ++streamEpoch;
    lastLiveParams = null;
    reconnectAttempt.value = 0;
    detachAndCloseSockets();
    queryAbort?.abort();
    const ctrl = new AbortController();
    queryAbort = ctrl;

    try {
      validateTimeWindow(opts.since, opts.until);
    } catch (err) {
      loadingHistory.value = false;
      connectionState.value = 'error';
      errorMessage.value =
        err instanceof ApiError
          ? err.message
          : 'End time (until) must be greater than or equal to start time (since).';
      return;
    }

    const targets = opts.nodeIds.filter(Boolean).slice(0, MAX_ALL_NODES_STREAMS);
    if (targets.length === 0) {
      entries.value = [];
      loadingHistory.value = false;
      return;
    }

    loadingHistory.value = true;
    errorMessage.value = null;
    connectionState.value = 'idle';

    try {
      const results = await Promise.all(
        targets.map((nodeId) =>
          queryLogs(
            {
              node_id: nodeId,
              source: opts.source,
              q: opts.q,
              limit: Math.min(100, opts.limit ?? 100),
              since: opts.since,
              until: opts.until,
              include_rotated: opts.includeRotated,
            },
            ctrl.signal,
          ),
        ),
      );
      if (disposed || ctrl.signal.aborted || epoch !== streamEpoch) return;
      const combined: LogEntry[] = [];
      for (const res of results) {
        if (Array.isArray(res.data)) {
          combined.push(...res.data);
        }
      }
      combined.sort((a, b) => a.ts.localeCompare(b.ts));
      entries.value = combined.slice(-MAX_LOG_BUFFER).map((item) => ({
        ...item,
        id: nextRowId++,
      }));
    } catch (err) {
      if (isAbortError(err) || ctrl.signal.aborted || epoch !== streamEpoch) return;
      errorMessage.value =
        err instanceof ApiError
          ? err.message
          : 'Failed to query agent historical log buffer.';
    } finally {
      if (epoch === streamEpoch) {
        loadingHistory.value = false;
      }
    }
  }

  async function refreshHistogram(opts: {
    nodeId: string;
    source?: string;
    q?: string;
    since?: string;
    until?: string;
    includeRotated?: boolean;
  }): Promise<void> {
    histAbort?.abort();
    const ctrl = new AbortController();
    histAbort = ctrl;

    if (!opts.nodeId || opts.nodeId === 'all') {
      histogram.value = [];
      return;
    }
    try {
      validateTimeWindow(opts.since, opts.until);
      const res = await queryLogHistogram(
        {
          node_id: opts.nodeId,
          source: opts.source,
          q: opts.q,
          since: opts.since,
          until: opts.until,
          include_rotated: opts.includeRotated,
        },
        ctrl.signal,
      );
      if (!disposed && !ctrl.signal.aborted) {
        histogram.value = Array.isArray(res.data) ? res.data : [];
      }
    } catch (err) {
      if (isAbortError(err) || ctrl.signal.aborted) return;
      histogram.value = [];
    }
  }

  watch(
    () => auth.workspaceId,
    (nextWs, prevWs) => {
      if (nextWs !== prevWs) {
        closeSockets();
      }
    },
    { flush: 'sync' },
  );

  onUnmounted(() => {
    disposed = true;
    closeSockets();
    queryAbort?.abort();
    histAbort?.abort();
  });

  return {
    entries,
    histogram,
    connectionState,
    reconnectAttempt,
    errorMessage,
    loadingHistory,
    droppedCount,
    tailPaused,
    hoverPaused,
    pendingWhilePaused,
    isAutoScrollPaused,
    clearBuffer,
    resetState,
    resumeAutoScroll,
    setHoverPaused,
    toggleTailPaused,
    startLiveTail,
    loadRingHistory,
    refreshHistogram,
    closeSockets,
  };
}
