import { computed, onUnmounted, ref } from 'vue';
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

export interface IndexedLogEntry extends LogEntry {
  id: number;
}

export type StreamConnectionState = 'idle' | 'connecting' | 'live' | 'reconnecting' | 'closed' | 'error';

export function useLogStream() {
  const auth = useAuthStore();
  let nextRowId = 1;

  const entries = ref<IndexedLogEntry[]>([]);
  const histogram = ref<LogHistogramBucket[]>([]);
  const connectionState = ref<StreamConnectionState>('idle');
  const errorMessage = ref<string | null>(null);
  const loadingHistory = ref(false);
  const droppedCount = ref(0);
  const tailPaused = ref(false);
  const hoverPaused = ref(false);
  const pendingWhilePaused = ref(0);

  const activeSockets: WebSocket[] = [];
  let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  let queryAbort: AbortController | null = null;
  let histAbort: AbortController | null = null;
  let streamEpoch = 0;
  let disposed = false;

  const isAutoScrollPaused = computed(() => tailPaused.value || hoverPaused.value);

  function closeSockets(): void {
    if (reconnectTimer) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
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

  function resetState(): void {
    streamEpoch += 1;
    closeSockets();
    queryAbort?.abort();
    queryAbort = null;
    histAbort?.abort();
    histAbort = null;
    entries.value = [];
    histogram.value = [];
    connectionState.value = 'idle';
    errorMessage.value = null;
    loadingHistory.value = false;
    droppedCount.value = 0;
    pendingWhilePaused.value = 0;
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
        connectionState.value = 'live';
        errorMessage.value = null;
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
        connectionState.value = 'error';
        errorMessage.value = 'Log stream encountered a WebSocket connection error.';
      }
    };

    ws.onclose = () => {
      if (!disposed && opts.epoch === streamEpoch && connectionState.value === 'live') {
        connectionState.value = 'closed';
      }
    };
  }

  async function startLiveTail(opts: {
    nodeIds: string[];
    source?: string;
    filter?: string;
  }): Promise<void> {
    const epoch = ++streamEpoch;
    closeSockets();
    queryAbort?.abort();
    errorMessage.value = null;
    loadingHistory.value = false;

    const targets = opts.nodeIds.filter(Boolean).slice(0, MAX_ALL_NODES_STREAMS);
    if (targets.length === 0) {
      connectionState.value = 'idle';
      return;
    }

    connectionState.value = 'connecting';
    try {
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
      connectionState.value = 'error';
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
    closeSockets();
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

  onUnmounted(() => {
    disposed = true;
    streamEpoch += 1;
    closeSockets();
    queryAbort?.abort();
    histAbort?.abort();
  });

  return {
    entries,
    histogram,
    connectionState,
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
