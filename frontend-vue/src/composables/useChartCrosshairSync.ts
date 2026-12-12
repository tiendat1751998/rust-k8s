import { getCurrentScope, onScopeDispose, toValue, watch, type MaybeRefOrGetter } from 'vue';

export type CrosshairSyncListener = (tsSec: number | null) => void;

interface PendingBroadcast {
  tsSec: number | null;
  sourceChartId: string;
}

interface ScopeChannel {
  subscribers: Map<string, CrosshairSyncListener>;
  pending: PendingBroadcast | null;
  rafId: number | null;
  fallbackTimer: ReturnType<typeof setTimeout> | null;
}

const scopeChannels = new Map<string, ScopeChannel>();
let nextAutoChartSeq = 1;

function cancelChannelFrame(channel: ScopeChannel): void {
  if (channel.rafId !== null) {
    if (typeof cancelAnimationFrame === 'function') {
      cancelAnimationFrame(channel.rafId);
    }
    channel.rafId = null;
  }
  if (channel.fallbackTimer !== null) {
    clearTimeout(channel.fallbackTimer);
    channel.fallbackTimer = null;
  }
}

function flushScope(scopeKey: string): void {
  const channel = scopeChannels.get(scopeKey);
  if (!channel) return;
  channel.rafId = null;
  channel.fallbackTimer = null;
  const event = channel.pending;
  channel.pending = null;
  if (!event) return;
  for (const [subscriberId, listener] of channel.subscribers) {
    if (subscriberId === event.sourceChartId) continue;
    listener(event.tsSec);
  }
}

function getOrCreateChannel(scopeKey: string): ScopeChannel {
  let channel = scopeChannels.get(scopeKey);
  if (!channel) {
    channel = {
      subscribers: new Map(),
      pending: null,
      rafId: null,
      fallbackTimer: null,
    };
    scopeChannels.set(scopeKey, channel);
  }
  return channel;
}

function scheduleBroadcast(scopeKey: string, sourceChartId: string, tsSec: number | null): void {
  const channel = scopeChannels.get(scopeKey);
  if (!channel || channel.subscribers.size <= 1) return;
  channel.pending = { tsSec, sourceChartId };
  if (channel.rafId !== null || channel.fallbackTimer !== null) return;
  if (typeof requestAnimationFrame === 'function') {
    channel.rafId = requestAnimationFrame(() => flushScope(scopeKey));
  } else {
    channel.fallbackTimer = setTimeout(() => flushScope(scopeKey), 0);
  }
}

/**
 * O(log N) binary search returning the index whose timestamp is nearest to `targetTs`.
 * Assumes `timestamps` is sorted ascending.
 */
export function findNearestTimestampIndex(
  timestamps: readonly number[],
  targetTs: number,
): number | null {
  const len = timestamps.length;
  if (len === 0 || !Number.isFinite(targetTs)) return null;
  if (len === 1) return 0;
  if (targetTs <= timestamps[0]) return 0;
  if (targetTs >= timestamps[len - 1]) return len - 1;

  let lo = 0;
  let hi = len - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const val = timestamps[mid];
    if (val === targetTs) return mid;
    if (val < targetTs) {
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  const distHi = Math.abs(targetTs - timestamps[hi]);
  const distLo = Math.abs(timestamps[lo] - targetTs);
  return distLo < distHi ? lo : hi;
}

export function getActiveCrosshairSubscriberCount(scopeKey: string): number {
  return scopeChannels.get(scopeKey.trim())?.subscribers.size ?? 0;
}

export interface ChartCrosshairSyncHandle {
  chartId: string;
  publish: (tsSec: number | null) => void;
  dispose: () => void;
}

export function useChartCrosshairSync(
  scope: MaybeRefOrGetter<string | null | undefined>,
  onSync: CrosshairSyncListener,
  explicitChartId?: MaybeRefOrGetter<string | null | undefined>,
): ChartCrosshairSyncHandle {
  const autoId = `chart-${nextAutoChartSeq++}`;
  let activeScope = '';
  let activeChartId = autoId;
  let disposed = false;

  function unsubscribe(): void {
    if (!activeScope) return;
    const channel = scopeChannels.get(activeScope);
    if (channel) {
      channel.subscribers.delete(activeChartId);
      if (channel.subscribers.size === 0) {
        cancelChannelFrame(channel);
        channel.pending = null;
        scopeChannels.delete(activeScope);
      }
    }
    activeScope = '';
  }

  function bind(nextScopeRaw: string | null | undefined, nextIdRaw: string | null | undefined): void {
    unsubscribe();
    if (disposed) return;
    const cleanScope = nextScopeRaw?.trim() ?? '';
    const cleanId = nextIdRaw?.trim() || autoId;
    activeChartId = cleanId;
    if (!cleanScope) return;
    const channel = getOrCreateChannel(cleanScope);
    channel.subscribers.set(cleanId, onSync);
    activeScope = cleanScope;
  }

  const stopWatch = watch(
    () => [toValue(scope), toValue(explicitChartId)] as const,
    ([nextScope, nextId]) => {
      bind(nextScope, nextId);
    },
    { immediate: true },
  );

  function publish(tsSec: number | null): void {
    if (disposed || !activeScope) return;
    const normalizedTs = tsSec !== null && Number.isFinite(tsSec) ? tsSec : null;
    scheduleBroadcast(activeScope, activeChartId, normalizedTs);
  }

  function dispose(): void {
    if (disposed) return;
    disposed = true;
    stopWatch();
    unsubscribe();
  }

  if (getCurrentScope()) {
    onScopeDispose(dispose);
  }

  return {
    get chartId(): string {
      return activeChartId;
    },
    publish,
    dispose,
  };
}
