import {
  computed,
  getCurrentScope,
  onScopeDispose,
  ref,
  shallowRef,
  toValue,
  watch,
  type ComputedRef,
  type MaybeRefOrGetter,
  type Ref,
  type ShallowRef,
} from 'vue';
import { useAuthStore } from '@/stores/authStore';
import { isAbortError } from '@/utils/format';

export const MAX_SWR_CACHE_ENTRIES = 64;
export const DEFAULT_SWR_STALE_TIME_MS = 15_000;

const NO_WORKSPACE_PREFIX = '__no_ws__';
const KEY_DELIMITER = '::';

interface SwrCacheRecord {
  data: unknown;
  updatedAt: number;
  writeSeq: number;
}

interface InFlightRecord {
  controller: AbortController;
  promise: Promise<unknown>;
  consumers: Set<symbol>;
  startSeq: number;
  superseded: boolean;
}

type CacheListener = (record: SwrCacheRecord | null) => void;

const swrCache = new Map<string, SwrCacheRecord>();
const inFlightRequests = new Map<string, InFlightRecord>();
const cacheListeners = new Map<string, Set<CacheListener>>();
let cacheWriteSeq = 0;

function readCacheEntry(fullKey: string): SwrCacheRecord | undefined {
  const entry = swrCache.get(fullKey);
  if (!entry) return undefined;
  // Promote to most-recently-used position in Map iteration order.
  swrCache.delete(fullKey);
  swrCache.set(fullKey, entry);
  return entry;
}

function writeCacheEntry(fullKey: string, data: unknown, updatedAt = Date.now()): SwrCacheRecord {
  if (swrCache.has(fullKey)) {
    swrCache.delete(fullKey);
  } else if (swrCache.size >= MAX_SWR_CACHE_ENTRIES) {
    const oldestKey = swrCache.keys().next().value;
    if (oldestKey !== undefined) {
      swrCache.delete(oldestKey);
    }
  }
  cacheWriteSeq += 1;
  const record: SwrCacheRecord = { data, updatedAt, writeSeq: cacheWriteSeq };
  swrCache.set(fullKey, record);
  const listeners = cacheListeners.get(fullKey);
  if (listeners) {
    for (const listener of listeners) {
      listener(record);
    }
  }
  return record;
}

function subscribeCacheKey(fullKey: string, listener: CacheListener): () => void {
  let set = cacheListeners.get(fullKey);
  if (!set) {
    set = new Set();
    cacheListeners.set(fullKey, set);
  }
  set.add(listener);
  return () => {
    const active = cacheListeners.get(fullKey);
    if (!active) return;
    active.delete(listener);
    if (active.size === 0) {
      cacheListeners.delete(fullKey);
    }
  };
}

function extractRawSuffix(fullKey: string): string {
  const idx = fullKey.indexOf(KEY_DELIMITER);
  return idx >= 0 ? fullKey.slice(idx + KEY_DELIMITER.length) : fullKey;
}

export function invalidateSwrKey(prefix?: string): void {
  const cleanPrefix = prefix?.trim();
  const keysToDelete: string[] = [];
  for (const fullKey of swrCache.keys()) {
    if (
      !cleanPrefix ||
      fullKey.startsWith(cleanPrefix) ||
      extractRawSuffix(fullKey).startsWith(cleanPrefix)
    ) {
      keysToDelete.push(fullKey);
    }
  }
  for (const fullKey of keysToDelete) {
    swrCache.delete(fullKey);
    const listeners = cacheListeners.get(fullKey);
    if (listeners) {
      for (const listener of listeners) {
        listener(null);
      }
    }
  }
}

export function clearAllSwrCache(): void {
  swrCache.clear();
  const activeEntries = Array.from(inFlightRequests.values());
  inFlightRequests.clear();
  for (const entry of activeEntries) {
    entry.controller.abort();
  }
  for (const listeners of cacheListeners.values()) {
    for (const listener of listeners) {
      listener(null);
    }
  }
}

function toError(err: unknown): Error {
  if (err instanceof Error) return err;
  return new Error(typeof err === 'string' && err.trim() ? err : 'Request failed.');
}

export interface UseSwrQueryOptions<T> {
  staleTimeMs?: number;
  refreshIntervalMs?: MaybeRefOrGetter<number>;
  revalidateOnFocus?: boolean;
  enabled?: MaybeRefOrGetter<boolean>;
  initialData?: T;
}

export interface UseSwrQueryReturn<T> {
  data: ShallowRef<T | undefined>;
  error: Ref<Error | null>;
  isLoading: Ref<boolean>;
  isValidating: Ref<boolean>;
  isStale: ComputedRef<boolean>;
  updatedAt: Ref<number | null>;
  refresh: () => Promise<T | undefined>;
  mutate: (
    next: T | ((prev: T | undefined) => T),
    opts?: { revalidate?: boolean },
  ) => Promise<T | undefined>;
  invalidate: () => Promise<T | undefined>;
}

export function useSwrQuery<T>(
  key: MaybeRefOrGetter<string | null | undefined>,
  fetcher: (signal: AbortSignal) => Promise<T>,
  options: UseSwrQueryOptions<T> = {},
): UseSwrQueryReturn<T> {
  const auth = useAuthStore();
  const staleTimeMs = Math.max(0, options.staleTimeMs ?? DEFAULT_SWR_STALE_TIME_MS);
  const revalidateOnFocus = options.revalidateOnFocus ?? true;

  const data = shallowRef<T | undefined>(options.initialData);
  const error = ref<Error | null>(null);
  const isLoading = ref<boolean>(false);
  const isValidating = ref<boolean>(false);
  const updatedAt = ref<number | null>(null);
  const staleTick = ref<boolean>(true);

  let disposed = false;
  let activeConsumerToken: symbol | null = null;
  let activeInFlightKey: string | null = null;
  let unsubscribeCache: (() => void) | null = null;
  let staleTimer: ReturnType<typeof setTimeout> | null = null;
  let intervalTimer: ReturnType<typeof setInterval> | null = null;

  const fullKey = computed<string | null>(() => {
    const enabled = options.enabled !== undefined ? Boolean(toValue(options.enabled)) : true;
    if (!enabled) return null;
    const rawKey = toValue(key);
    if (!rawKey || !rawKey.trim()) return null;
    const wsScope = auth.workspaceId.trim() || NO_WORKSPACE_PREFIX;
    return `${wsScope}${KEY_DELIMITER}${rawKey.trim()}`;
  });

  const isStale = computed<boolean>(() => {
    if (staleTick.value || updatedAt.value === null) {
      return true;
    }
    return Date.now() - updatedAt.value >= staleTimeMs;
  });

  function clearStaleTimer(): void {
    if (staleTimer !== null) {
      clearTimeout(staleTimer);
      staleTimer = null;
    }
  }

  function scheduleStaleTimer(ts: number): void {
    clearStaleTimer();
    const elapsed = Date.now() - ts;
    const remaining = staleTimeMs - elapsed;
    if (remaining <= 0) {
      staleTick.value = true;
      return;
    }
    staleTick.value = false;
    staleTimer = setTimeout(() => {
      staleTick.value = true;
      staleTimer = null;
    }, remaining);
  }

  function releaseCurrentInFlight(): void {
    if (!activeConsumerToken || !activeInFlightKey) return;
    const record = inFlightRequests.get(activeInFlightKey);
    const token = activeConsumerToken;
    const keyName = activeInFlightKey;
    activeConsumerToken = null;
    activeInFlightKey = null;
    if (!record) return;
    record.consumers.delete(token);
    if (record.consumers.size === 0) {
      inFlightRequests.delete(keyName);
      record.controller.abort();
    }
  }

  async function executeFetch(targetKey: string, forceFresh: boolean): Promise<T | undefined> {
    if (disposed) return data.value;

    const existingCache = forceFresh ? undefined : readCacheEntry(targetKey);
    if (existingCache && Date.now() - existingCache.updatedAt < staleTimeMs) {
      data.value = existingCache.data as T;
      updatedAt.value = existingCache.updatedAt;
      error.value = null;
      isLoading.value = false;
      isValidating.value = false;
      scheduleStaleTimer(existingCache.updatedAt);
      return existingCache.data as T;
    }

    releaseCurrentInFlight();

    const hasExistingData = data.value !== undefined;
    isLoading.value = !hasExistingData;
    isValidating.value = true;

    const token = Symbol('swr-consumer');
    let entry: InFlightRecord | undefined;

    try {
      entry = inFlightRequests.get(targetKey);
      if (!entry) {
        const controller = new AbortController();
        const startSeq = cacheWriteSeq;
        const created: InFlightRecord = {
          controller,
          consumers: new Set(),
          promise: Promise.resolve(undefined),
          startSeq,
          superseded: false,
        };
        created.promise = Promise.resolve()
          .then(() => fetcher(controller.signal))
          .then((result) => {
            const current = swrCache.get(targetKey);
            const supersededByMutate = current !== undefined && current.writeSeq > created.startSeq;
            if (supersededByMutate) {
              created.superseded = true;
            } else if (!controller.signal.aborted && inFlightRequests.get(targetKey) === created) {
              writeCacheEntry(targetKey, result, Date.now());
            }
            return result;
          })
          .finally(() => {
            if (inFlightRequests.get(targetKey) === created) {
              inFlightRequests.delete(targetKey);
            }
          });
        inFlightRequests.set(targetKey, created);
        entry = created;
      }

      entry.consumers.add(token);
      activeConsumerToken = token;
      activeInFlightKey = targetKey;

      const result = (await entry.promise) as T;
      if (disposed || activeConsumerToken !== token || fullKey.value !== targetKey) {
        return undefined;
      }
      if (entry.superseded) {
        return data.value;
      }
      data.value = result;
      error.value = null;
      const now = readCacheEntry(targetKey)?.updatedAt ?? Date.now();
      updatedAt.value = now;
      scheduleStaleTimer(now);
      return result;
    } catch (err) {
      if (
        disposed ||
        activeConsumerToken !== token ||
        fullKey.value !== targetKey ||
        isAbortError(err)
      ) {
        return undefined;
      }
      error.value = toError(err);
      // Preserve last known good data on background revalidation failures (zero blanking).
      return data.value;
    } finally {
      const isCurrent = activeConsumerToken === token;
      if (isCurrent) {
        entry?.consumers.delete(token);
        activeConsumerToken = null;
        activeInFlightKey = null;
      }
      if (isCurrent && !disposed && fullKey.value === targetKey) {
        isLoading.value = false;
        isValidating.value = false;
      }
    }
  }

  async function refresh(): Promise<T | undefined> {
    const activeKey = fullKey.value;
    if (!activeKey) return undefined;
    return executeFetch(activeKey, true);
  }

  async function mutate(
    next: T | ((prev: T | undefined) => T),
    opts?: { revalidate?: boolean },
  ): Promise<T | undefined> {
    releaseCurrentInFlight();
    const activeKey = fullKey.value;
    const resolved =
      typeof next === 'function' ? (next as (prev: T | undefined) => T)(data.value) : next;
    data.value = resolved;
    error.value = null;
    if (activeKey) {
      const rec = writeCacheEntry(activeKey, resolved, Date.now());
      updatedAt.value = rec.updatedAt;
      scheduleStaleTimer(rec.updatedAt);
    }
    if (opts?.revalidate && activeKey) {
      return executeFetch(activeKey, true);
    }
    isLoading.value = false;
    isValidating.value = false;
    return resolved;
  }

  async function invalidate(): Promise<T | undefined> {
    const activeKey = fullKey.value;
    if (!activeKey) return undefined;
    swrCache.delete(activeKey);
    updatedAt.value = null;
    staleTick.value = true;
    clearStaleTimer();
    return executeFetch(activeKey, true);
  }

  function handleWindowFocusOrVisible(): void {
    if (disposed || !revalidateOnFocus) return;
    if (typeof document !== 'undefined' && document.hidden) return;
    const activeKey = fullKey.value;
    if (!activeKey || isValidating.value || !isStale.value) return;
    void executeFetch(activeKey, true);
  }

  function bindKeySubscription(nextKey: string | null): void {
    unsubscribeCache?.();
    unsubscribeCache = null;
    if (!nextKey) return;
    unsubscribeCache = subscribeCacheKey(nextKey, (record) => {
      if (disposed || fullKey.value !== nextKey) return;
      if (record) {
        data.value = record.data as T;
        updatedAt.value = record.updatedAt;
        error.value = null;
        isLoading.value = false;
        scheduleStaleTimer(record.updatedAt);
      } else {
        updatedAt.value = null;
        staleTick.value = true;
        clearStaleTimer();
      }
    });
  }

  watch(
    fullKey,
    (nextKey) => {
      releaseCurrentInFlight();
      clearStaleTimer();
      bindKeySubscription(nextKey);

      if (!nextKey) {
        isLoading.value = false;
        isValidating.value = false;
        return;
      }

      const cached = readCacheEntry(nextKey);
      if (cached) {
        data.value = cached.data as T;
        updatedAt.value = cached.updatedAt;
        error.value = null;
        isLoading.value = false;
        scheduleStaleTimer(cached.updatedAt);
        if (Date.now() - cached.updatedAt >= staleTimeMs) {
          void executeFetch(nextKey, true);
        } else {
          isValidating.value = false;
        }
      } else {
        // Cache miss on key or workspace switch: clear stale cross-key/cross-workspace data.
        data.value = options.initialData;
        updatedAt.value = null;
        error.value = null;
        staleTick.value = true;
        void executeFetch(nextKey, false);
      }
    },
    { immediate: true },
  );

  function clearIntervalTimer(): void {
    if (intervalTimer !== null) {
      clearInterval(intervalTimer);
      intervalTimer = null;
    }
  }

  function applyRefreshInterval(rawMs: number | undefined): void {
    clearIntervalTimer();
    const intervalMs =
      typeof rawMs === 'number' && Number.isFinite(rawMs) ? Math.floor(rawMs) : 0;
    if (intervalMs > 0 && !disposed) {
      intervalTimer = setInterval(() => {
        if (disposed) return;
        if (typeof document !== 'undefined' && document.hidden) return;
        const activeKey = fullKey.value;
        if (!activeKey || isValidating.value) return;
        void executeFetch(activeKey, true);
      }, intervalMs);
    }
  }

  if (options.refreshIntervalMs !== undefined) {
    watch(
      () => toValue(options.refreshIntervalMs),
      (nextMs) => applyRefreshInterval(nextMs),
      { immediate: true },
    );
  }

  if (revalidateOnFocus && typeof window !== 'undefined') {
    window.addEventListener('focus', handleWindowFocusOrVisible);
  }
  if (revalidateOnFocus && typeof document !== 'undefined') {
    document.addEventListener('visibilitychange', handleWindowFocusOrVisible);
  }

  function cleanup(): void {
    disposed = true;
    releaseCurrentInFlight();
    clearStaleTimer();
    unsubscribeCache?.();
    unsubscribeCache = null;
    clearIntervalTimer();
    if (revalidateOnFocus && typeof window !== 'undefined') {
      window.removeEventListener('focus', handleWindowFocusOrVisible);
    }
    if (revalidateOnFocus && typeof document !== 'undefined') {
      document.removeEventListener('visibilitychange', handleWindowFocusOrVisible);
    }
  }

  if (getCurrentScope()) {
    onScopeDispose(cleanup);
  }

  return {
    data,
    error,
    isLoading,
    isValidating,
    isStale,
    updatedAt,
    refresh,
    mutate,
    invalidate,
  };
}
