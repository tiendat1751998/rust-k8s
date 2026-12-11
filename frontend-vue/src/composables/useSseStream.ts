import { computed, onUnmounted, ref, shallowRef, watch } from 'vue';
import {
  ApiError,
  apiClient,
  requireWorkspaceId,
  type ApiErrorEnvelope,
} from '@/api/client';
import { sanitizeStepUpToken } from '@/api/dockerOps';
import { useAuthStore } from '@/stores/authStore';
import { isAbortError } from '@/utils/format';

export const DEFAULT_SSE_MAX_LINES = 5_000;
export const DEFAULT_SSE_MAX_BYTES = 2 * 1024 * 1024;

export const SSE_EVENT_KIND = {
  LOG: 'log',
  PHASE: 'phase',
  PROGRESS: 'progress',
  DONE: 'done',
  ERROR: 'error',
} as const;
export type SseEventKind = (typeof SSE_EVENT_KIND)[keyof typeof SSE_EVENT_KIND];

export const STREAM_FD = {
  STDOUT: 'stdout',
  STDERR: 'stderr',
  SYSTEM: 'system',
} as const;
export type StreamFd = (typeof STREAM_FD)[keyof typeof STREAM_FD];

export const SSE_STREAM_STATE = {
  IDLE: 'idle',
  CONNECTING: 'connecting',
  STREAMING: 'streaming',
  DONE: 'done',
  ERROR: 'error',
  CANCELLED: 'cancelled',
  FALLBACK: 'fallback',
} as const;
export type SseStreamState = (typeof SSE_STREAM_STATE)[keyof typeof SSE_STREAM_STATE];

export interface SseLogLine {
  id: number;
  seq: number;
  fd: StreamFd;
  text: string;
  byteLen: number;
}

export interface SsePhaseEntry {
  seq: number;
  phase: string;
  message: string;
}

export interface SseProgressState {
  seq: number;
  current: number;
  total: number | null;
  label: string;
}

export interface SseDoneEvent {
  seq: number;
  exit_code: number;
  summary_json?: unknown;
}

export interface SseErrorEvent {
  seq: number;
  code: string;
  message: string;
}

export interface SseStreamOptions {
  maxLines?: number;
  maxBytes?: number;
}

export interface SseStartRequest {
  url: string;
  method?: 'GET' | 'POST';
  body?: unknown;
  workspaceId?: string;
  stepUpToken?: string;
  approvalRequestId?: string;
  headers?: Record<string, string>;
  allowFallback?: boolean;
  onPhase?: (entry: SsePhaseEntry) => void;
  onProgress?: (progress: SseProgressState) => void;
  onDone?: (done: SseDoneEvent) => void;
  onErrorEvent?: (err: SseErrorEvent) => void;
}

export type SseStartOutcome =
  | { status: typeof SSE_STREAM_STATE.DONE; done: SseDoneEvent | null }
  | { status: typeof SSE_STREAM_STATE.ERROR; error: ApiError | null; code: string; message: string }
  | { status: typeof SSE_STREAM_STATE.CANCELLED }
  | { status: typeof SSE_STREAM_STATE.FALLBACK; httpStatus: number; jsonPayload: unknown };

interface PendingLogChunk {
  seq: number;
  fd: StreamFd;
  data: string;
}

const utf8Encoder = new TextEncoder();

function normalizeFd(raw: unknown): StreamFd {
  if (raw === STREAM_FD.STDERR) return STREAM_FD.STDERR;
  if (raw === STREAM_FD.SYSTEM) return STREAM_FD.SYSTEM;
  return STREAM_FD.STDOUT;
}

function byteLength(text: string): number {
  return utf8Encoder.encode(text).byteLength;
}

function truncateUtf8Tail(text: string, maxBytes: number): string {
  if (maxBytes <= 0) return '';
  if (byteLength(text) <= maxBytes) return text;
  let lo = 0;
  let hi = text.length;
  while (lo < hi) {
    const mid = Math.floor((lo + hi) / 2);
    if (byteLength(text.slice(mid)) > maxBytes) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  return text.slice(lo);
}

function parseSseHttpError(response: Response, text: string): ApiError {
  if (text) {
    try {
      const parsed = JSON.parse(text) as ApiErrorEnvelope;
      if (parsed?.error) {
        return new ApiError({
          status: response.status,
          code: parsed.error.code || 'INTERNAL_ERROR',
          message: parsed.error.message || `Stream request failed (${response.status})`,
          requestId: parsed.error.request_id,
          details: parsed.error.details,
        });
      }
    } catch {
      // Non-JSON error body — fall back to status text below.
    }
  }
  return new ApiError({
    status: response.status,
    code:
      response.status === 401
        ? 'UNAUTHORIZED'
        : response.status === 403
          ? 'FORBIDDEN'
          : response.status === 404
            ? 'NOT_FOUND'
            : response.status === 409
              ? 'CONFLICT'
              : response.status === 422
                ? 'UNPROCESSABLE_ENTITY'
                : 'INTERNAL_ERROR',
    message: text.trim() || `Stream request failed with status ${response.status}`,
  });
}

function resolveEventKind(
  explicitEvent: string | null,
  parsed: Record<string, unknown>,
): SseEventKind | null {
  const payloadKind = parsed.kind;
  const fallbackKind = typeof payloadKind === 'string' ? payloadKind : '';
  const raw = (explicitEvent || fallbackKind).trim().toLowerCase();
  if (raw === SSE_EVENT_KIND.LOG) return SSE_EVENT_KIND.LOG;
  if (raw === SSE_EVENT_KIND.PHASE) return SSE_EVENT_KIND.PHASE;
  if (raw === SSE_EVENT_KIND.PROGRESS) return SSE_EVENT_KIND.PROGRESS;
  if (raw === SSE_EVENT_KIND.DONE) return SSE_EVENT_KIND.DONE;
  if (raw === SSE_EVENT_KIND.ERROR) return SSE_EVENT_KIND.ERROR;
  return null;
}

export function useSseStream(options: SseStreamOptions = {}) {
  const auth = useAuthStore();
  const maxLines = Math.max(1, Math.trunc(options.maxLines ?? DEFAULT_SSE_MAX_LINES));
  const maxBytes = Math.max(64, Math.trunc(options.maxBytes ?? DEFAULT_SSE_MAX_BYTES));

  const state = ref<SseStreamState>(SSE_STREAM_STATE.IDLE);
  const lines = shallowRef<SseLogLine[]>([]);
  const totalBytes = ref(0);
  const evictedLines = ref(0);
  const currentPhase = ref<string | null>(null);
  const phaseMessage = ref<string | null>(null);
  const phases = ref<SsePhaseEntry[]>([]);
  const progress = ref<SseProgressState | null>(null);
  const doneResult = ref<SseDoneEvent | null>(null);
  const errorMessage = ref<string | null>(null);
  const errorCode = ref<string | null>(null);
  const lastApiError = ref<ApiError | null>(null);
  const autoScroll = ref(true);

  const isStreaming = computed(
    () => state.value === SSE_STREAM_STATE.CONNECTING || state.value === SSE_STREAM_STATE.STREAMING,
  );
  const rawText = computed(() => lines.value.map((l) => l.text).join('\n'));

  let activeController: AbortController | null = null;
  let streamEpoch = 0;
  let nextLineId = 1;
  let openLineFd: StreamFd | null = null;
  let pendingChunks: PendingLogChunk[] = [];
  let rafHandle: number | null = null;
  let disposed = false;

  function cancelPendingFlush(): void {
    if (rafHandle !== null && typeof cancelAnimationFrame === 'function') {
      cancelAnimationFrame(rafHandle);
    }
    rafHandle = null;
    pendingChunks = [];
  }

  function flushPendingLines(): void {
    if (rafHandle !== null && typeof cancelAnimationFrame === 'function') {
      cancelAnimationFrame(rafHandle);
    }
    rafHandle = null;
    if (pendingChunks.length === 0) return;

    const batch = pendingChunks;
    pendingChunks = [];
    const next = lines.value.slice();
    let bytes = totalBytes.value;
    let evicted = 0;

    for (const chunk of batch) {
      if (!chunk.data) continue;
      const normalized = chunk.data.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
      const endsWithNewline = normalized.endsWith('\n');
      const parts = normalized.split('\n');
      if (endsWithNewline) {
        parts.pop();
      }
      if (parts.length === 0) continue;

      let startIndex = 0;
      if (openLineFd === chunk.fd && next.length > 0) {
        const prev = next[next.length - 1];
        const merged = truncateUtf8Tail(prev.text + parts[0], maxBytes);
        const mergedBytes = byteLength(merged);
        bytes += mergedBytes - prev.byteLen;
        next[next.length - 1] = {
          ...prev,
          seq: chunk.seq,
          text: merged,
          byteLen: mergedBytes,
        };
        startIndex = 1;
      }

      for (let i = startIndex; i < parts.length; i += 1) {
        const boundedText = truncateUtf8Tail(parts[i], maxBytes);
        const bLen = byteLength(boundedText);
        next.push({
          id: nextLineId++,
          seq: chunk.seq,
          fd: chunk.fd,
          text: boundedText,
          byteLen: bLen,
        });
        bytes += bLen;
      }

      openLineFd = endsWithNewline ? null : chunk.fd;
    }

    while (next.length > maxLines || (next.length > 1 && bytes > maxBytes)) {
      const dropped = next.shift();
      if (!dropped) break;
      bytes = Math.max(0, bytes - dropped.byteLen);
      evicted += 1;
    }
    if (next.length === 1 && bytes > maxBytes) {
      const trimmed = truncateUtf8Tail(next[0].text, maxBytes);
      const bLen = byteLength(trimmed);
      next[0] = { ...next[0], text: trimmed, byteLen: bLen };
      bytes = bLen;
    }

    lines.value = next;
    totalBytes.value = bytes;
    if (evicted > 0) {
      evictedLines.value += evicted;
    }
  }

  function enqueueLogChunk(chunk: PendingLogChunk): void {
    pendingChunks.push(chunk);
    if (typeof requestAnimationFrame === 'function') {
      if (rafHandle === null) {
        rafHandle = requestAnimationFrame(() => {
          rafHandle = null;
          flushPendingLines();
        });
      }
    } else {
      flushPendingLines();
    }
  }

  function clearLines(): void {
    cancelPendingFlush();
    lines.value = [];
    totalBytes.value = 0;
    evictedLines.value = 0;
    openLineFd = null;
  }

  function reset(): void {
    streamEpoch += 1;
    activeController?.abort();
    activeController = null;
    clearLines();
    state.value = SSE_STREAM_STATE.IDLE;
    currentPhase.value = null;
    phaseMessage.value = null;
    phases.value = [];
    progress.value = null;
    doneResult.value = null;
    errorMessage.value = null;
    errorCode.value = null;
    lastApiError.value = null;
  }

  function stop(): void {
    streamEpoch += 1;
    const hadActive = activeController !== null;
    activeController?.abort();
    activeController = null;
    flushPendingLines();
    if (
      hadActive &&
      (state.value === SSE_STREAM_STATE.CONNECTING || state.value === SSE_STREAM_STATE.STREAMING)
    ) {
      state.value = SSE_STREAM_STATE.CANCELLED;
    }
  }

  function toggleAutoScroll(): void {
    autoScroll.value = !autoScroll.value;
  }

  function setAutoScroll(enabled: boolean): void {
    autoScroll.value = Boolean(enabled);
  }

  function buildHeaders(req: SseStartRequest, accessTokenOverride?: string | null): Headers {
    const headers = new Headers(req.headers);
    headers.set('Accept', 'text/event-stream');
    headers.set('X-Workspace-Id', requireWorkspaceId(req.workspaceId ?? auth.workspaceId));
    const token = accessTokenOverride ?? auth.accessToken;
    if (token && !headers.has('Authorization')) {
      headers.set('Authorization', `Bearer ${token}`);
    }
    const cleanStepUp = sanitizeStepUpToken(req.stepUpToken);
    if (cleanStepUp) {
      headers.set('X-Step-Up-Token', cleanStepUp);
    } else {
      headers.delete('X-Step-Up-Token');
    }
    if (req.approvalRequestId?.trim()) {
      headers.set('X-Approval-Request-Id', req.approvalRequestId.trim());
    }
    if (req.body !== undefined && !headers.has('Content-Type')) {
      headers.set('Content-Type', 'application/json');
    }
    return headers;
  }

  async function openStreamResponse(
    req: SseStartRequest,
    signal: AbortSignal,
    retriedRefresh = false,
    tokenOverride?: string | null,
  ): Promise<Response> {
    const headers = buildHeaders(req, tokenOverride);
    const resp = await fetch(req.url, {
      method: req.method ?? 'GET',
      credentials: 'include',
      headers,
      signal,
      ...(req.body !== undefined
        ? { body: typeof req.body === 'string' ? req.body : JSON.stringify(req.body) }
        : {}),
    });

    if (resp.status === 401 && !retriedRefresh) {
      const errText = await resp.text().catch(() => '');
      const apiErr = parseSseHttpError(resp, errText);
      if (apiErr.code === 'TOKEN_EXPIRED' || apiErr.code === 'UNAUTHORIZED') {
        const refreshed = await apiClient.refreshAccessToken();
        if (refreshed && !signal.aborted) {
          return openStreamResponse(req, signal, true, refreshed);
        }
      }
      throw apiErr;
    }
    return resp;
  }

  function dispatchEventBlock(
    rawBlock: string,
    req: SseStartRequest,
  ): { terminal?: SseStartOutcome } {
    const blockLines = rawBlock.split('\n');
    let eventName: string | null = null;
    const dataParts: string[] = [];

    for (const rawLine of blockLines) {
      if (!rawLine || rawLine.startsWith(':')) continue;
      const colonIdx = rawLine.indexOf(':');
      const field = colonIdx === -1 ? rawLine : rawLine.slice(0, colonIdx);
      let val = colonIdx === -1 ? '' : rawLine.slice(colonIdx + 1);
      if (val.startsWith(' ')) val = val.slice(1);
      if (field === 'event') {
        eventName = val.trim();
      } else if (field === 'data') {
        dataParts.push(val);
      }
    }

    if (dataParts.length === 0) return {};
    const payloadText = dataParts.join('\n');
    let parsed: Record<string, unknown>;
    try {
      const raw = JSON.parse(payloadText) as unknown;
      if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {};
      parsed = raw as Record<string, unknown>;
    } catch {
      return {};
    }

    const eventKind = resolveEventKind(eventName, parsed);
    const rawSeq = parsed.seq;
    const seq = typeof rawSeq === 'number' && Number.isFinite(rawSeq) ? rawSeq : 0;

    if (eventKind === SSE_EVENT_KIND.LOG) {
      const rawData = parsed.data;
      const data = typeof rawData === 'string' ? rawData : '';
      if (data.length > 0) {
        enqueueLogChunk({ seq, fd: normalizeFd(parsed.fd), data });
      }
      return {};
    }

    if (eventKind === SSE_EVENT_KIND.PHASE) {
      const rawPhase = parsed.phase;
      const rawMessage = parsed.message;
      const phaseName = typeof rawPhase === 'string' ? rawPhase.trim() : '';
      const message = typeof rawMessage === 'string' ? rawMessage : '';
      if (phaseName) {
        const entry: SsePhaseEntry = { seq, phase: phaseName, message };
        currentPhase.value = phaseName;
        phaseMessage.value = message;
        phases.value = [...phases.value, entry];
        req.onPhase?.(entry);
      }
      return {};
    }

    if (eventKind === SSE_EVENT_KIND.PROGRESS) {
      const rawCur = parsed.current;
      const rawTot = parsed.total;
      const rawLbl = parsed.label;
      const current = typeof rawCur === 'number' && Number.isFinite(rawCur) ? rawCur : 0;
      const total = typeof rawTot === 'number' && Number.isFinite(rawTot) ? rawTot : null;
      const label = typeof rawLbl === 'string' ? rawLbl : '';
      const entry: SseProgressState = { seq, current, total, label };
      progress.value = entry;
      req.onProgress?.(entry);
      return {};
    }

    if (eventKind === SSE_EVENT_KIND.DONE) {
      flushPendingLines();
      const rawExit = parsed.exit_code;
      const exitCode = typeof rawExit === 'number' && Number.isFinite(rawExit) ? rawExit : 0;
      const ev: SseDoneEvent = {
        seq,
        exit_code: exitCode,
        ...(parsed.summary_json !== undefined ? { summary_json: parsed.summary_json } : {}),
      };
      doneResult.value = ev;
      state.value = SSE_STREAM_STATE.DONE;
      req.onDone?.(ev);
      return { terminal: { status: SSE_STREAM_STATE.DONE, done: ev } };
    }

    if (eventKind === SSE_EVENT_KIND.ERROR) {
      flushPendingLines();
      const rawCode = parsed.code;
      const rawMsg = parsed.message;
      const code = typeof rawCode === 'string' && rawCode.trim() ? rawCode.trim() : 'INTERNAL_ERROR';
      const message =
        typeof rawMsg === 'string' && rawMsg.trim()
          ? rawMsg.trim()
          : 'Stream failed with an unspecified error.';
      const ev: SseErrorEvent = { seq, code, message };
      errorCode.value = code;
      errorMessage.value = message;
      state.value = SSE_STREAM_STATE.ERROR;
      req.onErrorEvent?.(ev);
      return {
        terminal: { status: SSE_STREAM_STATE.ERROR, error: null, code, message },
      };
    }

    return {};
  }

  async function start(req: SseStartRequest): Promise<SseStartOutcome> {
    streamEpoch += 1;
    const myEpoch = streamEpoch;
    activeController?.abort();
    const ctrl = new AbortController();
    activeController = ctrl;

    clearLines();
    currentPhase.value = null;
    phaseMessage.value = null;
    phases.value = [];
    progress.value = null;
    doneResult.value = null;
    errorMessage.value = null;
    errorCode.value = null;
    lastApiError.value = null;
    state.value = SSE_STREAM_STATE.CONNECTING;

    try {
      const resp = await openStreamResponse(req, ctrl.signal);
      if (disposed || myEpoch !== streamEpoch || ctrl.signal.aborted) {
        return { status: SSE_STREAM_STATE.CANCELLED };
      }

      if (!resp.ok) {
        if (
          req.allowFallback &&
          (resp.status === 404 || resp.status === 405 || resp.status === 501)
        ) {
          state.value = SSE_STREAM_STATE.FALLBACK;
          return { status: SSE_STREAM_STATE.FALLBACK, httpStatus: resp.status, jsonPayload: null };
        }
        const errText = await resp.text().catch(() => '');
        const apiErr = parseSseHttpError(resp, errText);
        if (disposed || myEpoch !== streamEpoch || ctrl.signal.aborted) {
          return { status: SSE_STREAM_STATE.CANCELLED };
        }
        lastApiError.value = apiErr;
        errorCode.value = apiErr.code;
        errorMessage.value = apiErr.message;
        state.value = SSE_STREAM_STATE.ERROR;
        return {
          status: SSE_STREAM_STATE.ERROR,
          error: apiErr,
          code: apiErr.code,
          message: apiErr.message,
        };
      }

      const contentType = (resp.headers.get('Content-Type') ?? '').toLowerCase();
      if (!contentType.includes('text/event-stream')) {
        let jsonPayload: unknown = null;
        if (contentType.includes('application/json')) {
          jsonPayload = await resp.json().catch(() => null);
        }
        if (disposed || myEpoch !== streamEpoch || ctrl.signal.aborted) {
          return { status: SSE_STREAM_STATE.CANCELLED };
        }
        if (req.allowFallback) {
          state.value = SSE_STREAM_STATE.FALLBACK;
          return { status: SSE_STREAM_STATE.FALLBACK, httpStatus: resp.status, jsonPayload };
        }
        const msg = 'Server did not return an SSE text/event-stream response.';
        errorCode.value = 'INTERNAL_ERROR';
        errorMessage.value = msg;
        state.value = SSE_STREAM_STATE.ERROR;
        return { status: SSE_STREAM_STATE.ERROR, error: null, code: 'INTERNAL_ERROR', message: msg };
      }

      if (!resp.body) {
        state.value = SSE_STREAM_STATE.DONE;
        return { status: SSE_STREAM_STATE.DONE, done: null };
      }

      state.value = SSE_STREAM_STATE.STREAMING;
      const reader = resp.body.getReader();
      const decoder = new TextDecoder('utf-8');
      let buffer = '';
      let pendingCarriageReturn = false;
      let terminalOutcome: SseStartOutcome | null = null;

      try {
        while (true) {
          const { done, value } = await reader.read();
          if (disposed || myEpoch !== streamEpoch || ctrl.signal.aborted) {
            return { status: SSE_STREAM_STATE.CANCELLED };
          }
          if (done) {
            let tail = decoder.decode();
            if (pendingCarriageReturn) {
              tail = `\r${tail}`;
              pendingCarriageReturn = false;
            }
            buffer += tail.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
            break;
          }
          if (value) {
            let chunkText = decoder.decode(value, { stream: true });
            if (pendingCarriageReturn) {
              chunkText = `\r${chunkText}`;
              pendingCarriageReturn = false;
            }
            if (chunkText.endsWith('\r')) {
              pendingCarriageReturn = true;
              chunkText = chunkText.slice(0, -1);
            }
            buffer += chunkText.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
          }

          let sepIdx = buffer.indexOf('\n\n');
          while (sepIdx !== -1) {
            const rawBlock = buffer.slice(0, sepIdx);
            buffer = buffer.slice(sepIdx + 2);
            const res = dispatchEventBlock(rawBlock, req);
            if (res.terminal) {
              terminalOutcome = res.terminal;
              break;
            }
            sepIdx = buffer.indexOf('\n\n');
          }
          if (terminalOutcome) {
            void reader.cancel().catch(() => undefined);
            break;
          }
        }
      } finally {
        reader.releaseLock();
      }

      if (disposed || myEpoch !== streamEpoch || ctrl.signal.aborted) {
        return { status: SSE_STREAM_STATE.CANCELLED };
      }

      if (!terminalOutcome) {
        const trailing = buffer.replace(/\r\n/g, '\n').replace(/\r/g, '\n').trim();
        if (trailing) {
          const res = dispatchEventBlock(trailing, req);
          if (res.terminal) {
            terminalOutcome = res.terminal;
          }
        }
      }

      flushPendingLines();
      if (terminalOutcome) {
        return terminalOutcome;
      }
      state.value = SSE_STREAM_STATE.DONE;
      return { status: SSE_STREAM_STATE.DONE, done: doneResult.value };
    } catch (err) {
      if (disposed || myEpoch !== streamEpoch || ctrl.signal.aborted || isAbortError(err)) {
        if (!disposed && myEpoch === streamEpoch && state.value !== SSE_STREAM_STATE.DONE) {
          state.value = SSE_STREAM_STATE.CANCELLED;
        }
        return { status: SSE_STREAM_STATE.CANCELLED };
      }
      flushPendingLines();
      if (err instanceof ApiError) {
        lastApiError.value = err;
        errorCode.value = err.code;
        errorMessage.value = err.message;
        state.value = SSE_STREAM_STATE.ERROR;
        return {
          status: SSE_STREAM_STATE.ERROR,
          error: err,
          code: err.code,
          message: err.message,
        };
      }
      const message = err instanceof Error ? err.message : 'Live stream connection failed.';
      errorCode.value = 'INTERNAL_ERROR';
      errorMessage.value = message;
      state.value = SSE_STREAM_STATE.ERROR;
      return { status: SSE_STREAM_STATE.ERROR, error: null, code: 'INTERNAL_ERROR', message };
    } finally {
      if (activeController === ctrl) {
        activeController = null;
      }
    }
  }

  watch(
    () => auth.workspaceId,
    (nextWs, prevWs) => {
      if (nextWs !== prevWs) {
        stop();
      }
    },
    { flush: 'sync' },
  );

  onUnmounted(() => {
    disposed = true;
    stop();
  });

  return {
    state,
    isStreaming,
    lines,
    rawText,
    totalBytes,
    evictedLines,
    currentPhase,
    phaseMessage,
    phases,
    progress,
    doneResult,
    errorMessage,
    errorCode,
    lastApiError,
    autoScroll,
    start,
    stop,
    reset,
    clearLines,
    toggleAutoScroll,
    setAutoScroll,
  };
}
