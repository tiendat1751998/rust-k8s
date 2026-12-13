<script setup lang="ts">
import { computed, onUnmounted, ref, shallowRef, watch } from 'vue';
import { ApiError } from '@/api/client';
import { CAPABILITY } from '@/api/iam';
import {
  K8S_MULTIPOD_TAIL_BOUNDS,
  MAX_MULTIPOD_LOG_BUFFER_LINES,
  streamK8sWorkloadLogs,
  type K8sMultiPodLogKind,
  type MultiplexLogLineEvent,
  type MultiplexPodsHeaderEvent,
} from '@/api/k8sOps';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import { useAuthStore } from '@/stores/authStore';
import { formatLogTimestamp, isAbortError, splitRedactedSegments, workloadKindLabel } from '@/utils/format';

interface BufferedMultiPodLine extends MultiplexLogLineEvent {
  id: number;
  hasRedacted: boolean;
}

const POD_TONE_CLASSES = [
  'pod-tone-sky',
  'pod-tone-emerald',
  'pod-tone-amber',
  'pod-tone-rose',
  'pod-tone-neutral',
] as const;

const TAIL_OPTIONS = [50, 100, 250, 500] as const;

const props = withDefaults(
  defineProps<{
    open: boolean;
    clusterId?: string;
    kind: K8sMultiPodLogKind;
    namespace: string;
    name: string;
  }>(),
  {
    clusterId: '',
  },
);

const emit = defineEmits<{ close: [] }>();

const auth = useAuthStore();

const containerFilter = ref('');
const searchQuery = ref('');
const tailLines = ref<number>(K8S_MULTIPOD_TAIL_BOUNDS.DEFAULT);
const paused = ref(false);
const streaming = ref(false);
const errorMessage = ref<string | null>(null);
const podsHeader = ref<MultiplexPodsHeaderEvent | null>(null);
const knownPods = ref<string[]>([]);
const selectedPods = ref<Set<string>>(new Set());
const lines = shallowRef<BufferedMultiPodLine[]>([]);
const evictedCount = ref(0);

const podToneIndex = new Map<string, number>();
let pendingLines: BufferedMultiPodLine[] = [];
let rafHandle: number | null = null;
let activeController: AbortController | null = null;
let streamEpoch = 0;
let nextLineId = 1;

const canReadK8s = computed(() => auth.can(CAPABILITY.K8S_READ));

function registerPodName(podName: string): void {
  if (!podName || podToneIndex.has(podName)) return;
  podToneIndex.set(podName, knownPods.value.length);
  knownPods.value = [...knownPods.value, podName];
}

function podToneClass(podName: string): string {
  const idx = podToneIndex.get(podName) ?? 0;
  return POD_TONE_CLASSES[idx % POD_TONE_CLASSES.length];
}

const visibleLines = computed(() => {
  const q = searchQuery.value.trim().toLowerCase();
  const activePodFilter = selectedPods.value.size > 0;
  if (!activePodFilter && !q) return lines.value;
  return lines.value.filter((entry) => {
    if (activePodFilter && !selectedPods.value.has(entry.pod)) return false;
    if (!q) return true;
    return (
      entry.line.toLowerCase().includes(q) ||
      entry.pod.toLowerCase().includes(q) ||
      (entry.container ?? '').toLowerCase().includes(q)
    );
  });
});

const copyText = computed(() => {
  if (visibleLines.value.length === 0) return '';
  return visibleLines.value
    .map((l) => `${l.ts ? `${formatLogTimestamp(l.ts)} ` : ''}[${l.pod}${l.container ? `/${l.container}` : ''}] ${l.line}`)
    .join('\n');
});

function togglePodFilter(podName: string): void {
  const next = new Set(selectedPods.value);
  if (next.has(podName)) next.delete(podName);
  else next.add(podName);
  selectedPods.value = next;
}

function cancelScheduledFlush(): void {
  if (rafHandle !== null && typeof cancelAnimationFrame === 'function') {
    cancelAnimationFrame(rafHandle);
  }
  rafHandle = null;
  pendingLines = [];
}

function flushPendingLines(): void {
  if (rafHandle !== null && typeof cancelAnimationFrame === 'function') {
    cancelAnimationFrame(rafHandle);
  }
  rafHandle = null;
  if (pendingLines.length === 0) return;

  const batch = pendingLines;
  pendingLines = [];

  for (const item of batch) {
    if (item.pod && !podToneIndex.has(item.pod)) {
      registerPodName(item.pod);
    }
  }

  const combinedLen = lines.value.length + batch.length;
  if (combinedLen <= MAX_MULTIPOD_LOG_BUFFER_LINES) {
    lines.value = lines.value.length === 0 ? batch : lines.value.concat(batch);
    return;
  }

  const excess = combinedLen - MAX_MULTIPOD_LOG_BUFFER_LINES;
  evictedCount.value += excess;
  if (batch.length >= MAX_MULTIPOD_LOG_BUFFER_LINES) {
    lines.value = batch.slice(batch.length - MAX_MULTIPOD_LOG_BUFFER_LINES);
  } else {
    const keepFromExisting = MAX_MULTIPOD_LOG_BUFFER_LINES - batch.length;
    const tailExisting = lines.value.slice(lines.value.length - keepFromExisting);
    lines.value = tailExisting.concat(batch);
  }
}

function clearBuffer(): void {
  cancelScheduledFlush();
  lines.value = [];
  evictedCount.value = 0;
}

function stopStream(): void {
  streamEpoch += 1;
  activeController?.abort();
  activeController = null;
  flushPendingLines();
  streaming.value = false;
}

function enqueueBoundedLine(entry: MultiplexLogLineEvent): void {
  if (paused.value) return;
  pendingLines.push({
    ...entry,
    id: nextLineId++,
    hasRedacted: entry.line.includes('[REDACTED]'),
  });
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

async function startStream(): Promise<void> {
  if (!props.open || !canReadK8s.value || !props.namespace.trim() || !props.name.trim()) return;

  streamEpoch += 1;
  const myEpoch = streamEpoch;
  activeController?.abort();
  const ctrl = new AbortController();
  activeController = ctrl;

  streaming.value = true;
  errorMessage.value = null;
  podsHeader.value = null;
  knownPods.value = [];
  podToneIndex.clear();
  selectedPods.value = new Set();
  clearBuffer();

  try {
    await streamK8sWorkloadLogs(
      {
        kind: props.kind,
        namespace: props.namespace,
        name: props.name,
        clusterId: props.clusterId || undefined,
        container: containerFilter.value.trim() || undefined,
        tailLines: tailLines.value,
        follow: true,
        timestamps: true,
      },
      {
        onPodsHeader: (header) => {
          if (myEpoch !== streamEpoch || ctrl.signal.aborted) return;
          podsHeader.value = header;
          for (const p of header.pods) {
            registerPodName(p.name);
          }
        },
        onLogLine: (entry) => {
          if (myEpoch !== streamEpoch || ctrl.signal.aborted) return;
          enqueueBoundedLine(entry);
        },
        onStreamError: (msg) => {
          if (myEpoch !== streamEpoch || ctrl.signal.aborted) return;
          errorMessage.value = msg;
        },
      },
      ctrl.signal,
    );
    if (myEpoch === streamEpoch && !ctrl.signal.aborted) {
      flushPendingLines();
    }
  } catch (err) {
    if (isAbortError(err) || myEpoch !== streamEpoch || ctrl.signal.aborted) return;
    flushPendingLines();
    errorMessage.value =
      err instanceof ApiError || err instanceof Error
        ? err.message
        : 'Multi-pod log stream interrupted.';
  } finally {
    if (myEpoch === streamEpoch) {
      flushPendingLines();
      streaming.value = false;
      activeController = null;
    }
  }
}

function togglePause(): void {
  paused.value = !paused.value;
}

watch(
  () => [props.open, props.clusterId, props.kind, props.namespace, props.name] as const,
  ([isOpen]) => {
    if (isOpen) {
      paused.value = false;
      void startStream();
    } else {
      stopStream();
      clearBuffer();
      podsHeader.value = null;
      knownPods.value = [];
      podToneIndex.clear();
      errorMessage.value = null;
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  stopStream();
});
</script>

<template>
  <SlideOverDrawer
    :open="open"
    :title="`Multi-Pod Logs: ${name}`"
    :subtitle="`${workloadKindLabel(kind)} · ${namespace} (stern-style bounded ${MAX_MULTIPOD_LOG_BUFFER_LINES}-line multiplexer)`"
    width="min(960px, 100vw)"
    @close="emit('close')"
  >
    <template #header-extra>
      <CopyButton v-if="copyText" :value="copyText" size="xs" label="Copy" />
      <button
        type="button"
        class="btn btn-secondary btn-xs"
        data-testid="multipod-pause-btn"
        @click="togglePause"
      >
        {{ paused ? 'Resume' : 'Pause' }}
      </button>
    </template>

    <div class="mp-body" data-testid="k8s-multipod-logs-drawer">
      <div v-if="!canReadK8s" class="tone-banner-info" role="status">
        <BaseIcon name="lock" :size="15" />
        <span>Multi-pod log streaming requires <span class="font-mono">k8s:read</span> permission.</span>
      </div>

      <template v-else>
        <div class="mp-meta-bar">
          <div class="badge-group">
            <span class="badge font-mono" :class="streaming ? 'badge-emerald' : 'badge-neutral'">
              {{ streaming ? 'Live SSE' : 'Completed' }}
            </span>
            <span v-if="podsHeader" class="badge badge-sky font-mono" data-testid="multipod-counts-badge">
              Streaming {{ podsHeader.streaming_pods }} / {{ podsHeader.matched_pods }} pods
            </span>
            <span v-if="podsHeader?.truncated" class="badge badge-amber font-mono" data-testid="multipod-truncated-badge">
              Pod fan-out truncated (max 16)
            </span>
            <span v-if="evictedCount > 0" class="badge badge-amber font-mono" data-testid="multipod-evicted-badge">
              Trimmed {{ evictedCount }} older line(s)
            </span>
          </div>
          <div class="badge-group">
            <button type="button" class="btn btn-ghost btn-xs" @click="clearBuffer">Clear</button>
            <button type="button" class="btn btn-secondary btn-xs" data-testid="multipod-reconnect-btn" @click="startStream">
              <BaseIcon name="refresh" :size="12" />
              <span>Reconnect</span>
            </button>
          </div>
        </div>

        <div class="mp-controls">
          <input
            v-model="containerFilter"
            type="text"
            class="input input-sm font-mono mp-ctrl-ctr"
            placeholder="Container filter (Enter)"
            data-testid="multipod-container-input"
            @keyup.enter="startStream"
          />
          <select v-model.number="tailLines" class="select select-sm font-mono" @change="startStream">
            <option v-for="n in TAIL_OPTIONS" :key="n" :value="n">Tail {{ n }}</option>
          </select>
          <input
            v-model="searchQuery"
            type="search"
            class="input input-sm font-mono mp-ctrl-search"
            placeholder="Search pod, container, or message..."
            data-testid="multipod-search-input"
          />
        </div>

        <div v-if="knownPods.length > 0" class="pod-pill-bar" role="group" aria-label="Filter by pod">
          <button
            v-for="podName in knownPods"
            :key="podName"
            type="button"
            class="pod-pill font-mono"
            :class="[podToneClass(podName), { 'is-selected': selectedPods.has(podName) }]"
            :aria-pressed="selectedPods.has(podName)"
            :data-testid="`multipod-pod-pill-${podName}`"
            @click="togglePodFilter(podName)"
          >
            {{ podName }}
          </button>
          <button
            v-if="selectedPods.size > 0"
            type="button"
            class="btn btn-ghost btn-xs"
            @click="selectedPods = new Set()"
          >
            All Pods
          </button>
        </div>

        <div v-if="errorMessage" class="alert-banner" role="alert" data-testid="multipod-error">
          <BaseIcon name="alert-circle" :size="15" />
          <span>{{ errorMessage }}</span>
        </div>

        <div class="mp-log-pane font-mono" data-testid="multipod-log-pane">
          <div v-if="visibleLines.length === 0" class="mp-empty">
            {{ streaming ? 'Waiting for multiplexed pod log lines...' : 'No log lines captured.' }}
          </div>
          <div
            v-for="row in visibleLines"
            :key="row.id"
            class="mp-log-row"
            data-testid="multipod-log-row"
          >
            <span class="pod-chip" :class="podToneClass(row.pod)">{{ row.pod }}</span>
            <span v-if="row.container" class="ctr-tag">{{ row.container }}</span>
            <span v-if="row.ts" class="ts-tag">{{ formatLogTimestamp(row.ts) }}</span>
            <span class="line-msg"><template v-if="row.hasRedacted"><template v-for="(seg, idx) in splitRedactedSegments(row.line)" :key="idx"><span v-if="seg.redacted" class="redacted-chip" data-testid="redacted-chip">[REDACTED]</span><template v-else>{{ seg.text }}</template></template></template><template v-else>{{ row.line }}</template></span>
          </div>
        </div>
      </template>
    </div>
  </SlideOverDrawer>
</template>

<style scoped>
.mp-body { display: flex; flex-direction: column; gap: 10px; }
.mp-meta-bar, .badge-group, .mp-controls, .pod-pill-bar { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.mp-meta-bar { justify-content: space-between; }
.mp-ctrl-ctr { width: 190px; }
.mp-ctrl-search { flex: 1 1 220px; min-width: 180px; }
.pod-pill {
  min-height: 26px;
  padding: 0 10px;
  border-radius: 999px;
  border: 1px solid var(--color-border-subtle);
  font-size: 11px;
  font-weight: 600;
  cursor: pointer;
}
.pod-pill.is-selected { outline: 2px solid var(--color-primary); outline-offset: 1px; }
.pod-chip {
  display: inline-block;
  padding: 0 6px;
  border-radius: var(--rounded-sm);
  border: 1px solid transparent;
  font-size: 11px;
  font-weight: 600;
  flex-shrink: 0;
}
.pod-tone-sky { background: var(--bg-pill-sky); border-color: var(--border-pill-sky); color: var(--fg-pill-sky); }
.pod-tone-emerald { background: var(--bg-pill-emerald); border-color: var(--border-pill-emerald); color: var(--fg-pill-emerald); }
.pod-tone-amber { background: var(--color-status-warning-bg); border-color: var(--color-status-warning-border); color: var(--color-status-warning); }
.pod-tone-rose { background: var(--bg-pill-rose); border-color: var(--border-pill-rose); color: var(--fg-pill-rose); }
.pod-tone-neutral { background: var(--surface-2); border-color: var(--color-border-subtle); color: var(--text-primary); }
.mp-log-pane {
  min-height: 360px;
  max-height: 62vh;
  overflow: auto;
  padding: 10px;
  border-radius: var(--rounded-md);
  background: var(--bg-terminal);
  border: 1px solid var(--color-border-subtle);
  font-size: 12px;
  line-height: 1.5;
}
.mp-log-row { display: flex; align-items: baseline; gap: 8px; padding: 2px 0; border-bottom: 1px solid var(--color-border-row); flex-wrap: wrap; }
.ctr-tag { color: var(--text-muted); font-size: 11px; flex-shrink: 0; }
.ts-tag { color: var(--text-muted); font-size: 11px; flex-shrink: 0; }
.line-msg { color: var(--text-secondary); flex: 1 1 280px; word-break: break-word; }
.mp-empty { padding: 24px; text-align: center; color: var(--text-muted); font-style: italic; }
.tone-banner-info { display: flex; align-items: center; gap: 8px; padding: 10px 12px; border-radius: var(--rounded-md); background: var(--bg-pill-sky); border: 1px solid var(--border-pill-sky); color: var(--fg-pill-sky); font-size: var(--text-caption); }
.redacted-chip { display: inline-block; padding: 0 5px; border-radius: var(--rounded-sm); background: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border); color: var(--color-status-warning); font-size: 11px; font-weight: 600; }
@media (max-width: 767px) {
  .btn, .pod-pill { min-height: 44px; min-width: 44px; }
}
</style>
