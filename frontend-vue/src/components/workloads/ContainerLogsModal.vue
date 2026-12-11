<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import { buildDockerContainerLogsStreamUrl } from '@/api/dockerOps';
import {
  dockerCompositeContainerId,
  extractRawWorkloadId,
  fetchDockerContainerLogs,
  type WorkloadSummary,
} from '@/api/workloads';
import { useSseStream } from '@/composables/useSseStream';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import LiveStreamTerminal from '@/components/common/LiveStreamTerminal.vue';
import { formatTimeHms, isAbortError, splitRedactedSegments } from '@/utils/format';

const TAIL_OPTIONS = [50, 200, 500] as const;
type TailOption = (typeof TAIL_OPTIONS)[number];

const LOG_VIEW_MODE = {
  SNAPSHOT: 'snapshot',
  LIVE: 'live',
} as const;
type LogViewMode = (typeof LOG_VIEW_MODE)[keyof typeof LOG_VIEW_MODE];

const props = withDefaults(
  defineProps<{
    open: boolean;
    workload: WorkloadSummary | null;
    initialLive?: boolean;
  }>(),
  {
    initialLive: false,
  },
);

const emit = defineEmits<{ close: [] }>();

const titleId = `ctr-logs-title-${useId()}`;
const mode = ref<LogViewMode>(LOG_VIEW_MODE.SNAPSHOT);
const selectedTail = ref<TailOption>(200);
const followStream = ref(true);
const includeTimestamps = ref(true);
const loading = ref(false);
const errorMessage = ref<string | null>(null);
const lines = ref<string[]>([]);
const truncated = ref(false);
const lastUpdatedAt = ref<string | null>(null);

const liveStream = useSseStream();

let activeController: AbortController | null = null;
let loadEpoch = 0;

const compositeId = computed(() =>
  props.workload ? dockerCompositeContainerId(props.workload) : '',
);
const rawContainerId = computed(() =>
  props.workload ? extractRawWorkloadId(props.workload) : '',
);

const rawLogText = computed(() => lines.value.join('\n'));
const displayedLineCount = computed(() =>
  mode.value === LOG_VIEW_MODE.LIVE ? liveStream.lines.value.length : lines.value.length,
);

function abortInFlight(): void {
  loadEpoch += 1;
  activeController?.abort();
  activeController = null;
  liveStream.stop();
}

function startLiveLogs(): void {
  if (!props.open || !props.workload || !rawContainerId.value) return;
  loadEpoch += 1;
  activeController?.abort();
  activeController = null;
  const url = buildDockerContainerLogsStreamUrl(rawContainerId.value, {
    nodeId: props.workload.node_id ?? undefined,
    tail: selectedTail.value,
    timestamps: includeTimestamps.value,
    follow: followStream.value,
  });
  void liveStream.start({ url, method: 'GET' });
}

function switchMode(nextMode: LogViewMode): void {
  if (mode.value === nextMode) return;
  mode.value = nextMode;
  if (nextMode === LOG_VIEW_MODE.LIVE) {
    startLiveLogs();
  } else {
    liveStream.stop();
    void loadLogs();
  }
}

async function loadLogs(): Promise<void> {
  if (!props.open || !props.workload || !compositeId.value) return;
  abortInFlight();
  const myEpoch = loadEpoch;
  const ctrl = new AbortController();
  activeController = ctrl;
  loading.value = true;
  errorMessage.value = null;

  try {
    const res = await fetchDockerContainerLogs(compositeId.value, selectedTail.value, ctrl.signal);
    if (myEpoch !== loadEpoch || ctrl.signal.aborted) return;
    lines.value = Array.isArray(res.data?.lines) ? res.data.lines : [];
    truncated.value = Boolean(res.data?.truncated);
    lastUpdatedAt.value = new Date().toISOString();
  } catch (err) {
    if (isAbortError(err) || myEpoch !== loadEpoch) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to fetch container logs.';
  } finally {
    if (myEpoch === loadEpoch) {
      loading.value = false;
    }
  }
}

function selectTail(tail: TailOption): void {
  if (selectedTail.value === tail) return;
  selectedTail.value = tail;
  if (mode.value === LOG_VIEW_MODE.LIVE) {
    startLiveLogs();
  } else {
    void loadLogs();
  }
}

function toggleFollow(): void {
  followStream.value = !followStream.value;
  if (mode.value === LOG_VIEW_MODE.LIVE) {
    startLiveLogs();
  }
}

function toggleTimestamps(): void {
  includeTimestamps.value = !includeTimestamps.value;
  if (mode.value === LOG_VIEW_MODE.LIVE) {
    startLiveLogs();
  }
}

function handleClose(): void {
  abortInFlight();
  emit('close');
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && props.open) {
    event.preventDefault();
    handleClose();
  }
}

watch(
  [() => props.open, () => props.workload?.id, () => props.initialLive],
  ([isOpen]) => {
    if (isOpen && props.workload) {
      selectedTail.value = 200;
      followStream.value = true;
      includeTimestamps.value = true;
      mode.value = props.initialLive ? LOG_VIEW_MODE.LIVE : LOG_VIEW_MODE.SNAPSHOT;
      lines.value = [];
      truncated.value = false;
      errorMessage.value = null;
      liveStream.reset();
      window.addEventListener('keydown', onKeydown);
      if (mode.value === LOG_VIEW_MODE.LIVE) {
        startLiveLogs();
      } else {
        void loadLogs();
      }
    } else {
      abortInFlight();
      window.removeEventListener('keydown', onKeydown);
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  abortInFlight();
  window.removeEventListener('keydown', onKeydown);
});
</script>

<template>
  <Teleport to="body">
    <div
      v-if="open && workload"
      class="modal-backdrop"
      data-testid="container-logs-modal"
      @click.self="handleClose"
    >
      <section class="modal-dialog logs-dialog" role="dialog" aria-modal="true" :aria-labelledby="titleId">
        <header class="modal-head">
          <div class="head-meta">
            <h2 :id="titleId" class="modal-title">Container Logs · {{ workload.name }}</h2>
            <span class="modal-sub font-mono">
              {{ workload.node_name || 'Docker Host' }}
              <template v-if="lastUpdatedAt"> · Updated {{ formatTimeHms(lastUpdatedAt) }}</template>
            </span>
          </div>
          <button type="button" class="btn btn-ghost icon-btn" aria-label="Close container logs" @click="handleClose">
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <div class="logs-toolbar">
          <div class="toolbar-left">
            <div class="segmented-control" role="group" aria-label="Container log view mode">
              <button
                type="button"
                class="segmented-btn"
                :class="{ 'is-active': mode === LOG_VIEW_MODE.SNAPSHOT }"
                :aria-pressed="mode === LOG_VIEW_MODE.SNAPSHOT"
                data-testid="container-logs-mode-snapshot"
                @click="switchMode(LOG_VIEW_MODE.SNAPSHOT)"
              >
                Snapshot
              </button>
              <button
                type="button"
                class="segmented-btn"
                :class="{ 'is-active': mode === LOG_VIEW_MODE.LIVE }"
                :aria-pressed="mode === LOG_VIEW_MODE.LIVE"
                data-testid="container-logs-mode-live"
                @click="switchMode(LOG_VIEW_MODE.LIVE)"
              >
                Live (-f)
              </button>
            </div>

            <div class="segmented-control" role="group" aria-label="Log tail line count">
              <button
                v-for="opt in TAIL_OPTIONS"
                :key="opt"
                type="button"
                class="segmented-btn"
                :class="{ 'is-active': selectedTail === opt }"
                :aria-pressed="selectedTail === opt"
                :data-testid="`container-logs-tail-${opt}`"
                @click="selectTail(opt)"
              >
                Last {{ opt }}
              </button>
            </div>
          </div>

          <div class="toolbar-actions">
            <template v-if="mode === LOG_VIEW_MODE.LIVE">
              <label class="stream-opt">
                <input
                  type="checkbox"
                  class="ui-switch"
                  :checked="followStream"
                  data-testid="container-logs-follow-toggle"
                  @change="toggleFollow"
                />
                <span>Follow</span>
              </label>
              <label class="stream-opt">
                <input
                  type="checkbox"
                  class="ui-switch"
                  :checked="includeTimestamps"
                  data-testid="container-logs-timestamps-toggle"
                  @change="toggleTimestamps"
                />
                <span>Timestamps</span>
              </label>
              <button
                v-if="liveStream.isStreaming.value"
                type="button"
                class="btn btn-danger btn-xs"
                data-testid="container-logs-stream-stop-btn"
                @click="liveStream.stop()"
              >
                Stop
              </button>
              <button
                v-else
                type="button"
                class="btn btn-primary btn-xs"
                data-testid="container-logs-stream-start-btn"
                @click="startLiveLogs"
              >
                Reconnect
              </button>
            </template>
            <template v-else>
              <CopyButton v-if="lines.length > 0" :value="rawLogText" label="Copy" size="xs" />
              <button
                type="button"
                class="btn btn-secondary btn-xs"
                data-testid="container-logs-refresh-btn"
                :disabled="loading"
                @click="loadLogs"
              >
                <span v-if="loading" class="spinner" aria-hidden="true" />
                <BaseIcon v-else name="refresh" :size="13" />
                <span>Refresh</span>
              </button>
            </template>
          </div>
        </div>

        <LiveStreamTerminal
          v-if="mode === LOG_VIEW_MODE.LIVE"
          title="docker logs -f (SSE)"
          :state="liveStream.state.value"
          :lines="liveStream.lines.value"
          :evicted-lines="liveStream.evictedLines.value"
          :auto-scroll="liveStream.autoScroll.value"
          :error-message="liveStream.errorMessage.value"
          empty-text="Streaming live Docker container logs..."
          max-height-class="lg"
          test-id="container-live-logs-terminal"
          @toggle-auto-scroll="liveStream.toggleAutoScroll()"
        />

        <template v-else>
          <div v-if="errorMessage" class="alert-banner" role="alert">
            <BaseIcon name="alert-circle" :size="15" />
            <span class="flex-1">{{ errorMessage }}</span>
            <button type="button" class="btn btn-secondary btn-xs" @click="loadLogs">Retry</button>
          </div>

          <div v-if="truncated" class="truncated-note" role="status" data-testid="container-logs-truncated">
            <BaseIcon name="alert-triangle" :size="14" />
            <span>Output was truncated to the most recent {{ selectedTail }} lines (secret redaction active).</span>
          </div>

          <div v-if="loading && lines.length === 0" class="logs-loading" aria-busy="true">
            <span class="spinner" aria-hidden="true" />
            <span>Fetching scrubbed Docker container logs...</span>
          </div>

          <div v-else-if="lines.length === 0" class="logs-empty">
            No log lines returned for this container in the last {{ selectedTail }} lines.
          </div>

          <pre v-else class="logs-viewport font-mono" data-testid="container-logs-output"><div v-for="(line, idx) in lines" :key="idx" class="log-line"><template v-for="(seg, sIdx) in splitRedactedSegments(line)" :key="sIdx"><span v-if="seg.redacted" class="redacted-chip" data-testid="redacted-chip">[REDACTED]</span><template v-else>{{ seg.text }}</template></template></div></pre>
        </template>

        <footer class="modal-footer">
          <span class="line-count font-mono">{{ displayedLineCount }} lines</span>
          <button type="button" class="btn btn-secondary" @click="handleClose">Close</button>
        </footer>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.logs-dialog {
  width: min(860px, 94vw);
  max-height: 86vh;
  display: flex;
  flex-direction: column;
  gap: 12px;
}
.modal-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
}
.head-meta { display: flex; flex-direction: column; gap: 2px; min-width: 0; flex: 1; }
.modal-title {
  margin: 0;
  font-size: var(--text-title-sm);
  font-weight: 600;
  color: var(--text-primary);
  overflow-wrap: anywhere;
}
.modal-head .icon-btn { flex-shrink: 0; }
.modal-sub { font-size: var(--text-caption); color: var(--text-muted); }
.logs-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}
.toolbar-left { display: inline-flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.toolbar-actions { display: inline-flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.stream-opt { display: inline-flex; align-items: center; gap: 6px; font-size: 12px; color: var(--text-secondary); cursor: pointer; }
.truncated-note {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 8px 12px;
  border-radius: var(--rounded-sm);
  background-color: var(--bg-pill-amber);
  color: var(--fg-pill-amber);
  border: 1px solid var(--border-pill-amber);
  font-size: var(--text-caption);
}
.logs-loading, .logs-empty {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  min-height: 180px;
  padding: 20px;
  border-radius: var(--rounded-md);
  background-color: var(--bg-terminal);
  border: 1px solid var(--color-border-subtle);
  color: var(--text-muted);
  font-size: var(--text-caption);
}
.logs-viewport {
  margin: 0;
  padding: 12px;
  border-radius: var(--rounded-md);
  background-color: var(--bg-terminal);
  border: 1px solid var(--color-border-subtle);
  color: var(--text-primary);
  font-size: 12px;
  line-height: 1.5;
  overflow: auto;
  min-height: 220px;
  max-height: 52vh;
  white-space: pre-wrap;
  word-break: break-word;
}
.log-line { min-height: 18px; }
.redacted-chip {
  display: inline-block;
  padding: 0 5px;
  margin: 0 2px;
  border-radius: var(--rounded-sm);
  background-color: var(--bg-pill-amber);
  color: var(--fg-pill-amber);
  border: 1px solid var(--border-pill-amber);
  font-weight: 600;
}
.modal-footer {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding-top: 8px;
  border-top: 1px solid var(--color-border-subtle);
}
.line-count { font-size: var(--text-caption); color: var(--text-muted); }
</style>
