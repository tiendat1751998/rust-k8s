<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { ApiError } from '@/api/client';
import { listHosts, type HostSummaryDto } from '@/api/hosts';
import {
  listLogSources,
  validateTimeWindow,
  type LogSourceInfoDto,
} from '@/api/logs';
import { useAuthStore } from '@/stores/authStore';
import {
  LOG_RECONNECT_MAX_ATTEMPTS,
  useLogStream,
  type IndexedLogEntry,
} from '@/composables/useLogStream';
import BaseIcon from '@/components/common/BaseIcon.vue';
import PageHeader from '@/components/common/PageHeader.vue';
import VirtualWindow from '@/components/logs/VirtualWindow.vue';
import LogStreamToolbar, {
  type LogLevelFilter,
  type LogStreamMode,
  type LogTimePreset,
} from '@/components/logs/LogStreamToolbar.vue';
import LogVolumeHistogram from '@/components/logs/LogVolumeHistogram.vue';
import LogContextDrawer from '@/components/logs/LogContextDrawer.vue';
import LogArchivesTab from '@/components/logs/LogArchivesTab.vue';
import TraceWaterfallTab from '@/components/logs/TraceWaterfallTab.vue';
import { isAbortError } from '@/utils/format';

type LogsWorkbenchTab = 'stream' | 'archives' | 'traces';

const WORKBENCH_TABS: { id: LogsWorkbenchTab; label: string }[] = [
  { id: 'stream', label: 'Live & History' },
  { id: 'archives', label: 'Cold Archives (S3)' },
  { id: 'traces', label: 'OTel Traces' },
];

const PRESET_MS: Record<'15m' | '1h' | '6h' | '24h', number> = {
  '15m': 15 * 60 * 1000,
  '1h': 60 * 60 * 1000,
  '6h': 6 * 60 * 60 * 1000,
  '24h': 24 * 60 * 60 * 1000,
};

function resolveWorkbenchTab(raw: unknown): LogsWorkbenchTab {
  if (raw === 'archives' || raw === 'traces' || raw === 'stream') {
    return raw;
  }
  return 'stream';
}

const route = useRoute();
const router = useRouter();
const auth = useAuthStore();
const stream = useLogStream();

const activeWorkbenchTab = ref<LogsWorkbenchTab>(resolveWorkbenchTab(route.query.tab));
const hosts = ref<HostSummaryDto[]>([]);
const logSources = ref<LogSourceInfoDto[]>([]);

const mode = ref<LogStreamMode>('live');
const selectedNodeId = ref<string>(
  typeof route.query.node === 'string' && route.query.node ? route.query.node : 'all',
);
const selectedSource = ref<string>(
  typeof route.query.app === 'string' && route.query.app
    ? route.query.app
    : typeof route.query.source === 'string' && route.query.source
      ? route.query.source
      : 'all',
);
const selectedLevel = ref<LogLevelFilter>('ALL');
const searchQuery = ref<string>(
  typeof route.query.search === 'string' ? route.query.search : '',
);
const timePreset = ref<LogTimePreset>('ring');
const includeRotated = ref<boolean>(false);
const customSince = ref<string>('');
const customUntil = ref<string>('');
const rangeError = ref<string | null>(null);

const wrapLines = ref<boolean>(
  typeof window !== 'undefined' ? window.innerWidth < 768 : false,
);
const showHistogram = ref<boolean>(false);
const inspectedEntry = ref<IndexedLogEntry | null>(null);

let hostsAbort: AbortController | null = null;
let hostsEpoch = 0;
let sourcesAbort: AbortController | null = null;
let sourcesEpoch = 0;

const selectedHost = computed(() =>
  selectedNodeId.value === 'all'
    ? null
    : hosts.value.find((h) => h.id === selectedNodeId.value) ?? null,
);

const offlineNodeSelected = computed(
  () => selectedHost.value?.status === 'offline',
);

const targetNodeIds = computed(() => {
  if (selectedNodeId.value !== 'all') {
    return [selectedNodeId.value];
  }
  return hosts.value.filter((h) => h.status !== 'offline').map((h) => h.id);
});

const discoveredSources = computed(() => {
  const set = new Set<string>();
  for (const item of stream.entries.value) {
    if (item.source && item.source !== 'journalctl') set.add(item.source);
  }
  return Array.from(set).sort();
});

const filteredEntries = computed(() => {
  const lvl = selectedLevel.value;
  const q = searchQuery.value.trim().toLowerCase();
  const src = selectedSource.value;
  return stream.entries.value.filter((item) => {
    if (lvl !== 'ALL' && item.level.toUpperCase() !== lvl) return false;
    if (src !== 'all' && item.source !== src) return false;
    if (
      q &&
      !item.line.toLowerCase().includes(q) &&
      !item.source.toLowerCase().includes(q) &&
      !item.node.toLowerCase().includes(q)
    ) {
      return false;
    }
    return true;
  });
});

const surroundingEntries = computed(() => {
  if (!inspectedEntry.value) return [];
  const list = filteredEntries.value;
  const idx = list.findIndex((e) => e.id === inspectedEntry.value?.id);
  if (idx < 0) return [];
  return list.slice(Math.max(0, idx - 20), Math.min(list.length, idx + 21));
});

const emptyMessage = computed(() => {
  if (stream.loadingHistory.value) return 'Querying agent 4 MiB ring buffer & rotated logs...';
  if (offlineNodeSelected.value && mode.value === 'live') {
    return 'Selected node tunnel is offline. Switch to Ring History.';
  }
  if (stream.connectionState.value === 'closed') {
    return 'Live stream disconnected — select Live Tail or Refresh to reconnect.';
  }
  return 'Awaiting log lines matching current filter...';
});

function resolveTimeBounds(): { since?: string; until?: string; invalid?: boolean } {
  rangeError.value = null;
  if (timePreset.value === 'ring') {
    return {};
  }
  if (timePreset.value === 'custom') {
    if (!customSince.value.trim() && !customUntil.value.trim()) {
      return {};
    }
    try {
      const { sinceIso, untilIso } = validateTimeWindow(customSince.value, customUntil.value);
      return { since: sinceIso, until: untilIso };
    } catch (err) {
      rangeError.value =
        err instanceof ApiError
          ? err.message
          : 'End time (until) must be greater than or equal to start time (since).';
      return { invalid: true };
    }
  }
  const delta = PRESET_MS[timePreset.value];
  const now = Date.now();
  return {
    since: new Date(now - delta).toISOString(),
    until: new Date(now).toISOString(),
  };
}

async function loadHostsForWorkspace(): Promise<void> {
  const wsAtStart = auth.workspaceId;
  hostsAbort?.abort();
  const ctrl = new AbortController();
  hostsAbort = ctrl;
  const epoch = ++hostsEpoch;

  try {
    const res = await listHosts({ limit: 100 }, ctrl.signal);
    if (ctrl.signal.aborted || epoch !== hostsEpoch || auth.workspaceId !== wsAtStart) return;
    hosts.value = Array.isArray(res.data) ? res.data : [];
  } catch (err) {
    if (isAbortError(err) || ctrl.signal.aborted || epoch !== hostsEpoch) return;
    hosts.value = [];
  }
}

async function loadSourcesForSelectedNode(): Promise<void> {
  sourcesAbort?.abort();
  sourcesAbort = null;
  sourcesEpoch += 1;

  if (
    activeWorkbenchTab.value !== 'stream' ||
    selectedNodeId.value === 'all' ||
    offlineNodeSelected.value
  ) {
    logSources.value = [];
    return;
  }

  const targetNode = selectedNodeId.value;
  const wsAtStart = auth.workspaceId;
  const ctrl = new AbortController();
  sourcesAbort = ctrl;
  const epoch = sourcesEpoch;

  try {
    const res = await listLogSources(targetNode, ctrl.signal);
    if (
      ctrl.signal.aborted ||
      epoch !== sourcesEpoch ||
      auth.workspaceId !== wsAtStart ||
      selectedNodeId.value !== targetNode
    ) {
      return;
    }
    logSources.value = Array.isArray(res.data) ? res.data : [];
  } catch (err) {
    if (isAbortError(err) || ctrl.signal.aborted || epoch !== sourcesEpoch) return;
    logSources.value = [];
  }
}

async function refreshStream(): Promise<void> {
  if (activeWorkbenchTab.value !== 'stream') {
    stream.closeSockets();
    return;
  }
  if (offlineNodeSelected.value && mode.value === 'live') {
    mode.value = 'history';
  }
  if (mode.value === 'live') {
    rangeError.value = null;
    await stream.startLiveTail({
      nodeIds: targetNodeIds.value,
      source: selectedSource.value,
      filter: searchQuery.value,
    });
  } else {
    const bounds = resolveTimeBounds();
    if (bounds.invalid) return;
    await stream.loadRingHistory({
      nodeIds: targetNodeIds.value,
      source: selectedSource.value,
      q: searchQuery.value,
      limit: 100,
      since: bounds.since,
      until: bounds.until,
      includeRotated: includeRotated.value,
    });
  }
  if (showHistogram.value && selectedNodeId.value !== 'all') {
    const bounds = mode.value === 'history' ? resolveTimeBounds() : {};
    if (!bounds.invalid) {
      await stream.refreshHistogram({
        nodeId: selectedNodeId.value,
        source: selectedSource.value,
        q: searchQuery.value,
        since: bounds.since,
        until: bounds.until,
        includeRotated: mode.value === 'history' ? includeRotated.value : undefined,
      });
    }
  }
}

function switchToHistory(): void {
  mode.value = 'history';
}

function handleFilterSource(source: string): void {
  selectedSource.value = source;
}

function applyCustomRange(): void {
  if (mode.value !== 'history') {
    mode.value = 'history';
    return;
  }
  void refreshStream();
}

function selectWorkbenchTab(tab: LogsWorkbenchTab): void {
  if (activeWorkbenchTab.value === tab) return;
  activeWorkbenchTab.value = tab;
  if (tab !== 'stream') {
    stream.closeSockets();
  }
  syncQueryParams();
  if (tab === 'stream') {
    void loadSourcesForSelectedNode();
    void refreshStream();
  }
}

function exportVisibleTxt(): void {
  const lines = filteredEntries.value.map(
    (e) => `${e.ts} [${e.level}] ${e.node}/${e.source}: ${e.line}`,
  );
  const blob = new Blob([lines.join('\n')], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `k8sagents-logs-${selectedNodeId.value}.txt`;
  a.click();
  URL.revokeObjectURL(url);
}

function syncQueryParams(): void {
  const nextQuery: Record<string, string> = {};
  if (activeWorkbenchTab.value !== 'stream') {
    nextQuery.tab = activeWorkbenchTab.value;
  } else if (route.query.tab === 'stream') {
    nextQuery.tab = 'stream';
  }
  if (selectedNodeId.value !== 'all') nextQuery.node = selectedNodeId.value;
  if (selectedSource.value !== 'all') nextQuery.app = selectedSource.value;
  if (searchQuery.value.trim()) nextQuery.search = searchQuery.value.trim();
  void router.replace({ query: nextQuery });
}

watch(
  () => route.query.tab,
  (nextTab) => {
    const resolved = resolveWorkbenchTab(nextTab);
    if (resolved !== activeWorkbenchTab.value) {
      activeWorkbenchTab.value = resolved;
      if (resolved !== 'stream') {
        stream.closeSockets();
      } else {
        void loadSourcesForSelectedNode();
        void refreshStream();
      }
    }
  },
);

watch(mode, (nextMode) => {
  if (nextMode === 'live') {
    timePreset.value = 'ring';
    rangeError.value = null;
  }
});

watch(timePreset, (nextPreset) => {
  if (nextPreset === 'custom' && !customSince.value.trim() && !customUntil.value.trim()) {
    const now = Date.now();
    customSince.value = new Date(now - PRESET_MS['1h']).toISOString().slice(0, 19) + 'Z';
    customUntil.value = new Date(now).toISOString().slice(0, 19) + 'Z';
  }
});

watch(selectedNodeId, () => {
  void loadSourcesForSelectedNode();
});

watch(
  [mode, selectedNodeId, selectedSource, searchQuery, timePreset, includeRotated],
  () => {
    syncQueryParams();
    if (activeWorkbenchTab.value === 'stream' && timePreset.value !== 'custom') {
      void refreshStream();
    }
  },
);

watch(showHistogram, (enabled) => {
  if (enabled && selectedNodeId.value !== 'all' && activeWorkbenchTab.value === 'stream') {
    const bounds = mode.value === 'history' ? resolveTimeBounds() : {};
    if (bounds.invalid) return;
    void stream.refreshHistogram({
      nodeId: selectedNodeId.value,
      source: selectedSource.value,
      q: searchQuery.value,
      since: bounds.since,
      until: bounds.until,
      includeRotated: mode.value === 'history' ? includeRotated.value : undefined,
    });
  }
});

watch(
  () => auth.workspaceId,
  async (nextWs, prevWs) => {
    if (!nextWs || nextWs === prevWs) return;
    hostsEpoch += 1;
    sourcesEpoch += 1;
    hostsAbort?.abort();
    sourcesAbort?.abort();
    stream.resetState();
    hosts.value = [];
    logSources.value = [];
    selectedNodeId.value = 'all';
    selectedSource.value = 'all';
    inspectedEntry.value = null;
    timePreset.value = 'ring';
    includeRotated.value = false;
    customSince.value = '';
    customUntil.value = '';
    rangeError.value = null;
    await loadHostsForWorkspace();
    if (activeWorkbenchTab.value === 'stream') {
      await refreshStream();
    }
  },
);

let mediaQuery: MediaQueryList | null = null;
function onViewportChange(e: MediaQueryListEvent): void {
  if (e.matches) wrapLines.value = true;
}

onMounted(async () => {
  if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
    mediaQuery = window.matchMedia('(max-width: 767.98px)');
    if (mediaQuery.matches) wrapLines.value = true;
    mediaQuery.addEventListener('change', onViewportChange);
  }
  await loadHostsForWorkspace();
  if (activeWorkbenchTab.value === 'stream') {
    await loadSourcesForSelectedNode();
    await refreshStream();
  }
});

onUnmounted(() => {
  hostsEpoch += 1;
  sourcesEpoch += 1;
  hostsAbort?.abort();
  sourcesAbort?.abort();
  mediaQuery?.removeEventListener('change', onViewportChange);
});
</script>

<template>
  <div class="logs-workspace">
    <PageHeader title="Observability & Logs" class="logs-page-header">
      <template #actions>
        <div class="segmented-control workbench-tabs" role="group" aria-label="Observability Workbench Views">
          <button
            v-for="tab in WORKBENCH_TABS"
            :key="tab.id"
            type="button"
            class="segmented-btn"
            :class="{ 'is-active': activeWorkbenchTab === tab.id }"
            :aria-pressed="activeWorkbenchTab === tab.id"
            :data-testid="`logs-tab-${tab.id}`"
            @click="selectWorkbenchTab(tab.id)"
          >
            {{ tab.label }}
          </button>
        </div>
      </template>
    </PageHeader>

    <template v-if="activeWorkbenchTab === 'stream'">
      <LogStreamToolbar
        v-model:mode="mode"
        v-model:node-id="selectedNodeId"
        v-model:source="selectedSource"
        v-model:level="selectedLevel"
        v-model:search="searchQuery"
        v-model:wrap-lines="wrapLines"
        v-model:show-histogram="showHistogram"
        v-model:time-preset="timePreset"
        v-model:include-rotated="includeRotated"
        v-model:custom-since="customSince"
        v-model:custom-until="customUntil"
        :range-error="rangeError"
        :paused="stream.tailPaused.value"
        :offline-node-selected="offlineNodeSelected"
        :hosts="hosts"
        :sources="discoveredSources"
        :log-sources="logSources"
        @apply-range="applyCustomRange"
        @toggle-pause="stream.toggleTailPaused()"
        @clear="stream.clearBuffer()"
        @export="exportVisibleTxt"
      />

      <div
        v-if="stream.droppedCount.value > 0"
        data-testid="log-dropped-banner"
        class="banner-warn"
        role="alert"
      >
        <BaseIcon name="alert-circle" :size="16" />
        <span class="banner-copy">
          Stream buffer congested: {{ stream.droppedCount.value }} logs dropped. Switch to Ring History or narrow service filter.
        </span>
        <button type="button" class="btn btn-secondary btn-xs" @click="switchToHistory">
          Switch to History
        </button>
      </div>

      <div v-if="offlineNodeSelected" class="banner-warn" role="status">
        <BaseIcon name="alert-circle" :size="16" />
        <span class="banner-copy">
          Node {{ selectedHost?.hostname }} tunnel is offline — Live Tail is disabled.
        </span>
        <button type="button" class="btn btn-secondary btn-xs" @click="switchToHistory">
          Query Last Ring Buffer
        </button>
      </div>

      <div
        v-if="stream.connectionState.value === 'reconnecting'"
        class="banner-warn"
        role="status"
      >
        <span class="spinner" aria-hidden="true" />
        <span class="banner-copy">
          Reconnecting live log stream (attempt {{ stream.reconnectAttempt.value }} / {{ LOG_RECONNECT_MAX_ATTEMPTS }})...
        </span>
      </div>

      <div v-if="stream.errorMessage.value" class="alert-banner" role="alert">
        <BaseIcon name="alert-circle" :size="16" />
        <span class="banner-copy">{{ stream.errorMessage.value }}</span>
        <button type="button" class="btn btn-secondary btn-xs" @click="refreshStream">
          Retry
        </button>
      </div>

      <LogVolumeHistogram
        v-if="showHistogram"
        :buckets="stream.histogram.value"
        :node-selected="selectedNodeId !== 'all'"
      />

      <VirtualWindow
        :items="filteredEntries"
        :wrap-lines="wrapLines"
        :auto-scroll-paused="stream.isAutoScrollPaused.value"
        :pending-count="stream.pendingWhilePaused.value"
        :empty-message="emptyMessage"
        @select-line="inspectedEntry = $event"
        @filter-source="handleFilterSource"
        @hover-pause="stream.setHoverPaused($event)"
        @resume-scroll="stream.resumeAutoScroll()"
      />

      <LogContextDrawer
        :open="Boolean(inspectedEntry)"
        :entry="inspectedEntry"
        :surrounding-entries="surroundingEntries"
        @close="inspectedEntry = null"
        @filter-source="handleFilterSource"
      />
    </template>

    <div v-else-if="activeWorkbenchTab === 'archives'" class="logs-tab-scroll">
      <LogArchivesTab
        :hosts="hosts"
        :is-operator-or-higher="auth.isOperatorOrHigher"
        :workspace-id="auth.workspaceId"
      />
    </div>

    <div v-else class="logs-tab-scroll">
      <TraceWaterfallTab :workspace-id="auth.workspaceId" />
    </div>
  </div>
</template>

<style scoped>
.logs-workspace {
  flex: 1 1 0%;
  height: 100%;
  max-height: 100%;
  min-height: 0;
  min-width: 0;
  max-width: 100%;
  overflow: hidden;
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.logs-page-header {
  flex-shrink: 0;
}

.workbench-tabs {
  max-width: 100%;
  box-shadow: var(--shadow-xs);
}

.logs-tab-scroll {
  flex: 1;
  min-height: 0;
  min-width: 0;
  max-width: 100%;
  overflow-x: hidden;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding-bottom: 8px;
}

.banner-warn {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  padding: 8px 12px;
  border-radius: var(--rounded-md);
  background-color: var(--color-status-warning-bg);
  border: 1px solid var(--color-status-warning-border);
  color: var(--color-status-warning);
  font-size: var(--text-caption);
}

.banner-copy {
  flex: 1;
  min-width: 180px;
}
</style>
