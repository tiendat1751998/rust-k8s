<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { listHosts, type HostSummaryDto } from '@/api/hosts';
import { useLogStream, type IndexedLogEntry } from '@/composables/useLogStream';
import BaseIcon from '@/components/common/BaseIcon.vue';
import VirtualWindow from '@/components/logs/VirtualWindow.vue';
import LogStreamToolbar, {
  type LogLevelFilter,
  type LogStreamMode,
} from '@/components/logs/LogStreamToolbar.vue';
import LogVolumeHistogram from '@/components/logs/LogVolumeHistogram.vue';
import LogContextDrawer from '@/components/logs/LogContextDrawer.vue';

const route = useRoute();
const router = useRouter();
const stream = useLogStream();

const hosts = ref<HostSummaryDto[]>([]);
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
const wrapLines = ref<boolean>(
  typeof window !== 'undefined' ? window.innerWidth < 768 : false,
);
const showHistogram = ref<boolean>(false);
const inspectedEntry = ref<IndexedLogEntry | null>(null);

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
  if (stream.loadingHistory.value) return 'Querying agent 4 MiB ring buffer...';
  if (offlineNodeSelected.value && mode.value === 'live') {
    return 'Selected node tunnel is offline. Switch to Ring History.';
  }
  if (stream.connectionState.value === 'closed') {
    return 'Live stream disconnected — select Live Tail or Refresh to reconnect.';
  }
  return 'Awaiting log lines matching current filter...';
});

async function refreshStream(): Promise<void> {
  if (offlineNodeSelected.value && mode.value === 'live') {
    mode.value = 'history';
  }
  if (mode.value === 'live') {
    await stream.startLiveTail({
      nodeIds: targetNodeIds.value,
      source: selectedSource.value,
      filter: searchQuery.value,
    });
  } else {
    await stream.loadRingHistory({
      nodeIds: targetNodeIds.value,
      source: selectedSource.value,
      q: searchQuery.value,
      limit: 100,
    });
  }
  if (showHistogram.value && selectedNodeId.value !== 'all') {
    await stream.refreshHistogram({
      nodeId: selectedNodeId.value,
      source: selectedSource.value,
      q: searchQuery.value,
    });
  }
}

function switchToHistory(): void {
  mode.value = 'history';
}

function handleFilterSource(source: string): void {
  selectedSource.value = source;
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
  if (selectedNodeId.value !== 'all') nextQuery.node = selectedNodeId.value;
  if (selectedSource.value !== 'all') nextQuery.app = selectedSource.value;
  if (searchQuery.value.trim()) nextQuery.search = searchQuery.value.trim();
  void router.replace({ query: nextQuery });
}

watch([mode, selectedNodeId, selectedSource, searchQuery], () => {
  syncQueryParams();
  void refreshStream();
});

watch(showHistogram, (enabled) => {
  if (enabled && selectedNodeId.value !== 'all') {
    void stream.refreshHistogram({
      nodeId: selectedNodeId.value,
      source: selectedSource.value,
      q: searchQuery.value,
    });
  }
});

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
  try {
    const res = await listHosts({ limit: 100 });
    hosts.value = Array.isArray(res.data) ? res.data : [];
  } catch {
    hosts.value = [];
  }
  await refreshStream();
});

onUnmounted(() => {
  mediaQuery?.removeEventListener('change', onViewportChange);
});
</script>

<template>
  <div class="logs-workspace">
    <LogStreamToolbar
      v-model:mode="mode"
      v-model:node-id="selectedNodeId"
      v-model:source="selectedSource"
      v-model:level="selectedLevel"
      v-model:search="searchQuery"
      v-model:wrap-lines="wrapLines"
      v-model:show-histogram="showHistogram"
      :paused="stream.tailPaused.value"
      :offline-node-selected="offlineNodeSelected"
      :hosts="hosts"
      :sources="discoveredSources"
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
  </div>
</template>

<style scoped>
.logs-workspace {
  flex: 1;
  min-height: 0;
  display: flex;
  flex-direction: column;
  gap: 10px;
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
