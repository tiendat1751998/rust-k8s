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
import KpiTelemetryRibbon, { type KpiRibbonItem } from '@/components/common/KpiTelemetryRibbon.vue';
import PageHeader from '@/components/common/PageHeader.vue';
import FacetFilterRail, { FACET_TONE, type FacetGroup } from '@/components/common/FacetFilterRail.vue';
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
import { isAbortError, runtimeLabel } from '@/utils/format';

const LOG_FACET_GROUP = {
  LEVEL: 'level',
  SOURCE: 'source',
  RUNTIME: 'runtime',
} as const;

const LOG_SEVERITY = {
  ERROR: 'ERROR',
  WARN: 'WARN',
  INFO: 'INFO',
  DEBUG: 'DEBUG',
} as const;

const STREAM_CONN_STATE = {
  LIVE: 'live',
  RECONNECTING: 'reconnecting',
} as const;

const STREAM_MODE_KIND = {
  LIVE: 'live',
  HISTORY: 'history',
} as const;

function normalizeLogSeverity(raw: string): string {
  const up = raw.trim().toUpperCase();
  if (up === 'ERROR' || up === 'ERR' || up === 'FATAL') return LOG_SEVERITY.ERROR;
  if (up === 'WARN' || up === 'WARNING') return LOG_SEVERITY.WARN;
  if (up === 'DEBUG' || up === 'TRACE') return LOG_SEVERITY.DEBUG;
  return LOG_SEVERITY.INFO;
}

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
const facetSelection = ref<Record<string, string[]>>({
  [LOG_FACET_GROUP.LEVEL]: [],
  [LOG_FACET_GROUP.SOURCE]: selectedSource.value !== 'all' ? [selectedSource.value] : [],
  [LOG_FACET_GROUP.RUNTIME]: [],
});
const searchQuery = ref<string>(
  typeof route.query.search === 'string' ? route.query.search : '',
);
const timePreset = ref<LogTimePreset>('ring');
const includeRotated = ref<boolean>(false);
const customSince = ref<string>('');
const customUntil = ref<string>('');
const rangeError = ref<string | null>(null);

const wrapLines = ref<boolean>(false);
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

const hostRuntimeByNode = computed<Map<string, string>>(() => {
  const map = new Map<string, string>();
  for (const h of hosts.value) {
    map.set(h.hostname, h.runtime_kind);
    map.set(h.id, h.runtime_kind);
  }
  return map;
});

const selectedFacetLevels = computed<string[]>(() => facetSelection.value[LOG_FACET_GROUP.LEVEL] ?? []);
const selectedFacetSources = computed<string[]>(() => facetSelection.value[LOG_FACET_GROUP.SOURCE] ?? []);
const selectedFacetRuntimes = computed<string[]>(() => facetSelection.value[LOG_FACET_GROUP.RUNTIME] ?? []);

function matchesLogSearch(item: IndexedLogEntry, q: string): boolean {
  if (!q) return true;
  return (
    item.line.toLowerCase().includes(q) ||
    item.source.toLowerCase().includes(q) ||
    item.node.toLowerCase().includes(q)
  );
}

const filteredEntries = computed(() => {
  const levels = selectedFacetLevels.value;
  const sources = selectedFacetSources.value;
  const runtimes = selectedFacetRuntimes.value;
  const q = searchQuery.value.trim().toLowerCase();
  return stream.entries.value.filter((item) => {
    if (levels.length > 0 && !levels.includes(normalizeLogSeverity(item.level))) return false;
    if (sources.length > 0 && !sources.includes(item.source)) return false;
    if (runtimes.length > 0) {
      const rt = hostRuntimeByNode.value.get(item.node);
      if (!rt || !runtimes.includes(rt)) return false;
    }
    return matchesLogSearch(item, q);
  });
});

const logFacetGroups = computed<FacetGroup[]>(() => {
  const q = searchQuery.value.trim().toLowerCase();
  const levels = selectedFacetLevels.value;
  const sources = selectedFacetSources.value;
  const runtimes = selectedFacetRuntimes.value;
  const searchMatched = stream.entries.value.filter((item) => matchesLogSearch(item, q));

  const forLevelCounts = searchMatched.filter((item) => {
    if (sources.length > 0 && !sources.includes(item.source)) return false;
    if (runtimes.length > 0) {
      const rt = hostRuntimeByNode.value.get(item.node);
      if (!rt || !runtimes.includes(rt)) return false;
    }
    return true;
  });

  const forSourceCounts = searchMatched.filter((item) => {
    if (levels.length > 0 && !levels.includes(normalizeLogSeverity(item.level))) return false;
    if (runtimes.length > 0) {
      const rt = hostRuntimeByNode.value.get(item.node);
      if (!rt || !runtimes.includes(rt)) return false;
    }
    return true;
  });

  const sourceCounts = new Map<string, number>();
  for (const src of logSources.value) sourceCounts.set(src.path, 0);
  for (const src of sources) {
    if (!sourceCounts.has(src)) sourceCounts.set(src, 0);
  }
  for (const item of forSourceCounts) {
    if (item.source) sourceCounts.set(item.source, (sourceCounts.get(item.source) ?? 0) + 1);
  }
  const sourceOptions = Array.from(sourceCounts.entries())
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, 12)
    .map(([value, count]) => ({ value, label: value, count, tone: FACET_TONE.TEAL }));

  const groups: FacetGroup[] = [
    {
      id: LOG_FACET_GROUP.LEVEL,
      label: 'Level / Severity',
      multiple: true,
      options: [
        {
          value: LOG_SEVERITY.ERROR,
          label: 'Error',
          tone: FACET_TONE.ROSE,
          count: forLevelCounts.filter((i) => normalizeLogSeverity(i.level) === LOG_SEVERITY.ERROR).length,
        },
        {
          value: LOG_SEVERITY.WARN,
          label: 'Warn',
          tone: FACET_TONE.AMBER,
          count: forLevelCounts.filter((i) => normalizeLogSeverity(i.level) === LOG_SEVERITY.WARN).length,
        },
        {
          value: LOG_SEVERITY.INFO,
          label: 'Info',
          tone: FACET_TONE.SKY,
          count: forLevelCounts.filter((i) => normalizeLogSeverity(i.level) === LOG_SEVERITY.INFO).length,
        },
        {
          value: LOG_SEVERITY.DEBUG,
          label: 'Debug',
          tone: FACET_TONE.NEUTRAL,
          count: forLevelCounts.filter((i) => normalizeLogSeverity(i.level) === LOG_SEVERITY.DEBUG).length,
        },
      ],
    },
    {
      id: LOG_FACET_GROUP.SOURCE,
      label: 'Source',
      multiple: true,
      options: sourceOptions,
    },
  ];

  const distinctRuntimes = Array.from(new Set(hosts.value.map((h) => h.runtime_kind))).sort();
  if (distinctRuntimes.length > 0) {
    const forRuntimeCounts = searchMatched.filter((item) => {
      if (levels.length > 0 && !levels.includes(normalizeLogSeverity(item.level))) return false;
      if (sources.length > 0 && !sources.includes(item.source)) return false;
      return true;
    });
    groups.push({
      id: LOG_FACET_GROUP.RUNTIME,
      label: 'Runtime',
      multiple: true,
      options: distinctRuntimes.map((rt) => ({
        value: rt,
        label: runtimeLabel(rt),
        tone: FACET_TONE.SKY,
        count: forRuntimeCounts.filter((i) => hostRuntimeByNode.value.get(i.node) === rt).length,
      })),
    });
  }

  return groups;
});

function handleToolbarLevelChange(next: LogLevelFilter): void {
  selectedLevel.value = next;
  facetSelection.value = {
    ...facetSelection.value,
    [LOG_FACET_GROUP.LEVEL]: next === 'ALL' ? [] : [next],
  };
}

function handleFacetChange(next: Record<string, string[]>): void {
  facetSelection.value = next;
  const levels = next[LOG_FACET_GROUP.LEVEL] ?? [];
  if (
    levels.length === 1 &&
    (levels[0] === LOG_SEVERITY.ERROR || levels[0] === LOG_SEVERITY.WARN || levels[0] === LOG_SEVERITY.INFO)
  ) {
    selectedLevel.value = levels[0];
  } else {
    selectedLevel.value = 'ALL';
  }
  const sources = next[LOG_FACET_GROUP.SOURCE] ?? [];
  selectedSource.value = sources.length === 1 ? sources[0] : 'all';
}

function handleFacetClear(): void {
  selectedLevel.value = 'ALL';
  selectedSource.value = 'all';
  facetSelection.value = {
    [LOG_FACET_GROUP.LEVEL]: [],
    [LOG_FACET_GROUP.SOURCE]: [],
    [LOG_FACET_GROUP.RUNTIME]: [],
  };
}

const surroundingEntries = computed(() => {
  if (!inspectedEntry.value) return [];
  const list = filteredEntries.value;
  const idx = list.findIndex((e) => e.id === inspectedEntry.value?.id);
  if (idx < 0) return [];
  return list.slice(Math.max(0, idx - 20), Math.min(list.length, idx + 21));
});

const streamKpiItems = computed<KpiRibbonItem[]>(() => {
  const total = filteredEntries.value.length;
  const errCount = filteredEntries.value.filter(
    (e) => normalizeLogSeverity(e.level) === LOG_SEVERITY.ERROR,
  ).length;
  const warnCount = filteredEntries.value.filter(
    (e) => normalizeLogSeverity(e.level) === LOG_SEVERITY.WARN,
  ).length;
  const connLabel =
    mode.value === STREAM_MODE_KIND.HISTORY
      ? 'Ring History'
      : stream.connectionState.value === STREAM_CONN_STATE.LIVE
        ? 'Live Connected'
        : stream.connectionState.value === STREAM_CONN_STATE.RECONNECTING
          ? 'Reconnecting'
          : 'Idle';
  return [
    {
      key: 'stream-state',
      label: 'Stream Mode',
      value: connLabel,
      tone:
        mode.value === STREAM_MODE_KIND.LIVE && stream.connectionState.value === STREAM_CONN_STATE.LIVE
          ? 'success'
          : stream.connectionState.value === STREAM_CONN_STATE.RECONNECTING
            ? 'warning'
            : 'neutral',
      icon: 'activity',
    },
    {
      key: 'buffered',
      label: 'Visible Lines',
      value: total.toLocaleString('en-US'),
      tone: 'neutral',
      icon: 'terminal',
      subtitle: `${targetNodeIds.value.length} target node${targetNodeIds.value.length === 1 ? '' : 's'}`,
    },
    {
      key: 'errors',
      label: 'Errors / Warns',
      value: `${errCount} / ${warnCount}`,
      tone: errCount > 0 ? 'danger' : warnCount > 0 ? 'warning' : 'neutral',
      icon: 'alert-triangle',
    },
    {
      key: 'sources',
      label: 'Active Sources',
      value: Math.max(discoveredSources.value.length, logSources.value.length),
      tone: 'neutral',
      icon: 'layers',
    },
  ];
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
  facetSelection.value = {
    ...facetSelection.value,
    [LOG_FACET_GROUP.SOURCE]: source === 'all' ? [] : [source],
  };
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
    selectedLevel.value = 'ALL';
    facetSelection.value = {
      [LOG_FACET_GROUP.LEVEL]: [],
      [LOG_FACET_GROUP.SOURCE]: [],
      [LOG_FACET_GROUP.RUNTIME]: [],
    };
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

onMounted(async () => {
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
      <KpiTelemetryRibbon :items="streamKpiItems" />

      <LogStreamToolbar
        v-model:mode="mode"
        v-model:node-id="selectedNodeId"
        :source="selectedSource"
        :level="selectedLevel"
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
        @update:source="handleFilterSource"
        @update:level="handleToolbarLevelChange"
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

      <div class="logs-stream-split">
        <FacetFilterRail
          class="logs-facet-rail"
          :groups="logFacetGroups"
          :model-value="facetSelection"
          title="Log Facets"
          test-id-prefix="logs-facet"
          @update:model-value="handleFacetChange"
          @clear="handleFacetClear"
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
      </div>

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

.logs-stream-split {
  flex: 1 1 0%;
  min-height: 0;
  min-width: 0;
  display: grid;
  grid-template-columns: 224px minmax(0, 1fr);
  grid-template-rows: minmax(0, 1fr);
  gap: 12px;
  overflow: hidden;
}

.logs-stream-split > :deep(.virtual-terminal-wrap) {
  height: 100%;
  min-height: 0;
  min-width: 0;
}

.logs-facet-rail {
  position: static;
  max-height: 100%;
  overflow-y: auto;
}

@media (max-width: 1023.98px) {
  .logs-stream-split {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .logs-facet-rail {
    flex-shrink: 0;
    max-height: none;
    overflow: visible;
  }
}
</style>
