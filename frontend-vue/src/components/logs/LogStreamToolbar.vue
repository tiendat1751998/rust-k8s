<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import type { HostSummaryDto } from '@/api/hosts';
import type { LogSourceInfoDto } from '@/api/logs';
import BaseIcon from '@/components/common/BaseIcon.vue';
import { capitalizeLabel, formatBytes } from '@/utils/format';

export type LogStreamMode = 'live' | 'history';
export type LogLevelFilter = 'ALL' | 'ERROR' | 'WARN' | 'INFO';
export type LogTimePreset = 'ring' | '15m' | '1h' | '6h' | '24h' | 'custom';

const props = withDefaults(
  defineProps<{
    mode: LogStreamMode;
    nodeId: string;
    source: string;
    level: LogLevelFilter;
    search: string;
    wrapLines: boolean;
    showHistogram: boolean;
    paused: boolean;
    offlineNodeSelected: boolean;
    hosts: HostSummaryDto[];
    sources: string[];
    logSources?: LogSourceInfoDto[];
    timePreset?: LogTimePreset;
    includeRotated?: boolean;
    customSince?: string;
    customUntil?: string;
    rangeError?: string | null;
  }>(),
  {
    logSources: () => [],
    timePreset: 'ring',
    includeRotated: false,
    customSince: '',
    customUntil: '',
    rangeError: null,
  },
);

const emit = defineEmits<{
  'update:mode': [mode: LogStreamMode];
  'update:nodeId': [nodeId: string];
  'update:source': [source: string];
  'update:level': [level: LogLevelFilter];
  'update:search': [search: string];
  'update:wrapLines': [wrap: boolean];
  'update:showHistogram': [show: boolean];
  'update:timePreset': [preset: LogTimePreset];
  'update:includeRotated': [val: boolean];
  'update:customSince': [val: string];
  'update:customUntil': [val: string];
  'apply-range': [];
  'toggle-pause': [];
  clear: [];
  export: [];
}>();

const nodeSelectId = `log-node-${useId()}`;
const sourceSelectId = `log-source-${useId()}`;
const searchInputId = `log-search-${useId()}`;
const rotatedCheckId = `log-rotated-${useId()}`;
const sinceInputId = `log-since-${useId()}`;
const untilInputId = `log-until-${useId()}`;
const rangeErrId = `log-range-err-${useId()}`;

const localSearch = ref(props.search);
let debounceTimer: ReturnType<typeof setTimeout> | null = null;

watch(
  () => props.search,
  (val) => {
    if (val !== localSearch.value) localSearch.value = val;
  },
);

function onSearchInput(event: Event): void {
  const val = (event.target as HTMLInputElement).value;
  localSearch.value = val;
  if (debounceTimer) clearTimeout(debounceTimer);
  debounceTimer = setTimeout(() => {
    emit('update:search', val);
  }, 200);
}

onUnmounted(() => {
  if (debounceTimer) clearTimeout(debounceTimer);
});

const LEVELS: { value: LogLevelFilter; label: string; dotClass?: string }[] = [
  { value: 'ALL', label: 'All' },
  { value: 'INFO', label: 'Info' },
  { value: 'WARN', label: 'Warn', dotClass: 'dot-warning' },
  { value: 'ERROR', label: 'Error', dotClass: 'dot-danger' },
];

const TIME_PRESETS: { value: LogTimePreset; label: string }[] = [
  { value: 'ring', label: 'Live Ring' },
  { value: '15m', label: 'Last 15m' },
  { value: '1h', label: 'Last 1h' },
  { value: '6h', label: 'Last 6h' },
  { value: '24h', label: 'Last 24h' },
  { value: 'custom', label: 'Custom Range' },
];

const logSourcePaths = computed(() => new Set(props.logSources.map((s) => s.path)));

const extraDiscoveredSources = computed(() =>
  props.sources.filter((s) => s !== 'journalctl' && !logSourcePaths.value.has(s)),
);

const missingCustomSource = computed(
  () =>
    props.source !== 'all' &&
    props.source !== 'journalctl' &&
    !logSourcePaths.value.has(props.source) &&
    !extraDiscoveredSources.value.includes(props.source),
);

const selectedSourceInfo = computed(
  () => props.logSources.find((s) => s.path === props.source) ?? null,
);

const totalActiveBytes = computed(() =>
  props.logSources.reduce((acc, s) => acc + Math.max(0, s.active_bytes), 0),
);

const totalRotatedSegments = computed(() =>
  props.logSources.reduce((acc, s) => acc + Math.max(0, s.rotated_segments), 0),
);

function selectPreset(preset: LogTimePreset): void {
  emit('update:timePreset', preset);
  if (preset !== 'ring' && props.mode !== 'history') {
    emit('update:mode', 'history');
  }
}

function toggleRotated(event: Event): void {
  const checked = (event.target as HTMLInputElement).checked;
  emit('update:includeRotated', checked);
  if (checked && props.mode !== 'history') {
    emit('update:mode', 'history');
  }
}
</script>

<template>
  <div class="log-toolbar">
    <div class="toolbar-row">
      <div class="segmented-control" role="group" aria-label="Log stream mode">
        <button
          type="button"
          class="segmented-btn"
          :class="{ 'is-active': mode === 'live' }"
          :disabled="offlineNodeSelected"
          @click="emit('update:mode', 'live')"
        >
          Live Tail
        </button>
        <button
          type="button"
          class="segmented-btn"
          :class="{ 'is-active': mode === 'history' }"
          @click="emit('update:mode', 'history')"
        >
          Ring History
        </button>
      </div>

      <div class="select-wrap">
        <label :for="nodeSelectId" class="sr-only">Node selector</label>
        <select
          :id="nodeSelectId"
          :value="nodeId"
          class="select select-sm font-mono"
          aria-label="Node selector"
          @change="emit('update:nodeId', ($event.target as HTMLSelectElement).value)"
        >
          <option value="all">All Nodes</option>
          <option v-for="h in hosts" :key="h.id" :value="h.id">
            {{ h.hostname }} ({{ capitalizeLabel(h.status) }})
          </option>
        </select>
      </div>

      <div class="select-wrap source-select-wrap">
        <label :for="sourceSelectId" class="sr-only">Source selector</label>
        <select
          :id="sourceSelectId"
          :value="source"
          class="select select-sm font-mono"
          aria-label="Source or service selector"
          @change="emit('update:source', ($event.target as HTMLSelectElement).value)"
        >
          <option value="all">All Sources</option>
          <option v-if="!logSourcePaths.has('journalctl')" value="journalctl">Systemd Journal</option>
          <option v-for="src in logSources" :key="src.path" :value="src.path">
            {{ src.path }} ({{ formatBytes(src.active_bytes) }} · {{ src.rotated_segments }} rotated)
          </option>
          <option v-for="s in extraDiscoveredSources" :key="s" :value="s">{{ s }}</option>
          <option v-if="missingCustomSource" :value="source">{{ source }}</option>
        </select>
      </div>

      <span
        v-if="logSources.length > 0"
        class="badge badge-neutral font-mono source-badge"
        data-testid="log-source-segments-badge"
      >
        <template v-if="selectedSourceInfo">
          {{ formatBytes(selectedSourceInfo.active_bytes) }} active · {{ selectedSourceInfo.rotated_segments }} rotated ({{ formatBytes(selectedSourceInfo.rotated_bytes) }})
        </template>
        <template v-else>
          {{ logSources.length }} sources · {{ formatBytes(totalActiveBytes) }} active · {{ totalRotatedSegments }} rotated
        </template>
      </span>

      <div class="segmented-control" role="group" aria-label="Log level filter">
        <button
          v-for="lvl in LEVELS"
          :key="lvl.value"
          type="button"
          class="segmented-btn lvl-pill"
          :class="{ 'is-active': level === lvl.value }"
          @click="emit('update:level', lvl.value)"
        >
          <span v-if="lvl.dotClass" class="status-dot-6px" :class="lvl.dotClass" aria-hidden="true" />
          <span>{{ lvl.label }}</span>
        </button>
      </div>
    </div>

    <div class="toolbar-row toolbar-history-row">
      <div class="segmented-control" role="group" aria-label="Time window presets">
        <button
          v-for="preset in TIME_PRESETS"
          :key="preset.value"
          type="button"
          class="segmented-btn"
          :class="{ 'is-active': timePreset === preset.value }"
          :data-testid="`logs-preset-${preset.value}`"
          @click="selectPreset(preset.value)"
        >
          {{ preset.label }}
        </button>
      </div>

      <label :for="rotatedCheckId" class="rotated-toggle">
        <input
          :id="rotatedCheckId"
          type="checkbox"
          :checked="includeRotated"
          data-testid="logs-include-rotated-checkbox"
          @change="toggleRotated"
        />
        <span>Include Rotated (.gz / .zst)</span>
      </label>

      <div v-if="timePreset === 'custom'" class="custom-range-row">
        <div class="range-field">
          <label :for="sinceInputId" class="range-lbl font-mono">Since</label>
          <input
            :id="sinceInputId"
            :value="customSince"
            type="text"
            class="input input-sm font-mono range-input"
            placeholder="2026-12-01T10:00:00Z"
            :aria-invalid="Boolean(rangeError)"
            :aria-describedby="rangeError ? rangeErrId : undefined"
            data-testid="logs-since-input"
            @input="emit('update:customSince', ($event.target as HTMLInputElement).value)"
          />
        </div>
        <div class="range-field">
          <label :for="untilInputId" class="range-lbl font-mono">Until</label>
          <input
            :id="untilInputId"
            :value="customUntil"
            type="text"
            class="input input-sm font-mono range-input"
            placeholder="2026-12-01T12:00:00Z"
            :aria-invalid="Boolean(rangeError)"
            :aria-describedby="rangeError ? rangeErrId : undefined"
            data-testid="logs-until-input"
            @input="emit('update:customUntil', ($event.target as HTMLInputElement).value)"
          />
        </div>
        <button
          type="button"
          class="btn btn-secondary btn-xs"
          data-testid="logs-apply-range-btn"
          @click="emit('apply-range')"
        >
          Apply Range
        </button>
        <span v-if="rangeError" :id="rangeErrId" class="range-error" role="alert">
          {{ rangeError }}
        </span>
      </div>

      <div class="toolbar-actions">
        <div class="search-box">
          <BaseIcon name="search" :size="14" class="search-ico" />
          <label :for="searchInputId" class="sr-only">Filter log lines</label>
          <input
            :id="searchInputId"
            :value="localSearch"
            type="search"
            class="input input-sm search-input"
            placeholder="Search message, trace ID, pod..."
            @input="onSearchInput"
          />
        </div>

        <div class="btn-cluster">
          <button
            type="button"
            class="btn btn-secondary btn-sm"
            :aria-pressed="showHistogram"
            @click="emit('update:showHistogram', !showHistogram)"
          >
            Histogram
          </button>
          <button
            type="button"
            class="btn btn-secondary btn-sm"
            :aria-pressed="wrapLines"
            @click="emit('update:wrapLines', !wrapLines)"
          >
            Wrap
          </button>
          <button
            v-if="mode === 'live'"
            type="button"
            class="btn btn-secondary btn-sm"
            :aria-pressed="paused"
            @click="emit('toggle-pause')"
          >
            {{ paused ? 'Tail' : 'Pause' }}
          </button>
          <button type="button" class="btn btn-ghost btn-sm" @click="emit('clear')">
            Clear
          </button>
          <button type="button" class="btn btn-secondary btn-sm" @click="emit('export')">
            Export .txt
          </button>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.log-toolbar {
  padding: 0 0 10px;
  border-bottom: 1px solid var(--color-border-subtle);
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.lvl-pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
}

.toolbar-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  min-width: 0;
}

.toolbar-history-row {
  justify-content: space-between;
}

.toolbar-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  flex: 1 1 300px;
  justify-content: flex-end;
  min-width: 0;
}

.select-wrap {
  min-width: 150px;
}

.source-select-wrap {
  min-width: 180px;
  max-width: 320px;
}

.source-badge {
  max-width: 100%;
  overflow: hidden;
  text-overflow: ellipsis;
}

.rotated-toggle {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: var(--text-caption);
  color: var(--text-secondary);
  cursor: pointer;
  white-space: nowrap;
}

.custom-range-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.range-field {
  display: inline-flex;
  align-items: center;
  gap: 5px;
}

.range-lbl {
  font-size: 11px;
  color: var(--text-muted);
}

.range-input {
  width: 185px;
}

.range-error {
  font-size: var(--text-caption);
  color: var(--color-status-offline);
}

.search-box {
  position: relative;
  flex: 1 1 180px;
  min-width: 160px;
  max-width: 280px;
}

.search-ico {
  position: absolute;
  left: 9px;
  top: 50%;
  transform: translateY(-50%);
  color: var(--text-muted);
  pointer-events: none;
}

.search-input {
  padding-left: 28px;
}

.btn-cluster {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

@media (max-width: 767.98px) {
  .toolbar-actions {
    justify-content: flex-start;
  }

  .select-wrap,
  .source-select-wrap,
  .search-box,
  .range-input {
    flex: 1 1 100%;
    max-width: none;
    width: 100%;
  }
}
</style>
