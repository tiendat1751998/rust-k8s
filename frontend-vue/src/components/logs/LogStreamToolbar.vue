<script setup lang="ts">
import { onUnmounted, ref, useId, watch } from 'vue';
import type { HostSummaryDto } from '@/api/hosts';
import BaseIcon from '@/components/common/BaseIcon.vue';
import { capitalizeLabel } from '@/utils/format';

export type LogStreamMode = 'live' | 'history';
export type LogLevelFilter = 'ALL' | 'ERROR' | 'WARN' | 'INFO';

const props = defineProps<{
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
}>();

const emit = defineEmits<{
  'update:mode': [mode: LogStreamMode];
  'update:nodeId': [nodeId: string];
  'update:source': [source: string];
  'update:level': [level: LogLevelFilter];
  'update:search': [search: string];
  'update:wrapLines': [wrap: boolean];
  'update:showHistogram': [show: boolean];
  'toggle-pause': [];
  clear: [];
  export: [];
}>();

const nodeSelectId = `log-node-${useId()}`;
const sourceSelectId = `log-source-${useId()}`;
const searchInputId = `log-search-${useId()}`;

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

      <div class="select-wrap">
        <label :for="sourceSelectId" class="sr-only">Source selector</label>
        <select
          :id="sourceSelectId"
          :value="source"
          class="select select-sm font-mono"
          aria-label="Source or service selector"
          @change="emit('update:source', ($event.target as HTMLSelectElement).value)"
        >
          <option value="all">All Sources</option>
          <option value="journalctl">Systemd Journal</option>
          <option v-for="s in sources" :key="s" :value="s">{{ s }}</option>
        </select>
      </div>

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

    <div class="toolbar-row toolbar-actions">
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
</template>

<style scoped>
.log-toolbar {
  padding: 0 0 10px;
  border-bottom: 1px solid var(--color-border-subtle);
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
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

.toolbar-actions {
  flex: 1 1 320px;
  justify-content: flex-end;
}

.select-wrap {
  min-width: 150px;
}

.search-box {
  position: relative;
  flex: 1 1 190px;
  min-width: 160px;
  max-width: 300px;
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
  .search-box {
    flex: 1 1 100%;
    max-width: none;
  }
}
</style>
