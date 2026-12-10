<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, useId, watch } from 'vue';
import { ApiError } from '@/api/client';
import { formatShortTraceId, listOtelTraces, type TraceSummaryDto } from '@/api/traces';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import CompactSummaryStrip, { type SummaryStripItem } from '@/components/common/CompactSummaryStrip.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import TraceWaterfallDrawer from '@/components/logs/TraceWaterfallDrawer.vue';
import {
  formatDurationUs,
  formatRelativeTime,
  formatUtcTimestamp,
  isAbortError,
} from '@/utils/format';
import { PAGE_SELECT_UI } from '@/utils/selectUi';

const pageSelectUi = { ...PAGE_SELECT_UI };

type TraceStatusFilter = 'all' | 'ok' | 'error';

const props = defineProps<{
  workspaceId: string;
}>();

const serviceSelectId = `trace-svc-${useId()}`;
const minDurInputId = `trace-dur-${useId()}`;
const includeInternalId = `trace-internal-${useId()}`;
const toolbarRef = ref<InstanceType<typeof FilterToolbar> | null>(null);

const traces = ref<TraceSummaryDto[]>([]);
const nextCursor = ref<string | null>(null);
const hasMore = ref(false);
const loading = ref(false);
const loadingMore = ref(false);
const loadError = ref<string | null>(null);

const selectedService = ref('all');
const statusFilter = ref<TraceStatusFilter>('all');
const minDurationInput = ref<string | number>('');
const searchQuery = ref('');
const includeInternal = ref(false);
const selectedTraceId = ref<string | null>(null);

let controller: AbortController | null = null;
let loadEpoch = 0;

const serviceOptions = computed(() => {
  const set = new Set<string>();
  for (const t of traces.value) {
    if (t.service_name) set.add(t.service_name);
  }
  if (selectedService.value !== 'all') set.add(selectedService.value);
  return Array.from(set).sort();
});

const visibleTraces = computed(() => {
  if (selectedService.value === 'all') return traces.value;
  return traces.value.filter((t) => t.service_name === selectedService.value);
});

const TRACE_STATUS = {
  ERROR: 'error',
} as const;

const summaryItems = computed<SummaryStripItem[]>(() => {
  const totalTraces = visibleTraces.value.length;
  const errorCount = visibleTraces.value.filter(
    (t) => t.status_code === TRACE_STATUS.ERROR || (t.http_status !== null && t.http_status >= 500),
  ).length;
  const maxDurationUs = visibleTraces.value.reduce(
    (acc, t) => Math.max(acc, Math.max(0, t.duration_us)),
    0,
  );
  const totalSpans = visibleTraces.value.reduce(
    (acc, t) => acc + Math.max(0, t.span_count),
    0,
  );
  return [
    { key: 'traces', label: 'Traces Loaded', value: totalTraces, tone: 'neutral', icon: 'activity' },
    {
      key: 'errors',
      label: 'Error Traces',
      value: errorCount,
      tone: errorCount > 0 ? 'danger' : 'neutral',
      icon: 'alert-triangle',
      ratio: totalTraces > 0 ? Math.round((errorCount / totalTraces) * 100) : null,
      ratioTone: errorCount > 0 ? 'danger' : 'auto',
    },
    { key: 'max_dur', label: 'Max Duration', value: totalTraces > 0 ? formatDurationUs(maxDurationUs) : '--', tone: 'neutral', icon: 'cpu' },
    { key: 'spans', label: 'Total Spans', value: totalSpans.toLocaleString('en-US'), tone: 'neutral', icon: 'layers' },
  ];
});

const columns: TableColumn[] = [
  { key: 'trace_id', label: 'Trace ID', mono: true },
  { key: 'root_span_name', label: 'Root Span / Route' },
  { key: 'service_name', label: 'Service', mono: true },
  { key: 'http_status', label: 'HTTP Status' },
  { key: 'span_count', label: 'Spans', align: 'right', mono: true },
  { key: 'duration_us', label: 'Duration', align: 'right', mono: true },
  { key: 'started_at', label: 'Started', mono: true },
];

const asTrace = (row: Record<string, unknown>): TraceSummaryDto => row as unknown as TraceSummaryDto;

function parseMinDurationMs(): number | undefined {
  const raw = String(minDurationInput.value ?? '').trim();
  if (!raw) return undefined;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 0) return undefined;
  return Math.trunc(n);
}

function httpBadgeClass(t: TraceSummaryDto): string {
  if (t.status_code === 'error' || (t.http_status !== null && t.http_status >= 500)) {
    return 'badge-rose';
  }
  if (t.http_status !== null && t.http_status >= 400) {
    return 'badge-amber';
  }
  return 'badge-neutral';
}

function traceLabel(t: TraceSummaryDto): string {
  if (t.http_method && t.http_route) {
    return `${t.http_method} ${t.http_route}`;
  }
  return t.root_span_name;
}

async function loadTraces(append = false): Promise<void> {
  const wsAtStart = props.workspaceId;
  controller?.abort();
  const ctrl = new AbortController();
  controller = ctrl;
  const epoch = ++loadEpoch;

  if (append) {
    loadingMore.value = true;
  } else {
    loading.value = true;
  }
  loadError.value = null;

  try {
    const res = await listOtelTraces(
      {
        status: statusFilter.value !== 'all' ? statusFilter.value : undefined,
        min_duration_ms: parseMinDurationMs(),
        q: searchQuery.value.trim() || undefined,
        cursor: append && nextCursor.value ? nextCursor.value : undefined,
        limit: 50,
        include_internal: includeInternal.value,
      },
      ctrl.signal,
    );
    if (ctrl.signal.aborted || epoch !== loadEpoch || props.workspaceId !== wsAtStart) return;
    const incoming = Array.isArray(res.data) ? res.data : [];
    traces.value = append ? traces.value.concat(incoming) : incoming;
    hasMore.value = Boolean(res.meta?.has_more);
    nextCursor.value = res.meta?.next_cursor ?? null;
  } catch (err) {
    if (isAbortError(err) || ctrl.signal.aborted || epoch !== loadEpoch) return;
    loadError.value =
      err instanceof ApiError ? err.message : 'Failed to query OpenTelemetry trace spans.';
  } finally {
    if (epoch === loadEpoch) {
      loading.value = false;
      loadingMore.value = false;
    }
  }
}

function setStatusFilter(next: TraceStatusFilter): void {
  if (statusFilter.value === next) return;
  statusFilter.value = next;
  void loadTraces(false);
}

function handleRefreshClick(): void {
  const flushed = toolbarRef.value?.flushSearch();
  if (!flushed) {
    void loadTraces(false);
  }
}

function handleSearchUpdate(val: string): void {
  searchQuery.value = val;
  void loadTraces(false);
}

watch(
  () => props.workspaceId,
  (nextWs, prevWs) => {
    if (!nextWs || nextWs === prevWs) return;
    loadEpoch += 1;
    controller?.abort();
    traces.value = [];
    nextCursor.value = null;
    hasMore.value = false;
    selectedService.value = 'all';
    statusFilter.value = 'all';
    minDurationInput.value = '';
    searchQuery.value = '';
    includeInternal.value = false;
    selectedTraceId.value = null;
    loadError.value = null;
    void loadTraces(false);
  },
);

onMounted(() => {
  void loadTraces(false);
});

onUnmounted(() => {
  loadEpoch += 1;
  controller?.abort();
});

defineExpose({ refresh: () => loadTraces(false) });
</script>

<template>
  <div class="traces-tab">
    <CompactSummaryStrip :items="summaryItems" />

    <FilterToolbar
      ref="toolbarRef"
      :search="searchQuery"
      search-placeholder="Search route, span, trace ID..."
      search-test-id="trace-search-input"
      @update:search="handleSearchUpdate"
    >
      <template #filters>
        <USelectMenu
          :id="serviceSelectId"
          v-model="selectedService"
          :items="[{ value: 'all', label: 'All Services' }, ...serviceOptions.map((svc) => ({ value: svc, label: svc }))]"
          value-key="value"
          label-key="label"
          :search-input="serviceOptions.length > 5"
          size="sm"
          color="neutral"
          variant="outline"
          aria-label="Trace service filter"
          data-testid="trace-service-select"
          :ui="pageSelectUi"
        />

        <div class="segmented-control" role="group" aria-label="Trace status filter">
          <button
            type="button"
            class="segmented-btn"
            :class="{ 'is-active': statusFilter === 'all' }"
            data-testid="trace-status-all"
            @click="setStatusFilter('all')"
          >
            All
          </button>
          <button
            type="button"
            class="segmented-btn"
            :class="{ 'is-active': statusFilter === 'ok' }"
            data-testid="trace-status-ok"
            @click="setStatusFilter('ok')"
          >
            OK
          </button>
          <button
            type="button"
            class="segmented-btn"
            :class="{ 'is-active': statusFilter === 'error' }"
            data-testid="trace-status-error"
            @click="setStatusFilter('error')"
          >
            Error
          </button>
        </div>

        <div class="dur-field">
          <label :for="minDurInputId" class="dur-lbl font-mono">Min ms</label>
          <input
            :id="minDurInputId"
            v-model="minDurationInput"
            type="number"
            min="0"
            step="1"
            class="input input-sm font-mono dur-input"
            placeholder="0"
            data-testid="trace-min-duration-input"
            @change="loadTraces(false)"
          />
        </div>

        <label :for="includeInternalId" class="internal-spans-toggle">
          <input
            :id="includeInternalId"
            v-model="includeInternal"
            type="checkbox"
            class="ui-switch"
            data-testid="trace-include-internal-toggle"
            @change="loadTraces(false)"
          />
          <span>Show internal DB spans</span>
        </label>
      </template>

      <template #actions>
        <button
          type="button"
          class="btn btn-secondary btn-sm"
          data-testid="trace-refresh-btn"
          @click="handleRefreshClick"
        >
          <span v-if="loading" class="spinner" aria-hidden="true" />
          <BaseIcon v-else name="refresh" :size="14" />
          <span>Refresh</span>
        </button>
      </template>
    </FilterToolbar>

    <OperationalTable
      :columns="columns"
      :rows="(visibleTraces as unknown as Record<string, unknown>[])"
      row-key="trace_id"
      :loading="loading"
      :error="loadError"
      clickable
      empty-title="No OpenTelemetry Traces Recorded"
      empty-description="Workspace API requests record OTel spans automatically."
      @row-click="selectedTraceId = asTrace($event).trace_id"
      @retry="loadTraces(false)"
    >
      <template #empty>
        <EmptyState
          icon="activity"
          title="No OpenTelemetry Traces Recorded"
          description="Workspace API requests record OTel spans automatically."
        />
      </template>
      <template #cell-trace_id="{ row }">
        <span class="inline-flex items-center gap-2">
          <button
            type="button"
            class="trace-id-btn font-mono"
            :title="asTrace(row).trace_id"
            :data-testid="`trace-row-${asTrace(row).trace_id}`"
            @click.stop="selectedTraceId = asTrace(row).trace_id"
          >
            {{ formatShortTraceId(asTrace(row).trace_id) }}
          </button>
          <CopyButton :value="asTrace(row).trace_id" size="xs" aria-label="Copy trace ID" />
        </span>
      </template>

      <template #cell-root_span_name="{ row }">
        <div class="route-cell">
          <span class="font-semibold font-mono truncate">{{ traceLabel(asTrace(row)) }}</span>
          <span
            v-if="asTrace(row).http_route && asTrace(row).root_span_name !== asTrace(row).http_route"
            class="sub-span font-mono"
          >
            {{ asTrace(row).root_span_name }}
          </span>
        </div>
      </template>

      <template #cell-service_name="{ row }">
        <span class="badge badge-neutral font-mono">{{ asTrace(row).service_name }}</span>
      </template>

      <template #cell-http_status="{ row }">
        <span
          v-if="asTrace(row).http_status !== null"
          class="badge font-mono"
          :class="httpBadgeClass(asTrace(row))"
        >
          {{ asTrace(row).http_status }}
        </span>
        <StatusDot
          v-else
          :status="asTrace(row).status_code"
          :label="asTrace(row).status_code.toUpperCase()"
        />
      </template>

      <template #cell-span_count="{ row }">
        {{ asTrace(row).span_count }}
      </template>

      <template #cell-duration_us="{ row }">
        {{ formatDurationUs(asTrace(row).duration_us) }}
      </template>

      <template #cell-started_at="{ row }">
        <span :title="formatUtcTimestamp(asTrace(row).started_at)">
          {{ formatRelativeTime(asTrace(row).started_at) }}
        </span>
      </template>

      <template #mobile-card="{ row }">
        <div class="m-head">
          <span class="font-mono font-semibold m-title-wrap">{{ traceLabel(asTrace(row)) }}</span>
          <span
            v-if="asTrace(row).http_status !== null"
            class="badge font-mono m-status-pill"
            :class="httpBadgeClass(asTrace(row))"
          >
            {{ asTrace(row).http_status }}
          </span>
          <StatusDot v-else :status="asTrace(row).status_code" />
        </div>
        <div class="m-meta font-mono">
          <span class="m-meta-item">{{ asTrace(row).service_name }}</span>
          <span>{{ asTrace(row).span_count }} spans</span>
          <span>{{ formatDurationUs(asTrace(row).duration_us) }}</span>
          <span>{{ formatRelativeTime(asTrace(row).started_at) }}</span>
        </div>
        <div class="m-foot">
          <span class="font-mono trace-id-muted" :title="asTrace(row).trace_id">{{ formatShortTraceId(asTrace(row).trace_id) }}</span>
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            @click.stop="selectedTraceId = asTrace(row).trace_id"
          >
            Inspect Waterfall
          </button>
        </div>
      </template>
    </OperationalTable>

    <div v-if="hasMore && nextCursor" class="pagination-row">
      <button
        type="button"
        class="btn btn-secondary btn-sm"
        :disabled="loadingMore"
        data-testid="traces-load-more-btn"
        @click="loadTraces(true)"
      >
        <span v-if="loadingMore" class="spinner" aria-hidden="true" />
        <span>Load More Traces</span>
      </button>
    </div>

    <TraceWaterfallDrawer
      :open="Boolean(selectedTraceId)"
      :trace-id="selectedTraceId"
      :workspace-id="workspaceId"
      @close="selectedTraceId = null"
    />
  </div>
</template>

<style scoped>
.traces-tab {
  display: flex;
  flex-direction: column;
  gap: 12px;
  min-width: 0;
  max-width: 100%;
}

.filter-sel {
  width: auto;
  min-width: 140px;
}

.dur-field {
  display: inline-flex;
  align-items: center;
  gap: 8px;
}

.dur-lbl {
  font-size: 11px;
  color: var(--text-muted);
  white-space: nowrap;
}

.dur-input {
  width: 86px;
}

.internal-spans-toggle {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  min-height: 32px;
  padding: 0 10px;
  border-radius: var(--rounded-md);
  background-color: var(--bg-tonal-subtle);
  border: 1px solid var(--color-border-subtle);
  font-size: var(--text-caption);
  color: var(--text-secondary);
  white-space: nowrap;
  cursor: pointer;
}

.trace-id-btn {
  display: inline-flex;
  align-items: center;
  min-height: 24px;
  padding: 0;
  border: 0;
  background: transparent;
  color: var(--color-primary);
  text-decoration: underline;
  text-underline-offset: 2px;
  cursor: pointer;
}

.trace-id-btn:hover {
  color: var(--color-primary-hover);
}

.route-cell {
  display: flex;
  flex-direction: column;
  gap: 2px;
  max-width: 340px;
}

.sub-span {
  font-size: 11px;
  color: var(--text-muted);
}

.pagination-row {
  display: flex;
  justify-content: center;
}

.m-head {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-start;
  justify-content: space-between;
  gap: 8px;
  min-width: 0;
}

.m-title-wrap {
  flex: 1 1 160px;
  min-width: 0;
  overflow-wrap: anywhere;
  word-break: break-word;
}

.m-status-pill {
  flex-shrink: 0;
}

.m-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 8px 12px;
  min-width: 0;
  font-size: 12px;
  color: var(--text-secondary);
}

.m-meta-item {
  min-width: 0;
  overflow-wrap: anywhere;
}

.m-foot {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  min-width: 0;
  margin-top: 4px;
}

.trace-id-muted {
  min-width: 0;
  overflow-wrap: anywhere;
  font-size: 11px;
  color: var(--text-muted);
}
</style>
