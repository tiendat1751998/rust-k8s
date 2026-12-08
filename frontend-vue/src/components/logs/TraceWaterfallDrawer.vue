<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import { ApiError } from '@/api/client';
import {
  buildWaterfallRows,
  getOtelTrace,
  type OtelSpanDto,
  type TraceWaterfallDto,
} from '@/api/traces';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import {
  formatDurationUs,
  formatUtcTimestamp,
  isAbortError,
  splitRedactedSegments,
} from '@/utils/format';

const props = defineProps<{
  open: boolean;
  traceId: string | null;
  workspaceId: string;
}>();

const emit = defineEmits<{
  close: [];
}>();

const waterfall = ref<TraceWaterfallDto | null>(null);
const loading = ref(false);
const loadError = ref<string | null>(null);
const expandedSpanId = ref<string | null>(null);

let controller: AbortController | null = null;
let loadEpoch = 0;

const rows = computed(() =>
  waterfall.value
    ? buildWaterfallRows(waterfall.value.spans, waterfall.value.total_duration_us)
    : [],
);

function resetState(): void {
  loadEpoch += 1;
  controller?.abort();
  controller = null;
  waterfall.value = null;
  loading.value = false;
  loadError.value = null;
  expandedSpanId.value = null;
}

async function fetchWaterfall(): Promise<void> {
  if (!props.open || !props.traceId) return;
  const targetTraceId = props.traceId;
  const wsAtStart = props.workspaceId;

  controller?.abort();
  const ctrl = new AbortController();
  controller = ctrl;
  const epoch = ++loadEpoch;

  loading.value = true;
  loadError.value = null;

  try {
    const res = await getOtelTrace(targetTraceId, ctrl.signal);
    if (
      ctrl.signal.aborted ||
      epoch !== loadEpoch ||
      props.workspaceId !== wsAtStart ||
      props.traceId !== targetTraceId
    ) {
      return;
    }
    waterfall.value = res.data ?? null;
    if (waterfall.value?.spans.length && !expandedSpanId.value) {
      expandedSpanId.value = null;
    }
  } catch (err) {
    if (isAbortError(err) || ctrl.signal.aborted || epoch !== loadEpoch) return;
    loadError.value =
      err instanceof ApiError ? err.message : 'Failed to load OpenTelemetry trace spans.';
  } finally {
    if (epoch === loadEpoch) {
      loading.value = false;
    }
  }
}

function toggleSpan(spanId: string): void {
  expandedSpanId.value = expandedSpanId.value === spanId ? null : spanId;
}

function spanTitle(span: OtelSpanDto): string {
  if (span.http_method && span.http_route) {
    return `${span.span_name} · ${span.http_method} ${span.http_route}`;
  }
  return span.span_name;
}

function formatAttributeEntries(attrs: Record<string, unknown> | null | undefined): [string, string][] {
  if (!attrs || typeof attrs !== 'object') return [];
  return Object.entries(attrs)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([key, val]) => [
      key,
      typeof val === 'string' ? val : JSON.stringify(val),
    ]);
}

function spanStatusTone(span: OtelSpanDto): 'online' | 'offline' | 'neutral' {
  if (span.status_code === 'error' || (span.http_status !== null && span.http_status >= 500)) {
    return 'offline';
  }
  if (span.status_code === 'ok') return 'online';
  return 'neutral';
}

function spanStatusLabel(span: OtelSpanDto): string {
  if (span.http_status !== null && span.http_status !== undefined) {
    return `${span.http_status}`;
  }
  return span.status_code.toUpperCase();
}

watch(
  () => [props.open, props.traceId] as const,
  ([isOpen, nextId]) => {
    resetState();
    if (isOpen && nextId) {
      void fetchWaterfall();
    }
  },
  { immediate: true },
);

watch(
  () => props.workspaceId,
  (nextWs, prevWs) => {
    if (nextWs !== prevWs) {
      resetState();
    }
  },
);

onUnmounted(() => {
  resetState();
});
</script>

<template>
  <SlideOverDrawer
    :open="open"
    :title="traceId ? `Trace ${traceId.slice(0, 16)}...` : 'Trace Waterfall'"
    :subtitle="waterfall ? `${waterfall.span_count} spans · ${formatDurationUs(waterfall.total_duration_us)} total · ${formatUtcTimestamp(waterfall.started_at)}` : undefined"
    width="min(780px, 100vw)"
    @close="emit('close')"
  >
    <div v-if="loadError" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="16" />
      <span class="err-copy">{{ loadError }}</span>
      <button type="button" class="btn btn-secondary btn-xs" @click="fetchWaterfall">
        Retry
      </button>
    </div>

    <div v-else-if="loading && !waterfall" class="wf-loading" aria-busy="true">
      Loading parent → child span waterfall from PostgreSQL 16...
    </div>

    <div v-else-if="waterfall" class="wf-stack">
      <div class="wf-meta-strip font-mono">
        <span class="inline-flex items-center gap-2">
          <span>Trace ID: {{ waterfall.trace_id }}</span>
          <CopyButton :value="waterfall.trace_id" size="xs" aria-label="Copy trace ID" />
        </span>
        <span>Total: {{ formatDurationUs(waterfall.total_duration_us) }}</span>
      </div>

      <div class="wf-axis font-mono" aria-hidden="true">
        <span>0 µs</span>
        <span>{{ formatDurationUs(Math.round(waterfall.total_duration_us / 2)) }}</span>
        <span>{{ formatDurationUs(waterfall.total_duration_us) }}</span>
      </div>

      <div class="wf-list" role="region" aria-label="Span waterfall timeline">
        <div
          v-for="row in rows"
          :key="row.span.span_id"
          class="wf-span-block"
        >
          <button
            type="button"
            class="wf-span-btn"
            :class="{ 'is-expanded': expandedSpanId === row.span.span_id }"
            :aria-expanded="expandedSpanId === row.span.span_id"
            :data-testid="`waterfall-span-${row.span.span_id}`"
            @click="toggleSpan(row.span.span_id)"
          >
            <div class="wf-label-col" :style="{ paddingLeft: `${row.depth * 14}px` }">
              <span class="wf-chevron" aria-hidden="true">
                <BaseIcon
                  :name="expandedSpanId === row.span.span_id ? 'chevron-down' : 'chevron-right'"
                  :size="13"
                />
              </span>
              <div class="wf-label-copy">
                <span class="wf-span-name truncate" :title="spanTitle(row.span)">
                  {{ spanTitle(row.span) }}
                </span>
                <span class="wf-span-sub font-mono">
                  <span>{{ row.span.service_name }}</span>
                  <StatusDot
                    :status="row.span.status_code"
                    :variant="spanStatusTone(row.span)"
                    :label="spanStatusLabel(row.span)"
                  />
                </span>
              </div>
            </div>

            <div class="wf-track-col">
              <div class="wf-track">
                <div
                  class="wf-bar"
                  :class="row.isError ? 'is-error' : 'is-accent'"
                  :data-testid="`waterfall-bar-${row.span.span_id}`"
                  :style="{ left: `${row.offsetPct}%`, width: `${row.widthPct}%` }"
                />
              </div>
            </div>

            <span class="wf-dur font-mono">
              {{ formatDurationUs(row.span.duration_us) }}
            </span>
          </button>

          <div
            v-if="expandedSpanId === row.span.span_id"
            class="wf-attr-panel"
            :data-testid="`waterfall-attrs-${row.span.span_id}`"
          >
            <div class="wf-attr-meta font-mono">
              <span>Span: {{ row.span.span_id }}</span>
              <span>Parent: {{ row.span.parent_span_id ?? 'root' }}</span>
              <span>Offset: +{{ formatDurationUs(row.span.offset_us) }}</span>
              <span>Duration: {{ formatDurationUs(row.span.duration_us) }}</span>
            </div>

            <table
              v-if="formatAttributeEntries(row.span.attributes).length > 0"
              class="wf-attr-table"
            >
              <thead>
                <tr>
                  <th scope="col">Attribute</th>
                  <th scope="col">Value</th>
                </tr>
              </thead>
              <tbody>
                <tr
                  v-for="[attrKey, attrVal] in formatAttributeEntries(row.span.attributes)"
                  :key="attrKey"
                >
                  <td class="font-mono attr-key">{{ attrKey }}</td>
                  <td class="font-mono attr-val">
                    <template v-for="(seg, idx) in splitRedactedSegments(attrVal)" :key="idx">
                      <span v-if="seg.redacted" class="redacted-chip">[REDACTED]</span>
                      <template v-else>{{ seg.text }}</template>
                    </template>
                  </td>
                </tr>
              </tbody>
            </table>
            <p v-else class="wf-no-attrs">
              No span attributes recorded.
            </p>
          </div>
        </div>
      </div>
    </div>
  </SlideOverDrawer>
</template>

<style scoped>
.err-copy {
  flex: 1;
}

.wf-loading {
  padding: 28px 12px;
  text-align: center;
  font-size: var(--text-caption);
  color: var(--text-muted);
}

.wf-stack {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.wf-meta-strip {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 8px;
  padding: 8px 12px;
  background-color: var(--surface-1);
  border: 1px solid var(--color-border-subtle);
  border-radius: var(--rounded-md);
  font-size: 11px;
  color: var(--text-secondary);
}

.wf-axis {
  display: flex;
  justify-content: space-between;
  font-size: 11px;
  color: var(--text-muted);
  padding: 0 4px;
}

.wf-list {
  border: 1px solid var(--color-border-subtle);
  border-radius: var(--rounded-md);
  background-color: var(--bg-card);
  overflow: hidden;
}

.wf-span-block {
  border-bottom: 1px solid var(--color-border-subtle);
}

.wf-span-block:last-child {
  border-bottom: 0;
}

.wf-span-btn {
  width: 100%;
  display: grid;
  grid-template-columns: minmax(180px, 1.3fr) minmax(160px, 1.4fr) 76px;
  align-items: center;
  gap: 12px;
  padding: 8px 12px;
  border: 0;
  background: transparent;
  text-align: left;
  transition: background-color 0.12s ease;
}

.wf-span-btn:hover,
.wf-span-btn.is-expanded {
  background-color: var(--bg-card-hover);
}

.wf-label-col {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  min-width: 0;
}

.wf-chevron {
  margin-top: 2px;
  color: var(--text-muted);
  flex-shrink: 0;
}

.wf-label-copy {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
}

.wf-span-name {
  font-size: var(--text-caption);
  font-weight: 600;
  color: var(--text-primary);
}

.wf-span-sub {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  font-size: 11px;
  color: var(--text-muted);
}

.wf-track-col {
  min-width: 0;
}

.wf-track {
  position: relative;
  width: 100%;
  height: 12px;
  border-radius: var(--rounded-sm);
  background-color: var(--surface-1);
  border: 1px solid var(--color-border-subtle);
  overflow: hidden;
}

.wf-bar {
  position: absolute;
  top: 1px;
  bottom: 1px;
  border-radius: 3px;
}

.wf-bar.is-accent {
  background-color: var(--color-primary);
}

.wf-bar.is-error {
  background-color: var(--color-status-offline);
}

.wf-dur {
  text-align: right;
  font-size: 11px;
  color: var(--text-secondary);
  white-space: nowrap;
}

.wf-attr-panel {
  padding: 12px 12px 12px 28px;
  background-color: var(--bg-terminal);
  border-top: 1px solid var(--color-border-subtle);
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.wf-attr-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 8px 16px;
  font-size: 11px;
  color: var(--text-muted);
}

.wf-attr-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 12px;
}

.wf-attr-table th {
  text-align: left;
  padding: 4px 8px;
  border-bottom: 1px solid var(--color-border-subtle);
  font-family: var(--font-mono);
  font-size: 11px;
  text-transform: uppercase;
  color: var(--text-muted);
}

.wf-attr-table td {
  padding: 4px 8px;
  border-bottom: 1px solid var(--color-border-subtle);
  vertical-align: top;
}

.wf-attr-table tr:last-child td {
  border-bottom: 0;
}

.attr-key {
  color: var(--text-secondary);
  white-space: nowrap;
}

.attr-val {
  color: var(--text-primary);
  word-break: break-word;
}

.wf-no-attrs {
  font-size: var(--text-caption);
  color: var(--text-muted);
}

.redacted-chip {
  display: inline-block;
  padding: 0 4px;
  margin: 0 1px;
  border-radius: var(--rounded-sm);
  background-color: var(--color-status-warning-bg);
  border: 1px solid var(--color-status-warning-border);
  color: var(--color-status-warning);
  font-size: 11px;
  font-weight: 600;
}

@media (max-width: 767.98px) {
  .wf-span-btn {
    grid-template-columns: 1fr auto;
    gap: 8px 12px;
  }

  .wf-track-col {
    grid-column: 1 / -1;
    order: 3;
  }

  .wf-attr-panel {
    padding-left: 12px;
  }
}
</style>
