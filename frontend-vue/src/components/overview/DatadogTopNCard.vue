<script lang="ts">
export const TOP_N_METRIC = {
  CPU: 'cpu',
  MEM: 'mem',
  DISK: 'disk',
  NET: 'net',
} as const;

export type TopNMetric = (typeof TOP_N_METRIC)[keyof typeof TOP_N_METRIC];

const MAX_DISPLAY_ROWS = 10;
</script>

<script setup lang="ts">
import { computed, ref } from 'vue';
import type { FleetTopNodesDto, TopNodeMetricEntry } from '@/api/telemetry';
import EmptyState from '@/components/common/EmptyState.vue';
import { formatPct, formatRateBytes, runtimeBadgeClass, runtimeLabel } from '@/utils/format';

const MIN_VISIBLE_BAR_PCT = 2;
const WARN_PCT_THRESHOLD = 70;
const DANGER_PCT_THRESHOLD = 90;

const NODE_STATUS = {
  ONLINE: 'online',
  DEGRADED: 'degraded',
  OFFLINE: 'offline',
} as const;

const METRIC_TABS: ReadonlyArray<{ id: TopNMetric; label: string }> = [
  { id: TOP_N_METRIC.CPU, label: 'CPU' },
  { id: TOP_N_METRIC.MEM, label: 'Mem' },
  { id: TOP_N_METRIC.DISK, label: 'Disk' },
  { id: TOP_N_METRIC.NET, label: 'Net' },
];

const props = withDefaults(
  defineProps<{
    topNodes?: FleetTopNodesDto | null;
    loading?: boolean;
    maxRows?: number;
  }>(),
  {
    topNodes: null,
    loading: false,
    maxRows: MAX_DISPLAY_ROWS,
  },
);

const emit = defineEmits<{
  inspect: [nodeId: string];
}>();

const activeMetric = ref<TopNMetric>(TOP_N_METRIC.CPU);

const rowLimit = computed(() => Math.min(MAX_DISPLAY_ROWS, Math.max(1, Math.trunc(props.maxRows))));

const activeEntries = computed<TopNodeMetricEntry[]>(() => {
  const src = props.topNodes;
  if (!src) return [];
  let list: TopNodeMetricEntry[];
  if (activeMetric.value === TOP_N_METRIC.MEM) {
    list = src.mem_pct ?? [];
  } else if (activeMetric.value === TOP_N_METRIC.DISK) {
    list = src.disk_pct ?? [];
  } else if (activeMetric.value === TOP_N_METRIC.NET) {
    list = src.net_bytes_sec ?? [];
  } else {
    list = src.cpu_pct ?? [];
  }
  return list.filter((item) => Number.isFinite(item.value)).slice(0, rowLimit.value);
});

const netMaxValue = computed<number>(() => {
  let max = 0;
  for (const row of activeEntries.value) {
    if (row.value > max) max = row.value;
  }
  return max > 0 ? max : 1;
});

function barWidthPct(entry: TopNodeMetricEntry): number {
  const raw = Math.max(0, entry.value);
  if (raw === 0) return 0;
  const pct =
    activeMetric.value === TOP_N_METRIC.NET
      ? (raw / netMaxValue.value) * 100
      : Math.min(100, raw);
  return Number(Math.min(100, Math.max(MIN_VISIBLE_BAR_PCT, pct)).toFixed(1));
}

function barToneClass(entry: TopNodeMetricEntry): string {
  if (activeMetric.value === TOP_N_METRIC.NET) return 'tone-teal';
  if (entry.value >= DANGER_PCT_THRESHOLD) return 'tone-danger';
  if (entry.value >= WARN_PCT_THRESHOLD) return 'tone-warning';
  if (activeMetric.value === TOP_N_METRIC.MEM) return 'tone-emerald';
  if (activeMetric.value === TOP_N_METRIC.DISK) return 'tone-teal';
  return 'tone-sky';
}

function statusDotClass(status: string): string {
  if (status === NODE_STATUS.ONLINE) return 'dot-success';
  if (status === NODE_STATUS.DEGRADED) return 'dot-warning';
  if (status === NODE_STATUS.OFFLINE) return 'dot-danger';
  return 'dot-neutral';
}

function formatMetricValue(value: number): string {
  return activeMetric.value === TOP_N_METRIC.NET
    ? formatRateBytes(value)
    : formatPct(value, 1);
}
</script>

<template>
  <section class="card topn-card" aria-label="Top Fleet Consumers" data-testid="datadog-topn-card">
    <header class="topn-head">
      <div class="topn-title-row">
        <h2 class="topn-title">Top Nodes by Saturation</h2>
        <span class="badge badge-neutral font-mono tabular-nums">
          Top {{ activeEntries.length }}
        </span>
      </div>

      <div class="segmented-control" role="tablist" aria-label="Top-N metric ranking">
        <button
          v-for="tab in METRIC_TABS"
          :key="tab.id"
          type="button"
          role="tab"
          class="segmented-btn font-mono"
          :class="{ 'is-active': activeMetric === tab.id }"
          :aria-selected="activeMetric === tab.id"
          :data-testid="`topn-metric-${tab.id}`"
          @click="activeMetric = tab.id"
        >
          {{ tab.label }}
        </button>
      </div>
    </header>

    <div class="topn-body">
      <div v-if="loading && activeEntries.length === 0" class="topn-skeletons" aria-busy="true">
        <USkeleton
          v-for="n in 4"
          :key="n"
          class="h-10 w-full rounded-md bg-[var(--bg-tonal-subtle)]"
        />
      </div>

      <EmptyState
        v-else-if="activeEntries.length === 0"
        compact
        icon="activity"
        title="No top-node rankings yet"
        description="Awaiting fleet telemetry rollup samples for this time range."
      />

      <ul v-else class="topn-list">
        <li v-for="(entry, idx) in activeEntries" :key="entry.node_id">
          <button
            type="button"
            class="topn-row"
            :data-testid="`topn-row-${entry.node_id}`"
            :aria-label="`Inspect ${entry.hostname}: ${formatMetricValue(entry.value)}`"
            @click="emit('inspect', entry.node_id)"
          >
            <div class="topn-row-meta">
              <span class="topn-identity">
                <span class="topn-rank font-mono tabular-nums">#{{ idx + 1 }}</span>
                <span class="status-dot-6px" :class="statusDotClass(entry.status)" aria-hidden="true" />
                <span class="topn-host truncate">{{ entry.hostname }}</span>
                <span class="badge font-mono topn-rt" :class="runtimeBadgeClass(entry.runtime_kind)">
                  {{ runtimeLabel(entry.runtime_kind) }}
                </span>
              </span>
              <span class="topn-val-group font-mono tabular-nums">
                <strong class="topn-val">{{ formatMetricValue(entry.value) }}</strong>
                <span v-if="entry.max_value !== null && Number.isFinite(entry.max_value)" class="topn-peak">
                  pk {{ formatMetricValue(entry.max_value) }}
                </span>
              </span>
            </div>

            <div class="topn-track" aria-hidden="true">
              <div
                class="topn-fill"
                :class="barToneClass(entry)"
                :style="{ width: `${barWidthPct(entry)}%` }"
              />
            </div>
          </button>
        </li>
      </ul>
    </div>
  </section>
</template>

<style scoped>
.topn-card { padding: 0; border-radius: var(--rounded-xl); overflow: hidden; display: flex; flex-direction: column; min-width: 0; }
.topn-head { display: flex; align-items: center; justify-content: space-between; gap: 8px 12px; flex-wrap: wrap; padding: 12px 16px; background-color: var(--surface-1); border-bottom: 1px solid var(--color-border-subtle); }
.topn-title-row { display: inline-flex; align-items: center; gap: 8px; min-width: 0; }
.topn-title { font-size: var(--text-body-sm); font-weight: 600; color: var(--text-primary); }
.topn-body { padding: 12px 16px; flex: 1; min-width: 0; }
.topn-skeletons, .topn-list { display: flex; flex-direction: column; gap: 8px; }
.topn-list { list-style: none; margin: 0; padding: 0; }
.topn-row {
  width: 100%; display: flex; flex-direction: column; gap: 6px; padding: 8px 10px;
  border-radius: var(--rounded-md); border: 1px solid var(--color-border-subtle);
  background-color: var(--surface-1); text-align: left; cursor: pointer; min-width: 0;
  transition: border-color 0.14s ease, background-color 0.14s ease;
}
.topn-row:hover { border-color: var(--border-interactive-hover); background-color: var(--bg-card-hover); }
.topn-row:focus-visible { outline: var(--focus-ring-width) solid var(--focus-ring); outline-offset: 2px; }
.topn-row-meta { display: flex; align-items: center; justify-content: space-between; gap: 8px; min-width: 0; }
.topn-identity { display: inline-flex; align-items: center; gap: 6px; min-width: 0; flex: 1 1 0%; }
.topn-rank { font-size: 10.5px; color: var(--text-muted); min-width: 22px; flex-shrink: 0; }
.topn-host { font-size: var(--text-caption); font-weight: 600; color: var(--text-primary); min-width: 0; }
.topn-rt { flex-shrink: 0; height: 18px; padding: 0 5px; font-size: 9.5px; }
.topn-val-group { display: inline-flex; align-items: baseline; gap: 6px; flex-shrink: 0; }
.topn-val { font-size: 12px; font-weight: 600; color: var(--text-primary); }
.topn-peak { font-size: 10px; color: var(--text-muted); }
.topn-track { width: 100%; height: 7px; border-radius: 999px; background-color: var(--bg-meter-track); border: 1px solid var(--border-meter-track); overflow: hidden; }
.topn-fill { height: 100%; border-radius: 999px; transition: width 0.2s ease; }
.topn-fill.tone-sky { background: var(--fill-meter-sky); }
.topn-fill.tone-emerald { background: var(--fill-meter-emerald); }
.topn-fill.tone-teal { background: var(--fill-meter-teal); }
.topn-fill.tone-warning { background: var(--fill-meter-warning); }
.topn-fill.tone-danger { background: var(--fill-meter-danger); }
@media (prefers-reduced-motion: reduce) { .topn-fill { transition: none; } }
@media (max-width: 767.98px) { .topn-row { min-height: 44px; } }
</style>
