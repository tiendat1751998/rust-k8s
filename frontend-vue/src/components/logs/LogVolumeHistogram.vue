<script setup lang="ts">
import { computed } from 'vue';
import type { LogHistogramBucket } from '@/api/logs';
import EmptyState from '@/components/common/EmptyState.vue';
import { formatTimeHms } from '@/utils/format';

const props = defineProps<{
  buckets: LogHistogramBucket[];
  nodeSelected: boolean;
}>();

const maxTotal = computed(() => {
  let max = 1;
  for (const b of props.buckets) {
    const sum = b.error_count + b.warn_count + b.info_count;
    if (sum > max) max = sum;
  }
  return max;
});

function barHeightPct(count: number): string {
  return `${Math.round((count / maxTotal.value) * 100)}%`;
}
</script>

<template>
  <section class="card histogram-card" aria-label="Log volume histogram">
    <div class="hist-header">
      <span class="hist-title font-mono">LOG VOLUME (1H / 1M BUCKETS)</span>
      <div class="hist-legend font-mono">
        <span class="legend-item"><span class="status-dot-6px dot-danger" /> Error</span>
        <span class="legend-item"><span class="status-dot-6px dot-warning" /> Warn</span>
        <span class="legend-item"><span class="status-dot-6px dot-info" /> Info</span>
      </div>
    </div>

    <div v-if="!nodeSelected" class="hist-body">
      <EmptyState
        compact
        icon="activity"
        title="Select a single node"
        description="Select a single node to inspect log buckets."
      />
    </div>
    <div v-else-if="buckets.length === 0" class="hist-body">
      <EmptyState
        compact
        icon="activity"
        title="No histogram samples"
        description="No histogram samples in the current window."
      />
    </div>
    <div v-else class="hist-bars" role="img" aria-label="Stacked error, warning, and info log bars">
      <div
        v-for="b in buckets.slice(-60)"
        :key="b.bucket_at"
        class="hist-col"
        :title="`${formatTimeHms(b.bucket_at)} — ERR:${b.error_count} WARN:${b.warn_count} INFO:${b.info_count}`"
      >
        <div class="bar-seg bar-info" :style="{ height: barHeightPct(b.info_count) }" />
        <div class="bar-seg bar-warn" :style="{ height: barHeightPct(b.warn_count) }" />
        <div class="bar-seg bar-err" :style="{ height: barHeightPct(b.error_count) }" />
      </div>
    </div>
  </section>
</template>

<style scoped>
.histogram-card {
  padding: 0;
  border-radius: var(--rounded-xl);
  box-shadow: var(--shadow-card-specular);
  overflow: hidden;
  display: flex;
  flex-direction: column;
}

.hist-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
  padding: 8px 12px;
  background-color: var(--surface-1);
  border-bottom: 1px solid var(--color-border-subtle);
}

.hist-title {
  font-size: 11px;
  font-weight: 600;
  letter-spacing: 0.05em;
  color: var(--text-muted);
}

.hist-legend {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 11px;
  color: var(--text-secondary);
}

.legend-item {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 2px 8px;
  border-radius: 999px;
  background-color: var(--bg-tonal-subtle);
}

.hist-body {
  padding: 8px 12px 12px;
}

.hist-bars {
  height: 60px;
  display: flex;
  align-items: flex-end;
  gap: 2px;
  padding: 8px 12px;
  border-bottom: 1px solid var(--chart-grid);
}

.hist-col {
  flex: 1;
  height: 100%;
  display: flex;
  flex-direction: column;
  justify-content: flex-end;
  min-width: 3px;
}

.bar-seg {
  width: 100%;
  min-height: 0;
}

.dot-info,
.bar-info { background-color: var(--chart-cpu); }
.bar-err { background-color: var(--color-status-offline); }
.bar-warn { background-color: var(--color-status-warning); }
</style>
