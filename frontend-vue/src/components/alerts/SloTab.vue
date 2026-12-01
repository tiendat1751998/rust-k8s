<script setup lang="ts">
import { computed } from 'vue';
import type { SloSummaryDto } from '@/api/alerts';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import { formatPct } from '@/utils/format';

const props = defineProps<{
  slos: SloSummaryDto[];
  windowDays?: number | null;
  loading: boolean;
  error: string | null;
}>();

const emit = defineEmits<{
  retry: [];
}>();

const asSlo = (row: Record<string, unknown>): SloSummaryDto => row as unknown as SloSummaryDto;

const effectiveWindowDays = computed<number | null>(() => {
  const fromRow = props.slos.find(
    (s) => typeof s.window_days === 'number' && s.window_days > 0,
  )?.window_days;
  if (fromRow) return fromRow;
  return typeof props.windowDays === 'number' && props.windowDays > 0 ? props.windowDays : null;
});

const columns = computed<TableColumn[]>(() => [
  { key: 'target_id', label: 'Service / Cluster', mono: true },
  { key: 'target_pct', label: 'Target SLO', align: 'right', mono: true },
  {
    key: 'actual_pct',
    label: effectiveWindowDays.value !== null ? `${effectiveWindowDays.value}d Actual` : 'Window Actual',
    align: 'right',
    mono: true,
  },
  { key: 'budget', label: 'Error Budget Remaining' },
  { key: 'status', label: 'Status' },
]);

const emptyDescription = computed(() =>
  effectiveWindowDays.value !== null
    ? `Enroll nodes or register clusters to measure ${effectiveWindowDays.value}-day availability rollups.`
    : 'Enroll nodes or register clusters to measure rolling availability rollups.',
);

function hasMeasuredSamples(slo: SloSummaryDto): boolean {
  return slo.measured_samples > 0 && slo.actual_pct !== null;
}

function budgetWidthPct(slo: SloSummaryDto): number {
  if (!hasMeasuredSamples(slo) || slo.error_budget_remaining_pct === null) return 0;
  return Math.min(100, Math.max(0, slo.error_budget_remaining_pct));
}

function sloStatusProps(slo: SloSummaryDto): { status: string; label: string } {
  if (!hasMeasuredSamples(slo)) return { status: 'neutral', label: 'No Samples' };
  const budget = slo.error_budget_remaining_pct ?? 0;
  if (budget <= 0) return { status: 'exhausted', label: 'Exhausted' };
  if (budget < 50 || (slo.actual_pct ?? 100) < slo.target_pct) {
    return { status: 'burning', label: 'Burning' };
  }
  return { status: 'healthy', label: 'Healthy' };
}
</script>

<template>
  <OperationalTable
    :columns="columns"
    :rows="(slos as unknown as Record<string, unknown>[])"
    row-key="target_id"
    :loading="loading"
    :error="error"
    empty-title="No SLO targets measured"
    :empty-description="emptyDescription"
    @retry="emit('retry')"
  >
    <template #cell-target_id="{ row }">
      <div class="target-cell">
        <span class="font-semibold">{{ asSlo(row).target_id === 'workspace' ? 'Workspace Fleet' : asSlo(row).target_id }}</span>
        <span class="sub-copy">{{ asSlo(row).measured_samples }} samples</span>
      </div>
    </template>

    <template #cell-target_pct="{ row }">{{ formatPct(asSlo(row).target_pct, 1, 3) }}</template>

    <template #cell-actual_pct="{ row }">
      {{ hasMeasuredSamples(asSlo(row)) ? formatPct(asSlo(row).actual_pct, 1, 3) : '--' }}
    </template>

    <template #cell-budget="{ row }">
      <div v-if="hasMeasuredSamples(asSlo(row)) && asSlo(row).error_budget_remaining_pct !== null" class="budget-wrap">
        <div class="budget-track" aria-hidden="true">
          <div
            class="budget-fill"
            :class="{
              'is-warn': (asSlo(row).error_budget_remaining_pct ?? 0) < 50,
              'is-danger': (asSlo(row).error_budget_remaining_pct ?? 0) <= 0,
            }"
            :style="{ width: `${budgetWidthPct(asSlo(row))}%` }"
          />
        </div>
        <span class="font-mono">{{ formatPct(asSlo(row).error_budget_remaining_pct, 1, 1) }}</span>
      </div>
      <span v-else class="font-mono">--</span>
    </template>

    <template #cell-status="{ row }">
      <StatusDot :status="sloStatusProps(asSlo(row)).status" :label="sloStatusProps(asSlo(row)).label" />
    </template>
  </OperationalTable>
</template>

<style scoped>
.target-cell { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.sub-copy { font-size: 11px; color: var(--text-muted); }
.budget-wrap { display: inline-flex; align-items: center; gap: 10px; max-width: 100%; flex-wrap: wrap; }
.budget-track {
  width: 96px;
  height: 6px;
  border-radius: 999px;
  background-color: var(--color-surface-inset);
  border: 1px solid var(--color-border-subtle);
  overflow: hidden;
  flex-shrink: 0;
}
.budget-fill { height: 100%; background-color: var(--color-status-online); }
.budget-fill.is-warn { background-color: var(--color-status-warning); }
.budget-fill.is-danger { background-color: var(--color-status-offline); }
</style>
