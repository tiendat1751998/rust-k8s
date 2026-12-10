<script setup lang="ts">
import { computed } from 'vue';
import type { SloSummaryDto } from '@/api/alerts';
import EmptyState from '@/components/common/EmptyState.vue';
import MetricBar, { type MetricBarTone } from '@/components/common/MetricBar.vue';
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
    ? `Measure ${effectiveWindowDays.value}-day fleet availability rollups.`
    : 'Measure rolling fleet availability rollups.',
);

function hasMeasuredSamples(slo: SloSummaryDto): boolean {
  return slo.measured_samples > 0 && slo.actual_pct !== null;
}

function budgetWidthPct(slo: SloSummaryDto): number {
  if (!hasMeasuredSamples(slo) || slo.error_budget_remaining_pct === null) return 0;
  return Math.min(100, Math.max(0, slo.error_budget_remaining_pct));
}

function budgetTone(slo: SloSummaryDto): MetricBarTone {
  const budget = slo.error_budget_remaining_pct ?? 0;
  if (budget <= 0) return 'danger';
  if (budget < 50 || (slo.actual_pct ?? 100) < slo.target_pct) return 'warning';
  return 'emerald';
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
    @retry="emit('retry')"
  >
    <template #empty>
      <EmptyState
        icon="activity"
        title="No SLO targets measured"
        :description="emptyDescription"
      />
    </template>
    <template #cell-target_id="{ row }">
      <div class="target-cell">
        <span class="font-semibold">{{ asSlo(row).target_id === 'workspace' ? 'Workspace Fleet' : asSlo(row).target_id }}</span>
        <span class="sub-copy tabular-nums">{{ asSlo(row).measured_samples.toLocaleString('en-US') }} samples · {{ effectiveWindowDays !== null ? `${effectiveWindowDays}-day` : 'rolling' }}</span>
      </div>
    </template>

    <template #cell-target_pct="{ row }">{{ formatPct(asSlo(row).target_pct, 1, 3) }}</template>

    <template #cell-actual_pct="{ row }">
      {{ hasMeasuredSamples(asSlo(row)) ? formatPct(asSlo(row).actual_pct, 1, 3) : '--' }}
    </template>

    <template #cell-budget="{ row }">
      <div v-if="hasMeasuredSamples(asSlo(row)) && asSlo(row).error_budget_remaining_pct !== null" class="budget-wrap">
        <div class="budget-meter">
          <MetricBar
            :value="budgetWidthPct(asSlo(row))"
            :label="`Error budget remaining for ${asSlo(row).target_id}`"
            :tone="budgetTone(asSlo(row))"
            :segments="10"
            :show-value="false"
          />
        </div>
        <span class="font-mono tabular-nums">{{ formatPct(asSlo(row).error_budget_remaining_pct, 1, 1) }}</span>
      </div>
      <span v-else class="font-mono">--</span>
    </template>

    <template #cell-status="{ row }">
      <StatusDot :status="sloStatusProps(asSlo(row)).status" :label="sloStatusProps(asSlo(row)).label" />
    </template>
  </OperationalTable>
</template>

<style scoped>
.target-cell { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
.sub-copy { font-size: 11px; color: var(--text-muted); }
.budget-wrap { display: inline-flex; align-items: center; gap: 12px; max-width: 100%; flex-wrap: wrap; }
.budget-meter { width: 104px; max-width: 100%; flex-shrink: 0; }
</style>
