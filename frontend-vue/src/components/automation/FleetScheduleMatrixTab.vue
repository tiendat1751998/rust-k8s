<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import type { RouteLocationRaw } from 'vue-router';
import {
  SCHEDULE_SOURCE_KIND,
  fetchFleetScheduleMatrix,
  type FleetScheduleItemDto,
  type FleetScheduleMatrixResponse,
  type ScheduleSourceKind,
} from '@/api/observabilityDash';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CompactSummaryStrip, { type SummaryStripItem } from '@/components/common/CompactSummaryStrip.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import { capitalizeLabel, formatRelativeTime, formatUtcTimestamp, isAbortError } from '@/utils/format';

const FILTER_ALL = 'all' as const;
type ScheduleKindFilter = typeof FILTER_ALL | ScheduleSourceKind;

const KIND_META: Record<
  ScheduleSourceKind,
  { label: string; badgeClass: string; countKey: keyof FleetScheduleMatrixResponse['counts'] }
> = {
  [SCHEDULE_SOURCE_KIND.BACKUP_POLICY]: {
    label: 'Backup Policies',
    badgeClass: 'badge-sky',
    countKey: 'backup_policy',
  },
  [SCHEDULE_SOURCE_KIND.CRON_PLAYBOOK]: {
    label: 'Cron Playbooks',
    badgeClass: 'badge-teal',
    countKey: 'cron_playbook',
  },
  [SCHEDULE_SOURCE_KIND.UPTIME_PROBE]: {
    label: 'Uptime Probes',
    badgeClass: 'badge-emerald',
    countKey: 'uptime_probe',
  },
  [SCHEDULE_SOURCE_KIND.HOST_CRON]: {
    label: 'Host Crons',
    badgeClass: 'badge-amber',
    countKey: 'host_cron',
  },
};

const STATUS_DOT_MAP: Record<string, string> = {
  succeeded: 'online',
  ok: 'online',
  up: 'online',
  healthy: 'online',
  running: 'warning',
  pending: 'warning',
  degraded: 'warning',
  failed: 'offline',
  error: 'offline',
  down: 'offline',
};

const props = defineProps<{
  workspaceId: string;
}>();

const loading = ref<boolean>(true);
const errorMessage = ref<string | null>(null);
const matrix = ref<FleetScheduleMatrixResponse | null>(null);
const kindFilter = ref<ScheduleKindFilter>(FILTER_ALL);
const search = ref<string>('');

let controller: AbortController | null = null;

const asItem = (row: Record<string, unknown>): FleetScheduleItemDto =>
  row as unknown as FleetScheduleItemDto;

const visibleKinds = computed<ScheduleSourceKind[]>(() => matrix.value?.visible_kinds ?? []);

const filterOptions = computed<Array<{ id: ScheduleKindFilter; label: string; count: number }>>(() => {
  const counts = matrix.value?.counts;
  const opts: Array<{ id: ScheduleKindFilter; label: string; count: number }> = [
    { id: FILTER_ALL, label: 'All', count: counts?.total ?? 0 },
  ];
  for (const kind of visibleKinds.value) {
    const meta = KIND_META[kind];
    if (meta) {
      opts.push({ id: kind, label: meta.label, count: counts?.[meta.countKey] ?? 0 });
    }
  }
  return opts;
});

watch(visibleKinds, (kinds) => {
  if (kindFilter.value !== FILTER_ALL && !kinds.includes(kindFilter.value)) {
    kindFilter.value = FILTER_ALL;
  }
});

const filteredItems = computed<FleetScheduleItemDto[]>(() => {
  const items = matrix.value?.items ?? [];
  const q = search.value.trim().toLowerCase();
  return items.filter((item) => {
    if (kindFilter.value !== FILTER_ALL && item.source_kind !== kindFilter.value) return false;
    if (!q) return true;
    return (
      item.name.toLowerCase().includes(q) ||
      item.schedule_expr.toLowerCase().includes(q) ||
      (item.hostname ?? '').toLowerCase().includes(q) ||
      (item.detail ?? '').toLowerCase().includes(q) ||
      (item.last_status ?? '').toLowerCase().includes(q)
    );
  });
});

const summaryItems = computed<SummaryStripItem[]>(() => {
  const c = matrix.value?.counts;
  const enabledCount = (matrix.value?.items ?? []).filter((i) => i.enabled).length;
  return [
    {
      key: 'total',
      label: 'Scheduled Jobs',
      value: c?.total ?? 0,
      tone: 'neutral',
      accent: 'sky',
      icon: 'lucide:clock',
      subtitle: `${enabledCount} enabled`,
    },
    {
      key: 'backups',
      label: 'Backup Policies',
      value: c?.backup_policy ?? 0,
      tone: 'neutral',
      accent: 'teal',
      icon: 'database',
    },
    {
      key: 'playbooks',
      label: 'Cron Playbooks',
      value: c?.cron_playbook ?? 0,
      tone: 'neutral',
      accent: 'emerald',
      icon: 'zap',
    },
    {
      key: 'probes',
      label: 'Probes & Host Crons',
      value: (c?.uptime_probe ?? 0) + (c?.host_cron ?? 0),
      tone: 'neutral',
      accent: 'amber',
      icon: 'activity',
      subtitle: `${c?.uptime_probe ?? 0} probes · ${c?.host_cron ?? 0} host crons`,
    },
  ];
});

const columns: TableColumn[] = [
  { key: 'name', label: 'Schedule Name', sortable: true },
  { key: 'source_kind', label: 'Source', sortable: true },
  { key: 'schedule_expr', label: 'Expression', mono: true, sortable: true },
  { key: 'hostname', label: 'Target Node', mono: true, sortable: true },
  { key: 'enabled', label: 'State', sortable: true },
  { key: 'next_run_at', label: 'Next Run', mono: true, sortable: true },
  { key: 'last_status', label: 'Last Run', mono: true },
  { key: 'actions', label: 'Open', align: 'right' },
];

function kindLabel(sourceKind: ScheduleSourceKind): string {
  return KIND_META[sourceKind]?.label ?? capitalizeLabel(sourceKind);
}

function kindBadgeClass(sourceKind: ScheduleSourceKind): string {
  return KIND_META[sourceKind]?.badgeClass ?? 'badge-neutral';
}

function resolveLastStatusTone(raw: string | null): string {
  if (!raw) return 'neutral';
  return STATUS_DOT_MAP[raw.trim().toLowerCase()] ?? 'neutral';
}

function resolveDeepLink(item: FleetScheduleItemDto): RouteLocationRaw {
  if (item.source_kind === SCHEDULE_SOURCE_KIND.BACKUP_POLICY) {
    return { path: '/backups', query: { tab: 'policies' } };
  }
  if (item.source_kind === SCHEDULE_SOURCE_KIND.CRON_PLAYBOOK) {
    return { path: '/automation', query: { tab: 'playbooks' } };
  }
  if (item.source_kind === SCHEDULE_SOURCE_KIND.UPTIME_PROBE) {
    return { path: '/alerts', query: { tab: 'slo' } };
  }
  return item.node_id
    ? { path: '/hosts', query: { tab: 'sysops', node: item.node_id, panel: 'schedules' } }
    : { path: '/hosts', query: { tab: 'sysops', panel: 'schedules' } };
}

async function refresh(): Promise<void> {
  controller?.abort();
  const ctrl = new AbortController();
  controller = ctrl;
  loading.value = true;
  errorMessage.value = null;
  try {
    const res = await fetchFleetScheduleMatrix(ctrl.signal);
    if (controller !== ctrl || ctrl.signal.aborted) return;
    matrix.value = res.data;
  } catch (err) {
    if (isAbortError(err) || controller !== ctrl) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to load fleet schedule matrix.';
  } finally {
    if (controller === ctrl) {
      controller = null;
      loading.value = false;
    }
  }
}

function clearFilters(): void {
  kindFilter.value = FILTER_ALL;
  search.value = '';
}

watch(
  () => props.workspaceId,
  () => {
    matrix.value = null;
    kindFilter.value = FILTER_ALL;
    void refresh();
  },
  { immediate: true },
);

onUnmounted(() => {
  controller?.abort();
  controller = null;
});

defineExpose({ refresh });
</script>

<template>
  <div class="schedule-matrix-tab" data-testid="fleet-schedule-matrix-tab">
    <CompactSummaryStrip :items="summaryItems" />

    <div v-if="matrix?.truncated" class="warn-banner" role="status" data-testid="schedule-matrix-truncated">
      <BaseIcon name="alert-triangle" :size="15" />
      <span>Schedule matrix results were truncated at server bounds. Narrow filters or inspect the source view directly.</span>
    </div>

    <div v-if="errorMessage" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="15" />
      <span class="flex-1">{{ errorMessage }}</span>
      <button type="button" class="btn btn-secondary btn-xs" @click="refresh">Retry</button>
    </div>

    <FilterToolbar v-model:search="search" search-placeholder="Search schedules, cron expressions, or hosts...">
      <template #filters>
        <div class="segmented-control" role="group" aria-label="Schedule source kind filter">
          <button
            v-for="opt in filterOptions"
            :key="opt.id"
            type="button"
            class="segmented-btn"
            :class="{ 'is-active': kindFilter === opt.id }"
            :aria-pressed="kindFilter === opt.id"
            :data-testid="`schedule-kind-${opt.id}`"
            @click="kindFilter = opt.id"
          >
            {{ opt.label }} ({{ opt.count }})
          </button>
        </div>
      </template>
    </FilterToolbar>

    <OperationalTable
      :columns="columns"
      :rows="(filteredItems as unknown as Record<string, unknown>[])"
      row-key="id"
      :loading="loading"
      :error="errorMessage"
      @retry="refresh"
    >
      <template #empty>
        <EmptyState
          icon="lucide:clock"
          title="No scheduled jobs match"
          :description="
            kindFilter !== FILTER_ALL || search.trim()
              ? 'No scheduled entries match active filters.'
              : 'Configure backup policies, cron playbooks, uptime probes, or managed host crons to populate the matrix.'
          "
        >
          <template v-if="kindFilter !== FILTER_ALL || search.trim()" #actions>
            <button type="button" class="btn btn-secondary btn-xs" @click="clearFilters">Reset Filters</button>
          </template>
        </EmptyState>
      </template>

      <template #cell-name="{ row }">
        <div class="cell-col">
          <span class="font-semibold">{{ asItem(row).name }}</span>
          <span v-if="asItem(row).detail" class="sub-copy font-mono truncate">{{ asItem(row).detail }}</span>
        </div>
      </template>

      <template #cell-source_kind="{ row }">
        <span class="badge font-mono" :class="kindBadgeClass(asItem(row).source_kind)">
          {{ kindLabel(asItem(row).source_kind) }}
        </span>
      </template>

      <template #cell-schedule_expr="{ row }">{{ asItem(row).schedule_expr }}</template>

      <template #cell-hostname="{ row }">
        {{ asItem(row).hostname ?? 'Workspace' }}
      </template>

      <template #cell-enabled="{ row }">
        <span class="badge font-mono" :class="asItem(row).enabled ? 'badge-emerald' : 'badge-neutral'">
          {{ asItem(row).enabled ? 'Enabled' : 'Paused' }}
        </span>
      </template>

      <template #cell-next_run_at="{ row }">
        <span :title="formatUtcTimestamp(asItem(row).next_run_at)">
          {{ formatRelativeTime(asItem(row).next_run_at) }}
        </span>
      </template>

      <template #cell-last_status="{ row }">
        <div class="last-run-cell">
          <StatusDot
            :status="resolveLastStatusTone(asItem(row).last_status)"
            :label="asItem(row).last_status ? capitalizeLabel(asItem(row).last_status) : 'Never'"
          />
          <span v-if="asItem(row).last_run_at" class="sub-copy font-mono">
            {{ formatRelativeTime(asItem(row).last_run_at) }}
          </span>
        </div>
      </template>

      <template #cell-actions="{ row }">
        <router-link :to="resolveDeepLink(asItem(row))" class="btn btn-ghost btn-xs">
          <span>Inspect</span>
          <BaseIcon name="arrow-right" :size="12" />
        </router-link>
      </template>

      <template #mobile-card="{ row }">
        <div class="m-head">
          <span class="font-semibold truncate">{{ asItem(row).name }}</span>
          <span class="badge font-mono" :class="kindBadgeClass(asItem(row).source_kind)">
            {{ kindLabel(asItem(row).source_kind) }}
          </span>
        </div>
        <div class="sub-copy font-mono">
          {{ asItem(row).schedule_expr }} · {{ asItem(row).hostname ?? 'Workspace' }}
        </div>
        <div class="m-foot">
          <StatusDot
            :status="resolveLastStatusTone(asItem(row).last_status)"
            :label="asItem(row).last_status ? capitalizeLabel(asItem(row).last_status) : 'Never'"
          />
          <router-link :to="resolveDeepLink(asItem(row))" class="btn btn-secondary btn-xs">Open</router-link>
        </div>
      </template>
    </OperationalTable>
  </div>
</template>

<style scoped>
.schedule-matrix-tab { display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.warn-banner { display: flex; align-items: center; gap: 8px; padding: 8px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border); color: var(--color-status-warning); font-size: var(--text-caption); }
.cell-col { display: flex; flex-direction: column; gap: 2px; max-width: 320px; min-width: 0; }
.last-run-cell { display: flex; flex-direction: column; gap: 2px; }
.sub-copy { font-size: 11px; color: var(--text-muted); }
.m-head, .m-foot { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
</style>
