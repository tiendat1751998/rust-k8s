<script setup lang="ts">
import { computed, ref } from 'vue';
import {
  MAINTENANCE_SCOPE_KIND,
  MAINTENANCE_SOURCE_KIND,
  deleteMaintenanceWindow,
  isMaintenanceWindowUserEditable,
  maintenanceScopeLabel,
  maintenanceSourceLabel,
  type MaintenanceWindowDto,
} from '@/api/alertMaintenance';
import { formatIncidentDuration } from '@/api/alerts';
import BaseIcon from '@/components/common/BaseIcon.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import { formatRelativeTime, formatUtcTimestamp } from '@/utils/format';

const props = withDefaults(
  defineProps<{
    windows: MaintenanceWindowDto[];
    loading: boolean;
    error: string | null;
    canWrite: boolean;
    activeOnly: boolean;
    targetLabels?: Map<string, string>;
  }>(),
  {
    targetLabels: () => new Map<string, string>(),
  },
);

const emit = defineEmits<{
  'update:activeOnly': [val: boolean];
  create: [];
  edit: [win: MaintenanceWindowDto];
  cancelled: [id: string];
  retry: [];
}>();

const busyCancelId = ref<string | null>(null);
const localError = ref<string | null>(null);

const asWin = (row: Record<string, unknown>): MaintenanceWindowDto =>
  row as unknown as MaintenanceWindowDto;

const columns: TableColumn[] = [
  { key: 'name', label: 'Maintenance Window' },
  { key: 'scope', label: 'Scope' },
  { key: 'source', label: 'Source' },
  { key: 'timing', label: 'Schedule / Timing', mono: true },
  { key: 'status', label: 'Status' },
  { key: 'actions', label: 'Actions', align: 'right' },
];

const activeCount = computed(() => props.windows.filter((w) => w.active).length);
const scheduledCount = computed(
  () =>
    props.windows.filter(
      (w) => w.source_kind === MAINTENANCE_SOURCE_KIND.SCHEDULED && w.cancelled_at === null,
    ).length,
);

function scopeDisplay(win: MaintenanceWindowDto): string {
  const base = maintenanceScopeLabel(win.scope_kind);
  if (win.scope_kind === MAINTENANCE_SCOPE_KIND.WORKSPACE || !win.scope_target_id) {
    return base;
  }
  const label = props.targetLabels.get(win.scope_target_id) ?? win.scope_target_id.slice(0, 8);
  return `${base}: ${label}`;
}

function sourceBadgeClass(win: MaintenanceWindowDto): string {
  switch (win.source_kind) {
    case MAINTENANCE_SOURCE_KIND.SCHEDULED:
      return 'badge-sky';
    case MAINTENANCE_SOURCE_KIND.AUTO_DEPLOY:
    case MAINTENANCE_SOURCE_KIND.AUTO_DRAIN:
      return 'badge-amber';
    default:
      return 'badge-neutral';
  }
}

function windowStatus(win: MaintenanceWindowDto): { label: string; cls: string } {
  if (win.cancelled_at) return { label: 'Cancelled', cls: 'badge-neutral' };
  if (win.active) return { label: 'Active', cls: 'badge-amber' };
  if (win.source_kind === MAINTENANCE_SOURCE_KIND.SCHEDULED) {
    return { label: 'Scheduled', cls: 'badge-sky' };
  }
  const endsMs = win.ends_at ? Date.parse(win.ends_at) : Number.NaN;
  if (!Number.isNaN(endsMs) && endsMs <= Date.now()) {
    return { label: 'Completed', cls: 'badge-neutral' };
  }
  return { label: 'Upcoming', cls: 'badge-emerald' };
}

async function handleCancel(win: MaintenanceWindowDto): Promise<void> {
  if (!props.canWrite || win.cancelled_at !== null || busyCancelId.value === win.id) return;
  busyCancelId.value = win.id;
  localError.value = null;
  try {
    await deleteMaintenanceWindow(win.id);
    emit('cancelled', win.id);
  } catch (err) {
    localError.value = err instanceof Error ? err.message : 'Failed to cancel maintenance window.';
  } finally {
    if (busyCancelId.value === win.id) {
      busyCancelId.value = null;
    }
  }
}
</script>

<template>
  <section class="mw-stack" aria-label="Maintenance Windows" data-testid="maintenance-windows-panel">
    <header class="mw-toolbar">
      <div class="mw-toolbar-left">
        <div class="segmented-control" role="group" aria-label="Maintenance window filter">
          <button
            type="button"
            class="segmented-btn"
            :class="{ 'is-active': !activeOnly }"
            data-testid="mw-filter-all"
            @click="emit('update:activeOnly', false)"
          >
            All ({{ windows.length }})
          </button>
          <button
            type="button"
            class="segmented-btn"
            :class="{ 'is-active': activeOnly }"
            data-testid="mw-filter-active"
            @click="emit('update:activeOnly', true)"
          >
            Active Only ({{ activeCount }})
          </button>
        </div>
        <span v-if="scheduledCount > 0" class="badge badge-sky font-mono">
          {{ scheduledCount }} Recurring
        </span>
      </div>

      <button
        v-if="canWrite"
        type="button"
        class="btn btn-primary btn-sm"
        data-testid="mw-create-btn"
        @click="emit('create')"
      >
        <BaseIcon name="plus" :size="14" />
        <span>Schedule Maintenance</span>
      </button>
    </header>

    <div v-if="localError" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="16" />
      <span class="err-copy">{{ localError }}</span>
      <button type="button" class="btn btn-ghost btn-xs" @click="localError = null">Dismiss</button>
    </div>

    <OperationalTable
      :columns="columns"
      :rows="(windows as unknown as Record<string, unknown>[])"
      :loading="loading"
      :error="error"
      @retry="emit('retry')"
    >
      <template #empty>
        <EmptyState
          compact
          icon="bell-off"
          title="No maintenance windows"
          description="Schedule planned maintenance silences for a workspace, cluster, node, or deploy app."
        >
          <template v-if="canWrite" #actions>
            <button type="button" class="btn btn-secondary btn-sm" @click="emit('create')">
              Schedule First Window
            </button>
          </template>
        </EmptyState>
      </template>

      <template #cell-name="{ row }">
        <div class="cell-col">
          <span class="font-semibold">{{ asWin(row).name }}</span>
          <span v-if="asWin(row).reason" class="sub-copy">{{ asWin(row).reason }}</span>
        </div>
      </template>

      <template #cell-scope="{ row }">
        <span class="badge badge-neutral font-mono">{{ scopeDisplay(asWin(row)) }}</span>
      </template>

      <template #cell-source="{ row }">
        <span class="badge font-mono" :class="sourceBadgeClass(asWin(row))">
          {{ maintenanceSourceLabel(asWin(row).source_kind) }}
        </span>
      </template>

      <template #cell-timing="{ row }">
        <div class="cell-col">
          <template v-if="asWin(row).source_kind === MAINTENANCE_SOURCE_KIND.SCHEDULED">
            <span>{{ asWin(row).cron_expr }} · {{ formatIncidentDuration(asWin(row).duration_secs) }}</span>
            <span v-if="asWin(row).next_run_at" class="sub-copy">
              Next: {{ formatRelativeTime(asWin(row).next_run_at) }}
            </span>
          </template>
          <template v-else>
            <span>{{ formatUtcTimestamp(asWin(row).starts_at) }}</span>
            <span class="sub-copy">
              Ends: {{ asWin(row).ends_at ? formatUtcTimestamp(asWin(row).ends_at) : formatIncidentDuration(asWin(row).duration_secs) }}
            </span>
          </template>
        </div>
      </template>

      <template #cell-status="{ row }">
        <span class="badge font-mono" :class="windowStatus(asWin(row)).cls">
          {{ windowStatus(asWin(row)).label }}
        </span>
      </template>

      <template #cell-actions="{ row }">
        <div v-if="canWrite && asWin(row).cancelled_at === null" class="row-actions">
          <button
            v-if="isMaintenanceWindowUserEditable(asWin(row))"
            type="button"
            class="btn btn-secondary btn-xs"
            :data-testid="`mw-edit-${asWin(row).id}`"
            :disabled="busyCancelId === asWin(row).id"
            @click="emit('edit', asWin(row))"
          >
            Edit
          </button>
          <button
            type="button"
            class="btn btn-danger btn-xs"
            :data-testid="`mw-cancel-${asWin(row).id}`"
            :disabled="busyCancelId === asWin(row).id"
            @click="handleCancel(asWin(row))"
          >
            <span v-if="busyCancelId === asWin(row).id" class="spinner" aria-hidden="true" />
            <span>Cancel</span>
          </button>
        </div>
        <span v-else class="sub-copy">{{ asWin(row).cancelled_at ? 'Cancelled' : 'Read-only' }}</span>
      </template>

      <template #mobile-card="{ row }">
        <div class="m-head">
          <span class="font-semibold">{{ asWin(row).name }}</span>
          <span class="badge font-mono" :class="windowStatus(asWin(row)).cls">
            {{ windowStatus(asWin(row)).label }}
          </span>
        </div>
        <div class="m-badges">
          <span class="badge badge-neutral font-mono">{{ scopeDisplay(asWin(row)) }}</span>
          <span class="badge font-mono" :class="sourceBadgeClass(asWin(row))">
            {{ maintenanceSourceLabel(asWin(row).source_kind) }}
          </span>
        </div>
        <div class="sub-copy font-mono">
          {{
            asWin(row).source_kind === MAINTENANCE_SOURCE_KIND.SCHEDULED
              ? `${asWin(row).cron_expr} · ${formatIncidentDuration(asWin(row).duration_secs)}`
              : `${formatUtcTimestamp(asWin(row).starts_at)} -> ${formatUtcTimestamp(asWin(row).ends_at)}`
          }}
        </div>
        <div v-if="canWrite && asWin(row).cancelled_at === null" class="row-actions mobile-actions">
          <button
            v-if="isMaintenanceWindowUserEditable(asWin(row))"
            type="button"
            class="btn btn-secondary btn-xs"
            @click="emit('edit', asWin(row))"
          >
            Edit
          </button>
          <button
            type="button"
            class="btn btn-danger btn-xs"
            :disabled="busyCancelId === asWin(row).id"
            @click="handleCancel(asWin(row))"
          >
            Cancel
          </button>
        </div>
      </template>
    </OperationalTable>
  </section>
</template>

<style scoped>
.mw-stack { display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.mw-toolbar { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.mw-toolbar-left { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.cell-col { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.sub-copy { font-size: 11px; color: var(--text-muted); overflow-wrap: anywhere; }
.row-actions { display: inline-flex; align-items: center; justify-content: flex-end; gap: 8px; flex-wrap: wrap; }
.mobile-actions { justify-content: flex-start; }
.m-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.m-badges { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.err-copy { flex: 1; }
</style>
