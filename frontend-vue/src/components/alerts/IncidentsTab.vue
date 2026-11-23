<script setup lang="ts">
import { computed } from 'vue';
import type { AlertSeverity, IncidentDto, IncidentStatus } from '@/api/alerts';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import { formatRelativeTime } from '@/utils/format';

const props = defineProps<{
  incidents: IncidentDto[];
  hostNames: Map<string, string>;
  loading: boolean;
  error: string | null;
  hasMore: boolean;
  busyId: string | null;
  isOperatorOrHigher: boolean;
  search: string;
  statusFilter: 'all' | IncidentStatus;
  severityFilter: 'all' | AlertSeverity;
}>();

const emit = defineEmits<{
  'update:search': [value: string];
  'update:statusFilter': [value: 'all' | IncidentStatus];
  'update:severityFilter': [value: 'all' | AlertSeverity];
  ack: [incident: IncidentDto];
  resolve: [incident: IncidentDto];
  inspect: [incident: IncidentDto];
  retry: [];
  'load-more': [];
}>();

const asIncident = (row: Record<string, unknown>): IncidentDto => row as unknown as IncidentDto;

const columns: TableColumn[] = [
  { key: 'severity', label: 'Severity' },
  { key: 'title', label: 'Incident Title & Summary' },
  { key: 'node', label: 'Target Node', mono: true },
  { key: 'status', label: 'State' },
  { key: 'opened_at', label: 'Opened At', mono: true },
  { key: 'actions', label: 'Actions', align: 'right' },
];

const filteredIncidents = computed(() => {
  const q = props.search.trim().toLowerCase();
  return props.incidents.filter((inc) => {
    if (props.statusFilter !== 'all' && inc.status !== props.statusFilter) return false;
    if (props.severityFilter !== 'all' && inc.severity !== props.severityFilter) return false;
    if (!q) return true;
    const nodeLabel = inc.node_id ? (props.hostNames.get(inc.node_id) ?? inc.node_id) : '';
    return (
      inc.title.toLowerCase().includes(q) ||
      inc.summary.toLowerCase().includes(q) ||
      nodeLabel.toLowerCase().includes(q)
    );
  });
});

function nodeLabel(nodeId: string | null): string {
  if (!nodeId) return 'workspace';
  return props.hostNames.get(nodeId) ?? nodeId.slice(0, 8);
}

function severityBadgeClass(sev: AlertSeverity): string {
  if (sev === 'critical') return 'badge-rose';
  if (sev === 'warning') return 'badge-amber';
  return 'badge-neutral';
}

function isAckDisabled(inc: IncidentDto): boolean {
  return !props.isOperatorOrHigher || inc.status !== 'open' || props.busyId === inc.id;
}

function isResolveDisabled(inc: IncidentDto): boolean {
  return !props.isOperatorOrHigher || inc.status === 'resolved' || props.busyId === inc.id;
}
</script>

<template>
  <div class="tab-stack">
    <FilterToolbar
      :search="search"
      search-placeholder="Search incidents..."
      @update:search="emit('update:search', $event)"
    >
      <template #filters>
        <div class="segmented-control" role="group" aria-label="Incident status filter">
          <button
            v-for="st in (['all', 'open', 'acknowledged', 'resolved'] as const)"
            :key="st"
            type="button"
            class="segmented-btn"
            :class="{ 'is-active': statusFilter === st }"
            @click="emit('update:statusFilter', st)"
          >
            {{ st === 'all' ? 'All' : st }}
          </button>
        </div>

        <select
          :value="severityFilter"
          class="select select-sm sev-sel"
          aria-label="Severity filter"
          @change="emit('update:severityFilter', ($event.target as HTMLSelectElement).value as 'all' | AlertSeverity)"
        >
          <option value="all">All Severities</option>
          <option value="critical">critical</option>
          <option value="warning">warning</option>
          <option value="info">info</option>
        </select>
      </template>
    </FilterToolbar>

    <OperationalTable
      :columns="columns"
      :rows="(filteredIncidents as unknown as Record<string, unknown>[])"
      :loading="loading"
      :error="error"
      @retry="emit('retry')"
    >
      <template #empty>
        <div class="nominal-empty">
          <StatusDot status="online" label="All systems nominal — 0 active incidents" />
          <p class="nominal-sub">
            {{
              search || statusFilter !== 'all' || severityFilter !== 'all'
                ? 'No incidents match the active filter criteria.'
                : 'No threshold rules have triggered an open incident.'
            }}
          </p>
        </div>
      </template>

      <template #cell-severity="{ row }">
        <span class="badge font-mono" :class="severityBadgeClass(asIncident(row).severity)">
          {{ asIncident(row).severity }}
        </span>
      </template>

      <template #cell-title="{ row }">
        <div class="title-cell">
          <span class="font-semibold">{{ asIncident(row).title }}</span>
          <span class="sub-copy">{{ asIncident(row).summary }}</span>
        </div>
      </template>

      <template #cell-node="{ row }">{{ nodeLabel(asIncident(row).node_id) }}</template>
      <template #cell-status="{ row }"><StatusDot :status="asIncident(row).status" /></template>
      <template #cell-opened_at="{ row }">{{ formatRelativeTime(asIncident(row).opened_at) }}</template>

      <template #cell-actions="{ row }">
        <div class="row-actions">
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            data-testid="incident-ack-btn"
            :disabled="isAckDisabled(asIncident(row))"
            @click="emit('ack', asIncident(row))"
          >
            Acknowledge
          </button>
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            data-testid="incident-resolve-btn"
            :disabled="isResolveDisabled(asIncident(row))"
            @click="emit('resolve', asIncident(row))"
          >
            Resolve
          </button>
          <button
            type="button"
            class="btn btn-ghost btn-xs"
            data-testid="incident-inspect-btn"
            @click="emit('inspect', asIncident(row))"
          >
            Inspect
          </button>
        </div>
      </template>

      <template #mobile-card="{ row }">
        <div class="m-head">
          <span class="badge font-mono" :class="severityBadgeClass(asIncident(row).severity)">
            {{ asIncident(row).severity }}
          </span>
          <StatusDot :status="asIncident(row).status" />
        </div>
        <div class="font-semibold">{{ asIncident(row).title }}</div>
        <div class="sub-copy font-mono">{{ nodeLabel(asIncident(row).node_id) }} · {{ formatRelativeTime(asIncident(row).opened_at) }}</div>
        <div class="row-actions">
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            :disabled="isAckDisabled(asIncident(row))"
            @click="emit('ack', asIncident(row))"
          >
            Acknowledge
          </button>
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            :disabled="isResolveDisabled(asIncident(row))"
            @click="emit('resolve', asIncident(row))"
          >
            Resolve
          </button>
          <button type="button" class="btn btn-ghost btn-xs" @click="emit('inspect', asIncident(row))">
            Inspect
          </button>
        </div>
      </template>
    </OperationalTable>

    <div v-if="hasMore" class="load-more-row">
      <button type="button" class="btn btn-secondary btn-sm" :disabled="loading" @click="emit('load-more')">
        Load More Incidents
      </button>
    </div>
  </div>
</template>

<style scoped>
.tab-stack { display: flex; flex-direction: column; gap: 12px; }
.sev-sel { width: auto; min-width: 130px; }
.nominal-empty { display: flex; flex-direction: column; align-items: center; gap: 6px; }
.nominal-sub { font-size: var(--text-caption); color: var(--text-muted); }
.title-cell { display: flex; flex-direction: column; gap: 2px; min-width: 180px; }
.sub-copy { font-size: var(--text-caption); color: var(--text-muted); }
.row-actions { display: inline-flex; align-items: center; justify-content: flex-end; gap: 6px; flex-wrap: wrap; }
.m-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.load-more-row { display: flex; justify-content: center; }
</style>
