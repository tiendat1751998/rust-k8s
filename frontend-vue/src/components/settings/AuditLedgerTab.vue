<script setup lang="ts">
import { computed, useId } from 'vue';
import {
  AUDIT_EXPORT_FORMAT,
  type AuditEventDto,
  type AuditExportFormat,
  type WorkspaceMemberDto,
} from '@/api/settings';
import BaseIcon from '@/components/common/BaseIcon.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import { formatUtcTimestamp } from '@/utils/format';
import { extractAuditBeforeAfter } from '@/utils/jsonDiff';

const props = withDefaults(
  defineProps<{
    events: AuditEventDto[];
    loading: boolean;
    error: string | null;
    hasMore: boolean;
    search: string;
    stepUpOnly: boolean;
    fromDate?: string;
    toDate?: string;
    actionFilter?: string;
    targetTypeFilter?: string;
    actorUserId?: string;
    members?: WorkspaceMemberDto[];
    exporting?: boolean;
  }>(),
  {
    fromDate: '',
    toDate: '',
    actionFilter: '',
    targetTypeFilter: '',
    actorUserId: '',
    members: () => [],
    exporting: false,
  },
);

const emit = defineEmits<{
  'update:search': [value: string];
  'update:stepUpOnly': [value: boolean];
  'update:fromDate': [value: string];
  'update:toDate': [value: string];
  'update:actionFilter': [value: string];
  'update:targetTypeFilter': [value: string];
  'update:actorUserId': [value: string];
  'clear-filters': [];
  export: [format: AuditExportFormat];
  inspect: [event: AuditEventDto];
  retry: [];
  'load-more': [];
}>();

const uid = useId();
const fromId = `aud-from-${uid}`;
const toId = `aud-to-${uid}`;
const actorId = `aud-actor-${uid}`;
const actionId = `aud-action-${uid}`;
const targetId = `aud-target-${uid}`;

const asEvent = (row: Record<string, unknown>): AuditEventDto => row as unknown as AuditEventDto;

const hasActiveFacets = computed(() =>
  Boolean(
    props.fromDate ||
      props.toDate ||
      props.actionFilter.trim() ||
      props.targetTypeFilter.trim() ||
      props.actorUserId.trim() ||
      props.stepUpOnly ||
      props.search.trim(),
  ),
);

const columns: TableColumn[] = [
  { key: 'occurred_at', label: 'Occurred At (UTC)', mono: true },
  { key: 'actor', label: 'Actor' },
  { key: 'action', label: 'Action', mono: true },
  { key: 'target', label: 'Target (type:id)', mono: true },
  { key: 'ip_addr', label: 'IP', mono: true },
  { key: 'actions', label: 'Actions', align: 'right' },
];

function hasStructuredDiff(ev: AuditEventDto): boolean {
  return extractAuditBeforeAfter(ev.metadata).hasDiff;
}
</script>

<template>
  <div class="audit-stack">
    <FilterToolbar
      :search="search"
      search-placeholder="Search actor, action, or target ID..."
      @update:search="emit('update:search', $event)"
    >
      <template #filters>
        <div class="segmented-control" role="group" aria-label="Step-Up filter">
          <button
            type="button"
            class="segmented-btn"
            :class="{ 'is-active': !stepUpOnly }"
            @click="emit('update:stepUpOnly', false)"
          >
            All Events
          </button>
          <button
            type="button"
            class="segmented-btn"
            :class="{ 'is-active': stepUpOnly }"
            @click="emit('update:stepUpOnly', true)"
          >
            Step-Up Verified Only
          </button>
        </div>

        <div class="export-btns">
          <button
            type="button"
            class="btn btn-secondary btn-sm"
            data-testid="audit-export-csv-btn"
            :disabled="exporting"
            @click="emit('export', AUDIT_EXPORT_FORMAT.CSV)"
          >
            <BaseIcon name="arrow-down" :size="13" />
            <span>Export CSV</span>
          </button>
          <button
            type="button"
            class="btn btn-secondary btn-sm"
            data-testid="audit-export-jsonl-btn"
            :disabled="exporting"
            @click="emit('export', AUDIT_EXPORT_FORMAT.JSONL)"
          >
            <BaseIcon name="arrow-down" :size="13" />
            <span>Export JSONL</span>
          </button>
        </div>
      </template>
    </FilterToolbar>

    <!-- Date Range & Facet Filters -->
    <div class="card facets-bar" aria-label="Audit date range and facet filters">
      <div class="facet-field">
        <label :for="fromId" class="facet-label">From (Local)</label>
        <input
          :id="fromId"
          :value="fromDate"
          type="datetime-local"
          class="input input-sm font-mono"
          data-testid="audit-filter-from"
          @input="emit('update:fromDate', ($event.target as HTMLInputElement).value)"
        />
      </div>
      <div class="facet-field">
        <label :for="toId" class="facet-label">To (Local)</label>
        <input
          :id="toId"
          :value="toDate"
          type="datetime-local"
          class="input input-sm font-mono"
          data-testid="audit-filter-to"
          @input="emit('update:toDate', ($event.target as HTMLInputElement).value)"
        />
      </div>
      <div class="facet-field">
        <label :for="actorId" class="facet-label">Actor</label>
        <select
          :id="actorId"
          :value="actorUserId"
          class="select select-sm"
          data-testid="audit-filter-actor"
          @change="emit('update:actorUserId', ($event.target as HTMLSelectElement).value)"
        >
          <option value="">All Actors</option>
          <option v-for="m in members" :key="m.user_id" :value="m.user_id">
            {{ m.email }}
          </option>
        </select>
      </div>
      <div class="facet-field">
        <label :for="actionId" class="facet-label">Action Prefix</label>
        <input
          :id="actionId"
          :value="actionFilter"
          type="text"
          class="input input-sm font-mono"
          placeholder="e.g. settings. or db_ops."
          data-testid="audit-filter-action"
          @input="emit('update:actionFilter', ($event.target as HTMLInputElement).value)"
        />
      </div>
      <div class="facet-field">
        <label :for="targetId" class="facet-label">Target Type</label>
        <input
          :id="targetId"
          :value="targetTypeFilter"
          type="text"
          class="input input-sm font-mono"
          placeholder="workspace, node, alert_rule"
          data-testid="audit-filter-target-type"
          @input="emit('update:targetTypeFilter', ($event.target as HTMLInputElement).value)"
        />
      </div>
      <div v-if="hasActiveFacets" class="facet-clear">
        <button
          type="button"
          class="btn btn-ghost btn-sm"
          data-testid="audit-clear-filters-btn"
          @click="emit('clear-filters')"
        >
          Clear
        </button>
      </div>
    </div>

    <OperationalTable
      :columns="columns"
      :rows="(events as unknown as Record<string, unknown>[])"
      :loading="loading"
      :error="error"
      @retry="emit('retry')"
    >
      <template #empty>
        <EmptyState
          icon="file-text"
          title="No audit events match"
          description="Append-only security and governance events appear here."
        />
      </template>
      <template #cell-occurred_at="{ row }">{{ formatUtcTimestamp(asEvent(row).occurred_at) }}</template>
      <template #cell-actor="{ row }">
        <div class="cell-col">
          <span>{{ asEvent(row).actor_email ?? 'System' }}</span>
          <span v-if="asEvent(row).actor_display_name" class="sub-copy">{{ asEvent(row).actor_display_name }}</span>
        </div>
      </template>
      <template #cell-action="{ row }">
        <div class="action-cell">
          <span>{{ asEvent(row).action }}</span>
          <span v-if="asEvent(row).step_up" class="badge badge-amber font-mono">Step-Up</span>
          <span v-if="hasStructuredDiff(asEvent(row))" class="badge badge-sky font-mono">Diff</span>
        </div>
      </template>
      <template #cell-target="{ row }">
        <span :title="`${asEvent(row).target_type}:${asEvent(row).target_id}`">
          {{ asEvent(row).target_type }}:{{ asEvent(row).target_id.length > 16 ? asEvent(row).target_id.slice(0, 8) : asEvent(row).target_id }}
        </span>
      </template>
      <template #cell-ip_addr="{ row }">{{ asEvent(row).ip_addr ?? '--' }}</template>
      <template #cell-actions="{ row }">
        <button
          type="button"
          class="btn btn-secondary btn-xs"
          :data-testid="`audit-inspect-${asEvent(row).id}`"
          @click="emit('inspect', asEvent(row))"
        >
          {{ hasStructuredDiff(asEvent(row)) ? 'Inspect Diff' : 'Inspect Metadata' }}
        </button>
      </template>
      <template #mobile-card="{ row }">
        <div class="m-head">
          <span class="font-mono font-semibold">{{ asEvent(row).action }}</span>
          <span v-if="asEvent(row).step_up" class="badge badge-amber font-mono">Step-Up</span>
        </div>
        <div class="sub-copy font-mono">
          {{ asEvent(row).actor_email ?? 'System' }} · {{ formatUtcTimestamp(asEvent(row).occurred_at) }}
        </div>
        <div class="row-actions mobile-actions">
          <button type="button" class="btn btn-secondary btn-xs" @click="emit('inspect', asEvent(row))">
            {{ hasStructuredDiff(asEvent(row)) ? 'Inspect Diff' : 'Inspect Metadata' }}
          </button>
        </div>
      </template>
    </OperationalTable>

    <div v-if="hasMore" class="load-more-row">
      <button type="button" class="btn btn-secondary btn-sm" :disabled="loading" @click="emit('load-more')">
        Load More Events
      </button>
    </div>
  </div>
</template>

<style scoped>
.audit-stack { display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.export-btns { display: inline-flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.facets-bar { padding: 12px; display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 10px; align-items: end; }
.facet-field { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
.facet-label { font-size: 11px; font-weight: 500; color: var(--text-muted); }
.facet-clear { display: flex; align-items: flex-end; }
.cell-col { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
.sub-copy { font-size: 11px; color: var(--text-muted); overflow-wrap: anywhere; }
.action-cell { display: inline-flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.m-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; word-break: break-word; }
.row-actions { display: flex; justify-content: flex-end; align-items: center; gap: 8px; flex-wrap: wrap; }
.mobile-actions { justify-content: flex-start; }
.load-more-row { display: flex; justify-content: center; }
</style>
