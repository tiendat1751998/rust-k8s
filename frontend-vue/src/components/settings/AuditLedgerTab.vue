<script setup lang="ts">
import type { AuditEventDto } from '@/api/settings';
import EmptyState from '@/components/common/EmptyState.vue';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import { formatUtcTimestamp } from '@/utils/format';

defineProps<{
  events: AuditEventDto[];
  loading: boolean;
  error: string | null;
  hasMore: boolean;
  search: string;
  stepUpOnly: boolean;
}>();

const emit = defineEmits<{
  'update:search': [value: string];
  'update:stepUpOnly': [value: boolean];
  inspect: [event: AuditEventDto];
  retry: [];
  'load-more': [];
}>();

const asEvent = (row: Record<string, unknown>): AuditEventDto => row as unknown as AuditEventDto;

const columns: TableColumn[] = [
  { key: 'occurred_at', label: 'Occurred At (UTC)', mono: true },
  { key: 'actor', label: 'Actor' },
  { key: 'action', label: 'Action', mono: true },
  { key: 'target', label: 'Target (type:id)', mono: true },
  { key: 'ip_addr', label: 'IP', mono: true },
  { key: 'actions', label: 'Actions', align: 'right' },
];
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
      </template>
    </FilterToolbar>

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
        </div>
      </template>
      <template #cell-target="{ row }">
        <span :title="`${asEvent(row).target_type}:${asEvent(row).target_id}`">
          {{ asEvent(row).target_type }}:{{ asEvent(row).target_id.length > 16 ? asEvent(row).target_id.slice(0, 8) : asEvent(row).target_id }}
        </span>
      </template>
      <template #cell-ip_addr="{ row }">{{ asEvent(row).ip_addr ?? '--' }}</template>
      <template #cell-actions="{ row }">
        <button type="button" class="btn btn-secondary btn-xs" @click="emit('inspect', asEvent(row))">
          Inspect Metadata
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
            Inspect Metadata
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
.cell-col { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
.sub-copy { font-size: 11px; color: var(--text-muted); overflow-wrap: anywhere; }
.action-cell { display: inline-flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.m-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; word-break: break-word; }
.row-actions { display: flex; justify-content: flex-end; align-items: center; gap: 8px; flex-wrap: wrap; }
.mobile-actions { justify-content: flex-start; }
.load-more-row { display: flex; justify-content: center; }
</style>
