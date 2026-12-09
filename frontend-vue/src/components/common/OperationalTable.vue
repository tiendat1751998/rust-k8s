<script setup lang="ts">
import { computed, ref } from 'vue';
import {
  getCoreRowModel,
  getSortedRowModel,
  useVueTable,
  type ColumnDef,
  type SortingState,
} from '@tanstack/vue-table';
import BaseIcon from './BaseIcon.vue';
import EmptyState from './EmptyState.vue';

export interface TableColumn {
  key: string;
  label: string;
  align?: 'left' | 'right';
  mono?: boolean;
  sortable?: boolean;
}

const props = withDefaults(
  defineProps<{
    columns: TableColumn[];
    rows: Record<string, unknown>[];
    rowKey?: string;
    loading?: boolean;
    error?: string | null;
    emptyTitle?: string;
    emptyDescription?: string;
    clickable?: boolean;
    viewMode?: 'table' | 'cards';
  }>(),
  {
    rowKey: 'id',
    loading: false,
    error: null,
    emptyTitle: 'No items found',
    emptyDescription: 'Nothing matches the current filter criteria.',
    clickable: false,
    viewMode: 'table',
  },
);

const emit = defineEmits<{
  'row-click': [row: Record<string, unknown>];
  retry: [];
}>();

const sorting = ref<SortingState>([]);

const columnDefs = computed<ColumnDef<Record<string, unknown>>[]>(() =>
  props.columns.map((col) => ({
    id: col.key,
    accessorFn: (row) => row[col.key],
    header: col.label,
    enableSorting: col.sortable === true,
    sortDescFirst: false,
  })),
);

const table = useVueTable({
  get data() {
    return props.rows;
  },
  get columns() {
    return columnDefs.value;
  },
  state: {
    get sorting() {
      return sorting.value;
    },
  },
  onSortingChange: (updater) => {
    sorting.value = typeof updater === 'function' ? updater(sorting.value) : updater;
  },
  getCoreRowModel: getCoreRowModel(),
  getSortedRowModel: getSortedRowModel(),
});

const sortedRows = computed(() => table.getRowModel().rows);

function resolveKey(row: Record<string, unknown>, idx: number): string {
  const val = row[props.rowKey];
  return typeof val === 'string' || typeof val === 'number' ? String(val) : String(idx);
}

function handleRowActivate(row: Record<string, unknown>): void {
  if (props.clickable) {
    emit('row-click', row);
  }
}

function sortStateLabel(dir: false | 'asc' | 'desc'): 'ascending' | 'descending' | 'none' {
  if (dir === 'asc') return 'ascending';
  if (dir === 'desc') return 'descending';
  return 'none';
}

function columnForId(colId: string): TableColumn {
  return (
    props.columns.find((col) => col.key === colId) ?? {
      key: colId,
      label: colId,
    }
  );
}
</script>

<template>
  <div class="op-table-root">
    <div v-if="error && rows.length === 0" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="16" />
      <span class="error-copy">{{ error }}</span>
      <button type="button" class="btn btn-secondary btn-xs" @click="emit('retry')">
        Retry
      </button>
    </div>

    <div v-else-if="loading && rows.length === 0" class="card flex flex-col gap-3 p-4" aria-busy="true">
      <USkeleton
        v-for="n in 4"
        :key="n"
        role="status"
        aria-label="Loading table row"
        class="h-8 w-full rounded-md bg-[var(--bg-tonal-subtle)]"
      />
    </div>

    <template v-else-if="rows.length === 0">
      <slot name="empty">
        <EmptyState :title="emptyTitle" :description="emptyDescription" icon="inbox">
          <template v-if="$slots['empty-actions']" #actions>
            <slot name="empty-actions" />
          </template>
        </EmptyState>
      </slot>
    </template>

    <template v-else>
      <div v-if="viewMode === 'table'" class="table-scroll-wrapper desktop-only">
        <table class="operational-table">
          <thead>
            <tr v-for="headerGroup in table.getHeaderGroups()" :key="headerGroup.id">
              <th
                v-for="header in headerGroup.headers"
                :key="header.id"
                scope="col"
                :aria-sort="
                  header.column.getCanSort()
                    ? sortStateLabel(header.column.getIsSorted())
                    : undefined
                "
                :class="{ 'text-right': columnForId(header.column.id).align === 'right' }"
              >
                <button
                  v-if="header.column.getCanSort()"
                  type="button"
                  class="inline-flex items-center gap-1 font-mono text-[11px] font-semibold uppercase tracking-wider text-[var(--text-muted)] transition-colors hover:text-[var(--text-primary)]"
                  :class="{ 'ml-auto flex-row-reverse': columnForId(header.column.id).align === 'right' }"
                  @click="header.column.getToggleSortingHandler()?.($event)"
                >
                  <span>{{ columnForId(header.column.id).label }}</span>
                  <BaseIcon
                    :name="
                      header.column.getIsSorted() === 'asc'
                        ? 'arrow-up'
                        : header.column.getIsSorted() === 'desc'
                          ? 'arrow-down'
                          : 'arrow-up-down'
                    "
                    :size="12"
                    :class="
                      header.column.getIsSorted()
                        ? 'text-[var(--color-primary)]'
                        : 'opacity-45'
                    "
                  />
                </button>
                <span v-else>{{ columnForId(header.column.id).label }}</span>
              </th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="(tableRow, idx) in sortedRows"
              :key="resolveKey(tableRow.original, idx)"
              :class="{ 'is-clickable': clickable }"
              :tabindex="clickable ? 0 : undefined"
              @click="handleRowActivate(tableRow.original)"
              @keydown.enter.prevent="handleRowActivate(tableRow.original)"
              @keydown.space.prevent="handleRowActivate(tableRow.original)"
            >
              <td
                v-for="col in columns"
                :key="col.key"
                :class="{
                  'text-right': col.align === 'right',
                  'font-mono tabular-nums': col.mono,
                }"
              >
                <slot
                  :name="`cell-${col.key}`"
                  :row="tableRow.original"
                  :value="tableRow.original[col.key]"
                >
                  {{ tableRow.original[col.key] ?? '--' }}
                </slot>
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <div
        class="mobile-cards"
        :class="{
          'mobile-only': viewMode === 'table',
          'is-cards-mode': viewMode === 'cards',
        }"
      >
        <article
          v-for="(tableRow, idx) in sortedRows"
          :key="resolveKey(tableRow.original, idx)"
          class="card mobile-card"
          :class="{ 'is-clickable': clickable }"
          @click="handleRowActivate(tableRow.original)"
        >
          <slot name="mobile-card" :row="tableRow.original">
            <div v-for="col in columns" :key="col.key" class="mobile-card-row">
              <span class="mobile-card-label">{{ col.label }}</span>
              <span class="mobile-card-val" :class="{ 'font-mono tabular-nums': col.mono }">
                <slot
                  :name="`cell-${col.key}`"
                  :row="tableRow.original"
                  :value="tableRow.original[col.key]"
                >
                  {{ tableRow.original[col.key] ?? '--' }}
                </slot>
              </span>
            </div>
          </slot>
        </article>
      </div>
    </template>
  </div>
</template>

<style scoped>
.op-table-root {
  width: 100%;
  min-width: 0;
  max-width: 100%;
}

.error-copy {
  flex: 1;
}

.mobile-cards {
  display: none;
  grid-template-columns: minmax(0, 1fr);
  width: 100%;
  min-width: 0;
  gap: 12px;
}

.mobile-cards.is-cards-mode {
  display: grid;
}

@media (min-width: 768px) {
  .mobile-cards.is-cards-mode {
    grid-template-columns: repeat(auto-fill, minmax(320px, 1fr));
    gap: 12px;
  }
}

@media (max-width: 767.98px) {
  .table-scroll-wrapper {
    display: none;
  }

  .mobile-cards {
    display: grid;
    grid-template-columns: minmax(0, 1fr);
    width: 100%;
    min-width: 0;
  }
}

.mobile-card {
  padding: 16px;
  border-radius: var(--rounded-lg);
  min-width: 0;
  max-width: 100%;
  box-sizing: border-box;
  overflow: hidden;
  display: flex;
  flex-direction: column;
  gap: 8px;
  transition: background-color 0.14s ease, border-color 0.14s ease, box-shadow 0.14s ease;
}

.mobile-card.is-clickable:hover {
  background-color: var(--bg-card-hover);
  border-color: var(--border-interactive-hover);
  box-shadow: inset 2px 0 0 var(--color-primary), var(--shadow-card-specular);
  cursor: pointer;
}

.mobile-card-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  min-width: 0;
  font-size: var(--text-caption);
}

.mobile-card-label {
  color: var(--text-muted);
  font-family: var(--font-mono);
  text-transform: uppercase;
  font-size: 11px;
  flex-shrink: 0;
}

.mobile-card-val {
  color: var(--text-primary);
  text-align: right;
  min-width: 0;
  overflow-wrap: anywhere;
  word-break: break-word;
}
</style>
