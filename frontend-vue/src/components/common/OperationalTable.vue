<script setup lang="ts">
import BaseIcon from './BaseIcon.vue';

export interface TableColumn {
  key: string;
  label: string;
  align?: 'left' | 'right';
  mono?: boolean;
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

function resolveKey(row: Record<string, unknown>, idx: number): string {
  const val = row[props.rowKey];
  return typeof val === 'string' || typeof val === 'number' ? String(val) : String(idx);
}

function handleRowActivate(row: Record<string, unknown>): void {
  if (props.clickable) {
    emit('row-click', row);
  }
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

    <div v-else-if="loading && rows.length === 0" class="card skeleton-panel" aria-busy="true">
      <div v-for="n in 4" :key="n" class="skeleton-row" />
    </div>

    <div v-else-if="rows.length === 0" class="empty-panel">
      <slot name="empty">
        <div class="empty-icon-badge" aria-hidden="true">
          <BaseIcon name="inbox" :size="16" />
        </div>
        <p class="empty-title">{{ emptyTitle }}</p>
        <p class="empty-desc">{{ emptyDescription }}</p>
        <div v-if="$slots['empty-actions']" class="empty-actions">
          <slot name="empty-actions" />
        </div>
      </slot>
    </div>

    <template v-else>
      <div v-if="viewMode === 'table'" class="table-scroll-wrapper desktop-only">
        <table class="operational-table">
          <thead>
            <tr>
              <th
                v-for="col in columns"
                :key="col.key"
                scope="col"
                :class="{ 'text-right': col.align === 'right' }"
              >
                {{ col.label }}
              </th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="(row, idx) in rows"
              :key="resolveKey(row, idx)"
              :class="{ 'is-clickable': clickable }"
              :tabindex="clickable ? 0 : undefined"
              @click="handleRowActivate(row)"
              @keydown.enter.prevent="handleRowActivate(row)"
            >
              <td
                v-for="col in columns"
                :key="col.key"
                :class="{
                  'text-right': col.align === 'right',
                  'font-mono': col.mono,
                }"
              >
                <slot :name="`cell-${col.key}`" :row="row" :value="row[col.key]">
                  {{ row[col.key] ?? '--' }}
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
          v-for="(row, idx) in rows"
          :key="resolveKey(row, idx)"
          class="card mobile-card"
          :class="{ 'is-clickable': clickable }"
          @click="handleRowActivate(row)"
        >
          <slot name="mobile-card" :row="row">
            <div v-for="col in columns" :key="col.key" class="mobile-card-row">
              <span class="mobile-card-label">{{ col.label }}</span>
              <span class="mobile-card-val" :class="{ 'font-mono': col.mono }">
                <slot :name="`cell-${col.key}`" :row="row" :value="row[col.key]">
                  {{ row[col.key] ?? '--' }}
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

.text-right {
  text-align: right;
}

.error-copy {
  flex: 1;
}

.skeleton-panel {
  padding: 12px;
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.skeleton-row {
  height: 28px;
  border-radius: var(--rounded-sm);
  background-color: var(--color-surface-inset);
}

.empty-panel {
  padding: 32px 20px;
  text-align: center;
  background-color: var(--surface-1);
  border: 1px dashed var(--color-border-strong);
  border-radius: var(--rounded-lg);
  display: flex;
  flex-direction: column;
  align-items: center;
}

.empty-icon-badge {
  width: 34px;
  height: 34px;
  margin-bottom: 10px;
  border-radius: var(--rounded-md);
  background-color: var(--bg-card);
  border: 1px solid var(--color-border-subtle);
  box-shadow: var(--shadow-xs);
  color: var(--text-muted);
  display: inline-flex;
  align-items: center;
  justify-content: center;
}

.empty-title {
  font-size: 14px;
  font-weight: 600;
  color: var(--text-primary);
}

.empty-desc {
  margin-top: 4px;
  max-width: 44ch;
  font-size: 12.5px;
  color: var(--text-muted);
}

.empty-actions {
  margin-top: 12px;
  display: flex;
  justify-content: center;
  gap: 8px;
}

.mobile-cards {
  display: none;
  grid-template-columns: minmax(0, 1fr);
  width: 100%;
  min-width: 0;
  gap: 10px;
}

.mobile-cards.is-cards-mode {
  display: grid;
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
  padding: 12px;
  min-width: 0;
  max-width: 100%;
  box-sizing: border-box;
  overflow: hidden;
  display: flex;
  flex-direction: column;
  gap: 6px;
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
