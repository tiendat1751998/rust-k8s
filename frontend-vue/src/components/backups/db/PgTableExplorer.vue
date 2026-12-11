<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, useId, watch } from 'vue';
import {
  DEFAULT_DB_TABLE_PREVIEW_ROWS,
  MAX_DB_TABLE_PREVIEW_ROWS,
  buildRfc4180Csv,
  buildTableJsonExport,
  inspectHostDbTable,
  listHostDbTables,
  type DbConnectionDto,
  type DbTableDetailResult,
  type DbTablesListResult,
  type PgTableListEntryDto,
} from '@/api/dbOps';
import BaseIcon from '@/components/common/BaseIcon.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import { formatBytes, isAbortError } from '@/utils/format';

const DETAIL_TAB = {
  COLUMNS: 'columns',
  INDEXES: 'indexes',
  PREVIEW: 'preview',
} as const;
type DetailTab = (typeof DETAIL_TAB)[keyof typeof DETAIL_TAB];

const PREVIEW_LIMIT_OPTIONS = [25, 50, 100, MAX_DB_TABLE_PREVIEW_ROWS] as const;

const props = defineProps<{
  connection: DbConnectionDto;
}>();

const uid = useId();
const schemaSelectId = `pg-schema-${uid}`;
const searchInputId = `pg-search-${uid}`;
const limitSelectId = `pg-limit-${uid}`;

const tablesResult = ref<DbTablesListResult | null>(null);
const selectedSchema = ref('');
const searchQuery = ref('');
const loadingTables = ref(false);
const tablesError = ref<string | null>(null);

const selectedTable = ref<PgTableListEntryDto | null>(null);
const detailTab = ref<DetailTab>(DETAIL_TAB.COLUMNS);
const tableDetail = ref<DbTableDetailResult | null>(null);
const loadingDetail = ref(false);
const detailError = ref<string | null>(null);
const previewLimit = ref<number>(DEFAULT_DB_TABLE_PREVIEW_ROWS);
const previewOffset = ref(0);

let listCtrl: AbortController | null = null;
let detailCtrl: AbortController | null = null;
let epoch = 0;

const filteredTables = computed(() => {
  const list = tablesResult.value?.tables ?? [];
  const q = searchQuery.value.trim().toLowerCase();
  return list.filter((t) => {
    if (selectedSchema.value && t.schema !== selectedSchema.value) return false;
    return !q || `${t.schema}.${t.name}`.toLowerCase().includes(q);
  });
});

const hasNextPage = computed(() => {
  if (!tableDetail.value) return false;
  return (
    tableDetail.value.preview_truncated ||
    tableDetail.value.preview_rows.length >= previewLimit.value
  );
});

function abortAll(): void {
  epoch += 1;
  listCtrl?.abort();
  listCtrl = null;
  detailCtrl?.abort();
  detailCtrl = null;
  loadingTables.value = false;
  loadingDetail.value = false;
}

async function loadTables(): Promise<void> {
  const myEpoch = epoch;
  const conn = props.connection;
  listCtrl?.abort();
  const ctrl = new AbortController();
  listCtrl = ctrl;
  loadingTables.value = true;
  tablesError.value = null;
  try {
    const res = await listHostDbTables(
      conn.node_id,
      {
        connection_id: conn.id,
        ...(selectedSchema.value ? { schema: selectedSchema.value } : {}),
        ...(searchQuery.value.trim() ? { search: searchQuery.value.trim() } : {}),
      },
      ctrl.signal,
    );
    if (myEpoch !== epoch || ctrl.signal.aborted) return;
    tablesResult.value = res.data;
  } catch (err) {
    if (isAbortError(err) || myEpoch !== epoch) return;
    tablesError.value = err instanceof Error ? err.message : 'Failed to list PostgreSQL tables.';
  } finally {
    if (myEpoch === epoch) loadingTables.value = false;
  }
}

async function inspectSelected(entry: PgTableListEntryDto, nextOffset = 0): Promise<void> {
  const myEpoch = epoch;
  const conn = props.connection;
  selectedTable.value = entry;
  previewOffset.value = Math.max(0, nextOffset);
  detailCtrl?.abort();
  const ctrl = new AbortController();
  detailCtrl = ctrl;
  loadingDetail.value = true;
  detailError.value = null;
  try {
    const res = await inspectHostDbTable(
      conn.node_id,
      {
        connection_id: conn.id,
        schema: entry.schema,
        table: entry.name,
        preview_limit: previewLimit.value,
        preview_offset: previewOffset.value,
      },
      ctrl.signal,
    );
    if (myEpoch !== epoch || ctrl.signal.aborted) return;
    tableDetail.value = res.data;
  } catch (err) {
    if (isAbortError(err) || myEpoch !== epoch) return;
    detailError.value = err instanceof Error ? err.message : 'Failed to inspect PostgreSQL table.';
  } finally {
    if (myEpoch === epoch) loadingDetail.value = false;
  }
}

function handleLimitChange(): void {
  if (selectedTable.value) {
    void inspectSelected(selectedTable.value, 0);
  }
}

function handlePrevPage(): void {
  if (!selectedTable.value || previewOffset.value <= 0) return;
  void inspectSelected(selectedTable.value, Math.max(0, previewOffset.value - previewLimit.value));
}

function handleNextPage(): void {
  if (!selectedTable.value || !hasNextPage.value) return;
  void inspectSelected(selectedTable.value, previewOffset.value + previewLimit.value);
}

function triggerClientExport(content: string, mimeType: string, filename: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  try {
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  } finally {
    URL.revokeObjectURL(url);
  }
}

function exportCsv(): void {
  const detail = tableDetail.value;
  if (!detail) return;
  const csv = buildRfc4180Csv(detail.preview_columns, detail.preview_rows);
  triggerClientExport(csv, 'text/csv;charset=utf-8', `${detail.schema}.${detail.table}.csv`);
}

function exportJson(): void {
  const detail = tableDetail.value;
  if (!detail) return;
  const json = buildTableJsonExport(detail.preview_columns, detail.preview_rows);
  triggerClientExport(json, 'application/json;charset=utf-8', `${detail.schema}.${detail.table}.json`);
}

watch(
  () => props.connection.id,
  () => {
    abortAll();
    tablesResult.value = null;
    selectedSchema.value = '';
    searchQuery.value = '';
    selectedTable.value = null;
    tableDetail.value = null;
    detailTab.value = DETAIL_TAB.COLUMNS;
    previewOffset.value = 0;
    void loadTables();
  },
);

onMounted(() => void loadTables());
onBeforeUnmount(() => abortAll());
</script>

<template>
  <div class="explorer-shell">
    <div class="explorer-toolbar">
      <div class="toolbar-controls">
        <div class="filter-field">
          <label :for="schemaSelectId" class="sr-only">Schema filter</label>
          <select
            :id="schemaSelectId"
            v-model="selectedSchema"
            class="select select-sm font-mono"
            data-testid="pg-schema-filter"
          >
            <option value="">All Schemas</option>
            <option v-for="s in tablesResult?.schemas ?? []" :key="s" :value="s">{{ s }}</option>
          </select>
        </div>
        <div class="filter-field search-grow">
          <label :for="searchInputId" class="sr-only">Search tables</label>
          <input
            :id="searchInputId"
            v-model="searchQuery"
            type="search"
            class="input input-sm"
            placeholder="Filter schema.table..."
            data-testid="pg-table-search"
          />
        </div>
      </div>
      <button
        type="button"
        class="btn btn-secondary btn-sm"
        data-testid="pg-tables-refresh-btn"
        :disabled="loadingTables"
        @click="loadTables"
      >
        <span v-if="loadingTables" class="spinner" aria-hidden="true" />
        <BaseIcon v-else name="refresh" :size="13" />
        <span>Refresh</span>
      </button>
    </div>

    <div v-if="tablesError" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="16" />
      <span class="err-copy">{{ tablesError }}</span>
      <button type="button" class="btn btn-secondary btn-xs" @click="loadTables">Retry</button>
    </div>

    <div class="explorer-split">
      <!-- Left Table Sidebar -->
      <aside class="card table-sidebar" aria-label="PostgreSQL tables">
        <header class="sidebar-head">
          <span class="field-label font-mono">
            {{ tablesResult?.database ?? connection.database_name ?? 'Tables' }} ({{ filteredTables.length }})
          </span>
          <span v-if="tablesResult?.truncated" class="badge badge-amber">Truncated</span>
        </header>

        <div v-if="loadingTables && !tablesResult" class="sidebar-empty">Loading tables...</div>
        <div v-else-if="filteredTables.length === 0" class="sidebar-empty">No user tables found.</div>
        <ul v-else class="table-list">
          <li v-for="t in filteredTables" :key="`${t.schema}.${t.name}`">
            <button
              type="button"
              class="table-item-btn"
              :class="{ 'is-active': selectedTable?.schema === t.schema && selectedTable?.name === t.name }"
              :data-testid="`pg-table-item-${t.schema}.${t.name}`"
              @click="inspectSelected(t, 0)"
            >
              <span class="table-item-name font-mono">{{ t.schema }}.{{ t.name }}</span>
              <span class="table-item-meta font-mono">
                {{ t.row_estimate.toLocaleString() }} rows · {{ formatBytes(t.total_bytes) }}
              </span>
            </button>
          </li>
        </ul>
      </aside>

      <!-- Right Detail Pane -->
      <section class="detail-pane">
        <EmptyState
          v-if="!selectedTable"
          compact
          icon="database"
          title="Select a table to inspect"
          description="Browse columns, indexes, and paginated row previews with 1-click CSV or JSON export."
        />

        <template v-else>
          <div class="detail-head-row">
            <div class="detail-title-group">
              <strong class="font-mono detail-title">{{ selectedTable.schema }}.{{ selectedTable.name }}</strong>
              <span v-if="tableDetail" class="badge badge-neutral font-mono">
                ~{{ tableDetail.row_estimate.toLocaleString() }} rows · {{ formatBytes(tableDetail.total_bytes) }}
              </span>
            </div>
            <div class="detail-tabs" role="tablist" aria-label="Table detail views">
              <button
                type="button"
                role="tab"
                class="subtab-btn"
                :aria-selected="detailTab === DETAIL_TAB.COLUMNS"
                data-testid="pg-detail-tab-columns"
                @click="detailTab = DETAIL_TAB.COLUMNS"
              >
                Schema &amp; Columns
              </button>
              <button
                type="button"
                role="tab"
                class="subtab-btn"
                :aria-selected="detailTab === DETAIL_TAB.INDEXES"
                data-testid="pg-detail-tab-indexes"
                @click="detailTab = DETAIL_TAB.INDEXES"
              >
                Indexes
              </button>
              <button
                type="button"
                role="tab"
                class="subtab-btn"
                :aria-selected="detailTab === DETAIL_TAB.PREVIEW"
                data-testid="pg-detail-tab-preview"
                @click="detailTab = DETAIL_TAB.PREVIEW"
              >
                Data Preview
              </button>
            </div>
          </div>

          <div v-if="detailError" class="alert-banner" role="alert">
            <BaseIcon name="alert-circle" :size="16" />
            <span class="err-copy">{{ detailError }}</span>
            <button type="button" class="btn btn-secondary btn-xs" @click="inspectSelected(selectedTable, previewOffset)">
              Retry
            </button>
          </div>

          <div v-else-if="loadingDetail && !tableDetail" class="card pad-card muted-copy">
            Loading table schema and preview...
          </div>

          <template v-else-if="tableDetail">
            <!-- Columns -->
            <div v-if="detailTab === DETAIL_TAB.COLUMNS" class="table-scroll-wrapper">
              <table class="operational-table">
                <thead>
                  <tr>
                    <th scope="col">Column</th>
                    <th scope="col">Type</th>
                    <th scope="col">Nullable</th>
                    <th scope="col">Default</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-if="tableDetail.columns.length === 0">
                    <td colspan="4" class="empty-cell">No columns reported.</td>
                  </tr>
                  <tr v-for="col in tableDetail.columns" :key="col.name">
                    <td class="font-mono">
                      <div class="cell-inline">
                        <span>{{ col.name }}</span>
                        <span v-if="col.is_primary_key" class="badge badge-sky">PK</span>
                      </div>
                    </td>
                    <td class="font-mono">{{ col.data_type }}</td>
                    <td class="font-mono">{{ col.nullable ? 'YES' : 'NO' }}</td>
                    <td class="font-mono">{{ col.default_expr ?? '--' }}</td>
                  </tr>
                </tbody>
              </table>
            </div>

            <!-- Indexes -->
            <div v-else-if="detailTab === DETAIL_TAB.INDEXES" class="table-scroll-wrapper">
              <table class="operational-table">
                <thead>
                  <tr>
                    <th scope="col">Index Name</th>
                    <th scope="col">Flags</th>
                    <th scope="col" class="text-right">Size</th>
                    <th scope="col">Definition</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-if="tableDetail.indexes.length === 0">
                    <td colspan="4" class="empty-cell">No indexes defined.</td>
                  </tr>
                  <tr v-for="idx in tableDetail.indexes" :key="idx.name">
                    <td class="font-mono">{{ idx.name }}</td>
                    <td>
                      <div class="cell-inline">
                        <span v-if="idx.is_primary" class="badge badge-sky">PRIMARY</span>
                        <span v-else-if="idx.is_unique" class="badge badge-emerald">UNIQUE</span>
                        <span v-else class="badge badge-neutral">INDEX</span>
                      </div>
                    </td>
                    <td class="text-right font-mono">{{ formatBytes(idx.size_bytes) }}</td>
                    <td class="font-mono def-cell">{{ idx.definition }}</td>
                  </tr>
                </tbody>
              </table>
            </div>

            <!-- Data Preview -->
            <div v-else class="preview-stack">
              <div class="preview-toolbar">
                <div class="preview-pager">
                  <label :for="limitSelectId" class="sub-copy">Rows</label>
                  <select
                    :id="limitSelectId"
                    v-model.number="previewLimit"
                    class="select input-xs font-mono limit-sel"
                    data-testid="pg-preview-limit-select"
                    @change="handleLimitChange"
                  >
                    <option v-for="opt in PREVIEW_LIMIT_OPTIONS" :key="opt" :value="opt">{{ opt }}</option>
                  </select>
                  <button
                    type="button"
                    class="btn btn-secondary btn-xs"
                    data-testid="pg-preview-prev-btn"
                    :disabled="loadingDetail || previewOffset === 0"
                    @click="handlePrevPage"
                  >
                    Prev
                  </button>
                  <span class="sub-copy font-mono">Offset {{ previewOffset }}</span>
                  <button
                    type="button"
                    class="btn btn-secondary btn-xs"
                    data-testid="pg-preview-next-btn"
                    :disabled="loadingDetail || !hasNextPage"
                    @click="handleNextPage"
                  >
                    Next
                  </button>
                </div>
                <div class="export-actions">
                  <button
                    type="button"
                    class="btn btn-secondary btn-xs"
                    data-testid="pg-export-csv-btn"
                    :disabled="tableDetail.preview_columns.length === 0"
                    @click="exportCsv"
                  >
                    Export CSV
                  </button>
                  <button
                    type="button"
                    class="btn btn-secondary btn-xs"
                    data-testid="pg-export-json-btn"
                    :disabled="tableDetail.preview_columns.length === 0"
                    @click="exportJson"
                  >
                    Export JSON
                  </button>
                </div>
              </div>

              <div class="table-scroll-wrapper">
                <table class="operational-table">
                  <thead>
                    <tr>
                      <th v-for="col in tableDetail.preview_columns" :key="col" scope="col" class="font-mono">
                        {{ col }}
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr v-if="tableDetail.preview_rows.length === 0">
                      <td :colspan="Math.max(1, tableDetail.preview_columns.length)" class="empty-cell">
                        No rows in this page slice.
                      </td>
                    </tr>
                    <tr v-for="(row, rIdx) in tableDetail.preview_rows" :key="rIdx">
                      <td v-for="(cell, cIdx) in row" :key="cIdx" class="font-mono preview-cell">
                        <span v-if="cell === null" class="null-pill">NULL</span>
                        <span v-else>{{ cell }}</span>
                      </td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>
          </template>
        </template>
      </section>
    </div>
  </div>
</template>

<style scoped>
.explorer-shell, .detail-pane, .preview-stack { display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.explorer-toolbar { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.toolbar-controls { display: flex; align-items: center; gap: 8px; flex: 1; min-width: 0; flex-wrap: wrap; }
.filter-field { min-width: 140px; }
.search-grow { flex: 1; min-width: 160px; }
.explorer-split { display: grid; grid-template-columns: 230px minmax(0, 1fr); gap: 12px; min-width: 0; align-items: start; }
.table-sidebar { padding: 10px; display: flex; flex-direction: column; gap: 8px; max-height: 460px; overflow: hidden; }
.sidebar-head { display: flex; align-items: center; justify-content: space-between; gap: 6px; padding-bottom: 6px; border-bottom: 1px solid var(--color-border-subtle); }
.sidebar-empty { padding: 14px 8px; font-size: var(--text-caption); color: var(--text-muted); text-align: center; }
.table-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 4px; overflow-y: auto; }
.table-item-btn { width: 100%; text-align: left; padding: 8px 10px; border-radius: var(--rounded-md); border: 1px solid transparent; background: transparent; color: var(--text-primary); display: flex; flex-direction: column; gap: 2px; cursor: pointer; }
.table-item-btn:hover { background-color: var(--bg-tonal-subtle); }
.table-item-btn.is-active { background-color: var(--color-surface-active); border-color: var(--border-interactive-hover); }
.table-item-btn:focus-visible { outline: var(--focus-ring-width) solid var(--focus-ring); outline-offset: 1px; }
.table-item-name { font-size: var(--text-caption); font-weight: 600; overflow-wrap: anywhere; }
.table-item-meta { font-size: 11px; color: var(--text-muted); }
.detail-head-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.detail-title-group { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; min-width: 0; }
.detail-title { font-size: var(--text-body-sm); color: var(--text-primary); }
.detail-tabs { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.subtab-btn { height: 28px; padding: 0 10px; border-radius: var(--rounded-md); border: 1px solid transparent; background: transparent; color: var(--text-secondary); font-size: var(--text-caption); font-weight: 500; cursor: pointer; }
.subtab-btn[aria-selected="true"] { background-color: var(--bg-card); border-color: var(--color-border-strong); color: var(--text-primary); font-weight: 600; }
.preview-toolbar { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.preview-pager, .export-actions, .cell-inline { display: inline-flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.limit-sel { width: 76px; }
.def-cell { max-width: 320px; word-break: break-word; font-size: 11px; }
.preview-cell { max-width: 240px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.null-pill { font-size: 11px; color: var(--text-muted); font-style: italic; }
.pad-card { padding: 14px; }
.muted-copy, .sub-copy { font-size: var(--text-caption); color: var(--text-muted); }
.empty-cell { text-align: center; color: var(--text-muted); padding: 16px 12px; }
.err-copy { flex: 1; }
.sr-only { position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden; clip: rect(0, 0, 0, 0); border: 0; }
@media (max-width: 767.98px) {
  .explorer-split { grid-template-columns: 1fr; }
  .table-sidebar { max-height: 220px; }
  .subtab-btn { min-height: 44px; }
}
</style>
