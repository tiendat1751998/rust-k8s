<script setup lang="ts">
import { computed, onBeforeUnmount, ref, useId, watch } from 'vue';
import { queryDbConnection, type DbConnectionDto, type DbQueryOutput } from '@/api/dbOps';
import {
  MAX_SQL_STUDIO_HISTORY,
  MAX_SQL_STUDIO_TAB_BYTES,
  MAX_SQL_STUDIO_TABS,
  buildPgStudioStorageKey,
  explainHostDbQuery,
  exportRowsToCsv,
  exportRowsToJson,
  truncateUtf8Bytes,
  type DbExplainResult,
} from '@/api/dbStudio';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CodeEditor from '@/components/common/CodeEditor.vue';
import PgExplainPlanTree from '@/components/backups/db/PgExplainPlanTree.vue';
import { CODE_LANGUAGE } from '@/utils/codeTokenizer';
import { isAbortError } from '@/utils/format';

interface SqlTabState {
  id: string;
  title: string;
  sql: string;
}

interface PersistedSqlStudioState {
  tabs: SqlTabState[];
  activeTabId: string;
  history: string[];
}

const OUTPUT_VIEW = {
  RESULT: 'result',
  EXPLAIN: 'explain',
} as const;
type OutputViewMode = (typeof OUTPUT_VIEW)[keyof typeof OUTPUT_VIEW];

const EXPLAIN_MODE = {
  PLAN_ONLY: 'plan_only',
  ANALYZE: 'analyze',
} as const;
type ExplainMode = (typeof EXPLAIN_MODE)[keyof typeof EXPLAIN_MODE];

const SORT_DIR = {
  NONE: 'none',
  ASC: 'asc',
  DESC: 'desc',
} as const;
type SortDir = (typeof SORT_DIR)[keyof typeof SORT_DIR];

const PG_SAMPLE_CHIPS: readonly { id: string; label: string; sql: string }[] = [
  {
    id: 'tables',
    label: 'Tables',
    sql: 'SELECT schemaname, relname, n_live_tup FROM pg_stat_user_tables ORDER BY n_live_tup DESC LIMIT 50',
  },
  {
    id: 'size',
    label: 'DB Size',
    sql: 'SELECT current_database() AS db, pg_size_pretty(pg_database_size(current_database())) AS size',
  },
  {
    id: 'queries',
    label: 'Active Queries',
    sql: "SELECT pid, usename, state, left(query, 120) AS query FROM pg_stat_activity WHERE state <> 'idle' LIMIT 25",
  },
];

const props = withDefaults(
  defineProps<{
    connection: DbConnectionDto;
    canReadDb: boolean;
    workspaceId: string;
    open?: boolean;
  }>(),
  { open: true },
);

const uid = useId();
const filterInputId = `pg-res-flt-${uid}`;

const tabs = ref<SqlTabState[]>([]);
const activeTabId = ref('');
const history = ref<string[]>([]);
const historyOpen = ref(false);
const renamingTabId = ref<string | null>(null);
const renameDraft = ref('');

const explainMode = ref<ExplainMode>(EXPLAIN_MODE.PLAN_ONLY);
const outputView = ref<OutputViewMode>(OUTPUT_VIEW.RESULT);
const queryOutput = ref<DbQueryOutput | null>(null);
const explainResult = ref<DbExplainResult | null>(null);
const runningQuery = ref(false);
const runningExplain = ref(false);
const errorMessage = ref<string | null>(null);

const resultFilter = ref('');
const sortColIdx = ref<number | null>(null);
const sortDir = ref<SortDir>(SORT_DIR.NONE);

let queryCtrl: AbortController | null = null;
let explainCtrl: AbortController | null = null;
let epoch = 0;
let tabCounter = 0;

function createDefaultTab(index = 1, sql = PG_SAMPLE_CHIPS[0].sql): SqlTabState {
  tabCounter += 1;
  return {
    id: `tab-${tabCounter}-${Date.now().toString(36)}`,
    title: `Query ${index}`,
    sql: truncateUtf8Bytes(sql, MAX_SQL_STUDIO_TAB_BYTES),
  };
}

function storageKey(): string {
  return buildPgStudioStorageKey(props.workspaceId, props.connection.id);
}

function persistState(): void {
  if (!props.workspaceId || !props.connection.id) return;
  try {
    const payload: PersistedSqlStudioState = {
      tabs: tabs.value.slice(0, MAX_SQL_STUDIO_TABS).map((t) => ({
        id: t.id,
        title: t.title.slice(0, 40),
        sql: truncateUtf8Bytes(t.sql, MAX_SQL_STUDIO_TAB_BYTES),
      })),
      activeTabId: activeTabId.value,
      history: history.value
        .slice(0, MAX_SQL_STUDIO_HISTORY)
        .map((h) => truncateUtf8Bytes(h, MAX_SQL_STUDIO_TAB_BYTES)),
    };
    localStorage.setItem(storageKey(), JSON.stringify(payload));
  } catch {
    // Quota or private browsing restrictions; keep in-memory tabs working.
  }
}

function hydrateState(): void {
  let loaded: PersistedSqlStudioState | null = null;
  if (props.workspaceId && props.connection.id) {
    try {
      const raw = localStorage.getItem(storageKey());
      if (raw) {
        const parsed = JSON.parse(raw) as Partial<PersistedSqlStudioState>;
        if (Array.isArray(parsed.tabs) && parsed.tabs.length > 0) {
          const validTabs = parsed.tabs
            .filter(
              (t): t is SqlTabState =>
                Boolean(t) &&
                typeof t.id === 'string' &&
                typeof t.title === 'string' &&
                typeof t.sql === 'string',
            )
            .slice(0, MAX_SQL_STUDIO_TABS)
            .map((t) => ({
              id: t.id,
              title: t.title.slice(0, 40),
              sql: truncateUtf8Bytes(t.sql, MAX_SQL_STUDIO_TAB_BYTES),
            }));
          if (validTabs.length > 0) {
            const validHistory = Array.isArray(parsed.history)
              ? parsed.history
                  .filter((h): h is string => typeof h === 'string' && h.trim().length > 0)
                  .slice(0, MAX_SQL_STUDIO_HISTORY)
                  .map((h) => truncateUtf8Bytes(h, MAX_SQL_STUDIO_TAB_BYTES))
              : [];
            loaded = {
              tabs: validTabs,
              activeTabId:
                typeof parsed.activeTabId === 'string' &&
                validTabs.some((t) => t.id === parsed.activeTabId)
                  ? parsed.activeTabId
                  : validTabs[0].id,
              history: validHistory,
            };
          }
        }
      }
    } catch {
      loaded = null;
    }
  }

  if (loaded) {
    tabs.value = loaded.tabs;
    activeTabId.value = loaded.activeTabId;
    history.value = loaded.history;
  } else {
    const initial = createDefaultTab(1, PG_SAMPLE_CHIPS[0].sql);
    tabs.value = [initial];
    activeTabId.value = initial.id;
    history.value = [];
  }
}

const activeTab = computed(
  () => tabs.value.find((t) => t.id === activeTabId.value) ?? tabs.value[0] ?? null,
);

const activeSql = computed<string>({
  get: () => activeTab.value?.sql ?? '',
  set: (nextSql: string) => {
    if (!activeTab.value) return;
    tabs.value = tabs.value.map((t) =>
      t.id === activeTab.value?.id ? { ...t, sql: nextSql } : t,
    );
    persistState();
  },
});

const displayedRows = computed(() => {
  const out = queryOutput.value;
  if (!out) return [];
  const q = resultFilter.value.trim().toLowerCase();
  let list = out.rows;
  if (q) {
    list = list.filter((row) => row.some((cell) => (cell ?? 'null').toLowerCase().includes(q)));
  }
  if (sortColIdx.value === null || sortDir.value === SORT_DIR.NONE) {
    return list;
  }
  const idx = sortColIdx.value;
  const dir = sortDir.value === SORT_DIR.ASC ? 1 : -1;
  return [...list].sort((a, b) => {
    const va = a[idx] ?? null;
    const vb = b[idx] ?? null;
    if (va === null && vb === null) return 0;
    if (va === null) return 1;
    if (vb === null) return -1;
    const na = Number(va);
    const nb = Number(vb);
    if (va.trim() !== '' && vb.trim() !== '' && Number.isFinite(na) && Number.isFinite(nb)) {
      return (na - nb) * dir;
    }
    return va.localeCompare(vb) * dir;
  });
});

function abortAll(): void {
  epoch += 1;
  queryCtrl?.abort();
  queryCtrl = null;
  explainCtrl?.abort();
  explainCtrl = null;
  runningQuery.value = false;
  runningExplain.value = false;
}

function recordHistory(sql: string): void {
  const clean = truncateUtf8Bytes(sql.trim(), MAX_SQL_STUDIO_TAB_BYTES);
  if (!clean) return;
  const deduped = [clean, ...history.value.filter((h) => h !== clean)].slice(
    0,
    MAX_SQL_STUDIO_HISTORY,
  );
  history.value = deduped;
  persistState();
}

function addTab(): void {
  if (tabs.value.length >= MAX_SQL_STUDIO_TABS) return;
  const next = createDefaultTab(tabs.value.length + 1, '');
  tabs.value = [...tabs.value, next];
  activeTabId.value = next.id;
  persistState();
}

function closeTab(id: string): void {
  if (tabs.value.length <= 1) return;
  const nextTabs = tabs.value.filter((t) => t.id !== id);
  tabs.value = nextTabs;
  if (activeTabId.value === id) {
    activeTabId.value = nextTabs[0]?.id ?? '';
  }
  persistState();
}

function beginRenameTab(tab: SqlTabState): void {
  renamingTabId.value = tab.id;
  renameDraft.value = tab.title;
}

function commitRenameTab(): void {
  const targetId = renamingTabId.value;
  const clean = renameDraft.value.trim();
  renamingTabId.value = null;
  if (!targetId || !clean) return;
  tabs.value = tabs.value.map((t) => (t.id === targetId ? { ...t, title: clean.slice(0, 40) } : t));
  persistState();
}

function toggleSort(colIdx: number): void {
  if (sortColIdx.value !== colIdx) {
    sortColIdx.value = colIdx;
    sortDir.value = SORT_DIR.ASC;
    return;
  }
  if (sortDir.value === SORT_DIR.ASC) {
    sortDir.value = SORT_DIR.DESC;
  } else if (sortDir.value === SORT_DIR.DESC) {
    sortDir.value = SORT_DIR.NONE;
    sortColIdx.value = null;
  } else {
    sortDir.value = SORT_DIR.ASC;
  }
}

function ariaSortFor(colIdx: number): 'ascending' | 'descending' | 'none' {
  if (sortColIdx.value !== colIdx) return 'none';
  if (sortDir.value === SORT_DIR.ASC) return 'ascending';
  if (sortDir.value === SORT_DIR.DESC) return 'descending';
  return 'none';
}

function triggerDownload(content: string, mimeType: string, filename: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  try {
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
  } finally {
    URL.revokeObjectURL(url);
  }
}

function sanitizeDownloadStem(name: string): string {
  const clean = name
    .trim()
    .replace(/[^a-zA-Z0-9._-]+/g, '_')
    .replace(/^_+|_+$/g, '');
  return clean || 'pg-studio';
}

function handleExportCsv(): void {
  const out = queryOutput.value;
  if (!out || out.columns.length === 0) return;
  const csv = exportRowsToCsv(out.columns, displayedRows.value);
  triggerDownload(
    csv,
    'text/csv;charset=utf-8',
    `${sanitizeDownloadStem(props.connection.name)}-query.csv`,
  );
}

function handleExportJson(): void {
  const out = queryOutput.value;
  if (!out || out.columns.length === 0) return;
  const json = exportRowsToJson(out.columns, displayedRows.value);
  triggerDownload(
    json,
    'application/json;charset=utf-8',
    `${sanitizeDownloadStem(props.connection.name)}-query.json`,
  );
}

async function handleRunQuery(): Promise<void> {
  if (!props.canReadDb || runningQuery.value) return;
  const sql = activeSql.value;
  const myEpoch = epoch;
  runningQuery.value = true;
  errorMessage.value = null;
  queryCtrl?.abort();
  const ctrl = new AbortController();
  queryCtrl = ctrl;

  try {
    const res = await queryDbConnection(props.connection.id, { sql }, ctrl.signal);
    if (myEpoch !== epoch || ctrl.signal.aborted) return;
    queryOutput.value = res.data;
    sortColIdx.value = null;
    sortDir.value = SORT_DIR.NONE;
    resultFilter.value = '';
    outputView.value = OUTPUT_VIEW.RESULT;
    recordHistory(sql);
  } catch (err) {
    if (isAbortError(err) || myEpoch !== epoch) return;
    errorMessage.value = err instanceof Error ? err.message : 'Read-only SQL query failed.';
  } finally {
    if (myEpoch === epoch) runningQuery.value = false;
  }
}

async function handleRunExplain(): Promise<void> {
  if (!props.canReadDb || runningExplain.value) return;
  const sql = activeSql.value;
  const myEpoch = epoch;
  runningExplain.value = true;
  errorMessage.value = null;
  explainCtrl?.abort();
  const ctrl = new AbortController();
  explainCtrl = ctrl;

  try {
    const res = await explainHostDbQuery(
      props.connection.node_id,
      {
        connection_id: props.connection.id,
        sql,
        analyze: explainMode.value === EXPLAIN_MODE.ANALYZE,
      },
      ctrl.signal,
    );
    if (myEpoch !== epoch || ctrl.signal.aborted) return;
    explainResult.value = res.data;
    outputView.value = OUTPUT_VIEW.EXPLAIN;
    recordHistory(sql);
  } catch (err) {
    if (isAbortError(err) || myEpoch !== epoch) return;
    errorMessage.value = err instanceof Error ? err.message : 'EXPLAIN execution failed.';
  } finally {
    if (myEpoch === epoch) runningExplain.value = false;
  }
}

function handleEditorKeydown(ev: KeyboardEvent): void {
  if ((ev.ctrlKey || ev.metaKey) && ev.key === 'Enter') {
    ev.preventDefault();
    if (ev.shiftKey) {
      void handleRunExplain();
    } else {
      void handleRunQuery();
    }
  }
}

watch(
  () => [props.connection.id, props.workspaceId] as const,
  () => {
    abortAll();
    queryOutput.value = null;
    explainResult.value = null;
    errorMessage.value = null;
    resultFilter.value = '';
    sortColIdx.value = null;
    sortDir.value = SORT_DIR.NONE;
    hydrateState();
  },
  { immediate: true },
);

watch(
  () => props.open,
  (isOpen) => {
    if (!isOpen) abortAll();
  },
);

onBeforeUnmount(() => abortAll());
</script>

<template>
  <div class="sql-studio-stack">
    <div v-if="!canReadDb" class="card pad-card">
      PostgreSQL read capability (<code>postgres:read</code>) is required to run SQL queries or EXPLAIN plans.
    </div>

    <!-- Multi-Tab Strip -->
    <div class="tab-strip" role="tablist" aria-label="SQL studio query tabs">
      <div
        v-for="tab in tabs"
        :key="tab.id"
        class="sql-tab-pill"
        :class="{ 'is-active': tab.id === activeTabId }"
      >
        <input
          v-if="renamingTabId === tab.id"
          v-model="renameDraft"
          type="text"
          class="input input-sm tab-rename-in"
          aria-label="Rename query tab"
          @keydown.enter.prevent="commitRenameTab"
          @blur="commitRenameTab"
        />
        <button
          v-else
          type="button"
          role="tab"
          class="tab-select-btn"
          :aria-selected="tab.id === activeTabId"
          :data-testid="`pg-sql-tab-${tab.id}`"
          @click="activeTabId = tab.id; persistState()"
          @dblclick="beginRenameTab(tab)"
        >
          {{ tab.title }}
        </button>
        <button
          v-if="tabs.length > 1"
          type="button"
          class="tab-close-btn"
          :aria-label="`Close ${tab.title}`"
          @click="closeTab(tab.id)"
        >
          <BaseIcon name="x" :size="12" />
        </button>
      </div>

      <button
        type="button"
        class="btn btn-secondary btn-xs"
        data-testid="pg-sql-add-tab-btn"
        :disabled="tabs.length >= MAX_SQL_STUDIO_TABS"
        @click="addTab"
      >
        <BaseIcon name="plus" :size="12" /><span>Tab</span>
      </button>

      <button
        type="button"
        class="btn btn-ghost btn-xs"
        data-testid="pg-sql-history-toggle-btn"
        @click="historyOpen = !historyOpen"
      >
        <span>History ({{ history.length }})</span>
      </button>
    </div>

    <!-- Sample Chips & Optional History -->
    <div class="chip-row">
      <button
        v-for="chip in PG_SAMPLE_CHIPS"
        :key="chip.id"
        type="button"
        class="btn btn-secondary btn-xs"
        :data-testid="`pg-chip-${chip.id}`"
        @click="activeSql = chip.sql"
      >
        {{ chip.label }}
      </button>
      <span class="sub-copy">Shortcuts: Ctrl+Enter (Run) · Ctrl+Shift+Enter (EXPLAIN)</span>
    </div>

    <div v-if="historyOpen" class="card history-card" data-testid="pg-sql-history-panel">
      <div v-if="history.length === 0" class="sub-copy">No queries executed on this connection yet.</div>
      <ul v-else class="history-list">
        <li v-for="(entry, idx) in history" :key="idx">
          <button
            type="button"
            class="history-item-btn font-mono"
            @click="activeSql = entry; historyOpen = false"
          >
            {{ entry }}
          </button>
        </li>
      </ul>
    </div>

    <!-- CSP-Safe CodeEditor (SQL) -->
    <div @keydown="handleEditorKeydown">
      <CodeEditor
        v-model="activeSql"
        :language="CODE_LANGUAGE.SQL"
        aria-label="Read-only PostgreSQL SQL editor"
        textarea-test-id="pg-sql-textarea"
        placeholder="SELECT * FROM pg_stat_user_tables LIMIT 50"
        :disabled="!canReadDb || runningQuery || runningExplain"
        min-height="170px"
        max-height="300px"
      />
    </div>

    <!-- Execution & EXPLAIN Bar -->
    <div class="exec-bar">
      <div class="segmented-control" role="group" aria-label="Explain execution mode">
        <button
          type="button"
          class="segmented-btn"
          :class="{ 'is-active': explainMode === EXPLAIN_MODE.PLAN_ONLY }"
          data-testid="pg-explain-mode-plan"
          @click="explainMode = EXPLAIN_MODE.PLAN_ONLY"
        >
          Plan Only
        </button>
        <button
          type="button"
          class="segmented-btn"
          :class="{ 'is-active': explainMode === EXPLAIN_MODE.ANALYZE }"
          data-testid="pg-explain-mode-analyze"
          @click="explainMode = EXPLAIN_MODE.ANALYZE"
        >
          Analyze + Buffers
        </button>
      </div>

      <div class="chip-row">
        <button
          type="button"
          class="btn btn-secondary btn-xs"
          data-testid="pg-explain-btn"
          :disabled="!canReadDb || runningExplain || !activeSql.trim()"
          @click="handleRunExplain"
        >
          <span v-if="runningExplain" class="spinner" aria-hidden="true" />
          <BaseIcon v-else name="activity" :size="13" />
          <span>Explain</span>
        </button>
        <button
          type="button"
          class="btn btn-primary btn-xs"
          data-testid="db-run-query-btn"
          :disabled="!canReadDb || runningQuery || !activeSql.trim()"
          @click="handleRunQuery"
        >
          <span v-if="runningQuery" class="spinner" aria-hidden="true" />
          <span>Run Read-Only Query</span>
        </button>
      </div>
    </div>

    <div v-if="errorMessage" class="alert-banner" role="alert" data-testid="db-query-error">
      <BaseIcon name="alert-circle" :size="16" /><span>{{ errorMessage }}</span>
    </div>

    <!-- Result vs Visual EXPLAIN Switcher -->
    <div v-if="queryOutput || explainResult" class="output-section">
      <div class="output-bar">
        <div class="segmented-control" role="group" aria-label="Studio output view">
          <button
            type="button"
            class="segmented-btn"
            :class="{ 'is-active': outputView === OUTPUT_VIEW.RESULT }"
            :disabled="!queryOutput"
            data-testid="pg-output-view-result"
            @click="outputView = OUTPUT_VIEW.RESULT"
          >
            Result Grid
          </button>
          <button
            type="button"
            class="segmented-btn"
            :class="{ 'is-active': outputView === OUTPUT_VIEW.EXPLAIN }"
            :disabled="!explainResult"
            data-testid="pg-output-view-explain"
            @click="outputView = OUTPUT_VIEW.EXPLAIN"
          >
            Visual EXPLAIN
          </button>
        </div>

        <div v-if="outputView === OUTPUT_VIEW.RESULT && queryOutput" class="chip-row">
          <span class="badge badge-neutral font-mono">{{ displayedRows.length }} / {{ queryOutput.row_count }} rows</span>
          <span class="badge badge-neutral font-mono">{{ queryOutput.duration_ms }} ms</span>
          <span v-if="queryOutput.truncated" class="badge badge-amber">Truncated</span>
        </div>
      </div>

      <!-- Sortable / Filterable / Exportable Grid -->
      <div v-if="outputView === OUTPUT_VIEW.RESULT && queryOutput" class="result-stack" data-testid="db-query-result">
        <div v-if="queryOutput.columns.length > 0" class="grid-tools">
          <label :for="filterInputId" class="sr-only">Filter query result rows</label>
          <input
            :id="filterInputId"
            v-model="resultFilter"
            type="search"
            class="input input-sm grid-filter"
            placeholder="Filter result rows..."
            data-testid="pg-result-filter-input"
          />
          <div class="chip-row">
            <button
              type="button"
              class="btn btn-secondary btn-xs"
              data-testid="pg-studio-export-csv-btn"
              @click="handleExportCsv"
            >
              Export CSV
            </button>
            <button
              type="button"
              class="btn btn-secondary btn-xs"
              data-testid="pg-studio-export-json-btn"
              @click="handleExportJson"
            >
              Export JSON
            </button>
          </div>
        </div>

        <div v-if="queryOutput.columns.length > 0" class="table-scroll-wrapper">
          <table class="operational-table">
            <thead>
              <tr>
                <th
                  v-for="(col, colIdx) in queryOutput.columns"
                  :key="col"
                  scope="col"
                  :aria-sort="ariaSortFor(colIdx)"
                >
                  <button
                    type="button"
                    class="sort-col-btn font-mono"
                    :data-testid="`pg-grid-sort-${col}`"
                    @click="toggleSort(colIdx)"
                  >
                    <span>{{ col }}</span>
                    <BaseIcon
                      :name="
                        sortColIdx === colIdx && sortDir === SORT_DIR.ASC
                          ? 'chevron-up'
                          : sortColIdx === colIdx && sortDir === SORT_DIR.DESC
                            ? 'chevron-down'
                            : 'arrow-up-down'
                      "
                      :size="12"
                    />
                  </button>
                </th>
              </tr>
            </thead>
            <tbody>
              <tr v-if="displayedRows.length === 0">
                <td :colspan="queryOutput.columns.length" class="empty-cell">No matching rows.</td>
              </tr>
              <tr v-for="(row, rIdx) in displayedRows" :key="rIdx">
                <td v-for="(cell, cIdx) in row" :key="cIdx" class="font-mono cell-val">
                  <span v-if="cell === null" class="null-pill">NULL</span>
                  <span v-else>{{ cell }}</span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <pre v-else class="output-pre font-mono">{{ queryOutput.raw_output ?? '(empty output)' }}</pre>
      </div>

      <!-- Visual EXPLAIN Tree -->
      <PgExplainPlanTree
        v-else-if="outputView === OUTPUT_VIEW.EXPLAIN && explainResult"
        :result="explainResult"
      />
    </div>
  </div>
</template>

<style scoped>
.sql-studio-stack, .output-section, .result-stack { display: flex; flex-direction: column; gap: 10px; min-width: 0; }
.tab-strip { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; border-bottom: 1px solid var(--color-border-subtle); padding-bottom: 8px; }
.sql-tab-pill { display: inline-flex; align-items: center; gap: 4px; border: 1px solid var(--color-border-subtle); border-radius: var(--rounded-md); background-color: var(--bg-surface); padding: 2px 6px; }
.sql-tab-pill.is-active { background-color: var(--bg-card); border-color: var(--border-interactive-hover); }
.tab-select-btn { border: 0; background: transparent; color: var(--text-primary); font-size: var(--text-caption); font-weight: 500; padding: 2px 4px; cursor: pointer; }
.tab-close-btn { border: 0; background: transparent; color: var(--text-muted); padding: 2px; cursor: pointer; display: inline-flex; align-items: center; }
.tab-close-btn:hover { color: var(--text-primary); }
.tab-rename-in { width: 110px; height: 24px; }
.chip-row { display: inline-flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.exec-bar, .output-bar, .grid-tools { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.grid-filter { flex: 1 1 180px; min-width: 140px; max-width: 300px; }
.sort-col-btn { display: inline-flex; align-items: center; gap: 4px; border: 0; background: transparent; color: inherit; font: inherit; padding: 0; cursor: pointer; }
.history-card { padding: 8px; max-height: 160px; overflow-y: auto; }
.history-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 4px; }
.history-item-btn { width: 100%; text-align: left; border: 0; background: transparent; color: var(--text-secondary); padding: 5px 8px; border-radius: var(--rounded-sm); font-size: 11px; cursor: pointer; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.history-item-btn:hover { background-color: var(--bg-tonal-subtle); color: var(--text-primary); }
.cell-val { max-width: 260px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.null-pill { font-size: 11px; color: var(--text-muted); font-style: italic; }
.output-pre { margin: 0; padding: 10px; border-radius: var(--rounded-md); background-color: var(--bg-terminal); border: 1px solid var(--color-border-subtle); font-size: 12px; max-height: 240px; overflow: auto; white-space: pre-wrap; }
.empty-cell { text-align: center; color: var(--text-muted); padding: 14px 10px; }
.pad-card { padding: 12px; }
.sub-copy { font-size: 11px; color: var(--text-muted); }
.sr-only { position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden; clip: rect(0, 0, 0, 0); border: 0; }
</style>
