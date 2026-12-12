<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import {
  EXPLAIN_HEAT,
  EXPLAIN_MAX_DEPTH,
  analyzeExplainPlan,
  type DbExplainResult,
  type ExplainHeatLevel,
  type ExplainPlanFlatNode,
} from '@/api/dbStudio';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CodeEditor from '@/components/common/CodeEditor.vue';
import MetricBar from '@/components/common/MetricBar.vue';
import { CODE_LANGUAGE } from '@/utils/codeTokenizer';

const EXPLAIN_VIEW = {
  TREE: 'tree',
  RAW: 'raw',
} as const;
type ExplainViewMode = (typeof EXPLAIN_VIEW)[keyof typeof EXPLAIN_VIEW];

const props = defineProps<{
  result: DbExplainResult;
}>();

const viewMode = ref<ExplainViewMode>(EXPLAIN_VIEW.TREE);
const collapsedIds = ref<Set<string>>(new Set());

const analysis = computed(() => analyzeExplainPlan(props.result.plan_json, EXPLAIN_MAX_DEPTH));

const prettyPlanJson = computed(() => {
  try {
    return JSON.stringify(props.result.plan_json, null, 2);
  } catch {
    return String(props.result.plan_json ?? '');
  }
});

const parentById = computed(() => {
  const m = new Map<string, string | null>();
  for (const node of analysis.value?.nodes ?? []) {
    m.set(node.id, node.parentId);
  }
  return m;
});

const visibleNodes = computed<ExplainPlanFlatNode[]>(() => {
  const list = analysis.value?.nodes ?? [];
  if (collapsedIds.value.size === 0) return list;
  return list.filter((node) => {
    let cursor = node.parentId;
    while (cursor) {
      if (collapsedIds.value.has(cursor)) return false;
      cursor = parentById.value.get(cursor) ?? null;
    }
    return true;
  });
});

const planningTimeDisplay = computed(() => {
  const ms = props.result.planning_time_ms ?? analysis.value?.planningTimeMs ?? null;
  return ms !== null ? `${ms.toFixed(2)} ms` : '--';
});

const executionTimeDisplay = computed(() => {
  const ms = props.result.execution_time_ms ?? analysis.value?.executionTimeMs ?? null;
  return ms !== null ? `${ms.toFixed(2)} ms` : '--';
});

const totalCostDisplay = computed(() => {
  const cost = props.result.total_cost ?? analysis.value?.totalCost ?? null;
  return cost !== null ? cost.toFixed(2) : '--';
});

function heatBadgeClass(heat: ExplainHeatLevel): string {
  if (heat === EXPLAIN_HEAT.HOT) return 'badge-rose';
  if (heat === EXPLAIN_HEAT.WARM) return 'badge-amber';
  return 'badge-emerald';
}

function heatMetricTone(heat: ExplainHeatLevel): 'danger' | 'warning' | 'emerald' {
  if (heat === EXPLAIN_HEAT.HOT) return 'danger';
  if (heat === EXPLAIN_HEAT.WARM) return 'warning';
  return 'emerald';
}

function toggleCollapse(id: string): void {
  const next = new Set(collapsedIds.value);
  if (next.has(id)) {
    next.delete(id);
  } else {
    next.add(id);
  }
  collapsedIds.value = next;
}

function formatMs(val: number | null): string {
  if (val === null) return '--';
  return `${val.toFixed(2)} ms`;
}

function nodeSubtitle(node: ExplainPlanFlatNode): string {
  const parts: string[] = [];
  if (node.relationName) {
    parts.push(node.schema ? `${node.schema}.${node.relationName}` : node.relationName);
  }
  if (node.indexName) parts.push(`using ${node.indexName}`);
  if (node.joinType) parts.push(`${node.joinType} Join`);
  return parts.join(' · ');
}

watch(
  () => props.result,
  () => {
    collapsedIds.value = new Set();
  },
);
</script>

<template>
  <div class="explain-shell" data-testid="pg-explain-plan-tree">
    <header class="explain-head">
      <div class="pill-row">
        <span class="badge font-mono" :class="result.analyze ? 'badge-sky' : 'badge-neutral'">
          {{ result.analyze ? 'EXPLAIN (ANALYZE, BUFFERS)' : 'EXPLAIN (Plan Only)' }}
        </span>
        <span class="badge badge-neutral font-mono">Planning: {{ planningTimeDisplay }}</span>
        <span v-if="result.analyze" class="badge badge-neutral font-mono">Execution: {{ executionTimeDisplay }}</span>
        <span class="badge badge-neutral font-mono">Cost: {{ totalCostDisplay }}</span>
        <span
          v-if="analysis && analysis.bufferHitRatioPct !== null"
          class="badge badge-emerald font-mono"
        >
          Buffers Hit: {{ analysis.bufferHitRatioPct.toFixed(1) }}% ({{ analysis.totalBufferHit }} hit / {{ analysis.totalBufferRead }} read)
        </span>
        <span
          v-if="result.truncated || analysis?.depthTruncated"
          class="badge badge-amber"
          data-testid="explain-truncated-badge"
        >
          Truncated
        </span>
      </div>

      <div class="segmented-control" role="group" aria-label="Explain display mode">
        <button
          type="button"
          class="segmented-btn"
          :class="{ 'is-active': viewMode === EXPLAIN_VIEW.TREE }"
          data-testid="explain-view-tree-btn"
          @click="viewMode = EXPLAIN_VIEW.TREE"
        >
          Visual Tree
        </button>
        <button
          type="button"
          class="segmented-btn"
          :class="{ 'is-active': viewMode === EXPLAIN_VIEW.RAW }"
          data-testid="explain-view-raw-btn"
          @click="viewMode = EXPLAIN_VIEW.RAW"
        >
          Raw JSON
        </button>
      </div>
    </header>

    <div v-if="viewMode === EXPLAIN_VIEW.RAW" class="raw-wrap">
      <CodeEditor
        :model-value="prettyPlanJson"
        :language="CODE_LANGUAGE.JSON"
        readonly
        aria-label="Raw EXPLAIN JSON plan"
        textarea-test-id="explain-raw-json-editor"
        min-height="220px"
        max-height="420px"
      />
    </div>

    <div v-else-if="!analysis || analysis.nodes.length === 0" class="card pad-card sub-copy">
      No structured PostgreSQL plan nodes returned. Switch to Raw JSON to inspect output.
    </div>

    <ul v-else class="plan-tree-list" role="tree" aria-label="PostgreSQL query plan tree">
      <li
        v-for="node in visibleNodes"
        :key="node.id"
        role="treeitem"
        :aria-expanded="node.hasChildren ? !collapsedIds.has(node.id) : undefined"
        class="plan-node-item"
        :style="{ paddingLeft: `${Math.min(node.depth, 12) * 16}px` }"
      >
        <div class="card plan-node-card" :class="{ 'is-hottest': node.isHottest }">
          <div class="node-top-row">
            <div class="node-title-group">
              <button
                v-if="node.hasChildren"
                type="button"
                class="btn btn-ghost btn-xs icon-btn"
                :aria-label="collapsedIds.has(node.id) ? 'Expand plan subtree' : 'Collapse plan subtree'"
                :data-testid="`explain-toggle-${node.id}`"
                @click="toggleCollapse(node.id)"
              >
                <BaseIcon :name="collapsedIds.has(node.id) ? 'chevron-right' : 'chevron-down'" :size="13" />
              </button>
              <span v-else class="leaf-spacer" aria-hidden="true" />

              <strong class="node-type font-mono">{{ node.nodeType }}</strong>
              <span v-if="nodeSubtitle(node)" class="node-rel font-mono">{{ nodeSubtitle(node) }}</span>
            </div>

            <div class="pill-row">
              <span
                v-if="node.isHottest"
                class="badge badge-rose font-mono"
                data-testid="explain-hottest-badge"
              >
                Hottest Node
              </span>
              <span
                v-if="node.seqScanWarning"
                class="badge badge-amber font-mono"
                data-testid="explain-seqscan-warn"
              >
                Seq Scan Warning
              </span>
              <span
                v-if="node.exclusiveTimeMs !== null"
                class="badge font-mono"
                :class="heatBadgeClass(node.heat)"
              >
                Excl {{ formatMs(node.exclusiveTimeMs) }}
                <template v-if="node.exclusiveTimeSharePct !== null">
                  ({{ node.exclusiveTimeSharePct.toFixed(0) }}%)
                </template>
              </span>
              <span v-else-if="node.totalCost !== null" class="badge badge-neutral font-mono">
                Cost {{ node.totalCost.toFixed(1) }}
              </span>
            </div>
          </div>

          <MetricBar
            v-if="node.exclusiveTimeSharePct !== null"
            :value="node.exclusiveTimeSharePct"
            :label="`${node.nodeType} exclusive time share`"
            :tone="heatMetricTone(node.heat)"
            :show-value="false"
          />

          <div class="node-metrics font-mono">
            <span v-if="node.actualRows !== null">Actual Rows: {{ node.actualRows.toLocaleString('en-US') }}</span>
            <span v-if="node.planRows !== null">Est Rows: {{ node.planRows.toLocaleString('en-US') }}</span>
            <span v-if="node.actualLoops > 1">Loops: {{ node.actualLoops }}</span>
            <span v-if="node.inclusiveTimeMs !== null">Incl: {{ formatMs(node.inclusiveTimeMs) }}</span>
            <span v-if="node.sharedHitBlocks > 0 || node.sharedReadBlocks > 0">
              Buffers: {{ node.sharedHitBlocks }} hit / {{ node.sharedReadBlocks }} read
              <template v-if="node.bufferHitRatioPct !== null">({{ node.bufferHitRatioPct.toFixed(0) }}%)</template>
            </span>
            <span v-if="node.rowsRemovedByFilter !== null && node.rowsRemovedByFilter > 0" class="warn-txt">
              Filtered Out: {{ node.rowsRemovedByFilter.toLocaleString('en-US') }}
            </span>
          </div>

          <div v-if="node.filter || node.indexCond || node.hashCond" class="node-conds font-mono">
            <code v-if="node.indexCond">Index Cond: {{ node.indexCond }}</code>
            <code v-if="node.hashCond">Hash Cond: {{ node.hashCond }}</code>
            <code v-if="node.filter">Filter: {{ node.filter }}</code>
          </div>
        </div>
      </li>
    </ul>
  </div>
</template>

<style scoped>
.explain-shell, .raw-wrap { display: flex; flex-direction: column; gap: 10px; min-width: 0; }
.explain-head, .node-top-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.pill-row, .node-title-group { display: inline-flex; align-items: center; gap: 6px; flex-wrap: wrap; min-width: 0; }
.plan-tree-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 6px; }
.plan-node-item { min-width: 0; }
.plan-node-card { padding: 10px 12px; display: flex; flex-direction: column; gap: 6px; }
.plan-node-card.is-hottest { border-color: var(--color-status-offline-border); }
.leaf-spacer { display: inline-block; width: 20px; flex-shrink: 0; }
.node-type { font-size: var(--text-caption); color: var(--text-primary); }
.node-rel { font-size: 11px; color: var(--text-secondary); }
.node-metrics { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; font-size: 11px; color: var(--text-muted); }
.warn-txt { color: var(--color-status-warning); font-weight: 600; }
.node-conds { display: flex; flex-direction: column; gap: 2px; font-size: 11px; color: var(--text-secondary); background-color: var(--bg-field); padding: 6px 8px; border-radius: var(--rounded-sm); border: 1px solid var(--color-border-subtle); overflow-wrap: anywhere; }
.pad-card { padding: 12px; }
.sub-copy { font-size: var(--text-caption); color: var(--text-muted); }
</style>
