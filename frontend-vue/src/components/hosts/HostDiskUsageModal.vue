<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import { ApiError } from '@/api/client';
import {
  DISK_USAGE_BOUNDS,
  analyzeHostDiskUsage,
  type DiskUsageNode,
  type DiskUsageResponse,
} from '@/api/hostDiagnostics';
import { CAPABILITY, RESOURCE_KIND } from '@/api/iam';
import BaseIcon from '@/components/common/BaseIcon.vue';
import MetricBar from '@/components/common/MetricBar.vue';
import { useAuthStore } from '@/stores/authStore';
import { computeRatioPct, formatBytes, formatUtcTimestamp, isAbortError } from '@/utils/format';

const props = withDefaults(
  defineProps<{
    open: boolean;
    nodeId: string;
    clusterId?: string | null;
    hostname: string;
    initialPath?: string;
  }>(),
  {
    clusterId: null,
    initialPath: '/',
  },
);

const emit = defineEmits<{ close: [] }>();

const auth = useAuthStore();
const titleId = `du-modal-title-${useId()}`;

const DEPTH_OPTIONS = [1, 2, 3, 4] as const;
const TOP_N_OPTIONS = [15, 30, 50, 100] as const;

const pathInput = ref(props.initialPath || '/');
const maxDepth = ref<number>(DISK_USAGE_BOUNDS.DEFAULT_DEPTH);
const topN = ref<number>(DISK_USAGE_BOUNDS.DEFAULT_TOP_N);
const oneFileSystem = ref(true);

const loading = ref(false);
const errorMessage = ref<string | null>(null);
const report = ref<DiskUsageResponse | null>(null);
const expandedPaths = ref<Set<string>>(new Set());

let activeController: AbortController | null = null;
let fetchEpoch = 0;

interface FlattenedNodeRow {
  node: DiskUsageNode;
  depth: number;
  hasChildren: boolean;
  expanded: boolean;
  pct: number;
}

const canAnalyze = computed(
  () =>
    Boolean(props.nodeId) &&
    auth.can(CAPABILITY.HOST_FILES_READ, {
      resourceKind: RESOURCE_KIND.NODE,
      resourceId: props.nodeId,
      clusterId: props.clusterId ?? null,
    }),
);

const flattenedRows = computed<FlattenedNodeRow[]>(() => {
  if (!report.value) return [];
  const total = Math.max(1, report.value.total_bytes || report.value.root.size_bytes || 1);
  const out: FlattenedNodeRow[] = [];

  function walk(node: DiskUsageNode, depth: number): void {
    const children = node.children ?? [];
    const hasChildren = children.length > 0;
    const isExpanded = depth === 0 || expandedPaths.value.has(node.path);
    out.push({
      node,
      depth,
      hasChildren,
      expanded: isExpanded,
      pct: computeRatioPct(node.size_bytes, total) ?? 0,
    });
    if (hasChildren && isExpanded) {
      for (const child of children) {
        walk(child, depth + 1);
      }
    }
  }

  walk(report.value.root, 0);
  return out;
});

function toggleExpand(path: string): void {
  const next = new Set(expandedPaths.value);
  if (next.has(path)) {
    next.delete(path);
  } else {
    next.add(path);
  }
  expandedPaths.value = next;
}

async function runAnalysis(): Promise<void> {
  if (!props.open || !canAnalyze.value) return;

  fetchEpoch += 1;
  const myEpoch = fetchEpoch;
  activeController?.abort();
  const ctrl = new AbortController();
  activeController = ctrl;

  loading.value = true;
  errorMessage.value = null;

  try {
    const cleanPath = pathInput.value.trim() || '/';
    const res = await analyzeHostDiskUsage(
      props.nodeId,
      {
        path: cleanPath,
        max_depth: maxDepth.value,
        top_n: topN.value,
        one_file_system: oneFileSystem.value,
      },
      ctrl.signal,
    );
    if (myEpoch !== fetchEpoch || ctrl.signal.aborted) return;
    report.value = res.data;
    const defaults = new Set<string>([res.data.root.path]);
    for (const child of res.data.root.children ?? []) {
      defaults.add(child.path);
    }
    expandedPaths.value = defaults;
  } catch (err) {
    if (isAbortError(err) || myEpoch !== fetchEpoch) return;
    errorMessage.value =
      err instanceof ApiError || err instanceof Error
        ? err.message
        : 'Failed to analyze disk usage on target host.';
  } finally {
    if (myEpoch === fetchEpoch) {
      loading.value = false;
      activeController = null;
    }
  }
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && props.open) {
    event.preventDefault();
    emit('close');
  }
}

watch(
  () => [props.open, props.nodeId, props.clusterId ?? '', props.initialPath] as const,
  ([isOpen, nodeId, _clusterId, initPath], prev) => {
    const prevNodeId = prev?.[1];
    if (!isOpen || (prevNodeId !== undefined && prevNodeId !== nodeId)) {
      fetchEpoch += 1;
      activeController?.abort();
      activeController = null;
      report.value = null;
      errorMessage.value = null;
      expandedPaths.value = new Set();
    }
    if (isOpen) {
      pathInput.value = initPath?.trim() || '/';
      window.addEventListener('keydown', onKeydown);
      void runAnalysis();
    } else {
      window.removeEventListener('keydown', onKeydown);
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  window.removeEventListener('keydown', onKeydown);
  fetchEpoch += 1;
  activeController?.abort();
  activeController = null;
});
</script>

<template>
  <Teleport to="body">
    <div v-if="open" class="modal-backdrop z-100" @click.self="emit('close')">
      <section
        class="modal-dialog du-modal"
        role="dialog"
        aria-modal="true"
        :aria-labelledby="titleId"
        data-testid="host-disk-usage-modal"
      >
        <header class="du-head">
          <div>
            <h2 :id="titleId" class="modal-title">Disk Usage Analyzer</h2>
            <p class="du-sub font-mono">{{ hostname }}</p>
          </div>
          <button
            type="button"
            class="btn btn-ghost icon-btn"
            aria-label="Close disk usage modal"
            @click="emit('close')"
          >
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <div v-if="!canAnalyze" class="tone-banner-info" role="status" data-testid="du-forbidden-banner">
          <BaseIcon name="lock" :size="15" />
          <span>Disk usage analysis requires <span class="font-mono">host_files:read</span> permission.</span>
        </div>

        <template v-else>
          <form class="du-controls" @submit.prevent="runAnalysis">
            <label class="field-group field-path">
              <span class="field-label">Root Path</span>
              <input
                v-model="pathInput"
                type="text"
                class="input input-sm font-mono"
                data-testid="du-path-input"
                placeholder="/var/log"
                :disabled="loading"
              />
            </label>

            <label class="field-group">
              <span class="field-label">Depth</span>
              <select
                v-model.number="maxDepth"
                class="select select-sm font-mono"
                data-testid="du-depth-select"
                :disabled="loading"
                @change="runAnalysis"
              >
                <option v-for="d in DEPTH_OPTIONS" :key="d" :value="d">Depth {{ d }}</option>
              </select>
            </label>

            <label class="field-group">
              <span class="field-label">Top N</span>
              <select
                v-model.number="topN"
                class="select select-sm font-mono"
                data-testid="du-topn-select"
                :disabled="loading"
                @change="runAnalysis"
              >
                <option v-for="n in TOP_N_OPTIONS" :key="n" :value="n">Top {{ n }}</option>
              </select>
            </label>

            <button
              type="submit"
              class="btn btn-primary btn-sm"
              data-testid="du-analyze-btn"
              :disabled="loading || !pathInput.trim()"
            >
              <span v-if="loading" class="spinner" aria-hidden="true" />
              <BaseIcon v-else name="hard-drive" :size="14" />
              <span>{{ loading ? 'Scanning...' : 'Analyze' }}</span>
            </button>
          </form>

          <label class="du-x-toggle">
            <input v-model="oneFileSystem" type="checkbox" :disabled="loading" @change="runAnalysis" />
            <span>Stay on single filesystem (<span class="font-mono">-x</span>, skips cross-mount points)</span>
          </label>

          <div v-if="errorMessage" class="alert-banner" role="alert" data-testid="du-error">
            <BaseIcon name="alert-circle" :size="15" />
            <span>{{ errorMessage }}</span>
          </div>

          <div v-if="loading && !report" class="du-empty">Scanning directory usage...</div>

          <template v-else-if="report">
            <div class="du-summary">
              <span class="badge badge-sky font-mono">Total: {{ formatBytes(report.total_bytes) }}</span>
              <span class="badge badge-neutral font-mono">{{ report.visited_entries.toLocaleString() }} entries</span>
              <span class="badge badge-neutral font-mono">{{ report.elapsed_ms }} ms</span>
              <span
                v-if="report.truncated"
                class="badge badge-amber font-mono"
                :title="report.truncated_reason ?? undefined"
                data-testid="du-truncated-badge"
              >
                Truncated{{ report.truncated_reason ? ` · ${report.truncated_reason}` : '' }}
              </span>
            </div>

            <div class="du-tree">
              <div
                v-for="row in flattenedRows"
                :key="row.node.path"
                class="du-row"
                :data-testid="`du-node-${row.node.path}`"
              >
                <div class="du-path-cell" :style="{ paddingLeft: `${row.depth * 18}px` }">
                  <button
                    v-if="row.hasChildren"
                    type="button"
                    class="du-expand-btn"
                    :aria-expanded="row.expanded"
                    :aria-label="`Toggle ${row.node.path}`"
                    @click="toggleExpand(row.node.path)"
                  >
                    <BaseIcon :name="row.expanded ? 'chevron-down' : 'chevron-right'" :size="13" />
                  </button>
                  <span v-else class="du-expand-spacer" aria-hidden="true" />
                  <BaseIcon :name="row.node.is_dir ? 'lucide:folder' : 'file-text'" :size="14" />
                  <span class="font-mono du-path-text" :title="row.node.path">{{ row.node.path }}</span>
                </div>

                <div class="du-bar-cell">
                  <MetricBar :value="row.pct" :label="`Disk share for ${row.node.path}`" />
                </div>

                <div class="du-size-cell font-mono tabular-nums">
                  <span>{{ formatBytes(row.node.size_bytes) }}</span>
                  <span class="du-counts">{{ row.node.file_count }}f / {{ row.node.dir_count }}d</span>
                </div>
              </div>
            </div>

            <div class="du-foot font-mono">
              Collected {{ formatUtcTimestamp(report.collected_at) }}
            </div>
          </template>
        </template>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.du-modal { width: min(860px, 95vw); max-height: 88vh; display: flex; flex-direction: column; gap: 12px; }
.du-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 10px; }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; margin: 0; }
.du-sub { font-size: 11px; color: var(--text-muted); margin: 2px 0 0; }
.du-controls { display: flex; align-items: flex-end; gap: 8px; flex-wrap: wrap; }
.field-group { display: flex; flex-direction: column; gap: 4px; }
.field-path { flex: 1 1 240px; min-width: 180px; }
.du-x-toggle { display: inline-flex; align-items: center; gap: 8px; font-size: var(--text-caption); color: var(--text-secondary); cursor: pointer; }
.du-summary { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.du-tree {
  display: flex;
  flex-direction: column;
  gap: 6px;
  max-height: 460px;
  overflow: auto;
  padding: 8px;
  border-radius: var(--rounded-md);
  background: var(--surface-1);
  border: 1px solid var(--color-border-subtle);
}
.du-row {
  display: grid;
  grid-template-columns: minmax(180px, 1.5fr) minmax(140px, 1fr) auto;
  align-items: center;
  gap: 12px;
  padding: 6px 8px;
  border-radius: var(--rounded-sm);
  background: var(--surface-2);
}
.du-path-cell { display: flex; align-items: center; gap: 6px; min-width: 0; }
.du-path-text { font-size: 12px; color: var(--text-primary); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.du-expand-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 22px;
  height: 22px;
  border: 0;
  border-radius: var(--rounded-sm);
  background: transparent;
  color: var(--text-secondary);
  cursor: pointer;
}
.du-expand-btn:hover { background: var(--bg-tonal-subtle); color: var(--text-primary); }
.du-expand-spacer { width: 22px; flex-shrink: 0; }
.du-bar-cell { min-width: 120px; }
.du-size-cell { display: flex; flex-direction: column; align-items: flex-end; font-size: 12px; color: var(--text-primary); white-space: nowrap; }
.du-counts { font-size: 10.5px; color: var(--text-muted); }
.du-empty { padding: 24px; text-align: center; color: var(--text-muted); font-size: var(--text-body-sm); }
.tone-banner-info { display: flex; align-items: center; gap: 8px; padding: 10px 12px; border-radius: var(--rounded-md); background: var(--bg-pill-sky); border: 1px solid var(--border-pill-sky); color: var(--fg-pill-sky); font-size: var(--text-caption); }
.du-foot { font-size: 11px; color: var(--text-muted); text-align: right; }
@media (max-width: 767px) {
  .du-row { grid-template-columns: 1fr; gap: 6px; }
  .du-size-cell { flex-direction: row; justify-content: space-between; }
  .btn { min-height: 44px; min-width: 44px; }
}
</style>
