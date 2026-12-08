<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import type { ClusterSummaryDto } from '@/api/hosts';
import {
  getK8sTopology,
  type K8sTopologyDagDto,
  type K8sTopologyEdgeDto,
  type K8sTopologyNodeDto,
} from '@/api/k8sExtended';
import BaseIcon from '@/components/common/BaseIcon.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import { isAbortError } from '@/utils/format';
import { PAGE_SELECT_UI } from '@/utils/selectUi';

const pageSelectUi = { ...PAGE_SELECT_UI };

const props = defineProps<{
  clusters: ClusterSummaryDto[];
  selectedClusterId: string;
  selectedNamespace: string;
  workspaceId: string;
}>();

const LAYER_ORDER = ['Ingress', 'Service', 'Deployment', 'Pod'] as const;

const search = ref('');
const targetClusterId = ref('');
const namespaceFilter = ref('all');
const dag = ref<K8sTopologyDagDto>({ nodes: [], edges: [] });
const loading = ref(false);
const loadError = ref<string | null>(null);
const selectedNodeId = ref<string | null>(null);

let controller: AbortController | null = null;
let loadEpoch = 0;

const k8sClusters = computed(() =>
  props.clusters.filter((c) => c.kind === 'kubernetes'),
);

const availableNamespaces = computed(() => {
  const set = new Set<string>();
  for (const n of dag.value.nodes) {
    if (n.namespace) set.add(n.namespace);
  }
  if (props.selectedNamespace && props.selectedNamespace !== 'all') {
    set.add(props.selectedNamespace);
  }
  return Array.from(set).sort();
});

const filteredNodes = computed(() => {
  const q = search.value.trim().toLowerCase();
  return dag.value.nodes.filter(
    (n) =>
      !q ||
      n.name.toLowerCase().includes(q) ||
      n.namespace.toLowerCase().includes(q) ||
      n.kind.toLowerCase().includes(q),
  );
});

const lanes = computed(() =>
  LAYER_ORDER.map((kind) => ({
    kind,
    label: `${kind}${kind === 'Ingress' ? 'es' : 's'}`,
    nodes: filteredNodes.value.filter((n) => n.kind === kind),
  })),
);

const nodeById = computed(() => {
  const map = new Map<string, K8sTopologyNodeDto>();
  for (const n of dag.value.nodes) map.set(n.id, n);
  return map;
});

const selectedNode = computed(() =>
  selectedNodeId.value ? nodeById.value.get(selectedNodeId.value) ?? null : null,
);

const relatedNodeIds = computed(() => {
  const set = new Set<string>();
  if (!selectedNodeId.value) return set;
  set.add(selectedNodeId.value);
  for (const e of dag.value.edges) {
    if (e.source === selectedNodeId.value) set.add(e.target);
    if (e.target === selectedNodeId.value) set.add(e.source);
  }
  return set;
});

const incomingEdges = computed(() =>
  selectedNodeId.value ? dag.value.edges.filter((e) => e.target === selectedNodeId.value) : [],
);

const outgoingEdges = computed(() =>
  selectedNodeId.value ? dag.value.edges.filter((e) => e.source === selectedNodeId.value) : [],
);

function edgesForNode(id: string): { incoming: K8sTopologyEdgeDto[]; outgoing: K8sTopologyEdgeDto[] } {
  return {
    incoming: dag.value.edges.filter((e) => e.target === id),
    outgoing: dag.value.edges.filter((e) => e.source === id),
  };
}

function syncClusterDefault(): void {
  if (props.selectedClusterId && props.selectedClusterId !== 'all') {
    targetClusterId.value = props.selectedClusterId;
    return;
  }
  if (!targetClusterId.value || !k8sClusters.value.some((c) => c.id === targetClusterId.value)) {
    const healthy = k8sClusters.value.find((c) => c.status === 'healthy');
    targetClusterId.value = healthy?.id ?? k8sClusters.value[0]?.id ?? '';
  }
}

async function loadTopology(): Promise<void> {
  if (k8sClusters.value.length === 0) {
    dag.value = { nodes: [], edges: [] };
    loading.value = false;
    loadError.value = null;
    return;
  }
  syncClusterDefault();
  controller?.abort();
  const reqCtrl = new AbortController();
  controller = reqCtrl;
  const epoch = ++loadEpoch;
  const wsAtStart = props.workspaceId;
  loading.value = true;
  loadError.value = null;

  try {
    const res = await getK8sTopology(
      {
        cluster_id: targetClusterId.value || undefined,
        namespace: namespaceFilter.value !== 'all' ? namespaceFilter.value : undefined,
      },
      reqCtrl.signal,
    );
    if (epoch !== loadEpoch || reqCtrl.signal.aborted || props.workspaceId !== wsAtStart) {
      return;
    }
    dag.value = res.data ?? { nodes: [], edges: [] };
  } catch (err) {
    if (isAbortError(err) || reqCtrl.signal.aborted || epoch !== loadEpoch) return;
    loadError.value = err instanceof Error ? err.message : 'Failed to load Kubernetes service topology.';
  } finally {
    if (epoch === loadEpoch) {
      loading.value = false;
    }
  }
}

watch(
  () => [props.selectedClusterId, props.clusters.length],
  () => {
    syncClusterDefault();
    void loadTopology();
  },
);

watch(
  () => props.selectedNamespace,
  (ns) => {
    namespaceFilter.value = ns || 'all';
    void loadTopology();
  },
);

watch(
  () => props.workspaceId,
  (nextWs, prevWs) => {
    if (!nextWs || nextWs === prevWs) return;
    loadEpoch += 1;
    controller?.abort();
    dag.value = { nodes: [], edges: [] };
    selectedNodeId.value = null;
    targetClusterId.value = '';
    namespaceFilter.value = 'all';
    loadError.value = null;
    void loadTopology();
  },
);

onMounted(() => {
  syncClusterDefault();
  if (props.selectedNamespace) namespaceFilter.value = props.selectedNamespace;
  void loadTopology();
});

onUnmounted(() => {
  loadEpoch += 1;
  controller?.abort();
});

defineExpose({ refresh: loadTopology });
</script>

<template>
  <div class="topo-tab">
    <EmptyState
      v-if="k8sClusters.length === 0"
      icon="network"
      title="No Kubernetes Cluster Configured"
      description="Configure a Kubernetes cluster in Nodes & Clusters."
    >
      <template #actions>
        <router-link to="/hosts?tab=clusters" class="btn btn-secondary btn-sm">Configure Cluster</router-link>
      </template>
    </EmptyState>

    <template v-else>
      <FilterToolbar v-model:search="search" search-placeholder="Filter topology nodes...">
        <template #filters>
          <USelectMenu
            v-model="targetClusterId"
            :items="k8sClusters.map((c) => ({ value: c.id, label: c.name }))"
            value-key="value"
            label-key="label"
            :search-input="k8sClusters.length > 5"
            size="sm"
            color="neutral"
            variant="outline"
            data-testid="topo-cluster-select"
            aria-label="Topology cluster filter"
            :ui="pageSelectUi"
            @update:model-value="loadTopology"
          />
          <USelectMenu
            v-model="namespaceFilter"
            :items="[{ value: 'all', label: 'All Namespaces' }, ...availableNamespaces.map((ns) => ({ value: ns, label: ns }))]"
            value-key="value"
            label-key="label"
            :search-input="availableNamespaces.length > 5"
            size="sm"
            color="neutral"
            variant="outline"
            data-testid="topo-ns-select"
            aria-label="Topology namespace filter"
            :ui="pageSelectUi"
            @update:model-value="loadTopology"
          />
        </template>
      </FilterToolbar>

      <div v-if="loadError" class="alert-banner" role="alert">
        <BaseIcon name="alert-circle" :size="16" />
        <span class="err-copy">{{ loadError }}</span>
        <button type="button" class="btn btn-secondary btn-xs" @click="loadTopology">Retry</button>
      </div>

      <div v-else-if="loading && dag.nodes.length === 0" class="topo-grid" aria-busy="true">
        <div v-for="n in 4" :key="n" class="card p-3 flex flex-col gap-2">
          <USkeleton class="h-4 w-24 rounded bg-[var(--bg-tonal-subtle)]" />
          <USkeleton class="h-14 w-full rounded-lg bg-[var(--bg-tonal-subtle)]" />
        </div>
      </div>

      <EmptyState
        v-else-if="filteredNodes.length === 0"
        icon="network"
        title="No Topology Objects Discovered"
        description="No topology objects match the current filter."
      />

      <div v-else class="topo-grid" data-testid="k8s-topology-dag">
        <section v-for="lane in lanes" :key="lane.kind" class="topo-lane" :aria-label="lane.label">
          <header class="lane-head">
            <span class="lane-title font-mono">{{ lane.label }}</span>
            <span class="badge badge-neutral font-mono">{{ lane.nodes.length }}</span>
          </header>

          <div class="lane-nodes">
            <p v-if="lane.nodes.length === 0" class="lane-empty">None</p>
            <button
              v-for="node in lane.nodes"
              :key="node.id"
              type="button"
              class="topo-node-btn"
              :class="{
                'is-selected': selectedNodeId === node.id,
                'is-related': selectedNodeId !== null && selectedNodeId !== node.id && relatedNodeIds.has(node.id),
              }"
              :data-testid="`topo-node-${node.id}`"
              @click="selectedNodeId = node.id"
            >
              <div class="node-top">
                <span class="font-semibold truncate">{{ node.name }}</span>
                <StatusDot :status="node.status" />
              </div>
              <span class="node-ns font-mono">{{ node.namespace }}</span>
              <div class="node-edges">
                <span v-if="edgesForNode(node.id).incoming.length > 0" class="edge-pill font-mono">
                  ← {{ edgesForNode(node.id).incoming.length }}
                </span>
                <span v-if="edgesForNode(node.id).outgoing.length > 0" class="edge-pill font-mono">
                  → {{ edgesForNode(node.id).outgoing.length }}
                </span>
                <span
                  v-for="(edge, eIdx) in edgesForNode(node.id).outgoing.filter((e) => e.label).slice(0, 2)"
                  :key="eIdx"
                  class="edge-route font-mono truncate"
                >
                  {{ edge.label }}
                </span>
              </div>
            </button>
          </div>
        </section>
      </div>

      <SlideOverDrawer
        :open="Boolean(selectedNode)"
        :title="selectedNode ? selectedNode.name : 'Node Detail'"
        :subtitle="selectedNode ? `${selectedNode.kind} · ${selectedNode.namespace}` : undefined"
        @close="selectedNodeId = null"
      >
        <div v-if="selectedNode" class="drawer-stack">
          <div class="kv-row">
            <span class="kv-lbl">Status</span>
            <StatusDot :status="selectedNode.status" />
          </div>
          <div class="kv-row">
            <span class="kv-lbl">ID</span>
            <span class="font-mono">{{ selectedNode.id }}</span>
          </div>

          <div class="edge-group">
            <h3 class="group-cap font-mono">INCOMING EDGES ({{ incomingEdges.length }})</h3>
            <p v-if="incomingEdges.length === 0" class="muted-copy">No upstream dependencies.</p>
            <button
              v-for="(e, idx) in incomingEdges"
              :key="`in-${idx}`"
              type="button"
              class="edge-link-btn font-mono"
              @click="selectedNodeId = e.source"
            >
              <span>{{ e.source }}</span>
              <span class="badge badge-neutral">{{ e.kind }}{{ e.label ? ` · ${e.label}` : '' }}</span>
            </button>
          </div>

          <div class="edge-group">
            <h3 class="group-cap font-mono">OUTGOING EDGES ({{ outgoingEdges.length }})</h3>
            <p v-if="outgoingEdges.length === 0" class="muted-copy">No downstream targets.</p>
            <button
              v-for="(e, idx) in outgoingEdges"
              :key="`out-${idx}`"
              type="button"
              class="edge-link-btn font-mono"
              @click="selectedNodeId = e.target"
            >
              <span>{{ e.target }}</span>
              <span class="badge badge-neutral">{{ e.kind }}{{ e.label ? ` · ${e.label}` : '' }}</span>
            </button>
          </div>

          <div class="edge-group">
            <h3 class="group-cap font-mono">LABELS</h3>
            <pre class="lbl-pre font-mono">{{ JSON.stringify(selectedNode.labels ?? {}, null, 2) }}</pre>
          </div>
        </div>
      </SlideOverDrawer>
    </template>
  </div>
</template>

<style scoped>
.topo-tab { display: flex; flex-direction: column; gap: 16px; min-width: 0; }
.err-copy { flex: 1; }
.topo-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
  min-width: 0;
}
.topo-lane {
  display: flex;
  flex-direction: column;
  gap: 8px;
  min-width: 0;
  padding: 12px;
  background-color: var(--surface-1);
  border: 1px solid var(--color-border-subtle);
  border-radius: var(--rounded-xl);
  box-shadow: var(--shadow-card-specular);
}
.lane-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding-bottom: 8px; border-bottom: 1px solid var(--color-border-subtle); }
.lane-title { font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em; color: var(--text-muted); }
.lane-nodes { display: flex; flex-direction: column; gap: 8px; min-width: 0; }
.lane-empty { font-size: var(--text-caption); color: var(--text-muted); padding: 8px 4px; }
.topo-node-btn {
  display: flex;
  flex-direction: column;
  gap: 4px;
  width: 100%;
  min-width: 0;
  text-align: left;
  padding: 12px;
  background-color: var(--surface-2);
  border: 1px solid var(--color-border-subtle);
  border-radius: var(--rounded-lg);
  box-shadow: var(--shadow-card-specular);
  transition: border-color 0.14s ease, background-color 0.14s ease;
}
.topo-node-btn:hover { background-color: var(--bg-card-hover); border-color: var(--border-interactive-hover); }
.topo-node-btn.is-selected { border-color: var(--color-primary); background-color: var(--color-primary-subtle); }
.topo-node-btn.is-related { border-color: var(--color-border-strong); }
.node-top { display: flex; align-items: center; justify-content: space-between; gap: 8px; width: 100%; font-size: var(--text-caption); }
.node-ns { font-size: 11px; color: var(--text-muted); }
.node-edges { display: flex; flex-wrap: wrap; gap: 4px; margin-top: 4px; }
.edge-pill, .edge-route {
  padding: 2px 8px;
  border-radius: var(--rounded-sm);
  background-color: var(--surface-1);
  border: 1px solid var(--color-border-subtle);
  font-size: 11px;
  color: var(--text-secondary);
  max-width: 100%;
}
.drawer-stack { display: flex; flex-direction: column; gap: 16px; }
.kv-row { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding-bottom: 8px; border-bottom: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.kv-lbl { color: var(--text-muted); }
.edge-group { display: flex; flex-direction: column; gap: 8px; }
.group-cap { font-size: 11px; font-weight: 600; color: var(--text-muted); }
.muted-copy { font-size: var(--text-caption); color: var(--text-muted); }
.edge-link-btn {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
  min-height: 36px;
  padding: 8px 12px;
  background-color: var(--bg-surface);
  border: 1px solid var(--color-border-subtle);
  border-radius: var(--rounded-sm);
  font-size: 12px;
  text-align: left;
}
.edge-link-btn:hover { border-color: var(--border-interactive-hover); }
.lbl-pre { margin: 0; padding: 8px; border-radius: var(--rounded-sm); background-color: var(--bg-terminal); border: 1px solid var(--color-border-subtle); font-size: 11px; overflow-x: auto; }
@media (max-width: 1023.98px) {
  .topo-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
@media (max-width: 767.98px) {
  .topo-grid { grid-template-columns: minmax(0, 1fr); }
}
</style>
