<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import type { ClusterSummaryDto } from '@/api/hosts';
import { listHelmReleases, type HelmReleaseSummaryDto } from '@/api/k8sExtended';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import HelmReleaseDrawer from '@/components/workloads/HelmReleaseDrawer.vue';
import {
  formatRelativeTime,
  helmStatusLabel,
  helmStatusTone,
  isAbortError,
} from '@/utils/format';

const props = withDefaults(
  defineProps<{
    clusters: ClusterSummaryDto[];
    selectedClusterId: string;
    selectedNamespace: string;
    isAdmin: boolean;
    isOperatorOrHigher: boolean;
    requireFourEyes?: boolean;
    workspaceId: string;
  }>(),
  {
    requireFourEyes: false,
  },
);

const emit = defineEmits<{
  notice: [message: string];
  error: [message: string];
}>();

const search = ref('');
const targetClusterId = ref('');
const namespaceFilter = ref('all');
const releases = ref<HelmReleaseSummaryDto[]>([]);
const loading = ref(false);
const loadError = ref<string | null>(null);
const inspectingRelease = ref<HelmReleaseSummaryDto | null>(null);

let controller: AbortController | null = null;
let loadEpoch = 0;

const asRelease = (row: Record<string, unknown>): HelmReleaseSummaryDto =>
  row as unknown as HelmReleaseSummaryDto;

const k8sClusters = computed(() =>
  props.clusters.filter((c) => c.kind === 'kubernetes'),
);

const columns: TableColumn[] = [
  { key: 'name', label: 'Release' },
  { key: 'namespace', label: 'Namespace', mono: true },
  { key: 'chart', label: 'Chart' },
  { key: 'app_version', label: 'App Version', mono: true },
  { key: 'revision', label: 'Revision', align: 'right', mono: true },
  { key: 'status', label: 'Status' },
  { key: 'updated_at', label: 'Updated', mono: true },
  { key: 'actions', label: 'Actions', align: 'right' },
];

const availableNamespaces = computed(() => {
  const set = new Set<string>();
  for (const r of releases.value) {
    if (r.namespace) set.add(r.namespace);
  }
  if (props.selectedNamespace && props.selectedNamespace !== 'all') {
    set.add(props.selectedNamespace);
  }
  return Array.from(set).sort();
});

const tableRows = computed(() => {
  const q = search.value.trim().toLowerCase();
  return releases.value
    .filter((r) => {
      if (namespaceFilter.value !== 'all' && r.namespace !== namespaceFilter.value) {
        return false;
      }
      return (
        !q ||
        r.name.toLowerCase().includes(q) ||
        r.namespace.toLowerCase().includes(q) ||
        r.chart.toLowerCase().includes(q)
      );
    })
    .map((r) => ({ ...r, rowKey: `${r.namespace}:${r.name}` }));
});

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

async function loadReleases(): Promise<void> {
  if (k8sClusters.value.length === 0) {
    releases.value = [];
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
    const res = await listHelmReleases(
      {
        cluster_id: targetClusterId.value || undefined,
        namespace: namespaceFilter.value !== 'all' ? namespaceFilter.value : undefined,
      },
      reqCtrl.signal,
    );
    if (epoch !== loadEpoch || reqCtrl.signal.aborted || props.workspaceId !== wsAtStart) {
      return;
    }
    releases.value = Array.isArray(res.data?.releases) ? res.data.releases : [];
  } catch (err) {
    if (isAbortError(err) || reqCtrl.signal.aborted || epoch !== loadEpoch) return;
    loadError.value = err instanceof Error ? err.message : 'Failed to load Helm v3 releases.';
  } finally {
    if (epoch === loadEpoch) {
      loading.value = false;
    }
  }
}

function handleMutated(message: string): void {
  emit('notice', message);
  void loadReleases();
}

watch(
  () => [props.selectedClusterId, props.clusters.length],
  () => {
    syncClusterDefault();
    void loadReleases();
  },
);

watch(
  () => props.selectedNamespace,
  (ns) => {
    namespaceFilter.value = ns || 'all';
    void loadReleases();
  },
);

watch(
  () => props.workspaceId,
  (nextWs, prevWs) => {
    if (!nextWs || nextWs === prevWs) return;
    loadEpoch += 1;
    controller?.abort();
    releases.value = [];
    inspectingRelease.value = null;
    targetClusterId.value = '';
    namespaceFilter.value = 'all';
    loadError.value = null;
    void loadReleases();
  },
);

onMounted(() => {
  syncClusterDefault();
  if (props.selectedNamespace) namespaceFilter.value = props.selectedNamespace;
  void loadReleases();
});

onUnmounted(() => {
  loadEpoch += 1;
  controller?.abort();
});

defineExpose({ refresh: loadReleases });
</script>

<template>
  <div class="helm-tab">
    <div v-if="k8sClusters.length === 0" class="empty-k8s-panel">
      <h2 class="empty-head">No Kubernetes Cluster Configured</h2>
      <p class="empty-sub">Register a Direct (:6443 / EKS) or Agent Tunnel Relay Kubernetes cluster in Nodes &amp; Clusters to inspect Helm v3 releases.</p>
      <router-link to="/hosts?tab=clusters" class="btn btn-secondary btn-sm">Configure Cluster</router-link>
    </div>

    <template v-else>
      <FilterToolbar v-model:search="search" search-placeholder="Search Helm releases or charts...">
        <template #filters>
          <select
            v-model="targetClusterId"
            data-testid="helm-cluster-select"
            class="select select-sm filter-sel"
            aria-label="Helm cluster filter"
            @change="loadReleases"
          >
            <option v-for="c in k8sClusters" :key="c.id" :value="c.id">{{ c.name }}</option>
          </select>
          <select
            v-model="namespaceFilter"
            data-testid="helm-ns-select"
            class="select select-sm filter-sel font-mono"
            aria-label="Helm namespace filter"
            @change="loadReleases"
          >
            <option value="all">All Namespaces</option>
            <option v-for="ns in availableNamespaces" :key="ns" :value="ns">{{ ns }}</option>
          </select>
        </template>
      </FilterToolbar>

      <OperationalTable
        :columns="columns"
        :rows="tableRows"
        row-key="rowKey"
        :loading="loading"
        :error="loadError"
        empty-title="No Helm v3 releases found"
        empty-description="No sh.helm.release.v1 Secrets matched the selected cluster and namespace."
        @retry="loadReleases"
      >
        <template #cell-name="{ row }">
          <span class="font-semibold">{{ asRelease(row).name }}</span>
        </template>
        <template #cell-chart="{ row }">
          <span>{{ asRelease(row).chart }} <span class="sub-cap font-mono">{{ asRelease(row).chart_version }}</span></span>
        </template>
        <template #cell-app_version="{ row }">{{ asRelease(row).app_version ?? '--' }}</template>
        <template #cell-revision="{ row }">v{{ asRelease(row).revision }}</template>
        <template #cell-status="{ row }">
          <StatusDot
            :status="asRelease(row).status"
            :label="helmStatusLabel(asRelease(row).status)"
            :variant="helmStatusTone(asRelease(row).status)"
          />
        </template>
        <template #cell-updated_at="{ row }">{{ formatRelativeTime(asRelease(row).updated_at) }}</template>
        <template #cell-actions="{ row }">
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            :data-testid="`helm-inspect-${asRelease(row).namespace}-${asRelease(row).name}`"
            @click="inspectingRelease = asRelease(row)"
          >
            Inspect
          </button>
        </template>
      </OperationalTable>

      <HelmReleaseDrawer
        :open="Boolean(inspectingRelease)"
        :release="inspectingRelease"
        :cluster-id="targetClusterId"
        :is-admin="isAdmin"
        :is-operator-or-higher="isOperatorOrHigher"
        :require-four-eyes="requireFourEyes"
        @close="inspectingRelease = null"
        @mutated="handleMutated"
      />
    </template>
  </div>
</template>

<style scoped>
.helm-tab { display: flex; flex-direction: column; gap: 14px; min-width: 0; }
.filter-sel { width: auto; min-width: 140px; }
.sub-cap { font-size: 11px; color: var(--text-muted); }
.empty-k8s-panel {
  padding: 28px 18px;
  background-color: var(--surface-1);
  border: 1px dashed var(--color-border-strong);
  border-radius: var(--rounded-lg);
  display: flex;
  flex-direction: column;
  align-items: center;
  text-align: center;
  gap: 10px;
}
.empty-head { font-size: var(--text-title-sm); font-weight: 600; }
.empty-sub { max-width: 520px; font-size: var(--text-body-sm); color: var(--text-secondary); }
</style>
