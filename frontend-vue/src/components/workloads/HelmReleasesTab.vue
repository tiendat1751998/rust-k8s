<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import type { ClusterSummaryDto } from '@/api/hosts';
import { listHelmReleases, type HelmReleaseSummaryDto } from '@/api/k8sExtended';
import {
  HELM_DEPLOY_OP,
  type HelmChartSummaryDto,
  type HelmDeployOp,
  type HelmRepoDto,
} from '@/api/k8sOps';
import BaseIcon from '@/components/common/BaseIcon.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import HelmChartDeployModal from '@/components/workloads/HelmChartDeployModal.vue';
import HelmReleaseDrawer from '@/components/workloads/HelmReleaseDrawer.vue';
import HelmReposPanel from '@/components/workloads/HelmReposPanel.vue';
import {
  formatRelativeTime,
  helmStatusLabel,
  helmStatusTone,
  isAbortError,
} from '@/utils/format';
import { PAGE_SELECT_UI } from '@/utils/selectUi';

const pageSelectUi = { ...PAGE_SELECT_UI };

const props = withDefaults(
  defineProps<{
    clusters: ClusterSummaryDto[];
    clustersLoading?: boolean;
    selectedClusterId: string;
    selectedNamespace: string;
    isAdmin: boolean;
    isOperatorOrHigher: boolean;
    requireFourEyes?: boolean;
    workspaceId: string;
  }>(),
  {
    clustersLoading: false,
    requireFourEyes: false,
  },
);

const emit = defineEmits<{
  notice: [message: string];
  error: [message: string];
}>();

const HELM_SUBVIEW = { RELEASES: 'releases', REPOS: 'repos' } as const;
type HelmSubView = (typeof HELM_SUBVIEW)[keyof typeof HELM_SUBVIEW];

const subView = ref<HelmSubView>(HELM_SUBVIEW.RELEASES);
const search = ref('');
const targetClusterId = ref('');
const namespaceFilter = ref('all');
const releases = ref<HelmReleaseSummaryDto[]>([]);
const loading = ref(false);
const loadError = ref<string | null>(null);
const inspectingRelease = ref<HelmReleaseSummaryDto | null>(null);

const deployOpen = ref(false);
const deployMode = ref<HelmDeployOp>(HELM_DEPLOY_OP.INSTALL);
const deployRepo = ref<HelmRepoDto | null>(null);
const deployChart = ref<HelmChartSummaryDto | null>(null);
const deployVersion = ref('');
const deployExistingRelease = ref<HelmReleaseSummaryDto | null>(null);

function openInstallEmpty(): void {
  deployMode.value = HELM_DEPLOY_OP.INSTALL;
  deployRepo.value = null;
  deployChart.value = null;
  deployVersion.value = '';
  deployExistingRelease.value = null;
  deployOpen.value = true;
}

function openDeployFromCatalog(payload: { repo: HelmRepoDto; chart: HelmChartSummaryDto; version: string }): void {
  deployMode.value = HELM_DEPLOY_OP.INSTALL;
  deployRepo.value = payload.repo;
  deployChart.value = payload.chart;
  deployVersion.value = payload.version;
  deployExistingRelease.value = null;
  deployOpen.value = true;
}

function openUpgradeRelease(rel: HelmReleaseSummaryDto): void {
  deployMode.value = HELM_DEPLOY_OP.UPGRADE;
  deployRepo.value = null;
  deployChart.value = null;
  deployVersion.value = rel.chart_version;
  deployExistingRelease.value = rel;
  deployOpen.value = true;
}

function handleDeployed(message: string): void {
  emit('notice', message);
  subView.value = HELM_SUBVIEW.RELEASES;
  void loadReleases();
}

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
  if (props.clustersLoading || k8sClusters.value.length === 0) {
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
  () => [props.selectedClusterId, props.clusters.length, props.clustersLoading],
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
    deployOpen.value = false;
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
    <div class="helm-subview-bar">
      <div class="segmented-control" role="group" aria-label="Helm Views">
        <button
          type="button"
          class="segmented-btn"
          :class="{ 'is-active': subView === HELM_SUBVIEW.RELEASES }"
          :aria-pressed="subView === HELM_SUBVIEW.RELEASES"
          data-testid="helm-subview-releases"
          @click="subView = HELM_SUBVIEW.RELEASES"
        >
          Releases
        </button>
        <button
          type="button"
          class="segmented-btn"
          :class="{ 'is-active': subView === HELM_SUBVIEW.REPOS }"
          :aria-pressed="subView === HELM_SUBVIEW.REPOS"
          data-testid="helm-subview-repos"
          @click="subView = HELM_SUBVIEW.REPOS"
        >
          Repositories &amp; Catalog
        </button>
      </div>
      <button
        v-if="isAdmin && k8sClusters.length > 0"
        type="button"
        class="btn btn-primary btn-xs"
        data-testid="helm-install-cta-btn"
        @click="openInstallEmpty"
      >
        <BaseIcon name="plus" :size="13" />
        <span>Install Chart</span>
      </button>
    </div>

    <HelmReposPanel
      v-if="subView === HELM_SUBVIEW.REPOS"
      :is-admin="isAdmin"
      :is-operator-or-higher="isOperatorOrHigher"
      :require-four-eyes="requireFourEyes"
      :workspace-id="workspaceId"
      @notice="emit('notice', $event)"
      @error="emit('error', $event)"
      @deploy-chart="openDeployFromCatalog"
    />

    <div
      v-else-if="clustersLoading && k8sClusters.length === 0"
      class="card flex flex-col gap-3 p-4"
      aria-busy="true"
      data-testid="helm-releases-loading"
    >
      <USkeleton
        v-for="n in 4"
        :key="n"
        role="status"
        aria-label="Loading Helm releases"
        class="h-8 w-full rounded-md bg-[var(--bg-tonal-subtle)]"
      />
    </div>

    <EmptyState
      v-else-if="k8sClusters.length === 0"
      icon="layers"
      title="No Kubernetes Cluster Configured"
      description="Configure a Kubernetes cluster in Nodes & Clusters."
    >
      <template #actions>
        <router-link to="/hosts?tab=clusters" class="btn btn-secondary btn-sm">Configure Cluster</router-link>
      </template>
    </EmptyState>

    <template v-else>
      <FilterToolbar v-model:search="search" search-placeholder="Search Helm releases or charts...">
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
            data-testid="helm-cluster-select"
            aria-label="Helm cluster filter"
            :ui="pageSelectUi"
            @update:model-value="loadReleases"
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
            data-testid="helm-ns-select"
            aria-label="Helm namespace filter"
            :ui="pageSelectUi"
            @update:model-value="loadReleases"
          />
        </template>
      </FilterToolbar>

      <OperationalTable
        :columns="columns"
        :rows="tableRows"
        row-key="rowKey"
        :loading="loading"
        :error="loadError"
        empty-title="No Helm v3 releases found"
        empty-description="No Helm releases match this cluster and namespace."
        @retry="loadReleases"
      >
        <template #empty>
          <EmptyState
            icon="lucide:package"
            title="No Helm v3 releases found"
            description="No Helm releases match this cluster and namespace."
          />
        </template>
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
          <div class="row-actions">
            <button
              v-if="isAdmin"
              type="button"
              class="btn btn-secondary btn-xs"
              :data-testid="`helm-upgrade-${asRelease(row).namespace}-${asRelease(row).name}`"
              @click="openUpgradeRelease(asRelease(row))"
            >
              Upgrade
            </button>
            <button
              type="button"
              class="btn btn-secondary btn-xs"
              :data-testid="`helm-inspect-${asRelease(row).namespace}-${asRelease(row).name}`"
              @click="inspectingRelease = asRelease(row)"
            >
              Inspect
            </button>
          </div>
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

    <HelmChartDeployModal
      :open="deployOpen"
      :mode="deployMode"
      :cluster-id="targetClusterId || selectedClusterId"
      :default-namespace="namespaceFilter !== 'all' ? namespaceFilter : selectedNamespace"
      :repo="deployRepo"
      :chart="deployChart"
      :initial-version="deployVersion"
      :existing-release="deployExistingRelease"
      :is-admin="isAdmin"
      :require-four-eyes="requireFourEyes"
      @close="deployOpen = false"
      @deployed="handleDeployed"
    />
  </div>
</template>

<style scoped>
.helm-tab { display: flex; flex-direction: column; gap: 16px; min-width: 0; }
.helm-subview-bar { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.row-actions { display: inline-flex; align-items: center; justify-content: flex-end; gap: 6px; flex-wrap: nowrap; }
.sub-cap { font-size: 11px; color: var(--text-muted); }
</style>
