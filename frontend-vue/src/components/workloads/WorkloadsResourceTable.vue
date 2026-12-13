<script lang="ts">
export const WORKLOAD_RESOURCE_TAB = {
  DEPLOYMENTS: 'deployments',
  CONTAINERS: 'containers',
  EXPLORER: 'explorer',
} as const;
export type WorkloadResourceTab =
  (typeof WORKLOAD_RESOURCE_TAB)[keyof typeof WORKLOAD_RESOURCE_TAB];
</script>

<script setup lang="ts">
import { computed, ref } from 'vue';
import { CAPABILITY } from '@/api/iam';
import type { K8sMultiPodLogKind } from '@/api/k8sOps';
import { K8S_MULTIPOD_LOG_KIND } from '@/api/k8sOps';
import {
  classifyWorkloadHealth,
  extractRawWorkloadId,
  WORKLOAD_HEALTH,
  WORKLOAD_KIND,
  WORKLOAD_RUNTIME,
  type WorkloadSummary,
} from '@/api/workloads';
import type { SwarmDetailTab } from '@/components/workloads/SwarmServiceDetailDrawer.vue';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import K8sResourceExplorerPanel from '@/components/workloads/K8sResourceExplorerPanel.vue';
import K8sZeroClusterCta from '@/components/workloads/K8sZeroClusterCta.vue';
import {
  formatRelativeTime,
  runtimeBadgeClass,
  runtimeLabel,
  workloadKindLabel,
} from '@/utils/format';
import { PAGE_SELECT_UI } from '@/utils/selectUi';

const STATUS_FILTER = {
  ALL: 'all',
  HEALTHY: 'healthy',
  STOPPED: 'stopped',
  DEGRADED: 'degraded',
} as const;
type WorkloadStatusFilter = (typeof STATUS_FILTER)[keyof typeof STATUS_FILTER];

const STATUS_ITEMS = [
  { value: STATUS_FILTER.ALL, label: 'All Statuses' },
  { value: STATUS_FILTER.HEALTHY, label: 'Running' },
  { value: STATUS_FILTER.STOPPED, label: 'Stopped / Pending' },
  { value: STATUS_FILTER.DEGRADED, label: 'Degraded / Failed' },
];

const MENU_UI = {
  content:
    'z-[60] min-w-[160px] bg-[var(--bg-elevated)] border border-[var(--color-border-strong)] shadow-[var(--shadow-elevated)]',
};

const pageSelectUi = { ...PAGE_SELECT_UI };

const props = defineProps<{
  activeTab: WorkloadResourceTab;
  deployments: WorkloadSummary[];
  containers: WorkloadSummary[];
  explorerItems: WorkloadSummary[];
  availableNamespaces: string[];
  selectedNamespace: string;
  selectedClusterId: string;
  k8sConfigured: boolean;
  loading: boolean;
  errorMessage: string | null;
  isAdmin: boolean;
  isOperatorOrHigher: boolean;
  requireFourEyes: boolean;
  workspaceId: string;
  dockerBusyId: string | null;
  openingExecId: string | null;
}>();

const emit = defineEmits<{
  'update:selectedNamespace': [ns: string];
  retry: [];
  inspect: [workload: WorkloadSummary];
  scale: [workload: WorkloadSummary];
  restart: [workload: WorkloadSummary];
  rollback: [workload: WorkloadSummary];
  'open-exec': [workload: WorkloadSummary, container?: string];
  'open-pod-logs': [workload: WorkloadSummary, container?: string];
  'open-docker-logs': [workload: WorkloadSummary, live: boolean];
  'open-docker-stats': [workload: WorkloadSummary];
  'docker-start': [workload: WorkloadSummary];
  'docker-stop': [workload: WorkloadSummary];
  'docker-pause': [workload: WorkloadSummary, pause: boolean];
  'docker-recreate': [workload: WorkloadSummary];
  'docker-remove': [workload: WorkloadSummary];
  'open-swarm-detail': [workload: WorkloadSummary, tab: SwarmDetailTab];
  'open-multipod-logs': [payload: { kind: K8sMultiPodLogKind; namespace: string; name: string; clusterId?: string }];
  notice: [message: string];
  error: [message: string];
  'explorer-count-change': [count: number];
}>();

const auth = useAuthStore();
const search = ref('');
const statusFilter = ref<WorkloadStatusFilter>(STATUS_FILTER.ALL);
const explorerPanelRef = ref<InstanceType<typeof K8sResourceExplorerPanel> | null>(null);

const namespaceModel = computed({
  get: () => props.selectedNamespace,
  set: (val: string) => emit('update:selectedNamespace', val),
});

const asWorkload = (row: Record<string, unknown>): WorkloadSummary =>
  row as unknown as WorkloadSummary;
const isDockerRow = (w: WorkloadSummary): boolean => w.runtime === WORKLOAD_RUNTIME.DOCKER;
const isSwarmRow = (w: WorkloadSummary): boolean => w.runtime === WORKLOAD_RUNTIME.SWARM;
const canWriteDocker = computed(() => auth.can(CAPABILITY.DOCKER_WRITE));
const canReadDocker = computed(() => auth.can(CAPABILITY.DOCKER_READ));
const isContainerRunning = (w: WorkloadSummary): boolean =>
  classifyWorkloadHealth(w.status) === WORKLOAD_HEALTH.RUNNING;
const canScale = (w: WorkloadSummary): boolean =>
  (props.isOperatorOrHigher && w.runtime === WORKLOAD_RUNTIME.K8S && w.kind === WORKLOAD_KIND.DEPLOYMENT) ||
  (w.runtime === WORKLOAD_RUNTIME.SWARM && canWriteDocker.value);
const canRestart = (w: WorkloadSummary): boolean =>
  (props.isOperatorOrHigher &&
    ((w.runtime === WORKLOAD_RUNTIME.K8S && w.kind === WORKLOAD_KIND.DEPLOYMENT) ||
      w.runtime === WORKLOAD_RUNTIME.DOCKER)) ||
  (w.runtime === WORKLOAD_RUNTIME.SWARM && canWriteDocker.value);
const canRollback = (w: WorkloadSummary): boolean =>
  (props.isOperatorOrHigher && w.runtime === WORKLOAD_RUNTIME.K8S && w.kind === WORKLOAD_KIND.DEPLOYMENT) ||
  (w.runtime === WORKLOAD_RUNTIME.SWARM && canWriteDocker.value);
const canExec = (w: WorkloadSummary): boolean =>
  props.isOperatorOrHigher &&
  (w.runtime === WORKLOAD_RUNTIME.DOCKER ||
    (w.runtime === WORKLOAD_RUNTIME.K8S && w.kind === WORKLOAD_KIND.POD));

const logsRouteFor = (w: WorkloadSummary) => ({
  path: '/logs',
  query: {
    ...(w.node_id ? { node: w.node_id } : {}),
    app: w.name,
    ...(w.namespace ? { namespace: w.namespace } : {}),
  },
});

const namespaceItems = computed(() => [
  { value: 'all', label: 'All Namespaces' },
  ...props.availableNamespaces.map((ns) => ({ value: ns, label: ns })),
]);

const explorerStatusFilter = computed<'all' | 'healthy' | 'degraded'>(() =>
  statusFilter.value === STATUS_FILTER.STOPPED ? STATUS_FILTER.ALL : statusFilter.value,
);

const visibleRows = computed(() => {
  const pool =
    props.activeTab === WORKLOAD_RESOURCE_TAB.DEPLOYMENTS ? props.deployments : props.containers;
  const q = search.value.trim().toLowerCase();
  const ns = props.selectedNamespace;
  return pool.filter((w) => {
    if (props.activeTab !== WORKLOAD_RESOURCE_TAB.CONTAINERS && ns !== 'all' && w.namespace !== ns) {
      return false;
    }
    const health = classifyWorkloadHealth(w.status);
    if (statusFilter.value === STATUS_FILTER.HEALTHY && health !== WORKLOAD_HEALTH.RUNNING) return false;
    if (statusFilter.value === STATUS_FILTER.STOPPED && health !== WORKLOAD_HEALTH.STOPPED) return false;
    if (statusFilter.value === STATUS_FILTER.DEGRADED && health !== WORKLOAD_HEALTH.DEGRADED) return false;
    return (
      !q ||
      w.name.toLowerCase().includes(q) ||
      (w.image ?? '').toLowerCase().includes(q) ||
      (w.namespace ?? '').toLowerCase().includes(q) ||
      (w.node_name ?? '').toLowerCase().includes(q)
    );
  });
});

const activeColumns = computed<TableColumn[]>(() => {
  if (props.activeTab === WORKLOAD_RESOURCE_TAB.CONTAINERS) {
    return [
      { key: 'name', label: 'Container / Service', sortable: true },
      { key: 'node_name', label: 'Host Node', mono: true, sortable: true },
      { key: 'runtime', label: 'Runtime', sortable: true },
      { key: 'status', label: 'State', sortable: true },
      { key: 'image', label: 'Image', mono: true, sortable: true },
      { key: 'actions', label: 'Actions', align: 'right' },
    ];
  }
  return [
    { key: 'name', label: 'Deployment', sortable: true },
    { key: 'replicas_desired', label: 'Ready', align: 'right', mono: true, sortable: true },
    { key: 'image', label: 'Image', mono: true, sortable: true },
    { key: 'status', label: 'Status', sortable: true },
    { key: 'created_at', label: 'Age', mono: true, sortable: true },
    { key: 'actions', label: 'Actions', align: 'right' },
  ];
});

const showK8sUnconfigured = computed(
  () =>
    !props.loading &&
    !props.errorMessage &&
    !props.k8sConfigured &&
    props.activeTab !== WORKLOAD_RESOURCE_TAB.CONTAINERS,
);

function workloadMenuItems(w: WorkloadSummary) {
  const menu: { label: string; icon: string; disabled?: boolean; onSelect: () => void }[] = [];
  if (isDockerRow(w) && props.isOperatorOrHigher) {
    menu.push(
      { label: 'Start', icon: 'lucide:play', disabled: props.dockerBusyId === w.id, onSelect: () => emit('docker-start', w) },
      { label: 'Stop', icon: 'lucide:square', disabled: props.dockerBusyId === w.id, onSelect: () => emit('docker-stop', w) },
      { label: 'Pause', icon: 'lucide:pause', disabled: props.dockerBusyId === w.id, onSelect: () => emit('docker-pause', w, true) },
      { label: 'Unpause', icon: 'lucide:play', disabled: props.dockerBusyId === w.id, onSelect: () => emit('docker-pause', w, false) },
      { label: 'Recreate / Pull Latest', icon: 'lucide:refresh-cw', onSelect: () => emit('docker-recreate', w) },
    );
  }
  if (isSwarmRow(w) && canReadDocker.value) {
    menu.push(
      { label: 'Service Tasks', icon: 'lucide:layers', onSelect: () => emit('open-swarm-detail', w, 'tasks') },
      { label: 'Live Service Logs', icon: 'lucide:terminal', onSelect: () => emit('open-swarm-detail', w, 'logs') },
    );
    if (canWriteDocker.value) {
      menu.push({ label: 'Rolling Update', icon: 'lucide:refresh-cw', onSelect: () => emit('open-swarm-detail', w, 'update') });
    }
  }
  if (w.runtime === WORKLOAD_RUNTIME.K8S && w.kind === WORKLOAD_KIND.DEPLOYMENT) {
    menu.push({
      label: 'Multi-Pod Logs',
      icon: 'lucide:terminal',
      onSelect: () =>
        emit('open-multipod-logs', {
          kind: K8S_MULTIPOD_LOG_KIND.DEPLOYMENT,
          namespace: w.namespace || 'default',
          name: w.name,
          clusterId: w.cluster_id ?? (props.selectedClusterId !== 'all' ? props.selectedClusterId : undefined),
        }),
    });
  }
  if (canScale(w)) {
    menu.push({ label: 'Scale', icon: 'lucide:sliders-horizontal', onSelect: () => emit('scale', w) });
  }
  if (canRestart(w)) {
    menu.push({ label: 'Restart', icon: 'lucide:rotate-cw', onSelect: () => emit('restart', w) });
  }
  if (canRollback(w)) {
    menu.push({ label: 'Rollback', icon: 'lucide:undo-2', onSelect: () => emit('rollback', w) });
  }
  if (canExec(w)) {
    menu.push({ label: 'Exec WS', icon: 'lucide:terminal', disabled: props.openingExecId === w.id, onSelect: () => emit('open-exec', w) });
  }
  if (isDockerRow(w)) {
    menu.push(
      { label: 'Container Logs', icon: 'lucide:file-text', onSelect: () => emit('open-docker-logs', w, false) },
      { label: 'Live Logs (-f)', icon: 'lucide:terminal', onSelect: () => emit('open-docker-logs', w, true) },
      { label: 'Live Stats', icon: 'lucide:activity', onSelect: () => emit('open-docker-stats', w) },
    );
  }
  menu.push({ label: 'Logs', icon: 'lucide:scroll-text', onSelect: () => emit('open-pod-logs', w) });
  if (isDockerRow(w) && props.isAdmin) {
    menu.push({ label: 'Remove', icon: 'lucide:trash-2', onSelect: () => emit('docker-remove', w) });
  }
  return [menu];
}

function refreshExplorer(): void {
  void explorerPanelRef.value?.refresh();
}

defineExpose({
  refreshExplorer,
  hasExplorerRef: () => Boolean(explorerPanelRef.value),
});
</script>

<template>
  <FilterToolbar v-model:search="search" search-placeholder="Search workloads, images, namespaces...">
    <template #filters>
      <USelectMenu
        v-if="activeTab !== WORKLOAD_RESOURCE_TAB.CONTAINERS"
        v-model="namespaceModel"
        :items="namespaceItems"
        value-key="value"
        label-key="label"
        :search-input="availableNamespaces.length > 5"
        size="sm"
        color="neutral"
        variant="outline"
        aria-label="Namespace filter"
        data-testid="wl-namespace-filter"
        :ui="pageSelectUi"
      />
      <USelectMenu
        v-model="statusFilter"
        :items="STATUS_ITEMS"
        value-key="value"
        label-key="label"
        :search-input="false"
        size="sm"
        color="neutral"
        variant="outline"
        aria-label="Status filter"
        data-testid="wl-status-filter"
        :ui="pageSelectUi"
      />
    </template>
  </FilterToolbar>

  <K8sZeroClusterCta v-if="showK8sUnconfigured" icon="server" />

  <div
    v-else-if="loading && activeTab === WORKLOAD_RESOURCE_TAB.EXPLORER"
    class="card flex flex-col gap-3 p-4"
    aria-busy="true"
    data-testid="wl-explorer-loading"
  >
    <USkeleton
      v-for="n in 4"
      :key="n"
      role="status"
      aria-label="Loading cluster explorer"
      class="h-8 w-full rounded-md bg-[var(--bg-tonal-subtle)]"
    />
  </div>

  <K8sResourceExplorerPanel
    v-else-if="!loading && k8sConfigured && activeTab === WORKLOAD_RESOURCE_TAB.EXPLORER"
    ref="explorerPanelRef"
    :cluster-id="selectedClusterId"
    :namespace="selectedNamespace"
    :search="search"
    :status-filter="explorerStatusFilter"
    :fallback-items="explorerItems"
    :is-admin="isAdmin"
    :is-operator-or-higher="isOperatorOrHigher"
    :require-four-eyes="requireFourEyes"
    :workspace-id="workspaceId"
    @inspect="emit('inspect', $event)"
    @open-exec="(w, c) => emit('open-exec', w, c)"
    @open-logs="(w, c) => emit('open-pod-logs', w, c)"
    @open-multipod-logs="emit('open-multipod-logs', $event)"
    @notice="emit('notice', $event)"
    @error="emit('error', $event)"
    @count-change="emit('explorer-count-change', $event)"
  />

  <OperationalTable
    v-else
    :columns="activeColumns"
    :rows="(visibleRows as unknown as Record<string, unknown>[])"
    :loading="loading"
    :error="errorMessage"
    empty-title="No workloads found"
    empty-description="Attach a Kubernetes cluster or Docker host."
    @retry="emit('retry')"
  >
    <template #empty-actions>
      <router-link to="/hosts" class="btn btn-secondary btn-sm">Go to Nodes &amp; Clusters</router-link>
    </template>
    <template #cell-name="{ row }">
      <div class="wl-name-cell">
        <div class="wl-id-row">
          <span class="font-semibold workload-name" :title="asWorkload(row).name">{{ asWorkload(row).name }}</span>
          <CopyButton :value="asWorkload(row).name" size="xs" aria-label="Copy workload name" />
        </div>
        <span v-if="asWorkload(row).namespace" class="sub-ns font-mono">{{ asWorkload(row).namespace }}</span>
      </div>
    </template>
    <template #cell-kind="{ row }"><span class="badge badge-k8s">{{ workloadKindLabel(asWorkload(row).kind) }}</span></template>
    <template #cell-runtime="{ row }"><span class="badge" :class="runtimeBadgeClass(asWorkload(row).runtime)">{{ runtimeLabel(asWorkload(row).runtime) }}</span></template>
    <template #cell-replicas_desired="{ row }">
      {{ asWorkload(row).replicas_desired !== null ? `${asWorkload(row).replicas_ready ?? 0} / ${asWorkload(row).replicas_desired}` : '--' }}
    </template>
    <template #cell-image="{ row }">
      <div class="wl-id-row">
        <span class="truncate img-col image-text" :title="asWorkload(row).image ?? undefined">{{ asWorkload(row).image ?? '--' }}</span>
        <CopyButton v-if="asWorkload(row).image" :value="asWorkload(row).image!" size="xs" aria-label="Copy container image" />
      </div>
    </template>
    <template #cell-status="{ row }"><StatusDot :status="asWorkload(row).status" /></template>
    <template #cell-created_at="{ row }">{{ formatRelativeTime(asWorkload(row).created_at) }}</template>
    <template #cell-actions="{ row }">
      <div class="row-actions docker-compact-actions">
        <template v-if="isDockerRow(asWorkload(row)) && isOperatorOrHigher">
          <button
            v-if="isContainerRunning(asWorkload(row))"
            type="button"
            class="btn btn-ghost btn-xs"
            :data-testid="`docker-stop-btn-${extractRawWorkloadId(asWorkload(row))}`"
            :disabled="dockerBusyId === asWorkload(row).id"
            @click="emit('docker-stop', asWorkload(row))"
          >
            Stop
          </button>
          <button
            v-else
            type="button"
            class="btn btn-ghost btn-xs"
            :data-testid="`docker-start-btn-${extractRawWorkloadId(asWorkload(row))}`"
            :disabled="dockerBusyId === asWorkload(row).id"
            @click="emit('docker-start', asWorkload(row))"
          >
            Start
          </button>
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            :data-testid="`docker-exec-btn-${extractRawWorkloadId(asWorkload(row))}`"
            :disabled="openingExecId === asWorkload(row).id"
            @click="emit('open-exec', asWorkload(row))"
          >
            Shell
          </button>
        </template>
        <template v-else-if="isSwarmRow(asWorkload(row)) && canReadDocker">
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            :data-testid="`swarm-tasks-btn-${extractRawWorkloadId(asWorkload(row))}`"
            @click="emit('open-swarm-detail', asWorkload(row), 'tasks')"
          >
            Tasks
          </button>
          <button
            type="button"
            class="btn btn-ghost btn-xs"
            :data-testid="`swarm-logs-btn-${extractRawWorkloadId(asWorkload(row))}`"
            @click="emit('open-swarm-detail', asWorkload(row), 'logs')"
          >
            Logs
          </button>
        </template>
        <button type="button" class="btn btn-secondary btn-xs" @click="emit('inspect', asWorkload(row))">Inspect</button>
        <UDropdownMenu
          :items="workloadMenuItems(asWorkload(row))"
          :content="{ align: 'end', sideOffset: 6 }"
          :ui="MENU_UI"
        >
          <button
            type="button"
            class="btn btn-secondary btn-xs icon-btn"
            :aria-label="`Actions for ${asWorkload(row).name}`"
            :data-testid="`wl-actions-menu-${asWorkload(row).id}`"
          >
            <BaseIcon name="lucide:more-vertical" :size="14" />
          </button>
        </UDropdownMenu>
      </div>
    </template>
    <template #mobile-card="{ row }">
      <div class="m-head"><span class="font-semibold truncate" :title="asWorkload(row).name">{{ asWorkload(row).name }}</span><StatusDot :status="asWorkload(row).status" /></div>
      <div class="m-meta font-mono">
        <span>{{ asWorkload(row).namespace || asWorkload(row).node_name || runtimeLabel(asWorkload(row).runtime) }}</span>
        <span v-if="asWorkload(row).replicas_desired !== null">{{ asWorkload(row).replicas_ready ?? 0 }} / {{ asWorkload(row).replicas_desired }}</span>
      </div>
      <div class="row-actions mobile-card-actions">
        <template v-if="isSwarmRow(asWorkload(row)) && canReadDocker">
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            @click="emit('open-swarm-detail', asWorkload(row), 'tasks')"
          >
            Tasks
          </button>
          <button
            type="button"
            class="btn btn-ghost btn-xs"
            @click="emit('open-swarm-detail', asWorkload(row), 'logs')"
          >
            Logs
          </button>
        </template>
        <button type="button" class="btn btn-secondary btn-xs" @click="emit('inspect', asWorkload(row))">Inspect</button>
        <button v-if="canScale(asWorkload(row))" type="button" class="btn btn-secondary btn-xs" @click="emit('scale', asWorkload(row))">Scale</button>
        <button v-if="canExec(asWorkload(row))" type="button" class="btn btn-secondary btn-xs" :disabled="openingExecId === asWorkload(row).id" @click="emit('open-exec', asWorkload(row))">{{ isDockerRow(asWorkload(row)) ? 'Shell' : 'Exec' }}</button>
        <button v-if="isDockerRow(asWorkload(row)) && isOperatorOrHigher" type="button" class="btn btn-secondary btn-xs" @click="emit('docker-recreate', asWorkload(row))">Recreate</button>
        <router-link :to="logsRouteFor(asWorkload(row))" class="btn btn-ghost btn-xs">Logs</router-link>
      </div>
    </template>
  </OperationalTable>
</template>

<style scoped>
.docker-compact-actions { max-width: 240px; }
.wl-name-cell { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.wl-id-row { display: inline-flex; align-items: center; gap: 8px; min-width: 0; max-width: 100%; }
.wl-id-row :deep(button) { flex-shrink: 0; }
.sub-ns { font-size: 11px; color: var(--text-muted); }
.workload-name { display: inline-block; max-width: 200px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; vertical-align: middle; }
.img-col, .image-text { display: inline-block; max-width: 200px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; vertical-align: middle; }
@media (min-width: 1600px) {
  .workload-name { max-width: 280px; }
  .img-col, .image-text { max-width: 300px; }
}
.row-actions { display: inline-flex; align-items: center; gap: 8px; justify-content: flex-end; flex-wrap: nowrap; }
.mobile-card-actions { flex-wrap: wrap; justify-content: flex-start; }
.m-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.m-meta { display: flex; flex-wrap: wrap; gap: 8px 12px; font-size: var(--text-caption); color: var(--text-secondary); }
</style>
