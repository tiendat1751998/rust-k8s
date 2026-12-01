<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import { useRoute } from 'vue-router';
import { apiClient, requireWorkspaceId } from '@/api/client';
import {
  extractRawWorkloadId,
  listWorkloads,
  restartWorkload,
  rollbackK8sWorkload,
  type WorkloadSummary,
} from '@/api/workloads';
import { useAuthStore } from '@/stores/authStore';
import { useAppStore } from '@/stores/appStore';
import { useTerminalStore, type ReconnectSessionResult } from '@/stores/terminalStore';
import PageHeader from '@/components/common/PageHeader.vue';
import CompactSummaryStrip, { type SummaryStripItem } from '@/components/common/CompactSummaryStrip.vue';
import UnderlineTabs from '@/components/common/UnderlineTabs.vue';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import ScaleModal from '@/components/workloads/ScaleModal.vue';
import ApplyYamlModal from '@/components/workloads/ApplyYamlModal.vue';
import WorkloadInspectorDrawer from '@/components/workloads/WorkloadInspectorDrawer.vue';
import { buildWsUrl, formatRelativeTime, runtimeBadgeClass, runtimeLabel, workloadKindLabel } from '@/utils/format';

type WorkloadsTab = 'deployments' | 'containers' | 'explorer';

const route = useRoute();
const auth = useAuthStore();
const app = useAppStore();
const terminalStore = useTerminalStore();

const activeTab = ref<WorkloadsTab>(
  route.query.tab === 'containers' || route.query.tab === 'explorer' ? route.query.tab : 'deployments',
);
const k8sConfigured = ref(true);
const items = ref<WorkloadSummary[]>([]);
const loading = ref(true);
const errorMessage = ref<string | null>(null);
const actionNotice = ref<string | null>(null);
const search = ref('');
const statusFilter = ref<'all' | 'healthy' | 'degraded'>('all');
const explorerKind = ref<'all' | 'pod' | 'service' | 'configmap'>('all');
const scaleTarget = ref<WorkloadSummary | null>(null);
const applyOpen = ref(false);
const inspectTarget = ref<WorkloadSummary | null>(null);
const openingExecId = ref<string | null>(null);

let controller: AbortController | null = null;

const asWorkload = (row: Record<string, unknown>): WorkloadSummary => row as unknown as WorkloadSummary;
const canScale = (w: WorkloadSummary): boolean =>
  auth.isOperatorOrHigher && ((w.runtime === 'k8s' && w.kind === 'deployment') || w.runtime === 'swarm');
const canRestart = (w: WorkloadSummary): boolean =>
  auth.isOperatorOrHigher && ((w.runtime === 'k8s' && w.kind === 'deployment') || w.runtime === 'docker');
const canRollback = (w: WorkloadSummary): boolean =>
  auth.isOperatorOrHigher && w.runtime === 'k8s' && w.kind === 'deployment';
const canExec = (w: WorkloadSummary): boolean =>
  auth.isOperatorOrHigher && (w.runtime === 'docker' || (w.runtime === 'k8s' && w.kind === 'pod'));

const logsRouteFor = (w: WorkloadSummary) => ({
  path: '/logs',
  query: {
    ...(w.node_id ? { node: w.node_id } : {}),
    app: w.name,
    ...(w.namespace ? { namespace: w.namespace } : {}),
  },
});

watch(
  () => route.query.tab,
  (q) => {
    if (q === 'deployments' || q === 'containers' || q === 'explorer') activeTab.value = q;
  },
);

const isHealthyStatus = (st: string): boolean =>
  ['ready', 'running', 'available', 'active', 'clusterip', 'succeeded'].includes(st.toLowerCase());

const deployments = computed(() => items.value.filter((w) => w.runtime === 'k8s' && w.kind === 'deployment'));
const containers = computed(() => items.value.filter((w) => w.runtime === 'docker' || w.runtime === 'swarm'));
const explorerItems = computed(() => items.value.filter((w) => w.runtime === 'k8s' && w.kind !== 'deployment'));

const availableNamespaces = computed(() => {
  const set = new Set<string>();
  for (const w of items.value) if (w.namespace) set.add(w.namespace);
  return Array.from(set).sort();
});

const visibleRows = computed(() => {
  const pool = activeTab.value === 'deployments'
    ? deployments.value
    : activeTab.value === 'containers'
      ? containers.value
      : explorerItems.value;
  const q = search.value.trim().toLowerCase();
  const ns = app.selectedNamespace;
  return pool.filter((w) => {
    if (activeTab.value !== 'containers' && ns !== 'all' && w.namespace !== ns) return false;
    if (activeTab.value === 'explorer' && explorerKind.value !== 'all' && w.kind !== explorerKind.value) return false;
    if (statusFilter.value === 'healthy' && !isHealthyStatus(w.status)) return false;
    if (statusFilter.value === 'degraded' && isHealthyStatus(w.status)) return false;
    return !q || w.name.toLowerCase().includes(q) || (w.image ?? '').toLowerCase().includes(q)
      || (w.namespace ?? '').toLowerCase().includes(q) || (w.node_name ?? '').toLowerCase().includes(q);
  });
});

const summaryItems = computed<SummaryStripItem[]>(() => {
  const running = items.value.filter((w) => isHealthyStatus(w.status)).length;
  const degraded = items.value.length - running;
  return [
    { key: 'running', label: 'Running', value: running, tone: 'success' },
    { key: 'degraded', label: 'Degraded / Failed', value: degraded, tone: degraded > 0 ? 'danger' : 'neutral' },
    { key: 'k8s', label: 'K8s Deployments', value: k8sConfigured.value ? deployments.value.length : '--', tone: 'neutral' },
    { key: 'docker', label: 'Docker & Swarm', value: containers.value.length, tone: 'neutral' },
  ];
});

const tabs = computed(() => [
  { id: 'deployments', label: 'K8s Deployments', count: deployments.value.length },
  { id: 'containers', label: 'Docker & Swarm', count: containers.value.length },
  { id: 'explorer', label: 'Cluster Explorer', count: explorerItems.value.length },
]);

const activeColumns = computed<TableColumn[]>(() => {
  if (activeTab.value === 'containers') {
    return [
      { key: 'name', label: 'Container / Service' },
      { key: 'node_name', label: 'Host Node', mono: true },
      { key: 'runtime', label: 'Runtime' },
      { key: 'status', label: 'State' },
      { key: 'image', label: 'Image', mono: true },
      { key: 'actions', label: 'Actions', align: 'right' },
    ];
  }
  if (activeTab.value === 'explorer') {
    return [
      { key: 'name', label: 'Resource' },
      { key: 'kind', label: 'Kind' },
      { key: 'node_name', label: 'Node', mono: true },
      { key: 'status', label: 'Status' },
      { key: 'image', label: 'Image / Endpoint', mono: true },
      { key: 'actions', label: 'Actions', align: 'right' },
    ];
  }
  return [
    { key: 'name', label: 'Deployment' },
    { key: 'ready', label: 'Ready', align: 'right', mono: true },
    { key: 'image', label: 'Image', mono: true },
    { key: 'status', label: 'Status' },
    { key: 'age', label: 'Age', mono: true },
    { key: 'actions', label: 'Actions', align: 'right' },
  ];
});

const showK8sUnconfigured = computed(
  () => !loading.value && !k8sConfigured.value && activeTab.value !== 'containers',
);

async function loadAllWorkloads(): Promise<void> {
  controller?.abort();
  controller = new AbortController();
  loading.value = true;
  errorMessage.value = null;
  try {
    const res = await listWorkloads({ cluster_id: app.selectedClusterId, limit: 100 }, controller.signal);
    k8sConfigured.value = Boolean(res.data?.k8s_configured);
    items.value = Array.isArray(res.data?.items) ? res.data.items : [];
    app.availableNamespaces = availableNamespaces.value;
  } catch (err) {
    if ((err as { name?: string }).name === 'AbortError') return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to load workloads.';
  } finally {
    loading.value = false;
  }
}

async function handleRestart(w: WorkloadSummary): Promise<void> {
  errorMessage.value = null;
  try {
    await restartWorkload(w, app.selectedClusterId);
    actionNotice.value = `Triggered restart for ${w.name}.`;
    await loadAllWorkloads();
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Restart operation failed.';
  }
}

async function handleRollback(w: WorkloadSummary): Promise<void> {
  errorMessage.value = null;
  try {
    await rollbackK8sWorkload(w, undefined, app.selectedClusterId);
    actionNotice.value = `Rolled back ${w.name} to previous ReplicaSet.`;
    await loadAllWorkloads();
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Rollback operation failed.';
  }
}

function resolveExecTargetId(workload: WorkloadSummary, rawId: string): string {
  if (workload.runtime !== 'k8s') return rawId;
  const parts = rawId.split(':');
  if (parts.length === 3) return `pod:${parts[1]}:${parts[2]}`;
  if (parts.length === 2) return `pod:${rawId}`;
  return `pod:${workload.namespace || 'default'}:${rawId}`;
}

async function handleOpenExec(workload: WorkloadSummary): Promise<void> {
  if (!canExec(workload) || openingExecId.value === workload.id) return;
  openingExecId.value = workload.id;
  errorMessage.value = null;
  try {
    const rawId = extractRawWorkloadId(workload);
    const execTargetId = resolveExecTargetId(workload, rawId);
    const clusterAtOpen = app.selectedClusterId;

    const buildConn = async (): Promise<ReconnectSessionResult> => {
      const workspaceId = requireWorkspaceId(auth.workspaceId);
      const ticket = await apiClient.getWsTicket('exec', execTargetId);
      const params = new URLSearchParams({
        workspace_id: workspaceId,
        cmd: '/bin/sh -i',
        cols: '120',
        rows: '36',
      });
      if (workload.namespace) params.set('namespace', workload.namespace);
      if (workload.node_id) params.set('node_id', workload.node_id);
      if (clusterAtOpen && clusterAtOpen !== 'all') params.set('cluster_id', clusterAtOpen);
      return {
        wsUrl: buildWsUrl(
          `/api/v1/workloads/${encodeURIComponent(workload.runtime)}/${encodeURIComponent(rawId)}/exec?${params.toString()}`,
        ),
        ticket,
      };
    };

    const conn = await buildConn();
    terminalStore.openSession({
      id: `exec:${workload.id}`,
      kind: 'exec',
      title: `Exec ${workload.name}`,
      subtitle: `${workload.runtime} · 15m idle`,
      wsUrl: conn.wsUrl,
      ticket: conn.ticket,
      shellCmd: '/bin/sh',
      defaultTimeoutSecs: 15 * 60,
      idleResetOnActivity: true,
      onReconnect: buildConn,
    });
  } catch (err) {
    errorMessage.value =
      err instanceof Error ? err.message : 'Unable to start container exec session.';
  } finally {
    openingExecId.value = null;
  }
}

watch(() => app.selectedClusterId, () => void loadAllWorkloads());
onMounted(() => void loadAllWorkloads());
onUnmounted(() => controller?.abort());
</script>

<template>
  <div class="view-container">
    <PageHeader title="Workloads" description="Unified Kubernetes Deployments, Standalone Docker containers, and Docker Swarm services.">
      <template #actions>
        <button v-if="auth.isOperatorOrHigher && activeTab !== 'containers' && k8sConfigured" type="button" class="btn btn-primary btn-sm" @click="applyOpen = true">
          <BaseIcon name="plus" :size="14" /><span>Deploy YAML</span>
        </button>
        <button type="button" class="btn btn-secondary btn-sm" :disabled="loading" @click="loadAllWorkloads">
          <span v-if="loading" class="spinner" aria-hidden="true" /><BaseIcon v-else name="refresh" :size="14" /><span>Refresh</span>
        </button>
      </template>
    </PageHeader>

    <div v-if="actionNotice" class="notice-banner" role="status">
      <span>{{ actionNotice }}</span>
      <button type="button" class="btn btn-ghost btn-xs" @click="actionNotice = null">Dismiss</button>
    </div>

    <div v-if="errorMessage" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="16" /><span class="err-copy">{{ errorMessage }}</span>
      <button type="button" class="btn btn-secondary btn-xs" @click="loadAllWorkloads">Retry</button>
    </div>

    <CompactSummaryStrip :items="summaryItems" />
    <UnderlineTabs v-model="activeTab" :tabs="tabs" query-param="tab" sync-url />

    <FilterToolbar v-model:search="search" search-placeholder="Search workloads, images, namespaces...">
      <template #filters>
        <select v-if="activeTab !== 'containers'" v-model="app.selectedNamespace" class="select select-sm filter-sel font-mono" aria-label="Namespace filter">
          <option value="all">All Namespaces</option>
          <option v-for="ns in availableNamespaces" :key="ns" :value="ns">{{ ns }}</option>
        </select>
        <select v-if="activeTab === 'explorer'" v-model="explorerKind" class="select select-sm filter-sel" aria-label="Resource kind filter">
          <option value="all">All Kinds</option><option value="pod">Pods</option><option value="service">Services</option><option value="configmap">ConfigMaps</option>
        </select>
        <select v-model="statusFilter" class="select select-sm filter-sel" aria-label="Status filter">
          <option value="all">All Statuses</option><option value="healthy">Healthy</option><option value="degraded">Degraded</option>
        </select>
      </template>
    </FilterToolbar>

    <div v-if="showK8sUnconfigured" class="card k8s-empty">
      <h2 class="empty-head">No Kubernetes Cluster Configured</h2>
      <p class="empty-sub">Attach a direct LAN Kubernetes API (:6443) or kubeconfig in Nodes &amp; Clusters to manage Deployments and Pods.</p>
      <router-link to="/hosts?tab=clusters" class="btn btn-primary btn-sm">Configure Cluster</router-link>
    </div>

    <OperationalTable v-else :columns="activeColumns" :rows="(visibleRows as unknown as Record<string, unknown>[])" :loading="loading" :error="errorMessage" empty-title="No workloads found" empty-description="Attach a Kubernetes cluster or Docker edge node in Nodes & Clusters." @retry="loadAllWorkloads">
      <template #empty-actions>
        <router-link to="/hosts" class="btn btn-secondary btn-sm">Go to Nodes &amp; Clusters</router-link>
      </template>
      <template #cell-name="{ row }">
        <div class="wl-name-cell">
          <span class="font-semibold">{{ asWorkload(row).name }}</span>
          <span v-if="asWorkload(row).namespace" class="sub-ns font-mono">{{ asWorkload(row).namespace }}</span>
        </div>
      </template>
      <template #cell-kind="{ row }"><span class="badge badge-k8s">{{ workloadKindLabel(asWorkload(row).kind) }}</span></template>
      <template #cell-runtime="{ row }"><span class="badge" :class="runtimeBadgeClass(asWorkload(row).runtime)">{{ runtimeLabel(asWorkload(row).runtime) }}</span></template>
      <template #cell-ready="{ row }">
        {{ asWorkload(row).replicas_desired !== null ? `${asWorkload(row).replicas_ready ?? 0} / ${asWorkload(row).replicas_desired}` : '--' }}
      </template>
      <template #cell-image="{ row }"><span class="truncate img-col">{{ asWorkload(row).image ?? '--' }}</span></template>
      <template #cell-status="{ row }"><StatusDot :status="asWorkload(row).status" /></template>
      <template #cell-age="{ row }">{{ formatRelativeTime(asWorkload(row).created_at) }}</template>
      <template #cell-actions="{ row }">
        <div class="row-actions">
          <button type="button" class="btn btn-secondary btn-xs" @click="inspectTarget = asWorkload(row)">Inspect</button>
          <button v-if="canScale(asWorkload(row))" type="button" class="btn btn-secondary btn-xs" data-testid="wl-scale-btn" @click="scaleTarget = asWorkload(row)">Scale</button>
          <button v-if="canRestart(asWorkload(row))" type="button" class="btn btn-secondary btn-xs" @click="handleRestart(asWorkload(row))">Restart</button>
          <button v-if="canRollback(asWorkload(row))" type="button" class="btn btn-secondary btn-xs" @click="handleRollback(asWorkload(row))">Rollback</button>
          <button v-if="canExec(asWorkload(row))" type="button" class="btn btn-secondary btn-xs" :disabled="openingExecId === asWorkload(row).id" @click="handleOpenExec(asWorkload(row))">Exec WS</button>
          <router-link :to="logsRouteFor(asWorkload(row))" class="btn btn-ghost btn-xs">Logs</router-link>
        </div>
      </template>
      <template #mobile-card="{ row }">
        <div class="m-head"><span class="font-semibold truncate">{{ asWorkload(row).name }}</span><StatusDot :status="asWorkload(row).status" /></div>
        <div class="m-meta font-mono">
          <span>{{ asWorkload(row).namespace || asWorkload(row).node_name || runtimeLabel(asWorkload(row).runtime) }}</span>
          <span v-if="asWorkload(row).replicas_desired !== null">{{ asWorkload(row).replicas_ready ?? 0 }} / {{ asWorkload(row).replicas_desired }}</span>
        </div>
        <div class="row-actions">
          <button type="button" class="btn btn-secondary btn-xs" @click="inspectTarget = asWorkload(row)">Inspect</button>
          <button v-if="canScale(asWorkload(row))" type="button" class="btn btn-secondary btn-xs" @click="scaleTarget = asWorkload(row)">Scale</button>
          <button v-if="canExec(asWorkload(row))" type="button" class="btn btn-secondary btn-xs" :disabled="openingExecId === asWorkload(row).id" @click="handleOpenExec(asWorkload(row))">Exec</button>
          <router-link :to="logsRouteFor(asWorkload(row))" class="btn btn-ghost btn-xs">Logs</router-link>
        </div>
      </template>
    </OperationalTable>

    <ScaleModal :open="Boolean(scaleTarget)" :workload="scaleTarget" :cluster-id="app.selectedClusterId" @close="scaleTarget = null" @scaled="actionNotice = 'Workload scale updated.'; loadAllWorkloads()" />
    <ApplyYamlModal :open="applyOpen" :default-namespace="app.selectedNamespace" :cluster-id="app.selectedClusterId" @close="applyOpen = false" @applied="actionNotice = 'Kubernetes manifest applied.'; loadAllWorkloads()" />
    <WorkloadInspectorDrawer :open="Boolean(inspectTarget)" :workload="inspectTarget" :cluster-id="app.selectedClusterId" @close="inspectTarget = null" />
  </div>
</template>

<style scoped>
.notice-banner { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 8px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.err-copy { flex: 1; }
.filter-sel { width: auto; min-width: 120px; }
.k8s-empty { padding: 28px 18px; display: flex; flex-direction: column; align-items: center; text-align: center; gap: 10px; }
.empty-head { font-size: var(--text-title-sm); font-weight: 600; }
.empty-sub { max-width: 520px; font-size: var(--text-body-sm); color: var(--text-secondary); }
.wl-name-cell { display: flex; flex-direction: column; gap: 2px; }
.sub-ns { font-size: 11px; color: var(--text-muted); }
.img-col { display: inline-block; max-width: 240px; vertical-align: middle; }
.row-actions { display: inline-flex; align-items: center; gap: 6px; justify-content: flex-end; flex-wrap: wrap; }
.m-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.m-meta { display: flex; flex-wrap: wrap; gap: 8px 12px; font-size: var(--text-caption); color: var(--text-secondary); }
</style>
