<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { apiClient, requireWorkspaceId } from '@/api/client';
import {
  listClusters,
  listConnectedAgents,
  listHosts,
  type ClusterSummaryDto,
  type ConnectedAgentDto,
  type HostSummaryDto,
} from '@/api/hosts';
import { listRegistries, type ContainerRegistryDto } from '@/api/registries';
import { getWorkspaceSettings, type WorkspaceSettingsDto } from '@/api/settings';
import {
  extractRawWorkloadId,
  listDockerStacks,
  listWorkloads,
  restartWorkload,
  rollbackK8sWorkload,
  type DeployStackResponse,
  type DockerStackDto,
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
import K8sApplyYamlModal from '@/components/workloads/K8sApplyYamlModal.vue';
import WorkloadInspectorDrawer from '@/components/workloads/WorkloadInspectorDrawer.vue';
import HelmReleasesTab from '@/components/workloads/HelmReleasesTab.vue';
import K8sTopologyTab from '@/components/workloads/K8sTopologyTab.vue';
import K8sRbacTab from '@/components/workloads/K8sRbacTab.vue';
import StacksTab from '@/components/workloads/StacksTab.vue';
import StackDeployModal from '@/components/workloads/StackDeployModal.vue';
import VolumesNetworksTab, { type ResourceSubMode } from '@/components/workloads/VolumesNetworksTab.vue';
import ImagesRegistriesTab, { type ImagesSubMode } from '@/components/workloads/ImagesRegistriesTab.vue';
import {
  buildWsUrl,
  formatRelativeTime,
  isAbortError,
  runtimeBadgeClass,
  runtimeLabel,
  workloadKindLabel,
} from '@/utils/format';

type WorkloadsSection = 'workloads' | 'stacks' | 'resources' | 'images';
type K8sSubView = 'resources' | 'helm' | 'topology' | 'rbac';
type WorkloadsTab = 'deployments' | 'containers' | 'explorer';

const WORKBENCH_SECTIONS: { id: WorkloadsSection; label: string }[] = [
  { id: 'workloads', label: 'Workloads' },
  { id: 'stacks', label: 'Compose Stacks' },
  { id: 'resources', label: 'Volumes & Networks' },
  { id: 'images', label: 'Images & Registries' },
];

const K8S_SUBVIEWS: { id: K8sSubView; label: string }[] = [
  { id: 'resources', label: 'Resources' },
  { id: 'helm', label: 'Helm Releases' },
  { id: 'topology', label: 'Topology' },
  { id: 'rbac', label: 'RBAC' },
];

function resolveInitialSection(sectionQuery: unknown, tabQuery: unknown): WorkloadsSection {
  if (sectionQuery === 'stacks' || sectionQuery === 'resources' || sectionQuery === 'images' || sectionQuery === 'workloads') {
    return sectionQuery;
  }
  if (tabQuery === 'stacks') return 'stacks';
  if (tabQuery === 'resources' || tabQuery === 'volumes' || tabQuery === 'networks') return 'resources';
  if (tabQuery === 'images' || tabQuery === 'registries') return 'images';
  return 'workloads';
}

function resolveK8sSubView(k8sViewQuery: unknown, sectionQuery: unknown): K8sSubView {
  if (k8sViewQuery === 'helm' || k8sViewQuery === 'topology' || k8sViewQuery === 'rbac' || k8sViewQuery === 'resources') {
    return k8sViewQuery;
  }
  if (sectionQuery === 'helm' || sectionQuery === 'topology' || sectionQuery === 'rbac') {
    return sectionQuery;
  }
  return 'resources';
}

const route = useRoute();
const router = useRouter();
const auth = useAuthStore();
const app = useAppStore();
const terminalStore = useTerminalStore();

const activeSection = ref<WorkloadsSection>(
  resolveInitialSection(route.query.section, route.query.tab),
);
const k8sSubView = ref<K8sSubView>(
  resolveK8sSubView(route.query.k8s_view, route.query.section),
);
const activeTab = ref<WorkloadsTab>(
  route.query.tab === 'containers' || route.query.tab === 'explorer' ? route.query.tab : 'deployments',
);
const resourceSubMode = ref<ResourceSubMode>('volumes');
const imagesSubMode = ref<ImagesSubMode>('registries');

const k8sConfigured = ref(true);
const items = ref<WorkloadSummary[]>([]);
const hosts = ref<HostSummaryDto[]>([]);
const clusters = ref<ClusterSummaryDto[]>([]);
const connectedAgents = ref<ConnectedAgentDto[]>([]);
const stacks = ref<DockerStackDto[]>([]);
const registries = ref<ContainerRegistryDto[]>([]);
const workspaceSettings = ref<WorkspaceSettingsDto | null>(null);

const loading = ref(true);
const stacksLoading = ref(false);
const registriesLoading = ref(false);
const errorMessage = ref<string | null>(null);
const stacksError = ref<string | null>(null);
const registriesError = ref<string | null>(null);
const actionNotice = ref<string | null>(null);

const search = ref('');
const statusFilter = ref<'all' | 'healthy' | 'degraded'>('all');
const explorerKind = ref<'all' | 'pod' | 'service' | 'configmap'>('all');
const scaleTarget = ref<WorkloadSummary | null>(null);
const applyOpen = ref(false);
const inspectTarget = ref<WorkloadSummary | null>(null);
const openingExecId = ref<string | null>(null);

const stackDeployOpen = ref(false);
const editingStack = ref<DockerStackDto | null>(null);
const resourcesTabRef = ref<InstanceType<typeof VolumesNetworksTab> | null>(null);
const imagesTabRef = ref<InstanceType<typeof ImagesRegistriesTab> | null>(null);
const helmTabRef = ref<InstanceType<typeof HelmReleasesTab> | null>(null);
const topoTabRef = ref<InstanceType<typeof K8sTopologyTab> | null>(null);
const rbacTabRef = ref<InstanceType<typeof K8sRbacTab> | null>(null);

let controller: AbortController | null = null;
let loadEpoch = 0;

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
  () => [route.query.section, route.query.tab, route.query.k8s_view] as const,
  ([sec, tab, kv]) => {
    activeSection.value = resolveInitialSection(sec, tab);
    k8sSubView.value = resolveK8sSubView(kv, sec);
    if (tab === 'deployments' || tab === 'containers' || tab === 'explorer') {
      activeTab.value = tab;
    }
  },
);

async function selectSection(sec: WorkloadsSection): Promise<void> {
  activeSection.value = sec;
  const nextQuery: Record<string, string> = {};
  for (const [k, v] of Object.entries(route.query)) {
    if (typeof v === 'string' && k !== 'section' && k !== 'tab' && k !== 'k8s_view') {
      nextQuery[k] = v;
    }
  }
  if (sec === 'workloads') {
    if (k8sSubView.value !== 'resources') {
      nextQuery.k8s_view = k8sSubView.value;
    } else {
      nextQuery.tab = activeTab.value;
    }
  } else {
    nextQuery.section = sec;
  }
  await router.replace({ query: nextQuery });
}

async function selectK8sSubView(sub: K8sSubView): Promise<void> {
  activeSection.value = 'workloads';
  k8sSubView.value = sub;
  const nextQuery: Record<string, string> = {};
  for (const [k, v] of Object.entries(route.query)) {
    if (typeof v === 'string' && k !== 'section' && k !== 'tab' && k !== 'k8s_view') {
      nextQuery[k] = v;
    }
  }
  if (sub === 'resources') {
    nextQuery.tab = activeTab.value;
  } else {
    nextQuery.k8s_view = sub;
  }
  await router.replace({ query: nextQuery });
}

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

const hostNames = computed(() => {
  const map = new Map<string, string>();
  for (const h of hosts.value) map.set(h.id, h.hostname);
  return map;
});

const dockerCapableAgentIds = computed(() => {
  const set = new Set<string>();
  for (const a of connectedAgents.value) {
    if (a.docker_available) set.add(a.node_id);
  }
  return set;
});

const dockerNodes = computed(() =>
  hosts.value.filter(
    (h) =>
      h.runtime_kind === 'docker' ||
      h.runtime_kind === 'docker_swarm' ||
      dockerCapableAgentIds.value.has(h.id),
  ),
);

const requireFourEyes = computed(() => Boolean(workspaceSettings.value?.require_four_eyes));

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
  if (activeSection.value === 'stacks') {
    const runningStacks = stacks.value.filter((s) => s.status.toLowerCase() === 'running').length;
    const failedStacks = stacks.value.filter((s) => {
      const st = s.status.toLowerCase();
      return st === 'failed' || st === 'degraded';
    }).length;
    return [
      { key: 'stk-total', label: 'Compose Stacks', value: stacks.value.length, tone: 'neutral' },
      { key: 'stk-run', label: 'Running Stacks', value: runningStacks, tone: runningStacks > 0 ? 'success' : 'neutral' },
      { key: 'stk-fail', label: 'Degraded / Failed', value: failedStacks, tone: failedStacks > 0 ? 'danger' : 'neutral' },
      { key: 'stk-nodes', label: 'Docker Nodes', value: dockerNodes.value.length, tone: 'neutral' },
    ];
  }
  if (activeSection.value === 'resources' || activeSection.value === 'images') {
    const onlineDocker = dockerNodes.value.filter((n) => n.status === 'online' || n.tunnel_connected).length;
    return [
      { key: 'd-nodes', label: 'Docker Nodes Online', value: `${onlineDocker} / ${dockerNodes.value.length}`, tone: onlineDocker > 0 ? 'success' : 'neutral' },
      { key: 'd-regs', label: 'Private Registries', value: registries.value.length, tone: 'neutral' },
      { key: 'd-stacks', label: 'Compose Stacks', value: stacks.value.length, tone: 'neutral' },
      { key: 'd-ctr', label: 'Docker & Swarm', value: containers.value.length, tone: 'neutral' },
    ];
  }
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

const isRefreshing = computed(() =>
  activeSection.value === 'stacks'
    ? stacksLoading.value
    : activeSection.value === 'images'
      ? registriesLoading.value
      : loading.value,
);

async function loadAllWorkloads(): Promise<void> {
  controller?.abort();
  const reqController = new AbortController();
  controller = reqController;
  const epoch = ++loadEpoch;
  const wsAtStart = auth.workspaceId;

  loading.value = true;
  stacksLoading.value = true;
  registriesLoading.value = true;
  errorMessage.value = null;
  stacksError.value = null;
  registriesError.value = null;

  try {
    const [wlRes, hostRes, clsRes, agentsRes, stacksRes, regsRes, settingsRes] = await Promise.all([
      listWorkloads({ cluster_id: app.selectedClusterId, limit: 100 }, reqController.signal).catch(
        (err) => ({ err }),
      ),
      listHosts({ limit: 100 }, reqController.signal).catch(() => null),
      listClusters(100, reqController.signal).catch(() => null),
      listConnectedAgents(reqController.signal).catch(() => null),
      listDockerStacks({ limit: 100 }, reqController.signal).catch((err) => ({ err })),
      listRegistries({ limit: 100 }, reqController.signal).catch((err) => ({ err })),
      auth.isAdmin
        ? getWorkspaceSettings(reqController.signal).catch(() => null)
        : Promise.resolve(null),
    ]);

    if (epoch !== loadEpoch || reqController.signal.aborted || auth.workspaceId !== wsAtStart) {
      return;
    }

    if ('err' in wlRes) {
      if (!isAbortError(wlRes.err)) {
        errorMessage.value =
          wlRes.err instanceof Error ? wlRes.err.message : 'Failed to load workloads.';
      }
    } else {
      k8sConfigured.value = Boolean(wlRes.data?.k8s_configured);
      items.value = Array.isArray(wlRes.data?.items) ? wlRes.data.items : [];
      app.availableNamespaces = availableNamespaces.value;
    }

    if (hostRes?.data) hosts.value = hostRes.data;
    if (clsRes?.data) {
      clusters.value = Array.isArray(clsRes.data) ? clsRes.data : [];
      app.availableClusters = clusters.value.map((c) => ({ id: c.id, name: c.name }));
    }
    if (agentsRes?.data) connectedAgents.value = agentsRes.data;
    workspaceSettings.value = settingsRes?.data ?? null;

    if ('err' in stacksRes) {
      if (!isAbortError(stacksRes.err)) {
        stacksError.value =
          stacksRes.err instanceof Error ? stacksRes.err.message : 'Failed to load Compose stacks.';
      }
    } else {
      stacks.value = Array.isArray(stacksRes.data) ? stacksRes.data : [];
    }

    if ('err' in regsRes) {
      if (!isAbortError(regsRes.err)) {
        registriesError.value =
          regsRes.err instanceof Error
            ? regsRes.err.message
            : 'Failed to load container registries.';
      }
    } else {
      registries.value = Array.isArray(regsRes.data) ? regsRes.data : [];
    }
  } finally {
    if (epoch === loadEpoch) {
      loading.value = false;
      stacksLoading.value = false;
      registriesLoading.value = false;
    }
  }
}

async function refreshRegistriesOnly(): Promise<void> {
  const wsAtStart = auth.workspaceId;
  const epochAtStart = loadEpoch;
  registriesLoading.value = true;
  registriesError.value = null;
  try {
    const res = await listRegistries({ limit: 100 }, controller?.signal);
    if (auth.workspaceId !== wsAtStart || loadEpoch !== epochAtStart) return;
    registries.value = Array.isArray(res.data) ? res.data : [];
  } catch (err) {
    if (!isAbortError(err) && auth.workspaceId === wsAtStart && loadEpoch === epochAtStart) {
      registriesError.value =
        err instanceof Error ? err.message : 'Failed to load container registries.';
    }
  } finally {
    if (auth.workspaceId === wsAtStart && loadEpoch === epochAtStart) {
      registriesLoading.value = false;
    }
  }
}

async function refreshStacksOnly(): Promise<void> {
  const wsAtStart = auth.workspaceId;
  const epochAtStart = loadEpoch;
  stacksLoading.value = true;
  stacksError.value = null;
  try {
    const res = await listDockerStacks({ limit: 100 }, controller?.signal);
    if (auth.workspaceId !== wsAtStart || loadEpoch !== epochAtStart) return;
    stacks.value = Array.isArray(res.data) ? res.data : [];
  } catch (err) {
    if (!isAbortError(err) && auth.workspaceId === wsAtStart && loadEpoch === epochAtStart) {
      stacksError.value = err instanceof Error ? err.message : 'Failed to load Compose stacks.';
    }
  } finally {
    if (auth.workspaceId === wsAtStart && loadEpoch === epochAtStart) {
      stacksLoading.value = false;
    }
  }
}

function handleRefreshActive(): void {
  if (activeSection.value === 'workloads') {
    if (k8sSubView.value === 'helm') {
      void helmTabRef.value?.refresh();
      return;
    }
    if (k8sSubView.value === 'topology') {
      void topoTabRef.value?.refresh();
      return;
    }
    if (k8sSubView.value === 'rbac') {
      void rbacTabRef.value?.refresh();
      return;
    }
  }
  if (activeSection.value === 'resources') {
    void resourcesTabRef.value?.refresh();
    return;
  }
  if (activeSection.value === 'images' && imagesSubMode.value === 'images') {
    void imagesTabRef.value?.refreshImages();
    return;
  }
  if (activeSection.value === 'stacks') {
    void refreshStacksOnly();
    return;
  }
  void loadAllWorkloads();
}

function openCreateStackModal(): void {
  editingStack.value = null;
  stackDeployOpen.value = true;
}

function openEditStackModal(stk: DockerStackDto): void {
  editingStack.value = stk;
  stackDeployOpen.value = true;
}

function handleStackDeployed(res: DeployStackResponse): void {
  actionNotice.value = `Deployed Compose stack "${res.stack.name}" (${res.stack.status}).`;
  upsertStackInList(res.stack);
  void refreshStacksOnly();
}

function upsertStackInList(nextStack: DockerStackDto): void {
  const idx = stacks.value.findIndex((s) => s.id === nextStack.id);
  if (idx >= 0) {
    stacks.value = stacks.value.map((s) => (s.id === nextStack.id ? nextStack : s));
  } else {
    stacks.value = [nextStack, ...stacks.value];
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

watch(
  () => auth.workspaceId,
  (nextWs, prevWs) => {
    if (!nextWs || nextWs === prevWs) return;
    loadEpoch += 1;
    controller?.abort();
    items.value = [];
    hosts.value = [];
    clusters.value = [];
    connectedAgents.value = [];
    stacks.value = [];
    registries.value = [];
    workspaceSettings.value = null;
    actionNotice.value = null;
    errorMessage.value = null;
    stacksError.value = null;
    registriesError.value = null;
    scaleTarget.value = null;
    applyOpen.value = false;
    inspectTarget.value = null;
    stackDeployOpen.value = false;
    editingStack.value = null;
    void loadAllWorkloads();
  },
);

onMounted(() => void loadAllWorkloads());
onUnmounted(() => {
  loadEpoch += 1;
  controller?.abort();
});
</script>

<template>
  <div class="view-container">
    <PageHeader
      title="Workloads"
      description="Unified Kubernetes Deployments, Docker Compose Stacks, Volumes, Networks, Images, and Encrypted Container Registries."
    >
      <template #actions>
        <button
          v-if="activeSection === 'workloads' && k8sSubView === 'resources' && auth.isOperatorOrHigher && activeTab !== 'containers' && k8sConfigured"
          type="button"
          class="btn btn-primary btn-sm"
          data-testid="open-k8s-apply-btn"
          @click="applyOpen = true"
        >
          <BaseIcon name="plus" :size="14" /><span>Deploy YAML</span>
        </button>
        <button
          v-else-if="activeSection === 'stacks' && auth.isOperatorOrHigher && dockerNodes.length > 0"
          type="button"
          class="btn btn-primary btn-sm"
          data-testid="open-stack-deploy-btn"
          @click="openCreateStackModal"
        >
          <BaseIcon name="plus" :size="14" /><span>Deploy Stack</span>
        </button>
        <button
          v-else-if="activeSection === 'resources' && auth.isOperatorOrHigher && dockerNodes.length > 0"
          type="button"
          class="btn btn-primary btn-sm"
          data-testid="open-resource-create-btn"
          @click="resourcesTabRef?.openCreateModal()"
        >
          <BaseIcon name="plus" :size="14" /><span>{{ resourceSubMode === 'volumes' ? 'New Volume' : 'New Network' }}</span>
        </button>
        <button
          v-else-if="activeSection === 'images' && imagesSubMode === 'registries' && auth.isAdmin"
          type="button"
          class="btn btn-primary btn-sm"
          data-testid="add-registry-btn"
          @click="imagesTabRef?.openCreateRegistry()"
        >
          <BaseIcon name="plus" :size="14" /><span>Add Registry</span>
        </button>
        <button
          v-else-if="activeSection === 'images' && imagesSubMode === 'images' && auth.isOperatorOrHigher && dockerNodes.length > 0"
          type="button"
          class="btn btn-primary btn-sm"
          data-testid="pull-image-btn"
          @click="imagesTabRef?.openPullImage()"
        >
          <BaseIcon name="plus" :size="14" /><span>Pull Image</span>
        </button>

        <button type="button" class="btn btn-secondary btn-sm" :disabled="isRefreshing" @click="handleRefreshActive">
          <span v-if="isRefreshing" class="spinner" aria-hidden="true" /><BaseIcon v-else name="refresh" :size="14" /><span>Refresh</span>
        </button>
      </template>
    </PageHeader>

    <div class="workbench-nav-row">
      <div class="segmented-control workbench-switcher" role="group" aria-label="Workloads Sections">
        <button
          v-for="sec in WORKBENCH_SECTIONS"
          :key="sec.id"
          type="button"
          class="segmented-btn"
          :class="{ 'is-active': activeSection === sec.id }"
          :aria-pressed="activeSection === sec.id"
          :data-testid="`wl-section-${sec.id}`"
          @click="selectSection(sec.id)"
        >
          {{ sec.label }}
        </button>
      </div>
    </div>

    <div v-if="actionNotice" class="notice-banner" role="status">
      <span>{{ actionNotice }}</span>
      <button type="button" class="btn btn-ghost btn-xs" @click="actionNotice = null">Dismiss</button>
    </div>

    <div v-if="errorMessage" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="16" /><span class="err-copy">{{ errorMessage }}</span>
      <button type="button" class="btn btn-secondary btn-xs" @click="loadAllWorkloads">Retry</button>
    </div>

    <CompactSummaryStrip :items="summaryItems" />

    <!-- Section 1: Unified Workloads + K8s Workbench -->
    <template v-if="activeSection === 'workloads'">
      <div class="k8s-subview-row">
        <div class="segmented-control workbench-switcher" role="group" aria-label="Kubernetes Workbench Views">
          <button
            v-for="sub in K8S_SUBVIEWS"
            :key="sub.id"
            type="button"
            class="segmented-btn"
            :class="{ 'is-active': k8sSubView === sub.id }"
            :aria-pressed="k8sSubView === sub.id"
            :data-testid="`k8s-subview-${sub.id}`"
            @click="selectK8sSubView(sub.id)"
          >
            {{ sub.label }}
          </button>
        </div>
      </div>

      <template v-if="k8sSubView === 'resources'">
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
      </template>

      <HelmReleasesTab
        v-else-if="k8sSubView === 'helm'"
        ref="helmTabRef"
        :clusters="clusters"
        :selected-cluster-id="app.selectedClusterId"
        :selected-namespace="app.selectedNamespace"
        :is-admin="auth.isAdmin"
        :is-operator-or-higher="auth.isOperatorOrHigher"
        :require-four-eyes="requireFourEyes"
        :workspace-id="auth.workspaceId"
        @notice="actionNotice = $event"
        @error="errorMessage = $event"
      />

      <K8sTopologyTab
        v-else-if="k8sSubView === 'topology'"
        ref="topoTabRef"
        :clusters="clusters"
        :selected-cluster-id="app.selectedClusterId"
        :selected-namespace="app.selectedNamespace"
        :workspace-id="auth.workspaceId"
      />

      <K8sRbacTab
        v-else
        ref="rbacTabRef"
        :clusters="clusters"
        :selected-cluster-id="app.selectedClusterId"
        :selected-namespace="app.selectedNamespace"
        :workspace-id="auth.workspaceId"
      />
    </template>

    <!-- Section 2: Compose Stacks -->
    <StacksTab
      v-else-if="activeSection === 'stacks'"
      :stacks="stacks"
      :docker-nodes="dockerNodes"
      :registries="registries"
      :host-names="hostNames"
      :loading="stacksLoading"
      :error="stacksError"
      :is-admin="auth.isAdmin"
      :is-operator-or-higher="auth.isOperatorOrHigher"
      :require-four-eyes="requireFourEyes"
      :workspace-id="auth.workspaceId"
      @refresh="refreshStacksOnly"
      @open-deploy="openCreateStackModal"
      @edit-deploy="openEditStackModal"
      @stack-updated="upsertStackInList"
      @notice="actionNotice = $event"
      @error="errorMessage = $event"
    />

    <!-- Section 3: Volumes & Networks -->
    <VolumesNetworksTab
      v-else-if="activeSection === 'resources'"
      ref="resourcesTabRef"
      :docker-nodes="dockerNodes"
      :is-admin="auth.isAdmin"
      :is-operator-or-higher="auth.isOperatorOrHigher"
      :require-four-eyes="requireFourEyes"
      :workspace-id="auth.workspaceId"
      @update:sub-mode="resourceSubMode = $event"
      @notice="actionNotice = $event"
      @error="errorMessage = $event"
    />

    <!-- Section 4: Images & Registries -->
    <ImagesRegistriesTab
      v-else
      ref="imagesTabRef"
      :docker-nodes="dockerNodes"
      :registries="registries"
      :registries-loading="registriesLoading"
      :registries-error="registriesError"
      :is-admin="auth.isAdmin"
      :is-operator-or-higher="auth.isOperatorOrHigher"
      :require-four-eyes="requireFourEyes"
      :workspace-id="auth.workspaceId"
      @update:sub-mode="imagesSubMode = $event"
      @registries-changed="refreshRegistriesOnly"
      @notice="actionNotice = $event"
      @error="errorMessage = $event"
    />

    <ScaleModal :open="Boolean(scaleTarget)" :workload="scaleTarget" :cluster-id="app.selectedClusterId" @close="scaleTarget = null" @scaled="actionNotice = 'Workload scale updated.'; loadAllWorkloads()" />
    <K8sApplyYamlModal
      :open="applyOpen"
      :default-namespace="app.selectedNamespace"
      :cluster-id="app.selectedClusterId"
      :clusters="clusters"
      :require-four-eyes="requireFourEyes"
      @close="applyOpen = false"
      @applied="actionNotice = 'Kubernetes manifest applied.'; loadAllWorkloads()"
    />
    <WorkloadInspectorDrawer :open="Boolean(inspectTarget)" :workload="inspectTarget" :cluster-id="app.selectedClusterId" @close="inspectTarget = null" />
    <StackDeployModal
      :open="stackDeployOpen"
      :docker-nodes="dockerNodes"
      :registries="registries"
      :initial-stack="editingStack"
      :require-four-eyes="requireFourEyes"
      @close="stackDeployOpen = false; editingStack = null"
      @deployed="handleStackDeployed"
    />
  </div>
</template>

<style scoped>
.workbench-nav-row, .k8s-subview-row { display: flex; align-items: center; min-width: 0; max-width: 100%; }
.workbench-switcher { max-width: 100%; }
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
