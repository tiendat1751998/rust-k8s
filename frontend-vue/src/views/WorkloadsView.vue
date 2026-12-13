<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import {
  isComposeYamlStack,
  pauseDockerContainer,
  unpauseDockerContainer,
  type CreateContainerResult,
  type RecreateContainerResult,
} from '@/api/dockerOps';
import { listClusters, listConnectedAgents, listHosts, type ClusterSummaryDto, type ConnectedAgentDto, type HostSummaryDto } from '@/api/hosts';
import { CAPABILITY } from '@/api/iam';
import type { K8sMultiPodLogKind } from '@/api/k8sOps';
import { listRegistries, type ContainerRegistryDto } from '@/api/registries';
import { getWorkspaceSettings, type WorkspaceSettingsDto } from '@/api/settings';
import { updateSwarmService } from '@/api/swarmOps';
import {
  classifyWorkloadHealth, dockerCompositeContainerId, extractRawWorkloadId, listDockerStacks, listWorkloads,
  restartWorkload, rollbackK8sWorkload, startDockerContainer, stopDockerContainer,
  WORKLOAD_HEALTH, WORKLOAD_KIND, WORKLOAD_RUNTIME,
  type DeployStackResponse, type DockerStackDto, type WorkloadSummary,
} from '@/api/workloads';
import { useContainerExec } from '@/composables/useContainerExec';
import { useAuthStore } from '@/stores/authStore';
import { useAppStore } from '@/stores/appStore';
import PageHeader from '@/components/common/PageHeader.vue';
import CompactSummaryStrip, { type SummaryStripItem } from '@/components/common/CompactSummaryStrip.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import ScaleModal from '@/components/workloads/ScaleModal.vue';
import K8sApplyYamlModal from '@/components/workloads/K8sApplyYamlModal.vue';
import WorkloadInspectorDrawer, { DRAWER_TAB, type DrawerTab } from '@/components/workloads/WorkloadInspectorDrawer.vue';
import WorkloadsResourceTable, { WORKLOAD_RESOURCE_TAB, type WorkloadResourceTab } from '@/components/workloads/WorkloadsResourceTable.vue';
import ContainerLogsModal from '@/components/workloads/ContainerLogsModal.vue';
import DockerContainerStatsDrawer from '@/components/workloads/DockerContainerStatsDrawer.vue';
import CreateContainerModal from '@/components/workloads/CreateContainerModal.vue';
import RecreateContainerModal from '@/components/workloads/RecreateContainerModal.vue';
import ComposeStudioModal from '@/components/workloads/ComposeStudioModal.vue';
import DockerContainerRemoveModal from '@/components/workloads/DockerContainerRemoveModal.vue';
import K8sMultiPodLogsDrawer from '@/components/workloads/K8sMultiPodLogsDrawer.vue';
import KubeSystemExecApprovalModal from '@/components/workloads/KubeSystemExecApprovalModal.vue';
import SwarmNodesDrawer from '@/components/workloads/SwarmNodesDrawer.vue';
import SwarmServiceDetailDrawer, { type SwarmDetailTab } from '@/components/workloads/SwarmServiceDetailDrawer.vue';
import HelmReleasesTab from '@/components/workloads/HelmReleasesTab.vue';
import K8sTopologyTab from '@/components/workloads/K8sTopologyTab.vue';
import K8sRbacTab from '@/components/workloads/K8sRbacTab.vue';
import StacksTab from '@/components/workloads/StacksTab.vue';
import StackDeployModal from '@/components/workloads/StackDeployModal.vue';
import VolumesNetworksTab, { type ResourceSubMode } from '@/components/workloads/VolumesNetworksTab.vue';
import ImagesRegistriesTab, { type ImagesSubMode } from '@/components/workloads/ImagesRegistriesTab.vue';
import { isAbortError } from '@/utils/format';

type WorkloadsSection = 'workloads' | 'stacks' | 'resources' | 'images';
type K8sSubView = 'resources' | 'helm' | 'topology' | 'rbac';

const WORKBENCH_SECTIONS: { id: WorkloadsSection; label: string }[] = [
  { id: 'workloads', label: 'Workloads' }, { id: 'stacks', label: 'Compose Stacks' },
  { id: 'resources', label: 'Volumes & Networks' }, { id: 'images', label: 'Images & Registries' },
];
const K8S_SUBVIEWS: { id: Exclude<K8sSubView, 'resources'>; label: string }[] = [
  { id: 'helm', label: 'Helm' }, { id: 'topology', label: 'Topology' }, { id: 'rbac', label: 'RBAC' },
];
const WORKLOAD_TAB = WORKLOAD_RESOURCE_TAB;

function resolveInitialSection(sectionQuery: unknown, tabQuery: unknown): WorkloadsSection {
  if (sectionQuery === 'stacks' || sectionQuery === 'resources' || sectionQuery === 'images' || sectionQuery === 'workloads') {
    return sectionQuery;
  }
  if (tabQuery === 'stacks') return 'stacks';
  if (tabQuery === 'resources' || tabQuery === 'volumes' || tabQuery === 'networks') return 'resources';
  if (tabQuery === 'images' || tabQuery === 'registries') return 'images';
  return 'workloads';
}

function resolveK8sSubView(k8sViewQuery: unknown, sectionQuery: unknown, tabQuery?: unknown): K8sSubView {
  if (k8sViewQuery === 'helm' || k8sViewQuery === 'topology' || k8sViewQuery === 'rbac' || k8sViewQuery === 'resources') {
    return k8sViewQuery;
  }
  if (sectionQuery === 'helm' || sectionQuery === 'topology' || sectionQuery === 'rbac') {
    return sectionQuery;
  }
  if (tabQuery === 'helm' || tabQuery === 'topology' || tabQuery === 'rbac') {
    return tabQuery;
  }
  return 'resources';
}

const route = useRoute();
const router = useRouter();
const auth = useAuthStore();
const app = useAppStore();
const { openingExecId, execError, openWorkloadExec, resetExecState } = useContainerExec();

const activeSection = ref<WorkloadsSection>(
  resolveInitialSection(route.query.section, route.query.tab),
);
const k8sSubView = ref<K8sSubView>(
  resolveK8sSubView(route.query.k8s_view, route.query.section, route.query.tab),
);
const activeTab = ref<WorkloadResourceTab>(
  route.query.tab === 'containers' || route.query.tab === 'explorer' ? route.query.tab : 'deployments',
);
const resourceSubMode = ref<ResourceSubMode>('volumes');
const imagesSubMode = ref<ImagesSubMode>('registries');

const k8sConfigured = ref(false);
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

const scaleTarget = ref<WorkloadSummary | null>(null);
const applyOpen = ref(false);
const inspectTarget = ref<WorkloadSummary | null>(null);
const inspectContainer = ref<string | undefined>(undefined);
const inspectInitialTab = ref<DrawerTab>(DRAWER_TAB.OVERVIEW);
const userSelectedTab = ref<boolean>(Boolean(route.query.tab || route.query.section || route.query.k8s_view));
const logsTarget = ref<WorkloadSummary | null>(null);
const logsLive = ref(false);
const statsTarget = ref<WorkloadSummary | null>(null);
const removeTarget = ref<WorkloadSummary | null>(null);
const createContainerOpen = ref(false);
const recreateTarget = ref<WorkloadSummary | null>(null);
const kubeSysExecTarget = ref<{ workload: WorkloadSummary; container?: string } | null>(null);
const swarmNodesOpen = ref(false);
const swarmDetailTarget = ref<WorkloadSummary | null>(null);
const swarmDetailTab = ref<SwarmDetailTab>('tasks');
const multiPodLogsTarget = ref<{ kind: K8sMultiPodLogKind; namespace: string; name: string; clusterId?: string } | null>(null);
const dockerBusyId = ref<string | null>(null);
const explorerLiveCount = ref<number | null>(null);

const canReadK8s = computed(() => auth.can(CAPABILITY.K8S_READ));
const canReadDocker = computed(() => auth.can(CAPABILITY.DOCKER_READ));
const canReadHosts = computed(() => auth.can(CAPABILITY.HOSTS_READ));
const canReadSettings = computed(() => auth.isAdmin && auth.can(CAPABILITY.SETTINGS_MANAGE));

const stackDeployOpen = ref(false);
const editingStack = ref<DockerStackDto | null>(null);
const composeStudioOpen = ref(false);
const composeStudioStack = ref<DockerStackDto | null>(null);
const composeStudioTab = ref<'editor' | 'log'>('editor');
const resourceTableRef = ref<InstanceType<typeof WorkloadsResourceTable> | null>(null);
const resourcesTabRef = ref<InstanceType<typeof VolumesNetworksTab> | null>(null);
const imagesTabRef = ref<InstanceType<typeof ImagesRegistriesTab> | null>(null);
const helmTabRef = ref<InstanceType<typeof HelmReleasesTab> | null>(null);
const topoTabRef = ref<InstanceType<typeof K8sTopologyTab> | null>(null);
const rbacTabRef = ref<InstanceType<typeof K8sRbacTab> | null>(null);

let controller: AbortController | null = null;
let loadEpoch = 0;

const canExec = (w: WorkloadSummary): boolean =>
  auth.isOperatorOrHigher && (w.runtime === WORKLOAD_RUNTIME.DOCKER || (w.runtime === WORKLOAD_RUNTIME.K8S && w.kind === WORKLOAD_KIND.POD));

const logsRouteFor = (w: WorkloadSummary, container?: string) => ({
  path: '/logs',
  query: {
    ...(w.node_id ? { node: w.node_id } : {}),
    app: w.name,
    ...(w.namespace ? { namespace: w.namespace } : {}),
    ...(container ? { container } : {}),
  },
});

watch(
  () => [route.query.section, route.query.tab, route.query.k8s_view] as const,
  ([sec, tab, kv]) => {
    activeSection.value = resolveInitialSection(sec, tab);
    k8sSubView.value = resolveK8sSubView(kv, sec, tab);
    if (tab === 'deployments' || tab === 'containers' || tab === 'explorer') {
      activeTab.value = tab;
    }
  },
);

function preserveQueryBase(): Record<string, string> {
  const nextQuery: Record<string, string> = {};
  for (const [k, v] of Object.entries(route.query)) {
    if (typeof v === 'string' && k !== 'section' && k !== 'tab' && k !== 'k8s_view') nextQuery[k] = v;
  }
  return nextQuery;
}

async function selectSection(sec: WorkloadsSection): Promise<void> {
  activeSection.value = sec;
  const nextQuery = preserveQueryBase();
  if (sec === 'workloads') {
    if (k8sSubView.value !== 'resources') nextQuery.k8s_view = k8sSubView.value;
    else nextQuery.tab = activeTab.value;
  } else {
    nextQuery.section = sec;
  }
  await router.replace({ query: nextQuery });
}

async function selectK8sSubView(sub: K8sSubView): Promise<void> {
  activeSection.value = 'workloads';
  k8sSubView.value = sub;
  const nextQuery = preserveQueryBase();
  if (sub === 'resources') nextQuery.tab = activeTab.value;
  else nextQuery.k8s_view = sub;
  await router.replace({ query: nextQuery });
}

const deployments = computed(() => items.value.filter((w) => w.runtime === WORKLOAD_RUNTIME.K8S && w.kind === WORKLOAD_KIND.DEPLOYMENT));
const containers = computed(() => items.value.filter((w) => w.runtime === WORKLOAD_RUNTIME.DOCKER || w.runtime === WORKLOAD_RUNTIME.SWARM));
const explorerItems = computed(() => items.value.filter((w) => w.runtime === WORKLOAD_RUNTIME.K8S && w.kind !== WORKLOAD_KIND.DEPLOYMENT));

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

const dockerCapableAgentIds = computed(() =>
  new Set(connectedAgents.value.filter((a) => a.docker_available).map((a) => a.node_id)),
);
const dockerNodes = computed(() =>
  hosts.value.filter(
    (h) => h.runtime_kind === 'docker' || h.runtime_kind === 'docker_swarm' || dockerCapableAgentIds.value.has(h.id),
  ),
);
const requireFourEyes = computed(() => Boolean(workspaceSettings.value?.require_four_eyes));
const STACK_HEALTH = { RUNNING: 'running', FAILED: 'failed', DEGRADED: 'degraded' } as const;
const NODE_ONLINE = 'online' as const;

const summaryItems = computed<SummaryStripItem[]>(() => {
  if (activeSection.value === 'stacks') {
    const total = stacks.value.length;
    const running = stacks.value.filter((s) => s.status.toLowerCase() === STACK_HEALTH.RUNNING).length;
    const failed = stacks.value.filter((s) => {
      const st = s.status.toLowerCase();
      return st === STACK_HEALTH.FAILED || st === STACK_HEALTH.DEGRADED;
    }).length;
    return [
      { key: 'stk-total', label: 'Compose Stacks', value: total, tone: 'neutral', icon: 'layers' },
      { key: 'stk-run', label: 'Running Stacks', value: running, tone: running > 0 ? 'success' : 'neutral', icon: 'check-circle', ratio: total > 0 ? Math.round((running / total) * 100) : null, ratioTone: 'emerald' },
      { key: 'stk-fail', label: 'Degraded / Failed', value: failed, tone: failed > 0 ? 'danger' : 'neutral', icon: 'alert-triangle' },
      { key: 'stk-nodes', label: 'Docker Nodes', value: dockerNodes.value.length, tone: 'neutral', icon: 'server' },
    ];
  }
  if (activeSection.value === 'resources' || activeSection.value === 'images') {
    const total = dockerNodes.value.length;
    const online = dockerNodes.value.filter((n) => n.status === NODE_ONLINE || n.tunnel_connected).length;
    return [
      { key: 'd-nodes', label: 'Docker Nodes Online', value: `${online} / ${total}`, tone: online > 0 ? 'success' : 'neutral', icon: 'server', subtitle: total > 0 && total - online > 0 ? `${online} online · ${total - online} offline` : undefined, ratio: total > 0 ? Math.round((online / total) * 100) : null, ratioTone: 'emerald' },
      { key: 'd-regs', label: 'Private Registries', value: registries.value.length, tone: 'neutral', icon: 'lock' },
      { key: 'd-stacks', label: 'Compose Stacks', value: stacks.value.length, tone: 'neutral', icon: 'layers' },
      { key: 'd-ctr', label: 'Docker & Swarm', value: containers.value.length, tone: 'neutral', icon: 'lucide:container' },
    ];
  }
  const total = items.value.length;
  const running = items.value.filter((w) => classifyWorkloadHealth(w.status) === WORKLOAD_HEALTH.RUNNING).length;
  const stopped = items.value.filter((w) => classifyWorkloadHealth(w.status) === WORKLOAD_HEALTH.STOPPED).length;
  const degraded = items.value.filter((w) => classifyWorkloadHealth(w.status) === WORKLOAD_HEALTH.DEGRADED).length;
  return [
    { key: 'running', label: 'Running', value: running, tone: 'success', icon: 'check-circle', ratio: total > 0 ? Math.round((running / total) * 100) : null, ratioTone: 'emerald', subtitle: stopped > 0 ? `${stopped} stopped / pending` : undefined },
    { key: 'degraded', label: 'Degraded / Failed', value: degraded, tone: degraded > 0 ? 'danger' : 'neutral', icon: 'alert-triangle' },
    { key: 'k8s', label: 'K8s Deployments', value: k8sConfigured.value ? deployments.value.length : '--', tone: 'neutral', icon: 'network' },
    { key: 'docker', label: 'Docker & Swarm', value: containers.value.length, tone: 'neutral', icon: 'lucide:container' },
  ];
});

const tabs = computed(() => [
  { id: WORKLOAD_TAB.DEPLOYMENTS, label: 'K8s Deployments', count: deployments.value.length },
  { id: WORKLOAD_TAB.CONTAINERS, label: 'Docker & Swarm', count: containers.value.length },
  { id: WORKLOAD_TAB.EXPLORER, label: 'Cluster Explorer', count: explorerLiveCount.value ?? explorerItems.value.length },
]);

function selectWorkloadTab(tabId: string): void {
  userSelectedTab.value = true;
  if (tabId === WORKLOAD_TAB.DEPLOYMENTS || tabId === WORKLOAD_TAB.CONTAINERS || tabId === WORKLOAD_TAB.EXPLORER) {
    activeTab.value = tabId;
  }
  void selectK8sSubView('resources');
}

function openPodLogsInspector(w: WorkloadSummary, container?: string): void {
  if (w.runtime === WORKLOAD_RUNTIME.K8S && w.kind === WORKLOAD_KIND.POD) {
    inspectTarget.value = w;
    inspectContainer.value = container;
    inspectInitialTab.value = DRAWER_TAB.POD_LOGS;
    return;
  }
  void router.push(logsRouteFor(w, container));
}

function openWorkloadInspector(w: WorkloadSummary): void {
  inspectTarget.value = w;
  inspectContainer.value = undefined;
  inspectInitialTab.value = DRAWER_TAB.OVERVIEW;
}

function openDockerLogs(w: WorkloadSummary, live = false): void {
  logsLive.value = live;
  logsTarget.value = w;
}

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
      canReadK8s.value || canReadDocker.value
        ? listWorkloads({ cluster_id: app.selectedClusterId, limit: 100 }, reqController.signal).catch(
            (err) => ({ err }),
          )
        : Promise.resolve({ data: { k8s_configured: false, items: [] } }),
      canReadHosts.value
        ? listHosts({ limit: 100 }, reqController.signal).catch(() => null)
        : Promise.resolve(null),
      canReadK8s.value
        ? listClusters(100, reqController.signal).catch(() => null)
        : Promise.resolve(null),
      canReadHosts.value
        ? listConnectedAgents(reqController.signal).catch(() => null)
        : Promise.resolve(null),
      canReadDocker.value
        ? listDockerStacks({ limit: 100 }, reqController.signal).catch((err) => ({ err }))
        : Promise.resolve({ data: [] as DockerStackDto[] }),
      canReadDocker.value
        ? listRegistries({ limit: 100 }, reqController.signal).catch((err) => ({ err }))
        : Promise.resolve({ data: [] as ContainerRegistryDto[] }),
      canReadSettings.value
        ? getWorkspaceSettings(reqController.signal).catch(() => null)
        : Promise.resolve(null),
    ]);

    if (epoch !== loadEpoch || reqController.signal.aborted || auth.workspaceId !== wsAtStart) return;

    if ('err' in wlRes) {
      if (!isAbortError(wlRes.err)) errorMessage.value = wlRes.err instanceof Error ? wlRes.err.message : 'Failed to load workloads.';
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

    if (!userSelectedTab.value && !route.query.tab && !route.query.section && !route.query.k8s_view && clusters.value.length === 0 && !k8sConfigured.value && containers.value.length > 0) {
      activeTab.value = WORKLOAD_TAB.CONTAINERS;
    }

    if ('err' in stacksRes) {
      if (!isAbortError(stacksRes.err)) stacksError.value = stacksRes.err instanceof Error ? stacksRes.err.message : 'Failed to load Compose stacks.';
    } else {
      stacks.value = Array.isArray(stacksRes.data) ? stacksRes.data : [];
    }

    if ('err' in regsRes) {
      if (!isAbortError(regsRes.err)) registriesError.value = regsRes.err instanceof Error ? regsRes.err.message : 'Failed to load container registries.';
    } else {
      registries.value = Array.isArray(regsRes.data) ? regsRes.data : [];
    }
  } finally {
    if (epoch === loadEpoch) { loading.value = false; stacksLoading.value = false; registriesLoading.value = false; }
  }
}

async function refreshScopedList<T>(
  fetcher: (signal?: AbortSignal) => Promise<{ data: T[] }>,
  target: typeof stacks | typeof registries,
  loadingFlag: typeof stacksLoading,
  errorFlag: typeof stacksError,
  fallbackMsg: string,
): Promise<void> {
  const wsAtStart = auth.workspaceId;
  const epochAtStart = loadEpoch;
  loadingFlag.value = true;
  errorFlag.value = null;
  try {
    const res = await fetcher(controller?.signal);
    if (auth.workspaceId !== wsAtStart || loadEpoch !== epochAtStart) return;
    (target.value as T[]) = Array.isArray(res.data) ? res.data : [];
  } catch (err) {
    if (!isAbortError(err) && auth.workspaceId === wsAtStart && loadEpoch === epochAtStart) {
      errorFlag.value = err instanceof Error ? err.message : fallbackMsg;
    }
  } finally {
    if (auth.workspaceId === wsAtStart && loadEpoch === epochAtStart) loadingFlag.value = false;
  }
}

const refreshRegistriesOnly = (): Promise<void> =>
  refreshScopedList((sig) => listRegistries({ limit: 100 }, sig), registries, registriesLoading, registriesError, 'Failed to load container registries.');
const refreshStacksOnly = (): Promise<void> =>
  refreshScopedList((sig) => listDockerStacks({ limit: 100 }, sig), stacks, stacksLoading, stacksError, 'Failed to load Compose stacks.');

function handleRefreshActive(): void {
  if (activeSection.value === 'workloads') {
    if (k8sSubView.value === 'helm') return void helmTabRef.value?.refresh();
    if (k8sSubView.value === 'topology') return void topoTabRef.value?.refresh();
    if (k8sSubView.value === 'rbac') return void rbacTabRef.value?.refresh();
    if (k8sSubView.value === 'resources' && activeTab.value === WORKLOAD_TAB.EXPLORER && resourceTableRef.value?.hasExplorerRef()) {
      return void resourceTableRef.value.refreshExplorer();
    }
  }
  if (activeSection.value === 'resources') return void resourcesTabRef.value?.refresh();
  if (activeSection.value === 'images' && imagesSubMode.value === 'images') return void imagesTabRef.value?.refreshImages();
  if (activeSection.value === 'stacks') return void refreshStacksOnly();
  void loadAllWorkloads();
}

const openCreateStackModal = (): void => { editingStack.value = null; stackDeployOpen.value = true; };
const openEditStackModal = (stk: DockerStackDto): void => {
  if (isComposeYamlStack(stk)) {
    openComposeStudio(stk, 'editor');
    return;
  }
  editingStack.value = stk;
  stackDeployOpen.value = true;
};
function openComposeStudio(stk: DockerStackDto | null = null, tab: 'editor' | 'log' = 'editor'): void {
  composeStudioStack.value = stk;
  composeStudioTab.value = tab;
  composeStudioOpen.value = true;
}
function handleContainerCreated(res: CreateContainerResult): void {
  actionNotice.value = `Created container "${res.name}" (${res.state}).`;
  void loadAllWorkloads();
}
function handleContainerRecreated(res: RecreateContainerResult): void {
  actionNotice.value = res.recreated
    ? `Recreated container "${res.name}" on ${res.image}.`
    : `Recreate rolled back for "${res.name}".`;
  void loadAllWorkloads();
}
function handleComposeStackSaved(stk: DockerStackDto): void {
  upsertStackInList(stk);
  void refreshStacksOnly();
}
function handleComposeStackDeleted(stackId: string): void {
  stacks.value = stacks.value.filter((s) => s.id !== stackId);
  actionNotice.value = 'Removed Compose stack and project files.';
  void refreshStacksOnly();
}
function handleStackDeployed(res: DeployStackResponse): void {
  actionNotice.value = `Deployed Compose stack "${res.stack.name}" (${res.stack.status}).`;
  upsertStackInList(res.stack);
  void refreshStacksOnly();
}
function upsertStackInList(nextStack: DockerStackDto): void {
  const idx = stacks.value.findIndex((s) => s.id === nextStack.id);
  stacks.value = idx >= 0 ? stacks.value.map((s) => (s.id === nextStack.id ? nextStack : s)) : [nextStack, ...stacks.value];
}

async function handleRestart(w: WorkloadSummary): Promise<void> {
  errorMessage.value = null;
  try {
    if (w.runtime === WORKLOAD_RUNTIME.SWARM) {
      await updateSwarmService(extractRawWorkloadId(w), {
        node_id: w.node_id ?? undefined,
        force_update: true,
      });
      actionNotice.value = `Triggered rolling restart for Swarm service ${w.name}.`;
    } else {
      await restartWorkload(w, app.selectedClusterId);
      actionNotice.value = `Triggered restart for ${w.name}.`;
    }
    await loadAllWorkloads();
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Restart operation failed.';
  }
}

async function handleRollback(w: WorkloadSummary): Promise<void> {
  errorMessage.value = null;
  try {
    if (w.runtime === WORKLOAD_RUNTIME.SWARM) {
      await updateSwarmService(extractRawWorkloadId(w), {
        node_id: w.node_id ?? undefined,
        rollback: true,
      });
      actionNotice.value = `Rolled back Swarm service ${w.name} to previous specification.`;
    } else {
      await rollbackK8sWorkload(w, undefined, app.selectedClusterId);
      actionNotice.value = `Rolled back ${w.name} to previous ReplicaSet.`;
    }
    await loadAllWorkloads();
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Rollback operation failed.';
  }
}

function openSwarmDetail(w: WorkloadSummary, tab: SwarmDetailTab = 'tasks'): void {
  swarmDetailTab.value = tab;
  swarmDetailTarget.value = w;
}

async function runDockerContainerOp(w: WorkloadSummary, verb: string, fn: (cid: string) => Promise<unknown>): Promise<void> {
  if (dockerBusyId.value === w.id) return;
  dockerBusyId.value = w.id;
  errorMessage.value = null;
  try {
    await fn(dockerCompositeContainerId(w));
    actionNotice.value = `${verb} container ${w.name}.`;
    await loadAllWorkloads();
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : `Failed to ${verb.toLowerCase()} container.`;
  } finally {
    dockerBusyId.value = null;
  }
}
const handleDockerStart = (w: WorkloadSummary) => runDockerContainerOp(w, 'Started', (cid) => startDockerContainer(cid));
const handleDockerStop = (w: WorkloadSummary) => runDockerContainerOp(w, 'Stopped', (cid) => stopDockerContainer(cid));
const handleDockerPause = (w: WorkloadSummary, pause: boolean) =>
  runDockerContainerOp(w, pause ? 'Paused' : 'Unpaused', () => {
    const rawId = extractRawWorkloadId(w);
    return pause
      ? pauseDockerContainer(rawId, w.node_id ?? undefined)
      : unpauseDockerContainer(rawId, w.node_id ?? undefined);
  });

const CLUSTER_KIND_ENUM = { KUBERNETES: 'kubernetes' } as const;
const CLUSTER_HEALTH_ENUM = { HEALTHY: 'healthy' } as const;

function resolveConcreteK8sClusterId(workloadClusterId?: string | null): string | null {
  const fromWorkload = workloadClusterId?.trim() ?? '';
  if (fromWorkload && fromWorkload !== 'all') return fromWorkload;
  if (app.selectedClusterId && app.selectedClusterId !== 'all') return app.selectedClusterId;
  const sorted = [...clusters.value]
    .filter((c) => c.kind === CLUSTER_KIND_ENUM.KUBERNETES)
    .sort((a, b) => {
      const aHealthy = a.status === CLUSTER_HEALTH_ENUM.HEALTHY ? 0 : 1;
      const bHealthy = b.status === CLUSTER_HEALTH_ENUM.HEALTHY ? 0 : 1;
      if (aHealthy !== bHealthy) return aHealthy - bHealthy;
      return a.created_at.localeCompare(b.created_at);
    });
  return sorted[0]?.id ?? null;
}

async function handleOpenExec(workload: WorkloadSummary, container?: string, user?: string): Promise<void> {
  if (!canExec(workload) || openingExecId.value === workload.id) return;
  if (
    workload.runtime === WORKLOAD_RUNTIME.K8S &&
    workload.namespace?.toLowerCase() === 'kube-system' &&
    requireFourEyes.value
  ) {
    kubeSysExecTarget.value = { workload, container };
    return;
  }
  await startExecSession(workload, container, undefined, resolveConcreteK8sClusterId(workload.cluster_id), user);
}

async function confirmKubeSysExec(approvalRequestId?: string, clusterId?: string): Promise<void> {
  if (!kubeSysExecTarget.value) return;
  const { workload, container } = kubeSysExecTarget.value;
  kubeSysExecTarget.value = null;
  await startExecSession(
    workload,
    container,
    approvalRequestId,
    clusterId ?? resolveConcreteK8sClusterId(workload.cluster_id),
  );
}

async function startExecSession(
  workload: WorkloadSummary,
  container?: string,
  approvalRequestId?: string,
  explicitClusterId?: string | null,
  user?: string,
): Promise<void> {
  errorMessage.value = null;
  const ok = await openWorkloadExec({
    workload,
    container,
    approvalRequestId,
    explicitClusterId,
    user,
    requireFourEyes: requireFourEyes.value,
  });
  if (!ok && execError.value) {
    errorMessage.value = execError.value;
  }
}

watch(() => app.selectedClusterId, () => void loadAllWorkloads());

watch(
  () => auth.workspaceId,
  (nextWs, prevWs) => {
    if (!nextWs || nextWs === prevWs) return;
    loadEpoch += 1;
    controller?.abort();
    k8sConfigured.value = false;
    items.value = []; hosts.value = []; clusters.value = []; connectedAgents.value = [];
    stacks.value = []; registries.value = []; workspaceSettings.value = null;
    actionNotice.value = null; errorMessage.value = null; stacksError.value = null; registriesError.value = null;
    scaleTarget.value = null; applyOpen.value = false; inspectTarget.value = null;
    inspectContainer.value = undefined; inspectInitialTab.value = DRAWER_TAB.OVERVIEW;
    userSelectedTab.value = false; logsTarget.value = null; logsLive.value = false;
    statsTarget.value = null; removeTarget.value = null; createContainerOpen.value = false;
    recreateTarget.value = null; kubeSysExecTarget.value = null; resetExecState();
    swarmNodesOpen.value = false; swarmDetailTarget.value = null; multiPodLogsTarget.value = null;
    explorerLiveCount.value = null; stackDeployOpen.value = false; editingStack.value = null;
    composeStudioOpen.value = false; composeStudioStack.value = null;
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
    <PageHeader title="Workloads">
      <template #actions>
        <button
          v-if="activeSection === 'workloads' && k8sSubView === 'resources' && canReadDocker && (activeTab === WORKLOAD_TAB.CONTAINERS || dockerNodes.length > 0)"
          type="button"
          class="btn btn-secondary btn-sm"
          data-testid="open-swarm-nodes-btn"
          @click="swarmNodesOpen = true"
        >
          <BaseIcon name="server" :size="14" /><span>Swarm Nodes</span>
        </button>
        <button v-if="activeSection === 'workloads' && k8sSubView === 'resources' && auth.isOperatorOrHigher && activeTab !== WORKLOAD_TAB.CONTAINERS && k8sConfigured" type="button" class="btn btn-primary btn-sm" data-testid="open-k8s-apply-btn" @click="applyOpen = true">
          <BaseIcon name="plus" :size="14" /><span>Deploy YAML</span>
        </button>
        <button v-else-if="activeSection === 'workloads' && k8sSubView === 'resources' && auth.isOperatorOrHigher && activeTab === WORKLOAD_TAB.CONTAINERS && dockerNodes.length > 0" type="button" class="btn btn-primary btn-sm" data-testid="open-create-container-btn" @click="createContainerOpen = true">
          <BaseIcon name="plus" :size="14" /><span>Create Container</span>
        </button>
        <template v-else-if="activeSection === 'stacks' && auth.isOperatorOrHigher && dockerNodes.length > 0">
          <button type="button" class="btn btn-primary btn-sm" data-testid="open-compose-studio-btn" @click="openComposeStudio(null, 'editor')">
            <BaseIcon name="plus" :size="14" /><span>New Compose Stack</span>
          </button>
          <button type="button" class="btn btn-secondary btn-sm" data-testid="open-stack-deploy-btn" @click="openCreateStackModal">
            <span>Legacy Stack</span>
          </button>
        </template>
        <button v-else-if="activeSection === 'resources' && auth.isOperatorOrHigher && dockerNodes.length > 0" type="button" class="btn btn-primary btn-sm" data-testid="open-resource-create-btn" @click="resourcesTabRef?.openCreateModal()">
          <BaseIcon name="plus" :size="14" /><span>{{ resourceSubMode === 'volumes' ? 'New Volume' : 'New Network' }}</span>
        </button>
        <button v-else-if="activeSection === 'images' && imagesSubMode === 'registries' && auth.isAdmin" type="button" class="btn btn-primary btn-sm" data-testid="add-registry-btn" @click="imagesTabRef?.openCreateRegistry()">
          <BaseIcon name="plus" :size="14" /><span>Add Registry</span>
        </button>
        <button v-else-if="activeSection === 'images' && imagesSubMode === 'images' && auth.isOperatorOrHigher && dockerNodes.length > 0" type="button" class="btn btn-primary btn-sm" data-testid="pull-image-btn" @click="imagesTabRef?.openPullImage()">
          <BaseIcon name="plus" :size="14" /><span>Pull Image</span>
        </button>
        <button type="button" class="btn btn-secondary btn-sm" :disabled="isRefreshing" @click="handleRefreshActive">
          <span v-if="isRefreshing" class="spinner" aria-hidden="true" /><BaseIcon v-else name="refresh" :size="14" /><span>Refresh</span>
        </button>
      </template>
    </PageHeader>

    <div class="workbench-nav-row underline-tabs" role="group" aria-label="Workloads Sections">
      <button
        v-for="sec in WORKBENCH_SECTIONS"
        :key="sec.id"
        type="button"
        class="underline-tab"
        :aria-selected="activeSection === sec.id"
        :aria-pressed="activeSection === sec.id"
        :data-testid="`wl-section-${sec.id}`"
        @click="selectSection(sec.id)"
      >
        {{ sec.label }}
      </button>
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
      <div class="workloads-subbar">
        <div class="subbar-tabs" role="tablist" aria-label="Workload Views">
          <button
            v-for="tab in tabs"
            :key="tab.id"
            type="button"
            role="tab"
            class="subbar-tab"
            :aria-selected="k8sSubView === 'resources' && activeTab === tab.id"
            :data-testid="`wl-tab-${tab.id}`"
            @click="selectWorkloadTab(tab.id)"
          >
            <span>{{ tab.label }}</span>
            <span class="badge badge-neutral font-mono">{{ tab.count }}</span>
          </button>
        </div>

        <span class="subbar-sep" aria-hidden="true" />

        <div class="subbar-k8s-links" role="group" aria-label="Kubernetes Workbench Views">
          <button
            v-for="sub in K8S_SUBVIEWS"
            :key="sub.id"
            type="button"
            class="subbar-tab"
            :class="{ 'is-active': k8sSubView === sub.id }"
            :aria-selected="k8sSubView === sub.id"
            :aria-pressed="k8sSubView === sub.id"
            :data-testid="`k8s-subview-${sub.id}`"
            @click="selectK8sSubView(sub.id)"
          >
            {{ sub.label }}
          </button>
        </div>
      </div>

      <WorkloadsResourceTable
        v-if="k8sSubView === 'resources'"
        ref="resourceTableRef"
        v-model:selectedNamespace="app.selectedNamespace"
        :active-tab="activeTab"
        :deployments="deployments"
        :containers="containers"
        :explorer-items="explorerItems"
        :available-namespaces="availableNamespaces"
        :selected-cluster-id="app.selectedClusterId"
        :k8s-configured="k8sConfigured"
        :loading="loading"
        :error-message="errorMessage"
        :is-admin="auth.isAdmin"
        :is-operator-or-higher="auth.isOperatorOrHigher"
        :require-four-eyes="requireFourEyes"
        :workspace-id="auth.workspaceId"
        :docker-busy-id="dockerBusyId"
        :opening-exec-id="openingExecId"
        @retry="loadAllWorkloads"
        @inspect="openWorkloadInspector($event)"
        @scale="scaleTarget = $event"
        @restart="void handleRestart($event)"
        @rollback="void handleRollback($event)"
        @open-exec="(w, c) => void handleOpenExec(w, c)"
        @open-pod-logs="(w, c) => openPodLogsInspector(w, c)"
        @open-docker-logs="(w, live) => openDockerLogs(w, live)"
        @open-docker-stats="statsTarget = $event"
        @docker-start="void handleDockerStart($event)"
        @docker-stop="void handleDockerStop($event)"
        @docker-pause="(w, pause) => void handleDockerPause(w, pause)"
        @docker-recreate="recreateTarget = $event"
        @docker-remove="removeTarget = $event"
        @open-swarm-detail="(w, tab) => openSwarmDetail(w, tab)"
        @open-multipod-logs="multiPodLogsTarget = $event"
        @notice="actionNotice = $event"
        @error="errorMessage = $event"
        @explorer-count-change="explorerLiveCount = $event"
      />

      <HelmReleasesTab
        v-else-if="k8sSubView === 'helm'"
        ref="helmTabRef"
        :clusters="clusters"
        :clusters-loading="loading"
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
      @open-compose-studio="(p) => openComposeStudio(p?.stack ?? null, p?.tab ?? 'editor')"
      @edit-deploy="openEditStackModal"
      @stack-updated="upsertStackInList"
      @stack-deleted="handleComposeStackDeleted"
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
    <K8sApplyYamlModal :open="applyOpen" :default-namespace="app.selectedNamespace" :cluster-id="app.selectedClusterId" :clusters="clusters" :require-four-eyes="requireFourEyes" @close="applyOpen = false" @applied="actionNotice = 'Kubernetes manifest applied.'; loadAllWorkloads()" />
    <WorkloadInspectorDrawer :open="Boolean(inspectTarget)" :workload="inspectTarget" :cluster-id="app.selectedClusterId" :initial-container="inspectContainer" :initial-tab="inspectInitialTab" :is-operator-or-higher="auth.isOperatorOrHigher" @close="inspectTarget = null; inspectContainer = undefined; inspectInitialTab = DRAWER_TAB.OVERVIEW" @open-exec="(w, c, u) => void handleOpenExec(w, c, u)" @open-docker-logs="(w, live) => openDockerLogs(w, Boolean(live))" @open-docker-stats="statsTarget = $event" />
    <ContainerLogsModal :open="Boolean(logsTarget)" :workload="logsTarget" :initial-live="logsLive" @close="logsTarget = null; logsLive = false" />
    <DockerContainerStatsDrawer :open="Boolean(statsTarget)" :workload="statsTarget" :can-operate="auth.isOperatorOrHigher" @close="statsTarget = null" @mutated="loadAllWorkloads()" />
    <DockerContainerRemoveModal :open="Boolean(removeTarget)" :workload="removeTarget" :require-four-eyes="requireFourEyes" @close="removeTarget = null" @removed="(name) => { actionNotice = `Removed container ${name}.`; void loadAllWorkloads(); }" />
    <KubeSystemExecApprovalModal :open="Boolean(kubeSysExecTarget)" :workload="kubeSysExecTarget?.workload ?? null" :container="kubeSysExecTarget?.container" :cluster-id="resolveConcreteK8sClusterId(kubeSysExecTarget?.workload?.cluster_id)" :clusters="clusters" @close="kubeSysExecTarget = null" @confirm="(id, cid) => void confirmKubeSysExec(id, cid)" />
    <StackDeployModal :open="stackDeployOpen" :docker-nodes="dockerNodes" :registries="registries" :initial-stack="editingStack" :require-four-eyes="requireFourEyes" @close="stackDeployOpen = false; editingStack = null" @deployed="handleStackDeployed" />
    <CreateContainerModal :open="createContainerOpen" :docker-nodes="dockerNodes" :registries="registries" :require-four-eyes="requireFourEyes" @close="createContainerOpen = false" @created="handleContainerCreated" />
    <RecreateContainerModal :open="Boolean(recreateTarget)" :workload="recreateTarget" :registries="registries" :require-four-eyes="requireFourEyes" @close="recreateTarget = null" @recreated="handleContainerRecreated" />
    <ComposeStudioModal :open="composeStudioOpen" :docker-nodes="dockerNodes" :registries="registries" :initial-stack="composeStudioStack" :initial-tab="composeStudioTab" :require-four-eyes="requireFourEyes" @close="composeStudioOpen = false; composeStudioStack = null" @saved="handleComposeStackSaved" @action-completed="() => void refreshStacksOnly()" @deleted="handleComposeStackDeleted" />
    <SwarmNodesDrawer :open="swarmNodesOpen" :docker-nodes="dockerNodes" :require-four-eyes="requireFourEyes" @close="swarmNodesOpen = false" @updated="(msg) => { actionNotice = msg; void loadAllWorkloads(); }" />
    <SwarmServiceDetailDrawer :open="Boolean(swarmDetailTarget)" :workload="swarmDetailTarget" :registries="registries" :initial-tab="swarmDetailTab" @close="swarmDetailTarget = null" @updated="(msg) => { actionNotice = msg; void loadAllWorkloads(); }" />
    <K8sMultiPodLogsDrawer :open="Boolean(multiPodLogsTarget)" :cluster-id="multiPodLogsTarget?.clusterId" :kind="multiPodLogsTarget?.kind ?? 'deployment'" :namespace="multiPodLogsTarget?.namespace ?? 'default'" :name="multiPodLogsTarget?.name ?? ''" @close="multiPodLogsTarget = null" />
  </div>
</template>

<style scoped>
.workbench-nav-row { min-width: 0; max-width: 100%; }
.workloads-subbar { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; padding-bottom: 4px; min-width: 0; }
.subbar-tabs, .subbar-k8s-links { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; min-width: 0; }
.subbar-tab { display: inline-flex; align-items: center; height: 32px; gap: 8px; padding: 0 12px; border-radius: var(--rounded-md); border: 1px solid transparent; background: transparent; color: var(--text-secondary); font-size: var(--text-body-sm); font-weight: 500; cursor: pointer; transition: color 0.14s ease, background-color 0.14s ease, border-color 0.14s ease, box-shadow 0.14s ease; }
.subbar-tab:hover { color: var(--text-primary); background-color: var(--bg-tonal-subtle); }
.subbar-tab[aria-selected='true'], .subbar-tab.is-active { color: var(--text-primary); background-color: var(--surface-2); border-color: var(--color-border-subtle); box-shadow: var(--shadow-card-specular); font-weight: 600; }
.subbar-sep { width: 1px; height: 18px; background-color: var(--color-border-subtle); }
.notice-banner { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 8px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.err-copy { flex: 1; }
@media (max-width: 767.98px) {
  .subbar-sep { display: none; }
  .subbar-tab { height: 44px; min-height: 44px; }
}
</style>
