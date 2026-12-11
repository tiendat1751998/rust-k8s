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
import { listRegistries, type ContainerRegistryDto } from '@/api/registries';
import { getWorkspaceSettings, type WorkspaceSettingsDto } from '@/api/settings';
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
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import { PAGE_SELECT_UI } from '@/utils/selectUi';

const pageSelectUi = { ...PAGE_SELECT_UI };
import ScaleModal from '@/components/workloads/ScaleModal.vue';
import K8sApplyYamlModal from '@/components/workloads/K8sApplyYamlModal.vue';
import WorkloadInspectorDrawer, { DRAWER_TAB, type DrawerTab } from '@/components/workloads/WorkloadInspectorDrawer.vue';
import K8sResourceExplorerPanel from '@/components/workloads/K8sResourceExplorerPanel.vue';
import ContainerLogsModal from '@/components/workloads/ContainerLogsModal.vue';
import DockerContainerStatsDrawer from '@/components/workloads/DockerContainerStatsDrawer.vue';
import K8sZeroClusterCta from '@/components/workloads/K8sZeroClusterCta.vue';
import CreateContainerModal from '@/components/workloads/CreateContainerModal.vue';
import RecreateContainerModal from '@/components/workloads/RecreateContainerModal.vue';
import ComposeStudioModal from '@/components/workloads/ComposeStudioModal.vue';
import DockerContainerRemoveModal from '@/components/workloads/DockerContainerRemoveModal.vue';
import KubeSystemExecApprovalModal from '@/components/workloads/KubeSystemExecApprovalModal.vue';
import HelmReleasesTab from '@/components/workloads/HelmReleasesTab.vue';
import K8sTopologyTab from '@/components/workloads/K8sTopologyTab.vue';
import K8sRbacTab from '@/components/workloads/K8sRbacTab.vue';
import StacksTab from '@/components/workloads/StacksTab.vue';
import StackDeployModal from '@/components/workloads/StackDeployModal.vue';
import VolumesNetworksTab, { type ResourceSubMode } from '@/components/workloads/VolumesNetworksTab.vue';
import ImagesRegistriesTab, { type ImagesSubMode } from '@/components/workloads/ImagesRegistriesTab.vue';
import { formatRelativeTime, isAbortError, runtimeBadgeClass, runtimeLabel, workloadKindLabel } from '@/utils/format';

type WorkloadsSection = 'workloads' | 'stacks' | 'resources' | 'images';
type K8sSubView = 'resources' | 'helm' | 'topology' | 'rbac';
type WorkloadsTab = 'deployments' | 'containers' | 'explorer';

const WORKBENCH_SECTIONS: { id: WorkloadsSection; label: string }[] = [
  { id: 'workloads', label: 'Workloads' }, { id: 'stacks', label: 'Compose Stacks' },
  { id: 'resources', label: 'Volumes & Networks' }, { id: 'images', label: 'Images & Registries' },
];
const K8S_SUBVIEWS: { id: Exclude<K8sSubView, 'resources'>; label: string }[] = [
  { id: 'helm', label: 'Helm' }, { id: 'topology', label: 'Topology' }, { id: 'rbac', label: 'RBAC' },
];
const MENU_UI = { content: 'z-[60] min-w-[160px] bg-[var(--bg-elevated)] border border-[var(--color-border-strong)] shadow-[var(--shadow-elevated)]' };
const WORKLOAD_TAB = { DEPLOYMENTS: 'deployments', CONTAINERS: 'containers', EXPLORER: 'explorer' } as const;
const STATUS_FILTER = { ALL: 'all', HEALTHY: 'healthy', STOPPED: 'stopped', DEGRADED: 'degraded' } as const;
type WorkloadStatusFilter = (typeof STATUS_FILTER)[keyof typeof STATUS_FILTER];
const STATUS_ITEMS = [
  { value: STATUS_FILTER.ALL, label: 'All Statuses' },
  { value: STATUS_FILTER.HEALTHY, label: 'Running' },
  { value: STATUS_FILTER.STOPPED, label: 'Stopped / Pending' },
  { value: STATUS_FILTER.DEGRADED, label: 'Degraded / Failed' },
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
const activeTab = ref<WorkloadsTab>(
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

const search = ref('');
const statusFilter = ref<WorkloadStatusFilter>(STATUS_FILTER.ALL);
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
const dockerBusyId = ref<string | null>(null);
const explorerLiveCount = ref<number | null>(null);

const stackDeployOpen = ref(false);
const editingStack = ref<DockerStackDto | null>(null);
const composeStudioOpen = ref(false);
const composeStudioStack = ref<DockerStackDto | null>(null);
const composeStudioTab = ref<'editor' | 'log'>('editor');
const explorerPanelRef = ref<InstanceType<typeof K8sResourceExplorerPanel> | null>(null);
const resourcesTabRef = ref<InstanceType<typeof VolumesNetworksTab> | null>(null);
const imagesTabRef = ref<InstanceType<typeof ImagesRegistriesTab> | null>(null);
const helmTabRef = ref<InstanceType<typeof HelmReleasesTab> | null>(null);
const topoTabRef = ref<InstanceType<typeof K8sTopologyTab> | null>(null);
const rbacTabRef = ref<InstanceType<typeof K8sRbacTab> | null>(null);

let controller: AbortController | null = null;
let loadEpoch = 0;

const asWorkload = (row: Record<string, unknown>): WorkloadSummary => row as unknown as WorkloadSummary;
const canScale = (w: WorkloadSummary): boolean =>
  auth.isOperatorOrHigher && ((w.runtime === WORKLOAD_RUNTIME.K8S && w.kind === WORKLOAD_KIND.DEPLOYMENT) || w.runtime === WORKLOAD_RUNTIME.SWARM);
const canRestart = (w: WorkloadSummary): boolean =>
  auth.isOperatorOrHigher && ((w.runtime === WORKLOAD_RUNTIME.K8S && w.kind === WORKLOAD_KIND.DEPLOYMENT) || w.runtime === WORKLOAD_RUNTIME.DOCKER);
const canRollback = (w: WorkloadSummary): boolean =>
  auth.isOperatorOrHigher && w.runtime === WORKLOAD_RUNTIME.K8S && w.kind === WORKLOAD_KIND.DEPLOYMENT;
const canExec = (w: WorkloadSummary): boolean =>
  auth.isOperatorOrHigher && (w.runtime === WORKLOAD_RUNTIME.DOCKER || (w.runtime === WORKLOAD_RUNTIME.K8S && w.kind === WORKLOAD_KIND.POD));
const isDockerRow = (w: WorkloadSummary): boolean => w.runtime === WORKLOAD_RUNTIME.DOCKER;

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

const isContainerRunning = (w: WorkloadSummary): boolean =>
  classifyWorkloadHealth(w.status) === WORKLOAD_HEALTH.RUNNING;

const explorerStatusFilter = computed<'all' | 'healthy' | 'degraded'>(() =>
  statusFilter.value === STATUS_FILTER.STOPPED ? STATUS_FILTER.ALL : statusFilter.value,
);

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
  const pool = activeTab.value === WORKLOAD_TAB.DEPLOYMENTS ? deployments.value : containers.value;
  const q = search.value.trim().toLowerCase();
  const ns = app.selectedNamespace;
  return pool.filter((w) => {
    if (activeTab.value !== WORKLOAD_TAB.CONTAINERS && ns !== 'all' && w.namespace !== ns) return false;
    const health = classifyWorkloadHealth(w.status);
    if (statusFilter.value === STATUS_FILTER.HEALTHY && health !== WORKLOAD_HEALTH.RUNNING) return false;
    if (statusFilter.value === STATUS_FILTER.STOPPED && health !== WORKLOAD_HEALTH.STOPPED) return false;
    if (statusFilter.value === STATUS_FILTER.DEGRADED && health !== WORKLOAD_HEALTH.DEGRADED) return false;
    return !q || w.name.toLowerCase().includes(q) || (w.image ?? '').toLowerCase().includes(q)
      || (w.namespace ?? '').toLowerCase().includes(q) || (w.node_name ?? '').toLowerCase().includes(q);
  });
});

const STACK_HEALTH = {
  RUNNING: 'running',
  FAILED: 'failed',
  DEGRADED: 'degraded',
} as const;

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

const activeColumns = computed<TableColumn[]>(() => {
  if (activeTab.value === WORKLOAD_TAB.CONTAINERS) {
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

const namespaceItems = computed(() => [
  { value: 'all', label: 'All Namespaces' },
  ...availableNamespaces.value.map((ns) => ({ value: ns, label: ns })),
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

function workloadMenuItems(w: WorkloadSummary) {
  const menu: { label: string; icon: string; disabled?: boolean; onSelect: () => void }[] = [];
  if (isDockerRow(w) && auth.isOperatorOrHigher) {
    menu.push(
      { label: 'Start', icon: 'lucide:play', disabled: dockerBusyId.value === w.id, onSelect: () => void handleDockerStart(w) },
      { label: 'Stop', icon: 'lucide:square', disabled: dockerBusyId.value === w.id, onSelect: () => void handleDockerStop(w) },
      { label: 'Pause', icon: 'lucide:pause', disabled: dockerBusyId.value === w.id, onSelect: () => void handleDockerPause(w, true) },
      { label: 'Unpause', icon: 'lucide:play', disabled: dockerBusyId.value === w.id, onSelect: () => void handleDockerPause(w, false) },
      { label: 'Recreate / Pull Latest', icon: 'lucide:refresh-cw', onSelect: () => { recreateTarget.value = w; } },
    );
  }
  if (canScale(w)) {
    menu.push({ label: 'Scale', icon: 'lucide:sliders-horizontal', onSelect: () => { scaleTarget.value = w; } });
  }
  if (canRestart(w)) {
    menu.push({ label: 'Restart', icon: 'lucide:rotate-cw', onSelect: () => void handleRestart(w) });
  }
  if (canRollback(w)) {
    menu.push({ label: 'Rollback', icon: 'lucide:undo-2', onSelect: () => void handleRollback(w) });
  }
  if (canExec(w)) {
    menu.push({ label: 'Exec WS', icon: 'lucide:terminal', disabled: openingExecId.value === w.id, onSelect: () => void handleOpenExec(w) });
  }
  if (isDockerRow(w)) {
    menu.push(
      { label: 'Container Logs', icon: 'lucide:file-text', onSelect: () => openDockerLogs(w, false) },
      { label: 'Live Logs (-f)', icon: 'lucide:terminal', onSelect: () => openDockerLogs(w, true) },
      { label: 'Live Stats', icon: 'lucide:activity', onSelect: () => { statsTarget.value = w; } },
    );
  }
  menu.push({ label: 'Logs', icon: 'lucide:scroll-text', onSelect: () => openPodLogsInspector(w) });
  if (isDockerRow(w) && auth.isAdmin) {
    menu.push({ label: 'Remove', icon: 'lucide:trash-2', onSelect: () => { removeTarget.value = w; } });
  }
  return [menu];
}

const showK8sUnconfigured = computed(
  () => !loading.value && !errorMessage.value && !k8sConfigured.value && activeTab.value !== WORKLOAD_TAB.CONTAINERS,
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

    if (
      !userSelectedTab.value &&
      !route.query.tab &&
      !route.query.section &&
      !route.query.k8s_view &&
      clusters.value.length === 0 &&
      !k8sConfigured.value &&
      containers.value.length > 0
    ) {
      activeTab.value = WORKLOAD_TAB.CONTAINERS;
    }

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
    if (k8sSubView.value === 'helm') return void helmTabRef.value?.refresh();
    if (k8sSubView.value === 'topology') return void topoTabRef.value?.refresh();
    if (k8sSubView.value === 'rbac') return void rbacTabRef.value?.refresh();
    if (k8sSubView.value === 'resources' && activeTab.value === WORKLOAD_TAB.EXPLORER && explorerPanelRef.value) return void explorerPanelRef.value.refresh();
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
  runDockerContainerOp(w, pause ? 'Paused' : 'Unpaused', (cid) =>
    pause ? pauseDockerContainer(cid, w.node_id ?? undefined) : unpauseDockerContainer(cid, w.node_id ?? undefined),
  );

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
    inspectContainer.value = undefined;
    inspectInitialTab.value = DRAWER_TAB.OVERVIEW;
    userSelectedTab.value = false;
    logsTarget.value = null;
    logsLive.value = false;
    statsTarget.value = null;
    removeTarget.value = null;
    createContainerOpen.value = false;
    recreateTarget.value = null;
    kubeSysExecTarget.value = null;
    resetExecState();
    explorerLiveCount.value = null;
    stackDeployOpen.value = false;
    editingStack.value = null;
    composeStudioOpen.value = false;
    composeStudioStack.value = null;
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

      <template v-if="k8sSubView === 'resources'">
        <FilterToolbar v-model:search="search" search-placeholder="Search workloads, images, namespaces...">
          <template #filters>
            <USelectMenu
              v-if="activeTab !== WORKLOAD_TAB.CONTAINERS"
              v-model="app.selectedNamespace"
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
          v-else-if="loading && activeTab === WORKLOAD_TAB.EXPLORER"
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
          v-else-if="!loading && k8sConfigured && activeTab === WORKLOAD_TAB.EXPLORER"
          ref="explorerPanelRef"
          :cluster-id="app.selectedClusterId"
          :namespace="app.selectedNamespace"
          :search="search"
          :status-filter="explorerStatusFilter"
          :fallback-items="explorerItems"
          :is-admin="auth.isAdmin"
          :is-operator-or-higher="auth.isOperatorOrHigher"
          :require-four-eyes="requireFourEyes"
          :workspace-id="auth.workspaceId"
          @inspect="openWorkloadInspector($event)"
          @open-exec="(w, c) => void handleOpenExec(w, c)"
          @open-logs="(w, c) => openPodLogsInspector(w, c)"
          @notice="actionNotice = $event"
          @error="errorMessage = $event"
          @count-change="explorerLiveCount = $event"
        />

        <OperationalTable v-else :columns="activeColumns" :rows="(visibleRows as unknown as Record<string, unknown>[])" :loading="loading" :error="errorMessage" empty-title="No workloads found" empty-description="Attach a Kubernetes cluster or Docker host." @retry="loadAllWorkloads">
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
              <template v-if="isDockerRow(asWorkload(row)) && auth.isOperatorOrHigher">
                <button
                  v-if="isContainerRunning(asWorkload(row))"
                  type="button"
                  class="btn btn-ghost btn-xs"
                  :data-testid="`docker-stop-btn-${extractRawWorkloadId(asWorkload(row))}`"
                  :disabled="dockerBusyId === asWorkload(row).id"
                  @click="handleDockerStop(asWorkload(row))"
                >
                  Stop
                </button>
                <button
                  v-else
                  type="button"
                  class="btn btn-ghost btn-xs"
                  :data-testid="`docker-start-btn-${extractRawWorkloadId(asWorkload(row))}`"
                  :disabled="dockerBusyId === asWorkload(row).id"
                  @click="handleDockerStart(asWorkload(row))"
                >
                  Start
                </button>
                <button
                  type="button"
                  class="btn btn-secondary btn-xs"
                  :data-testid="`docker-exec-btn-${extractRawWorkloadId(asWorkload(row))}`"
                  :disabled="openingExecId === asWorkload(row).id"
                  @click="handleOpenExec(asWorkload(row))"
                >
                  Shell
                </button>
              </template>
              <button type="button" class="btn btn-secondary btn-xs" @click="openWorkloadInspector(asWorkload(row))">Inspect</button>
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
              <button type="button" class="btn btn-secondary btn-xs" @click="openWorkloadInspector(asWorkload(row))">Inspect</button>
              <button v-if="canScale(asWorkload(row))" type="button" class="btn btn-secondary btn-xs" @click="scaleTarget = asWorkload(row)">Scale</button>
              <button v-if="canExec(asWorkload(row))" type="button" class="btn btn-secondary btn-xs" :disabled="openingExecId === asWorkload(row).id" @click="handleOpenExec(asWorkload(row))">{{ isDockerRow(asWorkload(row)) ? 'Shell' : 'Exec' }}</button>
              <button v-if="isDockerRow(asWorkload(row)) && auth.isOperatorOrHigher" type="button" class="btn btn-secondary btn-xs" @click="recreateTarget = asWorkload(row)">Recreate</button>
              <router-link :to="logsRouteFor(asWorkload(row))" class="btn btn-ghost btn-xs">Logs</router-link>
            </div>
          </template>
        </OperationalTable>
      </template>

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
.docker-compact-actions { max-width: 240px; }
.notice-banner { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 8px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.err-copy { flex: 1; }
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
@media (max-width: 767.98px) {
  .subbar-sep { display: none; }
  .subbar-tab { height: 44px; min-height: 44px; }
}
</style>
