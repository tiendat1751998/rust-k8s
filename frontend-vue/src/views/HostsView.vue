<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { APPROVAL_STATUS, computeCanonicalSha256Hex, listApprovals } from '@/api/approvals';
import {
  buildHostPtyApprovalPayload,
  deleteCluster,
  deleteHost,
  drainHost,
  listClusters,
  listHosts,
  testCluster,
  type ClusterSummaryDto,
  type HostSummaryDto,
} from '@/api/hosts';
import {
  deletePgHaCluster,
  inspectPgHaCluster,
  listPgHaClusters,
  type PgHaClusterDto,
} from '@/api/pgHa';
import { fetchOverviewMetrics, type NodeMetricsSummary, type OverviewMetricsResponse } from '@/api/telemetry';
import { getWorkspaceSettings } from '@/api/settings';
import { apiClient, requireWorkspaceId } from '@/api/client';
import { useAuthStore } from '@/stores/authStore';
import { useAppStore } from '@/stores/appStore';
import { useTerminalStore, type ReconnectSessionResult } from '@/stores/terminalStore';
import PageHeader from '@/components/common/PageHeader.vue';
import CompactSummaryStrip, { type SummaryStripItem } from '@/components/common/CompactSummaryStrip.vue';
import MetricBar from '@/components/common/MetricBar.vue';
import UnderlineTabs from '@/components/common/UnderlineTabs.vue';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import EnrollAgentModal from '@/components/hosts/EnrollAgentModal.vue';
import ClusterModal from '@/components/hosts/ClusterModal.vue';
import HostDetailDrawer from '@/components/hosts/HostDetailDrawer.vue';
import RotateHostTokenModal from '@/components/hosts/RotateHostTokenModal.vue';
import ConfigDriftTab from '@/components/hosts/ConfigDriftTab.vue';
import PgHaTab from '@/components/hosts/PgHaTab.vue';
import PgHaClusterModal from '@/components/hosts/PgHaClusterModal.vue';
import PromotePgStandbyModal from '@/components/hosts/PromotePgStandbyModal.vue';
import K8sNodeRescueDrawer, { type RescueEvidenceTab } from '@/components/hosts/K8sNodeRescueDrawer.vue';
import K8sRemediateModal from '@/components/hosts/K8sRemediateModal.vue';
import HostDeepTelemetryModal from '@/components/hosts/HostDeepTelemetryModal.vue';
import HostSystemdDrawer from '@/components/hosts/HostSystemdDrawer.vue';
import HostFileManagerPanel from '@/components/hosts/HostFileManagerPanel.vue';
import HostSysOpsPanel from '@/components/hosts/sysops/HostSysOpsPanel.vue';
import ClusterDoctorTab from '@/components/hosts/ClusterDoctorTab.vue';
import { DEFAULT_SYSTEMD_UNITS, type RescueModalTarget } from '@/api/k8sRescue';
import {
  buildWsUrl,
  computeRatioPct,
  formatMemoryPair,
  formatPct,
  formatRelativeTime,
  formatRttMs,
  isAbortError,
  runtimeBadgeClass,
  runtimeLabel,
} from '@/utils/format';
import { PAGE_SELECT_UI } from '@/utils/selectUi';

const pageSelectUi = { ...PAGE_SELECT_UI };

const HOSTS_TAB = {
  HOSTS: 'hosts',
  CLUSTERS: 'clusters',
  FILES: 'files',
  DRIFT: 'drift',
  PG_HA: 'pg-ha',
  DOCTOR: 'doctor',
  SYSOPS: 'sysops',
} as const;

type HostsTab = (typeof HOSTS_TAB)[keyof typeof HOSTS_TAB];

const HOST_STATE = {
  ALL: 'all',
  ONLINE: 'online',
  DEGRADED: 'degraded',
  OFFLINE: 'offline',
} as const;

const RUNTIME_KIND = {
  ALL: 'all',
  BARE_METAL: 'bare_metal',
  DOCKER: 'docker',
  DOCKER_SWARM: 'docker_swarm',
  KUBERNETES: 'kubernetes',
} as const;

const CLUSTER_MODE = {
  DIRECT: 'direct',
  AGENT_TUNNEL: 'agent_tunnel',
} as const;

const RUNTIME_FILTER_ITEMS = [
  { value: RUNTIME_KIND.ALL, label: 'All Runtimes' },
  { value: RUNTIME_KIND.BARE_METAL, label: 'Linux' },
  { value: RUNTIME_KIND.DOCKER, label: 'Docker' },
  { value: RUNTIME_KIND.DOCKER_SWARM, label: 'Swarm' },
  { value: RUNTIME_KIND.KUBERNETES, label: 'Kubernetes' },
];

const STATUS_FILTER_ITEMS = [
  { value: HOST_STATE.ALL, label: 'All Statuses' },
  { value: HOST_STATE.ONLINE, label: 'Online' },
  { value: HOST_STATE.DEGRADED, label: 'Degraded' },
  { value: HOST_STATE.OFFLINE, label: 'Offline' },
];

const MENU_UI = {
  content: 'z-[60] min-w-[165px] bg-[var(--bg-elevated)] border border-[var(--color-border-strong)] shadow-[var(--shadow-elevated)]',
};

function normalizeHostsTab(raw: unknown): HostsTab {
  if (raw === HOSTS_TAB.CLUSTERS) return HOSTS_TAB.CLUSTERS;
  if (raw === HOSTS_TAB.FILES) return HOSTS_TAB.FILES;
  if (raw === HOSTS_TAB.DRIFT) return HOSTS_TAB.DRIFT;
  if (raw === HOSTS_TAB.PG_HA) return HOSTS_TAB.PG_HA;
  if (raw === HOSTS_TAB.DOCTOR) return HOSTS_TAB.DOCTOR;
  if (raw === HOSTS_TAB.SYSOPS) return HOSTS_TAB.SYSOPS;
  return HOSTS_TAB.HOSTS;
}

const route = useRoute();
const router = useRouter();
const auth = useAuthStore();
const app = useAppStore();
const terminalStore = useTerminalStore();

const activeTab = ref<HostsTab>(normalizeHostsTab(route.query.tab));
const hosts = ref<HostSummaryDto[]>([]);
const clusters = ref<ClusterSummaryDto[]>([]);
const pgHaClusters = ref<PgHaClusterDto[]>([]);
const overview = ref<OverviewMetricsResponse | null>(null);
const loading = ref(true);
const pgHaLoading = ref(false);
const testingClusterId = ref<string | null>(null);
const openingPtyHostId = ref<string | null>(null);
const pgHaBusyId = ref<string | null>(null);
const errorMessage = ref<string | null>(null);
const pgHaError = ref<string | null>(null);
const actionNotice = ref<string | null>(null);
const requireFourEyes = ref(false);
const search = ref('');
const runtimeFilter = ref<(typeof RUNTIME_KIND)[keyof typeof RUNTIME_KIND]>(RUNTIME_KIND.ALL);
const statusFilter = ref<(typeof HOST_STATE)[keyof typeof HOST_STATE]>(HOST_STATE.ALL);
const viewMode = ref<'table' | 'cards'>('table');
const enrollModalOpen = ref(false);
const clusterModalOpen = ref(false);
const editingCluster = ref<ClusterSummaryDto | null>(null);
const pgHaModalOpen = ref(false);
const editingPgHaCluster = ref<PgHaClusterDto | null>(null);
const promoteTargetCluster = ref<PgHaClusterDto | null>(null);
const detailHost = ref<HostSummaryDto | null>(null);
const telemetryHost = ref<HostSummaryDto | null>(null);
const systemdHost = ref<HostSummaryDto | null>(null);
const rotateTokenHost = ref<HostSummaryDto | null>(null);
const rescueHost = ref<HostSummaryDto | null>(null);
const remediateHost = ref<HostSummaryDto | null>(null);
const rescueDrawerOpts = ref<{ tab: RescueEvidenceTab; unit: string; checkSystemd: boolean }>({
  tab: 'pods',
  unit: DEFAULT_SYSTEMD_UNITS[0],
  checkSystemd: false,
});
const rescueDrawerRef = ref<InstanceType<typeof K8sNodeRescueDrawer> | null>(null);
const remediateTarget = ref<RescueModalTarget | null>(null);
const driftTabRef = ref<InstanceType<typeof ConfigDriftTab> | null>(null);
const filesTabRef = ref<InstanceType<typeof HostFileManagerPanel> | null>(null);
const filesTargetNodeId = ref<string | undefined>(undefined);
const sysopsTabRef = ref<InstanceType<typeof HostSysOpsPanel> | null>(null);
const sysopsTargetNodeId = ref<string | undefined>(undefined);
const doctorTabRef = ref<InstanceType<typeof ClusterDoctorTab> | null>(null);

const activeRemediateHost = computed(() => remediateHost.value ?? rescueHost.value);

let controller: AbortController | null = null;
let pgHaController: AbortController | null = null;
let loadEpoch = 0;
let pgHaEpoch = 0;
let ptyTabSeq = 0;

if (route.query.tab === 'inventory') {
  void router.replace({ query: { ...route.query, tab: HOSTS_TAB.HOSTS } });
}

watch(
  [() => route.query.tab, () => route.query.panel],
  ([q, panel]) => {
    const normalized = normalizeHostsTab(q);
    activeTab.value = normalized;
    const nextQuery = { ...route.query };
    let needsReplace = false;
    if (q === 'inventory') {
      nextQuery.tab = HOSTS_TAB.HOSTS;
      needsReplace = true;
    }
    if (normalized !== HOSTS_TAB.SYSOPS && panel !== undefined) {
      delete nextQuery.panel;
      needsReplace = true;
    }
    if (needsReplace) {
      void router.replace({ query: nextQuery });
    }
    if (normalized === HOSTS_TAB.PG_HA) {
      void loadPgHaClusters();
    }
  },
  { immediate: true },
);

watch(
  () => route.query.enroll,
  (q) => {
    if (q === '1' && auth.isAdmin) {
      activeTab.value = HOSTS_TAB.HOSTS;
      enrollModalOpen.value = true;
    }
  },
  { immediate: true },
);

const metricsByNode = computed(() => {
  const map = new Map<string, NodeMetricsSummary>();
  for (const m of overview.value?.nodes ?? []) map.set(m.node_id, m);
  return map;
});

type HostRow = HostSummaryDto & { cpu_pct: number | null };

const filteredHosts = computed<HostRow[]>(() => {
  const q = search.value.trim().toLowerCase();
  return hosts.value
    .filter((h) => {
      if (runtimeFilter.value !== RUNTIME_KIND.ALL && h.runtime_kind !== runtimeFilter.value) return false;
      if (statusFilter.value !== HOST_STATE.ALL && h.status !== statusFilter.value) return false;
      return !q || h.hostname.toLowerCase().includes(q) || (h.os_arch ?? '').toLowerCase().includes(q);
    })
    .map((h) => ({
      ...h,
      cpu_pct: h.status === HOST_STATE.OFFLINE ? null : (metricsByNode.value.get(h.id)?.cpu_pct ?? null),
    }));
});

const filteredClusters = computed(() => {
  const q = search.value.trim().toLowerCase();
  return clusters.value.filter(
    (c) => !q || c.name.toLowerCase().includes(q) || (c.api_endpoint ?? '').toLowerCase().includes(q),
  );
});

const avgRttMs = computed(() => {
  const valid = hosts.value
    .filter((h) => h.status !== HOST_STATE.OFFLINE && typeof h.tunnel_rtt_ms === 'number')
    .map((h) => h.tunnel_rtt_ms as number);
  return valid.length === 0 ? null : Math.round(valid.reduce((a, b) => a + b, 0) / valid.length);
});

const CLUSTER_HEALTHY = 'healthy' as const;

const summaryItems = computed<SummaryStripItem[]>(() => {
  const online = hosts.value.filter((h) => h.status === HOST_STATE.ONLINE).length;
  const total = hosts.value.length;
  const memPct = computeRatioPct(overview.value?.total_mem_used_bytes, overview.value?.total_mem_total_bytes);
  const healthyClusters = clusters.value.filter((c) => c.status === CLUSTER_HEALTHY).length;
  return [
    { key: 'hosts', label: 'Hosts Online', value: `${online} / ${total}`, tone: total === 0 ? 'neutral' : online === total ? 'success' : 'warning', accent: 'emerald', icon: 'server', subtitle: total > 0 && total - online > 0 ? `${online} online · ${total - online} offline` : undefined, ratio: total > 0 ? Math.round((online / total) * 100) : null, ratioTone: 'emerald' },
    { key: 'rtt', label: 'Avg Tunnel RTT', value: formatRttMs(avgRttMs.value), tone: 'neutral', accent: 'teal', icon: 'activity' },
    { key: 'cpu', label: 'Fleet CPU', value: formatPct(overview.value?.avg_cpu_pct), tone: 'neutral', accent: 'sky', icon: 'cpu', ratio: overview.value?.avg_cpu_pct ?? null, ratioTone: 'auto' },
    { key: 'mem', label: 'Fleet Memory', value: formatPct(memPct), tone: 'neutral', accent: 'emerald', icon: 'hard-drive', subtitle: overview.value?.total_mem_total_bytes ? formatMemoryPair(overview.value.total_mem_used_bytes, overview.value.total_mem_total_bytes) : undefined, ratio: memPct, ratioTone: 'auto' },
    { key: 'clusters', label: 'Clusters', value: clusters.value.length, tone: 'neutral', accent: 'sky', icon: 'layers', subtitle: clusters.value.length > 0 ? `${healthyClusters} healthy · ${pgHaClusters.value.length} PG HA` : pgHaClusters.value.length > 0 ? `${pgHaClusters.value.length} PG HA` : undefined },
  ];
});

const tabs = computed(() => [
  { id: HOSTS_TAB.HOSTS, label: 'Linux & Agent Nodes', count: hosts.value.length },
  { id: HOSTS_TAB.CLUSTERS, label: 'Kubernetes & Swarm Clusters', count: clusters.value.length },
  { id: HOSTS_TAB.DRIFT, label: 'Baseline Drift' },
  { id: HOSTS_TAB.PG_HA, label: 'PG HA', count: pgHaClusters.value.length },
  { id: HOSTS_TAB.DOCTOR, label: 'Cluster Doctor' },
  { id: HOSTS_TAB.FILES, label: 'Files' },
  { id: HOSTS_TAB.SYSOPS, label: 'System Ops' },
]);

const hostColumns: TableColumn[] = [
  { key: 'hostname', label: 'Host / Agent', sortable: true },
  { key: 'tunnel_connected', label: 'Tunnel Endpoint', sortable: true },
  { key: 'status', label: 'Status', sortable: true },
  { key: 'runtime_kind', label: 'Runtime', sortable: true },
  { key: 'cpu_pct', label: 'CPU / Mem', mono: true, sortable: true },
  { key: 'tunnel_rtt_ms', label: 'RTT / Checked', mono: true, sortable: true },
  { key: 'actions', label: 'Actions', align: 'right' },
];

const clusterColumns: TableColumn[] = [
  { key: 'name', label: 'Cluster Name', sortable: true },
  { key: 'kind', label: 'Kind', sortable: true },
  { key: 'connection_mode', label: 'Transport', sortable: true },
  { key: 'api_endpoint', label: 'API Endpoint', mono: true, sortable: true },
  { key: 'status', label: 'Status', sortable: true },
  { key: 'checked_at', label: 'Checked At', mono: true, sortable: true },
  { key: 'actions', label: 'Actions', align: 'right' },
];

const hostNamesById = computed(() => {
  const map = new Map<string, string>();
  for (const h of hosts.value) map.set(h.id, h.hostname);
  return map;
});

const asHost = (row: Record<string, unknown>): HostSummaryDto => row as unknown as HostSummaryDto;
const asCluster = (row: Record<string, unknown>): ClusterSummaryDto => row as unknown as ClusterSummaryDto;

const CLUSTER_KIND_LABELS: Record<string, string> = {
  kubernetes: 'Kubernetes',
  docker_swarm: 'Swarm',
};

const AUTH_MODE_LABELS: Record<string, string> = {
  kubeconfig: 'Kubeconfig',
  in_cluster_sa: 'In-Cluster SA',
  eks_iam: 'AWS EKS IAM',
};

function clusterKindLabel(kind: string): string {
  return CLUSTER_KIND_LABELS[kind] ?? kind;
}

function clusterConnectionModeLabel(mode?: string): string {
  return mode === CLUSTER_MODE.AGENT_TUNNEL ? 'Tunnel Relay' : 'Direct API';
}

function clusterAuthModeLabel(mode?: string): string {
  return AUTH_MODE_LABELS[mode ?? ''] ?? 'Kubeconfig';
}

function relayLabelForCluster(c: ClusterSummaryDto): string | null {
  if ((c.connection_mode ?? CLUSTER_MODE.DIRECT) !== CLUSTER_MODE.AGENT_TUNNEL) return null;
  if (!c.relay_node_id) return 'Unassigned Relay';
  return hostNamesById.value.get(c.relay_node_id) ?? `node:${c.relay_node_id.slice(0, 8)}`;
}

function openCreateClusterModal(): void {
  editingCluster.value = null;
  clusterModalOpen.value = true;
}

function openEditClusterModal(cluster: ClusterSummaryDto): void {
  editingCluster.value = cluster;
  clusterModalOpen.value = true;
}

function openCreatePgHaModal(): void {
  editingPgHaCluster.value = null;
  pgHaModalOpen.value = true;
}

function openEditPgHaModal(cluster: PgHaClusterDto): void {
  editingPgHaCluster.value = cluster;
  pgHaModalOpen.value = true;
}

function hostMetricSnapshot(host: HostSummaryDto): NodeMetricsSummary | null {
  if (host.status === HOST_STATE.OFFLINE) return null;
  return metricsByNode.value.get(host.id) ?? null;
}

function hostCpuValue(host: HostSummaryDto): number | null {
  return hostMetricSnapshot(host)?.cpu_pct ?? null;
}

function hostMemValue(host: HostSummaryDto): number | null {
  const m = hostMetricSnapshot(host);
  return m ? computeRatioPct(m.mem_used_bytes, m.mem_total_bytes) : null;
}

function hostDiskValue(host: HostSummaryDto): number | null {
  const m = hostMetricSnapshot(host);
  return m ? computeRatioPct(m.disk_used_bytes, m.disk_total_bytes) : null;
}

function formatHostMemPair(host: HostSummaryDto): string {
  const m = hostMetricSnapshot(host);
  return m ? formatMemoryPair(m.mem_used_bytes, m.mem_total_bytes) : '--';
}

function formatHostCpuMem(host: HostSummaryDto): string {
  const m = hostMetricSnapshot(host);
  if (!m || m.cpu_pct === null) return '--';
  return `${formatPct(m.cpu_pct)} · ${formatMemoryPair(m.mem_used_bytes, m.mem_total_bytes)}`;
}

function isHostPtyAvailable(host: HostSummaryDto): boolean {
  return Boolean(host.host_shell_enabled || (host.agent_shell_enabled && auth.canBypassFourEyes));
}

function ptyDisabledTooltip(host: HostSummaryDto): string | undefined {
  if (!isHostPtyAvailable(host)) return 'Host PTY disabled on node (AGENT_ENABLE_HOST_SHELL=false)';
  return auth.isAdmin ? undefined : 'Admin role required for Host PTY';
}

async function openHostFiles(host: HostSummaryDto): Promise<void> {
  detailHost.value = null;
  filesTargetNodeId.value = host.id;
  await router.replace({ query: { ...route.query, tab: HOSTS_TAB.FILES, node: host.id } });
  activeTab.value = HOSTS_TAB.FILES;
}

async function openHostSysOps(host: HostSummaryDto): Promise<void> {
  detailHost.value = null;
  sysopsTargetNodeId.value = host.id;
  await router.replace({ query: { ...route.query, tab: HOSTS_TAB.SYSOPS, node: host.id } });
  activeTab.value = HOSTS_TAB.SYSOPS;
}

function openRescueWorkbench(
  host: HostSummaryDto,
  opts?: { tab?: RescueEvidenceTab; unit?: string; checkSystemd?: boolean },
): void {
  detailHost.value = null;
  rescueDrawerOpts.value = {
    tab: opts?.tab ?? 'pods',
    unit: opts?.unit ?? DEFAULT_SYSTEMD_UNITS[0],
    checkSystemd: Boolean(opts?.checkSystemd),
  };
  rescueHost.value = host;
}

function openRemediateModal(host: HostSummaryDto, target: RescueModalTarget): void {
  remediateHost.value = host;
  remediateTarget.value = target;
}

function hostMenuItems(host: HostSummaryDto) {
  const ptyDisabled = Boolean(ptyDisabledTooltip(host)) || openingPtyHostId.value === host.id;
  const items: { label: string; icon: string; disabled?: boolean; color?: 'error'; onSelect: () => void }[] = [
    { label: 'Rescue & Diagnostics', icon: 'lucide:stethoscope', onSelect: () => openRescueWorkbench(host) },
    { label: 'Deep Telemetry', icon: 'lucide:cpu', onSelect: () => { telemetryHost.value = host; } },
    { label: 'Systemd Services', icon: 'lucide:sliders-horizontal', onSelect: () => { systemdHost.value = host; } },
    ...(auth.isAdmin ? [{ label: 'Browse Files', icon: 'lucide:folder-open', onSelect: () => openHostFiles(host) }] : []),
    { label: 'System Ops', icon: 'lucide:wrench', onSelect: () => openHostSysOps(host) },
    { label: 'Host PTY', icon: 'lucide:terminal', disabled: ptyDisabled, onSelect: () => void handleOpenPty(host) },
    { label: 'Tail Logs', icon: 'lucide:scroll-text', onSelect: () => void router.push({ path: '/logs', query: { node: host.id } }) },
  ];
  if (auth.isOperatorOrHigher) {
    items.push({ label: 'Drain Node', icon: 'lucide:arrow-down-to-line', onSelect: () => void handleDrainHost(host) });
  }
  if (auth.isAdmin) {
    items.push({ label: 'Delete Host', icon: 'lucide:trash-2', color: 'error', onSelect: () => void handleDeleteHost(host) });
  }
  return [items];
}

function clusterMenuItems(cluster: ClusterSummaryDto) {
  const items: {
    label: string;
    icon: string;
    color?: 'error';
    onSelect: () => void;
  }[] = [];
  if (auth.isAdmin) {
    items.push(
      {
        label: 'Edit Cluster',
        icon: 'lucide:pencil',
        onSelect: () => openEditClusterModal(cluster),
      },
      {
        label: 'Delete Cluster',
        icon: 'lucide:trash-2',
        color: 'error',
        onSelect: () => void handleDeleteCluster(cluster),
      },
    );
  }
  return [items];
}

async function loadInventory(): Promise<void> {
  controller?.abort();
  const reqController = new AbortController();
  controller = reqController;
  const epoch = ++loadEpoch;
  const wsAtStart = auth.workspaceId;
  loading.value = true;
  errorMessage.value = null;
  try {
    const [hRes, cRes, ovRes, settingsRes] = await Promise.all([
      listHosts({ limit: 100 }, reqController.signal),
      listClusters(100, reqController.signal),
      fetchOverviewMetrics(reqController.signal).catch(() => null),
      auth.isAdmin
        ? getWorkspaceSettings(reqController.signal).catch(() => null)
        : Promise.resolve(null),
    ]);
    if (epoch !== loadEpoch || reqController.signal.aborted || auth.workspaceId !== wsAtStart) {
      return;
    }
    hosts.value = Array.isArray(hRes.data) ? hRes.data : [];
    clusters.value = Array.isArray(cRes.data) ? cRes.data : [];
    app.availableClusters = clusters.value.map((c) => ({ id: c.id, name: c.name }));
    overview.value = ovRes ? ovRes.data : null;
    requireFourEyes.value = Boolean(settingsRes?.data?.require_four_eyes);
  } catch (err) {
    if (isAbortError(err) || epoch !== loadEpoch) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to load hosts and clusters.';
  } finally {
    if (epoch === loadEpoch) {
      loading.value = false;
    }
  }
}

async function loadPgHaClusters(): Promise<void> {
  pgHaController?.abort();
  const reqController = new AbortController();
  pgHaController = reqController;
  const epoch = ++pgHaEpoch;
  const wsAtStart = auth.workspaceId;
  pgHaLoading.value = true;
  pgHaError.value = null;
  try {
    const res = await listPgHaClusters(reqController.signal);
    if (epoch !== pgHaEpoch || reqController.signal.aborted || auth.workspaceId !== wsAtStart) {
      return;
    }
    pgHaClusters.value = Array.isArray(res.data) ? res.data : [];
  } catch (err) {
    if (isAbortError(err) || epoch !== pgHaEpoch) return;
    pgHaError.value = err instanceof Error ? err.message : 'Failed to load PostgreSQL HA clusters.';
  } finally {
    if (epoch === pgHaEpoch) {
      pgHaLoading.value = false;
    }
  }
}

function upsertPgHaCluster(updated: PgHaClusterDto): void {
  const exists = pgHaClusters.value.some((c) => c.id === updated.id);
  pgHaClusters.value = exists
    ? pgHaClusters.value.map((c) => (c.id === updated.id ? updated : c))
    : [updated, ...pgHaClusters.value];
}

async function handleInspectPgHa(cluster: PgHaClusterDto): Promise<void> {
  if (pgHaBusyId.value === cluster.id) return;
  pgHaBusyId.value = cluster.id;
  pgHaError.value = null;
  try {
    const res = await inspectPgHaCluster(cluster.id);
    upsertPgHaCluster(res.data);
    actionNotice.value = `Refreshed PG HA telemetry for ${cluster.name}.`;
  } catch (err) {
    pgHaError.value = err instanceof Error ? err.message : `Failed to inspect ${cluster.name}.`;
  } finally {
    pgHaBusyId.value = null;
  }
}

async function handleDeletePgHa(cluster: PgHaClusterDto): Promise<void> {
  if (pgHaBusyId.value === cluster.id) return;
  pgHaBusyId.value = cluster.id;
  pgHaError.value = null;
  try {
    const stepUpToken = await app.requestStepUp({
      actionSummary: `Delete PostgreSQL HA cluster ${cluster.name}`,
      resourceId: cluster.id,
      action: 'pg.delete_cluster',
      targetId: cluster.id,
    });
    if (!stepUpToken) return;
    await deletePgHaCluster(cluster.id, cluster.name, stepUpToken);
    pgHaClusters.value = pgHaClusters.value.filter((c) => c.id !== cluster.id);
    actionNotice.value = `Removed PG HA cluster ${cluster.name}.`;
  } catch (err) {
    pgHaError.value = err instanceof Error ? err.message : `Failed to delete ${cluster.name}.`;
  } finally {
    pgHaBusyId.value = null;
  }
}

function handlePgHaSaved(saved: PgHaClusterDto): void {
  pgHaModalOpen.value = false;
  editingPgHaCluster.value = null;
  upsertPgHaCluster(saved);
  actionNotice.value = `Saved PG HA cluster ${saved.name}.`;
}

function handlePgHaPromoted(promoted: PgHaClusterDto): void {
  promoteTargetCluster.value = null;
  upsertPgHaCluster(promoted);
  actionNotice.value = `Standby promotion completed for ${promoted.name} (primary: ${promoted.primary_hostname}).`;
}

async function runStepUp(
  actionSummary: string,
  action: string,
  resourceId: string,
  op: (token: string) => Promise<void>,
): Promise<void> {
  errorMessage.value = null;
  const stepUpToken = await app.requestStepUp({
    actionSummary,
    resourceId,
    action,
    targetId: resourceId,
  });
  if (!stepUpToken) return;
  try {
    await op(stepUpToken);
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : `${actionSummary} failed.`;
  }
}

async function resolveApprovedPtyTicket(hostId: string): Promise<string | undefined> {
  try {
    const sha = await computeCanonicalSha256Hex(buildHostPtyApprovalPayload(hostId));
    const res = await listApprovals({ action_kind: 'host.pty', target_id: hostId, limit: 20 });
    const match = (res.data ?? []).find((req) => {
      if (req.status !== APPROVAL_STATUS.APPROVED) return false;
      if (req.expires_at && Date.parse(req.expires_at) <= Date.now()) return false;
      if (sha && req.payload_sha256 && req.payload_sha256.toLowerCase() !== sha.toLowerCase()) return false;
      return true;
    });
    return match?.id;
  } catch {
    return undefined;
  }
}

async function buildHostPtyConnection(
  host: HostSummaryDto,
  stepUpToken: string,
  explicitApprovalId?: string,
): Promise<ReconnectSessionResult> {
  const workspaceId = requireWorkspaceId(auth.workspaceId);
  const ticket = await apiClient.getWsTicket('pty', host.id, stepUpToken);
  const params = new URLSearchParams({ workspace_id: workspaceId, cols: '120', rows: '36' });
  let approvalId = explicitApprovalId?.trim() || undefined;
  if (!approvalId && requireFourEyes.value && !auth.canBypassFourEyes) {
    approvalId = await resolveApprovedPtyTicket(host.id);
  }
  if (approvalId) {
    params.set('approval_request_id', approvalId);
  }
  return {
    wsUrl: buildWsUrl(`/api/v1/hosts/${encodeURIComponent(host.id)}/pty?${params.toString()}`),
    ticket,
  };
}

async function handleOpenPty(host: HostSummaryDto, explicitApprovalId?: string): Promise<void> {
  if (!isHostPtyAvailable(host) || !auth.isAdmin || openingPtyHostId.value === host.id) {
    return;
  }
  openingPtyHostId.value = host.id;
  try {
    await runStepUp(`Open Host PTY (${host.hostname})`, 'host.pty', host.id, async (token) => {
      const conn = await buildHostPtyConnection(host, token, explicitApprovalId);
      const seq = ++ptyTabSeq;
      const existingForHost = terminalStore.tabs.filter((t) =>
        t.id.startsWith(`pty:${host.id}:`),
      ).length;
      terminalStore.openSession({
        id: `pty:${host.id}:${seq}`,
        kind: 'pty',
        title: existingForHost > 0 ? `PTY ${host.hostname} #${existingForHost + 1}` : `PTY ${host.hostname}`,
        subtitle: `${runtimeLabel(host.runtime_kind)} · 30m max`,
        wsUrl: conn.wsUrl,
        ticket: conn.ticket,
        defaultTimeoutSecs: 30 * 60,
        idleResetOnActivity: false,
        onReconnect: async () => {
          const freshStepUp = await app.requestStepUp({
            actionSummary: `Reconnect Host PTY (${host.hostname})`,
            resourceId: host.id,
            action: 'host.pty',
            targetId: host.id,
          });
          if (!freshStepUp) {
            throw new Error('Step-up verification cancelled.');
          }
          return buildHostPtyConnection(host, freshStepUp, explicitApprovalId);
        },
      });
      detailHost.value = null;
    });
  } finally {
    openingPtyHostId.value = null;
  }
}

async function handleShellUpdated(approved: boolean): Promise<void> {
  if (detailHost.value) {
    const cur = detailHost.value;
    const agentEnabled = Boolean(cur.agent_shell_enabled ?? cur.host_shell_enabled);
    detailHost.value = { ...cur, host_shell_approved: approved, host_shell_enabled: approved && agentEnabled };
  }
  await loadInventory();
  if (detailHost.value) {
    const refreshed = hosts.value.find((h) => h.id === detailHost.value?.id);
    if (refreshed) detailHost.value = refreshed;
  }
}

const handleDrainHost = (host: HostSummaryDto): Promise<void> =>
  runStepUp(`Drain Node (${host.hostname})`, 'host.drain', host.id, async (token) => {
    const res = await drainHost(host.id, token);
    actionNotice.value = `Drained ${res.data.hostname} (evicted ${res.data.evicted_pods} pods).`;
    await loadInventory();
  });

const handleDeleteHost = (host: HostSummaryDto): Promise<void> =>
  runStepUp(`Delete Host (${host.hostname})`, 'host.delete', host.id, async (token) => {
    await deleteHost(host.id, token);
    actionNotice.value = `Deleted host ${host.hostname}.`;
    await loadInventory();
  });

const handleDeleteCluster = (cluster: ClusterSummaryDto): Promise<void> =>
  runStepUp(`Delete Cluster (${cluster.name})`, 'cluster.delete', cluster.id, async (token) => {
    await deleteCluster(cluster.id, token);
    actionNotice.value = `Removed cluster ${cluster.name}.`;
    await loadInventory();
  });

async function handleTestCluster(cluster: ClusterSummaryDto): Promise<void> {
  testingClusterId.value = cluster.id;
  errorMessage.value = null;
  try {
    const res = await testCluster(cluster.id);
    actionNotice.value = `Cluster ${cluster.name} probe succeeded (${res.data.server_version ?? 'ok'}).`;
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Cluster connectivity test failed.';
  } finally {
    await loadInventory();
    testingClusterId.value = null;
  }
}

function handleRefresh(): void {
  if (activeTab.value === HOSTS_TAB.FILES) { void filesTabRef.value?.refreshDir(); return; }
  if (activeTab.value === HOSTS_TAB.SYSOPS) { void sysopsTabRef.value?.refresh(); return; }
  if (activeTab.value === HOSTS_TAB.DRIFT) { void driftTabRef.value?.loadDrift(); return; }
  if (activeTab.value === HOSTS_TAB.PG_HA) { void loadPgHaClusters(); return; }
  if (activeTab.value === HOSTS_TAB.DOCTOR) { void doctorTabRef.value?.handleRunDoctor(); return; }
  void loadInventory();
}

watch(
  () => auth.workspaceId,
  (nextWs, prevWs) => {
    if (!nextWs || nextWs === prevWs) return;
    loadEpoch += 1; pgHaEpoch += 1;
    controller?.abort(); pgHaController?.abort();
    hosts.value = []; clusters.value = []; pgHaClusters.value = []; overview.value = null;
    requireFourEyes.value = false; actionNotice.value = null; errorMessage.value = null; pgHaError.value = null;
    enrollModalOpen.value = false; clusterModalOpen.value = false; editingCluster.value = null;
    pgHaModalOpen.value = false; editingPgHaCluster.value = null; promoteTargetCluster.value = null;
    detailHost.value = null; telemetryHost.value = null; systemdHost.value = null;
    filesTargetNodeId.value = undefined; sysopsTargetNodeId.value = undefined;
    rotateTokenHost.value = null; rescueHost.value = null; remediateHost.value = null; remediateTarget.value = null;
    void loadInventory();
    if (activeTab.value === HOSTS_TAB.PG_HA) void loadPgHaClusters();
  },
);

onMounted(() => {
  void loadInventory();
  if (activeTab.value === HOSTS_TAB.PG_HA) {
    void loadPgHaClusters();
  }
});

onUnmounted(() => {
  loadEpoch += 1;
  pgHaEpoch += 1;
  controller?.abort();
  pgHaController?.abort();
});
</script>

<template>
  <div class="view-container">
    <PageHeader title="Nodes & Clusters">
      <template #actions>
        <button v-if="activeTab === HOSTS_TAB.HOSTS && auth.isAdmin" type="button" class="btn btn-primary btn-sm" @click="enrollModalOpen = true">
          <BaseIcon name="plus" :size="14" /><span>Enroll Host</span>
        </button>
        <button v-if="activeTab === HOSTS_TAB.CLUSTERS && auth.isAdmin" type="button" class="btn btn-primary btn-sm" data-testid="open-register-cluster-btn" @click="openCreateClusterModal">
          <BaseIcon name="plus" :size="14" /><span>Register Cluster</span>
        </button>
        <button v-if="activeTab === HOSTS_TAB.PG_HA && auth.isAdmin" type="button" class="btn btn-primary btn-sm" data-testid="pg-ha-create-btn" @click="openCreatePgHaModal">
          <BaseIcon name="plus" :size="14" /><span>Register PG HA</span>
        </button>
        <button
          type="button"
          class="btn btn-secondary btn-sm"
          :disabled="(activeTab === HOSTS_TAB.HOSTS || activeTab === HOSTS_TAB.CLUSTERS) ? loading : (activeTab === HOSTS_TAB.PG_HA ? pgHaLoading : false)"
          @click="handleRefresh"
        >
          <span v-if="(activeTab === HOSTS_TAB.HOSTS || activeTab === HOSTS_TAB.CLUSTERS) ? loading : (activeTab === HOSTS_TAB.PG_HA ? pgHaLoading : false)" class="spinner" aria-hidden="true" /><BaseIcon v-else name="refresh" :size="14" /><span>Refresh</span>
        </button>
      </template>
    </PageHeader>

    <div v-if="actionNotice" class="notice-banner" role="status">
      <span>{{ actionNotice }}</span>
      <button type="button" class="btn btn-ghost btn-xs" @click="actionNotice = null">Dismiss</button>
    </div>

    <div v-if="(activeTab === HOSTS_TAB.HOSTS || activeTab === HOSTS_TAB.CLUSTERS) && errorMessage" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="16" /><span class="err-copy">{{ errorMessage }}</span>
      <button type="button" class="btn btn-secondary btn-xs" @click="loadInventory">Retry</button>
    </div>

    <UnderlineTabs v-model="activeTab" :tabs="tabs" query-param="tab" sync-url />

    <CompactSummaryStrip
      v-if="activeTab === HOSTS_TAB.HOSTS || activeTab === HOSTS_TAB.CLUSTERS"
      :items="summaryItems"
    />

    <template v-if="activeTab === HOSTS_TAB.HOSTS || activeTab === HOSTS_TAB.CLUSTERS">
      <FilterToolbar v-model:search="search" v-model:view-mode="viewMode" :search-placeholder="activeTab === HOSTS_TAB.HOSTS ? 'Search hosts...' : 'Search clusters...'" :show-view-toggle="activeTab === HOSTS_TAB.HOSTS">
        <template v-if="activeTab === HOSTS_TAB.HOSTS" #filters>
          <USelectMenu v-model="runtimeFilter" :items="RUNTIME_FILTER_ITEMS" value-key="value" label-key="label" :search-input="false" size="sm" color="neutral" variant="outline" aria-label="Runtime filter" data-testid="hosts-runtime-filter" :ui="pageSelectUi" />
          <USelectMenu v-model="statusFilter" :items="STATUS_FILTER_ITEMS" value-key="value" label-key="label" :search-input="false" size="sm" color="neutral" variant="outline" aria-label="Status filter" data-testid="hosts-status-filter" :ui="pageSelectUi" />
        </template>
      </FilterToolbar>

      <OperationalTable v-if="activeTab === HOSTS_TAB.HOSTS" :columns="hostColumns" :rows="(filteredHosts as unknown as Record<string, unknown>[])" :loading="loading" :error="errorMessage" :view-mode="viewMode" empty-title="No hosts enrolled" empty-description="Issue an enrollment token to connect an agent." @retry="loadInventory">
        <template #empty-actions>
          <button v-if="auth.isAdmin" type="button" class="btn btn-secondary btn-sm" @click="enrollModalOpen = true">Enroll Host</button>
          <button v-if="search || runtimeFilter !== 'all' || statusFilter !== 'all'" type="button" class="btn btn-secondary btn-sm" @click="search = ''; runtimeFilter = 'all'; statusFilter = 'all'">Clear Filters</button>
        </template>
        <template #cell-hostname="{ row }">
          <div class="host-cell">
            <span class="font-semibold text-[var(--text-primary)]">{{ asHost(row).hostname }}</span>
            <div class="host-id-row font-mono" @click.stop>
              <span class="sub-caption">{{ asHost(row).os_arch ?? '--' }} · {{ asHost(row).agent_version ?? '--' }} · {{ asHost(row).id.slice(0, 8) }}</span>
              <CopyButton :value="asHost(row).id" size="xs" aria-label="Copy node ID" />
            </div>
          </div>
        </template>
        <template #cell-tunnel_connected>
          <div class="tunnel-cell">
            <span class="font-medium text-[var(--text-primary)]">Outbound WSS</span>
            <span class="sub-caption font-mono">0 inbound · :9100 local</span>
          </div>
        </template>
        <template #cell-status="{ row }"><StatusDot :status="asHost(row).status" /></template>
        <template #cell-runtime_kind="{ row }">
          <span class="badge font-mono" :class="runtimeBadgeClass(asHost(row).runtime_kind)">{{ runtimeLabel(asHost(row).runtime_kind) }}</span>
        </template>
        <template #cell-cpu_pct="{ row }">
          <div class="host-metrics-stack">
            <div class="host-metric-row">
              <span class="host-metric-tag font-mono">CPU</span>
              <MetricBar :value="hostCpuValue(asHost(row))" :segments="5" :show-value="false" :label="`CPU usage for ${asHost(row).hostname}`" />
              <span class="host-metric-val font-mono tabular-nums">{{ formatPct(hostCpuValue(asHost(row))) }}</span>
            </div>
            <div class="host-metric-row">
              <span class="host-metric-tag font-mono">MEM</span>
              <MetricBar :value="hostMemValue(asHost(row))" :tone="(hostMemValue(asHost(row)) ?? 0) >= 70 ? 'auto' : 'emerald'" :segments="5" :show-value="false" :label="`Memory usage for ${asHost(row).hostname}`" />
              <span class="host-metric-val font-mono tabular-nums">{{ formatHostMemPair(asHost(row)) }}</span>
            </div>
          </div>
        </template>
        <template #cell-tunnel_rtt_ms="{ row }">
          {{ asHost(row).status === HOST_STATE.OFFLINE ? '--' : `${formatRttMs(asHost(row).tunnel_rtt_ms)} · ${formatRelativeTime(asHost(row).checked_at)}` }}
        </template>
        <template #cell-actions="{ row }">
          <div class="row-actions">
            <button
              v-if="asHost(row).runtime_kind === RUNTIME_KIND.KUBERNETES || asHost(row).status !== HOST_STATE.ONLINE"
              type="button"
              class="btn btn-secondary btn-xs"
              data-testid="host-rescue-btn"
              @click="openRescueWorkbench(asHost(row))"
            >
              Rescue
            </button>
            <button type="button" class="btn btn-secondary btn-xs" @click="detailHost = asHost(row)">Inspect</button>
            <button
              v-if="auth.isAdmin"
              type="button"
              class="btn btn-secondary btn-xs icon-btn"
              data-testid="host-rotate-token-btn"
              title="Rotate Token"
              aria-label="Rotate Token"
              @click="rotateTokenHost = asHost(row)"
            >
              <BaseIcon name="key-round" :size="13" />
            </button>
            <UDropdownMenu
              :items="hostMenuItems(asHost(row))"
              :content="{ align: 'end', sideOffset: 6 }"
              :ui="MENU_UI"
            >
              <button
                type="button"
                class="btn btn-secondary btn-xs icon-btn"
                :aria-label="`Actions for ${asHost(row).hostname}`"
                :data-testid="`host-actions-menu-${asHost(row).id}`"
              >
                <BaseIcon name="lucide:more-vertical" :size="14" />
              </button>
            </UDropdownMenu>
          </div>
        </template>
        <template #mobile-card="{ row }">
          <div class="m-head">
            <div class="m-title-block">
              <span class="font-semibold truncate">{{ asHost(row).hostname }}</span>
              <span class="sub-caption font-mono">{{ asHost(row).os_arch ?? '--' }} · {{ runtimeLabel(asHost(row).runtime_kind) }}</span>
            </div>
            <StatusDot :status="asHost(row).status" />
          </div>
          <div class="m-metrics-grid">
            <div class="m-metric-tile">
              <span class="m-metric-lbl font-mono">CPU</span>
              <MetricBar :value="hostCpuValue(asHost(row))" :segments="5" label="CPU" show-value />
            </div>
            <div class="m-metric-tile">
              <span class="m-metric-lbl font-mono">Memory</span>
              <MetricBar :value="hostMemValue(asHost(row))" :segments="5" label="Memory" show-value />
            </div>
            <div class="m-metric-tile">
              <span class="m-metric-lbl font-mono">Disk</span>
              <MetricBar :value="hostDiskValue(asHost(row))" :segments="5" label="Disk" show-value />
            </div>
          </div>
          <div class="m-meta font-mono">
            <span>{{ formatHostCpuMem(asHost(row)) }}</span>
            <span>{{ asHost(row).status === HOST_STATE.OFFLINE ? '--' : formatRttMs(asHost(row).tunnel_rtt_ms) }}</span>
          </div>
          <div class="row-actions mobile-card-actions">
            <button type="button" class="btn btn-secondary btn-xs" @click="detailHost = asHost(row)">Inspect</button>
            <button v-if="asHost(row).runtime_kind === RUNTIME_KIND.KUBERNETES || asHost(row).status !== HOST_STATE.ONLINE" type="button" class="btn btn-secondary btn-xs" @click="openRescueWorkbench(asHost(row))">Rescue</button>
            <button v-if="auth.isAdmin" type="button" class="btn btn-secondary btn-xs" @click="rotateTokenHost = asHost(row)">Rotate Token</button>
            <button type="button" class="btn btn-secondary btn-xs" :disabled="Boolean(ptyDisabledTooltip(asHost(row)))" :title="ptyDisabledTooltip(asHost(row))" @click="handleOpenPty(asHost(row))">Host PTY</button>
            <button v-if="auth.isOperatorOrHigher" type="button" class="btn btn-secondary btn-xs" @click="handleDrainHost(asHost(row))">Drain</button>
          </div>
        </template>
      </OperationalTable>

      <OperationalTable v-else :columns="clusterColumns" :rows="(filteredClusters as unknown as Record<string, unknown>[])" :loading="loading" :error="errorMessage" empty-title="No clusters registered" empty-description="Register a Kubernetes or Docker Swarm cluster." @retry="loadInventory">
        <template #empty-actions>
          <button v-if="auth.isAdmin" type="button" class="btn btn-secondary btn-sm" @click="openCreateClusterModal">Register Cluster</button>
        </template>
        <template #cell-name="{ row }">
          <div class="host-cell">
            <div class="host-id-row">
              <span class="font-semibold">{{ asCluster(row).name }}</span>
              <CopyButton :value="asCluster(row).id" size="xs" aria-label="Copy cluster ID" />
            </div>
            <span v-if="asCluster(row).kind === RUNTIME_KIND.KUBERNETES" class="sub-caption font-mono">
              {{ clusterAuthModeLabel(asCluster(row).auth_mode) }}
            </span>
          </div>
        </template>
        <template #cell-kind="{ row }">
          <span class="badge font-mono" :class="runtimeBadgeClass(asCluster(row).kind)">{{ clusterKindLabel(asCluster(row).kind) }}</span>
        </template>
        <template #cell-connection_mode="{ row }">
          <div class="tunnel-cell">
            <span
              class="badge font-mono"
              :class="(asCluster(row).connection_mode ?? CLUSTER_MODE.DIRECT) === CLUSTER_MODE.AGENT_TUNNEL ? 'badge-agent' : 'transport-direct'"
            >
              {{ clusterConnectionModeLabel(asCluster(row).connection_mode) }}
            </span>
            <span v-if="relayLabelForCluster(asCluster(row))" class="sub-caption font-mono">
              {{ relayLabelForCluster(asCluster(row)) }}
            </span>
          </div>
        </template>
        <template #cell-api_endpoint="{ row }">
          <div class="host-id-row">
            <span class="truncate">{{ asCluster(row).api_endpoint ?? '--' }}</span>
            <CopyButton v-if="asCluster(row).api_endpoint" :value="asCluster(row).api_endpoint!" size="xs" aria-label="Copy API endpoint" />
          </div>
        </template>
        <template #cell-status="{ row }"><StatusDot :status="asCluster(row).status" /></template>
        <template #cell-checked_at="{ row }">{{ formatRelativeTime(asCluster(row).checked_at) }}</template>
        <template #cell-actions="{ row }">
          <div class="row-actions">
            <button v-if="auth.isOperatorOrHigher" type="button" class="btn btn-secondary btn-xs" :disabled="testingClusterId === asCluster(row).id" @click="handleTestCluster(asCluster(row))">Test Connection</button>
            <UDropdownMenu
              v-if="auth.isAdmin"
              :items="clusterMenuItems(asCluster(row))"
              :content="{ align: 'end', sideOffset: 6 }"
              :ui="MENU_UI"
            >
              <button
                type="button"
                class="btn btn-secondary btn-xs icon-btn"
                :aria-label="`Cluster actions for ${asCluster(row).name}`"
                :data-testid="`cluster-actions-menu-${asCluster(row).id}`"
              >
                <BaseIcon name="lucide:more-vertical" :size="14" />
              </button>
            </UDropdownMenu>
          </div>
        </template>
        <template #mobile-card="{ row }">
          <div class="m-head">
            <div class="m-title-block">
              <span class="font-semibold truncate">{{ asCluster(row).name }}</span>
              <span class="sub-caption font-mono truncate">{{ asCluster(row).api_endpoint ?? '--' }}</span>
            </div>
            <StatusDot :status="asCluster(row).status" />
          </div>
          <div class="m-meta font-mono">
            <span class="badge badge-neutral">{{ clusterKindLabel(asCluster(row).kind) }}</span>
            <span class="badge badge-neutral">{{ clusterConnectionModeLabel(asCluster(row).connection_mode) }}</span>
            <span v-if="relayLabelForCluster(asCluster(row))" class="badge badge-neutral">{{ relayLabelForCluster(asCluster(row)) }}</span>
          </div>
          <div class="row-actions mobile-card-actions">
            <button v-if="auth.isOperatorOrHigher" type="button" class="btn btn-secondary btn-xs" :disabled="testingClusterId === asCluster(row).id" @click="handleTestCluster(asCluster(row))">Test</button>
            <button v-if="auth.isAdmin" type="button" class="btn btn-secondary btn-xs" @click="openEditClusterModal(asCluster(row))">Edit</button>
            <button v-if="auth.isAdmin" type="button" class="btn btn-danger btn-xs" @click="handleDeleteCluster(asCluster(row))">Delete</button>
          </div>
        </template>
      </OperationalTable>
    </template>

    <HostFileManagerPanel
      v-else-if="activeTab === HOSTS_TAB.FILES"
      ref="filesTabRef"
      :hosts="hosts"
      :is-admin="auth.isAdmin"
      :initial-node-id="filesTargetNodeId"
      :workspace-id="auth.workspaceId"
    />

    <HostSysOpsPanel
      v-else-if="activeTab === HOSTS_TAB.SYSOPS"
      ref="sysopsTabRef"
      :hosts="hosts"
      :is-admin="auth.isAdmin"
      :initial-node-id="sysopsTargetNodeId"
      :workspace-id="auth.workspaceId"
    />

    <ConfigDriftTab
      v-else-if="activeTab === HOSTS_TAB.DRIFT"
      ref="driftTabRef"
      :hosts="hosts"
      :clusters="clusters"
      :is-admin="auth.isAdmin"
      :is-operator-or-higher="auth.isOperatorOrHigher"
      :require-four-eyes="requireFourEyes"
      :workspace-id="auth.workspaceId"
    />

    <PgHaTab
      v-else-if="activeTab === HOSTS_TAB.PG_HA"
      :clusters="pgHaClusters"
      :hosts="hosts"
      :loading="pgHaLoading"
      :error="pgHaError"
      :busy-id="pgHaBusyId"
      :is-admin="auth.isAdmin"
      :is-operator-or-higher="auth.isOperatorOrHigher"
      @retry="loadPgHaClusters"
      @create="openCreatePgHaModal"
      @edit="openEditPgHaModal"
      @inspect="handleInspectPgHa"
      @promote="promoteTargetCluster = $event"
      @delete="handleDeletePgHa"
    />

    <ClusterDoctorTab
      v-else
      ref="doctorTabRef"
      :hosts="hosts"
      :clusters="clusters"
      :is-admin="auth.isAdmin"
      :is-operator-or-higher="auth.isOperatorOrHigher"
      :workspace-id="auth.workspaceId"
      @open-rescue="openRescueWorkbench"
      @remediate="openRemediateModal($event.host, $event.target)"
    />

    <EnrollAgentModal
      :open="enrollModalOpen"
      :clusters="clusters"
      :require-four-eyes="requireFourEyes"
      @close="enrollModalOpen = false"
      @enrolled="loadInventory"
    />
    <ClusterModal :open="clusterModalOpen" :hosts="hosts" :cluster="editingCluster" :require-four-eyes="requireFourEyes" @close="clusterModalOpen = false; editingCluster = null" @saved="loadInventory" />
    <PgHaClusterModal :open="pgHaModalOpen" :editing="editingPgHaCluster" :hosts="hosts" :workspace-id="auth.workspaceId" @close="pgHaModalOpen = false; editingPgHaCluster = null" @saved="handlePgHaSaved" />
    <PromotePgStandbyModal :open="Boolean(promoteTargetCluster)" :cluster="promoteTargetCluster" :hosts="hosts" @close="promoteTargetCluster = null" @promoted="handlePgHaPromoted" />
    <HostDetailDrawer
      :open="Boolean(detailHost)"
      :host="detailHost"
      :is-admin="auth.isAdmin"
      :is-operator-or-higher="auth.isOperatorOrHigher"
      :require-four-eyes="requireFourEyes"
      @close="detailHost = null"
      @open-pty="handleOpenPty"
      @open-rescue="openRescueWorkbench"
      @open-telemetry="telemetryHost = $event"
      @open-systemd="systemdHost = $event"
      @open-files="openHostFiles"
      @open-sysops="openHostSysOps"
      @shell-updated="handleShellUpdated"
      @drain="handleDrainHost"
      @rotate-token="rotateTokenHost = $event; detailHost = null"
    />
    <HostDeepTelemetryModal :open="Boolean(telemetryHost)" :host="telemetryHost" @close="telemetryHost = null" />
    <HostSystemdDrawer :open="Boolean(systemdHost)" :host="systemdHost" :is-admin="auth.isAdmin" :is-operator-or-higher="auth.isOperatorOrHigher" @close="systemdHost = null" @remediate="systemdHost && openRemediateModal(systemdHost, $event)" />
    <K8sNodeRescueDrawer
      ref="rescueDrawerRef"
      :open="Boolean(rescueHost)"
      :host="rescueHost"
      :is-admin="auth.isAdmin"
      :is-operator-or-higher="auth.isOperatorOrHigher"
      :require-four-eyes="requireFourEyes"
      :initial-tab="rescueDrawerOpts.tab"
      :initial-journal-unit="rescueDrawerOpts.unit"
      :auto-check-systemd="rescueDrawerOpts.checkSystemd"
      @close="rescueHost = null; remediateTarget = null; remediateHost = null"
      @remediate="openRemediateModal(rescueHost!, $event)"
    />
    <K8sRemediateModal :open="Boolean(remediateTarget)" :host="activeRemediateHost" :target="remediateTarget" :require-four-eyes="requireFourEyes" @close="remediateTarget = null; remediateHost = null" @completed="loadInventory" @re-inspect="rescueDrawerRef?.inspectHealth()" />
    <RotateHostTokenModal :open="Boolean(rotateTokenHost)" :host="rotateTokenHost" :require-four-eyes="requireFourEyes" @close="rotateTokenHost = null" @rotated="loadInventory" />
  </div>
</template>

<style scoped>
.notice-banner { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 8px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.err-copy { flex: 1; }
.host-cell, .tunnel-cell { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.host-id-row { display: inline-flex; align-items: center; gap: 8px; min-width: 0; }
.host-metrics-stack { display: flex; flex-direction: column; gap: 6px; min-width: 196px; }
.host-metric-row { display: grid; grid-template-columns: 28px minmax(64px, 1fr) auto; align-items: center; gap: 8px; }
.host-metric-tag { font-size: 10px; font-weight: 600; letter-spacing: 0.04em; color: var(--text-muted); }
.host-metric-val { min-width: 74px; font-size: 11px; color: var(--text-secondary); white-space: nowrap; text-align: right; }
.transport-direct { background-color: var(--surface-1); border-color: var(--color-border-strong); color: var(--text-secondary); }
.sub-caption { font-size: 11px; color: var(--text-muted); }
.row-actions { display: inline-flex; align-items: center; gap: 8px; justify-content: flex-end; flex-wrap: nowrap; }
.mobile-card-actions { flex-wrap: wrap; justify-content: flex-start; padding-top: 4px; }
.m-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 8px; }
.m-title-block { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.m-metrics-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 8px; min-width: 0; }
.m-metric-tile {
  padding: 8px 12px;
  border-radius: var(--rounded-md);
  background-color: var(--surface-1);
  border: 1px solid var(--color-border-subtle);
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
}
.m-metric-lbl { font-size: 10px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.04em; color: var(--text-muted); }
.m-meta { display: flex; flex-wrap: wrap; gap: 8px 12px; font-size: var(--text-caption); color: var(--text-secondary); }
@media (max-width: 479.98px) {
  .m-metrics-grid { grid-template-columns: minmax(0, 1fr); }
}
</style>
