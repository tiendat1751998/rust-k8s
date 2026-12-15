<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { APPROVAL_STATUS, computeCanonicalSha256Hex, listApprovals } from '@/api/approvals';
import {
  buildHostPtyApprovalPayload, deleteCluster, deleteHost, drainHost, listClusters, listHosts, testCluster,
  type ClusterSummaryDto, type HostSummaryDto,
} from '@/api/hosts';
import { CAPABILITY } from '@/api/iam';
import { deletePgHaCluster, inspectPgHaCluster, listPgHaClusters, type PgHaClusterDto } from '@/api/pgHa';
import { fetchOverviewMetrics, type NodeMetricsSummary, type OverviewMetricsResponse } from '@/api/telemetry';
import { getWorkspaceSettings } from '@/api/settings';
import { apiClient, requireWorkspaceId } from '@/api/client';
import { useSwrQuery } from '@/composables/useSwrQuery';
import { useAuthStore } from '@/stores/authStore';
import { useAppStore } from '@/stores/appStore';
import { useTerminalStore, type ReconnectSessionResult } from '@/stores/terminalStore';
import PageHeader from '@/components/common/PageHeader.vue';
import KpiTelemetryRibbon, { type KpiRibbonItem } from '@/components/common/KpiTelemetryRibbon.vue';
import UnderlineTabs from '@/components/common/UnderlineTabs.vue';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import FacetFilterRail, { FACET_TONE, type FacetGroup } from '@/components/common/FacetFilterRail.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import DiscoveredInfraBanner, {
  COCKPIT_TAB,
  type CockpitTabId,
  type OpenCockpitRequest,
} from '@/components/hosts/DiscoveredInfraBanner.vue';
import HostsInventoryTable, { type HostInventoryRow } from '@/components/hosts/HostsInventoryTable.vue';
import ClustersInventoryTable from '@/components/hosts/ClustersInventoryTable.vue';
import EnrollAgentModal from '@/components/hosts/EnrollAgentModal.vue';
import ClusterModal from '@/components/hosts/ClusterModal.vue';
import NodeCockpitDrawer from '@/components/hosts/NodeCockpitDrawer.vue';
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
import { buildWsUrl, computeRatioPct, formatMemoryPair, formatPct, formatRttMs, isAbortError, runtimeLabel } from '@/utils/format';
import { PAGE_SELECT_UI } from '@/utils/selectUi';

const pageSelectUi = { ...PAGE_SELECT_UI };

const HOSTS_TAB = {
  HOSTS: 'hosts',
  CLUSTERS: 'clusters',
  DRIFT: 'drift',
} as const;
type HostsTab = (typeof HOSTS_TAB)[keyof typeof HOSTS_TAB];

const CLUSTERS_SUB_TAB = {
  CLUSTERS: 'clusters',
  PG_HA: 'pg-ha',
  DOCTOR: 'doctor',
} as const;
type ClustersSubTab = (typeof CLUSTERS_SUB_TAB)[keyof typeof CLUSTERS_SUB_TAB];

const LEGACY_PANEL_MODE = {
  NONE: 'none',
  FILES: 'files',
  SYSOPS: 'sysops',
} as const;
type LegacyPanelMode = (typeof LEGACY_PANEL_MODE)[keyof typeof LEGACY_PANEL_MODE];

const VALID_COCKPIT_TABS: ReadonlySet<string> = new Set(Object.values(COCKPIT_TAB));

function normalizeCockpitTab(raw: unknown): CockpitTabId {
  return typeof raw === 'string' && VALID_COCKPIT_TABS.has(raw)
    ? (raw as CockpitTabId)
    : COCKPIT_TAB.VITALS;
}

const HOST_STATE = { ALL: 'all', ONLINE: 'online', DEGRADED: 'degraded', OFFLINE: 'offline' } as const;
const RUNTIME_KIND = {
  ALL: 'all', BARE_METAL: 'bare_metal', DOCKER: 'docker', DOCKER_SWARM: 'docker_swarm', KUBERNETES: 'kubernetes',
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

function normalizeHostsTab(raw: unknown): HostsTab {
  if (raw === 'clusters' || raw === 'pg-ha' || raw === 'doctor') return HOSTS_TAB.CLUSTERS;
  if (raw === 'drift' || raw === 'security') return HOSTS_TAB.DRIFT;
  return HOSTS_TAB.HOSTS;
}

const FACET_GROUP = {
  RUNTIME: 'runtime',
  STATUS: 'status',
} as const;

interface HostsInventoryBundle {
  hosts: HostSummaryDto[];
  clusters: ClusterSummaryDto[];
  overview: OverviewMetricsResponse | null;
  requireFourEyes: boolean;
}

const route = useRoute();
const router = useRouter();
const auth = useAuthStore();
const app = useAppStore();
const terminalStore = useTerminalStore();

const canReadHosts = computed<boolean>(() => auth.can(CAPABILITY.HOSTS_READ));
const canReadClusters = computed<boolean>(() => auth.can(CAPABILITY.K8S_READ));
const canReadPgHa = computed<boolean>(() => auth.can(CAPABILITY.POSTGRES_READ));
const canReadDoctor = computed<boolean>(() =>
  auth.canAny([CAPABILITY.K8S_READ, CAPABILITY.SYSOPS_READ]),
);
const canReadFiles = computed<boolean>(
  () => !auth.isCustomPolicyOnly || auth.can(CAPABILITY.HOST_FILES_READ),
);
const canReadSysOps = computed<boolean>(() =>
  auth.canAny([CAPABILITY.SYSOPS_READ, CAPABILITY.NGINX_READ]) ||
  ((auth.isCustomPolicyOnly || auth.isOperatorOrHigher) && auth.can(CAPABILITY.HOSTS_READ)),
);
const canReadSettings = computed<boolean>(() => auth.can(CAPABILITY.SETTINGS_MANAGE));

const canAccessClustersView = computed<boolean>(
  () => canReadClusters.value || canReadPgHa.value || canReadDoctor.value,
);

const allowedTabIds = computed<HostsTab[]>(() => {
  const list: HostsTab[] = [];
  if (canReadHosts.value) list.push(HOSTS_TAB.HOSTS);
  if (canAccessClustersView.value) list.push(HOSTS_TAB.CLUSTERS);
  if (canReadHosts.value) list.push(HOSTS_TAB.DRIFT);
  return list;
});
const allowedTabKey = computed(() => allowedTabIds.value.join(','));

function resolveAllowedHostsTab(raw: unknown): HostsTab {
  const allowed = allowedTabIds.value;
  const normalized = normalizeHostsTab(raw);
  if (allowed.includes(normalized)) return normalized;
  return allowed[0] ?? HOSTS_TAB.HOSTS;
}

function resolveDefaultClustersSubTab(raw: unknown): ClustersSubTab {
  if (raw === CLUSTERS_SUB_TAB.PG_HA && canReadPgHa.value) return CLUSTERS_SUB_TAB.PG_HA;
  if (raw === CLUSTERS_SUB_TAB.DOCTOR && canReadDoctor.value) return CLUSTERS_SUB_TAB.DOCTOR;
  if (canReadClusters.value) return CLUSTERS_SUB_TAB.CLUSTERS;
  if (canReadPgHa.value) return CLUSTERS_SUB_TAB.PG_HA;
  return CLUSTERS_SUB_TAB.DOCTOR;
}

const activeTab = ref<HostsTab>(resolveAllowedHostsTab(route.query.tab));
const clustersSubTab = ref<ClustersSubTab>(resolveDefaultClustersSubTab(route.query.tab));
const legacyPanelMode = ref<LegacyPanelMode>(
  route.query.tab === 'files' && canReadFiles.value
    ? LEGACY_PANEL_MODE.FILES
    : route.query.tab === 'sysops' && canReadSysOps.value
      ? LEGACY_PANEL_MODE.SYSOPS
      : LEGACY_PANEL_MODE.NONE,
);
const cockpitHost = ref<HostSummaryDto | null>(null);
const cockpitTab = ref<CockpitTabId>(normalizeCockpitTab(route.query.cockpit));
const pgHaClusters = ref<PgHaClusterDto[]>([]);
const pgHaLoading = ref(false);
const testingClusterId = ref<string | null>(null);
const openingPtyHostId = ref<string | null>(null);
const pgHaBusyId = ref<string | null>(null);
const actionError = ref<string | null>(null);
const pgHaError = ref<string | null>(null);
const actionNotice = ref<string | null>(null);
const search = ref('');
const runtimeFilter = ref<(typeof RUNTIME_KIND)[keyof typeof RUNTIME_KIND]>(RUNTIME_KIND.ALL);
const statusFilter = ref<(typeof HOST_STATE)[keyof typeof HOST_STATE]>(HOST_STATE.ALL);
const facetSelection = ref<Record<string, string[]>>({
  [FACET_GROUP.RUNTIME]: [],
  [FACET_GROUP.STATUS]: [],
});
const viewMode = ref<'table' | 'cards'>('table');
const enrollModalOpen = ref(false);
const clusterModalOpen = ref(false);
const editingCluster = ref<ClusterSummaryDto | null>(null);
const pgHaModalOpen = ref(false);
const editingPgHaCluster = ref<PgHaClusterDto | null>(null);
const promoteTargetCluster = ref<PgHaClusterDto | null>(null);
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
const cockpitDrawerRef = ref<InstanceType<typeof NodeCockpitDrawer> | null>(null);
const remediateTarget = ref<RescueModalTarget | null>(null);
const driftTabRef = ref<InstanceType<typeof ConfigDriftTab> | null>(null);
const filesTabRef = ref<InstanceType<typeof HostFileManagerPanel> | null>(null);
const filesTargetNodeId = ref<string | undefined>(undefined);
const sysopsTabRef = ref<InstanceType<typeof HostSysOpsPanel> | null>(null);
const sysopsTargetNodeId = ref<string | undefined>(undefined);
const doctorTabRef = ref<InstanceType<typeof ClusterDoctorTab> | null>(null);

const activeRemediateHost = computed(
  () => remediateHost.value ?? cockpitHost.value ?? rescueHost.value,
);

const inventoryQuery = useSwrQuery<HostsInventoryBundle>(
  'hosts:inventory',
  async (signal) => {
    const [hRes, cRes, ovRes, settingsRes] = await Promise.all([
      canReadHosts.value
        ? listHosts({ limit: 100 }, signal)
        : Promise.resolve({ data: [] as HostSummaryDto[] }),
      canReadClusters.value
        ? listClusters(100, signal)
        : Promise.resolve({ data: [] as ClusterSummaryDto[] }),
      canReadHosts.value
        ? fetchOverviewMetrics(signal).catch(() => null)
        : Promise.resolve(null),
      canReadSettings.value
        ? getWorkspaceSettings(signal).catch(() => null)
        : Promise.resolve(null),
    ]);
    return {
      hosts: Array.isArray(hRes.data) ? hRes.data : [],
      clusters: Array.isArray(cRes.data) ? cRes.data : [],
      overview: ovRes ? ovRes.data : null,
      requireFourEyes: Boolean(settingsRes?.data?.require_four_eyes),
    };
  },
  {
    staleTimeMs: 0,
    revalidateOnFocus: true,
  },
);

const hosts = computed<HostSummaryDto[]>(() => inventoryQuery.data.value?.hosts ?? []);
const clusters = computed<ClusterSummaryDto[]>(() => inventoryQuery.data.value?.clusters ?? []);
const overview = computed<OverviewMetricsResponse | null>(() => inventoryQuery.data.value?.overview ?? null);
const requireFourEyes = computed<boolean>(() => inventoryQuery.data.value?.requireFourEyes ?? false);
const initialLoading = computed<boolean>(
  () => inventoryQuery.isLoading.value && inventoryQuery.data.value === undefined,
);
const isValidating = computed<boolean>(() => inventoryQuery.isValidating.value);
const isBackgroundRefreshing = computed<boolean>(
  () => isValidating.value && inventoryQuery.data.value !== undefined,
);
const errorMessage = computed<string | null>(
  () => actionError.value ?? inventoryQuery.error.value?.message ?? null,
);

watch(
  clusters,
  (nextClusters) => {
    app.availableClusters = nextClusters.map((c) => ({ id: c.id, name: c.name }));
  },
  { immediate: true },
);

let pgHaController: AbortController | null = null;
let pgHaEpoch = 0;

function handleTopTabSelect(nextTab: string): void {
  const normalized = normalizeHostsTab(nextTab);
  activeTab.value = normalized;
  legacyPanelMode.value = LEGACY_PANEL_MODE.NONE;
  const nextQuery: Record<string, string> = {};
  for (const [k, v] of Object.entries(route.query)) {
    if (typeof v === 'string' && k !== 'panel') nextQuery[k] = v;
  }
  nextQuery.tab = normalized;
  void router.replace({ query: nextQuery });
}

watch(
  [() => route.query.tab, () => route.query.panel, () => route.query.node, () => route.query.cockpit],
  ([q, panel, nodeQ, cockpitQ]) => {
    if (q === 'files' && canReadFiles.value) {
      legacyPanelMode.value = LEGACY_PANEL_MODE.FILES;
      activeTab.value = HOSTS_TAB.HOSTS;
      if (typeof nodeQ === 'string' && nodeQ.trim()) filesTargetNodeId.value = nodeQ.trim();
      return;
    }
    if (q === 'sysops' && canReadSysOps.value) {
      legacyPanelMode.value = LEGACY_PANEL_MODE.SYSOPS;
      activeTab.value = HOSTS_TAB.HOSTS;
      if (typeof nodeQ === 'string' && nodeQ.trim()) sysopsTargetNodeId.value = nodeQ.trim();
      return;
    }
    legacyPanelMode.value = LEGACY_PANEL_MODE.NONE;
    const resolved = resolveAllowedHostsTab(q);
    activeTab.value = resolved;
    const nextQuery = { ...route.query };
    let needsReplace = false;
    if (q === 'inventory' || (typeof q === 'string' && q !== 'pg-ha' && q !== 'doctor' && allowedTabIds.value.length > 0 && q !== resolved)) {
      nextQuery.tab = resolved;
      needsReplace = true;
    }
    if (panel !== undefined) {
      delete nextQuery.panel;
      needsReplace = true;
    }
    if (needsReplace) {
      void router.replace({ query: nextQuery });
    }
    if (resolved === HOSTS_TAB.CLUSTERS) {
      clustersSubTab.value = resolveDefaultClustersSubTab(q);
      if (clustersSubTab.value === CLUSTERS_SUB_TAB.PG_HA && canReadPgHa.value) {
        void loadPgHaClusters();
      }
    }
    if (typeof cockpitQ === 'string' && VALID_COCKPIT_TABS.has(cockpitQ)) {
      cockpitTab.value = cockpitQ as CockpitTabId;
    }
    if (typeof nodeQ === 'string' && nodeQ.trim() && typeof cockpitQ === 'string') {
      const hit = hosts.value.find((h) => h.id === nodeQ.trim());
      if (hit) cockpitHost.value = hit;
    }
  },
  { immediate: true },
);

watch(hosts, (list) => {
  const nodeQ = typeof route.query.node === 'string' ? route.query.node.trim() : '';
  const cockpitQ = typeof route.query.cockpit === 'string' ? route.query.cockpit : '';
  if (nodeQ && cockpitQ && !cockpitHost.value) {
    const hit = list.find((h) => h.id === nodeQ);
    if (hit) {
      cockpitTab.value = normalizeCockpitTab(cockpitQ);
      cockpitHost.value = hit;
    }
  } else if (cockpitHost.value) {
    const refreshed = list.find((h) => h.id === cockpitHost.value?.id);
    if (refreshed) cockpitHost.value = refreshed;
  }
});

watch(allowedTabKey, () => {
  if (allowedTabIds.value.length > 0 && !allowedTabIds.value.includes(activeTab.value)) {
    activeTab.value = resolveAllowedHostsTab(route.query.tab);
  }
});

watch(activeTab, (next) => {
  if (legacyPanelMode.value !== LEGACY_PANEL_MODE.NONE && next !== HOSTS_TAB.HOSTS) {
    legacyPanelMode.value = LEGACY_PANEL_MODE.NONE;
  }
  if (next === HOSTS_TAB.CLUSTERS && clustersSubTab.value === CLUSTERS_SUB_TAB.PG_HA && canReadPgHa.value) {
    void loadPgHaClusters();
  }
});

watch(clustersSubTab, (sub) => {
  if (activeTab.value === HOSTS_TAB.CLUSTERS && sub === CLUSTERS_SUB_TAB.PG_HA && canReadPgHa.value) {
    void loadPgHaClusters();
  }
});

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

const selectedRuntimes = computed<string[]>(() => facetSelection.value[FACET_GROUP.RUNTIME] ?? []);
const selectedStatuses = computed<string[]>(() => facetSelection.value[FACET_GROUP.STATUS] ?? []);

function matchesHostSearch(host: HostSummaryDto, q: string): boolean {
  return !q || host.hostname.toLowerCase().includes(q) || (host.os_arch ?? '').toLowerCase().includes(q);
}

const filteredHosts = computed<HostInventoryRow[]>(() => {
  const q = search.value.trim().toLowerCase();
  const runtimes = selectedRuntimes.value;
  const statuses = selectedStatuses.value;
  return hosts.value
    .filter((h) => {
      if (runtimes.length > 0 && !runtimes.includes(h.runtime_kind)) return false;
      if (statuses.length > 0 && !statuses.includes(h.status)) return false;
      return matchesHostSearch(h, q);
    })
    .map((h) => ({
      ...h,
      cpu_pct: h.status === HOST_STATE.OFFLINE ? null : (metricsByNode.value.get(h.id)?.cpu_pct ?? null),
    }));
});

const hostFacetGroups = computed<FacetGroup[]>(() => {
  const q = search.value.trim().toLowerCase();
  const activeRuntimes = selectedRuntimes.value;
  const activeStatuses = selectedStatuses.value;
  const searchMatched = hosts.value.filter((h) => matchesHostSearch(h, q));
  const forRuntimeCounts = activeStatuses.length > 0
    ? searchMatched.filter((h) => activeStatuses.includes(h.status))
    : searchMatched;
  const forStatusCounts = activeRuntimes.length > 0
    ? searchMatched.filter((h) => activeRuntimes.includes(h.runtime_kind))
    : searchMatched;

  return [
    {
      id: FACET_GROUP.RUNTIME,
      label: 'Runtime Kind',
      multiple: true,
      options: [
        {
          value: RUNTIME_KIND.BARE_METAL,
          label: 'Linux',
          tone: FACET_TONE.EMERALD,
          count: forRuntimeCounts.filter((h) => h.runtime_kind === RUNTIME_KIND.BARE_METAL).length,
        },
        {
          value: RUNTIME_KIND.DOCKER,
          label: 'Docker',
          tone: FACET_TONE.TEAL,
          count: forRuntimeCounts.filter((h) => h.runtime_kind === RUNTIME_KIND.DOCKER).length,
        },
        {
          value: RUNTIME_KIND.DOCKER_SWARM,
          label: 'Swarm',
          tone: FACET_TONE.TEAL,
          count: forRuntimeCounts.filter((h) => h.runtime_kind === RUNTIME_KIND.DOCKER_SWARM).length,
        },
        {
          value: RUNTIME_KIND.KUBERNETES,
          label: 'K8s',
          tone: FACET_TONE.SKY,
          count: forRuntimeCounts.filter((h) => h.runtime_kind === RUNTIME_KIND.KUBERNETES).length,
        },
      ],
    },
    {
      id: FACET_GROUP.STATUS,
      label: 'Health Status',
      multiple: true,
      options: [
        {
          value: HOST_STATE.ONLINE,
          label: 'Online',
          tone: FACET_TONE.EMERALD,
          count: forStatusCounts.filter((h) => h.status === HOST_STATE.ONLINE).length,
        },
        {
          value: HOST_STATE.DEGRADED,
          label: 'Attention Needed',
          tone: FACET_TONE.AMBER,
          count: forStatusCounts.filter((h) => h.status === HOST_STATE.DEGRADED).length,
        },
        {
          value: HOST_STATE.OFFLINE,
          label: 'Offline',
          tone: FACET_TONE.ROSE,
          count: forStatusCounts.filter((h) => h.status === HOST_STATE.OFFLINE).length,
        },
      ],
    },
  ];
});

function handleRuntimeSelectChange(next: (typeof RUNTIME_KIND)[keyof typeof RUNTIME_KIND]): void {
  runtimeFilter.value = next;
  facetSelection.value = {
    ...facetSelection.value,
    [FACET_GROUP.RUNTIME]: next === RUNTIME_KIND.ALL ? [] : [next],
  };
}

function handleStatusSelectChange(next: (typeof HOST_STATE)[keyof typeof HOST_STATE]): void {
  statusFilter.value = next;
  facetSelection.value = {
    ...facetSelection.value,
    [FACET_GROUP.STATUS]: next === HOST_STATE.ALL ? [] : [next],
  };
}

function handleFacetChange(next: Record<string, string[]>): void {
  facetSelection.value = next;
  const runtimes = next[FACET_GROUP.RUNTIME] ?? [];
  const statuses = next[FACET_GROUP.STATUS] ?? [];
  runtimeFilter.value =
    runtimes.length === 1
      ? (runtimes[0] as (typeof RUNTIME_KIND)[keyof typeof RUNTIME_KIND])
      : RUNTIME_KIND.ALL;
  statusFilter.value =
    statuses.length === 1
      ? (statuses[0] as (typeof HOST_STATE)[keyof typeof HOST_STATE])
      : HOST_STATE.ALL;
}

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

const summaryItems = computed<KpiRibbonItem[]>(() => {
  const online = hosts.value.filter((h) => h.status === HOST_STATE.ONLINE).length;
  const total = hosts.value.length;
  const memPct = computeRatioPct(overview.value?.total_mem_used_bytes, overview.value?.total_mem_total_bytes);
  const healthyClusters = clusters.value.filter((c) => c.status === CLUSTER_HEALTHY).length;
  return [
    { key: 'hosts', label: 'Nodes Online', value: `${online} / ${total}`, tone: total === 0 ? 'neutral' : online === total ? 'success' : 'warning', accent: 'emerald', icon: 'server', subtitle: total > 0 && total - online > 0 ? `${online} online · ${total - online} offline` : undefined },
    { key: 'rtt', label: 'Avg Tunnel RTT', value: formatRttMs(avgRttMs.value), tone: 'neutral', accent: 'teal', icon: 'activity' },
    { key: 'cpu', label: 'Fleet CPU', value: formatPct(overview.value?.avg_cpu_pct), tone: 'neutral', accent: 'sky', icon: 'cpu' },
    { key: 'mem', label: 'Fleet Memory', value: formatPct(memPct), tone: 'neutral', accent: 'emerald', icon: 'hard-drive', subtitle: overview.value?.total_mem_total_bytes ? formatMemoryPair(overview.value.total_mem_used_bytes, overview.value.total_mem_total_bytes) : undefined },
    { key: 'clusters', label: 'Clusters', value: clusters.value.length, tone: 'neutral', accent: 'sky', icon: 'layers', subtitle: clusters.value.length > 0 ? `${healthyClusters} healthy · ${pgHaClusters.value.length} PG HA` : pgHaClusters.value.length > 0 ? `${pgHaClusters.value.length} PG HA` : undefined },
  ];
});

const tabs = computed(() => [
  ...(canReadHosts.value ? [{ id: HOSTS_TAB.HOSTS, label: 'Nodes', count: hosts.value.length }] : []),
  ...(canAccessClustersView.value
    ? [{ id: HOSTS_TAB.CLUSTERS, label: 'Clusters & PG HA', count: clusters.value.length + pgHaClusters.value.length }]
    : []),
  ...(canReadHosts.value ? [{ id: HOSTS_TAB.DRIFT, label: 'Security, Certificates & Drift' }] : []),
]);

const hostNamesById = computed(() => {
  const map = new Map<string, string>();
  for (const h of hosts.value) map.set(h.id, h.hostname);
  return map;
});

const hasActiveHostFilters = computed(
  () => Boolean(search.value) || selectedRuntimes.value.length > 0 || selectedStatuses.value.length > 0,
);

const clearHostFilters = (): void => {
  search.value = '';
  runtimeFilter.value = RUNTIME_KIND.ALL;
  statusFilter.value = HOST_STATE.ALL;
  facetSelection.value = { [FACET_GROUP.RUNTIME]: [], [FACET_GROUP.STATUS]: [] };
};
const openCreateClusterModal = (): void => { editingCluster.value = null; clusterModalOpen.value = true; };
const openEditClusterModal = (cluster: ClusterSummaryDto): void => { editingCluster.value = cluster; clusterModalOpen.value = true; };
const openCreatePgHaModal = (): void => { editingPgHaCluster.value = null; pgHaModalOpen.value = true; };
const openEditPgHaModal = (cluster: PgHaClusterDto): void => { editingPgHaCluster.value = cluster; pgHaModalOpen.value = true; };
const isHostPtyAvailable = (host: HostSummaryDto): boolean =>
  Boolean(host.host_shell_enabled || (host.agent_shell_enabled && auth.canBypassFourEyes));

function openNodeCockpit(host: HostSummaryDto, tab: CockpitTabId = COCKPIT_TAB.VITALS): void {
  cockpitTab.value = tab;
  cockpitHost.value = host;
}

function handleOpenCockpitById(req: OpenCockpitRequest): void {
  const hit = hosts.value.find((h) => h.id === req.nodeId);
  if (hit) {
    openNodeCockpit(hit, req.tab);
    return;
  }
  void router.replace({ query: { ...route.query, node: req.nodeId, cockpit: req.tab } });
}

function openHostFiles(host: HostSummaryDto): void {
  openNodeCockpit(host, COCKPIT_TAB.FILES);
}

function openHostSysOps(host: HostSummaryDto): void {
  openNodeCockpit(host, COCKPIT_TAB.HARDENING);
}

function openRescueWorkbench(
  host: HostSummaryDto,
  opts?: { tab?: RescueEvidenceTab; unit?: string; checkSystemd?: boolean },
): void {
  if (opts?.tab || opts?.unit || opts?.checkSystemd) {
    rescueDrawerOpts.value = {
      tab: opts.tab ?? 'pods',
      unit: opts.unit ?? DEFAULT_SYSTEMD_UNITS[0],
      checkSystemd: Boolean(opts.checkSystemd),
    };
    rescueHost.value = host;
    return;
  }
  openNodeCockpit(host, COCKPIT_TAB.K8S_RESCUE);
}

const openRemediateModal = (host: HostSummaryDto, target: RescueModalTarget): void => {
  remediateHost.value = host;
  remediateTarget.value = target;
};

async function loadInventory(): Promise<void> {
  actionError.value = null;
  await inventoryQuery.refresh();
}

async function loadPgHaClusters(): Promise<void> {
  if (!canReadPgHa.value) {
    pgHaClusters.value = [];
    pgHaLoading.value = false;
    pgHaError.value = null;
    return;
  }
  pgHaController?.abort();
  const reqController = new AbortController();
  pgHaController = reqController;
  const epoch = ++pgHaEpoch;
  const wsAtStart = auth.workspaceId;
  pgHaLoading.value = true;
  pgHaError.value = null;
  try {
    const res = await listPgHaClusters(reqController.signal);
    if (epoch !== pgHaEpoch || reqController.signal.aborted || auth.workspaceId !== wsAtStart) return;
    pgHaClusters.value = Array.isArray(res.data) ? res.data : [];
  } catch (err) {
    if (isAbortError(err) || epoch !== pgHaEpoch) return;
    pgHaError.value = err instanceof Error ? err.message : 'Failed to load PostgreSQL HA clusters.';
  } finally {
    if (epoch === pgHaEpoch) pgHaLoading.value = false;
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
  actionError.value = null;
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
    actionError.value = err instanceof Error ? err.message : `${actionSummary} failed.`;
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
      const prefix = `pty:${host.id}:`;
      const existingForHost = terminalStore.tabs.filter((t) => t.id.startsWith(prefix));
      let maxSeq = 0;
      for (const tab of existingForHost) {
        const parsed = Number.parseInt(tab.id.slice(prefix.length), 10);
        if (Number.isFinite(parsed) && parsed > maxSeq) maxSeq = parsed;
      }
      const nextSeq = maxSeq + 1;
      terminalStore.openSession({
        id: `${prefix}${nextSeq}`,
        kind: 'pty',
        title: existingForHost.length > 0 ? `PTY ${host.hostname} #${nextSeq}` : `PTY ${host.hostname}`,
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
          return buildHostPtyConnection(host, freshStepUp, undefined);
        },
      });
      cockpitHost.value = null;
    });
  } finally {
    openingPtyHostId.value = null;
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
  actionError.value = null;
  try {
    const res = await testCluster(cluster.id);
    actionNotice.value = `Cluster ${cluster.name} probe succeeded (${res.data.server_version ?? 'ok'}).`;
  } catch (err) {
    actionError.value = err instanceof Error ? err.message : 'Cluster connectivity test failed.';
  } finally {
    await inventoryQuery.refresh();
    testingClusterId.value = null;
  }
}

function handleRefresh(): void {
  if (legacyPanelMode.value === LEGACY_PANEL_MODE.FILES) { void filesTabRef.value?.refreshDir(); return; }
  if (legacyPanelMode.value === LEGACY_PANEL_MODE.SYSOPS) { void sysopsTabRef.value?.refresh(); return; }
  if (activeTab.value === HOSTS_TAB.DRIFT) { void driftTabRef.value?.loadDrift(); return; }
  if (activeTab.value === HOSTS_TAB.CLUSTERS && clustersSubTab.value === CLUSTERS_SUB_TAB.PG_HA) {
    void loadPgHaClusters();
    return;
  }
  if (activeTab.value === HOSTS_TAB.CLUSTERS && clustersSubTab.value === CLUSTERS_SUB_TAB.DOCTOR) {
    void doctorTabRef.value?.handleRunDoctor();
    return;
  }
  void loadInventory();
}

watch(
  () => auth.workspaceId,
  (nextWs, prevWs) => {
    if (!nextWs || nextWs === prevWs) return;
    pgHaEpoch += 1;
    pgHaController?.abort();
    pgHaClusters.value = [];
    actionNotice.value = null; actionError.value = null; pgHaError.value = null;
    clearHostFilters();
    enrollModalOpen.value = false; clusterModalOpen.value = false; editingCluster.value = null;
    pgHaModalOpen.value = false; editingPgHaCluster.value = null; promoteTargetCluster.value = null;
    cockpitHost.value = null; telemetryHost.value = null; systemdHost.value = null;
    filesTargetNodeId.value = undefined; sysopsTargetNodeId.value = undefined;
    rotateTokenHost.value = null; rescueHost.value = null; remediateHost.value = null; remediateTarget.value = null;
    if (activeTab.value === HOSTS_TAB.CLUSTERS && clustersSubTab.value === CLUSTERS_SUB_TAB.PG_HA) {
      void loadPgHaClusters();
    }
  },
);

onUnmounted(() => {
  pgHaEpoch += 1;
  pgHaController?.abort();
});
</script>

<template>
  <div class="view-container">
    <PageHeader title="Nodes & Clusters">
      <template #actions>
        <button v-if="activeTab === HOSTS_TAB.HOSTS && legacyPanelMode === LEGACY_PANEL_MODE.NONE && auth.isAdmin" type="button" class="btn btn-primary btn-sm" @click="enrollModalOpen = true">
          <BaseIcon name="plus" :size="14" /><span>Enroll Host</span>
        </button>
        <button v-if="activeTab === HOSTS_TAB.CLUSTERS && clustersSubTab === CLUSTERS_SUB_TAB.CLUSTERS && auth.isAdmin" type="button" class="btn btn-primary btn-sm" data-testid="open-register-cluster-btn" @click="openCreateClusterModal">
          <BaseIcon name="plus" :size="14" /><span>Register Cluster</span>
        </button>
        <button v-if="activeTab === HOSTS_TAB.CLUSTERS && clustersSubTab === CLUSTERS_SUB_TAB.PG_HA && auth.isAdmin" type="button" class="btn btn-primary btn-sm" data-testid="pg-ha-create-btn" @click="openCreatePgHaModal">
          <BaseIcon name="plus" :size="14" /><span>Register PG HA</span>
        </button>
        <span
          v-if="(activeTab === HOSTS_TAB.HOSTS || activeTab === HOSTS_TAB.CLUSTERS) && isBackgroundRefreshing"
          class="swr-sync-pill"
          role="status"
          aria-live="polite"
          data-testid="hosts-swr-syncing-pill"
        >
          <span class="spinner" aria-hidden="true" />
          <span>Syncing…</span>
        </span>
        <button
          type="button"
          class="btn btn-secondary btn-sm"
          :disabled="(activeTab === HOSTS_TAB.HOSTS || (activeTab === HOSTS_TAB.CLUSTERS && clustersSubTab === CLUSTERS_SUB_TAB.CLUSTERS)) ? isValidating : (activeTab === HOSTS_TAB.CLUSTERS && clustersSubTab === CLUSTERS_SUB_TAB.PG_HA ? pgHaLoading : false)"
          @click="handleRefresh"
        >
          <span v-if="(activeTab === HOSTS_TAB.HOSTS || (activeTab === HOSTS_TAB.CLUSTERS && clustersSubTab === CLUSTERS_SUB_TAB.CLUSTERS)) ? isValidating : (activeTab === HOSTS_TAB.CLUSTERS && clustersSubTab === CLUSTERS_SUB_TAB.PG_HA ? pgHaLoading : false)" class="spinner" aria-hidden="true" /><BaseIcon v-else name="refresh" :size="14" /><span>Refresh</span>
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

    <UnderlineTabs :model-value="activeTab" :tabs="tabs" :sync-url="false" @update:model-value="handleTopTabSelect" />

    <KpiTelemetryRibbon
      v-if="(activeTab === HOSTS_TAB.HOSTS || activeTab === HOSTS_TAB.CLUSTERS) && legacyPanelMode === LEGACY_PANEL_MODE.NONE"
      :items="summaryItems"
      aria-label="Operational Summary"
    />

    <DiscoveredInfraBanner
      v-if="canReadHosts && activeTab === HOSTS_TAB.HOSTS && legacyPanelMode === LEGACY_PANEL_MODE.NONE"
      :hosts="hosts"
      @open-cockpit="handleOpenCockpitById"
      @onboarded="loadInventory"
    />

    <!-- Legacy deep-link views (?tab=files / ?tab=sysops) preserved cleanly -->
    <template v-if="legacyPanelMode === LEGACY_PANEL_MODE.FILES && canReadFiles">
      <div class="legacy-deep-link-bar">
        <span>Host Files view (tip: Files &amp; Disk is also built into every Node's Live Cockpit).</span>
        <button type="button" class="btn btn-ghost btn-xs" @click="legacyPanelMode = LEGACY_PANEL_MODE.NONE; router.replace({ query: { tab: HOSTS_TAB.HOSTS } })">
          Back to Nodes
        </button>
      </div>
      <HostFileManagerPanel
        ref="filesTabRef"
        :hosts="hosts"
        :is-admin="auth.isAdmin"
        :initial-node-id="filesTargetNodeId"
        :workspace-id="auth.workspaceId"
      />
    </template>

    <template v-else-if="legacyPanelMode === LEGACY_PANEL_MODE.SYSOPS && canReadSysOps">
      <div class="legacy-deep-link-bar">
        <span>Host System Ops view (tip: Nginx, Firewall, Sysctl &amp; Hardening are built into every Node's Live Cockpit).</span>
        <button type="button" class="btn btn-ghost btn-xs" @click="legacyPanelMode = LEGACY_PANEL_MODE.NONE; router.replace({ query: { tab: HOSTS_TAB.HOSTS } })">
          Back to Nodes
        </button>
      </div>
      <HostSysOpsPanel
        ref="sysopsTabRef"
        :hosts="hosts"
        :is-admin="auth.isAdmin"
        :initial-node-id="sysopsTargetNodeId"
        :workspace-id="auth.workspaceId"
      />
    </template>

    <!-- 1. NODES VIEW -->
    <template v-else-if="activeTab === HOSTS_TAB.HOSTS">
      <FilterToolbar v-model:search="search" v-model:view-mode="viewMode" search-placeholder="Search hosts..." show-view-toggle>
        <template #filters>
          <USelectMenu :model-value="runtimeFilter" :items="RUNTIME_FILTER_ITEMS" value-key="value" label-key="label" :search-input="false" size="sm" color="neutral" variant="outline" aria-label="Runtime filter" data-testid="hosts-runtime-filter" :ui="pageSelectUi" @update:model-value="handleRuntimeSelectChange($event)" />
          <USelectMenu :model-value="statusFilter" :items="STATUS_FILTER_ITEMS" value-key="value" label-key="label" :search-input="false" size="sm" color="neutral" variant="outline" aria-label="Status filter" data-testid="hosts-status-filter" :ui="pageSelectUi" @update:model-value="handleStatusSelectChange($event)" />
        </template>
      </FilterToolbar>

      <div class="hosts-faceted-layout">
        <FacetFilterRail
          :groups="hostFacetGroups"
          :model-value="facetSelection"
          title="Host Facets"
          test-id-prefix="hosts-facet"
          @update:model-value="handleFacetChange"
        />
        <div class="hosts-faceted-main">
          <HostsInventoryTable
            :rows="filteredHosts"
            :metrics-by-node="metricsByNode"
            :loading="initialLoading"
            :error="errorMessage"
            :view-mode="viewMode"
            :is-admin="auth.isAdmin"
            :is-operator-or-higher="auth.isOperatorOrHigher"
            :can-bypass-four-eyes="auth.canBypassFourEyes"
            :opening-pty-host-id="openingPtyHostId"
            :has-active-filters="hasActiveHostFilters"
            @retry="loadInventory"
            @enroll="enrollModalOpen = true"
            @clear-filters="clearHostFilters"
            @inspect="openNodeCockpit($event)"
            @rescue="openRescueWorkbench($event)"
            @telemetry="telemetryHost = $event"
            @systemd="systemdHost = $event"
            @files="openHostFiles($event)"
            @sysops="openHostSysOps($event)"
            @open-pty="void handleOpenPty($event)"
            @tail-logs="(h) => void router.push({ path: '/logs', query: { node: h.id } })"
            @drain="void handleDrainHost($event)"
            @rotate-token="rotateTokenHost = $event"
            @delete="void handleDeleteHost($event)"
          />
        </div>
      </div>
    </template>

    <!-- 2. CLUSTERS & PG HA VIEW -->
    <template v-else-if="activeTab === HOSTS_TAB.CLUSTERS">
      <div class="clusters-subbar">
        <div class="segmented-control" role="tablist" aria-label="Clusters and HA sub-views">
          <button
            v-if="canReadClusters"
            type="button"
            role="tab"
            class="segmented-btn"
            :class="{ 'is-active': clustersSubTab === CLUSTERS_SUB_TAB.CLUSTERS }"
            :aria-selected="clustersSubTab === CLUSTERS_SUB_TAB.CLUSTERS"
            data-testid="hosts-subtab-clusters"
            @click="clustersSubTab = CLUSTERS_SUB_TAB.CLUSTERS"
          >
            Kubernetes &amp; Swarm ({{ clusters.length }})
          </button>
          <button
            v-if="canReadPgHa"
            type="button"
            role="tab"
            class="segmented-btn"
            :class="{ 'is-active': clustersSubTab === CLUSTERS_SUB_TAB.PG_HA }"
            :aria-selected="clustersSubTab === CLUSTERS_SUB_TAB.PG_HA"
            data-testid="hosts-subtab-pg-ha"
            @click="clustersSubTab = CLUSTERS_SUB_TAB.PG_HA"
          >
            PostgreSQL HA ({{ pgHaClusters.length }})
          </button>
          <button
            v-if="canReadDoctor"
            type="button"
            role="tab"
            class="segmented-btn"
            :class="{ 'is-active': clustersSubTab === CLUSTERS_SUB_TAB.DOCTOR }"
            :aria-selected="clustersSubTab === CLUSTERS_SUB_TAB.DOCTOR"
            data-testid="hosts-subtab-doctor"
            @click="clustersSubTab = CLUSTERS_SUB_TAB.DOCTOR"
          >
            Cluster Doctor
          </button>
        </div>
      </div>

      <template v-if="clustersSubTab === CLUSTERS_SUB_TAB.CLUSTERS && canReadClusters">
        <FilterToolbar v-model:search="search" search-placeholder="Search clusters..." />
        <ClustersInventoryTable
          :rows="filteredClusters"
          :host-names-by-id="hostNamesById"
          :loading="initialLoading"
          :error="errorMessage"
          :testing-cluster-id="testingClusterId"
          :is-admin="auth.isAdmin"
          :is-operator-or-higher="auth.isOperatorOrHigher"
          @retry="loadInventory"
          @create="openCreateClusterModal"
          @test="void handleTestCluster($event)"
          @edit="openEditClusterModal($event)"
          @delete="void handleDeleteCluster($event)"
        />
      </template>

      <PgHaTab
        v-else-if="clustersSubTab === CLUSTERS_SUB_TAB.PG_HA && canReadPgHa"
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
        v-else-if="clustersSubTab === CLUSTERS_SUB_TAB.DOCTOR && canReadDoctor"
        ref="doctorTabRef"
        :hosts="hosts"
        :clusters="clusters"
        :is-admin="auth.isAdmin"
        :is-operator-or-higher="auth.isOperatorOrHigher"
        :workspace-id="auth.workspaceId"
        @open-rescue="openRescueWorkbench"
        @remediate="openRemediateModal($event.host, $event.target)"
      />
    </template>

    <!-- 3. SECURITY, CERTIFICATES & DRIFT VIEW -->
    <ConfigDriftTab
      v-else-if="activeTab === HOSTS_TAB.DRIFT && canReadHosts"
      ref="driftTabRef"
      :hosts="hosts"
      :clusters="clusters"
      :is-admin="auth.isAdmin"
      :is-operator-or-higher="auth.isOperatorOrHigher"
      :require-four-eyes="requireFourEyes"
      :workspace-id="auth.workspaceId"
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
    <NodeCockpitDrawer
      ref="cockpitDrawerRef"
      :open="Boolean(cockpitHost)"
      :host="cockpitHost"
      :initial-tab="cockpitTab"
      :is-admin="auth.isAdmin"
      :is-operator-or-higher="auth.isOperatorOrHigher"
      :require-four-eyes="requireFourEyes"
      :workspace-id="auth.workspaceId"
      @close="cockpitHost = null"
      @tab-change="cockpitTab = $event"
      @open-pty="handleOpenPty"
      @toggle-drain="handleDrainHost"
      @rotate-token="rotateTokenHost = $event; cockpitHost = null"
      @remediate="cockpitHost && openRemediateModal(cockpitHost, $event)"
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
    <K8sRemediateModal :open="Boolean(remediateTarget)" :host="activeRemediateHost" :target="remediateTarget" :require-four-eyes="requireFourEyes" @close="remediateTarget = null; remediateHost = null" @completed="loadInventory" @re-inspect="cockpitDrawerRef?.reInspectRescue(); rescueDrawerRef?.inspectHealth()" />
    <RotateHostTokenModal :open="Boolean(rotateTokenHost)" :host="rotateTokenHost" :require-four-eyes="requireFourEyes" @close="rotateTokenHost = null" @rotated="loadInventory" />
  </div>
</template>

<style scoped>
.notice-banner { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 8px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-online-bg); border: 1px solid var(--border-whisper); font-size: var(--text-caption); }
.legacy-deep-link-bar { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; padding: 8px 12px; border-radius: var(--rounded-md); background-color: var(--surface-1); border: 1px solid var(--color-border-subtle); font-size: var(--text-caption); color: var(--text-secondary); }
.clusters-subbar { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.err-copy { flex: 1; }
.hosts-faceted-layout { display: grid; grid-template-columns: 224px minmax(0, 1fr); gap: 16px; align-items: start; min-width: 0; }
.hosts-faceted-main { min-width: 0; }
@media (max-width: 1023.98px) {
  .hosts-faceted-layout { grid-template-columns: minmax(0, 1fr); gap: 12px; }
}
@media (max-width: 767.98px) {
  :deep(.filter-toolbar .segmented-btn) {
    min-height: 44px;
    height: auto;
  }
}
</style>
