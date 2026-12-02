<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { apiClient, requireWorkspaceId } from '@/api/client';
import {
  deleteCluster,
  deleteHost,
  drainHost,
  listClusters,
  listHosts,
  testCluster,
  type ClusterSummaryDto,
  type HostSummaryDto,
} from '@/api/hosts';
import { getWorkspaceSettings } from '@/api/settings';
import {
  fetchOverviewMetrics,
  type NodeMetricsSummary,
  type OverviewMetricsResponse,
} from '@/api/telemetry';
import { useAuthStore } from '@/stores/authStore';
import { useAppStore } from '@/stores/appStore';
import { useTerminalStore } from '@/stores/terminalStore';
import PageHeader from '@/components/common/PageHeader.vue';
import CompactSummaryStrip, { type SummaryStripItem } from '@/components/common/CompactSummaryStrip.vue';
import UnderlineTabs from '@/components/common/UnderlineTabs.vue';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import EnrollAgentModal from '@/components/hosts/EnrollAgentModal.vue';
import ClusterModal from '@/components/hosts/ClusterModal.vue';
import HostDetailDrawer from '@/components/hosts/HostDetailDrawer.vue';
import ConfigDriftTab from '@/components/hosts/ConfigDriftTab.vue';
import RotateHostTokenModal from '@/components/hosts/RotateHostTokenModal.vue';
import {
  buildWsUrl,
  clusterAuthModeLabel,
  clusterConnectionModeLabel,
  clusterKindLabel,
  computeRatioPct,
  formatMemoryPair,
  formatPct,
  formatRelativeTime,
  formatRttMs,
  runtimeBadgeClass,
  runtimeLabel,
} from '@/utils/format';

type HostsWorkbench = 'inventory' | 'drift';

const route = useRoute();
const router = useRouter();
const auth = useAuthStore();
const app = useAppStore();
const terminalStore = useTerminalStore();

const workbench = ref<HostsWorkbench>(route.query.tab === 'drift' ? 'drift' : 'inventory');
const activeTab = ref<string>(route.query.tab === 'clusters' ? 'clusters' : 'hosts');
const driftTabRef = ref<InstanceType<typeof ConfigDriftTab> | null>(null);
const rotateTokenHost = ref<HostSummaryDto | null>(null);
const hosts = ref<HostSummaryDto[]>([]);
const clusters = ref<ClusterSummaryDto[]>([]);
const overview = ref<OverviewMetricsResponse | null>(null);
const loading = ref(true);
const actionNotice = ref<string | null>(null);
const errorMessage = ref<string | null>(null);
const search = ref('');
const runtimeFilter = ref('all');
const statusFilter = ref('all');
const viewMode = ref<'table' | 'cards'>('table');
const enrollModalOpen = ref(false);
const clusterModalOpen = ref(false);
const editingCluster = ref<ClusterSummaryDto | null>(null);
const requireFourEyes = ref(false);
const detailHost = ref<HostSummaryDto | null>(null);
const openingPtyHostId = ref<string | null>(null);
const testingClusterId = ref<string | null>(null);

let controller: AbortController | null = null;
let loadEpoch = 0;

const asHost = (row: Record<string, unknown>): HostSummaryDto => row as unknown as HostSummaryDto;
const asCluster = (row: Record<string, unknown>): ClusterSummaryDto => row as unknown as ClusterSummaryDto;

watch(
  () => route.query.tab,
  (q) => {
    workbench.value = q === 'drift' ? 'drift' : 'inventory';
    if (q === 'hosts' || q === 'clusters') activeTab.value = q;
  },
);

async function selectWorkbench(next: HostsWorkbench): Promise<void> {
  workbench.value = next;
  const targetTab = next === 'drift' ? 'drift' : 'inventory';
  if (route.query.tab !== targetTab) {
    await router.replace({ query: { ...route.query, tab: targetTab } });
  }
}

watch(
  () => route.query.enroll,
  (q) => {
    if (q === '1' && auth.isAdmin) {
      activeTab.value = 'hosts';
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

const filteredHosts = computed(() => {
  const q = search.value.trim().toLowerCase();
  return hosts.value.filter((h) => {
    if (runtimeFilter.value !== 'all' && h.runtime_kind !== runtimeFilter.value) return false;
    if (statusFilter.value !== 'all' && h.status !== statusFilter.value) return false;
    return !q || h.hostname.toLowerCase().includes(q) || (h.os_arch ?? '').toLowerCase().includes(q);
  });
});

const filteredClusters = computed(() => {
  const q = search.value.trim().toLowerCase();
  return clusters.value.filter(
    (c) => !q || c.name.toLowerCase().includes(q) || (c.api_endpoint ?? '').toLowerCase().includes(q),
  );
});

const avgRttMs = computed(() => {
  const valid = hosts.value
    .filter((h) => h.status !== 'offline' && typeof h.tunnel_rtt_ms === 'number')
    .map((h) => h.tunnel_rtt_ms as number);
  return valid.length === 0 ? null : Math.round(valid.reduce((a, b) => a + b, 0) / valid.length);
});

const summaryItems = computed<SummaryStripItem[]>(() => {
  const online = hosts.value.filter((h) => h.status === 'online').length;
  const total = hosts.value.length;
  const memPct = computeRatioPct(overview.value?.total_mem_used_bytes, overview.value?.total_mem_total_bytes);
  return [
    { key: 'hosts', label: 'Hosts Online', value: `${online} / ${total}`, tone: total === 0 ? 'neutral' : online === total ? 'success' : 'warning' },
    { key: 'rtt', label: 'Avg Tunnel RTT', value: formatRttMs(avgRttMs.value), tone: 'neutral' },
    { key: 'cpu', label: 'Fleet CPU', value: formatPct(overview.value?.avg_cpu_pct), tone: 'neutral' },
    { key: 'mem', label: 'Fleet Memory', value: formatPct(memPct), tone: 'neutral' },
    { key: 'clusters', label: 'Clusters', value: clusters.value.length, tone: 'neutral' },
  ];
});

const tabs = computed(() => [
  { id: 'hosts', label: 'Linux & Agent Nodes', count: hosts.value.length },
  { id: 'clusters', label: 'Kubernetes & Swarm Clusters', count: clusters.value.length },
]);

const hostColumns: TableColumn[] = [
  { key: 'host', label: 'Host / Agent' },
  { key: 'tunnel', label: 'Tunnel Endpoint' },
  { key: 'status', label: 'Status' },
  { key: 'runtime', label: 'Runtime' },
  { key: 'resources', label: 'CPU / Mem', mono: true },
  { key: 'rtt', label: 'RTT / Checked', mono: true },
  { key: 'actions', label: 'Actions', align: 'right' },
];

const clusterColumns: TableColumn[] = [
  { key: 'name', label: 'Cluster Name' },
  { key: 'kind', label: 'Kind' },
  { key: 'transport', label: 'Transport' },
  { key: 'api_endpoint', label: 'API Endpoint', mono: true },
  { key: 'status', label: 'Status' },
  { key: 'checked_at', label: 'Checked At', mono: true },
  { key: 'actions', label: 'Actions', align: 'right' },
];

const hostNamesById = computed(() => {
  const map = new Map<string, string>();
  for (const h of hosts.value) map.set(h.id, h.hostname);
  return map;
});

function relayLabelForCluster(c: ClusterSummaryDto): string | null {
  if ((c.connection_mode ?? 'direct') !== 'agent_tunnel') return null;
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

function formatHostCpuMem(host: HostSummaryDto): string {
  if (host.status === 'offline') return '--';
  const m = metricsByNode.value.get(host.id);
  if (!m || m.cpu_pct === null) return '--';
  return `${formatPct(m.cpu_pct)} · ${formatMemoryPair(m.mem_used_bytes, m.mem_total_bytes)}`;
}

function ptyDisabledTooltip(host: HostSummaryDto): string | undefined {
  if (!host.host_shell_enabled) return 'Host PTY disabled on node (AGENT_ENABLE_HOST_SHELL=false)';
  return auth.isAdmin ? undefined : 'Admin role required for Host PTY';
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
    if ((err as { name?: string }).name === 'AbortError' || epoch !== loadEpoch) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to load hosts and clusters.';
  } finally {
    if (epoch === loadEpoch) {
      loading.value = false;
    }
  }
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

async function handleOpenPty(host: HostSummaryDto): Promise<void> {
  if (!host.host_shell_enabled || !auth.isAdmin || openingPtyHostId.value === host.id) {
    return;
  }
  openingPtyHostId.value = host.id;
  try {
    await runStepUp(`Open Host PTY (${host.hostname})`, 'host.pty', host.id, async (token) => {
      const workspaceId = requireWorkspaceId(auth.workspaceId);
      const ticket = await apiClient.getWsTicket('pty', host.id, token);
      const params = new URLSearchParams({
        workspace_id: workspaceId,
        cols: '120',
        rows: '36',
      });
      terminalStore.openSession({
        id: `pty:${host.id}`,
        kind: 'pty',
        title: `PTY ${host.hostname}`,
        subtitle: `${runtimeLabel(host.runtime_kind)} · 30m max`,
        wsUrl: buildWsUrl(`/api/v1/hosts/${encodeURIComponent(host.id)}/pty?${params.toString()}`),
        ticket,
        defaultTimeoutSecs: 30 * 60,
        idleResetOnActivity: false,
      });
      detailHost.value = null;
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

watch(
  () => auth.workspaceId,
  (nextWs, prevWs) => {
    if (!nextWs || nextWs === prevWs) return;
    loadEpoch += 1;
    controller?.abort();
    hosts.value = [];
    clusters.value = [];
    overview.value = null;
    requireFourEyes.value = false;
    actionNotice.value = null;
    errorMessage.value = null;
    enrollModalOpen.value = false;
    clusterModalOpen.value = false;
    editingCluster.value = null;
    detailHost.value = null;
    rotateTokenHost.value = null;
    void loadInventory();
  },
);

onMounted(() => void loadInventory());
onUnmounted(() => {
  loadEpoch += 1;
  controller?.abort();
});
</script>

<template>
  <div class="view-container">
    <PageHeader title="Nodes & Clusters" description="Zero-SSH outbound tunnel agents, Linux hosts, and registered Kubernetes / Swarm clusters.">
      <template #actions>
        <button v-if="workbench === 'inventory' && auth.isAdmin && activeTab === 'hosts'" type="button" class="btn btn-primary btn-sm" @click="enrollModalOpen = true">
          <BaseIcon name="plus" :size="14" /><span>Enroll Host</span>
        </button>
        <button v-if="workbench === 'inventory' && auth.isAdmin && activeTab === 'clusters'" type="button" class="btn btn-primary btn-sm" data-testid="open-register-cluster-btn" @click="openCreateClusterModal">
          <BaseIcon name="plus" :size="14" /><span>Register Cluster</span>
        </button>
        <button
          type="button"
          class="btn btn-secondary btn-sm"
          :disabled="workbench === 'inventory' && loading"
          @click="workbench === 'inventory' ? loadInventory() : driftTabRef?.loadDrift()"
        >
          <span v-if="workbench === 'inventory' && loading" class="spinner" aria-hidden="true" /><BaseIcon v-else name="refresh" :size="14" /><span>Refresh</span>
        </button>
      </template>
    </PageHeader>

    <div class="workbench-nav-row">
      <div class="segmented-control" role="group" aria-label="Hosts Workbench">
        <button
          type="button"
          class="segmented-btn"
          :class="{ 'is-active': workbench === 'inventory' }"
          :aria-pressed="workbench === 'inventory'"
          data-testid="hosts-view-inventory"
          @click="selectWorkbench('inventory')"
        >
          Nodes &amp; Clusters
        </button>
        <button
          type="button"
          class="segmented-btn"
          :class="{ 'is-active': workbench === 'drift' }"
          :aria-pressed="workbench === 'drift'"
          data-testid="hosts-view-drift"
          @click="selectWorkbench('drift')"
        >
          Baseline Drift
        </button>
      </div>
    </div>

    <template v-if="workbench === 'inventory'">
      <div v-if="actionNotice" class="notice-banner" role="status">
        <span>{{ actionNotice }}</span>
        <button type="button" class="btn btn-ghost btn-xs" @click="actionNotice = null">Dismiss</button>
      </div>

      <div v-if="errorMessage" class="alert-banner" role="alert">
        <BaseIcon name="alert-circle" :size="16" /><span class="err-copy">{{ errorMessage }}</span>
        <button type="button" class="btn btn-secondary btn-xs" @click="loadInventory">Retry</button>
      </div>

      <CompactSummaryStrip :items="summaryItems" />
      <UnderlineTabs v-model="activeTab" :tabs="tabs" query-param="tab" sync-url />

      <FilterToolbar v-model:search="search" v-model:view-mode="viewMode" :search-placeholder="activeTab === 'hosts' ? 'Search hosts...' : 'Search clusters...'" :show-view-toggle="activeTab === 'hosts'">
        <template v-if="activeTab === 'hosts'" #filters>
          <select v-model="runtimeFilter" class="select select-sm filter-sel" aria-label="Runtime filter">
            <option value="all">All Runtimes</option>
            <option value="bare_metal">Linux</option>
            <option value="docker">Docker</option>
            <option value="docker_swarm">Swarm</option>
            <option value="kubernetes">Kubernetes</option>
          </select>
          <select v-model="statusFilter" class="select select-sm filter-sel" aria-label="Status filter">
            <option value="all">All Statuses</option>
            <option value="online">Online</option>
            <option value="degraded">Degraded</option>
            <option value="offline">Offline</option>
          </select>
        </template>
      </FilterToolbar>

      <OperationalTable v-if="activeTab === 'hosts'" :columns="hostColumns" :rows="(filteredHosts as unknown as Record<string, unknown>[])" :loading="loading" :error="errorMessage" :view-mode="viewMode" empty-title="No hosts enrolled" empty-description="Issue an agent enrollment token to connect an outbound WSS node." @retry="loadInventory">
        <template #empty-actions>
          <button v-if="auth.isAdmin" type="button" class="btn btn-secondary btn-sm" @click="enrollModalOpen = true">Enroll Host</button>
          <button v-if="search || runtimeFilter !== 'all' || statusFilter !== 'all'" type="button" class="btn btn-secondary btn-sm" @click="search = ''; runtimeFilter = 'all'; statusFilter = 'all'">Clear Filters</button>
        </template>
        <template #cell-host="{ row }">
          <div class="host-cell">
            <span class="font-semibold">{{ asHost(row).hostname }}</span>
            <span class="sub-caption font-mono">{{ asHost(row).os_arch ?? '--' }} · {{ asHost(row).agent_version ?? '--' }}</span>
          </div>
        </template>
        <template #cell-tunnel>
          <div class="tunnel-cell"><span>Outbound WSS</span><span class="badge badge-neutral font-mono">127.0.0.1:9100</span></div>
        </template>
        <template #cell-status="{ row }"><StatusDot :status="asHost(row).status" /></template>
        <template #cell-runtime="{ row }">
          <span class="badge font-mono" :class="runtimeBadgeClass(asHost(row).runtime_kind)">{{ runtimeLabel(asHost(row).runtime_kind) }}</span>
        </template>
        <template #cell-resources="{ row }">{{ formatHostCpuMem(asHost(row)) }}</template>
        <template #cell-rtt="{ row }">
          {{ asHost(row).status === 'offline' ? '--' : `${formatRttMs(asHost(row).tunnel_rtt_ms)} · ${formatRelativeTime(asHost(row).checked_at)}` }}
        </template>
        <template #cell-actions="{ row }">
          <div class="row-actions">
            <button type="button" class="btn btn-secondary btn-xs" @click="detailHost = asHost(row)">Inspect</button>
            <button v-if="auth.isAdmin" type="button" class="btn btn-secondary btn-xs" data-testid="host-rotate-token-btn" @click="rotateTokenHost = asHost(row)">Rotate Token</button>
            <button type="button" class="btn btn-secondary btn-xs" data-testid="host-pty-btn" :disabled="Boolean(ptyDisabledTooltip(asHost(row)))" :title="ptyDisabledTooltip(asHost(row))" @click="handleOpenPty(asHost(row))">Host PTY</button>
            <button v-if="auth.isOperatorOrHigher" type="button" class="btn btn-secondary btn-xs" data-testid="host-drain-btn" @click="handleDrainHost(asHost(row))">Drain Node</button>
            <button v-if="auth.isAdmin" type="button" class="btn btn-danger btn-xs" data-testid="host-delete-btn" @click="handleDeleteHost(asHost(row))">Delete</button>
          </div>
        </template>
        <template #mobile-card="{ row }">
          <div class="m-head"><span class="font-semibold truncate">{{ asHost(row).hostname }}</span><StatusDot :status="asHost(row).status" /></div>
          <div class="m-meta font-mono"><span>{{ runtimeLabel(asHost(row).runtime_kind) }}</span><span>{{ formatHostCpuMem(asHost(row)) }}</span></div>
          <div class="row-actions">
            <button type="button" class="btn btn-secondary btn-xs" @click="detailHost = asHost(row)">Inspect</button>
            <button v-if="auth.isAdmin" type="button" class="btn btn-secondary btn-xs" @click="rotateTokenHost = asHost(row)">Rotate Token</button>
            <button type="button" class="btn btn-secondary btn-xs" :disabled="Boolean(ptyDisabledTooltip(asHost(row)))" :title="ptyDisabledTooltip(asHost(row))" @click="handleOpenPty(asHost(row))">Host PTY</button>
            <button v-if="auth.isOperatorOrHigher" type="button" class="btn btn-secondary btn-xs" @click="handleDrainHost(asHost(row))">Drain</button>
          </div>
        </template>
      </OperationalTable>

      <OperationalTable v-else :columns="clusterColumns" :rows="(filteredClusters as unknown as Record<string, unknown>[])" :loading="loading" :error="errorMessage" empty-title="No clusters registered" empty-description="Register a LAN Kubernetes (:6443) or Docker Swarm cluster." @retry="loadInventory">
        <template #empty-actions>
          <button v-if="auth.isAdmin" type="button" class="btn btn-secondary btn-sm" @click="openCreateClusterModal">Register Cluster</button>
        </template>
        <template #cell-name="{ row }">
          <div class="host-cell">
            <span class="font-semibold">{{ asCluster(row).name }}</span>
            <span v-if="asCluster(row).kind === 'kubernetes'" class="sub-caption font-mono">
              {{ clusterAuthModeLabel(asCluster(row).auth_mode) }}
            </span>
          </div>
        </template>
        <template #cell-kind="{ row }">
          <span class="badge font-mono" :class="runtimeBadgeClass(asCluster(row).kind)">{{ clusterKindLabel(asCluster(row).kind) }}</span>
        </template>
        <template #cell-transport="{ row }">
          <div class="tunnel-cell">
            <span
              class="badge font-mono"
              :class="(asCluster(row).connection_mode ?? 'direct') === 'agent_tunnel' ? 'badge-agent' : 'transport-direct'"
            >
              {{ clusterConnectionModeLabel(asCluster(row).connection_mode) }}
            </span>
            <span v-if="relayLabelForCluster(asCluster(row))" class="sub-caption font-mono">
              {{ relayLabelForCluster(asCluster(row)) }}
            </span>
          </div>
        </template>
        <template #cell-api_endpoint="{ row }">{{ asCluster(row).api_endpoint ?? '--' }}</template>
        <template #cell-status="{ row }"><StatusDot :status="asCluster(row).status" /></template>
        <template #cell-checked_at="{ row }">{{ formatRelativeTime(asCluster(row).checked_at) }}</template>
        <template #cell-actions="{ row }">
          <div class="row-actions">
            <button v-if="auth.isOperatorOrHigher" type="button" class="btn btn-secondary btn-xs" :disabled="testingClusterId === asCluster(row).id" @click="handleTestCluster(asCluster(row))">Test Connection</button>
            <button v-if="auth.isAdmin" type="button" class="btn btn-secondary btn-xs" data-testid="cluster-edit-btn" @click="openEditClusterModal(asCluster(row))">Edit Cluster</button>
            <button v-if="auth.isAdmin" type="button" class="btn btn-danger btn-xs" data-testid="cluster-delete-btn" @click="handleDeleteCluster(asCluster(row))">Delete Cluster</button>
          </div>
        </template>
        <template #mobile-card="{ row }">
          <div class="m-head"><span class="font-semibold truncate">{{ asCluster(row).name }}</span><StatusDot :status="asCluster(row).status" /></div>
          <div class="m-meta font-mono">
            <span>{{ clusterKindLabel(asCluster(row).kind) }}</span>
            <span>{{ clusterConnectionModeLabel(asCluster(row).connection_mode) }}</span>
            <span v-if="relayLabelForCluster(asCluster(row))">{{ relayLabelForCluster(asCluster(row)) }}</span>
          </div>
          <div class="sub-caption font-mono truncate">{{ asCluster(row).api_endpoint ?? '--' }}</div>
          <div class="row-actions">
            <button v-if="auth.isOperatorOrHigher" type="button" class="btn btn-secondary btn-xs" :disabled="testingClusterId === asCluster(row).id" @click="handleTestCluster(asCluster(row))">Test</button>
            <button v-if="auth.isAdmin" type="button" class="btn btn-secondary btn-xs" @click="openEditClusterModal(asCluster(row))">Edit</button>
            <button v-if="auth.isAdmin" type="button" class="btn btn-danger btn-xs" @click="handleDeleteCluster(asCluster(row))">Delete</button>
          </div>
        </template>
      </OperationalTable>
    </template>

    <ConfigDriftTab
      v-else
      ref="driftTabRef"
      :hosts="hosts"
      :clusters="clusters"
      :is-admin="auth.isAdmin"
      :is-operator-or-higher="auth.isOperatorOrHigher"
      :require-four-eyes="requireFourEyes"
      :workspace-id="auth.workspaceId"
    />

    <EnrollAgentModal :open="enrollModalOpen" :clusters="clusters" @close="enrollModalOpen = false" @enrolled="loadInventory" />
    <ClusterModal
      :open="clusterModalOpen"
      :hosts="hosts"
      :cluster="editingCluster"
      :require-four-eyes="requireFourEyes"
      @close="clusterModalOpen = false; editingCluster = null"
      @saved="loadInventory"
    />
    <HostDetailDrawer
      :open="Boolean(detailHost)"
      :host="detailHost"
      :is-admin="auth.isAdmin"
      :is-operator-or-higher="auth.isOperatorOrHigher"
      @close="detailHost = null"
      @open-pty="handleOpenPty"
      @drain="handleDrainHost"
      @rotate-token="rotateTokenHost = $event; detailHost = null"
    />
    <RotateHostTokenModal
      :open="Boolean(rotateTokenHost)"
      :host="rotateTokenHost"
      :require-four-eyes="requireFourEyes"
      @close="rotateTokenHost = null"
      @rotated="loadInventory"
    />
  </div>
</template>

<style scoped>
.workbench-nav-row { display: flex; align-items: center; justify-content: flex-start; min-width: 0; }
.notice-banner { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 8px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.err-copy { flex: 1; }
.filter-sel { width: auto; min-width: 130px; }
.host-cell, .tunnel-cell { display: flex; flex-direction: column; gap: 2px; }
.transport-direct { background-color: var(--surface-1); border-color: var(--color-border-strong); color: var(--text-secondary); }
.sub-caption { font-size: 11px; color: var(--text-muted); }
.row-actions { display: inline-flex; align-items: center; gap: 6px; justify-content: flex-end; flex-wrap: wrap; }
.m-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.m-meta { display: flex; flex-wrap: wrap; gap: 8px 12px; font-size: var(--text-caption); color: var(--text-secondary); }
</style>
