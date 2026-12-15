<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { listAlertRules } from '@/api/alerts';
import { listBackupPolicies } from '@/api/backups';
import { CAPABILITY } from '@/api/iam';
import { isDashboardTimeRange } from '@/api/observabilityDash';
import { getWorkspaceSettings } from '@/api/settings';
import {
  fetchNodeMetricsSeries,
  fetchOverviewMetrics,
  fetchReadinessSnapshot,
  getFleetMetrics,
  type ControlPlaneMetricsSnapshot,
  type FleetMetricsSeriesResponse,
  type FleetTopNodesDto,
  type MetricsRange,
  type NodeMetricPoint,
  type NodeMetricsSummary,
  type OverviewMetricsResponse,
} from '@/api/telemetry';
import { listWorkloads, type WorkloadSummary } from '@/api/workloads';
import { useSwrQuery } from '@/composables/useSwrQuery';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import PageHeader from '@/components/common/PageHeader.vue';
import TimeRangeBar from '@/components/common/TimeRangeBar.vue';
import KpiTelemetryRibbon, {
  type KpiRibbonItem,
} from '@/components/common/KpiTelemetryRibbon.vue';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import MetricBar from '@/components/common/MetricBar.vue';
import DiscoveredInfraBanner, {
  type OpenCockpitRequest,
} from '@/components/hosts/DiscoveredInfraBanner.vue';
import OnboardingChecklistCard from '@/components/overview/OnboardingChecklistCard.vue';
import SaturationTrendsCanvas from '@/components/overview/SaturationTrendsCanvas.vue';
import FleetHostMapCard from '@/components/overview/FleetHostMapCard.vue';
import DatadogTopNCard from '@/components/overview/DatadogTopNCard.vue';
import NodeDiagnosticsDrawer from '@/components/overview/NodeDiagnosticsDrawer.vue';
import {
  computeRatioPct,
  formatMemoryPair,
  formatPct,
  formatRttMs,
  formatTimeHms,
  isAbortError,
  runtimeBadgeClass,
  runtimeLabel,
} from '@/utils/format';

const NODE_STATE = {
  ALL: 'all',
  ONLINE: 'online',
  DEGRADED: 'degraded',
  OFFLINE: 'offline',
  UNHEALTHY: 'unhealthy',
} as const;

const RUNTIME_FILTER = {
  ALL: 'all',
  BARE_METAL: 'bare_metal',
  DOCKER: 'docker',
  DOCKER_SWARM: 'docker_swarm',
  KUBERNETES: 'kubernetes',
} as const;

const SERIES_SCOPE = {
  ALL: 'all',
} as const;

const LIVE_POLL_INTERVAL_MS = 10_000;
const OVERVIEW_SYNC_SCOPE = 'overview';
const WORKLOAD_RUNNING_STATES = new Set(['ready', 'running', 'available', 'active']);

type RuntimeFilter = (typeof RUNTIME_FILTER)[keyof typeof RUNTIME_FILTER];
type StatusFilter = typeof NODE_STATE.ALL | typeof NODE_STATE.UNHEALTHY | typeof NODE_STATE.ONLINE;

type OverviewNodeRow = NodeMetricsSummary & {
  mem_pct: number | null;
  disk_pct: number | null;
};

interface OverviewBundle {
  overview: OverviewMetricsResponse;
  workloads: WorkloadSummary[];
  openAlerts: number;
  promSnap: ControlPlaneMetricsSnapshot | null;
  hasAlertRuleOrChannel: boolean;
  hasBackupPolicy: boolean;
  lastSyncIso: string;
}

interface SeriesBundle {
  points: NodeMetricPoint[];
  fleetSeries: FleetMetricsSeriesResponse | null;
}

const route = useRoute();
const router = useRouter();
const app = useAppStore();
const auth = useAuthStore();

const selectedRange = ref<MetricsRange>(
  isDashboardTimeRange(route.query.range) ? route.query.range : '15m',
);
const isLivePolling = ref<boolean>(true);
const selectedSeriesNodeId = ref<string>(SERIES_SCOPE.ALL);
const search = ref('');
const runtimeFilter = ref<RuntimeFilter>(RUNTIME_FILTER.ALL);
const statusFilter = ref<StatusFilter>(NODE_STATE.ALL);
const viewMode = ref<'table' | 'cards'>('table');
const selectedNode = ref<NodeMetricsSummary | null>(null);
const cachedTopNodes = ref<FleetTopNodesDto | null>(null);

let forceIncidentsNext = false;

const swrRefreshMs = computed(() => (isLivePolling.value ? LIVE_POLL_INTERVAL_MS : 0));

const overviewQuery = useSwrQuery<OverviewBundle>(
  'overview:summary',
  async (signal) => {
    const forceIncidents = forceIncidentsNext;
    forceIncidentsNext = false;
    const canReadHosts = auth.can(CAPABILITY.HOSTS_READ);
    const canReadWorkloads = auth.canAny([CAPABILITY.DOCKER_READ, CAPABILITY.K8S_READ]);
    const canReadAlerts = auth.can(CAPABILITY.ALERTS_READ);
    const canReadBackups = auth.can(CAPABILITY.BACKUPS_READ);
    const canReadSettings = auth.can(CAPABILITY.SETTINGS_MANAGE);
    const [ovRes, wlRes, openIncidentsList, prom, rulesRes, policiesRes, settingsRes] =
      await Promise.all([
        canReadHosts
          ? fetchOverviewMetrics(signal)
          : Promise.resolve({
              data: {
                total_nodes: 0,
                online_nodes: 0,
                degraded_nodes: 0,
                offline_nodes: 0,
                avg_cpu_pct: null,
                total_mem_used_bytes: 0,
                total_mem_total_bytes: 0,
                checked_at: new Date().toISOString(),
                nodes: [],
              } as OverviewMetricsResponse,
            }),
        canReadWorkloads
          ? listWorkloads({ limit: 100 }, signal).catch(() => null)
          : Promise.resolve(null),
        canReadAlerts
          ? app.refreshOpenIncidents({ force: forceIncidents, signal }).catch(() => [])
          : Promise.resolve([]),
        fetchReadinessSnapshot(signal),
        auth.isOperatorOrHigher && canReadAlerts
          ? listAlertRules({ limit: 1 }, signal).catch(() => null)
          : Promise.resolve(null),
        auth.isOperatorOrHigher && canReadBackups
          ? listBackupPolicies({ limit: 1 }, signal).catch(() => null)
          : Promise.resolve(null),
        auth.isAdmin && canReadSettings
          ? getWorkspaceSettings(signal).catch(() => null)
          : Promise.resolve(null),
      ]);

    const hasRules = Boolean(rulesRes && Array.isArray(rulesRes.data) && rulesRes.data.length > 0);
    const settingsDto =
      settingsRes?.data && typeof settingsRes.data === 'object' && !Array.isArray(settingsRes.data)
        ? settingsRes.data
        : null;
    const hasChannel = Boolean(
      settingsDto?.webhook_url?.trim() || settingsDto?.telegram_chat_id?.trim(),
    );
    return {
      overview: ovRes.data,
      workloads: wlRes?.data?.items ?? [],
      openAlerts: openIncidentsList.length,
      promSnap: prom,
      hasAlertRuleOrChannel: hasRules || hasChannel,
      hasBackupPolicy: Boolean(
        policiesRes && Array.isArray(policiesRes.data) && policiesRes.data.length > 0,
      ),
      lastSyncIso: ovRes.data.checked_at ?? new Date().toISOString(),
    };
  },
  {
    staleTimeMs: 0,
    refreshIntervalMs: swrRefreshMs,
  },
);

const overview = computed<OverviewMetricsResponse | null>(
  () => overviewQuery.data.value?.overview ?? null,
);
const workloads = computed<WorkloadSummary[]>(() => overviewQuery.data.value?.workloads ?? []);
const promSnap = computed<ControlPlaneMetricsSnapshot | null>(
  () => overviewQuery.data.value?.promSnap ?? null,
);
const openAlerts = computed<number>(() => overviewQuery.data.value?.openAlerts ?? 0);
const hasAlertRuleOrChannel = computed<boolean>(
  () => overviewQuery.data.value?.hasAlertRuleOrChannel ?? false,
);
const hasBackupPolicy = computed<boolean>(
  () => overviewQuery.data.value?.hasBackupPolicy ?? false,
);
const onboardingReady = computed<boolean>(() => Boolean(overviewQuery.data.value));
const lastSyncIso = computed<string | null>(
  () => overviewQuery.data.value?.lastSyncIso ?? null,
);

const nodes = computed<NodeMetricsSummary[]>(() => overview.value?.nodes ?? []);
const onlineNodes = computed<NodeMetricsSummary[]>(() =>
  nodes.value.filter((n) => n.status !== NODE_STATE.OFFLINE),
);

watch(onlineNodes, (available) => {
  if (
    selectedSeriesNodeId.value !== SERIES_SCOPE.ALL &&
    !available.some((n) => n.node_id === selectedSeriesNodeId.value)
  ) {
    selectedSeriesNodeId.value = SERIES_SCOPE.ALL;
  }
});

const seriesQueryKey = computed<string | null>(() => {
  if (!overview.value) return null;
  return `overview:series:${selectedRange.value}:${selectedSeriesNodeId.value}`;
});

const seriesQuery = useSwrQuery<SeriesBundle>(
  seriesQueryKey,
  async (signal) => {
    const availableOnline = onlineNodes.value;
    if (availableOnline.length === 0) {
      return { points: [], fleetSeries: null };
    }
    if (selectedSeriesNodeId.value === SERIES_SCOPE.ALL) {
      const fleetRes = await getFleetMetrics(
        selectedRange.value,
        signal,
        availableOnline.map((n) => n.node_id),
      ).catch((err) => {
        if (isAbortError(err)) throw err;
        return null;
      });
      const fleetData = fleetRes?.data ?? null;
      if (fleetData?.top_nodes) {
        cachedTopNodes.value = fleetData.top_nodes;
      }
      return {
        points: fleetData?.points ?? [],
        fleetSeries: fleetData,
      };
    }

    const ser = await fetchNodeMetricsSeries(
      selectedSeriesNodeId.value,
      selectedRange.value,
      signal,
    ).catch((err) => {
      if (isAbortError(err)) throw err;
      return null;
    });
    return {
      points: ser?.data?.points ?? [],
      fleetSeries: null,
    };
  },
  {
    staleTimeMs: 0,
    refreshIntervalMs: swrRefreshMs,
  },
);

const fleetSeries = computed<FleetMetricsSeriesResponse | null>(
  () => seriesQuery.data.value?.fleetSeries ?? null,
);
const topNodes = computed<FleetTopNodesDto | null>(
  () => fleetSeries.value?.top_nodes ?? cachedTopNodes.value,
);
const seriesPoints = computed<NodeMetricPoint[]>(() => seriesQuery.data.value?.points ?? []);

const loading = computed<boolean>(() => overviewQuery.isLoading.value && !overview.value);
const isValidating = computed<boolean>(
  () => overviewQuery.isValidating.value || seriesQuery.isValidating.value,
);
const errorMessage = computed<string | null>(() => overviewQuery.error.value?.message ?? null);
const lastUpdated = computed<string | number | null>(
  () => overviewQuery.updatedAt.value ?? lastSyncIso.value,
);

const asNode = (row: Record<string, unknown>): OverviewNodeRow =>
  row as unknown as OverviewNodeRow;

const selectedSeriesNodeName = computed<string | null>(() => {
  if (selectedSeriesNodeId.value === SERIES_SCOPE.ALL) return null;
  return onlineNodes.value.find((n) => n.node_id === selectedSeriesNodeId.value)?.hostname ?? null;
});

const saturationTitle = computed<string>(() => {
  const prefix = selectedRange.value === '15m' ? '15-Minute' : selectedRange.value.toUpperCase();
  return selectedSeriesNodeName.value
    ? `${prefix} Saturation · ${selectedSeriesNodeName.value}`
    : `${prefix} Fleet Saturation`;
});

function openInspect(node: NodeMetricsSummary): void {
  selectedNode.value = node;
}

function openNodeDrawer(nodeId: string): void {
  const existing = nodes.value.find((n) => n.node_id === nodeId);
  if (existing) {
    selectedNode.value = existing;
    return;
  }
  const allTop = topNodes.value
    ? [
        ...topNodes.value.cpu_pct,
        ...topNodes.value.mem_pct,
        ...topNodes.value.disk_pct,
        ...topNodes.value.net_bytes_sec,
      ]
    : [];
  const topHit = allTop.find((e) => e.node_id === nodeId);
  if (!topHit) return;
  selectedNode.value = {
    node_id: topHit.node_id,
    hostname: topHit.hostname,
    runtime_kind: topHit.runtime_kind,
    status: topHit.status,
    cpu_pct: null,
    mem_used_bytes: null,
    mem_total_bytes: null,
    disk_used_bytes: null,
    disk_total_bytes: null,
    net_rx_bytes_sec: null,
    net_tx_bytes_sec: null,
    load_1m: null,
    tunnel_rtt_ms: null,
    checked_at: null,
  };
}

const statusRank = (status: string): number =>
  status === NODE_STATE.OFFLINE ? 0 : status === NODE_STATE.DEGRADED ? 1 : 2;

function nodeRowMemPct(row: NodeMetricsSummary): number | null {
  return row.status === NODE_STATE.OFFLINE
    ? null
    : computeRatioPct(row.mem_used_bytes, row.mem_total_bytes);
}

function nodeRowDiskPct(row: NodeMetricsSummary): number | null {
  return row.status === NODE_STATE.OFFLINE
    ? null
    : computeRatioPct(row.disk_used_bytes, row.disk_total_bytes);
}

const sortedFilteredNodes = computed<OverviewNodeRow[]>(() => {
  const list = overview.value?.nodes ?? [];
  const q = search.value.trim().toLowerCase();
  const filtered = list.filter((n) => {
    if (runtimeFilter.value !== RUNTIME_FILTER.ALL && n.runtime_kind !== runtimeFilter.value) return false;
    if (statusFilter.value === NODE_STATE.ONLINE && n.status !== NODE_STATE.ONLINE) return false;
    if (statusFilter.value === NODE_STATE.UNHEALTHY && n.status === NODE_STATE.ONLINE) return false;
    return !q || n.hostname.toLowerCase().includes(q) || n.runtime_kind.toLowerCase().includes(q);
  });
  return [...filtered]
    .sort((a, b) => statusRank(a.status) - statusRank(b.status) || a.hostname.localeCompare(b.hostname))
    .map((n) => ({
      ...n,
      mem_pct: nodeRowMemPct(n),
      disk_pct: nodeRowDiskPct(n),
    }));
});

const avgMemoryPct = computed(() =>
  computeRatioPct(overview.value?.total_mem_used_bytes, overview.value?.total_mem_total_bytes),
);

const cpuSparkline = computed<number[]>(() =>
  seriesPoints.value
    .map((p) => p.cpu_pct)
    .filter((v): v is number => typeof v === 'number' && Number.isFinite(v)),
);

const memSparkline = computed<number[]>(() =>
  seriesPoints.value
    .map((p) => computeRatioPct(p.mem_used_bytes, p.mem_total_bytes))
    .filter((v): v is number => v !== null && Number.isFinite(v)),
);

const avgRttMs = computed(() => {
  const valid = (overview.value?.nodes ?? [])
    .filter((n) => n.status !== NODE_STATE.OFFLINE && typeof n.tunnel_rtt_ms === 'number')
    .map((n) => n.tunnel_rtt_ms as number);
  return valid.length === 0 ? null : Math.round(valid.reduce((a, b) => a + b, 0) / valid.length);
});

const runningWorkloadsCount = computed(() =>
  workloads.value.filter((w) => WORKLOAD_RUNNING_STATES.has(w.status.toLowerCase())).length,
);

const summaryItems = computed<KpiRibbonItem[]>(() => {
  const total = overview.value?.total_nodes ?? 0;
  const online = overview.value?.online_nodes ?? 0;
  const degraded = overview.value?.degraded_nodes ?? 0;
  const offline = overview.value?.offline_nodes ?? 0;
  const cpu = overview.value?.avg_cpu_pct ?? null;
  const mem = avgMemoryPct.value;
  return [
    {
      key: 'nodes',
      label: 'Nodes Online',
      value: `${online} / ${total}`,
      tone: total === 0 ? 'neutral' : online === total ? 'success' : online === 0 ? 'danger' : 'warning',
      accent: 'emerald',
      icon: 'server',
      to: '/hosts',
      subtitle: degraded > 0 || offline > 0 ? `${degraded} degraded · ${offline} offline` : undefined,
    },
    {
      key: 'workloads',
      label: 'Workloads',
      value: `${runningWorkloadsCount.value} / ${workloads.value.length}`,
      tone: 'neutral',
      accent: 'sky',
      icon: 'layers',
      to: '/workloads',
    },
    {
      key: 'cpu',
      label: 'Avg CPU',
      value: formatPct(cpu),
      tone: cpu !== null && cpu >= 80 ? 'danger' : 'neutral',
      accent: cpu !== null && cpu >= 80 ? 'rose' : 'sky',
      icon: 'cpu',
      sparkline: cpuSparkline.value,
    },
    {
      key: 'mem',
      label: 'Avg Memory',
      value: formatPct(mem),
      tone: mem !== null && mem >= 80 ? 'danger' : 'neutral',
      accent: mem !== null && mem >= 80 ? 'rose' : 'teal',
      icon: 'hard-drive',
      sparkline: memSparkline.value,
      subtitle: overview.value?.total_mem_total_bytes
        ? formatMemoryPair(overview.value.total_mem_used_bytes, overview.value.total_mem_total_bytes)
        : undefined,
    },
    {
      key: 'alerts',
      label: 'Firing Alerts',
      value: openAlerts.value,
      tone: openAlerts.value > 0 ? 'danger' : 'success',
      accent: openAlerts.value > 0 ? 'rose' : 'emerald',
      pill: openAlerts.value > 0,
      icon: 'activity',
      to: '/alerts',
    },
  ];
});

function handleOpenDiscoveryCockpit(req: OpenCockpitRequest): void {
  void router.push({
    path: '/hosts',
    query: { node: req.nodeId, cockpit: req.tab },
  });
}

const columns: TableColumn[] = [
  { key: 'hostname', label: 'Node', sortable: true },
  { key: 'runtime_kind', label: 'Runtime', sortable: true },
  { key: 'status', label: 'Status', sortable: true },
  { key: 'cpu_pct', label: 'CPU', align: 'right', mono: true, sortable: true },
  { key: 'mem_used_bytes', label: 'Memory', align: 'right', mono: true, sortable: true },
  { key: 'disk_pct', label: 'Disk', align: 'right', mono: true, sortable: true },
  { key: 'tunnel_rtt_ms', label: 'Tunnel RTT', align: 'right', mono: true, sortable: true },
  { key: 'actions', label: 'Actions', align: 'right' },
];

async function refreshNow(): Promise<void> {
  forceIncidentsNext = true;
  await Promise.all([overviewQuery.refresh(), seriesQuery.refresh()]);
}

function handleSeriesNodeChange(event: Event): void {
  selectedSeriesNodeId.value = (event.target as HTMLSelectElement).value || SERIES_SCOPE.ALL;
}

watch(
  () => auth.workspaceId,
  () => {
    cachedTopNodes.value = null;
    selectedNode.value = null;
  },
);
</script>

<template>
  <div class="view-container">
    <PageHeader title="Fleet Overview">
      <template #subtitle>
        <span class="sync-badge" :class="errorMessage ? 'is-error' : 'is-live'">
          <StatusDot :status="errorMessage ? 'offline' : 'online'" dot-only />
          <span class="sync-label">{{ errorMessage ? 'Sync Error' : 'Live' }}</span>
          <span class="sync-sep" aria-hidden="true">·</span>
          <span class="font-mono tabular-nums">Last sync {{ formatTimeHms(lastSyncIso) }}</span>
        </span>
      </template>
      <template #actions>
        <TimeRangeBar
          v-model="selectedRange"
          v-model:live="isLivePolling"
          sync-url
          :last-updated="lastUpdated"
          :loading="isValidating"
          refresh-test-id="overview-refresh-btn"
          @refresh="refreshNow"
        />
      </template>
    </PageHeader>

    <div v-if="errorMessage" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="16" />
      <span class="err-copy">{{ errorMessage }}</span>
      <button type="button" class="btn btn-secondary btn-xs" @click="refreshNow">Retry Sync</button>
    </div>

    <KpiTelemetryRibbon :items="summaryItems" aria-label="Fleet telemetry summary" />

    <DiscoveredInfraBanner
      v-if="auth.can(CAPABILITY.HOSTS_READ)"
      compact
      @open-cockpit="handleOpenDiscoveryCockpit"
      @onboarded="refreshNow"
    />

    <OnboardingChecklistCard
      v-if="auth.isOperatorOrHigher && auth.canAny([CAPABILITY.HOSTS_WRITE, CAPABILITY.ALERTS_WRITE, CAPABILITY.BACKUPS_WRITE])"
      :total-nodes="overview?.total_nodes ?? 0"
      :has-alert-rule-or-channel="hasAlertRuleOrChannel"
      :has-backup-policy="hasBackupPolicy"
      :ready="onboardingReady"
    />

    <div class="overview-observability-deck">
      <SaturationTrendsCanvas
        class="overview-trends-span"
        :points="seriesPoints"
        :connected-agents="promSnap?.agentsConnected ?? (overview?.online_nodes ?? null)"
        :tunnel-healthy="promSnap?.tunnelHubUp ?? ((overview?.online_nodes ?? 0) > 0)"
        :avg-rtt-ms="avgRttMs"
        :range="selectedRange"
        :window-label="selectedRange"
        :title="saturationTitle"
        :sync-scope="OVERVIEW_SYNC_SCOPE"
        chart-id="overview-fleet-trends"
      >
        <template #controls>
          <select
            :value="selectedSeriesNodeId"
            class="select select-sm saturation-node-select font-mono"
            aria-label="Saturation chart node scope"
            data-testid="overview-saturation-node-select"
            @change="handleSeriesNodeChange"
          >
            <option :value="SERIES_SCOPE.ALL">All Online Nodes (Fleet Avg)</option>
            <option v-for="n in onlineNodes" :key="n.node_id" :value="n.node_id">
              {{ n.hostname }}
            </option>
          </select>
        </template>
      </SaturationTrendsCanvas>
      <FleetHostMapCard :nodes="nodes" :loading="loading" @inspect="openInspect" />
      <DatadogTopNCard
        :top-nodes="topNodes"
        :loading="seriesQuery.isLoading.value && !topNodes"
        @inspect="openNodeDrawer"
      />
    </div>

    <FilterToolbar v-model:search="search" v-model:view-mode="viewMode" search-placeholder="Filter nodes by hostname..." show-view-toggle>
      <template #filters>
        <div class="segmented-control" role="group" aria-label="Runtime filter">
          <button
            v-for="rt in [
              { id: RUNTIME_FILTER.ALL, label: 'All' },
              { id: RUNTIME_FILTER.BARE_METAL, label: 'Linux' },
              { id: RUNTIME_FILTER.DOCKER, label: 'Docker' },
              { id: RUNTIME_FILTER.DOCKER_SWARM, label: 'Swarm' },
              { id: RUNTIME_FILTER.KUBERNETES, label: 'K8s' },
            ]"
            :key="rt.id"
            type="button"
            class="segmented-btn"
            :class="{ 'is-active': runtimeFilter === rt.id }"
            @click="runtimeFilter = rt.id"
          >
            {{ rt.label }}
          </button>
        </div>

        <div class="segmented-control" role="group" aria-label="Status filter">
          <button
            v-for="st in [
              { id: NODE_STATE.ALL, label: 'All' },
              { id: NODE_STATE.UNHEALTHY, label: 'Attention Needed' },
              { id: NODE_STATE.ONLINE, label: 'Online' },
            ]"
            :key="st.id"
            type="button"
            class="segmented-btn"
            :class="{ 'is-active': statusFilter === st.id }"
            @click="statusFilter = st.id as StatusFilter"
          >
            {{ st.label }}
          </button>
        </div>
      </template>
    </FilterToolbar>

    <OperationalTable
      :columns="columns"
      :rows="(sortedFilteredNodes as unknown as Record<string, unknown>[])"
      row-key="node_id"
      :loading="loading"
      :error="errorMessage"
      :view-mode="viewMode"
      clickable
      empty-title="No nodes enrolled"
      empty-description="Enroll a host to stream live telemetry."
      @row-click="selectedNode = asNode($event)"
      @retry="refreshNow"
    >
      <template #empty-actions>
        <router-link to="/hosts" class="btn btn-secondary btn-sm">Enroll First Host</router-link>
      </template>

      <template #cell-hostname="{ row }">
        <div class="node-cell">
          <span class="font-semibold">{{ asNode(row).hostname }}</span>
          <div class="sub-id-row font-mono" @click.stop>
            <span class="sub-id">{{ asNode(row).node_id.slice(0, 8) }}</span>
            <CopyButton :value="asNode(row).node_id" size="xs" aria-label="Copy node ID" />
          </div>
        </div>
      </template>

      <template #cell-runtime_kind="{ row }">
        <span class="badge font-mono" :class="runtimeBadgeClass(asNode(row).runtime_kind)">
          {{ runtimeLabel(asNode(row).runtime_kind) }}
        </span>
      </template>

      <template #cell-status="{ row }"><StatusDot :status="asNode(row).status" /></template>

      <template #cell-cpu_pct="{ row }">
        <div class="table-meter-cell">
          <MetricBar
            :value="asNode(row).status === NODE_STATE.OFFLINE ? null : asNode(row).cpu_pct"
            :label="`CPU for ${asNode(row).hostname}`"
            :segments="6"
            :show-value="false"
          />
          <span class="meter-readout font-mono tabular-nums">
            {{ asNode(row).status === NODE_STATE.OFFLINE ? '--' : formatPct(asNode(row).cpu_pct) }}
          </span>
        </div>
      </template>

      <template #cell-mem_used_bytes="{ row }">
        <div class="table-meter-cell table-meter-cell-mem">
          <MetricBar
            :value="asNode(row).mem_pct"
            :tone="(asNode(row).mem_pct ?? 0) >= 70 ? 'auto' : 'emerald'"
            :label="`Memory for ${asNode(row).hostname}`"
            :segments="6"
            :show-value="false"
          />
          <span class="meter-readout meter-readout-mem font-mono tabular-nums">
            {{ asNode(row).status === NODE_STATE.OFFLINE ? '--' : formatMemoryPair(asNode(row).mem_used_bytes, asNode(row).mem_total_bytes) }}
          </span>
        </div>
      </template>

      <template #cell-disk_pct="{ row }">
        <div class="table-meter-cell">
          <MetricBar
            :value="asNode(row).disk_pct"
            :tone="(asNode(row).disk_pct ?? 0) >= 70 ? 'auto' : 'teal'"
            :label="`Disk for ${asNode(row).hostname}`"
            :segments="6"
            :show-value="false"
          />
          <span class="meter-readout font-mono tabular-nums">{{ formatPct(asNode(row).disk_pct) }}</span>
        </div>
      </template>

      <template #cell-tunnel_rtt_ms="{ row }">
        {{ asNode(row).status === NODE_STATE.OFFLINE ? '--' : formatRttMs(asNode(row).tunnel_rtt_ms) }}
      </template>

      <template #cell-actions="{ row }">
        <div class="row-actions" @click.stop>
          <button type="button" class="btn btn-secondary btn-xs" data-testid="inspect-node" @click="selectedNode = asNode(row)">Inspect</button>
          <router-link :to="{ path: '/logs', query: { node: asNode(row).node_id } }" class="btn btn-ghost btn-xs">Logs</router-link>
        </div>
      </template>

      <template #mobile-card="{ row }">
        <div class="m-card-head">
          <div class="m-card-identity">
            <span class="font-semibold truncate">{{ asNode(row).hostname }}</span>
            <span class="badge font-mono" :class="runtimeBadgeClass(asNode(row).runtime_kind)">
              {{ runtimeLabel(asNode(row).runtime_kind) }}
            </span>
          </div>
          <StatusDot :status="asNode(row).status" />
        </div>
        <div class="m-metric-grid">
          <div class="m-metric-tile">
            <span class="m-metric-lbl font-mono">CPU</span>
            <MetricBar
              :value="asNode(row).status === NODE_STATE.OFFLINE ? null : asNode(row).cpu_pct"
              :label="`CPU for ${asNode(row).hostname}`"
              :segments="6"
              show-value
            />
          </div>
          <div class="m-metric-tile">
            <span class="m-metric-lbl font-mono">Memory</span>
            <MetricBar
              :value="asNode(row).mem_pct"
              :tone="(asNode(row).mem_pct ?? 0) >= 70 ? 'auto' : 'emerald'"
              :label="`Memory for ${asNode(row).hostname}`"
              :segments="6"
              show-value
            />
            <span v-if="asNode(row).status !== NODE_STATE.OFFLINE" class="m-metric-sub font-mono tabular-nums">
              {{ formatMemoryPair(asNode(row).mem_used_bytes, asNode(row).mem_total_bytes) }}
            </span>
          </div>
          <div class="m-metric-tile">
            <span class="m-metric-lbl font-mono">Disk</span>
            <MetricBar
              :value="asNode(row).disk_pct"
              :tone="(asNode(row).disk_pct ?? 0) >= 70 ? 'auto' : 'teal'"
              :label="`Disk for ${asNode(row).hostname}`"
              :segments="6"
              show-value
            />
          </div>
        </div>
        <div class="m-card-foot" @click.stop>
          <span class="badge badge-neutral font-mono tabular-nums">
            RTT {{ asNode(row).status === NODE_STATE.OFFLINE ? '--' : formatRttMs(asNode(row).tunnel_rtt_ms) }}
          </span>
          <div class="m-card-actions">
            <button type="button" class="btn btn-secondary btn-xs" @click="selectedNode = asNode(row)">Inspect</button>
            <router-link :to="{ path: '/logs', query: { node: asNode(row).node_id } }" class="btn btn-ghost btn-xs">Logs</router-link>
          </div>
        </div>
      </template>
    </OperationalTable>

    <NodeDiagnosticsDrawer
      :open="Boolean(selectedNode)"
      :node="selectedNode"
      :workloads="workloads"
      :initial-range="selectedRange"
      :sync-scope="OVERVIEW_SYNC_SCOPE"
      @close="selectedNode = null"
    />
  </div>
</template>

<style scoped>
.sync-badge {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 2px 10px;
  border-radius: 999px;
  background-color: var(--surface-1);
  border: 1px solid var(--color-border-subtle);
  font-size: var(--text-caption);
  color: var(--text-secondary);
}
.sync-badge.is-error { border-color: var(--color-status-offline-border); background-color: var(--color-status-offline-bg); color: var(--color-status-offline); }
.sync-label { font-weight: 600; color: var(--text-primary); }
.sync-badge.is-error .sync-label { color: var(--color-status-offline); }
.sync-badge.is-live :deep(.dot-success) {
  box-shadow: 0 0 0 0 var(--color-status-online-bg);
  animation: sync-pulse 2.4s ease-out infinite;
}
.sync-sep { color: var(--text-muted); }
@keyframes sync-pulse {
  0% { box-shadow: 0 0 0 0 var(--color-status-online-bg); }
  70% { box-shadow: 0 0 0 6px transparent; }
  100% { box-shadow: 0 0 0 0 transparent; }
}
@media (prefers-reduced-motion: reduce) {
  .sync-badge.is-live :deep(.dot-success) { animation: none; }
}
.err-copy { flex: 1; }
.node-cell { display: flex; flex-direction: column; gap: 2px; }
.sub-id-row { display: inline-flex; align-items: center; gap: 8px; }
.sub-id { font-size: 11px; color: var(--text-muted); }
.table-meter-cell { display: inline-flex; align-items: center; justify-content: flex-end; gap: 8px; width: 144px; margin-left: auto; }
.table-meter-cell-mem { width: 196px; }
.meter-readout { min-width: 46px; font-size: 11.5px; color: var(--text-secondary); white-space: nowrap; text-align: right; }
.meter-readout-mem { min-width: 98px; }
.saturation-node-select { width: auto; min-width: 252px; max-width: min(284px, 100%); }
.row-actions, .m-card-actions { display: inline-flex; align-items: center; gap: 8px; justify-content: flex-end; flex-wrap: wrap; }
.m-card-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; min-width: 0; }
.m-card-identity { display: flex; align-items: center; gap: 8px; min-width: 0; }
.m-metric-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 8px; min-width: 0; }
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
.m-metric-sub { font-size: 11px; color: var(--text-muted); }
.m-card-foot { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; padding-top: 4px; }
.overview-observability-deck {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 16px;
  align-items: stretch;
  min-width: 0;
}
@media (min-width: 1024px) {
  .overview-observability-deck {
    grid-template-columns: minmax(0, 1.25fr) minmax(300px, 1fr);
  }
  .overview-trends-span {
    grid-column: 1 / -1;
  }
}
@media (max-width: 479.98px) {
  .m-metric-grid { grid-template-columns: minmax(0, 1fr); }
}
</style>
