<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue';
import { listAlertRules } from '@/api/alerts';
import { listBackupPolicies } from '@/api/backups';
import { getWorkspaceSettings } from '@/api/settings';
import {
  fetchNodeMetricsSeries,
  fetchOverviewMetrics,
  fetchReadinessSnapshot,
  getFleetMetrics,
  type ControlPlaneMetricsSnapshot,
  type MetricsRange,
  type NodeMetricPoint,
  type NodeMetricsSummary,
  type OverviewMetricsResponse,
} from '@/api/telemetry';
import { listWorkloads, type WorkloadSummary } from '@/api/workloads';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import PageHeader from '@/components/common/PageHeader.vue';
import CompactSummaryStrip, {
  type SummaryStripItem,
} from '@/components/common/CompactSummaryStrip.vue';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import MetricBar from '@/components/common/MetricBar.vue';
import OnboardingChecklistCard from '@/components/overview/OnboardingChecklistCard.vue';
import SaturationTrendsCanvas from '@/components/overview/SaturationTrendsCanvas.vue';
import FleetHostMapCard from '@/components/overview/FleetHostMapCard.vue';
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

const WORKLOAD_RUNNING_STATES = new Set(['ready', 'running', 'available', 'active']);

type RuntimeFilter = (typeof RUNTIME_FILTER)[keyof typeof RUNTIME_FILTER];
type StatusFilter = typeof NODE_STATE.ALL | typeof NODE_STATE.UNHEALTHY | typeof NODE_STATE.ONLINE;

const TREND_RANGES: MetricsRange[] = ['15m', '1h', '6h', '24h'];
const SERIES_SCOPE = {
  ALL: 'all',
} as const;

type OverviewNodeRow = NodeMetricsSummary & {
  mem_pct: number | null;
  disk_pct: number | null;
};

const app = useAppStore();
const auth = useAuthStore();
const overview = ref<OverviewMetricsResponse | null>(null);
const workloads = ref<WorkloadSummary[]>([]);
const seriesPoints = ref<NodeMetricPoint[]>([]);
const selectedRange = ref<MetricsRange>('15m');
const selectedSeriesNodeId = ref<string>(SERIES_SCOPE.ALL);
const promSnap = ref<ControlPlaneMetricsSnapshot | null>(null);
const openAlerts = ref<number>(0);
const hasAlertRuleOrChannel = ref(false);
const hasBackupPolicy = ref(false);
const onboardingReady = ref(false);

const loading = ref(true);
const refreshing = ref(false);
const errorMessage = ref<string | null>(null);
const lastSyncIso = ref<string | null>(null);
const search = ref('');
const runtimeFilter = ref<RuntimeFilter>(RUNTIME_FILTER.ALL);
const statusFilter = ref<StatusFilter>(NODE_STATE.ALL);
const viewMode = ref<'table' | 'cards'>('table');
const selectedNode = ref<NodeMetricsSummary | null>(null);

let activeController: AbortController | null = null;
let rangeController: AbortController | null = null;
let pollTimer: ReturnType<typeof setInterval> | null = null;
let seriesEpoch = 0;

const asNode = (row: Record<string, unknown>): OverviewNodeRow =>
  row as unknown as OverviewNodeRow;

const nodes = computed<NodeMetricsSummary[]>(() => overview.value?.nodes ?? []);
const onlineNodes = computed<NodeMetricsSummary[]>(() =>
  nodes.value.filter((n) => n.status !== NODE_STATE.OFFLINE),
);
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

const statusRank = (status: string): number =>
  status === NODE_STATE.OFFLINE ? 0 : status === NODE_STATE.DEGRADED ? 1 : 2;

function nodeRowMemPct(row: NodeMetricsSummary): number | null {
  return row.status === NODE_STATE.OFFLINE ? null : computeRatioPct(row.mem_used_bytes, row.mem_total_bytes);
}

function nodeRowDiskPct(row: NodeMetricsSummary): number | null {
  return row.status === NODE_STATE.OFFLINE ? null : computeRatioPct(row.disk_used_bytes, row.disk_total_bytes);
}

const sortedFilteredNodes = computed<OverviewNodeRow[]>(() => {
  const nodes = overview.value?.nodes ?? [];
  const q = search.value.trim().toLowerCase();
  const filtered = nodes.filter((n) => {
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

const summaryItems = computed<SummaryStripItem[]>(() => {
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
      ratio: total > 0 ? computeRatioPct(online, total) : null,
      ratioTone: 'emerald',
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
      ratio:
        workloads.value.length > 0
          ? computeRatioPct(runningWorkloadsCount.value, workloads.value.length)
          : null,
      ratioTone: 'emerald',
    },
    {
      key: 'cpu',
      label: 'Avg CPU',
      value: formatPct(cpu),
      tone: cpu !== null && cpu >= 80 ? 'danger' : 'neutral',
      accent: cpu !== null && cpu >= 80 ? 'rose' : 'sky',
      icon: 'cpu',
      ratio: cpu,
      sparkline: cpuSparkline.value,
    },
    {
      key: 'mem',
      label: 'Avg Memory',
      value: formatPct(mem),
      tone: mem !== null && mem >= 80 ? 'danger' : 'neutral',
      accent: mem !== null && mem >= 80 ? 'rose' : 'teal',
      icon: 'hard-drive',
      ratio: mem,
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

async function loadSaturationSeries(
  range: MetricsRange,
  signal: AbortSignal,
  expectedEpoch: number,
  nodeList: NodeMetricsSummary[],
): Promise<void> {
  const availableOnline = nodeList.filter((n) => n.status !== NODE_STATE.OFFLINE);
  if (availableOnline.length === 0) {
    if (!signal.aborted && expectedEpoch === seriesEpoch) {
      selectedSeriesNodeId.value = SERIES_SCOPE.ALL;
      seriesPoints.value = [];
    }
    return;
  }

  if (
    selectedSeriesNodeId.value !== SERIES_SCOPE.ALL &&
    !availableOnline.some((n) => n.node_id === selectedSeriesNodeId.value)
  ) {
    selectedSeriesNodeId.value = SERIES_SCOPE.ALL;
  }

  if (selectedSeriesNodeId.value === SERIES_SCOPE.ALL) {
    const fleetRes = await getFleetMetrics(
      range,
      signal,
      availableOnline.map((n) => n.node_id),
    ).catch((err) => {
      if (isAbortError(err)) throw err;
      return null;
    });
    if (!signal.aborted && expectedEpoch === seriesEpoch) {
      seriesPoints.value = fleetRes?.data?.points ?? [];
    }
    return;
  }

  const ser = await fetchNodeMetricsSeries(selectedSeriesNodeId.value, range, signal).catch((err) => {
    if (isAbortError(err)) throw err;
    return null;
  });
  if (!signal.aborted && expectedEpoch === seriesEpoch) {
    seriesPoints.value = ser?.data?.points ?? [];
  }
}

async function syncOverview(isManual = false): Promise<void> {
  activeController?.abort();
  rangeController?.abort();
  activeController = new AbortController();
  const signal = activeController.signal;
  const mySeriesEpoch = ++seriesEpoch;

  if (isManual) refreshing.value = true;
  else if (!overview.value) loading.value = true;
  errorMessage.value = null;

  try {
    const [ovRes, wlRes, openIncidentsList, prom, rulesRes, policiesRes, settingsRes] = await Promise.all([
      fetchOverviewMetrics(signal),
      listWorkloads({ limit: 100 }, signal).catch(() => null),
      app.refreshOpenIncidents({ force: isManual, signal }).catch(() => []),
      fetchReadinessSnapshot(signal),
      auth.isOperatorOrHigher
        ? listAlertRules({ limit: 1 }, signal).catch(() => null)
        : Promise.resolve(null),
      auth.isOperatorOrHigher
        ? listBackupPolicies({ limit: 1 }, signal).catch(() => null)
        : Promise.resolve(null),
      auth.isAdmin
        ? getWorkspaceSettings(signal).catch(() => null)
        : Promise.resolve(null),
    ]);
    overview.value = ovRes.data;
    if (wlRes?.data?.items) workloads.value = wlRes.data.items;
    openAlerts.value = openIncidentsList.length;
    promSnap.value = prom;
    lastSyncIso.value = ovRes.data.checked_at ?? new Date().toISOString();

    const hasRules = Boolean(rulesRes && Array.isArray(rulesRes.data) && rulesRes.data.length > 0);
    const settingsDto =
      settingsRes?.data && typeof settingsRes.data === 'object' && !Array.isArray(settingsRes.data)
        ? settingsRes.data
        : null;
    const hasChannel = Boolean(
      settingsDto?.webhook_url?.trim() || settingsDto?.telegram_chat_id?.trim(),
    );
    hasAlertRuleOrChannel.value = hasRules || hasChannel;
    hasBackupPolicy.value = Boolean(
      policiesRes && Array.isArray(policiesRes.data) && policiesRes.data.length > 0,
    );
    onboardingReady.value = true;

    await loadSaturationSeries(selectedRange.value, signal, mySeriesEpoch, ovRes.data.nodes);
  } catch (err) {
    if (isAbortError(err)) return;
    errorMessage.value = err instanceof Error ? err.message : 'Unable to sync fleet overview.';
  } finally {
    loading.value = false;
    refreshing.value = false;
  }
}

async function reloadSeriesOnly(): Promise<void> {
  rangeController?.abort();
  const mySeriesEpoch = ++seriesEpoch;
  const reqCtrl = new AbortController();
  rangeController = reqCtrl;
  try {
    await loadSaturationSeries(selectedRange.value, reqCtrl.signal, mySeriesEpoch, nodes.value);
  } catch (err) {
    if (isAbortError(err)) return;
  }
}

async function handleRangeChange(nextRange: MetricsRange): Promise<void> {
  selectedRange.value = nextRange;
  await reloadSeriesOnly();
}

async function handleSeriesNodeChange(event: Event): Promise<void> {
  selectedSeriesNodeId.value = (event.target as HTMLSelectElement).value || SERIES_SCOPE.ALL;
  await reloadSeriesOnly();
}

onMounted(() => {
  void syncOverview();
  pollTimer = setInterval(() => void syncOverview(), 15_000);
});

onUnmounted(() => {
  activeController?.abort();
  rangeController?.abort();
  if (pollTimer) clearInterval(pollTimer);
});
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
        <button type="button" class="btn btn-secondary btn-sm" data-testid="overview-refresh-btn" :disabled="refreshing" @click="syncOverview(true)">
          <span v-if="refreshing" class="spinner" aria-hidden="true" />
          <BaseIcon v-else name="refresh" :size="14" />
          <span>Refresh</span>
        </button>
      </template>
    </PageHeader>

    <div v-if="errorMessage" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="16" />
      <span class="err-copy">{{ errorMessage }}</span>
      <button type="button" class="btn btn-secondary btn-xs" @click="syncOverview(true)">Retry Sync</button>
    </div>

    <CompactSummaryStrip :items="summaryItems" />

    <OnboardingChecklistCard
      v-if="auth.isOperatorOrHigher"
      :total-nodes="overview?.total_nodes ?? 0"
      :has-alert-rule-or-channel="hasAlertRuleOrChannel"
      :has-backup-policy="hasBackupPolicy"
      :ready="onboardingReady"
    />

    <div class="overview-observability-deck">
      <SaturationTrendsCanvas
        :points="seriesPoints"
        :connected-agents="promSnap?.agentsConnected ?? (overview?.online_nodes ?? null)"
        :tunnel-healthy="promSnap?.tunnelHubUp ?? ((overview?.online_nodes ?? 0) > 0)"
        :avg-rtt-ms="avgRttMs"
        :range="selectedRange"
        :ranges="TREND_RANGES"
        :window-label="selectedRange"
        :title="saturationTitle"
        @update:range="handleRangeChange"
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
      @retry="syncOverview(true)"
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

    <NodeDiagnosticsDrawer :open="Boolean(selectedNode)" :node="selectedNode" :workloads="workloads" @close="selectedNode = null" />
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
@media (min-width: 1280px) {
  .overview-observability-deck {
    grid-template-columns: minmax(0, 1.55fr) minmax(320px, 1fr);
  }
}
@media (max-width: 479.98px) {
  .m-metric-grid { grid-template-columns: minmax(0, 1fr); }
}
</style>
