<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue';
import { listAlertRules } from '@/api/alerts';
import { listBackupPolicies } from '@/api/backups';
import { getWorkspaceSettings } from '@/api/settings';
import {
  fetchNodeMetricsSeries,
  fetchOpenIncidentsCount,
  fetchOverviewMetrics,
  fetchReadinessSnapshot,
  type ControlPlaneMetricsSnapshot,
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
import OnboardingChecklistCard from '@/components/overview/OnboardingChecklistCard.vue';
import SaturationTrendsCanvas from '@/components/overview/SaturationTrendsCanvas.vue';
import NodeDiagnosticsDrawer from '@/components/overview/NodeDiagnosticsDrawer.vue';
import {
  computeRatioPct,
  formatMemoryPair,
  formatPct,
  formatRttMs,
  formatTimeHms,
  runtimeBadgeClass,
  runtimeLabel,
} from '@/utils/format';

type RuntimeFilter = 'all' | 'bare_metal' | 'docker' | 'docker_swarm' | 'kubernetes';
type StatusFilter = 'all' | 'unhealthy' | 'online';

const app = useAppStore();
const auth = useAuthStore();
const overview = ref<OverviewMetricsResponse | null>(null);
const workloads = ref<WorkloadSummary[]>([]);
const seriesPoints = ref<NodeMetricPoint[]>([]);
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
const runtimeFilter = ref<RuntimeFilter>('all');
const statusFilter = ref<StatusFilter>('all');
const viewMode = ref<'table' | 'cards'>('table');
const selectedNode = ref<NodeMetricsSummary | null>(null);

let activeController: AbortController | null = null;
let pollTimer: ReturnType<typeof setInterval> | null = null;

const asNode = (row: Record<string, unknown>): NodeMetricsSummary =>
  row as unknown as NodeMetricsSummary;

const statusRank = (status: string): number =>
  status === 'offline' ? 0 : status === 'degraded' ? 1 : 2;

const sortedFilteredNodes = computed(() => {
  const nodes = overview.value?.nodes ?? [];
  const q = search.value.trim().toLowerCase();
  const filtered = nodes.filter((n) => {
    if (runtimeFilter.value !== 'all' && n.runtime_kind !== runtimeFilter.value) return false;
    if (statusFilter.value === 'online' && n.status !== 'online') return false;
    if (statusFilter.value === 'unhealthy' && n.status === 'online') return false;
    return !q || n.hostname.toLowerCase().includes(q) || n.runtime_kind.toLowerCase().includes(q);
  });
  return [...filtered].sort(
    (a, b) => statusRank(a.status) - statusRank(b.status) || a.hostname.localeCompare(b.hostname),
  );
});

const avgMemoryPct = computed(() =>
  computeRatioPct(overview.value?.total_mem_used_bytes, overview.value?.total_mem_total_bytes),
);

const avgRttMs = computed(() => {
  const valid = (overview.value?.nodes ?? [])
    .filter((n) => n.status !== 'offline' && typeof n.tunnel_rtt_ms === 'number')
    .map((n) => n.tunnel_rtt_ms as number);
  return valid.length === 0 ? null : Math.round(valid.reduce((a, b) => a + b, 0) / valid.length);
});

const runningWorkloadsCount = computed(() =>
  workloads.value.filter((w) => ['ready', 'running', 'available', 'active'].includes(w.status.toLowerCase())).length,
);

const summaryItems = computed<SummaryStripItem[]>(() => {
  const total = overview.value?.total_nodes ?? 0;
  const online = overview.value?.online_nodes ?? 0;
  const cpu = overview.value?.avg_cpu_pct ?? null;
  const mem = avgMemoryPct.value;
  return [
    {
      key: 'nodes',
      label: 'Nodes Online',
      value: `${online} / ${total}`,
      tone: total === 0 ? 'neutral' : online === total ? 'success' : online === 0 ? 'danger' : 'warning',
    },
    {
      key: 'workloads',
      label: 'Workloads',
      value: `${runningWorkloadsCount.value} / ${workloads.value.length}`,
      tone: 'neutral',
      to: '/workloads',
    },
    { key: 'cpu', label: 'Avg CPU', value: formatPct(cpu), tone: cpu !== null && cpu >= 80 ? 'danger' : 'neutral' },
    { key: 'mem', label: 'Avg Memory', value: formatPct(mem), tone: mem !== null && mem >= 80 ? 'danger' : 'neutral' },
    {
      key: 'alerts',
      label: 'Firing Alerts',
      value: openAlerts.value,
      tone: openAlerts.value > 0 ? 'danger' : 'success',
      pill: openAlerts.value > 0,
      to: '/alerts',
    },
  ];
});

const columns: TableColumn[] = [
  { key: 'node', label: 'Node' },
  { key: 'runtime', label: 'Runtime' },
  { key: 'status', label: 'Status' },
  { key: 'cpu', label: 'CPU', align: 'right', mono: true },
  { key: 'memory', label: 'Memory', align: 'right', mono: true },
  { key: 'disk', label: 'Disk', align: 'right', mono: true },
  { key: 'rtt', label: 'Tunnel RTT', align: 'right', mono: true },
  { key: 'actions', label: 'Actions', align: 'right' },
];

function nodeRowDiskPct(row: NodeMetricsSummary): number | null {
  return row.status === 'offline' ? null : computeRatioPct(row.disk_used_bytes, row.disk_total_bytes);
}

async function syncOverview(isManual = false): Promise<void> {
  activeController?.abort();
  activeController = new AbortController();
  const signal = activeController.signal;

  if (isManual) refreshing.value = true;
  else if (!overview.value) loading.value = true;
  errorMessage.value = null;

  try {
    const [ovRes, wlRes, alertCount, prom, rulesRes, policiesRes, settingsRes] = await Promise.all([
      fetchOverviewMetrics(signal),
      listWorkloads({ limit: 100 }, signal).catch(() => null),
      fetchOpenIncidentsCount(signal).catch(() => 0),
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
    openAlerts.value = alertCount;
    app.alertCount = alertCount;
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

    const firstOnline = ovRes.data.nodes.find((n) => n.status !== 'offline');
    if (firstOnline) {
      const ser = await fetchNodeMetricsSeries(firstOnline.node_id, '15m', signal).catch(() => null);
      seriesPoints.value = ser?.data?.points ?? [];
    } else {
      seriesPoints.value = [];
    }
  } catch (err) {
    if ((err as { name?: string }).name === 'AbortError') return;
    errorMessage.value = err instanceof Error ? err.message : 'Unable to sync fleet overview.';
  } finally {
    loading.value = false;
    refreshing.value = false;
  }
}

onMounted(() => {
  void syncOverview();
  pollTimer = setInterval(() => void syncOverview(), 15_000);
});

onUnmounted(() => {
  activeController?.abort();
  if (pollTimer) clearInterval(pollTimer);
});
</script>

<template>
  <div class="view-container">
    <PageHeader title="Fleet Overview">
      <template #subtitle>
        <span class="sync-row">
          <StatusDot :status="errorMessage ? 'offline' : 'online'" :label="errorMessage ? 'Sync Error' : 'Live'" />
          <span class="font-mono">Last sync {{ formatTimeHms(lastSyncIso) }}</span>
        </span>
      </template>
      <template #actions>
        <button type="button" class="btn btn-secondary btn-sm" :disabled="refreshing" @click="syncOverview(true)">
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

    <SaturationTrendsCanvas
      :points="seriesPoints"
      :connected-agents="promSnap?.agentsConnected ?? (overview?.online_nodes ?? null)"
      :tunnel-healthy="promSnap?.tunnelHubUp ?? ((overview?.online_nodes ?? 0) > 0)"
      :avg-rtt-ms="avgRttMs"
    />

    <FilterToolbar v-model:search="search" v-model:view-mode="viewMode" search-placeholder="Filter nodes by hostname..." show-view-toggle>
      <template #filters>
        <div class="segmented-control" role="group" aria-label="Runtime filter">
          <button
            v-for="rt in [
              { id: 'all', label: 'All' },
              { id: 'bare_metal', label: 'Linux' },
              { id: 'docker', label: 'Docker' },
              { id: 'docker_swarm', label: 'Swarm' },
              { id: 'kubernetes', label: 'K8s' },
            ]"
            :key="rt.id"
            type="button"
            class="segmented-btn"
            :class="{ 'is-active': runtimeFilter === rt.id }"
            @click="runtimeFilter = rt.id as RuntimeFilter"
          >
            {{ rt.label }}
          </button>
        </div>

        <div class="segmented-control" role="group" aria-label="Status filter">
          <button
            v-for="st in [
              { id: 'all', label: 'All' },
              { id: 'unhealthy', label: 'Attention Needed' },
              { id: 'online', label: 'Online' },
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
      empty-description="Enroll a Linux, Docker, Swarm, or Kubernetes host to stream live telemetry."
      @row-click="selectedNode = asNode($event)"
      @retry="syncOverview(true)"
    >
      <template #empty-actions>
        <router-link to="/hosts" class="btn btn-secondary btn-sm">Enroll First Host</router-link>
      </template>

      <template #cell-node="{ row }">
        <div class="node-cell">
          <span class="font-semibold">{{ asNode(row).hostname }}</span>
          <span class="sub-id font-mono">{{ asNode(row).node_id.slice(0, 8) }}</span>
        </div>
      </template>

      <template #cell-runtime="{ row }">
        <span class="badge font-mono" :class="runtimeBadgeClass(asNode(row).runtime_kind)">
          {{ runtimeLabel(asNode(row).runtime_kind) }}
        </span>
      </template>

      <template #cell-status="{ row }"><StatusDot :status="asNode(row).status" /></template>

      <template #cell-cpu="{ row }">
        <template v-if="asNode(row).status === 'offline' || asNode(row).cpu_pct === null">--</template>
        <div v-else class="cpu-meter">
          <span>{{ formatPct(asNode(row).cpu_pct) }}</span>
          <div class="meter-track"><div class="meter-fill" :style="{ width: `${Math.min(100, Math.max(0, asNode(row).cpu_pct ?? 0))}%` }" /></div>
        </div>
      </template>

      <template #cell-memory="{ row }">
        {{ asNode(row).status === 'offline' ? '--' : formatMemoryPair(asNode(row).mem_used_bytes, asNode(row).mem_total_bytes) }}
      </template>

      <template #cell-disk="{ row }">{{ formatPct(nodeRowDiskPct(asNode(row))) }}</template>

      <template #cell-rtt="{ row }">
        {{ asNode(row).status === 'offline' ? '--' : formatRttMs(asNode(row).tunnel_rtt_ms) }}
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
        <div class="m-card-metrics font-mono tabular-nums">
          <span>CPU {{ asNode(row).status === 'offline' ? '--' : formatPct(asNode(row).cpu_pct) }}</span>
          <span>Mem {{ asNode(row).status === 'offline' ? '--' : formatMemoryPair(asNode(row).mem_used_bytes, asNode(row).mem_total_bytes) }}</span>
          <span>RTT {{ asNode(row).status === 'offline' ? '--' : formatRttMs(asNode(row).tunnel_rtt_ms) }}</span>
        </div>
        <div class="m-card-actions" @click.stop>
          <button type="button" class="btn btn-secondary btn-xs" @click="selectedNode = asNode(row)">Inspect</button>
          <router-link :to="{ path: '/logs', query: { node: asNode(row).node_id } }" class="btn btn-ghost btn-xs">Logs</router-link>
        </div>
      </template>
    </OperationalTable>

    <NodeDiagnosticsDrawer :open="Boolean(selectedNode)" :node="selectedNode" :workloads="workloads" @close="selectedNode = null" />
  </div>
</template>

<style scoped>
.sync-row { display: inline-flex; align-items: center; gap: 10px; }
.err-copy { flex: 1; }
.node-cell { display: flex; flex-direction: column; gap: 2px; }
.sub-id { font-size: 11px; color: var(--text-muted); }
.cpu-meter { display: inline-flex; align-items: center; gap: 8px; justify-content: flex-end; }
.meter-track { width: 48px; height: 4px; border-radius: 2px; background-color: var(--color-surface-inset); overflow: hidden; }
.meter-fill { height: 100%; background-color: var(--color-primary); }
.row-actions, .m-card-actions { display: inline-flex; align-items: center; gap: 6px; justify-content: flex-end; }
.m-card-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.m-card-identity { display: flex; align-items: center; gap: 6px; min-width: 0; }
.m-card-metrics { display: flex; flex-wrap: wrap; gap: 6px 12px; font-size: var(--text-caption); color: var(--text-secondary); }
</style>
