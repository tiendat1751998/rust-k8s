<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import {
  fetchNodeMetricsSeries,
  type MetricsRange,
  type NodeMetricPoint,
  type NodeMetricsSummary,
} from '@/api/telemetry';
import { getHost, type HostSummaryDto } from '@/api/hosts';
import { DASHBOARD_TIME_RANGES } from '@/api/observabilityDash';
import type { WorkloadSummary } from '@/api/workloads';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import MetricBar from '@/components/common/MetricBar.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import HostDeepTelemetryModal from '@/components/hosts/HostDeepTelemetryModal.vue';
import SaturationTrendsCanvas from '@/components/overview/SaturationTrendsCanvas.vue';
import {
  capitalizeLabel,
  computeRatioPct,
  formatMemoryPair,
  formatPct,
  formatRateBytes,
  formatRelativeTime,
  formatRttMs,
  runtimeBadgeClass,
  runtimeLabel,
} from '@/utils/format';

const NODE_STATUS = {
  OFFLINE: 'offline',
  ONLINE: 'online',
} as const;

const props = withDefaults(
  defineProps<{
    open: boolean;
    node: NodeMetricsSummary | null;
    workloads: WorkloadSummary[];
    initialRange?: MetricsRange;
    syncScope?: string;
  }>(),
  {
    initialRange: '15m',
    syncScope: undefined,
  },
);

const emit = defineEmits<{
  close: [];
}>();

const RANGES: readonly MetricsRange[] = DASHBOARD_TIME_RANGES;

const selectedRange = ref<MetricsRange>(props.initialRange);
const loading = ref(false);
const seriesError = ref<string | null>(null);
const points = ref<NodeMetricPoint[]>([]);
const hostInfo = ref<HostSummaryDto | null>(null);
const deepTelemetryOpen = ref(false);

const resolvedSyncScope = computed<string | undefined>(() => {
  if (props.syncScope?.trim()) return props.syncScope.trim();
  return props.node ? `host:${props.node.node_id}` : undefined;
});

let controller: AbortController | null = null;

const telemetryHost = computed<HostSummaryDto | null>(() => {
  if (hostInfo.value) return hostInfo.value;
  if (!props.node) return null;
  return {
    id: props.node.node_id,
    workspace_id: '',
    cluster_id: null,
    hostname: props.node.hostname,
    runtime_kind: props.node.runtime_kind as HostSummaryDto['runtime_kind'],
    status: props.node.status as HostSummaryDto['status'],
    agent_version: null,
    os_arch: null,
    host_shell_enabled: false,
    last_heartbeat_at: props.node.checked_at,
    checked_at: props.node.checked_at,
    metadata: {},
    tunnel_connected: props.node.status !== NODE_STATUS.OFFLINE,
    tunnel_rtt_ms: props.node.tunnel_rtt_ms,
    dropped_logs_total: null,
    created_at: '',
    updated_at: '',
  };
});

const nodeWorkloads = computed(() => {
  if (!props.node) return [];
  return props.workloads.filter(
    (w) => w.node_id === props.node?.node_id || w.node_name === props.node?.hostname,
  );
});

const memPct = computed(() =>
  props.node?.status === NODE_STATUS.OFFLINE
    ? null
    : computeRatioPct(props.node?.mem_used_bytes, props.node?.mem_total_bytes),
);

const diskPct = computed(() =>
  props.node?.status === NODE_STATUS.OFFLINE
    ? null
    : computeRatioPct(props.node?.disk_used_bytes, props.node?.disk_total_bytes),
);

const cpuPct = computed(() =>
  props.node?.status === NODE_STATUS.OFFLINE ? null : (props.node?.cpu_pct ?? null),
);

async function loadDetails(): Promise<void> {
  if (!props.open || !props.node) return;
  controller?.abort();
  controller = new AbortController();

  loading.value = true;
  seriesError.value = null;
  try {
    const [seriesRes, hostRes] = await Promise.all([
      fetchNodeMetricsSeries(props.node.node_id, selectedRange.value, controller.signal),
      getHost(props.node.node_id, controller.signal).catch(() => null),
    ]);
    points.value = seriesRes.data.points ?? [];
    hostInfo.value = hostRes ? hostRes.data : null;
  } catch (err) {
    if ((err as { name?: string }).name === 'AbortError') return;
    seriesError.value = err instanceof Error ? err.message : 'Failed to load node diagnostics.';
  } finally {
    loading.value = false;
  }
}

watch(
  () => props.open,
  (isOpen) => {
    if (isOpen) {
      selectedRange.value = props.initialRange;
    }
  },
);

watch(
  [() => props.open, () => props.node?.node_id, selectedRange],
  ([isOpen]) => {
    if (isOpen && props.node) {
      void loadDetails();
    } else {
      deepTelemetryOpen.value = false;
      controller?.abort();
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  controller?.abort();
});
</script>

<template>
  <SlideOverDrawer
    :open="open"
    :title="node ? node.hostname : 'Node Diagnostics'"
    :subtitle="node ? `${runtimeLabel(node.runtime_kind)} · ${node.node_id.slice(0, 8)}` : undefined"
    @close="emit('close')"
  >
    <div v-if="node" class="diag-stack">
      <div class="diag-top">
        <div class="diag-badges">
          <StatusDot :status="node.status" />
          <span class="badge font-mono" :class="runtimeBadgeClass(node.runtime_kind)">
            {{ runtimeLabel(node.runtime_kind) }}
          </span>
        </div>
        <div class="segmented-control" role="group" aria-label="Telemetry time window">
          <button
            v-for="r in RANGES"
            :key="r"
            type="button"
            class="segmented-btn font-mono"
            :class="{ 'is-active': selectedRange === r }"
            @click="selectedRange = r"
          >
            {{ r }}
          </button>
        </div>
      </div>

      <div v-if="seriesError" class="alert-banner" role="alert">
        <span>{{ seriesError }}</span>
      </div>

      <SaturationTrendsCanvas
        :points="points"
        :connected-agents="node.status === NODE_STATUS.OFFLINE ? 0 : 1"
        :tunnel-healthy="node.status === NODE_STATUS.ONLINE"
        :avg-rtt-ms="node.status === NODE_STATUS.OFFLINE ? null : node.tunnel_rtt_ms"
        :title="`${selectedRange.toUpperCase()} Node Saturation`"
        :window-label="selectedRange"
        :sync-scope="resolvedSyncScope"
        :chart-id="`drawer-node-${node.node_id}`"
        compact
      />

      <section class="diag-section-card" aria-label="Node resource saturation">
        <div class="section-head-row">
          <h3 class="section-heading font-mono">RESOURCE SATURATION</h3>
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            data-testid="diag-deep-telemetry-btn"
            @click="deepTelemetryOpen = true"
          >
            <BaseIcon name="cpu" :size="13" />
            <span>Deep Telemetry</span>
          </button>
        </div>
        <div class="diag-meters">
          <div class="diag-meter-tile">
            <span class="diag-meter-lbl font-mono">CPU</span>
            <MetricBar :value="cpuPct" label="Node CPU" :segments="6" show-value />
          </div>
          <div class="diag-meter-tile">
            <span class="diag-meter-lbl font-mono">MEMORY</span>
            <MetricBar :value="memPct" label="Node Memory" :segments="6" show-value />
          </div>
          <div class="diag-meter-tile">
            <span class="diag-meter-lbl font-mono">DISK</span>
            <MetricBar :value="diskPct" label="Node Disk" :segments="6" show-value />
          </div>
        </div>
      </section>

      <section class="diag-section-card" aria-label="Node telemetry details">
        <dl class="kv-list">
          <div class="kv-item">
            <dt>Node ID</dt>
            <dd class="font-mono">
              <span class="inline-flex items-center gap-2">
                <span>{{ node.node_id }}</span>
                <CopyButton :value="node.node_id" size="xs" aria-label="Copy node ID" />
              </span>
            </dd>
          </div>
          <div class="kv-item">
            <dt>CPU</dt>
            <dd class="font-mono">{{ node.status === NODE_STATUS.OFFLINE ? '--' : formatPct(node.cpu_pct) }}</dd>
          </div>
          <div class="kv-item">
            <dt>Memory</dt>
            <dd class="font-mono">
              {{ node.status === NODE_STATUS.OFFLINE ? '--' : formatMemoryPair(node.mem_used_bytes, node.mem_total_bytes) }}
            </dd>
          </div>
          <div class="kv-item">
            <dt>Disk</dt>
            <dd class="font-mono">{{ formatPct(diskPct) }}</dd>
          </div>
          <div class="kv-item">
            <dt>Net Rx / Tx</dt>
            <dd class="font-mono">
              {{
                node.status === NODE_STATUS.OFFLINE
                  ? '--'
                  : `${formatRateBytes(node.net_rx_bytes_sec)} / ${formatRateBytes(node.net_tx_bytes_sec)}`
              }}
            </dd>
          </div>
          <div class="kv-item">
            <dt>Load (1m)</dt>
            <dd class="font-mono">
              {{ node.status === NODE_STATUS.OFFLINE || node.load_1m === null ? '--' : node.load_1m.toFixed(2) }}
            </dd>
          </div>
          <div class="kv-item">
            <dt>Tunnel RTT</dt>
            <dd class="font-mono">{{ node.status === NODE_STATUS.OFFLINE ? '--' : formatRttMs(node.tunnel_rtt_ms) }}</dd>
          </div>
          <div class="kv-item">
            <dt>OS / Arch</dt>
            <dd class="font-mono">{{ hostInfo?.os_arch ?? '--' }}</dd>
          </div>
          <div class="kv-item">
            <dt>Agent Version</dt>
            <dd class="font-mono">{{ hostInfo?.agent_version ?? '--' }}</dd>
          </div>
          <div class="kv-item">
            <dt>Last Checked</dt>
            <dd class="font-mono">{{ formatRelativeTime(node.checked_at) }}</dd>
          </div>
        </dl>
      </section>

      <section class="diag-section-card workloads-section" aria-label="Node workloads">
        <h3 class="section-heading font-mono">ACTIVE WORKLOADS ({{ nodeWorkloads.length }})</h3>
        <EmptyState
          v-if="nodeWorkloads.length === 0"
          compact
          icon="layers"
          title="No active workloads"
          description="No running containers or pods bound to this node."
        />
        <ul v-else class="wl-list">
          <li v-for="w in nodeWorkloads.slice(0, 8)" :key="w.id" class="wl-row">
            <span class="truncate font-semibold">{{ w.name }}</span>
            <span class="badge badge-neutral">{{ runtimeLabel(w.runtime) }} · {{ capitalizeLabel(w.status) }}</span>
          </li>
        </ul>
      </section>
    </div>

    <template v-if="node" #footer>
      <router-link to="/hosts" class="btn btn-secondary">
        Manage Node
      </router-link>
      <router-link :to="{ path: '/logs', query: { node: node.node_id } }" class="btn btn-primary">
        Tail Logs
      </router-link>
    </template>
  </SlideOverDrawer>

  <HostDeepTelemetryModal
    :open="deepTelemetryOpen"
    :host="telemetryHost"
    @close="deepTelemetryOpen = false"
  />
</template>

<style scoped>
.diag-stack { display: flex; flex-direction: column; gap: 16px; }
.diag-top { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.diag-badges { display: inline-flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.diag-section-card {
  padding: 12px 16px;
  border-radius: var(--rounded-lg);
  background-color: var(--surface-2);
  border: 1px solid var(--color-border-subtle);
  box-shadow: var(--shadow-card-specular);
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.diag-meters {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 8px;
}
.diag-meter-tile {
  padding: 8px 12px;
  border-radius: var(--rounded-md);
  background-color: var(--surface-1);
  border: 1px solid var(--color-border-subtle);
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.diag-meter-lbl { font-size: 10px; font-weight: 600; letter-spacing: 0.05em; color: var(--text-muted); }
.kv-list { margin: 0; display: flex; flex-direction: column; gap: 8px; }
.kv-item { display: flex; justify-content: space-between; gap: 12px; padding-bottom: 8px; border-bottom: 1px solid var(--color-border-row); font-size: var(--text-caption); }
.kv-item:last-child { padding-bottom: 0; border-bottom: 0; }
.kv-item dt { color: var(--text-muted); }
.kv-item dd { margin: 0; color: var(--text-primary); text-align: right; }
.section-head-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.section-heading { font-size: 11px; color: var(--text-muted); font-weight: 600; letter-spacing: 0.05em; }
.wl-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 8px; }
.wl-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 8px 12px; background-color: var(--surface-1); border: 1px solid var(--color-border-subtle); border-radius: var(--rounded-md); font-size: var(--text-caption); }
@media (max-width: 639.98px) {
  .diag-meters { grid-template-columns: minmax(0, 1fr); }
}
</style>
