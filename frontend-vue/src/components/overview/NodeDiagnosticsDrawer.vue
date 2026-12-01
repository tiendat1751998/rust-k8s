<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import {
  fetchNodeMetricsSeries,
  type MetricsRange,
  type NodeMetricPoint,
  type NodeMetricsSummary,
} from '@/api/telemetry';
import { getHost, type HostSummaryDto } from '@/api/hosts';
import type { WorkloadSummary } from '@/api/workloads';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import SaturationTrendsCanvas from '@/components/overview/SaturationTrendsCanvas.vue';
import {
  computeRatioPct,
  formatMemoryPair,
  formatPct,
  formatRateBytes,
  formatRelativeTime,
  formatRttMs,
} from '@/utils/format';

const props = defineProps<{
  open: boolean;
  node: NodeMetricsSummary | null;
  workloads: WorkloadSummary[];
}>();

const emit = defineEmits<{
  close: [];
}>();

const RANGES: MetricsRange[] = ['15m', '1h', '6h', '24h'];

const selectedRange = ref<MetricsRange>('15m');
const loading = ref(false);
const seriesError = ref<string | null>(null);
const points = ref<NodeMetricPoint[]>([]);
const sourceTable = ref<string>('node_metrics_raw');
const hostInfo = ref<HostSummaryDto | null>(null);

let controller: AbortController | null = null;

const nodeWorkloads = computed(() => {
  if (!props.node) return [];
  return props.workloads.filter(
    (w) => w.node_id === props.node?.node_id || w.node_name === props.node?.hostname,
  );
});

const diskPct = computed(() =>
  props.node?.status === 'offline'
    ? null
    : computeRatioPct(props.node?.disk_used_bytes, props.node?.disk_total_bytes),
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
    sourceTable.value = seriesRes.data.source_table;
    hostInfo.value = hostRes ? hostRes.data : null;
  } catch (err) {
    if ((err as { name?: string }).name === 'AbortError') return;
    seriesError.value = err instanceof Error ? err.message : 'Failed to load node diagnostics.';
  } finally {
    loading.value = false;
  }
}

watch(
  [() => props.open, () => props.node?.node_id, selectedRange],
  ([isOpen]) => {
    if (isOpen && props.node) {
      void loadDetails();
    } else {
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
    :subtitle="node ? `${node.runtime_kind} · ${sourceTable}` : undefined"
    @close="emit('close')"
  >
    <div v-if="node" class="diag-stack">
      <div class="diag-top">
        <StatusDot :status="node.status" />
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
        :connected-agents="node.status === 'offline' ? 0 : 1"
        :tunnel-healthy="node.status === 'online'"
        :avg-rtt-ms="node.status === 'offline' ? null : node.tunnel_rtt_ms"
        :title="`Series (${selectedRange} · ${sourceTable})`"
        :window-label="selectedRange"
        compact
      />

      <dl class="kv-list">
        <div class="kv-item">
          <dt>CPU</dt>
          <dd class="font-mono">{{ node.status === 'offline' ? '--' : formatPct(node.cpu_pct) }}</dd>
        </div>
        <div class="kv-item">
          <dt>Memory</dt>
          <dd class="font-mono">
            {{ node.status === 'offline' ? '--' : formatMemoryPair(node.mem_used_bytes, node.mem_total_bytes) }}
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
              node.status === 'offline'
                ? '--'
                : `${formatRateBytes(node.net_rx_bytes_sec)} / ${formatRateBytes(node.net_tx_bytes_sec)}`
            }}
          </dd>
        </div>
        <div class="kv-item">
          <dt>Load (1m)</dt>
          <dd class="font-mono">
            {{ node.status === 'offline' || node.load_1m === null ? '--' : node.load_1m.toFixed(2) }}
          </dd>
        </div>
        <div class="kv-item">
          <dt>Tunnel RTT</dt>
          <dd class="font-mono">{{ node.status === 'offline' ? '--' : formatRttMs(node.tunnel_rtt_ms) }}</dd>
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

      <div class="workloads-section">
        <h3 class="section-heading font-mono">ACTIVE WORKLOADS ({{ nodeWorkloads.length }})</h3>
        <p v-if="nodeWorkloads.length === 0" class="muted-note">
          No running containers or pods bound to this node.
        </p>
        <ul v-else class="wl-list">
          <li v-for="w in nodeWorkloads.slice(0, 8)" :key="w.id" class="wl-row">
            <span class="truncate font-semibold">{{ w.name }}</span>
            <span class="badge badge-neutral font-mono">{{ w.runtime }} · {{ w.status }}</span>
          </li>
        </ul>
      </div>
    </div>

    <template v-if="node" #footer>
      <router-link to="/hosts" class="btn btn-secondary btn-sm">
        Manage Node
      </router-link>
      <router-link :to="{ path: '/logs', query: { node: node.node_id } }" class="btn btn-primary btn-sm">
        Tail Logs
      </router-link>
    </template>
  </SlideOverDrawer>
</template>

<style scoped>
.diag-stack { display: flex; flex-direction: column; gap: 14px; }
.diag-top { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.kv-list { margin: 0; display: flex; flex-direction: column; gap: 8px; }
.kv-item { display: flex; justify-content: space-between; gap: 12px; padding-bottom: 6px; border-bottom: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.kv-item dt { color: var(--text-muted); }
.kv-item dd { margin: 0; color: var(--text-primary); text-align: right; }
.section-heading { font-size: 11px; color: var(--text-muted); font-weight: 600; margin-bottom: 6px; }
.muted-note { font-size: var(--text-caption); color: var(--text-muted); }
.wl-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 6px; }
.wl-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 6px 8px; background-color: var(--color-surface-inset); border-radius: var(--rounded-sm); font-size: var(--text-caption); }
</style>
