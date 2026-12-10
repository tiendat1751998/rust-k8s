<script lang="ts">
export const HOST_MAP_METRIC = {
  CPU: 'cpu',
  MEM: 'mem',
  DISK: 'disk',
  RTT: 'rtt',
} as const;

export type HostMapMetric = (typeof HOST_MAP_METRIC)[keyof typeof HOST_MAP_METRIC];
</script>

<script setup lang="ts">
import { computed, ref } from 'vue';
import type { NodeMetricsSummary } from '@/api/telemetry';
import EmptyState from '@/components/common/EmptyState.vue';
import MetricBar from '@/components/common/MetricBar.vue';
import {
  computeRatioPct,
  formatPct,
  formatRttMs,
  runtimeBadgeClass,
  runtimeLabel,
} from '@/utils/format';

export type NodeSummary = NodeMetricsSummary;

const HOST_MAP_SCROLL_THRESHOLD = 12;

const NODE_STATUS = { ONLINE: 'online', DEGRADED: 'degraded', OFFLINE: 'offline' } as const;
const HOST_MAP_POSTURE = {
  HEALTHY: 'healthy',
  WARNING: 'warning',
  DANGER: 'danger',
  OFFLINE: 'offline',
} as const;
type HostMapPosture = (typeof HOST_MAP_POSTURE)[keyof typeof HOST_MAP_POSTURE];

const METRIC_OPTIONS: readonly { id: HostMapMetric; label: string; tag: string }[] = [
  { id: HOST_MAP_METRIC.CPU, label: 'CPU', tag: 'CPU' },
  { id: HOST_MAP_METRIC.MEM, label: 'Mem', tag: 'MEM' },
  { id: HOST_MAP_METRIC.DISK, label: 'Disk', tag: 'DISK' },
  { id: HOST_MAP_METRIC.RTT, label: 'RTT', tag: 'RTT' },
];

const props = withDefaults(defineProps<{ nodes: NodeSummary[]; loading?: boolean }>(), {
  loading: false,
});

const emit = defineEmits<{ (e: 'inspect', node: NodeSummary): void }>();
const activeMetric = ref<HostMapMetric>(HOST_MAP_METRIC.CPU);

const onlineCount = computed(
  () => props.nodes.filter((n) => n.status === NODE_STATUS.ONLINE).length,
);
const activeMetricTag = computed(
  () => METRIC_OPTIONS.find((opt) => opt.id === activeMetric.value)?.tag ?? 'CPU',
);

interface HostMapTile {
  node: NodeSummary;
  cpuPct: number | null;
  memPct: number | null;
  diskPct: number | null;
  primaryText: string;
  posture: HostMapPosture;
}

function classifyPosture(
  nodeStatus: string,
  metric: HostMapMetric,
  value: number | null,
): HostMapPosture {
  if (nodeStatus === NODE_STATUS.OFFLINE || value === null || !Number.isFinite(value)) {
    return HOST_MAP_POSTURE.OFFLINE;
  }
  const isDanger = metric === HOST_MAP_METRIC.RTT ? value > 200 : value >= 90;
  if (isDanger) return HOST_MAP_POSTURE.DANGER;
  if (nodeStatus === NODE_STATUS.DEGRADED) return HOST_MAP_POSTURE.WARNING;
  const isWarning = metric === HOST_MAP_METRIC.RTT ? value >= 80 : value >= 70;
  if (isWarning) return HOST_MAP_POSTURE.WARNING;
  return HOST_MAP_POSTURE.HEALTHY;
}

const tiles = computed<HostMapTile[]>(() =>
  props.nodes.map((node) => {
    const isOffline = node.status === NODE_STATUS.OFFLINE;
    const cpuPct =
      !isOffline && typeof node.cpu_pct === 'number' && Number.isFinite(node.cpu_pct)
        ? Math.min(100, Math.max(0, node.cpu_pct))
        : null;
    const memPct = isOffline ? null : computeRatioPct(node.mem_used_bytes, node.mem_total_bytes);
    const diskPct = isOffline ? null : computeRatioPct(node.disk_used_bytes, node.disk_total_bytes);
    const rttMs =
      !isOffline &&
      typeof node.tunnel_rtt_ms === 'number' &&
      Number.isFinite(node.tunnel_rtt_ms) &&
      node.tunnel_rtt_ms >= 0
        ? node.tunnel_rtt_ms
        : null;

    let activeVal: number | null = cpuPct;
    let primaryText = formatPct(cpuPct);
    if (activeMetric.value === HOST_MAP_METRIC.MEM) {
      activeVal = memPct;
      primaryText = formatPct(memPct);
    } else if (activeMetric.value === HOST_MAP_METRIC.DISK) {
      activeVal = diskPct;
      primaryText = formatPct(diskPct);
    } else if (activeMetric.value === HOST_MAP_METRIC.RTT) {
      activeVal = rttMs;
      primaryText = formatRttMs(rttMs);
    }

    return {
      node,
      cpuPct,
      memPct,
      diskPct,
      primaryText,
      posture: classifyPosture(node.status, activeMetric.value, activeVal),
    };
  }),
);
</script>

<template>
  <section class="card hostmap-card" aria-label="Infrastructure Host Map">
    <header class="hostmap-head">
      <div class="hostmap-title-row">
        <h2 class="hostmap-title">Infrastructure Host Map</h2>
        <span
          class="badge font-mono"
          :class="nodes.length === 0 ? 'badge-neutral' : onlineCount === nodes.length ? 'badge-emerald' : 'badge-amber'"
        >
          {{ onlineCount }} / {{ nodes.length }} online
        </span>
      </div>

      <div class="hostmap-controls">
        <div class="hostmap-switcher" role="group" aria-label="Fill by metric">
          <span class="fill-by-label font-mono">Fill by</span>
          <div class="segmented-control">
            <button
              v-for="opt in METRIC_OPTIONS"
              :key="opt.id"
              type="button"
              class="segmented-btn font-mono"
              :class="{ 'is-active': activeMetric === opt.id }"
              :aria-pressed="activeMetric === opt.id"
              :data-testid="`host-map-metric-${opt.id}`"
              @click="activeMetric = opt.id"
            >
              {{ opt.label }}
            </button>
          </div>
        </div>

        <div class="hostmap-legend font-mono" aria-label="Thermal legend">
          <span class="legend-chip"><span class="status-dot-6px dot-success" aria-hidden="true" />Healthy</span>
          <span class="legend-chip"><span class="status-dot-6px dot-warning" aria-hidden="true" />Elevated</span>
          <span class="legend-chip"><span class="status-dot-6px dot-danger" aria-hidden="true" />Critical</span>
        </div>
      </div>
    </header>

    <div
      class="hostmap-body"
      :class="{ 'is-scrollable-fleet': tiles.length > HOST_MAP_SCROLL_THRESHOLD }"
    >
      <div v-if="loading && nodes.length === 0" class="hostmap-skeleton-grid" aria-busy="true">
        <USkeleton
          v-for="n in 4"
          :key="n"
          role="status"
          aria-label="Loading host map tile"
          class="h-28 w-full rounded-lg bg-[var(--bg-tonal-subtle)]"
        />
      </div>

      <EmptyState
        v-else-if="nodes.length === 0"
        compact
        icon="server"
        title="No hosts reporting"
        description="Enroll a Linux, Docker, or Kubernetes node to populate the live host map."
      />

      <div v-else class="hostmap-grid">
        <button
          v-for="tile in tiles"
          :key="tile.node.node_id"
          type="button"
          class="hostmap-tile"
          :class="`is-${tile.posture}`"
          :data-posture="tile.posture"
          data-testid="host-map-tile"
          :aria-label="`Inspect ${tile.node.hostname} (${activeMetricTag} ${tile.primaryText})`"
          @click="emit('inspect', tile.node)"
        >
          <div class="tile-top">
            <span class="tile-host-wrap">
              <span
                class="status-dot-6px"
                :class="{
                  'dot-success is-pulsing': tile.posture === HOST_MAP_POSTURE.HEALTHY,
                  'dot-warning': tile.posture === HOST_MAP_POSTURE.WARNING,
                  'dot-danger': tile.posture === HOST_MAP_POSTURE.DANGER,
                  'dot-neutral': tile.posture === HOST_MAP_POSTURE.OFFLINE,
                }"
                aria-hidden="true"
              />
              <span class="tile-hostname truncate">{{ tile.node.hostname }}</span>
            </span>
            <span class="badge font-mono tile-runtime" :class="runtimeBadgeClass(tile.node.runtime_kind)">
              {{ runtimeLabel(tile.node.runtime_kind) }}
            </span>
          </div>

          <div class="tile-primary-row">
            <strong class="tile-primary-val font-mono tabular-nums">{{ tile.primaryText }}</strong>
            <span
              v-if="activeMetric === HOST_MAP_METRIC.RTT"
              class="tile-metric-tag font-mono"
            >
              RTT
            </span>
          </div>

          <div class="tile-bars">
            <div class="tile-bar-row" :class="{ 'is-active-metric': activeMetric === HOST_MAP_METRIC.CPU }">
              <span class="tile-bar-lbl font-mono">CPU</span>
              <MetricBar :value="tile.cpuPct" :label="`${tile.node.hostname} CPU`" :show-value="false" />
            </div>
            <div class="tile-bar-row" :class="{ 'is-active-metric': activeMetric === HOST_MAP_METRIC.MEM }">
              <span class="tile-bar-lbl font-mono">MEM</span>
              <MetricBar
                :value="tile.memPct"
                :tone="(tile.memPct ?? 0) >= 70 ? 'auto' : 'emerald'"
                :label="`${tile.node.hostname} Memory`"
                :show-value="false"
              />
            </div>
            <div class="tile-bar-row" :class="{ 'is-active-metric': activeMetric === HOST_MAP_METRIC.DISK }">
              <span class="tile-bar-lbl font-mono">DISK</span>
              <MetricBar
                :value="tile.diskPct"
                :tone="(tile.diskPct ?? 0) >= 70 ? 'auto' : 'teal'"
                :label="`${tile.node.hostname} Disk`"
                :show-value="false"
              />
            </div>
          </div>
        </button>
      </div>
    </div>
  </section>
</template>

<style scoped>
.hostmap-card { padding: 0; border-radius: var(--rounded-xl); overflow: hidden; display: flex; flex-direction: column; min-width: 0; }
.hostmap-head { display: flex; flex-direction: column; gap: 8px; padding: 12px 16px; background-color: var(--surface-1); border-bottom: 1px solid var(--color-border-subtle); }
.hostmap-title-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.hostmap-title { font-size: var(--text-body-sm); font-weight: 600; color: var(--text-primary); }
.hostmap-controls { display: flex; align-items: center; justify-content: space-between; gap: 8px 12px; flex-wrap: wrap; }
.hostmap-switcher { display: inline-flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.fill-by-label { font-size: 10.5px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em; color: var(--text-muted); }
.hostmap-legend { display: inline-flex; align-items: center; gap: 10px; font-size: 10.5px; color: var(--text-muted); }
.legend-chip { display: inline-flex; align-items: center; gap: 4px; }
.hostmap-body { padding: 12px 16px; flex: 1; overflow: visible; max-height: none; }
.hostmap-body.is-scrollable-fleet { max-height: 360px; overflow-y: auto; overscroll-behavior: auto; }
@supports not selector(::-webkit-scrollbar) {
  .hostmap-body.is-scrollable-fleet { scrollbar-width: auto; scrollbar-color: var(--scrollbar-thumb) var(--scrollbar-track); }
}
.hostmap-skeleton-grid,
.hostmap-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(180px, 1fr)); gap: 10px; }
.hostmap-tile {
  display: flex; flex-direction: column; gap: 8px; padding: 10px 12px; border-radius: var(--rounded-lg);
  border: 1px solid var(--border-hostmap-offline); background-color: var(--bg-hostmap-offline);
  text-align: left; min-width: 0; cursor: pointer;
  transition: transform 0.14s ease, border-color 0.14s ease, background-color 0.14s ease, box-shadow 0.14s ease;
}
.hostmap-tile:hover { transform: translateY(-1px); box-shadow: var(--shadow-card-specular); }
.hostmap-tile:focus-visible { outline: var(--focus-ring-width) solid var(--focus-ring); outline-offset: 2px; }
.hostmap-tile.is-healthy { background-color: var(--bg-hostmap-healthy); border-color: var(--border-hostmap-healthy); }
.hostmap-tile.is-warning { background-color: var(--bg-hostmap-warning); border-color: var(--border-hostmap-warning); }
.hostmap-tile.is-danger { background-color: var(--bg-hostmap-danger); border-color: var(--border-hostmap-danger); }
.hostmap-tile.is-offline { background-color: var(--bg-hostmap-offline); border-color: var(--border-hostmap-offline); }
.tile-top { display: flex; align-items: center; justify-content: space-between; gap: 6px; width: 100%; min-width: 0; overflow: hidden; }
.tile-host-wrap { display: flex; align-items: center; gap: 6px; min-width: 0; flex: 1 1 0%; overflow: hidden; }
.tile-hostname { display: block; flex: 1 1 auto; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: var(--text-caption); font-weight: 600; color: var(--text-primary); }
.tile-runtime { flex-shrink: 0; height: 20px; padding: 0 6px; font-size: 10px; }
.tile-primary-row { display: flex; align-items: baseline; justify-content: space-between; gap: 8px; width: 100%; }
.tile-metric-tag { font-size: 10px; font-weight: 600; letter-spacing: 0.05em; color: var(--text-muted); }
.tile-primary-val { font-size: 18px; font-weight: 700; line-height: 1.1; color: var(--text-primary); }
.tile-bars { display: flex; flex-direction: column; gap: 4px; width: 100%; }
.tile-bar-row { display: grid; grid-template-columns: 30px minmax(0, 1fr); align-items: center; gap: 6px; }
.tile-bar-lbl { font-size: 9.5px; font-weight: 600; color: var(--text-muted); }
.tile-bar-row.is-active-metric .tile-bar-lbl { color: var(--text-primary); }
.is-pulsing { box-shadow: 0 0 0 0 var(--color-status-online-bg); animation: hostmap-pulse 2.4s ease-out infinite; }
@keyframes hostmap-pulse {
  0% { box-shadow: 0 0 0 0 var(--color-status-online-bg); }
  70% { box-shadow: 0 0 0 6px transparent; }
  100% { box-shadow: 0 0 0 0 transparent; }
}
@media (prefers-reduced-motion: reduce) {
  .is-pulsing { animation: none; }
  .hostmap-tile:hover { transform: none; }
}
</style>
