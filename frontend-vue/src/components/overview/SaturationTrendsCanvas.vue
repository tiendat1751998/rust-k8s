<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from 'vue';
import type { NodeMetricPoint } from '@/api/telemetry';
import { useAppStore } from '@/stores/appStore';
import { computeRatioPct, formatPct, formatRateBytes, formatRttMs } from '@/utils/format';

const props = withDefaults(
  defineProps<{
    points: NodeMetricPoint[];
    connectedAgents: number | null;
    tunnelHealthy: boolean | null;
    avgRttMs: number | null;
    title?: string;
    compact?: boolean;
  }>(),
  {
    title: '15-Minute Saturation Trends (node_metrics_raw)',
    compact: false,
  },
);

const app = useAppStore();
const canvasRef = ref<HTMLCanvasElement | null>(null);
const cpuSwatchRef = ref<HTMLSpanElement | null>(null);
const memSwatchRef = ref<HTMLSpanElement | null>(null);
const diskSwatchRef = ref<HTMLSpanElement | null>(null);
const netSwatchRef = ref<HTMLSpanElement | null>(null);
const gridSwatchRef = ref<HTMLSpanElement | null>(null);

const latestPoint = computed(() =>
  props.points.length > 0 ? props.points[props.points.length - 1] : null,
);

const latestMemPct = computed(() =>
  computeRatioPct(latestPoint.value?.mem_used_bytes, latestPoint.value?.mem_total_bytes),
);
const latestDiskPct = computed(() =>
  computeRatioPct(latestPoint.value?.disk_used_bytes, latestPoint.value?.disk_total_bytes),
);

function resolveColor(el: HTMLElement | null): string {
  if (!el || typeof window === 'undefined') return 'CanvasText';
  const color = window.getComputedStyle(el).color;
  return color || 'CanvasText';
}

function drawLineSeries(
  ctx: CanvasRenderingContext2D,
  values: (number | null)[],
  maxVal: number,
  color: string,
  width: number,
  height: number,
): void {
  const pad = 8;
  const plotW = Math.max(1, width - pad * 2);
  const plotH = Math.max(1, height - pad * 2);
  const count = values.length;
  if (count === 0) return;

  ctx.strokeStyle = color;
  ctx.lineWidth = 2;
  ctx.beginPath();
  let started = false;
  values.forEach((v, idx) => {
    if (v === null || !Number.isFinite(v)) {
      started = false;
      return;
    }
    const x = count === 1 ? pad + plotW / 2 : pad + (idx / (count - 1)) * plotW;
    const clamped = Math.min(maxVal, Math.max(0, v));
    const y = pad + plotH - (clamped / Math.max(1, maxVal)) * plotH;
    if (!started) {
      ctx.moveTo(x, y);
      started = true;
    } else {
      ctx.lineTo(x, y);
    }
  });
  ctx.stroke();
}

function renderCanvas(): void {
  const canvas = canvasRef.value;
  if (!canvas || props.points.length === 0) return;
  let ctx: CanvasRenderingContext2D | null = null;
  try {
    ctx = canvas.getContext('2d');
  } catch {
    ctx = null;
  }
  if (!ctx) return;

  const w = canvas.clientWidth > 0 ? canvas.clientWidth : 640;
  const h = props.compact ? 110 : 148;
  canvas.width = w;
  canvas.height = h;
  ctx.clearRect(0, 0, w, h);

  ctx.strokeStyle = resolveColor(gridSwatchRef.value);
  ctx.lineWidth = 1;
  for (let i = 1; i <= 3; i += 1) {
    const y = (h / 4) * i;
    ctx.beginPath();
    ctx.moveTo(0, y);
    ctx.lineTo(w, y);
    ctx.stroke();
  }

  const cpuVals = props.points.map((p) => p.cpu_pct);
  const memVals = props.points.map((p) => computeRatioPct(p.mem_used_bytes, p.mem_total_bytes));
  const diskVals = props.points.map((p) => computeRatioPct(p.disk_used_bytes, p.disk_total_bytes));
  const netRates = props.points.map((p) =>
    p.net_rx_bytes_sec !== null && p.net_tx_bytes_sec !== null
      ? p.net_rx_bytes_sec + p.net_tx_bytes_sec
      : null,
  );
  const maxNet = Math.max(1024, ...netRates.filter((v): v is number => v !== null));

  drawLineSeries(ctx, cpuVals, 100, resolveColor(cpuSwatchRef.value), w, h);
  drawLineSeries(ctx, memVals, 100, resolveColor(memSwatchRef.value), w, h);
  drawLineSeries(ctx, diskVals, 100, resolveColor(diskSwatchRef.value), w, h);
  drawLineSeries(ctx, netRates, maxNet, resolveColor(netSwatchRef.value), w, h);
}

watch(
  [() => props.points, () => app.theme],
  async () => {
    await nextTick();
    renderCanvas();
  },
  { deep: true },
);

onMounted(() => {
  renderCanvas();
  if (typeof window !== 'undefined') {
    window.addEventListener('resize', renderCanvas);
  }
});

onUnmounted(() => {
  if (typeof window !== 'undefined') {
    window.removeEventListener('resize', renderCanvas);
  }
});
</script>

<template>
  <section class="card trends-card" aria-label="Saturation Trends">
    <header class="trends-head">
      <div>
        <h2 class="trends-title">{{ title }}</h2>
        <div class="trends-legend font-mono">
          <span class="leg-item"><span ref="cpuSwatchRef" class="swatch-cpu status-dot-6px" /> CPU %</span>
          <span class="leg-item"><span ref="memSwatchRef" class="swatch-mem status-dot-6px" /> Memory %</span>
          <span class="leg-item"><span ref="diskSwatchRef" class="swatch-disk status-dot-6px" /> Disk %</span>
          <span class="leg-item"><span ref="netSwatchRef" class="swatch-net status-dot-6px" /> Net Rx/Tx</span>
          <span ref="gridSwatchRef" class="swatch-grid sr-only" />
        </div>
      </div>

      <div class="trends-stats font-mono">
        <div class="stat-pill">
          <span class="stat-k">Connected Agents</span>
          <span class="stat-v">{{ connectedAgents ?? '--' }}</span>
        </div>
        <div class="stat-pill">
          <span class="stat-k">Tunnel Health</span>
          <span class="stat-v">
            {{ tunnelHealthy === null ? '--' : tunnelHealthy ? 'Healthy' : 'Degraded' }}
          </span>
        </div>
        <div class="stat-pill">
          <span class="stat-k">Avg Tunnel RTT</span>
          <span class="stat-v">{{ formatRttMs(avgRttMs) }}</span>
        </div>
      </div>
    </header>

    <div v-if="points.length === 0" class="trends-empty">
      No telemetry samples in the last 15m window.
    </div>
    <template v-else>
      <div class="desktop-chart">
        <canvas
          ref="canvasRef"
          class="trends-canvas"
          :class="{ 'is-compact': compact }"
          aria-label="CPU, Memory, Disk, and Network saturation trend lines"
        />
      </div>
      <div class="mobile-spark-grid font-mono">
        <div class="spark-item"><span>CPU</span><strong>{{ formatPct(latestPoint?.cpu_pct) }}</strong></div>
        <div class="spark-item"><span>Mem</span><strong>{{ formatPct(latestMemPct) }}</strong></div>
        <div class="spark-item"><span>Disk</span><strong>{{ formatPct(latestDiskPct) }}</strong></div>
        <div class="spark-item"><span>Net</span><strong>{{ formatRateBytes(latestPoint?.net_rx_bytes_sec) }}</strong></div>
      </div>
    </template>
  </section>
</template>

<style scoped>
.trends-card { padding: 12px 14px; display: flex; flex-direction: column; gap: 10px; }
.trends-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.trends-title { font-size: var(--text-body-sm); font-weight: 600; color: var(--text-primary); }
.trends-legend { margin-top: 4px; display: flex; flex-wrap: wrap; gap: 12px; font-size: 11px; color: var(--text-secondary); }
.leg-item { display: inline-flex; align-items: center; gap: 5px; }
.swatch-cpu { color: var(--color-primary); background-color: var(--color-primary); }
.swatch-mem { color: var(--color-status-online); background-color: var(--color-status-online); }
.swatch-disk { color: var(--color-status-warning); background-color: var(--color-status-warning); }
.swatch-net { color: var(--color-badge-docker-fg); background-color: var(--color-badge-docker-fg); }
.swatch-grid { color: var(--color-border-subtle); }

.trends-stats { display: flex; flex-wrap: wrap; gap: 12px; font-size: var(--text-caption); }
.stat-pill { display: flex; flex-direction: column; gap: 2px; }
.stat-k { font-size: 10.5px; text-transform: uppercase; color: var(--text-muted); }
.stat-v { color: var(--text-primary); font-weight: 600; }

.trends-empty { padding: 20px 8px; text-align: center; font-size: var(--text-caption); color: var(--text-muted); }
.trends-canvas { display: block; width: 100%; height: 148px; }
.trends-canvas.is-compact { height: 110px; }
.mobile-spark-grid { display: none; }

@media (max-width: 767.98px) {
  .desktop-chart { display: none; }
  .mobile-spark-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 8px;
  }
  .spark-item {
    display: flex;
    justify-content: space-between;
    padding: 8px 10px;
    border-radius: var(--rounded-md);
    background-color: var(--color-surface-inset);
    font-size: var(--text-caption);
  }
}
</style>
