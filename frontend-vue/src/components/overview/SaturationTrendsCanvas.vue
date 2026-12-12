<script lang="ts">
export const UPLOT_MAX_POINTS = 720;
export const NET_SCALE_MIN_MAX_BYTES = 102_400;

export function computeNetScaleRange(
  _u: unknown,
  _min: number,
  max: number | null | undefined,
): [number, number] {
  const safeMax = typeof max === 'number' && Number.isFinite(max) && max > 0 ? max : 0;
  return [0, Math.max(safeMax * 1.25, NET_SCALE_MIN_MAX_BYTES)];
}

export function computePctScaleRange(
  _u: unknown,
  _min: number | null,
  max: number | null | undefined,
): [number, number] {
  const safeMax = typeof max === 'number' && Number.isFinite(max) && max > 0 ? max : 0;
  const ceiling = Math.min(100, Math.max(35, Math.ceil((safeMax * 1.35) / 10) * 10));
  return [0, ceiling];
}
</script>

<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, reactive, ref, watch } from 'vue';
import uPlot from 'uplot';
import type { MetricsRange, NodeMetricPoint } from '@/api/telemetry';
import { useAppStore } from '@/stores/appStore';
import {
  findNearestTimestampIndex,
  useChartCrosshairSync,
} from '@/composables/useChartCrosshairSync';
import EmptyState from '@/components/common/EmptyState.vue';
import MetricBar from '@/components/common/MetricBar.vue';
import { computeRatioPct, formatPct, formatRateBytes, formatRttMs } from '@/utils/format';

interface NormalizedPoint {
  tsSec: number;
  cpu: number | null;
  mem: number | null;
  disk: number | null;
  net: number | null;
}

interface CursorWithLock extends uPlot.Cursor {
  _lock?: boolean;
}

interface TooltipSeriesRow {
  key: SeriesKey;
  label: string;
  swatchClass: string;
  value: string;
}

const TOOLTIP_OFFSET_X = 14;
const TOOLTIP_MAX_WIDTH = 228;
const TOOLTIP_TOP_MIN = 6;
const TOOLTIP_TOP_RESERVE = 112;
const TOOLTIP_FLIP_RATIO = 0.5;

const props = withDefaults(
  defineProps<{
    points: NodeMetricPoint[];
    connectedAgents: number | null;
    tunnelHealthy: boolean | null;
    avgRttMs: number | null;
    title?: string;
    windowLabel?: string;
    compact?: boolean;
    range?: MetricsRange;
    ranges?: MetricsRange[];
    syncScope?: string;
    chartId?: string;
  }>(),
  {
    title: '15-Minute Fleet Saturation',
    windowLabel: '15m',
    compact: false,
    range: undefined,
    ranges: undefined,
    syncScope: undefined,
    chartId: undefined,
  },
);

const emit = defineEmits<{
  'update:range': [range: MetricsRange];
}>();

const SERIES_KEY = {
  CPU: 'cpu',
  MEM: 'mem',
  DISK: 'disk',
  NET: 'net',
} as const;

type SeriesKey = (typeof SERIES_KEY)[keyof typeof SERIES_KEY];

const SERIES_INDEX: Record<SeriesKey, number> = {
  [SERIES_KEY.CPU]: 1,
  [SERIES_KEY.MEM]: 2,
  [SERIES_KEY.DISK]: 3,
  [SERIES_KEY.NET]: 4,
};

const app = useAppStore();
const chartHostRef = ref<HTMLElement | null>(null);
const seriesVisible = reactive<Record<SeriesKey, boolean>>({
  [SERIES_KEY.CPU]: true,
  [SERIES_KEY.MEM]: true,
  [SERIES_KEY.DISK]: true,
  [SERIES_KEY.NET]: true,
});
const activeIdx = ref<number | null>(null);
const isPinned = ref(false);
const tooltipLeft = ref(0);
const tooltipTop = ref(0);
const tooltipFlipLeft = ref(false);
let uplotInstance: uPlot | null = null;
let resizeObserver: ResizeObserver | null = null;
let lastHandledMouseUpEvent: Event | null = null;

const crosshairSync = useChartCrosshairSync(
  () => props.syncScope,
  (tsSec) => {
    const u = uplotInstance;
    const pts = normalizedPoints.value;
    if (!u || pts.length < 2 || isPinned.value) return;
    if (tsSec === null) {
      activeIdx.value = null;
      u.setCursor({ left: -10, top: -10 }, false);
      return;
    }
    const idx = findNearestTimestampIndex(pts.map((p) => p.tsSec), tsSec);
    if (idx === null) return;
    const left = u.valToPos(pts[idx].tsSec, 'x');
    if (Number.isFinite(left)) {
      const overLeft = u.over?.offsetLeft || Number.parseFloat(u.over?.style.left ?? '') || 0;
      const overWidth = u.over?.clientWidth || u.width;
      const chartWidth = u.width || overLeft + overWidth;
      activeIdx.value = idx;
      tooltipFlipLeft.value =
        overLeft + left + TOOLTIP_OFFSET_X + TOOLTIP_MAX_WIDTH > chartWidth ||
        left > overWidth * TOOLTIP_FLIP_RATIO;
      tooltipLeft.value = Math.max(0, Math.round(overLeft + left));
      tooltipTop.value = TOOLTIP_TOP_MIN;
      u.setCursor({ left, top: 0 }, false);
    }
  },
  () => props.chartId,
);

function toggleSeries(key: SeriesKey): void {
  const next = !seriesVisible[key];
  seriesVisible[key] = next;
  uplotInstance?.setSeries(SERIES_INDEX[key], { show: next });
}

const chartHeight = computed(() => (props.compact ? 128 : 184));

const normalizedPoints = computed<NormalizedPoint[]>(() => {
  const parsed: NormalizedPoint[] = [];
  for (const p of props.points) {
    const ms = Date.parse(p.ts);
    if (!Number.isFinite(ms)) continue;
    const cpu = Number.isFinite(p.cpu_pct) ? Math.min(100, Math.max(0, p.cpu_pct)) : null;
    const mem = computeRatioPct(p.mem_used_bytes, p.mem_total_bytes);
    const disk = computeRatioPct(p.disk_used_bytes, p.disk_total_bytes);
    const net =
      p.net_rx_bytes_sec !== null &&
      p.net_tx_bytes_sec !== null &&
      Number.isFinite(p.net_rx_bytes_sec) &&
      Number.isFinite(p.net_tx_bytes_sec)
        ? Math.max(0, p.net_rx_bytes_sec + p.net_tx_bytes_sec)
        : null;
    parsed.push({ tsSec: ms / 1000, cpu, mem, disk, net });
  }
  parsed.sort((a, b) => a.tsSec - b.tsSec);
  return parsed.length > UPLOT_MAX_POINTS ? parsed.slice(-UPLOT_MAX_POINTS) : parsed;
});

const hasEnoughSamples = computed(() => normalizedPoints.value.length >= 2);

const latestPoint = computed(() =>
  props.points.length > 0 ? props.points[props.points.length - 1] : null,
);

const latestMemPct = computed(() =>
  computeRatioPct(latestPoint.value?.mem_used_bytes, latestPoint.value?.mem_total_bytes),
);
const latestDiskPct = computed(() =>
  computeRatioPct(latestPoint.value?.disk_used_bytes, latestPoint.value?.disk_total_bytes),
);
const latestNetRate = computed(() => {
  const pt = latestPoint.value;
  if (!pt) return null;
  const rx = pt.net_rx_bytes_sec !== null && Number.isFinite(pt.net_rx_bytes_sec) ? pt.net_rx_bytes_sec : null;
  const tx = pt.net_tx_bytes_sec !== null && Number.isFinite(pt.net_tx_bytes_sec) ? pt.net_tx_bytes_sec : null;
  if (rx === null && tx === null) return null;
  return Math.max(0, (rx ?? 0) + (tx ?? 0));
});

const activePoint = computed<NormalizedPoint | null>(() => {
  const idx = activeIdx.value;
  if (idx === null || idx < 0 || idx >= normalizedPoints.value.length) return null;
  return normalizedPoints.value[idx] ?? null;
});

const displayCpuPct = computed(() =>
  activePoint.value ? activePoint.value.cpu : (latestPoint.value?.cpu_pct ?? null),
);
const displayMemPct = computed(() =>
  activePoint.value ? activePoint.value.mem : latestMemPct.value,
);
const displayDiskPct = computed(() =>
  activePoint.value ? activePoint.value.disk : latestDiskPct.value,
);
const displayNetRate = computed(() =>
  activePoint.value ? activePoint.value.net : latestNetRate.value,
);

const tooltipStyle = computed(() => ({
  left: `${tooltipLeft.value}px`,
  top: `${tooltipTop.value}px`,
}));

const tooltipRows = computed<TooltipSeriesRow[]>(() => {
  const pt = activePoint.value;
  if (!pt) return [];
  const rows: TooltipSeriesRow[] = [];
  if (seriesVisible.cpu) {
    rows.push({
      key: SERIES_KEY.CPU,
      label: 'CPU',
      swatchClass: 'swatch-cpu',
      value: formatPct(pt.cpu),
    });
  }
  if (seriesVisible.mem) {
    rows.push({
      key: SERIES_KEY.MEM,
      label: 'Memory',
      swatchClass: 'swatch-mem',
      value: formatPct(pt.mem),
    });
  }
  if (seriesVisible.disk) {
    rows.push({
      key: SERIES_KEY.DISK,
      label: 'Disk',
      swatchClass: 'swatch-disk',
      value: formatPct(pt.disk),
    });
  }
  if (seriesVisible.net) {
    rows.push({
      key: SERIES_KEY.NET,
      label: 'Network',
      swatchClass: 'swatch-net',
      value: formatRateBytes(pt.net),
    });
  }
  return rows;
});

function formatTooltipTimestamp(tsSec: number): string {
  const d = new Date(tsSec * 1000);
  if (Number.isNaN(d.getTime())) return '--:--:--';
  const mon = d.toLocaleString('en-US', { month: 'short' });
  const day = String(d.getDate()).padStart(2, '0');
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  const ss = String(d.getSeconds()).padStart(2, '0');
  return `${mon} ${day}, ${hh}:${mm}:${ss}`;
}

function readCssToken(styles: CSSStyleDeclaration | null, name: string, fallback: string): string {
  if (!styles) return fallback;
  const val = styles.getPropertyValue(name).trim();
  return val.length > 0 ? val : fallback;
}

function readChartTokens() {
  const styles =
    typeof window !== 'undefined' && typeof getComputedStyle === 'function'
      ? getComputedStyle(document.documentElement)
      : null;
  return {
    cpu: readCssToken(styles, '--chart-cpu', 'currentColor'),
    mem: readCssToken(styles, '--chart-mem', 'currentColor'),
    disk: readCssToken(styles, '--chart-disk', 'currentColor'),
    net: readCssToken(styles, '--chart-net', 'currentColor'),
    pointFill: readCssToken(styles, '--surface-2', 'var(--surface-2)'),
    grid: readCssToken(styles, '--chart-grid', 'currentColor'),
    axis: readCssToken(styles, '--chart-axis', 'currentColor'),
    mono: readCssToken(styles, '--font-mono', 'monospace'),
  };
}

type ChartTokens = ReturnType<typeof readChartTokens>;

function resolveSeriesStroke(tokens: ChartTokens, seriesIdx: number): string {
  switch (seriesIdx) {
    case SERIES_INDEX.cpu:
      return tokens.cpu;
    case SERIES_INDEX.mem:
      return tokens.mem;
    case SERIES_INDEX.disk:
      return tokens.disk;
    case SERIES_INDEX.net:
      return tokens.net;
    default:
      return tokens.axis;
  }
}

function resetTooltipState(): void {
  activeIdx.value = null;
  isPinned.value = false;
}

function unlockAndClearPlotCursor(): void {
  if (!uplotInstance) return;
  const cursor = uplotInstance.cursor as CursorWithLock;
  cursor._lock = false;
  uplotInstance.setCursor({ left: -10, top: -10 });
}

function unpinTooltip(): void {
  if (!isPinned.value && activeIdx.value === null) return;
  resetTooltipState();
  unlockAndClearPlotCursor();
}

function onWindowKeydown(event: KeyboardEvent): void {
  if (event.key !== 'Escape' || !isPinned.value) return;
  if (document.body.querySelector('.modal-backdrop')) return;
  const drawers = document.body.querySelectorAll('.drawer-backdrop');
  const topDrawer = drawers.length > 0 ? drawers[drawers.length - 1] : null;
  if (topDrawer && (!chartHostRef.value || !topDrawer.contains(chartHostRef.value))) {
    return;
  }
  event.preventDefault();
  event.stopImmediatePropagation();
  unpinTooltip();
}

function handleSetCursor(u: uPlot): void {
  const cursor = u.cursor as CursorWithLock;
  const locked = Boolean(cursor.lock && cursor._lock);
  const idx = cursor.idx;
  const cursorLeft = cursor.left;
  const cursorTop = cursor.top;
  const pointsLen = normalizedPoints.value.length;

  const pxRatio =
    typeof window !== 'undefined' && window.devicePixelRatio > 0 ? window.devicePixelRatio : 1;
  const overLeft = u.over?.offsetLeft || Number.parseFloat(u.over?.style.left ?? '') || 0;
  const overTop = u.over?.offsetTop || Number.parseFloat(u.over?.style.top ?? '') || 0;
  const overWidth =
    u.over?.clientWidth || (u.bbox?.width ? u.bbox.width / pxRatio : u.width);
  const overHeight =
    u.over?.clientHeight || (u.bbox?.height ? u.bbox.height / pxRatio : chartHeight.value);

  const cursorEvent = cursor.event;
  let releasedOutsidePlot = false;
  if (
    cursorEvent &&
    cursorEvent.type === 'mouseup' &&
    cursorEvent !== lastHandledMouseUpEvent &&
    u.over
  ) {
    lastHandledMouseUpEvent = cursorEvent;
    const overRect = u.over.getBoundingClientRect();
    const rawLeft = cursorEvent.clientX - overRect.left;
    const rawTop = cursorEvent.clientY - overRect.top;
    if (rawLeft < -1 || rawLeft > overWidth + 1 || rawTop < -1 || rawTop > overHeight + 1) {
      releasedOutsidePlot = true;
    }
  }

  if (
    !releasedOutsidePlot &&
    typeof idx === 'number' &&
    idx >= 0 &&
    idx < pointsLen &&
    typeof cursorLeft === 'number' &&
    Number.isFinite(cursorLeft) &&
    cursorLeft >= 0 &&
    cursorLeft <= overWidth + 1
  ) {
    const clampedCursorLeft = Math.min(overWidth, Math.max(0, cursorLeft));
    const chartWidth = u.width || overLeft + overWidth;
    activeIdx.value = idx;
    isPinned.value = locked;

    tooltipFlipLeft.value =
      overLeft + clampedCursorLeft + TOOLTIP_OFFSET_X + TOOLTIP_MAX_WIDTH > chartWidth ||
      clampedCursorLeft > overWidth * TOOLTIP_FLIP_RATIO;
    tooltipLeft.value = Math.min(
      Math.round(overLeft + overWidth),
      Math.max(0, Math.round(overLeft + clampedCursorLeft)),
    );

    const rawTop =
      typeof cursorTop === 'number' && Number.isFinite(cursorTop) && cursorTop >= 0
        ? overTop + cursorTop - 16
        : overTop + TOOLTIP_TOP_MIN;
    const maxTop = Math.max(TOOLTIP_TOP_MIN, overTop + overHeight - TOOLTIP_TOP_RESERVE);
    tooltipTop.value = Math.round(Math.min(maxTop, Math.max(TOOLTIP_TOP_MIN, rawTop)));
    crosshairSync.publish(normalizedPoints.value[idx]?.tsSec ?? null);
    return;
  }

  isPinned.value = false;
  activeIdx.value = null;
  crosshairSync.publish(null);
  if (locked) {
    cursor._lock = false;
  }
  if (typeof cursorLeft === 'number' && Number.isFinite(cursorLeft) && cursorLeft >= 0) {
    u.setCursor({ left: -10, top: -10 }, false);
  }
}

function parseCssColorRgb(rawColor: string): [number, number, number] | null {
  const trimmed = rawColor.trim();
  if (!trimmed || trimmed === 'currentColor') return null;
  if (trimmed.startsWith('#')) {
    const hex = trimmed.slice(1);
    if (hex.length === 3 || hex.length === 4) {
      const r = Number.parseInt(hex[0] + hex[0], 16);
      const g = Number.parseInt(hex[1] + hex[1], 16);
      const b = Number.parseInt(hex[2] + hex[2], 16);
      return Number.isFinite(r) && Number.isFinite(g) && Number.isFinite(b) ? [r, g, b] : null;
    }
    if (hex.length === 6 || hex.length === 8) {
      const r = Number.parseInt(hex.slice(0, 2), 16);
      const g = Number.parseInt(hex.slice(2, 4), 16);
      const b = Number.parseInt(hex.slice(4, 6), 16);
      return Number.isFinite(r) && Number.isFinite(g) && Number.isFinite(b) ? [r, g, b] : null;
    }
    return null;
  }
  const rgbMatch = trimmed.match(/^rgba?\(\s*(\d{1,3})[\s,]+(\d{1,3})[\s,]+(\d{1,3})/i);
  if (!rgbMatch) return null;
  return [Number(rgbMatch[1]), Number(rgbMatch[2]), Number(rgbMatch[3])];
}

function buildAreaGradient(
  u: uPlot,
  tokenColor: string,
  topAlpha: number,
  bottomAlpha = 0.02,
): CanvasGradient | string {
  const rgb = parseCssColorRgb(tokenColor);
  if (!rgb) return 'transparent';
  const [r, g, b] = rgb;
  const top = Number.isFinite(u.bbox?.top) ? u.bbox.top : 0;
  const h = Number.isFinite(u.bbox?.height) && u.bbox.height > 0 ? u.bbox.height : chartHeight.value;
  const grad = u.ctx.createLinearGradient(0, top, 0, top + h);
  grad.addColorStop(0, `rgb(${r} ${g} ${b} / ${topAlpha})`);
  grad.addColorStop(1, `rgb(${r} ${g} ${b} / ${bottomAlpha})`);
  return grad;
}

function buildAlignedData(items: NormalizedPoint[]): uPlot.AlignedData {
  return [
    items.map((p) => p.tsSec),
    items.map((p) => p.cpu),
    items.map((p) => p.mem),
    items.map((p) => p.disk),
    items.map((p) => p.net),
  ];
}

function destroyPlot(): void {
  resetTooltipState();
  lastHandledMouseUpEvent = null;
  if (uplotInstance) {
    uplotInstance.destroy();
    uplotInstance = null;
  }
}

function disconnectResizeObserver(): void {
  if (resizeObserver) {
    resizeObserver.disconnect();
    resizeObserver = null;
  }
}

function attachResizeObserver(el: HTMLElement): void {
  disconnectResizeObserver();
  if (typeof ResizeObserver === 'undefined') return;
  resizeObserver = new ResizeObserver((entries) => {
    const entry = entries[0];
    const width = entry ? Math.floor(entry.contentRect.width) : Math.floor(el.clientWidth);
    if (width >= 200 && uplotInstance) {
      uplotInstance.setSize({ width, height: chartHeight.value });
      if (activeIdx.value !== null) {
        handleSetCursor(uplotInstance);
      }
    }
  });
  resizeObserver.observe(el);
}

function syncChart(forceRebuild = false): void {
  const host = chartHostRef.value;
  if (!hasEnoughSamples.value || !host) {
    destroyPlot();
    return;
  }

  const alignedData = buildAlignedData(normalizedPoints.value);
  if (activeIdx.value !== null && activeIdx.value >= normalizedPoints.value.length) {
    resetTooltipState();
    unlockAndClearPlotCursor();
  }
  if (uplotInstance && !forceRebuild) {
    uplotInstance.setData(alignedData);
    return;
  }

  destroyPlot();
  const tokens = readChartTokens();
  const splinePaths = uPlot.paths.spline?.();
  const width = Math.max(240, Math.floor(host.clientWidth || 640));
  const opts: uPlot.Options = {
    width,
    height: chartHeight.value,
    legend: { show: false },
    cursor: {
      show: true,
      x: true,
      y: true,
      lock: true,
      points: {
        size: 8,
        width: 2,
        stroke: (_u, seriesIdx) => resolveSeriesStroke(tokens, seriesIdx),
        fill: () => tokens.pointFill,
      },
      drag: { x: false, y: false },
    },
    hooks: {
      setCursor: [(u) => handleSetCursor(u)],
    },
    scales: {
      x: { time: true },
      pct: { auto: true, range: computePctScaleRange },
      net: { auto: true, range: computeNetScaleRange },
    },
    series: [
      {},
      {
        label: 'CPU %',
        scale: 'pct',
        show: seriesVisible.cpu,
        stroke: tokens.cpu,
        width: 2.2,
        points: { show: false },
        ...(splinePaths ? { paths: splinePaths } : {}),
        fill: (u) => buildAreaGradient(u, tokens.cpu, 0.28, 0.02),
        value: (_u, v) => formatPct(v),
      },
      {
        label: 'Memory %',
        scale: 'pct',
        show: seriesVisible.mem,
        stroke: tokens.mem,
        width: 2.2,
        points: { show: false },
        ...(splinePaths ? { paths: splinePaths } : {}),
        fill: (u) => buildAreaGradient(u, tokens.mem, 0.22, 0.02),
        value: (_u, v) => formatPct(v),
      },
      {
        label: 'Disk %',
        scale: 'pct',
        show: seriesVisible.disk,
        stroke: tokens.disk,
        width: 2.2,
        points: { show: false },
        ...(splinePaths ? { paths: splinePaths } : {}),
        fill: (u) => buildAreaGradient(u, tokens.disk, 0.16, 0.01),
        value: (_u, v) => formatPct(v),
      },
      {
        label: 'Net Rx/Tx',
        scale: 'net',
        show: seriesVisible.net,
        stroke: tokens.net,
        width: 2.2,
        points: { show: false },
        ...(splinePaths ? { paths: splinePaths } : {}),
        fill: (u) => buildAreaGradient(u, tokens.net, 0.16, 0.01),
        value: (_u, v) => formatRateBytes(v),
      },
    ],
    axes: [
      {
        stroke: tokens.axis,
        grid: { stroke: tokens.grid, width: 1 },
        ticks: { stroke: tokens.grid, width: 1 },
        font: `11px ${tokens.mono}`,
        space: 80,
      },
      {
        scale: 'pct',
        stroke: tokens.axis,
        grid: { stroke: tokens.grid, width: 1 },
        ticks: { stroke: tokens.grid, width: 1 },
        font: `11px ${tokens.mono}`,
        values: (_u, vals) => vals.map((v) => `${Math.round(v)}%`),
      },
      {
        side: 1,
        scale: 'net',
        stroke: tokens.axis,
        grid: { show: false },
        ticks: { stroke: tokens.grid, width: 1 },
        font: `11px ${tokens.mono}`,
        size: 88,
        values: (_u, vals) => vals.map((v) => formatRateBytes(v)),
      },
    ],
  };

  uplotInstance = new uPlot(opts, alignedData, host);
}

watch(chartHostRef, (el) => {
  if (el) {
    attachResizeObserver(el);
  } else {
    disconnectResizeObserver();
    destroyPlot();
  }
});

watch(
  normalizedPoints,
  async () => {
    await nextTick();
    syncChart(false);
  },
  { flush: 'post' },
);

watch(
  [() => app.theme, () => props.compact],
  async () => {
    await nextTick();
    syncChart(true);
  },
);

onMounted(async () => {
  window.addEventListener('keydown', onWindowKeydown, true);
  await nextTick();
  if (chartHostRef.value) {
    attachResizeObserver(chartHostRef.value);
  }
  syncChart(true);
});

onUnmounted(() => {
  window.removeEventListener('keydown', onWindowKeydown, true);
  crosshairSync.dispose();
  disconnectResizeObserver();
  destroyPlot();
});
</script>

<template>
  <section class="card trends-card" aria-label="Saturation Trends">
    <header class="trends-head">
      <div class="trends-title-group">
        <h2 class="trends-title">{{ title }}</h2>
        <div class="trends-stats font-mono">
          <div class="trends-stat">
            <span class="stat-k">Connected Agents</span>
            <span class="stat-v">{{ connectedAgents ?? '--' }}</span>
          </div>
          <div class="trends-stat">
            <span class="stat-k">Tunnel Health</span>
            <span
              class="stat-v"
              :class="{
                'is-ok': tunnelHealthy === true,
                'is-warn': tunnelHealthy === false,
              }"
            >
              {{ tunnelHealthy === null ? '--' : tunnelHealthy ? 'Healthy' : 'Degraded' }}
            </span>
          </div>
          <div class="trends-stat">
            <span class="stat-k">Avg RTT</span>
            <span class="stat-v">{{ formatRttMs(avgRttMs) }}</span>
          </div>
        </div>
      </div>

      <div class="trends-head-right">
        <slot name="controls" />
        <div
          v-if="ranges && ranges.length > 0"
          class="trends-range-pills"
          role="group"
          aria-label="Trend window range"
        >
          <button
            v-for="r in ranges"
            :key="r"
            type="button"
            class="range-pill-btn font-mono"
            :class="{ 'is-active': range === r }"
            :aria-pressed="range === r"
            :data-testid="`trends-range-${r}`"
            @click="emit('update:range', r)"
          >
            {{ r }}
          </button>
        </div>

        <div class="trends-legend font-mono" aria-label="Series latest telemetry">
          <button
            type="button"
            class="leg-item legend-toggle-btn"
            :class="{ 'is-hidden': !seriesVisible.cpu }"
            :aria-pressed="seriesVisible.cpu"
            data-series="cpu"
            @click="toggleSeries(SERIES_KEY.CPU)"
          >
            <span class="swatch-cpu status-dot-6px" />
            <span class="leg-k">CPU</span>
            <strong class="leg-v">{{ formatPct(displayCpuPct) }}</strong>
          </button>
          <button
            type="button"
            class="leg-item legend-toggle-btn"
            :class="{ 'is-hidden': !seriesVisible.mem }"
            :aria-pressed="seriesVisible.mem"
            data-series="mem"
            @click="toggleSeries(SERIES_KEY.MEM)"
          >
            <span class="swatch-mem status-dot-6px" />
            <span class="leg-k">Mem</span>
            <strong class="leg-v">{{ formatPct(displayMemPct) }}</strong>
          </button>
          <button
            type="button"
            class="leg-item legend-toggle-btn"
            :class="{ 'is-hidden': !seriesVisible.disk }"
            :aria-pressed="seriesVisible.disk"
            data-series="disk"
            @click="toggleSeries(SERIES_KEY.DISK)"
          >
            <span class="swatch-disk status-dot-6px" />
            <span class="leg-k">Disk</span>
            <strong class="leg-v">{{ formatPct(displayDiskPct) }}</strong>
          </button>
          <button
            type="button"
            class="leg-item legend-toggle-btn"
            :class="{ 'is-hidden': !seriesVisible.net }"
            :aria-pressed="seriesVisible.net"
            data-series="net"
            @click="toggleSeries(SERIES_KEY.NET)"
          >
            <span class="swatch-net status-dot-6px" />
            <span class="leg-k">Net</span>
            <strong class="leg-v">{{ formatRateBytes(displayNetRate) }}</strong>
          </button>
        </div>
      </div>
    </header>

    <div class="trends-body">
      <EmptyState
        v-if="!hasEnoughSamples"
        compact
        icon="activity"
        title="Awaiting telemetry samples"
        :description="`No telemetry samples in the last ${windowLabel} window.`"
      />
      <template v-else>
        <div class="desktop-chart">
          <div
            ref="chartHostRef"
            class="trends-uplot-host"
            :class="{ 'is-compact': compact }"
            aria-label="CPU, Memory, Disk, and Network saturation trend lines"
          />
          <div
            v-if="activePoint"
            class="trends-tooltip font-mono"
            :class="{ 'is-flipped': tooltipFlipLeft, 'is-pinned': isPinned }"
            :style="tooltipStyle"
            data-testid="trends-chart-tooltip"
            role="status"
          >
            <div class="tooltip-head">
              <span class="tooltip-ts tabular-nums">{{ formatTooltipTimestamp(activePoint.tsSec) }}</span>
              <span v-if="isPinned" class="tooltip-pin-badge">Pinned</span>
            </div>
            <div v-if="tooltipRows.length > 0" class="tooltip-rows">
              <div v-for="row in tooltipRows" :key="row.key" class="tooltip-row">
                <span class="tooltip-series">
                  <span class="status-dot-6px" :class="row.swatchClass" aria-hidden="true" />
                  <span class="tooltip-lbl">{{ row.label }}</span>
                </span>
                <strong class="tooltip-val tabular-nums">{{ row.value }}</strong>
              </div>
            </div>
            <div v-else class="tooltip-empty">All series hidden</div>
            <div class="tooltip-hint">
              {{ isPinned ? 'Click to release · Esc' : 'Click point to pin' }}
            </div>
          </div>
        </div>
        <div class="mobile-spark-grid font-mono">
          <div class="spark-item">
            <span class="spark-lbl">CPU</span>
            <MetricBar :value="latestPoint?.cpu_pct ?? null" label="CPU" :segments="6" show-value />
          </div>
          <div class="spark-item">
            <span class="spark-lbl">Memory</span>
            <MetricBar :value="latestMemPct" label="Memory" :segments="6" show-value tone="teal" />
          </div>
          <div class="spark-item">
            <span class="spark-lbl">Disk</span>
            <MetricBar :value="latestDiskPct" label="Disk" :segments="6" show-value />
          </div>
          <div class="spark-item spark-item-net">
            <span class="spark-lbl">Network</span>
            <strong>{{ formatRateBytes(latestNetRate) }}</strong>
          </div>
        </div>
      </template>
    </div>
  </section>
</template>

<style scoped>
.trends-card {
  padding: 0;
  border-radius: var(--rounded-xl);
  overflow: visible;
  display: flex;
  flex-direction: column;
}
.trends-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px 16px;
  flex-wrap: wrap;
  padding: 12px 16px;
  background-color: var(--surface-1);
  border-bottom: 1px solid var(--color-border-subtle);
  border-top-left-radius: calc(var(--rounded-xl) - 1px);
  border-top-right-radius: calc(var(--rounded-xl) - 1px);
}
.trends-title-group {
  display: flex;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
  min-width: 0;
}
.trends-head-right {
  display: flex;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
}
.trends-title { font-size: var(--text-body-sm); font-weight: 600; color: var(--text-primary); }
.trends-range-pills {
  display: inline-flex;
  align-items: center;
  min-height: 32px;
  gap: 4px;
  padding: 2px;
  border-radius: var(--rounded-md);
  background-color: var(--bg-field);
  border: 1px solid var(--color-border-subtle);
}
.range-pill-btn {
  height: 26px;
  padding: 0 12px;
  border: 0;
  border-radius: var(--rounded-sm);
  background: transparent;
  color: var(--text-secondary);
  font-size: 11px;
  font-weight: 500;
  transition: background-color 0.14s ease, color 0.14s ease, box-shadow 0.14s ease;
}
.range-pill-btn:hover:not(.is-active) { color: var(--text-primary); }
.range-pill-btn.is-active {
  background-color: var(--bg-elevated);
  color: var(--text-primary);
  box-shadow: var(--shadow-card-specular);
  font-weight: 600;
}
.trends-legend { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; font-size: 11px; color: var(--text-secondary); }
.leg-item.legend-toggle-btn {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  min-height: 26px;
  padding: 2px 10px;
  background-color: var(--bg-field);
  border: 1px solid var(--color-border-subtle);
  border-radius: 999px;
  box-shadow: none;
  cursor: pointer;
  transition: opacity 0.14s ease, border-color 0.14s ease, background-color 0.14s ease;
}
.leg-item.legend-toggle-btn:hover {
  border-color: var(--border-interactive-hover);
  background-color: var(--bg-btn-tonal-hover);
}
.leg-item.legend-toggle-btn.is-hidden {
  color: var(--text-muted);
  text-decoration: line-through;
}
.leg-item.legend-toggle-btn.is-hidden .leg-v {
  color: var(--text-muted);
}
.leg-item.legend-toggle-btn.is-hidden .status-dot-6px {
  opacity: 0.32;
}
.leg-k { color: var(--text-muted); }
.leg-v { color: var(--text-primary); font-weight: 600; }
.swatch-cpu { background-color: var(--chart-cpu); }
.swatch-mem { background-color: var(--chart-mem); }
.swatch-disk { background-color: var(--chart-disk); }
.swatch-net { background-color: var(--chart-net); }

.trends-stats { display: inline-flex; align-items: center; flex-wrap: wrap; gap: 0; font-size: 11px; }
.trends-stat {
  display: inline-flex;
  align-items: baseline;
  gap: 6px;
  padding: 0 12px;
  border-left: 1px solid var(--color-border-subtle);
}
.trends-stat:first-child { padding-left: 0; border-left: 0; }
.stat-k { font-size: 10px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--text-muted); }
.stat-v { color: var(--text-primary); font-weight: 600; }
.stat-v.is-ok { color: var(--color-status-online); }
.stat-v.is-warn { color: var(--color-status-warning); }

.trends-body { padding: 12px 16px; }
.desktop-chart { position: relative; width: 100%; min-width: 0; overflow: visible; }
.trends-uplot-host { width: 100%; max-width: 100%; min-height: 184px; }
.trends-uplot-host.is-compact { min-height: 128px; }
.trends-uplot-host :deep(.uplot) { width: 100%; font-family: var(--font-mono); color: var(--text-secondary); }
.trends-uplot-host :deep(.u-cursor-x) { border-right-color: var(--border-interactive-hover); }
.trends-uplot-host :deep(.u-cursor-y) { border-bottom-color: var(--color-border-strong); }
.trends-tooltip {
  position: absolute;
  z-index: var(--z-popover);
  pointer-events: none;
  min-width: 176px;
  max-width: 228px;
  padding: 8px 10px;
  border-radius: var(--rounded-md);
  background-color: var(--bg-chart-tooltip);
  border: 1px solid var(--border-chart-tooltip);
  box-shadow: var(--shadow-chart-tooltip);
  -webkit-backdrop-filter: blur(10px);
  backdrop-filter: blur(10px);
  color: var(--text-primary);
  font-size: 11px;
  line-height: 1.35;
  transform: translateX(14px);
  transition: border-color 0.14s ease;
}
.trends-tooltip.is-flipped {
  transform: translateX(calc(-100% - 14px));
}
.trends-tooltip.is-pinned {
  border-color: var(--color-primary);
}
.tooltip-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding-bottom: 6px;
  margin-bottom: 6px;
  border-bottom: 1px solid var(--color-border-subtle);
}
.tooltip-ts {
  font-size: 10.5px;
  font-weight: 600;
  color: var(--text-primary);
  white-space: nowrap;
}
.tooltip-pin-badge {
  padding: 1px 6px;
  border-radius: 999px;
  background-color: var(--bg-pill-sky);
  border: 1px solid var(--border-pill-sky);
  color: var(--fg-pill-sky);
  font-size: 9.5px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.04em;
}
.tooltip-rows {
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.tooltip-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}
.tooltip-series {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  color: var(--text-secondary);
}
.tooltip-lbl {
  font-size: 10.5px;
  color: var(--text-secondary);
}
.tooltip-val {
  font-size: 11px;
  font-weight: 600;
  color: var(--text-primary);
  white-space: nowrap;
}
.tooltip-empty {
  font-size: 10.5px;
  color: var(--text-muted);
  padding: 2px 0;
}
.tooltip-hint {
  margin-top: 6px;
  padding-top: 5px;
  border-top: 1px solid var(--color-border-row);
  font-size: 9.5px;
  color: var(--text-muted);
  white-space: nowrap;
}
.mobile-spark-grid { display: none; }

@media (max-width: 767.98px) {
  .desktop-chart,
  .trends-legend { display: none; }
  .trends-stats { gap: 4px 12px; }
  .trends-stat { padding: 0; border-left: 0; }
  .trends-range-pills {
    min-height: 44px;
    padding: 4px;
  }
  .range-pill-btn {
    min-height: 34px;
    height: 34px;
  }
  .mobile-spark-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 8px;
  }
  .spark-item {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding: 8px 12px;
    border-radius: var(--rounded-md);
    background-color: var(--surface-1);
    border: 1px solid var(--color-border-subtle);
    font-size: var(--text-caption);
  }
  .spark-item-net {
    justify-content: space-between;
  }
  .spark-lbl {
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--text-muted);
  }
}
</style>
