<script setup lang="ts">
import BaseIcon, { type IconName } from './BaseIcon.vue';
import MetricBar, { type MetricBarTone } from './MetricBar.vue';

export interface SummaryStripItem {
  key: string;
  label: string;
  value: string | number;
  tone?: 'success' | 'warning' | 'danger' | 'neutral';
  pill?: boolean;
  to?: string;
  icon?: IconName | string;
  subtitle?: string;
  ratio?: number | null;
  ratioTone?: 'auto' | 'sky' | 'emerald' | 'warning' | 'danger';
  sparkline?: number[];
}

defineProps<{
  items: SummaryStripItem[];
}>();

const ITEM_TONE = {
  SUCCESS: 'success',
  WARNING: 'warning',
  DANGER: 'danger',
  NEUTRAL: 'neutral',
} as const;

const SPARK_WIDTH = 96;
const SPARK_HEIGHT = 24;
const SPARK_PAD = 2;

function hasSemanticTone(tone: SummaryStripItem['tone']): boolean {
  return (
    tone === ITEM_TONE.SUCCESS ||
    tone === ITEM_TONE.WARNING ||
    tone === ITEM_TONE.DANGER
  );
}

function isZeroAllClear(item: SummaryStripItem): boolean {
  return item.value === 0 && item.tone === ITEM_TONE.SUCCESS && !item.subtitle;
}

function dotClass(tone: SummaryStripItem['tone']): string {
  if (tone === ITEM_TONE.SUCCESS) return 'dot-success';
  if (tone === ITEM_TONE.WARNING) return 'dot-warning';
  if (tone === ITEM_TONE.DANGER) return 'dot-danger';
  return '';
}

function badgeClass(tone: SummaryStripItem['tone']): string {
  if (tone === ITEM_TONE.DANGER) return 'badge-rose';
  if (tone === ITEM_TONE.WARNING) return 'badge-amber';
  return 'badge-neutral';
}

function resolveRatioTone(item: SummaryStripItem): MetricBarTone {
  if (item.tone === ITEM_TONE.SUCCESS) return 'emerald';
  if (item.tone === ITEM_TONE.WARNING) return 'warning';
  if (item.tone === ITEM_TONE.DANGER) return 'danger';
  return 'auto';
}

function sparkToneClass(tone: SummaryStripItem['tone']): string {
  if (tone === ITEM_TONE.SUCCESS) return 'spark-emerald';
  if (tone === ITEM_TONE.WARNING) return 'spark-amber';
  if (tone === ITEM_TONE.DANGER) return 'spark-rose';
  return 'spark-sky';
}

function finiteSparkPoints(raw: number[] | undefined): number[] {
  if (!Array.isArray(raw)) return [];
  return raw.filter((v) => typeof v === 'number' && Number.isFinite(v));
}

function hasActiveSparkline(raw: number[] | undefined): boolean {
  return finiteSparkPoints(raw).length >= 2;
}

function sparkCoords(raw: number[] | undefined): { x: number; y: number }[] {
  const pts = finiteSparkPoints(raw);
  if (pts.length < 2) return [];
  const min = Math.min(...pts);
  const max = Math.max(...pts);
  const span = max - min;
  const usableH = SPARK_HEIGHT - SPARK_PAD * 2;
  return pts.map((v, idx) => {
    const x = Number(((idx / (pts.length - 1)) * SPARK_WIDTH).toFixed(1));
    const norm = span === 0 ? 0.5 : (v - min) / span;
    const y = Number((SPARK_HEIGHT - SPARK_PAD - norm * usableH).toFixed(1));
    return { x, y };
  });
}

function sparkPolylinePoints(raw: number[] | undefined): string {
  return sparkCoords(raw)
    .map((p) => `${p.x},${p.y}`)
    .join(' ');
}

function sparkAreaPoints(raw: number[] | undefined): string {
  const coords = sparkCoords(raw);
  if (coords.length < 2) return '';
  const first = coords[0];
  const last = coords[coords.length - 1];
  const body = coords.map((p) => `${p.x},${p.y}`).join(' ');
  return `${first.x},${SPARK_HEIGHT} ${body} ${last.x},${SPARK_HEIGHT}`;
}
</script>

<template>
  <section class="summary-strip" aria-label="Operational Summary">
    <component
      :is="item.to ? 'router-link' : 'div'"
      v-for="item in items"
      :key="item.key"
      :to="item.to"
      class="summary-item"
      :class="{ 'is-link': Boolean(item.to) }"
      :data-tone="item.tone ?? ITEM_TONE.NEUTRAL"
    >
      <div class="summary-head">
        <span class="summary-label">
          <span
            v-if="hasSemanticTone(item.tone)"
            class="status-dot-6px"
            :class="dotClass(item.tone)"
            aria-hidden="true"
          />
          <span class="truncate">{{ item.label }}</span>
        </span>
        <span v-if="item.icon" class="summary-icon" aria-hidden="true">
          <BaseIcon :name="item.icon" :size="13" />
        </span>
      </div>

      <div class="summary-value-row">
        <span v-if="item.pill" class="badge" :class="badgeClass(item.tone)">
          {{ item.value }}
        </span>
        <span v-else class="summary-value tabular-nums">{{ item.value }}</span>

        <svg
          v-if="item.sparkline !== undefined"
          class="summary-spark"
          :class="sparkToneClass(item.tone)"
          :viewBox="`0 0 ${SPARK_WIDTH} ${SPARK_HEIGHT}`"
          preserveAspectRatio="none"
          aria-hidden="true"
          :data-sparkline-state="hasActiveSparkline(item.sparkline) ? 'active' : 'baseline'"
        >
          <template v-if="hasActiveSparkline(item.sparkline)">
            <polygon class="spark-area" :points="sparkAreaPoints(item.sparkline)" />
            <polyline class="spark-line" :points="sparkPolylinePoints(item.sparkline)" />
          </template>
          <line
            v-else
            class="spark-baseline"
            x1="0"
            :y1="SPARK_HEIGHT - 4"
            :x2="SPARK_WIDTH"
            :y2="SPARK_HEIGHT - 4"
          />
        </svg>
      </div>

      <MetricBar
        v-if="item.ratio !== undefined"
        :value="item.ratio"
        :label="item.label"
        :tone="item.ratioTone ?? resolveRatioTone(item)"
        :show-value="false"
      />

      <span v-if="item.subtitle" class="summary-subtitle truncate">
        {{ item.subtitle }}
      </span>
      <span v-else-if="isZeroAllClear(item)" class="summary-posture truncate">
        All clear
      </span>
    </component>
  </section>
</template>

<style scoped>
.summary-spark {
  width: 72px;
  height: 22px;
  flex-shrink: 0;
  overflow: visible;
}

@media (max-width: 479.98px) {
  .summary-spark {
    width: 56px;
  }
}

.spark-line {
  fill: none;
  stroke-width: 1.75;
  stroke-linecap: round;
  stroke-linejoin: round;
}

.spark-baseline {
  stroke: var(--color-border-strong);
  stroke-width: 1.25;
  stroke-dasharray: 3 3;
}

.spark-sky .spark-line {
  stroke: var(--color-primary-hover);
}
.spark-sky .spark-area {
  fill: var(--color-primary-subtle);
}

.spark-emerald .spark-line {
  stroke: var(--color-status-online);
}
.spark-emerald .spark-area {
  fill: var(--color-status-online-bg);
}

.spark-amber .spark-line {
  stroke: var(--color-status-warning);
}
.spark-amber .spark-area {
  fill: var(--color-status-warning-bg);
}

.spark-rose .spark-line {
  stroke: var(--color-status-offline);
}
.spark-rose .spark-area {
  fill: var(--color-status-offline-bg);
}
</style>
