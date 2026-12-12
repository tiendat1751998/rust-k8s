<script setup lang="ts">
import BaseIcon, { type IconName } from './BaseIcon.vue';
import MetricBar, { type MetricBarTone } from './MetricBar.vue';

export type SummaryStripAccent = 'emerald' | 'sky' | 'teal' | 'amber' | 'rose';

export interface SummaryStripItem {
  key: string;
  label: string;
  value: string | number;
  tone?: 'success' | 'warning' | 'danger' | 'neutral';
  accent?: SummaryStripAccent;
  pill?: boolean;
  to?: string;
  icon?: IconName | string;
  subtitle?: string;
  ratio?: number | null;
  ratioTone?: 'auto' | 'sky' | 'teal' | 'emerald' | 'warning' | 'danger';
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

const SUMMARY_ACCENT = {
  EMERALD: 'emerald',
  SKY: 'sky',
  TEAL: 'teal',
  AMBER: 'amber',
  ROSE: 'rose',
} as const;

const RATIO_TONE = {
  SKY: 'sky',
  TEAL: 'teal',
  EMERALD: 'emerald',
  WARNING: 'warning',
  DANGER: 'danger',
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

function resolveAccent(item: SummaryStripItem): SummaryStripAccent {
  if (item.tone === ITEM_TONE.DANGER) return SUMMARY_ACCENT.ROSE;
  if (item.tone === ITEM_TONE.WARNING) return SUMMARY_ACCENT.AMBER;
  if (item.accent) return item.accent;
  if (item.tone === ITEM_TONE.SUCCESS) return SUMMARY_ACCENT.EMERALD;
  if (item.ratioTone === RATIO_TONE.EMERALD) return SUMMARY_ACCENT.EMERALD;
  if (item.ratioTone === RATIO_TONE.TEAL) return SUMMARY_ACCENT.TEAL;
  if (item.ratioTone === RATIO_TONE.WARNING) return SUMMARY_ACCENT.AMBER;
  if (item.ratioTone === RATIO_TONE.DANGER) return SUMMARY_ACCENT.ROSE;
  if (item.ratioTone === RATIO_TONE.SKY) return SUMMARY_ACCENT.SKY;
  return SUMMARY_ACCENT.SKY;
}

function sparkToneClass(item: SummaryStripItem): string {
  if (item.tone === ITEM_TONE.SUCCESS) return 'spark-emerald';
  if (item.tone === ITEM_TONE.WARNING) return 'spark-amber';
  if (item.tone === ITEM_TONE.DANGER) return 'spark-rose';
  if (item.accent === SUMMARY_ACCENT.TEAL) return 'spark-teal';
  if (item.accent === SUMMARY_ACCENT.EMERALD) return 'spark-emerald';
  if (item.accent === SUMMARY_ACCENT.AMBER) return 'spark-amber';
  if (item.accent === SUMMARY_ACCENT.ROSE) return 'spark-rose';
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
      :data-accent="resolveAccent(item)"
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
          <BaseIcon :name="item.icon" :size="15" />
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
          :class="sparkToneClass(item)"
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

      <div class="summary-foot">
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
      </div>
    </component>
  </section>
</template>

<style scoped>
.summary-spark {
  width: 80px;
  height: 28px;
  flex-shrink: 0;
  overflow: visible;
}

.summary-item.is-link {
  transition: background-color var(--duration-micro) var(--ease-fluid);
}

.summary-item.is-link:hover {
  background-color: var(--surface-tonal-hover);
}

@media (max-width: 479.98px) {
  .summary-spark {
    width: 60px;
    height: 24px;
  }
}

.spark-line {
  fill: none;
  stroke-width: 1.85;
  stroke-linecap: round;
  stroke-linejoin: round;
}

.spark-baseline {
  stroke: var(--color-border-strong);
  stroke-width: 1.25;
  stroke-dasharray: 3 3;
}

.spark-sky .spark-line {
  stroke: var(--color-primary);
}
.spark-sky .spark-area {
  fill: var(--color-primary);
  fill-opacity: 0.26;
}

.spark-teal .spark-line {
  stroke: var(--color-accent-teal);
}
.spark-teal .spark-area {
  fill: var(--color-accent-teal);
  fill-opacity: 0.26;
}

.spark-emerald .spark-line {
  stroke: var(--color-status-online);
}
.spark-emerald .spark-area {
  fill: var(--color-status-online);
  fill-opacity: 0.26;
}

.spark-amber .spark-line {
  stroke: var(--color-status-warning);
}
.spark-amber .spark-area {
  fill: var(--color-status-warning);
  fill-opacity: 0.26;
}

.spark-rose .spark-line {
  stroke: var(--color-status-offline);
}
.spark-rose .spark-area {
  fill: var(--color-status-offline);
  fill-opacity: 0.26;
}
</style>
