<script lang="ts">
import type { IconName } from './BaseIcon.vue';

export type KpiRibbonTone = 'success' | 'warning' | 'danger' | 'neutral';
export type KpiRibbonAccent = 'emerald' | 'sky' | 'teal' | 'amber' | 'rose';

export interface KpiRibbonItem {
  key: string;
  label: string;
  value: string | number;
  tone?: KpiRibbonTone;
  accent?: KpiRibbonAccent;
  badge?: boolean;
  pill?: boolean;
  to?: string;
  icon?: IconName | string;
  subtitle?: string;
  sparkline?: number[];
  mutedZero?: boolean;
}
</script>

<script setup lang="ts">
import BaseIcon from './BaseIcon.vue';

defineProps<{
  items: KpiRibbonItem[];
  ariaLabel?: string;
}>();

const ITEM_TONE = {
  SUCCESS: 'success',
  WARNING: 'warning',
  DANGER: 'danger',
  NEUTRAL: 'neutral',
} as const;

const RIBBON_ACCENT = {
  EMERALD: 'emerald',
  SKY: 'sky',
  TEAL: 'teal',
  AMBER: 'amber',
  ROSE: 'rose',
} as const;

const SPARK_WIDTH = 48;
const SPARK_HEIGHT = 16;
const SPARK_PAD = 1.5;

function resolveAccent(item: KpiRibbonItem): KpiRibbonAccent {
  if (item.tone === ITEM_TONE.DANGER) return RIBBON_ACCENT.ROSE;
  if (item.tone === ITEM_TONE.WARNING) return RIBBON_ACCENT.AMBER;
  if (item.accent) return item.accent;
  if (item.tone === ITEM_TONE.SUCCESS) return RIBBON_ACCENT.EMERALD;
  return RIBBON_ACCENT.SKY;
}

function isMutedZero(item: KpiRibbonItem): boolean {
  if (item.mutedZero === false) return false;
  if (item.tone === ITEM_TONE.DANGER || item.tone === ITEM_TONE.WARNING) return false;
  return item.value === 0 || item.value === '0' || item.value === '--';
}

function dotClass(tone: KpiRibbonTone | undefined): string {
  if (tone === ITEM_TONE.SUCCESS) return 'dot-success';
  if (tone === ITEM_TONE.WARNING) return 'dot-warning';
  if (tone === ITEM_TONE.DANGER) return 'dot-danger';
  return '';
}

function badgeClass(tone: KpiRibbonTone | undefined): string {
  if (tone === ITEM_TONE.DANGER) return 'badge-rose';
  if (tone === ITEM_TONE.WARNING) return 'badge-amber';
  if (tone === ITEM_TONE.SUCCESS) return 'badge-emerald';
  return 'badge-neutral';
}

function valueToneClass(item: KpiRibbonItem): string {
  if (isMutedZero(item)) return 'is-muted-zero';
  if (item.tone === ITEM_TONE.DANGER) return 'is-danger';
  if (item.tone === ITEM_TONE.WARNING) return 'is-warning';
  if (item.tone === ITEM_TONE.SUCCESS) return 'is-success';
  return '';
}

function sparkToneClass(item: KpiRibbonItem): string {
  const accent = resolveAccent(item);
  return `spark-${accent}`;
}

function finitePoints(raw: number[] | undefined): number[] {
  if (!Array.isArray(raw)) return [];
  return raw.filter((v) => typeof v === 'number' && Number.isFinite(v));
}

function hasSparkline(raw: number[] | undefined): boolean {
  return finitePoints(raw).length >= 2;
}

function sparkPolyline(raw: number[] | undefined): string {
  const pts = finitePoints(raw);
  if (pts.length < 2) return '';
  const min = Math.min(...pts);
  const max = Math.max(...pts);
  const span = max - min;
  const usableH = SPARK_HEIGHT - SPARK_PAD * 2;
  return pts
    .map((v, idx) => {
      const x = ((idx / (pts.length - 1)) * SPARK_WIDTH).toFixed(1);
      const norm = span === 0 ? 0.5 : (v - min) / span;
      const y = (SPARK_HEIGHT - SPARK_PAD - norm * usableH).toFixed(1);
      return `${x},${y}`;
    })
    .join(' ');
}
</script>

<template>
  <section
    class="kpi-ribbon summary-strip"
    :aria-label="ariaLabel ?? 'Operational Summary'"
    data-testid="kpi-telemetry-ribbon"
  >
    <component
      :is="item.to ? 'router-link' : 'div'"
      v-for="item in items"
      :key="item.key"
      :to="item.to"
      class="kpi-ribbon-item summary-item"
      :class="{ 'is-link': Boolean(item.to) }"
      :data-tone="item.tone ?? ITEM_TONE.NEUTRAL"
      :data-accent="resolveAccent(item)"
      :data-testid="`kpi-item-${item.key}`"
    >
      <div class="kpi-left">
        <span
          v-if="dotClass(item.tone)"
          class="status-dot-6px"
          :class="dotClass(item.tone)"
          aria-hidden="true"
        />
        <span v-if="item.icon" class="kpi-icon summary-icon" aria-hidden="true">
          <BaseIcon :name="item.icon" :size="13" />
        </span>
        <span class="kpi-label">{{ item.label }}</span>
      </div>

      <div class="kpi-right">
        <span
          v-if="item.badge || item.pill"
          class="badge summary-value font-mono tabular-nums"
          :class="badgeClass(item.tone)"
        >
          {{ item.value }}
        </span>
        <span v-else class="kpi-value summary-value font-mono tabular-nums" :class="valueToneClass(item)">
          {{ item.value }}
        </span>

        <span v-if="item.subtitle" class="kpi-sub summary-subtitle font-mono tabular-nums">
          {{ item.subtitle }}
        </span>

        <svg
          v-if="hasSparkline(item.sparkline)"
          class="kpi-spark"
          :class="sparkToneClass(item)"
          data-sparkline-state="active"
          :viewBox="`0 0 ${SPARK_WIDTH} ${SPARK_HEIGHT}`"
          preserveAspectRatio="none"
          aria-hidden="true"
        >
          <polyline class="kpi-spark-line" :points="sparkPolyline(item.sparkline)" />
        </svg>
        <svg
          v-else-if="item.sparkline !== undefined"
          class="kpi-spark"
          data-sparkline-state="baseline"
          :viewBox="`0 0 ${SPARK_WIDTH} ${SPARK_HEIGHT}`"
          preserveAspectRatio="none"
          aria-hidden="true"
        >
          <line
            x1="0"
            :y1="SPARK_HEIGHT / 2"
            :x2="SPARK_WIDTH"
            :y2="SPARK_HEIGHT / 2"
            class="kpi-spark-baseline"
          />
        </svg>
      </div>
    </component>
  </section>
</template>

<style scoped>
.kpi-ribbon {
  display: flex;
  align-items: stretch;
  flex-wrap: wrap;
  min-height: 36px;
  min-width: 0;
  max-width: 100%;
  background-color: var(--bg-surface);
  border: 1px solid var(--color-border-subtle);
  border-radius: var(--rounded-md);
  overflow: hidden;
}

.kpi-ribbon-item {
  position: relative;
  flex: 1 1 0%;
  min-width: 152px;
  min-height: 36px;
  padding: 6px 12px;
  margin-bottom: 0;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  background-color: transparent;
  border: 0;
  border-right: 1px solid var(--color-border-row);
  border-bottom: 0;
  border-radius: 0;
  box-shadow: none;
  transition: background-color var(--duration-micro) var(--ease-fluid);
}

.kpi-ribbon-item::before {
  display: none;
}

.kpi-ribbon-item:last-child {
  border-right: 0;
}

.kpi-ribbon-item.is-link:hover {
  background-color: var(--surface-tonal-hover);
}

.kpi-ribbon-item.is-link:focus-visible {
  outline: var(--focus-ring-width) solid var(--focus-ring);
  outline-offset: -2px;
}

.kpi-left {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
}

.kpi-icon {
  color: var(--text-muted);
  flex-shrink: 0;
}

.kpi-label {
  font-family: var(--font-mono);
  font-size: 11px;
  font-weight: 500;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--text-muted);
  white-space: nowrap;
}

.kpi-right {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
  flex-shrink: 0;
}

.kpi-value {
  font-size: 13px;
  font-weight: 600;
  line-height: 1.2;
  color: var(--text-primary);
  white-space: nowrap;
}

.kpi-value.is-muted-zero {
  color: var(--text-muted);
  font-weight: 500;
}

.kpi-value.is-success {
  color: var(--color-status-online);
}

.kpi-value.is-warning {
  color: var(--color-status-warning);
}

.kpi-value.is-danger {
  color: var(--color-status-offline);
}

.kpi-sub {
  font-size: 11px;
  color: var(--text-muted);
  white-space: nowrap;
}

.kpi-spark {
  width: 48px;
  height: 16px;
  flex-shrink: 0;
  overflow: visible;
}

.kpi-spark-line {
  fill: none;
  stroke-width: 1.6;
  stroke-linecap: round;
  stroke-linejoin: round;
}

.kpi-spark-baseline {
  stroke: var(--color-border-strong);
  stroke-width: 1;
  stroke-dasharray: 2 2;
}

.spark-sky .kpi-spark-line { stroke: var(--color-primary); }
.spark-teal .kpi-spark-line { stroke: var(--color-accent-teal); }
.spark-emerald .kpi-spark-line { stroke: var(--color-status-online); }
.spark-amber .kpi-spark-line { stroke: var(--color-status-warning); }
.spark-rose .kpi-spark-line { stroke: var(--color-status-offline); }

@media (max-width: 1023.98px) {
  .kpi-ribbon {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .kpi-ribbon-item {
    min-width: 0;
    border-bottom: 1px solid var(--color-border-row);
  }

  .kpi-ribbon-item:nth-child(even) {
    border-right: 0;
  }

  .kpi-ribbon-item:last-child:nth-child(odd) {
    grid-column: 1 / -1;
    border-right: 0;
  }

  .kpi-sub {
    display: none;
  }
}

@media (max-width: 767.98px) {
  .kpi-ribbon-item {
    flex-direction: column;
    align-items: flex-start;
    justify-content: center;
    gap: 4px;
    padding: 8px 10px;
  }

  .kpi-label {
    white-space: normal;
    overflow-wrap: break-word;
    line-height: 1.25;
  }

  .kpi-right {
    width: 100%;
    justify-content: space-between;
  }

  .kpi-spark {
    width: 40px;
    height: 14px;
  }
}
</style>
