<script setup lang="ts">
import { computed } from 'vue';

export type MetricBarTone = 'auto' | 'sky' | 'teal' | 'emerald' | 'warning' | 'danger' | 'neutral';

const props = withDefaults(
  defineProps<{
    value: number | null | undefined;
    label?: string;
    tone?: MetricBarTone;
    segments?: number;
    showValue?: boolean;
  }>(),
  {
    label: 'Utilization',
    tone: 'auto',
    segments: 10,
    showValue: true,
  },
);

const TONE_MAP = {
  AUTO: 'auto',
  SKY: 'sky',
  TEAL: 'teal',
  EMERALD: 'emerald',
  WARNING: 'warning',
  DANGER: 'danger',
  NEUTRAL: 'neutral',
} as const;

const isMeasured = computed(
  () => typeof props.value === 'number' && Number.isFinite(props.value),
);

const clampedValue = computed<number | null>(() => {
  if (!isMeasured.value) return null;
  return Math.min(100, Math.max(0, props.value as number));
});

const roundedValue = computed<number | null>(() =>
  clampedValue.value === null ? null : Math.round(clampedValue.value),
);

const DEFAULT_SEGMENTS = 8;

const segmentCount = computed(() => {
  const raw = Number.isFinite(props.segments) ? props.segments : DEFAULT_SEGMENTS;
  return Math.min(20, Math.max(4, Math.round(raw)));
});

const resolvedTone = computed<Exclude<MetricBarTone, 'auto'>>(() => {
  if (props.tone !== TONE_MAP.AUTO) return props.tone;
  if (clampedValue.value === null) return TONE_MAP.NEUTRAL;
  if (clampedValue.value >= 90) return TONE_MAP.DANGER;
  if (clampedValue.value >= 70) return TONE_MAP.WARNING;
  return TONE_MAP.SKY;
});

const segmentFills = computed<number[]>(() => {
  const count = segmentCount.value;
  const val = clampedValue.value;
  const step = 100 / count;
  return Array.from({ length: count }, (_, idx) => {
    if (val === null) return 0;
    const raw = ((val - idx * step) / step) * 100;
    return Math.min(100, Math.max(0, Number(raw.toFixed(1))));
  });
});
</script>

<template>
  <div
    class="metric-bar-root"
    :class="[`tone-${resolvedTone}`, { 'is-unmeasured': !isMeasured }]"
  >
    <div
      class="metric-bar-track"
      role="meter"
      :aria-label="label"
      aria-valuemin="0"
      aria-valuemax="100"
      :aria-valuenow="roundedValue ?? undefined"
      :aria-valuetext="roundedValue !== null ? `${roundedValue}%` : 'Unmeasured'"
    >
      <span v-for="(fill, idx) in segmentFills" :key="idx" class="metric-bar-seg">
        <span v-if="fill > 0" class="metric-bar-fill" :style="{ width: `${fill}%` }" />
      </span>
    </div>
    <span v-if="showValue" class="metric-bar-value font-mono tabular-nums">
      {{ roundedValue !== null ? `${roundedValue}%` : '--' }}
    </span>
  </div>
</template>

<style scoped>
.metric-bar-root {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  width: 100%;
  min-width: 0;
}

.metric-bar-track {
  flex: 1 1 0%;
  min-width: 48px;
  display: grid;
  grid-auto-flow: column;
  grid-auto-columns: minmax(0, 1fr);
  gap: 3px;
  height: 6px;
}

.metric-bar-seg {
  position: relative;
  overflow: hidden;
  border-radius: 2px;
  background-color: var(--bg-meter-track);
}

.metric-bar-fill {
  display: block;
  height: 100%;
  border-radius: 2px;
  transition: width 0.18s ease, background-color 0.18s ease;
}

.tone-sky .metric-bar-fill {
  background-color: var(--color-primary-hover);
}

.tone-teal .metric-bar-fill {
  background-color: var(--color-accent-teal);
}

.tone-emerald .metric-bar-fill {
  background-color: var(--color-status-online);
}

.tone-warning .metric-bar-fill {
  background-color: var(--color-status-warning);
}

.tone-danger .metric-bar-fill {
  background-color: var(--color-status-offline);
}

.tone-neutral .metric-bar-fill {
  background-color: var(--text-muted);
}

.metric-bar-value {
  flex-shrink: 0;
  min-width: 34px;
  text-align: right;
  font-size: 11.5px;
  font-weight: 500;
  color: var(--text-secondary);
}

.is-unmeasured .metric-bar-value {
  color: var(--text-muted);
}
</style>
