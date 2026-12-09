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

const resolvedTone = computed<Exclude<MetricBarTone, 'auto'>>(() => {
  if (props.tone !== TONE_MAP.AUTO) return props.tone;
  if (clampedValue.value === null) return TONE_MAP.NEUTRAL;
  if (clampedValue.value >= 90) return TONE_MAP.DANGER;
  if (clampedValue.value >= 70) return TONE_MAP.WARNING;
  return TONE_MAP.SKY;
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
      <span
        v-if="clampedValue !== null && clampedValue > 0"
        class="metric-bar-fill"
        :style="{ width: `${clampedValue}%` }"
      />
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
  position: relative;
  flex: 1 1 0%;
  min-width: 48px;
  height: 8px;
  border-radius: 9999px;
  background: var(--bg-meter-track);
  box-shadow: inset 0 0 0 1px var(--border-meter-track);
  overflow: visible;
}

.metric-bar-fill {
  display: block;
  min-width: 7px;
  max-width: 100%;
  height: 100%;
  border-radius: 9999px;
  transition: width 240ms cubic-bezier(0.16, 1, 0.3, 1), background 180ms ease, box-shadow 180ms ease;
}

.tone-sky .metric-bar-fill {
  background: var(--fill-meter-sky);
  box-shadow: var(--shadow-meter-sky);
}

.tone-teal .metric-bar-fill {
  background: var(--fill-meter-teal);
  box-shadow: var(--shadow-meter-teal);
}

.tone-emerald .metric-bar-fill {
  background: var(--fill-meter-emerald);
  box-shadow: var(--shadow-meter-emerald);
}

.tone-warning .metric-bar-fill {
  background: var(--fill-meter-warning);
  box-shadow: var(--shadow-meter-warning);
}

.tone-danger .metric-bar-fill {
  background: var(--fill-meter-danger);
  box-shadow: var(--shadow-meter-danger);
}

.tone-neutral .metric-bar-fill {
  background-color: var(--text-muted);
  box-shadow: none;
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

@media (prefers-reduced-motion: reduce) {
  .metric-bar-fill {
    transition: none;
  }
}
</style>
