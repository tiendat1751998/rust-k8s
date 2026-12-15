<script lang="ts">
export const DURATION_UNIT = {
  SECONDS: 's',
  MINUTES: 'm',
  HOURS: 'h',
} as const;

export type DurationUnit = (typeof DURATION_UNIT)[keyof typeof DURATION_UNIT];

export interface DurationPreset {
  label: string;
  secs: number;
}

const DURATION_FACTORS: Record<DurationUnit, number> = {
  [DURATION_UNIT.SECONDS]: 1,
  [DURATION_UNIT.MINUTES]: 60,
  [DURATION_UNIT.HOURS]: 3_600,
};

export function pickDisplayDurationUnit(secs: number | null | undefined): {
  value: string;
  unit: DurationUnit;
} {
  if (typeof secs !== 'number' || !Number.isFinite(secs) || secs <= 0) {
    return { value: secs === 0 ? '0' : '', unit: DURATION_UNIT.SECONDS };
  }
  if (secs >= DURATION_FACTORS.h && secs % DURATION_FACTORS.h === 0) {
    return { value: String(secs / DURATION_FACTORS.h), unit: DURATION_UNIT.HOURS };
  }
  if (secs >= DURATION_FACTORS.m && secs % DURATION_FACTORS.m === 0) {
    return { value: String(secs / DURATION_FACTORS.m), unit: DURATION_UNIT.MINUTES };
  }
  return { value: String(Math.round(secs)), unit: DURATION_UNIT.SECONDS };
}
</script>

<script setup lang="ts">
import { ref, useId, watch } from 'vue';

const props = withDefaults(
  defineProps<{
    modelValue: number | null;
    minSecs?: number;
    maxSecs?: number;
    id?: string;
    ariaLabel?: string;
    disabled?: boolean;
    compact?: boolean;
    testId?: string;
    presets?: DurationPreset[];
  }>(),
  {
    minSecs: 1,
    maxSecs: undefined,
    id: undefined,
    ariaLabel: 'Duration',
    disabled: false,
    compact: false,
    testId: 'duration-unit-input',
    presets: () => [],
  },
);

const emit = defineEmits<{
  'update:modelValue': [secs: number];
}>();

const fallbackId = `dur-input-${useId()}`;
const initial = pickDisplayDurationUnit(props.modelValue);
const numericText = ref<string>(initial.value);
const selectedUnit = ref<DurationUnit>(initial.unit);

function clampSecs(raw: number): number {
  let bounded = Math.max(props.minSecs, Math.round(raw));
  if (typeof props.maxSecs === 'number' && Number.isFinite(props.maxSecs)) {
    bounded = Math.min(props.maxSecs, bounded);
  }
  return bounded;
}

function emitCurrentSecs(): void {
  const parsed = Number.parseFloat(numericText.value);
  if (!Number.isFinite(parsed) || parsed < 0) {
    emit('update:modelValue', clampSecs(props.minSecs));
    return;
  }
  emit('update:modelValue', clampSecs(parsed * DURATION_FACTORS[selectedUnit.value]));
}

function onNumberInput(event: Event): void {
  numericText.value = (event.target as HTMLInputElement).value;
  emitCurrentSecs();
}

function onUnitChange(event: Event): void {
  const next = (event.target as HTMLSelectElement).value as DurationUnit;
  if (next in DURATION_FACTORS) {
    selectedUnit.value = next;
    emitCurrentSecs();
  }
}

function applyPreset(secs: number): void {
  const clamped = clampSecs(secs);
  const picked = pickDisplayDurationUnit(clamped);
  numericText.value = picked.value;
  selectedUnit.value = picked.unit;
  emit('update:modelValue', clamped);
}

watch(
  () => props.modelValue,
  (nextSecs) => {
    const parsed = Number.parseFloat(numericText.value);
    const currentSecs = Number.isFinite(parsed)
      ? clampSecs(parsed * DURATION_FACTORS[selectedUnit.value])
      : null;
    if (nextSecs === currentSecs) return;
    const picked = pickDisplayDurationUnit(nextSecs);
    numericText.value = picked.value;
    selectedUnit.value = picked.unit;
  },
);
</script>

<template>
  <div class="duration-root">
    <div class="input-unit-group duration-group" :class="{ 'is-compact': compact }">
      <input
        :id="id ?? fallbackId"
        :value="numericText"
        type="number"
        min="0"
        step="any"
        class="input font-mono tabular-nums"
        :aria-label="ariaLabel"
        :disabled="disabled"
        :data-testid="`${testId}-value`"
        @input="onNumberInput"
      />
      <select
        :value="selectedUnit"
        class="duration-select font-mono"
        :aria-label="`${ariaLabel} unit`"
        :disabled="disabled"
        :data-testid="`${testId}-unit`"
        data-unstyled
        @change="onUnitChange"
      >
        <option :value="DURATION_UNIT.SECONDS">s</option>
        <option :value="DURATION_UNIT.MINUTES">m</option>
        <option :value="DURATION_UNIT.HOURS">h</option>
      </select>
    </div>

    <div v-if="presets.length > 0" class="duration-presets">
      <button
        v-for="preset in presets"
        :key="preset.label"
        type="button"
        class="btn btn-ghost btn-xs font-mono"
        :class="{ 'is-selected': modelValue === preset.secs }"
        :disabled="disabled"
        @click="applyPreset(preset.secs)"
      >
        {{ preset.label }}
      </button>
    </div>
  </div>
</template>

<style scoped>
.duration-root {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}

.duration-group {
  max-width: 220px;
}

.duration-select {
  flex-shrink: 0;
  height: 100%;
  padding: 0 10px;
  border: 0;
  border-left: 1px solid var(--color-border-subtle);
  background-color: var(--bg-tonal-subtle);
  color: var(--text-secondary);
  font-size: 12px;
  font-weight: 500;
  cursor: pointer;
}

.duration-select:focus-visible {
  outline: var(--focus-ring-width) solid var(--focus-ring);
  outline-offset: -2px;
}

.duration-presets {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  flex-wrap: wrap;
}

.duration-presets .is-selected {
  background-color: var(--bg-pill-sky);
  color: var(--fg-pill-sky);
}
</style>
