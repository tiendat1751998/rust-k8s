<script lang="ts">
export const BYTE_UNIT = {
  MIB: 'MiB',
  GIB: 'GiB',
  TIB: 'TiB',
} as const;

export type ByteUnit = (typeof BYTE_UNIT)[keyof typeof BYTE_UNIT];

const UNIT_FACTORS: Record<ByteUnit, number> = {
  [BYTE_UNIT.MIB]: 1024 ** 2,
  [BYTE_UNIT.GIB]: 1024 ** 3,
  [BYTE_UNIT.TIB]: 1024 ** 4,
};

export function pickDisplayByteUnit(bytes: number | null | undefined): {
  value: string;
  unit: ByteUnit;
} {
  if (typeof bytes !== 'number' || !Number.isFinite(bytes) || bytes <= 0) {
    return { value: bytes === 0 ? '0' : '', unit: BYTE_UNIT.GIB };
  }
  if (bytes >= UNIT_FACTORS.TiB && bytes % UNIT_FACTORS.TiB === 0) {
    return { value: String(bytes / UNIT_FACTORS.TiB), unit: BYTE_UNIT.TIB };
  }
  if (bytes >= UNIT_FACTORS.GiB && bytes % UNIT_FACTORS.GiB === 0) {
    return { value: String(bytes / UNIT_FACTORS.GiB), unit: BYTE_UNIT.GIB };
  }
  if (bytes >= UNIT_FACTORS.TiB) {
    return { value: String(Number((bytes / UNIT_FACTORS.TiB).toFixed(2))), unit: BYTE_UNIT.TIB };
  }
  if (bytes >= UNIT_FACTORS.GiB) {
    return { value: String(Number((bytes / UNIT_FACTORS.GiB).toFixed(2))), unit: BYTE_UNIT.GIB };
  }
  return { value: String(Number((bytes / UNIT_FACTORS.MiB).toFixed(2))), unit: BYTE_UNIT.MIB };
}
</script>

<script setup lang="ts">
import { ref, useId, watch } from 'vue';

const props = withDefaults(
  defineProps<{
    modelValue: number | null;
    minBytes?: number;
    maxBytes?: number;
    id?: string;
    ariaLabel?: string;
    disabled?: boolean;
    compact?: boolean;
    testId?: string;
    placeholder?: string;
  }>(),
  {
    minBytes: 0,
    maxBytes: undefined,
    id: undefined,
    ariaLabel: 'Size in bytes',
    disabled: false,
    compact: false,
    testId: 'byte-unit-input',
    placeholder: '0',
  },
);

const emit = defineEmits<{
  'update:modelValue': [bytes: number];
}>();

const fallbackId = `byte-input-${useId()}`;
const initial = pickDisplayByteUnit(props.modelValue);
const numericText = ref<string>(initial.value);
const selectedUnit = ref<ByteUnit>(initial.unit);

function clampBytes(raw: number): number {
  let bounded = Math.max(props.minBytes, Math.round(raw));
  if (typeof props.maxBytes === 'number' && Number.isFinite(props.maxBytes)) {
    bounded = Math.min(props.maxBytes, bounded);
  }
  return bounded;
}

function emitCurrentBytes(): void {
  const parsed = Number.parseFloat(numericText.value);
  if (!Number.isFinite(parsed) || parsed < 0) {
    emit('update:modelValue', clampBytes(0));
    return;
  }
  const factor = UNIT_FACTORS[selectedUnit.value];
  emit('update:modelValue', clampBytes(parsed * factor));
}

function onNumberInput(event: Event): void {
  numericText.value = (event.target as HTMLInputElement).value;
  emitCurrentBytes();
}

function onUnitChange(event: Event): void {
  const next = (event.target as HTMLSelectElement).value as ByteUnit;
  if (next in UNIT_FACTORS) {
    selectedUnit.value = next;
    emitCurrentBytes();
  }
}

watch(
  () => props.modelValue,
  (nextBytes) => {
    const parsed = Number.parseFloat(numericText.value);
    const currentBytes = Number.isFinite(parsed)
      ? clampBytes(parsed * UNIT_FACTORS[selectedUnit.value])
      : null;
    if (nextBytes === currentBytes) return;
    const picked = pickDisplayByteUnit(nextBytes);
    numericText.value = picked.value;
    selectedUnit.value = picked.unit;
  },
);
</script>

<template>
  <div class="input-unit-group byte-unit-group" :class="{ 'is-compact': compact }">
    <input
      :id="id ?? fallbackId"
      :value="numericText"
      type="number"
      min="0"
      step="any"
      class="input font-mono tabular-nums"
      :aria-label="ariaLabel"
      :placeholder="placeholder"
      :disabled="disabled"
      :data-testid="`${testId}-value`"
      @input="onNumberInput"
    />
    <select
      :value="selectedUnit"
      class="byte-unit-select font-mono"
      :aria-label="`${ariaLabel} unit`"
      :disabled="disabled"
      :data-testid="`${testId}-unit`"
      data-unstyled
      @change="onUnitChange"
    >
      <option :value="BYTE_UNIT.MIB">MiB</option>
      <option :value="BYTE_UNIT.GIB">GiB</option>
      <option :value="BYTE_UNIT.TIB">TiB</option>
    </select>
  </div>
</template>

<style scoped>
.byte-unit-group {
  max-width: 280px;
}

.byte-unit-select {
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

.byte-unit-select:focus-visible {
  outline: var(--focus-ring-width) solid var(--focus-ring);
  outline-offset: -2px;
}

.byte-unit-select:disabled {
  cursor: not-allowed;
  opacity: 0.55;
}
</style>
