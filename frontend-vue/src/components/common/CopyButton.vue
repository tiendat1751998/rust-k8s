<script setup lang="ts">
import { computed, onUnmounted, ref } from 'vue';
import BaseIcon from './BaseIcon.vue';

const props = withDefaults(
  defineProps<{
    value: string;
    label?: string;
    size?: 'xs' | 'sm' | 'md';
    ariaLabel?: string;
  }>(),
  {
    label: undefined,
    size: 'sm',
    ariaLabel: 'Copy to clipboard',
  },
);

const copyState = ref<'idle' | 'copied' | 'error'>('idle');
let resetTimer: ReturnType<typeof setTimeout> | null = null;

function clearResetTimer(): void {
  if (resetTimer !== null) {
    clearTimeout(resetTimer);
    resetTimer = null;
  }
}

onUnmounted(() => {
  clearResetTimer();
});

const iconSize = computed(() => (props.size === 'md' ? 15 : 13));

const sizeClass = computed(() => {
  const iconOnlyMobileWidth = !props.label ? ' max-md:min-w-11' : '';
  if (props.size === 'xs') {
    return 'min-h-6 min-w-6 h-6 px-1.5 text-[11px] max-md:h-11 max-md:min-h-11 max-md:min-w-11';
  }
  if (props.size === 'md') {
    return `h-8 min-w-8 px-2.5 text-xs max-md:h-11 max-md:min-h-11${iconOnlyMobileWidth}`;
  }
  return `h-7 min-w-7 px-2 text-xs max-md:h-11 max-md:min-h-11${iconOnlyMobileWidth}`;
});

const liveMessage = computed(() => {
  if (copyState.value === 'copied') return 'Copied to clipboard';
  if (copyState.value === 'error') return 'Copy failed — clipboard unavailable';
  return '';
});

async function handleCopy(): Promise<void> {
  clearResetTimer();
  try {
    if (!navigator.clipboard?.writeText) {
      throw new Error('Clipboard API unavailable');
    }
    await navigator.clipboard.writeText(props.value);
    copyState.value = 'copied';
  } catch (err) {
    console.warn('CopyButton clipboard write failed:', err);
    copyState.value = 'error';
  }
  resetTimer = setTimeout(() => {
    resetTimer = null;
    copyState.value = 'idle';
  }, 1500);
}
</script>

<template>
  <button
    type="button"
    class="relative inline-flex items-center justify-center gap-1 rounded-md border font-medium transition-colors focus-visible:outline-2 focus-visible:outline-[var(--focus-ring)]"
    :class="[
      sizeClass,
      copyState === 'copied'
        ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-400 light:text-emerald-700'
        : copyState === 'error'
          ? 'border-rose-500/40 bg-rose-500/10 text-rose-400 light:text-rose-700'
          : 'border-[var(--border-interactive)] bg-[var(--bg-card)] text-[var(--text-secondary)] hover:border-[var(--border-interactive-hover)] hover:bg-[var(--bg-card-hover)] hover:text-[var(--text-primary)]',
    ]"
    :aria-label="ariaLabel"
    :data-copied="String(copyState === 'copied')"
    @click="handleCopy"
  >
    <BaseIcon :name="copyState === 'copied' ? 'check' : 'copy'" :size="iconSize" />
    <span v-if="label">{{ copyState === 'copied' ? 'Copied' : label }}</span>
    <span class="sr-only top-0 left-0" aria-live="polite">{{ liveMessage }}</span>
  </button>
</template>
