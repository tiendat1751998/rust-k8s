<script setup lang="ts">
import { onUnmounted, ref, useId, watch } from 'vue';
import BaseIcon from './BaseIcon.vue';

const props = withDefaults(
  defineProps<{
    search?: string;
    searchPlaceholder?: string;
    searchTestId?: string;
    showViewToggle?: boolean;
    viewMode?: 'table' | 'cards';
    debounceMs?: number;
  }>(),
  {
    search: '',
    searchPlaceholder: 'Filter...',
    searchTestId: undefined,
    showViewToggle: false,
    viewMode: 'table',
    debounceMs: 180,
  },
);

const emit = defineEmits<{
  'update:search': [value: string];
  'update:viewMode': [mode: 'table' | 'cards'];
}>();

const searchInputId = useId();
const localSearch = ref(props.search);
let timer: ReturnType<typeof setTimeout> | null = null;

watch(
  () => props.search,
  (next) => {
    if (timer !== null) {
      clearTimeout(timer);
      timer = null;
    }
    if (next !== localSearch.value) {
      localSearch.value = next;
    }
  },
);

function onSearchInput(event: Event): void {
  const val = (event.target as HTMLInputElement).value;
  localSearch.value = val;
  if (timer) clearTimeout(timer);
  timer = setTimeout(() => {
    timer = null;
    emit('update:search', val);
  }, props.debounceMs);
}

function flushSearch(): boolean {
  if (timer) {
    clearTimeout(timer);
    timer = null;
  }
  if (localSearch.value !== props.search) {
    emit('update:search', localSearch.value);
    return true;
  }
  return false;
}

onUnmounted(() => {
  if (timer) clearTimeout(timer);
});

defineExpose({ flushSearch });
</script>

<template>
  <div class="filter-toolbar">
    <div class="toolbar-left">
      <div class="search-field">
        <BaseIcon name="search" :size="14" class="search-icon" />
        <input
          :id="searchInputId"
          name="filter-search"
          :value="localSearch"
          type="search"
          class="input input-sm search-input"
          :placeholder="searchPlaceholder"
          :aria-label="searchPlaceholder"
          :data-testid="searchTestId"
          @input="onSearchInput"
          @keydown.enter="flushSearch"
        />
      </div>
      <slot name="filters" />
    </div>

    <div class="toolbar-right">
      <slot name="actions" />
      <div v-if="showViewToggle" class="segmented-control" role="group" aria-label="View Mode">
        <button
          type="button"
          class="segmented-btn"
          :class="{ 'is-active': viewMode === 'table' }"
          @click="emit('update:viewMode', 'table')"
        >
          Table
        </button>
        <button
          type="button"
          class="segmented-btn"
          :class="{ 'is-active': viewMode === 'cards' }"
          @click="emit('update:viewMode', 'cards')"
        >
          Cards
        </button>
      </div>
    </div>
  </div>
</template>

<style scoped>
.toolbar-left,
.toolbar-right {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.toolbar-left {
  flex: 1;
  min-width: 260px;
}

.search-field {
  position: relative;
  min-width: 260px;
  flex: 1 1 320px;
  max-width: 420px;
}

.search-icon {
  position: absolute;
  left: 12px;
  top: 50%;
  transform: translateY(-50%);
  color: var(--text-muted);
  pointer-events: none;
}

.search-input {
  padding-left: 32px;
  background-color: var(--bg-surface);
  border-color: var(--border-whisper);
  transition: background-color var(--duration-micro) var(--ease-fluid), border-color var(--duration-micro) var(--ease-fluid), box-shadow var(--duration-micro) var(--ease-fluid);
}

.search-input:hover:not(:disabled):not(:focus) {
  background-color: var(--bg-field);
  border-color: var(--border-interactive-hover);
}

.search-input:focus {
  background-color: var(--bg-field);
}

@media (max-width: 767.98px) {
  .filter-toolbar {
    flex-direction: column;
    align-items: stretch;
  }

  .toolbar-left {
    flex: 1 1 auto;
    width: 100%;
    min-width: 0;
    flex-wrap: wrap;
  }

  .toolbar-right {
    width: 100%;
    max-width: 100%;
    flex-wrap: wrap;
    justify-content: flex-start;
    gap: 8px;
  }

  .search-field {
    flex: 1 1 100%;
    width: 100%;
    min-width: 0;
  }
}
</style>
