<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import BaseIcon from './BaseIcon.vue';

export interface TabOption {
  id: string;
  label: string;
  count?: number | null;
}

const props = withDefaults(
  defineProps<{
    tabs: TabOption[];
    modelValue?: string;
    queryParam?: string;
    syncUrl?: boolean;
  }>(),
  {
    modelValue: undefined,
    queryParam: 'tab',
    syncUrl: true,
  },
);

const emit = defineEmits<{
  'update:modelValue': [tabId: string];
}>();

const route = useRoute();
const router = useRouter();
const tablistRef = ref<HTMLElement | null>(null);
const canScrollLeft = ref(false);
const canScrollRight = ref(false);
let resizeObserver: ResizeObserver | null = null;

const activeTab = computed(() => {
  if (props.syncUrl) {
    const q = route.query[props.queryParam];
    if (typeof q === 'string' && props.tabs.some((t) => t.id === q)) {
      return q;
    }
  }
  if (props.modelValue && props.tabs.some((t) => t.id === props.modelValue)) {
    return props.modelValue;
  }
  return props.tabs[0]?.id ?? '';
});

function updateOverflowState(): void {
  const el = tablistRef.value;
  if (!el) {
    canScrollLeft.value = false;
    canScrollRight.value = false;
    return;
  }
  const hasOverflow = el.scrollWidth > el.clientWidth + 1;
  canScrollLeft.value = hasOverflow && el.scrollLeft > 2;
  canScrollRight.value = hasOverflow && el.scrollLeft + el.clientWidth < el.scrollWidth - 2;
}

function scrollTabs(direction: -1 | 1): void {
  const el = tablistRef.value;
  if (!el) return;
  const step = Math.max(140, Math.round(el.clientWidth * 0.6));
  if (typeof el.scrollBy === 'function') {
    el.scrollBy({ left: direction * step, behavior: 'smooth' });
  } else {
    el.scrollLeft += direction * step;
  }
  updateOverflowState();
}

watch(
  () => route.query[props.queryParam],
  (nextQuery) => {
    if (!props.syncUrl || typeof nextQuery !== 'string') return;
    if (props.tabs.some((t) => t.id === nextQuery) && nextQuery !== props.modelValue) {
      emit('update:modelValue', nextQuery);
    }
  },
  { immediate: true },
);

watch(
  () => props.tabs.map((t) => `${t.id}:${t.label}:${t.count ?? ''}`).join('|'),
  async () => {
    await nextTick();
    updateOverflowState();
  },
);

onMounted(() => {
  updateOverflowState();
  const el = tablistRef.value;
  if (el && typeof ResizeObserver !== 'undefined') {
    resizeObserver = new ResizeObserver(() => {
      updateOverflowState();
    });
    resizeObserver.observe(el);
  }
});

onUnmounted(() => {
  resizeObserver?.disconnect();
  resizeObserver = null;
});

async function selectTab(tabId: string): Promise<void> {
  emit('update:modelValue', tabId);
  if (props.syncUrl && route.query[props.queryParam] !== tabId) {
    await router.replace({
      query: { ...route.query, [props.queryParam]: tabId },
    });
  }
}

function onKeydown(event: KeyboardEvent, currentIdx: number): void {
  if (event.key !== 'ArrowRight' && event.key !== 'ArrowLeft') return;
  event.preventDefault();
  const delta = event.key === 'ArrowRight' ? 1 : -1;
  const nextIdx = (currentIdx + delta + props.tabs.length) % props.tabs.length;
  const nextTab = props.tabs[nextIdx];
  if (nextTab) {
    void selectTab(nextTab.id);
  }
}
</script>

<template>
  <div class="underline-tabs-shell">
    <button
      v-if="canScrollLeft"
      type="button"
      class="underline-tabs-scroll-btn is-left"
      aria-label="Scroll tabs left"
      data-testid="underline-tabs-scroll-left"
      @click="scrollTabs(-1)"
    >
      <BaseIcon name="chevron-left" :size="14" />
    </button>

    <div
      ref="tablistRef"
      class="underline-tabs"
      role="tablist"
      aria-label="Section Tabs"
      @scroll="updateOverflowState"
    >
      <button
        v-for="(tab, idx) in tabs"
        :key="tab.id"
        type="button"
        role="tab"
        class="underline-tab"
        :aria-selected="activeTab === tab.id"
        :tabindex="activeTab === tab.id ? 0 : -1"
        @click="selectTab(tab.id)"
        @keydown="onKeydown($event, idx)"
      >
        <span>{{ tab.label }}</span>
        <span
          v-if="tab.count !== undefined && tab.count !== null"
          class="font-mono text-xs tabular-nums text-[var(--text-muted)]"
        >
          ({{ tab.count }})
        </span>
      </button>
    </div>

    <button
      v-if="canScrollRight"
      type="button"
      class="underline-tabs-scroll-btn is-right"
      aria-label="Scroll tabs right"
      data-testid="underline-tabs-scroll-right"
      @click="scrollTabs(1)"
    >
      <BaseIcon name="chevron-right" :size="14" />
    </button>
  </div>
</template>
