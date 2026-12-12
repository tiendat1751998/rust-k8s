<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, watch, type ComponentPublicInstance } from 'vue';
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
const gliderX = ref(0);
const gliderWidth = ref(0);
const gliderReady = ref(false);
const gliderAnimated = ref(false);
const tabButtonRefs = new Map<string, HTMLButtonElement>();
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

const gliderStyle = computed(() => ({
  transform: `translate3d(${gliderX.value}px, 0px, 0px)`,
  width: `${gliderWidth.value}px`,
}));

function setTabButtonRef(tabId: string, el: Element | ComponentPublicInstance | null): void {
  if (el instanceof HTMLButtonElement) {
    tabButtonRefs.set(tabId, el);
  } else {
    tabButtonRefs.delete(tabId);
  }
}

function updateGlider(allowAnimation: boolean): void {
  const listEl = tablistRef.value;
  const activeBtn = tabButtonRefs.get(activeTab.value);
  if (!listEl || !activeBtn) {
    gliderReady.value = false;
    gliderWidth.value = 0;
    return;
  }

  let nextX = 0;
  let nextW = 0;
  if (activeBtn.offsetWidth > 0) {
    nextX = activeBtn.offsetLeft;
    nextW = activeBtn.offsetWidth;
  } else {
    const btnRect = activeBtn.getBoundingClientRect();
    const listRect = listEl.getBoundingClientRect();
    if (btnRect.width > 0) {
      nextX = Math.max(0, Math.round(btnRect.left - listRect.left + listEl.scrollLeft));
      nextW = Math.round(btnRect.width);
    }
  }

  if (nextW <= 0) {
    gliderReady.value = false;
    gliderWidth.value = 0;
    return;
  }

  const wasReady = gliderReady.value;
  gliderAnimated.value = allowAnimation && wasReady;
  gliderX.value = nextX;
  gliderWidth.value = nextW;
  gliderReady.value = true;
}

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

function handleTablistScroll(): void {
  updateOverflowState();
  updateGlider(false);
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
  updateGlider(false);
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
    updateGlider(false);
  },
);

watch(activeTab, async () => {
  await nextTick();
  updateGlider(true);
});

onMounted(() => {
  updateOverflowState();
  updateGlider(false);
  const el = tablistRef.value;
  if (el && typeof ResizeObserver !== 'undefined') {
    resizeObserver = new ResizeObserver(() => {
      updateOverflowState();
      updateGlider(false);
    });
    resizeObserver.observe(el);
  }
});

onUnmounted(() => {
  resizeObserver?.disconnect();
  resizeObserver = null;
  tabButtonRefs.clear();
});

async function selectTab(tabId: string): Promise<void> {
  emit('update:modelValue', tabId);
  if (props.syncUrl && route.query[props.queryParam] !== tabId) {
    await router.replace({
      query: { ...route.query, [props.queryParam]: tabId },
    });
  }
  await nextTick();
  updateGlider(true);
}

function onKeydown(event: KeyboardEvent, currentIdx: number): void {
  if (event.key !== 'ArrowRight' && event.key !== 'ArrowLeft') return;
  event.preventDefault();
  const delta = event.key === 'ArrowRight' ? 1 : -1;
  const nextIdx = (currentIdx + delta + props.tabs.length) % props.tabs.length;
  const nextTab = props.tabs[nextIdx];
  if (nextTab) {
    tabButtonRefs.get(nextTab.id)?.focus();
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
      :class="{ 'has-glider': gliderReady }"
      role="tablist"
      aria-label="Section Tabs"
      @scroll="handleTablistScroll"
    >
      <button
        v-for="(tab, idx) in tabs"
        :key="tab.id"
        :ref="(el) => setTabButtonRef(tab.id, el)"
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
      <span
        aria-hidden="true"
        class="underline-tabs-glider"
        :class="{ 'is-ready': gliderReady, 'is-instant': !gliderAnimated }"
        data-testid="underline-tabs-glider"
        :style="gliderStyle"
      />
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

<style scoped>
.underline-tabs {
  position: relative;
}

.underline-tabs.has-glider .underline-tab[aria-selected="true"] {
  border-bottom-color: transparent;
}

.underline-tabs-glider {
  position: absolute;
  left: 0;
  bottom: 0;
  height: 2px;
  border-radius: 999px;
  background-color: var(--color-primary);
  pointer-events: none;
  opacity: 0;
  will-change: transform, width;
  transition:
    transform var(--duration-tab-glide) var(--ease-fluid),
    width var(--duration-tab-glide) var(--ease-fluid),
    opacity var(--duration-micro) ease;
}

.underline-tabs-glider.is-ready {
  opacity: 1;
}

.underline-tabs-glider.is-instant {
  transition: none;
}

@media (prefers-reduced-motion: reduce) {
  .underline-tabs-glider {
    transition: none;
  }
}
</style>
