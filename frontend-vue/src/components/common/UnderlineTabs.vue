<script setup lang="ts">
import { computed, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';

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
  <div class="underline-tabs" role="tablist" aria-label="Section Tabs">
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
        class="tab-count font-mono"
      >
        ({{ tab.count }})
      </span>
    </button>
  </div>
</template>

<style scoped>
.tab-count {
  font-size: var(--text-caption);
  color: var(--text-muted);
}
</style>
