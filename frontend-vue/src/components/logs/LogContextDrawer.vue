<script setup lang="ts">
import { computed, ref } from 'vue';
import type { IndexedLogEntry } from '@/composables/useLogStream';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import { formatLogTimestamp } from '@/utils/format';

const props = defineProps<{
  open: boolean;
  entry: IndexedLogEntry | null;
  surroundingEntries: IndexedLogEntry[];
}>();

const emit = defineEmits<{
  close: [];
  'filter-source': [source: string];
}>();

const copied = ref(false);

const rawText = computed(() => {
  if (!props.entry) return '';
  return `[${props.entry.ts}] [${props.entry.level}] ${props.entry.node}/${props.entry.source} ${props.entry.line}`;
});

async function copyLine(): Promise<void> {
  if (!rawText.value || typeof navigator === 'undefined' || !navigator.clipboard) return;
  try {
    await navigator.clipboard.writeText(rawText.value);
    copied.value = true;
    setTimeout(() => {
      copied.value = false;
    }, 1500);
  } catch {
    // Clipboard unavailable in restricted browser context.
  }
}
</script>

<template>
  <SlideOverDrawer
    :open="open"
    title="Log Context"
    :subtitle="entry ? `${entry.node} · ${entry.source}` : undefined"
    @close="emit('close')"
  >
    <div v-if="entry" class="context-stack">
      <dl class="kv-grid">
        <div class="kv-row">
          <dt>Timestamp</dt>
          <dd class="font-mono">{{ entry.ts }}</dd>
        </div>
        <div class="kv-row">
          <dt>Node</dt>
          <dd class="font-mono">{{ entry.node }}</dd>
        </div>
        <div class="kv-row">
          <dt>Source</dt>
          <dd class="font-mono">{{ entry.source }}</dd>
        </div>
        <div class="kv-row">
          <dt>Level</dt>
          <dd class="font-mono">{{ entry.level }}</dd>
        </div>
      </dl>

      <div class="block-section">
        <h3 class="block-label font-mono">MESSAGE</h3>
        <pre class="raw-pre font-mono">{{ entry.line }}</pre>
      </div>

      <div class="block-section">
        <h3 class="block-label font-mono">SURROUNDING CONTEXT (-20 / +20)</h3>
        <div class="surrounding-box font-mono">
          <div
            v-for="item in surroundingEntries"
            :key="item.id"
            class="surrounding-row"
            :class="{ 'is-target': item.id === entry.id }"
          >
            <span class="surr-ts">{{ formatLogTimestamp(item.ts) }}</span>
            <span class="surr-line">{{ item.line }}</span>
          </div>
        </div>
      </div>
    </div>

    <template v-if="entry" #footer>
      <button
        type="button"
        class="btn btn-secondary btn-sm"
        @click="emit('filter-source', entry.source); emit('close')"
      >
        <BaseIcon name="filter" :size="14" />
        <span>Filter This Service</span>
      </button>
      <button type="button" class="btn btn-primary btn-sm" @click="copyLine">
        <BaseIcon :name="copied ? 'check' : 'copy'" :size="14" />
        <span>{{ copied ? 'Copied' : 'Copy Raw Line' }}</span>
      </button>
    </template>
  </SlideOverDrawer>
</template>

<style scoped>
.context-stack { display: flex; flex-direction: column; gap: 16px; }
.kv-grid { margin: 0; display: flex; flex-direction: column; gap: 8px; }
.kv-row { display: flex; justify-content: space-between; gap: 12px; padding-bottom: 6px; border-bottom: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.kv-row dt { color: var(--text-muted); }
.kv-row dd { margin: 0; color: var(--text-primary); word-break: break-all; text-align: right; }
.block-section { display: flex; flex-direction: column; gap: 6px; }
.block-label { font-size: 11px; color: var(--text-muted); font-weight: 600; }
.raw-pre {
  margin: 0;
  padding: 10px;
  border-radius: var(--rounded-md);
  background-color: var(--bg-terminal);
  border: 1px solid var(--color-border-subtle);
  font-size: 12px;
  white-space: pre-wrap;
  word-break: break-word;
}
.surrounding-box {
  max-height: 280px;
  overflow-y: auto;
  border-radius: var(--rounded-md);
  background-color: var(--bg-terminal);
  border: 1px solid var(--color-border-subtle);
  padding: 6px 0;
  font-size: 11.5px;
}
.surrounding-row { display: flex; gap: 8px; padding: 2px 10px; }
.surrounding-row.is-target { background-color: var(--color-primary-subtle); color: var(--text-primary); font-weight: 600; }
.surr-ts { color: var(--text-muted); flex-shrink: 0; }
.surr-line { word-break: break-word; }
</style>
