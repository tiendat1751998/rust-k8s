<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from 'vue';
import type { IndexedLogEntry } from '@/composables/useLogStream';
import { formatLogTimestamp } from '@/utils/format';

const props = withDefaults(
  defineProps<{
    items: IndexedLogEntry[];
    rowHeight?: number;
    viewportHeight?: number;
    overscan?: number;
    wrapLines?: boolean;
    autoScrollPaused?: boolean;
    pendingCount?: number;
    emptyMessage?: string;
  }>(),
  {
    rowHeight: 24,
    viewportHeight: 480,
    overscan: 10,
    wrapLines: false,
    autoScrollPaused: false,
    pendingCount: 0,
    emptyMessage: 'Awaiting log lines matching current filter...',
  },
);

const emit = defineEmits<{
  'select-line': [entry: IndexedLogEntry];
  'filter-source': [source: string];
  'hover-pause': [paused: boolean];
  'resume-scroll': [];
}>();

const scrollerRef = ref<HTMLDivElement | null>(null);
const scrollTop = ref(0);
const measuredHeight = ref(props.viewportHeight);
let resizeObserver: ResizeObserver | null = null;

const effectiveHeight = computed(() =>
  measuredHeight.value > 0 ? measuredHeight.value : props.viewportHeight,
);

const totalHeight = computed(() => props.items.length * props.rowHeight);

const startIndex = computed(() =>
  Math.max(0, Math.floor(scrollTop.value / props.rowHeight) - props.overscan),
);

const visibleCapacity = computed(() =>
  Math.ceil(effectiveHeight.value / props.rowHeight) + props.overscan * 2,
);

const endIndex = computed(() =>
  Math.min(props.items.length, startIndex.value + visibleCapacity.value),
);

const visibleItems = computed(() => props.items.slice(startIndex.value, endIndex.value));
const offsetTop = computed(() => startIndex.value * props.rowHeight);

function splitRedactedSegments(line: string): { text: string; redacted: boolean }[] {
  if (!line.includes('[REDACTED]')) {
    return [{ text: line, redacted: false }];
  }
  const parts = line.split('[REDACTED]');
  const segments: { text: string; redacted: boolean }[] = [];
  parts.forEach((part, idx) => {
    if (part.length > 0) segments.push({ text: part, redacted: false });
    if (idx < parts.length - 1) segments.push({ text: '[REDACTED]', redacted: true });
  });
  return segments;
}

function levelClass(level: string): string {
  const up = level.toUpperCase();
  if (up === 'ERROR' || up === 'ERR' || up === 'FATAL') return 'lvl-error';
  if (up === 'WARN' || up === 'WARNING') return 'lvl-warn';
  return 'lvl-info';
}

function onScroll(): void {
  if (scrollerRef.value) {
    scrollTop.value = scrollerRef.value.scrollTop;
  }
}

function scrollToBottom(): void {
  const el = scrollerRef.value;
  if (!el) return;
  el.scrollTop = Math.max(0, totalHeight.value - effectiveHeight.value);
  scrollTop.value = el.scrollTop;
}

watch(
  () => props.items.length,
  async () => {
    if (!props.autoScrollPaused) {
      await nextTick();
      scrollToBottom();
    }
  },
);

onMounted(() => {
  const el = scrollerRef.value;
  if (!el) return;
  if (el.clientHeight > 0) {
    measuredHeight.value = el.clientHeight;
  }
  if (typeof ResizeObserver !== 'undefined') {
    resizeObserver = new ResizeObserver((entries) => {
      const first = entries[0];
      if (first && first.contentRect.height > 0) {
        measuredHeight.value = first.contentRect.height;
      }
    });
    resizeObserver.observe(el);
  }
});

onUnmounted(() => {
  resizeObserver?.disconnect();
  resizeObserver = null;
});
</script>

<template>
  <div
    class="virtual-terminal-wrap"
    @mouseenter="emit('hover-pause', true)"
    @mouseleave="emit('hover-pause', false)"
  >
    <div
      ref="scrollerRef"
      class="virtual-scroller font-mono"
      tabindex="0"
      aria-label="Log output canvas"
      @scroll="onScroll"
    >
      <div v-if="items.length === 0" class="terminal-empty">
        {{ emptyMessage }}
      </div>
      <div v-else class="virtual-spacer" :style="{ height: `${totalHeight}px` }">
        <div class="virtual-window" :style="{ transform: `translateY(${offsetTop}px)` }">
          <div
            v-for="entry in visibleItems"
            :key="entry.id"
            role="button"
            tabindex="0"
            data-testid="virtual-log-row"
            class="log-row"
            :class="{ 'is-wrapped': wrapLines }"
            :style="wrapLines ? undefined : { height: `${rowHeight}px` }"
            @click="emit('select-line', entry)"
            @keydown.enter.prevent="emit('select-line', entry)"
            @keydown.space.prevent="emit('select-line', entry)"
          >
            <span class="log-ts">{{ formatLogTimestamp(entry.ts) }}</span>
            <span class="log-level" :class="levelClass(entry.level)">{{ entry.level }}</span>
            <button
              type="button"
              class="log-source"
              :title="`Filter source ${entry.source}`"
              @click.stop="emit('filter-source', entry.source)"
            >
              {{ entry.node }}/{{ entry.source }}
            </button>
            <span class="log-msg">
              <template v-for="(seg, sIdx) in splitRedactedSegments(entry.line)" :key="sIdx">
                <span v-if="seg.redacted" class="redacted-chip">[REDACTED]</span>
                <template v-else>{{ seg.text }}</template>
              </template>
            </span>
          </div>
        </div>
      </div>
    </div>

    <button
      v-if="autoScrollPaused && pendingCount > 0"
      type="button"
      class="btn btn-primary btn-xs resume-pill"
      @click="emit('resume-scroll'); scrollToBottom()"
    >
      Resume Auto-Scroll ({{ pendingCount }} new lines)
    </button>
  </div>
</template>

<style scoped>
.virtual-terminal-wrap {
  position: relative;
  flex: 1;
  min-height: 240px;
  display: flex;
  flex-direction: column;
  background-color: var(--bg-terminal);
  border: 1px solid var(--color-border-subtle);
  border-radius: var(--rounded-lg);
  overflow: hidden;
}

.virtual-scroller {
  flex: 1;
  overflow-y: auto;
  overflow-x: auto;
  font-size: 12px;
  line-height: 1.5;
  padding: 6px 0;
}

.terminal-empty {
  padding: 36px 16px;
  text-align: center;
  color: var(--text-muted);
}

.virtual-spacer {
  position: relative;
  width: 100%;
}

.virtual-window {
  position: absolute;
  top: 0;
  left: 0;
  right: 0;
}

.log-row {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 0 12px;
  white-space: nowrap;
  cursor: pointer;
  color: var(--text-primary);
  border-left: 2px solid transparent;
  transition: background-color 0.1s ease, border-color 0.1s ease;
}

.log-row:hover {
  background-color: var(--bg-card-hover);
}

.log-row:focus-visible {
  background-color: var(--bg-card-hover);
  border-left-color: var(--focus-ring);
  outline: var(--focus-ring-width) solid var(--focus-ring);
  outline-offset: -2px;
}

.log-row.is-wrapped {
  min-height: 24px;
  height: auto;
  align-items: flex-start;
  padding-top: 2px;
  padding-bottom: 2px;
  white-space: normal;
  word-break: break-word;
}

.log-ts {
  min-width: 82px;
  color: var(--text-muted);
  font-variant-numeric: tabular-nums;
  flex-shrink: 0;
}

.log-level {
  min-width: 46px;
  font-weight: 600;
  font-size: 11px;
  letter-spacing: 0.02em;
  flex-shrink: 0;
}

.lvl-error { color: var(--color-status-offline); }
.lvl-warn { color: var(--color-status-warning); }
.lvl-info { color: var(--text-muted); }

.log-source {
  border: 0;
  padding: 1px 6px;
  border-radius: var(--rounded-sm);
  background-color: var(--color-surface-inset);
  color: var(--color-badge-docker-fg);
  font-size: 11px;
  flex-shrink: 0;
  max-width: 210px;
  overflow: hidden;
  text-overflow: ellipsis;
}

.log-source:hover {
  background-color: var(--color-surface-active);
}

.log-msg {
  color: var(--text-secondary);
  min-width: 0;
}

.redacted-chip {
  display: inline-block;
  padding: 0 5px;
  margin: 0 1px;
  border-radius: var(--rounded-sm);
  background-color: var(--color-status-warning-bg);
  border: 1px solid var(--color-status-warning-border);
  color: var(--color-status-warning);
  font-size: 11px;
  font-weight: 600;
}

.resume-pill {
  position: absolute;
  right: 16px;
  bottom: 14px;
  box-shadow: var(--shadow-elevated);
}
</style>
