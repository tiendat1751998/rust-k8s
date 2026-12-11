<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from 'vue';
import type { IndexedLogEntry } from '@/composables/useLogStream';
import { formatLogTimestamp, splitRedactedSegments } from '@/utils/format';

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

const COMPACT_LAYOUT_BREAKPOINT_PX = 768;
const WRAPPED_DESKTOP_ROW_HEIGHT_PX = 48;
const WRAPPED_COMPACT_ROW_HEIGHT_PX = 68;

const scrollerRef = ref<HTMLDivElement | null>(null);
const scrollTop = ref(0);
const measuredHeight = ref(props.viewportHeight);
const measuredWidth = ref(typeof window !== 'undefined' ? window.innerWidth : 1024);
let resizeObserver: ResizeObserver | null = null;

const isCompactLayout = computed(
  () => measuredWidth.value > 0 && measuredWidth.value < COMPACT_LAYOUT_BREAKPOINT_PX,
);

const effectiveRowHeight = computed(() => {
  if (!props.wrapLines) return props.rowHeight;
  return isCompactLayout.value ? WRAPPED_COMPACT_ROW_HEIGHT_PX : WRAPPED_DESKTOP_ROW_HEIGHT_PX;
});

const effectiveHeight = computed(() =>
  measuredHeight.value > 0 ? measuredHeight.value : props.viewportHeight,
);

const totalHeight = computed(() => props.items.length * effectiveRowHeight.value);
const maxScrollTop = computed(() => Math.max(0, totalHeight.value - effectiveHeight.value));
const clampedScrollTop = computed(() => Math.min(scrollTop.value, maxScrollTop.value));

const startIndex = computed(() =>
  Math.max(0, Math.floor(clampedScrollTop.value / effectiveRowHeight.value) - props.overscan),
);

const visibleCapacity = computed(() =>
  Math.ceil(effectiveHeight.value / effectiveRowHeight.value) + props.overscan * 2,
);

const endIndex = computed(() =>
  Math.min(props.items.length, startIndex.value + visibleCapacity.value),
);

const visibleItems = computed(() => props.items.slice(startIndex.value, endIndex.value));
const offsetTop = computed(() => startIndex.value * effectiveRowHeight.value);

function levelClass(level: string): string {
  const up = level.toUpperCase();
  if (up === 'ERROR' || up === 'ERR' || up === 'FATAL') return 'lvl-error';
  if (up === 'WARN' || up === 'WARNING') return 'lvl-warn';
  return 'lvl-info';
}

function syncScrollTop(nextTop: number): void {
  const clamped = Math.min(maxScrollTop.value, Math.max(0, nextTop));
  scrollTop.value = clamped;
  if (scrollerRef.value) {
    scrollerRef.value.scrollTop = clamped;
  }
}

function onScroll(): void {
  if (scrollerRef.value) {
    scrollTop.value = Math.min(scrollerRef.value.scrollTop, maxScrollTop.value);
  }
}

function scrollToBottom(): void {
  syncScrollTop(maxScrollTop.value);
}

watch(
  () => props.items.length,
  async () => {
    if (!props.autoScrollPaused) {
      await nextTick();
      scrollToBottom();
    } else if (scrollTop.value > maxScrollTop.value) {
      await nextTick();
      syncScrollTop(maxScrollTop.value);
    }
  },
);

watch(effectiveRowHeight, async (nextRowH, prevRowH) => {
  await nextTick();
  if (!props.autoScrollPaused) {
    scrollToBottom();
    return;
  }
  const topIndex = prevRowH > 0 ? scrollTop.value / prevRowH : 0;
  syncScrollTop(Math.round(topIndex * nextRowH));
});

onMounted(() => {
  const el = scrollerRef.value;
  if (!el) return;
  if (el.clientHeight > 0) {
    measuredHeight.value = el.clientHeight;
  }
  if (el.clientWidth > 0) {
    measuredWidth.value = el.clientWidth;
  }
  if (typeof ResizeObserver !== 'undefined') {
    resizeObserver = new ResizeObserver((entries) => {
      const first = entries[0];
      if (!first) return;
      if (first.contentRect.height > 0) {
        measuredHeight.value = first.contentRect.height;
      }
      if (first.contentRect.width > 0) {
        measuredWidth.value = first.contentRect.width;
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
        <div
          class="virtual-window"
          :class="{ 'is-unwrapped': !wrapLines }"
          :style="{ transform: `translateY(${offsetTop}px)` }"
        >
          <div
            v-for="entry in visibleItems"
            :key="entry.id"
            role="button"
            tabindex="0"
            data-testid="virtual-log-row"
            class="log-row"
            :class="{ 'is-wrapped': wrapLines, 'is-compact': isCompactLayout }"
            :style="{ height: `${effectiveRowHeight}px` }"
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
  flex: 1 1 0%;
  min-height: 0;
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
  padding: 8px 0;
}

.terminal-empty {
  padding: 36px 16px;
  text-align: center;
  color: var(--text-muted);
}

.virtual-spacer {
  position: relative;
  min-width: 100%;
  width: 100%;
}

.virtual-window {
  position: absolute;
  top: 0;
  left: 0;
  right: 0;
}

.virtual-window.is-unwrapped {
  right: auto;
  min-width: 100%;
  width: max-content;
}

.log-row {
  box-sizing: border-box;
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 0 12px;
  white-space: nowrap;
  overflow: hidden;
  cursor: pointer;
  color: var(--text-primary);
  border-left: 2px solid transparent;
  transition: background-color 0.1s ease, border-color 0.1s ease;
}

.log-row.is-compact {
  gap: 8px;
  padding: 0 10px;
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
  align-items: flex-start;
  padding: 5px 12px;
  white-space: normal;
  border-bottom: 1px solid var(--color-border-row);
}

.log-row.is-wrapped .log-msg {
  flex: 1 1 0%;
  min-width: 0;
  display: -webkit-box;
  -webkit-line-clamp: 2;
  line-clamp: 2;
  -webkit-box-orient: vertical;
  overflow: hidden;
  line-height: 18px;
  max-height: 36px;
  word-break: break-word;
}

.log-row.is-wrapped.is-compact {
  flex-wrap: wrap;
  align-items: center;
  align-content: flex-start;
  gap: 3px 8px;
  padding: 4px 10px;
}

.log-row.is-wrapped.is-compact .log-ts,
.log-row.is-wrapped.is-compact .log-level {
  line-height: 20px;
}

.log-row.is-wrapped.is-compact .log-msg {
  flex: 1 0 100%;
  width: 100%;
  min-width: 0;
}

.log-ts {
  min-width: 82px;
  color: var(--text-muted);
  font-variant-numeric: tabular-nums;
  white-space: nowrap;
  flex-shrink: 0;
}

.log-level {
  min-width: 46px;
  font-weight: 600;
  font-size: 11px;
  letter-spacing: 0.02em;
  white-space: nowrap;
  flex-shrink: 0;
}

.lvl-error { color: var(--color-status-offline); }
.lvl-warn { color: var(--color-status-warning); }
.lvl-info { color: var(--text-muted); }

.log-source {
  box-sizing: border-box;
  display: inline-block;
  height: 20px;
  border: 1px solid var(--border-pill-teal);
  padding: 0 8px;
  border-radius: var(--rounded-sm);
  background-color: var(--bg-pill-teal);
  color: var(--fg-pill-teal);
  font-size: 11px;
  line-height: 18px;
  white-space: nowrap;
  flex-shrink: 0;
  max-width: 210px;
  overflow: hidden;
  text-overflow: ellipsis;
  transition: background-color 0.14s ease, border-color 0.14s ease;
}

.log-row.is-compact .log-level {
  min-width: 40px;
}

.log-row.is-compact .log-source {
  flex: 0 1 auto;
  min-width: 0;
  max-width: 140px;
  padding: 0 6px;
}

.log-source:hover {
  background-color: var(--color-surface-active);
  border-color: var(--border-interactive-hover);
}

.log-msg {
  color: var(--text-secondary);
  min-width: 0;
}

@media (max-width: 767.98px) {
  .log-row {
    gap: 8px;
    padding: 0 10px;
  }

  .log-level {
    min-width: 40px;
  }

  .log-source {
    flex: 0 1 auto;
    min-width: 0;
    max-width: 140px;
    padding: 0 6px;
  }
}

.redacted-chip {
  display: inline-block;
  padding: 0 4px;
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
  bottom: 16px;
  box-shadow: var(--shadow-elevated);
}
</style>
