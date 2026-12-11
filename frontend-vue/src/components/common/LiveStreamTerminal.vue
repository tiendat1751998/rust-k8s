<script setup lang="ts">
import { computed, nextTick, ref, watch } from 'vue';
import {
  SSE_STREAM_STATE,
  STREAM_FD,
  type SseLogLine,
  type SseStreamState,
} from '@/composables/useSseStream';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import { splitRedactedSegments } from '@/utils/format';

const props = withDefaults(
  defineProps<{
    title?: string;
    state: SseStreamState;
    lines: readonly SseLogLine[];
    evictedLines?: number;
    autoScroll?: boolean;
    errorMessage?: string | null;
    emptyText?: string;
    maxHeightClass?: 'sm' | 'md' | 'lg';
    testId?: string;
  }>(),
  {
    title: 'Live Output',
    evictedLines: 0,
    autoScroll: true,
    errorMessage: null,
    emptyText: 'Waiting for output...',
    maxHeightClass: 'md',
    testId: 'live-stream-terminal',
  },
);

const emit = defineEmits<{
  'toggle-auto-scroll': [];
}>();

const scrollBoxRef = ref<HTMLPreElement | null>(null);

const copyText = computed(() => props.lines.map((l) => l.text).join('\n'));

const statusMeta = computed<{ label: string; cls: string }>(() => {
  switch (props.state) {
    case SSE_STREAM_STATE.CONNECTING:
      return { label: 'Connecting…', cls: 'badge-amber' };
    case SSE_STREAM_STATE.STREAMING:
      return { label: 'Live SSE', cls: 'badge-emerald' };
    case SSE_STREAM_STATE.DONE:
      return { label: 'Completed', cls: 'badge-sky' };
    case SSE_STREAM_STATE.CANCELLED:
      return { label: 'Cancelled', cls: 'badge-neutral' };
    case SSE_STREAM_STATE.ERROR:
      return { label: 'Error', cls: 'badge-rose' };
    default:
      return { label: 'Idle', cls: 'badge-neutral' };
  }
});

function lineClass(fd: SseLogLine['fd']): string {
  if (fd === STREAM_FD.STDERR) return 'line-stderr';
  if (fd === STREAM_FD.SYSTEM) return 'line-system';
  return 'line-stdout';
}

watch(
  () => [props.lines.length, props.lines[props.lines.length - 1]?.text ?? ''] as const,
  async () => {
    if (!props.autoScroll) return;
    await nextTick();
    const el = scrollBoxRef.value;
    if (el) {
      el.scrollTop = el.scrollHeight;
    }
  },
);
</script>

<template>
  <div class="live-term card" :data-testid="testId">
    <div class="term-head">
      <div class="term-head-left">
        <span class="font-mono term-title">{{ title }}</span>
        <span class="badge font-mono" :class="statusMeta.cls" data-testid="live-stream-state-badge">
          {{ statusMeta.label }}
        </span>
        <span v-if="evictedLines > 0" class="badge badge-amber font-mono" data-testid="live-stream-evicted-badge">
          Ring buffer trimmed {{ evictedLines }} older line(s)
        </span>
      </div>
      <div class="term-head-right">
        <button
          type="button"
          class="btn btn-ghost btn-xs"
          :aria-pressed="autoScroll"
          data-testid="live-stream-autoscroll-btn"
          @click="emit('toggle-auto-scroll')"
        >
          <BaseIcon :name="autoScroll ? 'arrow-down' : 'circle'" :size="12" />
          <span>Auto-scroll: {{ autoScroll ? 'On' : 'Off' }}</span>
        </button>
        <CopyButton v-if="copyText" :value="copyText" size="xs" label="Copy" />
        <slot name="header-actions" />
      </div>
    </div>

    <div v-if="errorMessage" class="alert-banner term-err" role="alert" data-testid="live-stream-error">
      <BaseIcon name="alert-circle" :size="14" />
      <span>{{ errorMessage }}</span>
    </div>

    <pre
      ref="scrollBoxRef"
      class="term-pre font-mono"
      :class="`term-h-${maxHeightClass}`"
      data-testid="live-stream-output"
    ><template v-if="lines.length > 0"><span
      v-for="line in lines"
      :key="line.id"
      class="term-line"
      :class="lineClass(line.fd)"
    ><template v-for="(seg, sIdx) in splitRedactedSegments(line.text)" :key="sIdx"><span v-if="seg.redacted" class="redacted-chip">[REDACTED]</span><template v-else>{{ seg.text }}</template></template>{{ '\n' }}</span></template><span v-else class="term-empty">{{ emptyText }}</span></pre>
  </div>
</template>

<style scoped>
.live-term { overflow: hidden; display: flex; flex-direction: column; min-width: 0; }
.term-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; padding: 8px 12px; border-bottom: 1px solid var(--color-border-subtle); background-color: var(--surface-2); }
.term-head-left, .term-head-right { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; min-width: 0; }
.term-title { font-size: var(--text-caption); font-weight: 600; color: var(--text-primary); }
.term-err { margin: 8px 12px 0; padding: 8px 10px; font-size: var(--text-caption); }
.term-pre { margin: 0; padding: 10px 12px; background-color: var(--bg-terminal); color: var(--text-secondary); font-size: 12px; line-height: 1.5; overflow: auto; white-space: pre-wrap; word-break: break-word; }
.term-h-sm { max-height: 180px; }
.term-h-md { max-height: 280px; }
.term-h-lg { max-height: 360px; }
.term-line { display: block; }
.line-stdout { color: var(--text-secondary); }
.line-stderr { color: var(--color-status-offline); }
.line-system { color: var(--color-primary); }
.term-empty { color: var(--text-muted); font-style: italic; }
.redacted-chip { display: inline-block; padding: 0 5px; margin: 0 1px; border-radius: var(--rounded-sm); background-color: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border); color: var(--color-status-warning); font-size: 11px; font-weight: 600; }
</style>
