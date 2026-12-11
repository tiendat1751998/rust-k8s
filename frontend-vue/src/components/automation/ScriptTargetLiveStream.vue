<script setup lang="ts">
import { computed, onUnmounted, watch } from 'vue';
import { buildHostScriptStreamUrl } from '@/api/scripts';
import {
  SSE_STREAM_STATE,
  STREAM_FD,
  useSseStream,
  type StreamFd,
} from '@/composables/useSseStream';
import LiveStreamTerminal from '@/components/common/LiveStreamTerminal.vue';

const props = defineProps<{
  runId: string;
  nodeId: string;
  hostname: string;
  active: boolean;
  fdFilter: StreamFd;
}>();

const emit = defineEmits<{
  done: [];
}>();

const sse = useSseStream();

const visibleLines = computed(() =>
  sse.lines.value.filter((line) =>
    props.fdFilter === STREAM_FD.STDERR
      ? line.fd === STREAM_FD.STDERR
      : line.fd !== STREAM_FD.STDERR,
  ),
);

const shouldDisplay = computed(() => {
  const st = sse.state.value;
  if (st === SSE_STREAM_STATE.CONNECTING || st === SSE_STREAM_STATE.STREAMING) return true;
  if (st === SSE_STREAM_STATE.FALLBACK) return false;
  return sse.lines.value.length > 0;
});

async function connectStream(runId: string, nodeId: string): Promise<void> {
  const outcome = await sse.start({
    url: buildHostScriptStreamUrl(nodeId, runId),
    allowFallback: true,
  });
  if (outcome.status === SSE_STREAM_STATE.DONE || outcome.status === SSE_STREAM_STATE.ERROR) {
    emit('done');
  }
}

watch(
  () => [props.runId, props.nodeId, props.active] as const,
  ([runId, nodeId, active]) => {
    if (active && runId && nodeId) {
      void connectStream(runId, nodeId);
    } else {
      sse.stop();
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  sse.stop();
});
</script>

<template>
  <LiveStreamTerminal
    v-if="shouldDisplay"
    :title="`Live Stream · ${hostname}`"
    :state="sse.state.value"
    :lines="visibleLines"
    :evicted-lines="sse.evictedLines.value"
    :auto-scroll="sse.autoScroll.value"
    :error-message="sse.errorMessage.value"
    :empty-text="`(waiting for live ${fdFilter} output...)`"
    max-height-class="sm"
    :test-id="`script-target-live-${nodeId}`"
    @toggle-auto-scroll="sse.toggleAutoScroll()"
  />
</template>
