<script setup lang="ts">
import { onUnmounted, ref } from 'vue';
import {
  COMPOSE_ACTION,
  DEFAULT_COMPOSE_LOG_TAIL_LINES,
  buildComposeActionStreamUrl,
  type ComposeServiceStatus,
} from '@/api/dockerOps';
import { useSseStream } from '@/composables/useSseStream';
import BaseIcon from '@/components/common/BaseIcon.vue';
import LiveStreamTerminal from '@/components/common/LiveStreamTerminal.vue';
import StatusDot from '@/components/common/StatusDot.vue';

const SERVICE_STATE = { RUNNING: 'running' } as const;

const props = defineProps<{
  stackId: string | null;
  isMutating: boolean;
  logLoading: boolean;
  liveServices: ComposeServiceStatus[];
  effectiveLogOutput: string;
  liveOutputTruncated: boolean;
}>();

const emit = defineEmits<{
  'refresh-log': [];
  'restart-service': [serviceName: string];
}>();

const streamingServiceName = ref<string | null>(null);
const serviceLogStream = useSseStream();

function startServiceLogStream(serviceName: string): void {
  const sid = props.stackId;
  if (!sid || !serviceName.trim()) return;
  streamingServiceName.value = serviceName.trim();
  void serviceLogStream.start({
    url: buildComposeActionStreamUrl(sid),
    method: 'POST',
    body: {
      action: COMPOSE_ACTION.LOGS,
      service: serviceName.trim(),
      tail_lines: DEFAULT_COMPOSE_LOG_TAIL_LINES,
    },
  });
}

function stopStream(): void {
  serviceLogStream.stop();
}

function resetStream(): void {
  serviceLogStream.stop();
  serviceLogStream.reset();
  streamingServiceName.value = null;
}

onUnmounted(() => {
  serviceLogStream.stop();
});

defineExpose({
  stopStream,
  resetStream,
});
</script>

<template>
  <div class="log-panel-body">
    <div class="log-head">
      <span class="field-label">Deploy Log &amp; Runtime Output</span>
      <button
        v-if="stackId"
        type="button"
        class="btn btn-secondary btn-xs"
        data-testid="compose-refresh-log-btn"
        :disabled="isMutating"
        @click="emit('refresh-log')"
      >
        <span v-if="logLoading" class="spinner" aria-hidden="true" />
        <BaseIcon v-else name="refresh" :size="12" />
        <span>Refresh Deploy Log</span>
      </button>
    </div>

    <div v-if="liveServices.length > 0" class="services-strip" data-testid="compose-services-list">
      <div v-for="svc in liveServices" :key="svc.service" class="svc-pill">
        <StatusDot
          :status="svc.state"
          :variant="svc.state.toLowerCase() === SERVICE_STATE.RUNNING ? 'online' : 'auto'"
          :label="svc.service"
        />
        <span class="sub-copy font-mono">{{ svc.status || svc.state }}</span>
        <span v-if="svc.health" class="badge badge-teal font-mono">{{ svc.health }}</span>
        <button
          type="button"
          class="btn btn-secondary btn-xs"
          :data-testid="`compose-svc-restart-${svc.service}`"
          :disabled="isMutating"
          @click="emit('restart-service', svc.service)"
        >
          Restart
        </button>
        <button
          type="button"
          class="btn btn-ghost btn-xs"
          :data-testid="`compose-svc-logs-${svc.service}`"
          :disabled="isMutating"
          @click="startServiceLogStream(svc.service)"
        >
          Logs
        </button>
      </div>
    </div>

    <div v-if="streamingServiceName" class="svc-stream-box" data-testid="compose-svc-stream-panel">
      <div class="log-head">
        <span class="field-label font-mono">Live Service Logs · {{ streamingServiceName }}</span>
        <button
          v-if="serviceLogStream.isStreaming.value"
          type="button"
          class="btn btn-danger btn-xs"
          data-testid="compose-svc-stream-stop-btn"
          @click="stopStream"
        >
          Stop Stream
        </button>
        <button
          v-else
          type="button"
          class="btn btn-ghost btn-xs"
          @click="streamingServiceName = null"
        >
          Dismiss
        </button>
      </div>
      <LiveStreamTerminal
        :title="`compose logs ${streamingServiceName}`"
        :state="serviceLogStream.state.value"
        :lines="serviceLogStream.lines.value"
        :evicted-lines="serviceLogStream.evictedLines.value"
        :auto-scroll="serviceLogStream.autoScroll.value"
        :error-message="serviceLogStream.errorMessage.value"
        max-height-class="sm"
        test-id="compose-svc-live-terminal"
        @toggle-auto-scroll="serviceLogStream.toggleAutoScroll()"
      />
    </div>

    <pre class="deploy-log-pane font-mono" data-testid="compose-deploy-log-output">{{
      effectiveLogOutput || (logLoading ? 'Loading deploy log...' : 'No deploy log recorded yet.')
    }}</pre>
    <span v-if="liveOutputTruncated" class="sub-copy">Output truncated at 256 KiB cap.</span>
  </div>
</template>

<style scoped>
.log-panel-body { display: flex; flex-direction: column; gap: 12px; }
.log-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.services-strip { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.svc-stream-box { display: flex; flex-direction: column; gap: 8px; }
.svc-pill { display: inline-flex; align-items: center; gap: 8px; padding: 6px 10px; border-radius: var(--rounded-md); background-color: var(--surface-1); border: 1px solid var(--color-border-subtle); }
.deploy-log-pane { margin: 0; padding: 12px; min-height: 220px; max-height: 46vh; overflow: auto; border-radius: var(--rounded-md); border: 1px solid var(--color-border-strong); background-color: var(--bg-terminal); color: var(--text-primary); font-size: 12px; line-height: 1.5; white-space: pre-wrap; word-break: break-word; }
.sub-copy { font-size: 11px; color: var(--text-muted); }
</style>
