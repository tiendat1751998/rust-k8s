<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, useId, watch } from 'vue';
import { apiClient, requireWorkspaceId } from '@/api/client';
import { extractRawWorkloadId, type WorkloadSummary } from '@/api/workloads';
import { useAuthStore } from '@/stores/authStore';
import { useTerminalWs } from '@/composables/useTerminalWs';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import { buildWsUrl } from '@/utils/format';

const props = defineProps<{
  open: boolean;
  workload: WorkloadSummary | null;
  clusterId?: string;
}>();

const emit = defineEmits<{
  close: [];
}>();

const auth = useAuthStore();
const term = useTerminalWs(15 * 60, true);
const shellCmd = ref('/bin/sh');
const commandInput = ref('');
const ticketError = ref<string | null>(null);
const shellSelectId = `exec-sh-${useId()}`;
const stdinInputId = `exec-in-${useId()}`;
const isMobile = ref(typeof window !== 'undefined' ? window.innerWidth < 768 : false);

const formattedIdle = computed(() => {
  const m = Math.floor(term.remainingSecs.value / 60);
  const s = term.remainingSecs.value % 60;
  return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
});

function updateMobile(): void {
  isMobile.value = window.innerWidth < 768;
}

function resolveExecTargetId(workload: WorkloadSummary, rawId: string): string {
  if (workload.runtime !== 'k8s') return rawId;
  const parts = rawId.split(':');
  if (parts.length === 3) return `pod:${parts[1]}:${parts[2]}`;
  if (parts.length === 2) return `pod:${rawId}`;
  return `pod:${workload.namespace || 'default'}:${rawId}`;
}

async function openSession(): Promise<void> {
  if (!props.open || !props.workload) return;
  ticketError.value = null;
  try {
    const workspaceId = requireWorkspaceId(auth.workspaceId);
    const rawId = extractRawWorkloadId(props.workload);
    const execTargetId = resolveExecTargetId(props.workload, rawId);
    const ticket = await apiClient.getWsTicket('exec', execTargetId);
    if (!props.open || !props.workload) return;
    const params = new URLSearchParams({
      workspace_id: workspaceId,
      cmd: `${shellCmd.value} -i`,
      cols: '120',
      rows: '36',
    });
    if (props.workload.namespace) params.set('namespace', props.workload.namespace);
    if (props.workload.node_id) params.set('node_id', props.workload.node_id);
    if (props.clusterId && props.clusterId !== 'all') params.set('cluster_id', props.clusterId);
    term.connect(
      buildWsUrl(
        `/api/v1/workloads/${encodeURIComponent(props.workload.runtime)}/${encodeURIComponent(rawId)}/exec?${params.toString()}`,
      ),
      ticket,
    );
  } catch (err) {
    ticketError.value = err instanceof Error ? err.message : 'Unable to start container exec session.';
  }
}

function sendLine(): void {
  if (!commandInput.value) return;
  term.sendStdin(`${commandInput.value}\n`);
  commandInput.value = '';
}

watch(
  [() => props.open, () => props.workload?.id],
  ([isOpen]) => {
    if (isOpen && props.workload) {
      void openSession();
    } else {
      term.disconnect();
    }
  },
  { immediate: true },
);

onMounted(() => {
  if (typeof window !== 'undefined') {
    window.addEventListener('resize', updateMobile);
  }
});

onUnmounted(() => {
  term.disconnect();
  if (typeof window !== 'undefined') {
    window.removeEventListener('resize', updateMobile);
  }
});
</script>

<template>
  <SlideOverDrawer
    :open="open"
    :title="workload ? `Exec: ${workload.name}` : 'Container Exec'"
    :subtitle="workload ? `${workload.runtime} · 15m idle timeout` : undefined"
    :width="isMobile ? '100vw' : 'min(720px, 100vw)'"
    @close="term.disconnect(); emit('close')"
  >
    <template #header-extra>
      <span class="badge badge-neutral font-mono">idle {{ formattedIdle }}</span>
      <button type="button" class="btn btn-danger btn-xs" @click="term.disconnect(); emit('close')">
        Disconnect
      </button>
    </template>

    <div class="exec-stack">
      <div class="shell-bar">
        <label :for="shellSelectId" class="field-label">Shell</label>
        <select :id="shellSelectId" v-model="shellCmd" class="select select-sm shell-select font-mono">
          <option value="/bin/sh">/bin/sh</option>
          <option value="/bin/ash">/bin/ash</option>
          <option value="/bin/bash">/bin/bash</option>
        </select>
        <button type="button" class="btn btn-secondary btn-xs" @click="openSession">
          Reconnect
        </button>
      </div>

      <div v-if="ticketError || term.error.value" class="alert-banner" role="alert">
        <span>{{ ticketError || term.error.value }}</span>
      </div>

      <pre class="exec-screen font-mono">{{ term.output.value || 'Opening container exec session...' }}</pre>

      <div class="soft-keys">
        <button type="button" class="btn btn-secondary btn-xs font-mono" @click="term.sendStdin('\x03')">Ctrl+C</button>
        <button type="button" class="btn btn-secondary btn-xs font-mono" @click="term.sendStdin('\x04')">Ctrl+D</button>
        <button type="button" class="btn btn-secondary btn-xs font-mono" @click="term.sendStdin('\t')">Tab</button>
      </div>

      <form class="stdin-row" @submit.prevent="sendLine">
        <label :for="stdinInputId" class="sr-only">Command input</label>
        <input
          :id="stdinInputId"
          v-model="commandInput"
          type="text"
          class="input input-sm font-mono"
          placeholder="Run command inside container..."
          :disabled="term.status.value !== 'connected'"
        />
        <button type="submit" class="btn btn-primary btn-sm" :disabled="term.status.value !== 'connected'">
          Send
        </button>
      </form>
    </div>
  </SlideOverDrawer>
</template>

<style scoped>
.exec-stack { height: 100%; display: flex; flex-direction: column; gap: 10px; }
.shell-bar { display: flex; align-items: center; gap: 8px; }
.shell-select { width: auto; min-width: 120px; }
.exec-screen {
  flex: 1;
  min-height: 260px;
  margin: 0;
  padding: 12px;
  background-color: var(--bg-terminal);
  border: 1px solid var(--color-border-subtle);
  border-radius: var(--rounded-md);
  font-size: 12px;
  line-height: 1.45;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-word;
}
.soft-keys { display: flex; gap: 6px; flex-wrap: wrap; }
.stdin-row { display: flex; align-items: center; gap: 8px; }
</style>
