<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, useId, watch } from 'vue';
import type { HostSummaryDto } from '@/api/hosts';
import { requireWorkspaceId } from '@/api/client';
import { useAuthStore } from '@/stores/authStore';
import { useTerminalWs } from '@/composables/useTerminalWs';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import { buildWsUrl } from '@/utils/format';

const props = defineProps<{
  open: boolean;
  host: HostSummaryDto | null;
  wsTicket: string | null;
}>();

const emit = defineEmits<{
  close: [];
}>();

const auth = useAuthStore();
const term = useTerminalWs(30 * 60, false);
const commandInput = ref('');
const workspaceError = ref<string | null>(null);
const inputId = `pty-stdin-${useId()}`;
const isMobile = ref(typeof window !== 'undefined' ? window.innerWidth < 768 : false);

const formattedCountdown = computed(() => {
  const m = Math.floor(term.remainingSecs.value / 60);
  const s = term.remainingSecs.value % 60;
  return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
});

function updateMobileFlag(): void {
  isMobile.value = window.innerWidth < 768;
}

function sendLine(): void {
  if (!commandInput.value) return;
  term.sendStdin(`${commandInput.value}\n`);
  commandInput.value = '';
}

function sendControlKey(seq: string): void {
  term.sendStdin(seq);
}

watch(
  [() => props.open, () => props.host?.id, () => props.wsTicket],
  ([isOpen, hostId, ticket]) => {
    if (isOpen && hostId && ticket) {
      try {
        workspaceError.value = null;
        const workspaceId = requireWorkspaceId(auth.workspaceId);
        const params = new URLSearchParams({
          workspace_id: workspaceId,
          cols: '120',
          rows: '36',
        });
        term.connect(
          buildWsUrl(`/api/v1/hosts/${encodeURIComponent(hostId)}/pty?${params.toString()}`),
          ticket,
        );
      } catch (err) {
        term.disconnect();
        workspaceError.value =
          err instanceof Error ? err.message : 'Active workspace context is required';
      }
    } else if (!isOpen) {
      workspaceError.value = null;
      term.disconnect();
    }
  },
  { immediate: true },
);

onMounted(() => {
  if (typeof window !== 'undefined') {
    window.addEventListener('resize', updateMobileFlag);
  }
});

onUnmounted(() => {
  term.disconnect();
  if (typeof window !== 'undefined') {
    window.removeEventListener('resize', updateMobileFlag);
  }
});
</script>

<template>
  <SlideOverDrawer
    :open="open"
    :title="host ? `Host PTY: ${host.hostname}` : 'Host PTY'"
    subtitle="30m TOTP-verified Zero-SSH host shell over Outbound WSS"
    :width="isMobile ? '100vw' : 'min(720px, 100vw)'"
    @close="term.disconnect(); emit('close')"
  >
    <template #header-extra>
      <span class="badge badge-amber font-mono">{{ formattedCountdown }} max</span>
      <button type="button" class="btn btn-danger btn-xs" @click="term.disconnect(); emit('close')">
        Disconnect
      </button>
    </template>

    <div class="pty-body">
      <div v-if="workspaceError || term.error.value" class="alert-banner" role="alert">
        <span>{{ workspaceError || term.error.value }}</span>
      </div>

      <pre class="pty-screen font-mono">{{ term.output.value || 'Connected to Host PTY stream...' }}</pre>

      <div class="soft-keys" role="group" aria-label="Terminal soft keys">
        <button type="button" class="btn btn-secondary btn-xs font-mono" @click="sendControlKey('\x03')">Ctrl+C</button>
        <button type="button" class="btn btn-secondary btn-xs font-mono" @click="sendControlKey('\x04')">Ctrl+D</button>
        <button type="button" class="btn btn-secondary btn-xs font-mono" @click="sendControlKey('\x1b')">Esc</button>
        <button type="button" class="btn btn-secondary btn-xs font-mono" @click="sendControlKey('\t')">Tab</button>
      </div>

      <form class="stdin-row" @submit.prevent="sendLine">
        <label :for="inputId" class="sr-only">Shell command input</label>
        <input
          :id="inputId"
          v-model="commandInput"
          type="text"
          class="input input-sm font-mono"
          placeholder="Type command and press Enter..."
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
.pty-body { height: 100%; display: flex; flex-direction: column; gap: 10px; }
.pty-screen {
  flex: 1;
  min-height: 280px;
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
.soft-keys { display: flex; flex-wrap: wrap; gap: 6px; }
.stdin-row { display: flex; align-items: center; gap: 8px; }
</style>
