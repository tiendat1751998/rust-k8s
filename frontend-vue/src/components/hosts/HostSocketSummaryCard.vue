<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import { ApiError } from '@/api/client';
import {
  TCP_SOCKET_STATE,
  TCP_SOCKET_STATE_LABELS,
  inspectHostSockets,
  type TcpSocketState,
  type TcpSocketSummary,
} from '@/api/hostDiagnostics';
import type { HostSummaryDto } from '@/api/hosts';
import { CAPABILITY, RESOURCE_KIND } from '@/api/iam';
import BaseIcon from '@/components/common/BaseIcon.vue';
import { useAuthStore } from '@/stores/authStore';
import { formatUtcTimestamp, isAbortError } from '@/utils/format';

const props = defineProps<{
  host: HostSummaryDto | null;
}>();

const auth = useAuthStore();

const PRIMARY_STATES: readonly TcpSocketState[] = [
  TCP_SOCKET_STATE.ESTABLISHED,
  TCP_SOCKET_STATE.LISTEN,
  TCP_SOCKET_STATE.TIME_WAIT,
  TCP_SOCKET_STATE.CLOSE_WAIT,
];

const STATE_BADGE_TONE: Readonly<Partial<Record<TcpSocketState, string>>> = {
  [TCP_SOCKET_STATE.ESTABLISHED]: 'badge-emerald',
  [TCP_SOCKET_STATE.LISTEN]: 'badge-sky',
  [TCP_SOCKET_STATE.TIME_WAIT]: 'badge-amber',
  [TCP_SOCKET_STATE.CLOSE_WAIT]: 'badge-rose',
};

const loading = ref(false);
const errorMessage = ref<string | null>(null);
const summary = ref<TcpSocketSummary | null>(null);

let activeController: AbortController | null = null;
let fetchEpoch = 0;

const canReadSockets = computed(() =>
  Boolean(props.host?.id) &&
  auth.can(CAPABILITY.HOSTS_READ, {
    resourceKind: RESOURCE_KIND.NODE,
    resourceId: props.host?.id,
    clusterId: props.host?.cluster_id ?? null,
  }),
);

const stateChips = computed(() => {
  const map = summary.value?.states ?? {};
  const seen = new Set<TcpSocketState>();
  const chips: { state: TcpSocketState; label: string; count: number; cls: string }[] = [];
  for (const state of PRIMARY_STATES) {
    seen.add(state);
    chips.push({
      state,
      label: TCP_SOCKET_STATE_LABELS[state],
      count: map[state] ?? 0,
      cls: STATE_BADGE_TONE[state] ?? 'badge-neutral',
    });
  }
  for (const [rawState, rawCount] of Object.entries(map) as [TcpSocketState, number | undefined][]) {
    if (seen.has(rawState) || !rawCount) continue;
    chips.push({
      state: rawState,
      label: TCP_SOCKET_STATE_LABELS[rawState] ?? rawState.toUpperCase(),
      count: rawCount,
      cls: STATE_BADGE_TONE[rawState] ?? 'badge-neutral',
    });
  }
  return chips;
});

async function loadSockets(): Promise<void> {
  if (!props.host?.id || !canReadSockets.value) return;

  fetchEpoch += 1;
  const myEpoch = fetchEpoch;
  activeController?.abort();
  const ctrl = new AbortController();
  activeController = ctrl;

  loading.value = true;
  errorMessage.value = null;

  try {
    const res = await inspectHostSockets(props.host.id, ctrl.signal);
    if (myEpoch !== fetchEpoch || ctrl.signal.aborted) return;
    if (!res || !res.data || typeof res.data.total_sockets !== 'number') {
      summary.value = null;
      return;
    }
    summary.value = res.data;
  } catch (err) {
    if (isAbortError(err) || myEpoch !== fetchEpoch) return;
    errorMessage.value =
      err instanceof ApiError || err instanceof Error
        ? err.message
        : 'Unable to load TCP socket breakdown.';
  } finally {
    if (myEpoch === fetchEpoch) {
      loading.value = false;
      activeController = null;
    }
  }
}

watch(
  () => [props.host?.id ?? '', props.host?.cluster_id ?? '', canReadSockets.value] as const,
  ([nodeId, _clusterId, allowed]) => {
    fetchEpoch += 1;
    activeController?.abort();
    activeController = null;
    summary.value = null;
    errorMessage.value = null;
    if (nodeId && allowed) {
      void loadSockets();
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  fetchEpoch += 1;
  activeController?.abort();
  activeController = null;
});
</script>

<template>
  <section class="panel-card sock-card" data-testid="host-socket-summary-card" aria-label="TCP socket states and top remote peers">
    <div class="sock-head">
      <div class="sock-title-row">
        <h3 class="panel-cap font-mono">
          TCP SOCKET STATES &amp; TOP REMOTE PEERS
          <template v-if="summary"> ({{ summary.total_sockets }})</template>
        </h3>
        <span v-if="summary?.truncated" class="badge badge-amber font-mono">Truncated</span>
      </div>
      <button
        v-if="canReadSockets"
        type="button"
        class="btn btn-ghost btn-xs"
        data-testid="socket-summary-refresh-btn"
        :disabled="loading"
        @click="loadSockets"
      >
        <span v-if="loading" class="spinner" aria-hidden="true" />
        <BaseIcon v-else name="refresh" :size="12" />
        <span>Refresh</span>
      </button>
    </div>

    <div v-if="!canReadSockets" class="sock-empty">
      Socket breakdown requires <span class="font-mono">hosts:read</span> permission.
    </div>

    <div v-else-if="errorMessage" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="14" />
      <span>{{ errorMessage }}</span>
    </div>

    <div v-else-if="loading && !summary" class="sock-empty">Loading TCP socket summary...</div>

    <template v-else-if="summary">
      <div class="state-grid">
        <div v-for="chip in stateChips" :key="chip.state" class="state-tile">
          <span class="badge font-mono" :class="chip.cls">{{ chip.label }}</span>
          <span class="state-num font-mono tabular-nums">{{ chip.count }}</span>
        </div>
      </div>

      <div v-if="summary.top_remote_peers.length > 0" class="table-scroll-wrapper">
        <table class="operational-table">
          <thead>
            <tr>
              <th scope="col">Remote Peer IP</th>
              <th scope="col" class="text-right">Total</th>
              <th scope="col" class="text-right">Established</th>
              <th scope="col" class="text-right">Time Wait</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="peer in summary.top_remote_peers" :key="peer.remote_ip">
              <td class="font-mono font-semibold">{{ peer.remote_ip }}</td>
              <td class="font-mono tabular-nums text-right">{{ peer.connection_count }}</td>
              <td class="font-mono tabular-nums text-right">{{ peer.established_count }}</td>
              <td class="font-mono tabular-nums text-right">{{ peer.time_wait_count }}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <div v-else class="sock-empty">No active remote TCP peers observed.</div>

      <div class="sock-foot font-mono">
        Collected {{ formatUtcTimestamp(summary.collected_at) }}
      </div>
    </template>
  </section>
</template>

<style scoped>
.sock-card { display: flex; flex-direction: column; gap: 10px; }
.sock-head, .sock-title-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.panel-cap { font-size: 10px; font-weight: 600; letter-spacing: 0.05em; color: var(--text-muted); margin: 0; }
.state-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 8px; }
.state-tile {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 8px 10px;
  border-radius: var(--rounded-md);
  background: var(--surface-1);
  border: 1px solid var(--color-border-subtle);
}
.state-num { font-size: var(--text-body-sm); font-weight: 600; color: var(--text-primary); }
.sock-empty { font-size: var(--text-caption); color: var(--text-muted); padding: 8px 0; }
.sock-foot { font-size: 11px; color: var(--text-muted); text-align: right; }
</style>
