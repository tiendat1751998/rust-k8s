<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import {
  fetchDockerContainerStats,
  pauseDockerContainer,
  unpauseDockerContainer,
  type ContainerLiveStatsDto,
} from '@/api/dockerOps';
import { extractRawWorkloadId, type WorkloadSummary } from '@/api/workloads';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import { formatBytes, isAbortError } from '@/utils/format';

const STATS_POLL_INTERVAL_MS = 3000;
const CONTAINER_STATE = {
  PAUSED: 'paused',
  RUNNING: 'running',
} as const;

const props = defineProps<{
  open: boolean;
  workload: WorkloadSummary | null;
  canOperate: boolean;
}>();

const emit = defineEmits<{
  close: [];
  mutated: [];
}>();

const auth = useAuthStore();
const loading = ref(false);
const actionBusy = ref(false);
const errorMessage = ref<string | null>(null);
const actionNotice = ref<string | null>(null);
const stats = ref<ContainerLiveStatsDto | null>(null);
const autoPoll = ref(false);

let fetchController: AbortController | null = null;
let actionController: AbortController | null = null;
let pollTimer: ReturnType<typeof setInterval> | null = null;

const rawContainerId = computed(() =>
  props.workload ? extractRawWorkloadId(props.workload) : '',
);

const effectiveState = computed(() =>
  (stats.value?.state ?? props.workload?.status ?? '').trim().toLowerCase(),
);
const isPaused = computed(() => effectiveState.value === CONTAINER_STATE.PAUSED);

const cpuPctClamped = computed(() =>
  Math.max(0, Math.min(100, Number.isFinite(stats.value?.cpu_pct) ? stats.value!.cpu_pct : 0)),
);

const memPct = computed(() => {
  const s = stats.value;
  if (!s || !s.mem_limit_bytes || s.mem_limit_bytes <= 0) return 0;
  return Math.max(0, Math.min(100, (s.mem_usage_bytes / s.mem_limit_bytes) * 100));
});

function stopPolling(): void {
  if (pollTimer !== null) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
}

function startPolling(): void {
  stopPolling();
  if (!autoPoll.value || !props.open) return;
  pollTimer = setInterval(() => {
    if (!loading.value && props.open) {
      void loadStats();
    }
  }, STATS_POLL_INTERVAL_MS);
}

async function loadStats(): Promise<void> {
  if (!props.open || !props.workload || !rawContainerId.value) return;
  fetchController?.abort();
  const ctrl = new AbortController();
  fetchController = ctrl;
  loading.value = true;
  errorMessage.value = null;
  try {
    const res = await fetchDockerContainerStats(
      rawContainerId.value,
      props.workload.node_id ?? undefined,
      ctrl.signal,
    );
    if (fetchController !== ctrl || ctrl.signal.aborted) return;
    stats.value = res.data;
  } catch (err) {
    if (isAbortError(err) || fetchController !== ctrl) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to fetch container live stats.';
  } finally {
    if (fetchController === ctrl) {
      fetchController = null;
      loading.value = false;
    }
  }
}

async function handlePauseToggle(pause: boolean): Promise<void> {
  if (!props.canOperate || actionBusy.value || !props.workload || !rawContainerId.value) return;
  actionController?.abort();
  const ctrl = new AbortController();
  actionController = ctrl;
  actionBusy.value = true;
  errorMessage.value = null;
  actionNotice.value = null;
  try {
    const res = pause
      ? await pauseDockerContainer(rawContainerId.value, props.workload.node_id ?? undefined, ctrl.signal)
      : await unpauseDockerContainer(rawContainerId.value, props.workload.node_id ?? undefined, ctrl.signal);
    if (actionController !== ctrl || ctrl.signal.aborted) return;
    actionNotice.value = pause
      ? `Container paused (status: ${res.data.status}).`
      : `Container resumed (status: ${res.data.status}).`;
    if (stats.value) {
      stats.value = { ...stats.value, state: res.data.status };
    }
    emit('mutated');
    void loadStats();
  } catch (err) {
    if (isAbortError(err) || actionController !== ctrl) return;
    errorMessage.value = err instanceof Error ? err.message : 'Container pause/unpause failed.';
  } finally {
    if (actionController === ctrl) {
      actionController = null;
      actionBusy.value = false;
    }
  }
}

watch(autoPoll, () => {
  if (autoPoll.value) startPolling();
  else stopPolling();
});

watch(
  [() => props.open, () => props.workload?.id],
  ([isOpen]) => {
    if (isOpen && props.workload) {
      stats.value = null;
      errorMessage.value = null;
      actionNotice.value = null;
      void loadStats();
      if (autoPoll.value) startPolling();
    } else {
      stopPolling();
      fetchController?.abort();
      actionController?.abort();
    }
  },
  { immediate: true },
);

watch(
  () => auth.workspaceId,
  () => {
    stopPolling();
    fetchController?.abort();
    actionController?.abort();
  },
);

onUnmounted(() => {
  stopPolling();
  fetchController?.abort();
  actionController?.abort();
});
</script>

<template>
  <SlideOverDrawer
    :open="open && Boolean(workload)"
    :title="workload ? `Container Stats · ${workload.name}` : 'Container Stats'"
    :subtitle="workload?.node_name || 'Docker Host'"
    width="min(560px, 100vw)"
    @close="emit('close')"
  >
    <div class="stats-drawer-body" data-testid="docker-container-stats-drawer">
      <div class="stats-toolbar">
        <div class="stats-state-group">
          <span
            class="badge font-mono"
            :class="isPaused ? 'badge-amber' : 'badge-agent'"
            data-testid="container-stats-state-badge"
          >
            {{ effectiveState || 'unknown' }}
          </span>
          <label class="poll-toggle">
            <input v-model="autoPoll" type="checkbox" class="ui-switch" data-testid="container-stats-autopoll" />
            <span>Auto-refresh (3s)</span>
          </label>
        </div>

        <div class="stats-actions">
          <button
            v-if="canOperate && !isPaused"
            type="button"
            class="btn btn-secondary btn-xs"
            data-testid="container-stats-pause-btn"
            :disabled="actionBusy"
            @click="handlePauseToggle(true)"
          >
            <BaseIcon name="lucide:pause" :size="13" />
            <span>Pause</span>
          </button>
          <button
            v-if="canOperate && isPaused"
            type="button"
            class="btn btn-primary btn-xs"
            data-testid="container-stats-unpause-btn"
            :disabled="actionBusy"
            @click="handlePauseToggle(false)"
          >
            <BaseIcon name="lucide:play" :size="13" />
            <span>Unpause</span>
          </button>
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            data-testid="container-stats-refresh-btn"
            :disabled="loading"
            @click="loadStats"
          >
            <span v-if="loading" class="spinner" aria-hidden="true" />
            <BaseIcon v-else name="refresh" :size="13" />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      <div v-if="actionNotice" class="notice-banner" role="status" data-testid="container-stats-notice">
        {{ actionNotice }}
      </div>

      <div v-if="errorMessage" class="alert-banner" role="alert" data-testid="container-stats-error">
        <BaseIcon name="alert-circle" :size="15" />
        <span class="stats-error-copy">{{ errorMessage }}</span>
        <button type="button" class="btn btn-secondary btn-xs" @click="loadStats">Retry</button>
      </div>

      <div v-if="loading && !stats" class="stats-skeleton" aria-busy="true">
        <USkeleton class="h-20 w-full" />
        <USkeleton class="h-20 w-full" />
        <USkeleton class="h-24 w-full" />
      </div>

      <template v-else-if="stats">
        <div class="metric-card" data-testid="container-stats-cpu-card">
          <div class="metric-head">
            <span class="metric-label">CPU Utilization</span>
            <strong class="metric-value font-mono">{{ stats.cpu_pct.toFixed(1) }}%</strong>
          </div>
          <div class="meter-track">
            <div class="meter-fill meter-sky" :style="{ width: `${cpuPctClamped}%` }" />
          </div>
        </div>

        <div class="metric-card" data-testid="container-stats-mem-card">
          <div class="metric-head">
            <span class="metric-label">Memory Usage</span>
            <strong class="metric-value font-mono">
              {{ formatBytes(stats.mem_usage_bytes) }}
              <template v-if="stats.mem_limit_bytes > 0">
                / {{ formatBytes(stats.mem_limit_bytes) }} ({{ memPct.toFixed(1) }}%)
              </template>
            </strong>
          </div>
          <div class="meter-track">
            <div class="meter-fill meter-emerald" :style="{ width: `${memPct}%` }" />
          </div>
        </div>

        <div class="io-grid">
          <div class="io-card" data-testid="container-stats-net-card">
            <span class="io-label">Network I/O</span>
            <div class="io-pair font-mono">
              <span>RX: <strong>{{ formatBytes(stats.net_rx_bytes) }}</strong></span>
              <span>TX: <strong>{{ formatBytes(stats.net_tx_bytes) }}</strong></span>
            </div>
          </div>

          <div class="io-card" data-testid="container-stats-blk-card">
            <span class="io-label">Block I/O</span>
            <div class="io-pair font-mono">
              <span>Read: <strong>{{ formatBytes(stats.block_read_bytes) }}</strong></span>
              <span>Write: <strong>{{ formatBytes(stats.block_write_bytes) }}</strong></span>
            </div>
          </div>

          <div class="io-card" data-testid="container-stats-pids-card">
            <span class="io-label">Active PIDs</span>
            <strong class="pids-val font-mono">{{ stats.pids }}</strong>
          </div>

          <div class="io-card">
            <span class="io-label">Image</span>
            <span class="image-val font-mono">{{ stats.image }}</span>
          </div>
        </div>
      </template>
    </div>
  </SlideOverDrawer>
</template>

<style scoped>
.stats-drawer-body { display: flex; flex-direction: column; gap: 14px; }
.stats-toolbar { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
.stats-state-group, .stats-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.poll-toggle { display: inline-flex; align-items: center; gap: 6px; font-size: 12px; color: var(--text-secondary); cursor: pointer; }
.notice-banner { padding: 8px 12px; border-radius: var(--rounded-md); background: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle); font-size: var(--text-caption); color: var(--text-primary); }
.stats-error-copy { flex: 1; min-width: 0; word-break: break-all; overflow-wrap: anywhere; }
.stats-skeleton { display: flex; flex-direction: column; gap: 10px; }
.metric-card { display: flex; flex-direction: column; gap: 8px; padding: 14px; border-radius: var(--rounded-md); border: 1px solid var(--color-border-subtle); background: var(--surface-1); }
.metric-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.metric-label { font-size: var(--text-caption); font-weight: 600; color: var(--text-secondary); }
.metric-value { font-size: var(--text-body-sm); color: var(--text-primary); }
.meter-track { width: 100%; height: 8px; border-radius: 999px; background: var(--bg-meter-track); overflow: hidden; }
.meter-fill { height: 100%; border-radius: 999px; transition: width 180ms ease; }
.meter-sky { background: var(--fill-meter-sky); }
.meter-emerald { background: var(--fill-meter-emerald); }
.io-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
.io-card { display: flex; flex-direction: column; gap: 6px; padding: 12px; border-radius: var(--rounded-md); border: 1px solid var(--color-border-subtle); background: var(--surface-1); }
.io-label { font-size: 11px; font-weight: 600; color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.04em; }
.io-pair { display: flex; flex-direction: column; gap: 4px; font-size: 12px; color: var(--text-secondary); }
.pids-val { font-size: 18px; color: var(--text-primary); }
.image-val { font-size: 12px; color: var(--text-secondary); word-break: break-all; }
@media (max-width: 639.98px) { .io-grid { grid-template-columns: minmax(0, 1fr); } }
</style>
