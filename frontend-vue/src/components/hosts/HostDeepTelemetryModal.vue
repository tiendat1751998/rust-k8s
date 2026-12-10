<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import { APPROVAL_UUID_REGEX } from '@/api/approvals';
import { ApiError } from '@/api/client';
import {
  fetchHostDeepTelemetry,
  type ContainerLiveStatsDto,
  type HostDeepTelemetrySnapshot,
  type HostMountTelemetryDto,
  type HostProcessTelemetryDto,
} from '@/api/hosts';
import type { HostSummaryDto } from '@/api/hosts';
import {
  ACTION_HOST_PROCESS_SIGNAL,
  HOST_PROCESS_SIGNAL,
  buildProcessSignalApprovalPayload,
  formatListeningSocketOwner,
  isProtectedProcessClient,
  signalHostProcess,
  type HostProcessSignal,
} from '@/api/sysops';
import { useContainerExec } from '@/composables/useContainerExec';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import MetricBar from '@/components/common/MetricBar.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import {
  computeRatioPct,
  formatBytes,
  formatPct,
  formatUtcTimestamp,
  isAbortError,
  runtimeLabel,
  splitRedactedSegments,
} from '@/utils/format';

const TELEMETRY_TAB = {
  CPU_MEM: 'cpu-mem',
  PROCESSES: 'processes',
  DISKS: 'disks',
  NETWORK: 'network',
  CONTAINERS: 'containers',
} as const;

type TelemetryTab = (typeof TELEMETRY_TAB)[keyof typeof TELEMETRY_TAB];

const PROC_SORT = { CPU: 'cpu', RSS: 'rss' } as const;
type ProcSort = (typeof PROC_SORT)[keyof typeof PROC_SORT];

const NIC_OPER = { UP: 'up', DOWN: 'down' } as const;
const CONTAINER_STATE = { RUNNING: 'running' } as const;
const THERMAL_WARN_C = 75;
const THERMAL_CRIT_C = 90;
const QUICK_PROCESS_SIGNALS: readonly HostProcessSignal[] = [
  HOST_PROCESS_SIGNAL.SIGHUP,
  HOST_PROCESS_SIGNAL.SIGTERM,
  HOST_PROCESS_SIGNAL.SIGKILL,
];

const props = defineProps<{
  open: boolean;
  host: HostSummaryDto | null;
}>();

const emit = defineEmits<{
  close: [];
  'open-shell': [payload: { nodeId: string; containerId: string; containerName: string }];
}>();

const app = useAppStore();
const auth = useAuthStore();
const { openingExecId, execError, openDockerContainerShell, resetExecState } = useContainerExec();
const titleId = `deep-tel-title-${useId()}`;

const activeTab = ref<TelemetryTab>(TELEMETRY_TAB.CPU_MEM);
const procSort = ref<ProcSort>(PROC_SORT.CPU);
const procSearch = ref('');
const loading = ref(false);
const errorMessage = ref<string | null>(null);
const snapshot = ref<HostDeepTelemetrySnapshot | null>(null);
const signalTarget = ref<{ proc: HostProcessTelemetryDto; signal: HostProcessSignal } | null>(null);
const signalApprovalId = ref('');
const signalSubmitting = ref(false);
const signalError = ref<string | null>(null);
const signalConflict = ref(false);
const signalNotice = ref<string | null>(null);
const containerShellError = ref<string | null>(null);

async function handleContainerShellClick(c: ContainerLiveStatsDto): Promise<void> {
  if (!props.host || !auth.isOperatorOrHigher) return;
  if (c.state.toLowerCase() !== CONTAINER_STATE.RUNNING) return;
  containerShellError.value = null;
  const payload = {
    nodeId: props.host.id,
    containerId: c.container_id,
    containerName: c.name,
  };
  emit('open-shell', payload);
  const ok = await openDockerContainerShell(payload);
  if (ok) {
    handleClose();
  } else if (execError.value) {
    containerShellError.value = execError.value;
  }
}

let controller: AbortController | null = null;
let signalController: AbortController | null = null;
let awaitingStepUp = false;

function cancelStepUpIfWaiting(): void {
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
}

function abortSignalOp(): void {
  signalController?.abort();
  signalController = null;
  signalSubmitting.value = false;
  cancelStepUpIfWaiting();
}

function resetSignalState(): void {
  abortSignalOp();
  signalTarget.value = null;
  signalApprovalId.value = '';
  signalError.value = null;
  signalConflict.value = false;
}

function abortInFlight(): void {
  controller?.abort();
  controller = null;
  loading.value = false;
  resetSignalState();
}

const memPct = computed(() =>
  computeRatioPct(snapshot.value?.mem_used_bytes, snapshot.value?.mem_total_bytes),
);

const swapPct = computed(() =>
  computeRatioPct(snapshot.value?.swap_used_bytes, snapshot.value?.swap_total_bytes),
);

const sortedProcesses = computed<HostProcessTelemetryDto[]>(() => {
  const list = snapshot.value?.top_processes ?? [];
  const q = procSearch.value.trim().toLowerCase();
  const filtered = q
    ? list.filter(
        (p) =>
          p.name.toLowerCase().includes(q) ||
          p.cmdline.toLowerCase().includes(q) ||
          String(p.pid).includes(q),
      )
    : list;
  return [...filtered].sort((a, b) =>
    procSort.value === PROC_SORT.RSS
      ? b.rss_bytes - a.rss_bytes || b.cpu_pct - a.cpu_pct
      : b.cpu_pct - a.cpu_pct || b.rss_bytes - a.rss_bytes,
  );
});

function formatUptime(secs: number | null | undefined): string {
  if (secs === null || secs === undefined || !Number.isFinite(secs) || secs < 0) return '--';
  const days = Math.floor(secs / 86_400);
  const hours = Math.floor((secs % 86_400) / 3_600);
  const mins = Math.floor((secs % 3_600) / 60);
  if (days > 0) return `${days}d ${hours}h ${mins}m`;
  if (hours > 0) return `${hours}h ${mins}m`;
  return `${mins}m`;
}

function thermalBadgeClass(temp: number): string {
  if (temp >= THERMAL_CRIT_C) return 'badge-rose';
  if (temp >= THERMAL_WARN_C) return 'badge-amber';
  return 'badge-teal';
}

function mountPct(m: HostMountTelemetryDto): number | null {
  return computeRatioPct(m.used_bytes, m.total_bytes);
}

function inodePct(m: HostMountTelemetryDto): string {
  const ratio = computeRatioPct(m.inodes_used, m.inodes_total);
  return ratio === null ? '--' : formatPct(ratio, 0, 1);
}

function containerMemPct(c: ContainerLiveStatsDto): number | null {
  return computeRatioPct(c.mem_usage_bytes, c.mem_limit_bytes);
}

function nicTone(operState: string): 'online' | 'offline' | 'neutral' {
  const lower = operState.trim().toLowerCase();
  if (lower === NIC_OPER.UP) return 'online';
  if (lower === NIC_OPER.DOWN) return 'offline';
  return 'neutral';
}

const signalApprovalPayload = computed<Record<string, unknown> | null>(() => {
  if (!props.host || !signalTarget.value) return null;
  const ticks = signalTarget.value.proc.start_time_ticks;
  if (typeof ticks !== 'number') return null;
  return buildProcessSignalApprovalPayload(
    props.host.id,
    signalTarget.value.proc.pid,
    ticks,
    signalTarget.value.signal,
  );
});

const canConfirmSignal = computed(() => {
  if (!props.host || !signalTarget.value || signalSubmitting.value) return false;
  if (typeof signalTarget.value.proc.start_time_ticks !== 'number') return false;
  if (auth.canBypassFourEyes) return true;
  return APPROVAL_UUID_REGEX.test(signalApprovalId.value.trim());
});

function processSignalDisabledReason(proc: HostProcessTelemetryDto): string | undefined {
  if (isProtectedProcessClient(proc)) {
    return `Protected critical host process (${proc.name}, PID ${proc.pid}) — signaling is permanently blocked.`;
  }
  if (typeof proc.start_time_ticks !== 'number') {
    return 'Agent did not report start_time_ticks for PID-reuse-safe signaling.';
  }
  return undefined;
}

function openSignalConfirm(proc: HostProcessTelemetryDto, signal: HostProcessSignal): void {
  if (!auth.isAdmin || processSignalDisabledReason(proc) || signalSubmitting.value) return;
  signalTarget.value = { proc, signal };
  signalApprovalId.value = '';
  signalError.value = null;
  signalConflict.value = false;
  signalNotice.value = null;
}

function closeSignalConfirm(): void {
  if (signalSubmitting.value) return;
  resetSignalState();
}

async function confirmProcessSignal(): Promise<void> {
  if (!props.host || !signalTarget.value || !canConfirmSignal.value) return;
  const targetHost = props.host;
  const { proc, signal } = signalTarget.value;
  const ticks = proc.start_time_ticks;
  if (typeof ticks !== 'number') return;

  signalController?.abort();
  const ctrl = new AbortController();
  signalController = ctrl;
  signalSubmitting.value = true;
  signalError.value = null;
  signalConflict.value = false;

  try {
    awaitingStepUp = true;
    let stepUpToken: string | null = null;
    try {
      stepUpToken = await app.requestStepUp({
        actionSummary: `Send ${signal} to ${proc.name} (PID ${proc.pid}) on ${targetHost.hostname}`,
        resourceId: targetHost.id,
        action: ACTION_HOST_PROCESS_SIGNAL,
        targetId: targetHost.id,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stepUpToken || ctrl.signal.aborted) return;

    const res = await signalHostProcess(
      targetHost.id,
      proc.pid,
      { expected_start_time_ticks: ticks, signal },
      {
        stepUpToken,
        approvalRequestId: signalApprovalId.value.trim() || undefined,
        signal: ctrl.signal,
      },
    );
    if (ctrl.signal.aborted || signalController !== ctrl) return;
    signalTarget.value = null;
    signalApprovalId.value = '';
    signalNotice.value = `Delivered ${res.data.signal} to ${res.data.name} (PID ${res.data.pid}).`;
    void loadTelemetry(true);
  } catch (err) {
    if (isAbortError(err) || signalController !== ctrl) return;
    signalConflict.value = err instanceof ApiError && (err.status === 409 || err.code === 'CONFLICT');
    signalError.value = err instanceof Error ? err.message : `Failed to send ${signal} to PID ${proc.pid}.`;
  } finally {
    if (signalController === ctrl) {
      signalController = null;
      signalSubmitting.value = false;
    }
  }
}

async function loadTelemetry(force = false): Promise<void> {
  if (!props.open || !props.host) return;
  if (loading.value && !force) return;
  controller?.abort();
  controller = null;
  if (!props.host.tunnel_connected) {
    loading.value = false;
    snapshot.value = null;
    errorMessage.value = 'Agent tunnel is disconnected — deep host inspection requires an active tunnel.';
    return;
  }
  const ctrl = new AbortController();
  controller = ctrl;
  const targetId = props.host.id;
  loading.value = true;
  errorMessage.value = null;

  try {
    const res = await fetchHostDeepTelemetry(targetId, {
      process_limit: 50,
      include_containers: true,
      signal: ctrl.signal,
    });
    if (controller !== ctrl || ctrl.signal.aborted || props.host?.id !== targetId) return;
    snapshot.value = res.data;
  } catch (err) {
    if (isAbortError(err) || controller !== ctrl) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to collect deep host telemetry.';
  } finally {
    if (controller === ctrl) {
      loading.value = false;
    }
  }
}

function handleClose(): void {
  if (signalSubmitting.value) return;
  abortInFlight();
  emit('close');
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && props.open && !signalSubmitting.value && !app.stepUpPrompt) {
    event.preventDefault();
    if (signalTarget.value) {
      closeSignalConfirm();
    } else {
      handleClose();
    }
  }
}

watch(
  [() => props.open, () => props.host?.id ?? null],
  ([isOpen]) => {
    if (isOpen && props.host) {
      activeTab.value = TELEMETRY_TAB.CPU_MEM;
      procSearch.value = '';
      snapshot.value = null;
      errorMessage.value = null;
      signalNotice.value = null;
      containerShellError.value = null;
      resetExecState();
      resetSignalState();
      window.addEventListener('keydown', onKeydown);
      void loadTelemetry(true);
    } else {
      window.removeEventListener('keydown', onKeydown);
      abortInFlight();
      loading.value = false;
    }
  },
  { immediate: true },
);

watch(
  () => auth.workspaceId,
  () => {
    abortInFlight();
    snapshot.value = null;
  },
);

onUnmounted(() => {
  window.removeEventListener('keydown', onKeydown);
  abortInFlight();
});
</script>

<template>
  <Teleport to="body">
    <div
      v-if="open && host"
      class="modal-backdrop z-100"
      data-testid="deep-telemetry-dialog"
      @click.self="handleClose"
    >
      <section class="modal-dialog deep-modal" role="dialog" aria-modal="true" :aria-labelledby="titleId">
        <header class="modal-head">
          <div class="head-meta">
            <div class="head-title-row">
              <BaseIcon name="cpu" :size="16" />
              <h2 :id="titleId" class="modal-title">Deep Host Telemetry · {{ host.hostname }}</h2>
              <span class="badge badge-sky font-mono">{{ runtimeLabel(host.runtime_kind) }}</span>
            </div>
            <span class="sub-copy font-mono">
              {{ snapshot ? `Captured ${formatUtcTimestamp(snapshot.checked_at)}` : 'Live point-in-time /proc & container snapshot' }}
            </span>
          </div>
          <div class="head-actions">
            <button
              type="button"
              class="btn btn-secondary btn-sm"
              data-testid="deep-telemetry-refresh-btn"
              :disabled="loading"
              @click="loadTelemetry()"
            >
              <span v-if="loading" class="spinner" aria-hidden="true" />
              <BaseIcon v-else name="refresh" :size="13" />
              <span>Refresh</span>
            </button>
            <button type="button" class="btn btn-ghost icon-btn" aria-label="Close telemetry modal" :disabled="signalSubmitting" @click="handleClose">
              <BaseIcon name="x" :size="16" />
            </button>
          </div>
        </header>

        <div class="segmented-control deep-tabs" role="tablist" aria-label="Deep telemetry sections">
          <button
            type="button"
            role="tab"
            class="segmented-btn"
            :class="{ 'is-active': activeTab === TELEMETRY_TAB.CPU_MEM }"
            :aria-selected="activeTab === TELEMETRY_TAB.CPU_MEM"
            data-testid="deep-tab-cpu-mem"
            @click="activeTab = TELEMETRY_TAB.CPU_MEM"
          >
            CPU &amp; Memory
          </button>
          <button
            type="button"
            role="tab"
            class="segmented-btn"
            :class="{ 'is-active': activeTab === TELEMETRY_TAB.PROCESSES }"
            :aria-selected="activeTab === TELEMETRY_TAB.PROCESSES"
            data-testid="deep-tab-processes"
            @click="activeTab = TELEMETRY_TAB.PROCESSES"
          >
            Top Processes ({{ snapshot?.top_processes.length ?? 0 }})
          </button>
          <button
            type="button"
            role="tab"
            class="segmented-btn"
            :class="{ 'is-active': activeTab === TELEMETRY_TAB.DISKS }"
            :aria-selected="activeTab === TELEMETRY_TAB.DISKS"
            data-testid="deep-tab-disks"
            @click="activeTab = TELEMETRY_TAB.DISKS"
          >
            Disks &amp; I/O ({{ snapshot?.mounts.length ?? 0 }})
          </button>
          <button
            type="button"
            role="tab"
            class="segmented-btn"
            :class="{ 'is-active': activeTab === TELEMETRY_TAB.NETWORK }"
            :aria-selected="activeTab === TELEMETRY_TAB.NETWORK"
            data-testid="deep-tab-network"
            @click="activeTab = TELEMETRY_TAB.NETWORK"
          >
            NICs &amp; Ports ({{ snapshot?.network_interfaces.length ?? 0 }})
          </button>
          <button
            type="button"
            role="tab"
            class="segmented-btn"
            :class="{ 'is-active': activeTab === TELEMETRY_TAB.CONTAINERS }"
            :aria-selected="activeTab === TELEMETRY_TAB.CONTAINERS"
            data-testid="deep-tab-containers"
            @click="activeTab = TELEMETRY_TAB.CONTAINERS"
          >
            Containers Live ({{ snapshot?.containers.length ?? 0 }})
          </button>
        </div>

        <div v-if="errorMessage" class="alert-banner" role="alert">
          <BaseIcon name="alert-circle" :size="15" />
          <span class="flex-1">{{ errorMessage }}</span>
          <button type="button" class="btn btn-secondary btn-xs" @click="loadTelemetry()">Retry</button>
        </div>

        <div class="deep-body">
          <div v-if="loading && !snapshot" class="skeleton-stack" aria-busy="true">
            <USkeleton class="h-20 w-full" />
            <USkeleton class="h-36 w-full" />
          </div>

          <template v-else-if="snapshot && activeTab === TELEMETRY_TAB.CPU_MEM">
            <div class="spec-strip">
              <div class="spec-tile">
                <span class="spec-lbl font-mono">CPU MODEL</span>
                <strong class="spec-val">{{ snapshot.cpu_model || '--' }} ({{ snapshot.logical_cores }} cores)</strong>
              </div>
              <div class="spec-tile">
                <span class="spec-lbl font-mono">OS / KERNEL</span>
                <strong class="spec-val font-mono">{{ snapshot.os_pretty_name || '--' }} · {{ snapshot.kernel_version || '--' }}</strong>
              </div>
              <div class="spec-tile">
                <span class="spec-lbl font-mono">LOAD AVG (1m / 5m / 15m)</span>
                <strong class="spec-val font-mono tabular-nums">
                  {{ snapshot.load_1m.toFixed(2) }} / {{ snapshot.load_5m.toFixed(2) }} / {{ snapshot.load_15m.toFixed(2) }}
                </strong>
              </div>
              <div class="spec-tile">
                <span class="spec-lbl font-mono">UPTIME</span>
                <strong class="spec-val font-mono tabular-nums">{{ formatUptime(snapshot.uptime_secs) }}</strong>
              </div>
            </div>

            <div v-if="snapshot.thermal_zones.length > 0" class="thermal-row">
              <span class="spec-lbl font-mono">THERMAL SENSORS</span>
              <div class="pill-wrap">
                <span
                  v-for="tz in snapshot.thermal_zones"
                  :key="tz.label"
                  class="badge font-mono tabular-nums"
                  :class="thermalBadgeClass(tz.temp_celsius)"
                >
                  {{ tz.label }}: {{ tz.temp_celsius.toFixed(1) }}°C
                </span>
              </div>
            </div>

            <section class="panel-card">
              <h3 class="panel-cap font-mono">PER-CORE CPU UTILIZATION ({{ snapshot.per_core_pct.length }})</h3>
              <div v-if="snapshot.per_core_pct.length === 0" class="sub-copy">No per-core telemetry available.</div>
              <div v-else class="core-grid">
                <div v-for="(pct, idx) in snapshot.per_core_pct" :key="idx" class="core-cell">
                  <span class="font-mono core-lbl">Core {{ idx }}</span>
                  <MetricBar :value="pct" :label="`Core ${idx} CPU`" show-value />
                </div>
              </div>
            </section>

            <section class="panel-card">
              <h3 class="panel-cap font-mono">MEMORY &amp; SWAP BREAKDOWN</h3>
              <div class="mem-bars">
                <div class="mem-bar-row">
                  <span class="font-mono core-lbl">RAM Used</span>
                  <MetricBar :value="memPct" label="RAM Usage" show-value />
                  <span class="font-mono tabular-nums sub-copy">{{ formatBytes(snapshot.mem_used_bytes) }} / {{ formatBytes(snapshot.mem_total_bytes) }}</span>
                </div>
                <div class="mem-bar-row">
                  <span class="font-mono core-lbl">Swap Used</span>
                  <MetricBar :value="swapPct" label="Swap Usage" show-value />
                  <span class="font-mono tabular-nums sub-copy">{{ formatBytes(snapshot.swap_used_bytes) }} / {{ formatBytes(snapshot.swap_total_bytes) }}</span>
                </div>
              </div>
              <div class="mem-kv-grid font-mono tabular-nums">
                <div><span class="sub-copy">Available</span><strong>{{ formatBytes(snapshot.mem_available_bytes) }}</strong></div>
                <div><span class="sub-copy">Buffers</span><strong>{{ formatBytes(snapshot.mem_buffers_bytes) }}</strong></div>
                <div><span class="sub-copy">Cached</span><strong>{{ formatBytes(snapshot.mem_cached_bytes) }}</strong></div>
                <div><span class="sub-copy">Total RAM</span><strong>{{ formatBytes(snapshot.mem_total_bytes) }}</strong></div>
              </div>
            </section>
          </template>

          <template v-else-if="snapshot && activeTab === TELEMETRY_TAB.PROCESSES">
            <div v-if="signalNotice" class="notice-banner" role="status" data-testid="proc-signal-notice">
              <span>{{ signalNotice }}</span>
              <button type="button" class="btn btn-ghost btn-xs" @click="signalNotice = null">Dismiss</button>
            </div>

            <section
              v-if="signalTarget"
              class="panel-card proc-confirm-card"
              data-testid="proc-signal-confirm-panel"
              aria-label="Confirm process signal"
            >
              <div class="proc-confirm-head">
                <div class="head-title-row">
                  <span
                    class="badge font-mono"
                    :class="signalTarget.signal === HOST_PROCESS_SIGNAL.SIGKILL ? 'badge-rose' : 'badge-amber'"
                  >
                    {{ signalTarget.signal }}
                  </span>
                  <strong class="spec-val">
                    Signal {{ signalTarget.proc.name }} (PID {{ signalTarget.proc.pid }})
                  </strong>
                  <span class="sub-copy font-mono">
                    ticks:{{ signalTarget.proc.start_time_ticks }}
                  </span>
                </div>
                <button
                  type="button"
                  class="btn btn-ghost icon-btn"
                  aria-label="Cancel process signal"
                  :disabled="signalSubmitting"
                  @click="closeSignalConfirm"
                >
                  <BaseIcon name="x" :size="14" />
                </button>
              </div>
              <p class="sub-copy">
                {{
                  signalTarget.signal === HOST_PROCESS_SIGNAL.SIGKILL
                    ? 'SIGKILL terminates the process immediately without graceful cleanup. PID start_time_ticks CAS prevents signaling a reused PID.'
                    : signalTarget.signal === HOST_PROCESS_SIGNAL.SIGHUP
                      ? 'SIGHUP requests a graceful configuration reload when supported by the daemon.'
                      : 'SIGTERM requests graceful shutdown with PID start_time_ticks CAS protection.'
                }}
              </p>
              <div v-if="signalError" class="alert-banner" role="alert" data-testid="proc-signal-error">
                <BaseIcon name="alert-circle" :size="15" />
                <span class="flex-1">{{ signalError }}</span>
                <button
                  v-if="signalConflict"
                  type="button"
                  class="btn btn-secondary btn-xs"
                  :disabled="loading || signalSubmitting"
                  @click="closeSignalConfirm(); loadTelemetry(true)"
                >
                  Refresh Processes
                </button>
              </div>
              <FourEyesApprovalBar
                v-model="signalApprovalId"
                :action-kind="ACTION_HOST_PROCESS_SIGNAL"
                :target-id="host.id"
                :target-label="`${host.hostname} PID ${signalTarget.proc.pid}`"
                :payload="signalApprovalPayload"
                :mandatory="true"
                :reason="`Send ${signalTarget.signal} to ${signalTarget.proc.name} (PID ${signalTarget.proc.pid}) on ${host.hostname}`"
                input-test-id="proc-signal-approval-input"
                queue-btn-test-id="proc-signal-queue-approval-btn"
                :disabled="signalSubmitting"
              />
              <div class="proc-confirm-actions">
                <button
                  type="button"
                  class="btn btn-secondary btn-sm"
                  :disabled="signalSubmitting"
                  @click="closeSignalConfirm"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  class="btn btn-sm"
                  :class="signalTarget.signal === HOST_PROCESS_SIGNAL.SIGKILL ? 'btn-danger' : 'btn-primary'"
                  data-testid="proc-signal-confirm-btn"
                  :disabled="!canConfirmSignal"
                  @click="confirmProcessSignal"
                >
                  <span v-if="signalSubmitting" class="spinner" aria-hidden="true" />
                  <span>{{ signalSubmitting ? 'Signaling...' : `Send ${signalTarget.signal}` }}</span>
                </button>
              </div>
            </section>

            <div class="proc-toolbar">
              <input v-model="procSearch" type="search" class="input input-sm proc-search" placeholder="Filter by PID, name, or command..." aria-label="Filter processes" />
              <div class="segmented-control" role="group" aria-label="Sort processes">
                <button
                  type="button"
                  class="segmented-btn"
                  :class="{ 'is-active': procSort === PROC_SORT.CPU }"
                  data-testid="deep-proc-sort-cpu"
                  @click="procSort = PROC_SORT.CPU"
                >
                  Sort CPU %
                </button>
                <button
                  type="button"
                  class="segmented-btn"
                  :class="{ 'is-active': procSort === PROC_SORT.RSS }"
                  data-testid="deep-proc-sort-rss"
                  @click="procSort = PROC_SORT.RSS"
                >
                  Sort RAM RSS
                </button>
              </div>
            </div>
            <div class="table-scroll-wrapper">
              <table class="operational-table">
                <thead>
                  <tr>
                    <th scope="col">PID</th>
                    <th scope="col">Name</th>
                    <th scope="col">State</th>
                    <th scope="col">Threads</th>
                    <th scope="col">CPU %</th>
                    <th scope="col">RSS</th>
                    <th scope="col">Command</th>
                    <th v-if="auth.isAdmin" scope="col" class="text-right">Signal</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="p in sortedProcesses" :key="p.pid">
                    <td class="font-mono tabular-nums">{{ p.pid }}</td>
                    <td class="font-semibold">{{ p.name }}</td>
                    <td class="font-mono">{{ p.state }}</td>
                    <td class="font-mono tabular-nums">{{ p.threads }}</td>
                    <td class="meter-td">
                      <div class="meter-cell">
                        <MetricBar :value="Math.min(100, p.cpu_pct)" :label="`CPU for ${p.name}`" :show-value="false" />
                        <span class="font-mono tabular-nums meter-val">{{ formatPct(p.cpu_pct, 1) }}</span>
                      </div>
                    </td>
                    <td class="font-mono tabular-nums">{{ formatBytes(p.rss_bytes) }}</td>
                    <td class="cmd-td">
                      <div class="cmd-truncate font-mono" :title="p.cmdline || p.name">
                        <template v-for="(seg, idx) in splitRedactedSegments(p.cmdline || p.name)" :key="idx">
                          <span v-if="seg.redacted" class="redacted-chip">[REDACTED]</span>
                          <template v-else>{{ seg.text }}</template>
                        </template>
                      </div>
                    </td>
                    <td v-if="auth.isAdmin" class="text-right num-td">
                      <div class="proc-actions">
                        <span
                          v-if="isProtectedProcessClient(p)"
                          class="badge badge-neutral font-mono proc-protected-badge"
                          :data-testid="`proc-protected-badge-${p.pid}`"
                          :title="processSignalDisabledReason(p)"
                        >
                          <BaseIcon name="lock" :size="11" />
                          <span>Protected</span>
                        </span>
                        <template v-else>
                          <button
                            v-for="sig in QUICK_PROCESS_SIGNALS"
                            :key="sig"
                            type="button"
                            class="btn btn-xs font-mono"
                            :class="sig === HOST_PROCESS_SIGNAL.SIGKILL ? 'btn-danger' : 'btn-secondary'"
                            :data-testid="`proc-signal-btn-${p.pid}-${sig}`"
                            :disabled="Boolean(processSignalDisabledReason(p)) || signalSubmitting"
                            :title="processSignalDisabledReason(p) ?? `Send ${sig} to PID ${p.pid}`"
                            @click="openSignalConfirm(p, sig)"
                          >
                            {{ sig.replace('SIG', '') }}
                          </button>
                        </template>
                      </div>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </template>

          <template v-else-if="snapshot && activeTab === TELEMETRY_TAB.DISKS">
            <section class="panel-card">
              <h3 class="panel-cap font-mono">MOUNTED FILESYSTEMS ({{ snapshot.mounts.length }})</h3>
              <div class="table-scroll-wrapper">
                <table class="operational-table">
                  <thead>
                    <tr>
                      <th scope="col">Mount</th>
                      <th scope="col">Device</th>
                      <th scope="col">FS</th>
                      <th scope="col">Usage</th>
                      <th scope="col">Inodes</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr v-for="m in snapshot.mounts" :key="`${m.device}:${m.mount_point}`">
                      <td class="font-mono">{{ m.mount_point }} <span v-if="m.read_only" class="badge badge-amber">RO</span></td>
                      <td class="font-mono">{{ m.device }}</td>
                      <td class="font-mono">{{ m.fs_type }}</td>
                      <td class="meter-td">
                        <div class="meter-cell">
                          <MetricBar :value="mountPct(m)" :label="`Mount ${m.mount_point}`" :show-value="false" />
                          <span class="font-mono tabular-nums meter-val">{{ formatBytes(m.used_bytes) }} / {{ formatBytes(m.total_bytes) }}</span>
                        </div>
                      </td>
                      <td class="font-mono tabular-nums">{{ inodePct(m) }}</td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </section>

            <section class="panel-card">
              <h3 class="panel-cap font-mono">BLOCK DISK I/O ({{ snapshot.disk_io.length }})</h3>
              <div class="table-scroll-wrapper">
                <table class="operational-table">
                  <thead>
                    <tr>
                      <th scope="col">Device</th>
                      <th scope="col">Read / Write Bytes</th>
                      <th scope="col">Reads / Writes</th>
                      <th scope="col">IO Time</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr v-for="d in snapshot.disk_io" :key="d.device">
                      <td class="font-mono font-semibold">{{ d.device }}</td>
                      <td class="font-mono tabular-nums">{{ formatBytes(d.read_bytes) }} / {{ formatBytes(d.write_bytes) }}</td>
                      <td class="font-mono tabular-nums">{{ d.reads_completed.toLocaleString() }} / {{ d.writes_completed.toLocaleString() }}</td>
                      <td class="font-mono tabular-nums">{{ d.io_ms.toLocaleString() }} ms</td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </section>
          </template>

          <template v-else-if="snapshot && activeTab === TELEMETRY_TAB.NETWORK">
            <section class="panel-card">
              <h3 class="panel-cap font-mono">NETWORK INTERFACES ({{ snapshot.network_interfaces.length }})</h3>
              <div class="table-scroll-wrapper">
                <table class="operational-table">
                  <thead>
                    <tr>
                      <th scope="col">Interface</th>
                      <th scope="col">State</th>
                      <th scope="col">MTU / Speed</th>
                      <th scope="col">RX / TX Bytes</th>
                      <th scope="col">Packets</th>
                      <th scope="col">Errs / Drops</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr v-for="nic in snapshot.network_interfaces" :key="nic.name">
                      <td class="font-mono font-semibold">{{ nic.name }}</td>
                      <td><StatusDot :status="nic.oper_state" :variant="nicTone(nic.oper_state)" :label="nic.oper_state.toUpperCase()" /></td>
                      <td class="font-mono tabular-nums">{{ nic.mtu }} · {{ nic.speed_mbps ? `${nic.speed_mbps} Mbps` : '--' }}</td>
                      <td class="font-mono tabular-nums">{{ formatBytes(nic.rx_bytes) }} / {{ formatBytes(nic.tx_bytes) }}</td>
                      <td class="font-mono tabular-nums">{{ nic.rx_packets.toLocaleString() }} / {{ nic.tx_packets.toLocaleString() }}</td>
                      <td class="font-mono tabular-nums">{{ nic.rx_errs + nic.tx_errs }} / {{ nic.rx_drop + nic.tx_drop }}</td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </section>

            <section class="panel-card">
              <h3 class="panel-cap font-mono">LISTENING SOCKETS ({{ snapshot.listening_ports.length }})</h3>
              <div class="table-scroll-wrapper">
                <table class="operational-table">
                  <thead>
                    <tr>
                      <th scope="col">Proto</th>
                      <th scope="col">Bind Address</th>
                      <th scope="col">Port</th>
                      <th scope="col">Process / Socket</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr v-for="lp in snapshot.listening_ports" :key="`${lp.protocol}:${lp.bind_addr}:${lp.port}:${lp.inode}`">
                      <td><span class="badge badge-sky font-mono">{{ lp.protocol.toUpperCase() }}</span></td>
                      <td class="font-mono">{{ lp.bind_addr }}</td>
                      <td class="font-mono tabular-nums font-semibold">{{ lp.port }}</td>
                      <td class="font-mono tabular-nums">{{ formatListeningSocketOwner(lp) }}</td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </section>
          </template>

          <template v-else-if="snapshot && activeTab === TELEMETRY_TAB.CONTAINERS">
            <div v-if="containerShellError" class="alert-banner" role="alert" data-testid="telemetry-shell-error">
              <BaseIcon name="alert-circle" :size="15" />
              <span class="flex-1">{{ containerShellError }}</span>
            </div>
            <EmptyState
              v-if="!snapshot.docker_available"
              compact
              icon="layers"
              title="Docker daemon unavailable on this node"
              description="Live container telemetry requires Docker Engine access on the host; /proc host telemetry remains active."
            />
            <EmptyState
              v-else-if="snapshot.containers.length === 0"
              compact
              icon="layers"
              title="No running containers"
              description="Docker daemon is connected with zero running containers reported."
            />
            <div v-else class="table-scroll-wrapper">
              <table class="operational-table containers-table">
                <thead>
                  <tr>
                    <th scope="col">Container</th>
                    <th scope="col">State</th>
                    <th scope="col">CPU %</th>
                    <th scope="col">Memory</th>
                    <th scope="col">Net Rx / Tx</th>
                    <th scope="col">Block R / W</th>
                    <th scope="col">PIDs</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="c in snapshot.containers" :key="c.container_id">
                    <td>
                      <div class="ctr-cell">
                        <div class="ctr-name-row">
                          <span class="font-semibold ctr-name" :title="c.name">{{ c.name }}</span>
                          <span class="sub-copy font-mono ctr-id">{{ c.container_id.slice(0, 12) }}</span>
                        </div>
                        <span class="sub-copy font-mono ctr-image" :title="c.image">{{ c.image }}</span>
                        <div v-if="auth.isOperatorOrHigher" class="ctr-actions">
                          <button
                            type="button"
                            class="btn btn-secondary btn-xs"
                            :data-testid="`telemetry-container-shell-btn-${c.container_id}`"
                            :disabled="c.state.toLowerCase() !== CONTAINER_STATE.RUNNING || openingExecId !== null"
                            :title="c.state.toLowerCase() === CONTAINER_STATE.RUNNING ? `Open 1-click shell in ${c.name}` : 'Container must be running to open shell'"
                            @click="handleContainerShellClick(c)"
                          >
                            <BaseIcon name="terminal" :size="12" />
                            <span>Shell</span>
                          </button>
                        </div>
                      </div>
                    </td>
                    <td class="num-td"><StatusDot :status="c.state" :variant="c.state.toLowerCase() === CONTAINER_STATE.RUNNING ? 'online' : 'neutral'" :label="c.state" /></td>
                    <td class="meter-td">
                      <div class="meter-cell">
                        <MetricBar :value="Math.min(100, c.cpu_pct)" :label="`CPU for ${c.name}`" :show-value="false" />
                        <span class="font-mono tabular-nums meter-val">{{ formatPct(c.cpu_pct, 1) }}</span>
                      </div>
                    </td>
                    <td class="meter-td">
                      <div class="meter-cell">
                        <MetricBar :value="containerMemPct(c)" :label="`Memory for ${c.name}`" :show-value="false" />
                        <span class="font-mono tabular-nums meter-val">{{ formatBytes(c.mem_usage_bytes) }} / {{ formatBytes(c.mem_limit_bytes) }}</span>
                      </div>
                    </td>
                    <td class="font-mono tabular-nums num-td">{{ formatBytes(c.net_rx_bytes) }} / {{ formatBytes(c.net_tx_bytes) }}</td>
                    <td class="font-mono tabular-nums num-td">{{ formatBytes(c.block_read_bytes) }} / {{ formatBytes(c.block_write_bytes) }}</td>
                    <td class="font-mono tabular-nums num-td">{{ c.pids }}</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </template>
        </div>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.deep-modal { width: min(1160px, 96vw); max-height: 90vh; display: flex; flex-direction: column; gap: 12px; }
.modal-head, .head-title-row, .head-actions, .proc-toolbar, .pill-wrap { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.modal-head, .proc-toolbar { justify-content: space-between; }
.head-meta { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; }
.sub-copy { font-size: 11px; color: var(--text-muted); }
.deep-tabs { width: fit-content; max-width: 100%; overflow-x: auto; }
.deep-body { display: flex; flex-direction: column; gap: 12px; height: min(60vh, 560px); min-height: min(420px, 55vh); overflow-y: auto; padding-right: 2px; }
.skeleton-stack { display: flex; flex-direction: column; gap: 10px; }
.spec-strip { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 10px; }
.spec-tile, .panel-card { display: flex; flex-direction: column; gap: 6px; padding: 12px; border-radius: var(--rounded-lg); background-color: var(--surface-2); border: 1px solid var(--color-border-subtle); box-shadow: var(--shadow-card-specular); }
.spec-lbl, .panel-cap { font-size: 10px; font-weight: 600; letter-spacing: 0.05em; color: var(--text-muted); margin: 0; }
.spec-val { font-size: var(--text-body-sm); color: var(--text-primary); word-break: break-word; }
.thermal-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; padding: 8px 12px; border-radius: var(--rounded-md); background-color: var(--surface-1); border: 1px solid var(--color-border-subtle); }
.core-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(180px, 1fr)); gap: 8px; }
.core-cell { display: flex; flex-direction: column; gap: 4px; padding: 8px 10px; border-radius: var(--rounded-md); background-color: var(--surface-1); border: 1px solid var(--color-border-subtle); }
.core-lbl { font-size: 11px; color: var(--text-secondary); }
.mem-bars { display: flex; flex-direction: column; gap: 8px; }
.mem-bar-row { display: grid; grid-template-columns: 80px minmax(120px, 1fr) auto; align-items: center; gap: 10px; }
.mem-kv-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 8px; padding-top: 8px; border-top: 1px solid var(--color-border-row); }
.mem-kv-grid > div { display: flex; flex-direction: column; gap: 2px; font-size: var(--text-caption); }
.proc-search { width: min(380px, 100%); flex: 1 1 260px; max-width: 420px; }
.proc-actions { display: inline-flex; align-items: center; justify-content: flex-end; gap: 6px; }
.proc-protected-badge { display: inline-flex; align-items: center; gap: 4px; color: var(--text-muted); }
.proc-confirm-card { border-color: var(--color-status-warning-border); gap: 10px; }
.proc-confirm-head, .proc-confirm-actions { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.proc-confirm-actions { justify-content: flex-end; }
.notice-banner { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 8px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.meter-td { min-width: 120px; white-space: nowrap; }
.meter-cell { display: flex; align-items: center; gap: 8px; }
.meter-cell :deep(.metric-bar-root) { width: auto; flex: 1 1 56px; min-width: 48px; max-width: 96px; }
.meter-val { flex-shrink: 0; white-space: nowrap; }
.num-td { white-space: nowrap; }
.cmd-td { max-width: 300px; font-size: 11px; }
.cmd-truncate {
  display: -webkit-box;
  -webkit-line-clamp: 2;
  -webkit-box-orient: vertical;
  overflow: hidden;
  text-overflow: ellipsis;
  word-break: break-word;
  max-width: 100%;
  line-height: 1.4;
}
.ctr-cell { display: flex; flex-direction: column; gap: 2px; max-width: 240px; }
.ctr-name-row { display: flex; align-items: baseline; gap: 6px; min-width: 0; }
.ctr-name { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; min-width: 0; }
.ctr-id { flex-shrink: 0; white-space: nowrap; }
.ctr-image { display: block; max-width: 240px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.ctr-actions { display: inline-flex; align-items: center; gap: 6px; margin-top: 4px; }
table.operational-table.containers-table th,
table.operational-table.containers-table td { padding: 8px 12px; }
.redacted-chip { display: inline-block; padding: 0 5px; margin: 0 1px; border-radius: var(--rounded-sm); background-color: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border); color: var(--color-status-warning); font-size: 11px; font-weight: 600; }
@media (max-width: 639.98px) {
  .mem-bar-row { grid-template-columns: minmax(0, 1fr); gap: 4px; }
}
</style>
