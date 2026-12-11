<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import {
  DEPLOY_SLOT,
  getDeployAppRuntime,
  type DeployAppDto,
  type DeployAppRuntimeDto,
  type DeployRuntimeContainerDto,
} from '@/api/deployApps';
import {
  startDockerContainer,
  stopDockerContainer,
} from '@/api/workloads';
import BaseIcon from '@/components/common/BaseIcon.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import { formatUtcTimestamp, isAbortError } from '@/utils/format';

const CONTAINER_STATE = {
  RUNNING: 'running',
  EXITED: 'exited',
  DEAD: 'dead',
  RESTARTING: 'restarting',
} as const;

const props = defineProps<{
  app: DeployAppDto;
  workspaceId: string;
  isOperatorOrHigher: boolean;
}>();

const loading = ref(false);
const errorMessage = ref<string | null>(null);
const actionNotice = ref<string | null>(null);
const busyContainerId = ref<string | null>(null);
const runtime = ref<DeployAppRuntimeDto | null>(null);

let loadController: AbortController | null = null;
let loadEpoch = 0;

const activeSlot = computed(() => runtime.value?.active_slot ?? props.app.active_slot ?? null);
const activePort = computed(
  () => runtime.value?.active_upstream_port ?? props.app.active_upstream_port ?? null,
);
const vhostName = computed(
  () => runtime.value?.nginx_vhost_filename ?? props.app.nginx_vhost_filename ?? null,
);

function slotBadgeClass(slot: string | null | undefined): string {
  if (slot === DEPLOY_SLOT.GREEN) return 'badge-emerald';
  if (slot === DEPLOY_SLOT.BLUE) return 'badge-sky';
  return 'badge-neutral';
}

function containerDisplayName(ctr: DeployRuntimeContainerDto): string {
  const first = Array.isArray(ctr.names) ? ctr.names[0] : '';
  return (first || ctr.id).replace(/^\/+/, '');
}

function containerSlot(ctr: DeployRuntimeContainerDto): string | null {
  const raw = ctr.labels?.['com.k8sagents.git_deploy.slot']?.trim().toLowerCase();
  if (raw === DEPLOY_SLOT.BLUE || raw === DEPLOY_SLOT.GREEN) return raw;
  return null;
}

function containerTone(state: string): 'online' | 'warning' | 'offline' | 'neutral' {
  const s = state.trim().toLowerCase();
  if (s === CONTAINER_STATE.RUNNING) return 'online';
  if (s === CONTAINER_STATE.RESTARTING) return 'warning';
  if (s === CONTAINER_STATE.EXITED || s === CONTAINER_STATE.DEAD) return 'offline';
  return 'neutral';
}

function compositeContainerId(ctr: DeployRuntimeContainerDto): string {
  const nodeId = runtime.value?.node_id ?? props.app.node_id;
  return nodeId ? `${nodeId}:${ctr.id}` : ctr.id;
}

async function refresh(): Promise<void> {
  loadEpoch += 1;
  const myEpoch = loadEpoch;
  const targetAppId = props.app.id;
  const reqWs = props.workspaceId;
  loadController?.abort();
  const ctrl = new AbortController();
  loadController = ctrl;
  loading.value = true;
  errorMessage.value = null;

  try {
    const res = await getDeployAppRuntime(targetAppId, ctrl.signal);
    if (myEpoch !== loadEpoch || ctrl.signal.aborted || props.app.id !== targetAppId || props.workspaceId !== reqWs) {
      return;
    }
    const data = res?.data;
    if (data && !Array.isArray(data) && Array.isArray(data.containers)) {
      runtime.value = data;
    } else {
      runtime.value = null;
    }
  } catch (err) {
    if (isAbortError(err) || myEpoch !== loadEpoch) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to load live runtime containers.';
  } finally {
    if (myEpoch === loadEpoch) loading.value = false;
  }
}

async function handleToggleContainer(ctr: DeployRuntimeContainerDto): Promise<void> {
  if (!props.isOperatorOrHigher || busyContainerId.value) return;
  busyContainerId.value = ctr.id;
  errorMessage.value = null;
  actionNotice.value = null;
  const cid = compositeContainerId(ctr);
  const displayName = containerDisplayName(ctr);
  const isRunning = ctr.state.trim().toLowerCase() === CONTAINER_STATE.RUNNING;
  try {
    if (isRunning) {
      await stopDockerContainer(cid);
      actionNotice.value = `Stopped container ${displayName}.`;
    } else {
      await startDockerContainer(cid);
      actionNotice.value = `Started container ${displayName}.`;
    }
    await refresh();
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : `Failed to update container ${displayName}.`;
  } finally {
    busyContainerId.value = null;
  }
}

watch(
  () => [props.app.id, props.workspaceId] as const,
  () => {
    runtime.value = null;
    actionNotice.value = null;
    errorMessage.value = null;
    void refresh();
  },
  { immediate: true },
);

onUnmounted(() => {
  loadEpoch += 1;
  loadController?.abort();
  loadController = null;
});

defineExpose({ refresh });
</script>

<template>
  <section class="rt-stack" data-testid="deploy-runtime-panel">
    <div class="card rt-summary-card">
      <div class="rt-badges">
        <span
          v-if="activeSlot"
          class="badge font-mono"
          :class="slotBadgeClass(activeSlot)"
          data-testid="runtime-active-slot-badge"
        >
          SLOT: {{ activeSlot.toUpperCase() }}<template v-if="activePort"> · :{{ activePort }}</template>
        </span>
        <span v-else class="badge badge-neutral font-mono">Mode: Direct Container</span>
        <span v-if="vhostName" class="badge badge-neutral font-mono">Nginx: {{ vhostName }}</span>
        <span v-if="runtime?.public_domain || app.public_domain" class="badge badge-sky font-mono">
          {{ runtime?.public_domain || app.public_domain }}
        </span>
      </div>
      <button type="button" class="btn btn-secondary btn-xs" :disabled="loading" @click="refresh">
        <span v-if="loading" class="spinner" aria-hidden="true" />
        <BaseIcon v-else name="refresh" :size="13" />
        <span>Refresh Runtime</span>
      </button>
    </div>

    <div v-if="actionNotice" class="notice-inline" role="status">
      <span>{{ actionNotice }}</span>
      <button type="button" class="btn btn-ghost btn-xs" @click="actionNotice = null">Dismiss</button>
    </div>

    <div v-if="errorMessage" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="15" />
      <span class="flex-1">{{ errorMessage }}</span>
      <button type="button" class="btn btn-secondary btn-xs" @click="refresh">Retry</button>
    </div>

    <div v-if="loading && !runtime" class="card rt-skeleton" aria-busy="true">
      <USkeleton class="h-10 w-full" />
      <USkeleton class="h-10 w-full" />
    </div>

    <EmptyState
      v-else-if="!runtime || runtime.containers.length === 0"
      compact
      icon="layers"
      title="No live containers running"
      description="Trigger a deployment to build and start containers on the target host."
    />

    <div v-else class="table-scroll-wrapper">
      <table class="operational-table" data-testid="deploy-runtime-containers-table">
        <thead>
          <tr>
            <th scope="col">Container</th>
            <th scope="col">Slot</th>
            <th scope="col">State</th>
            <th scope="col">Ports</th>
            <th v-if="isOperatorOrHigher" scope="col" class="text-right">Actions</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="ctr in runtime.containers" :key="ctr.id">
            <td>
              <div class="cell-col">
                <span class="font-mono font-semibold">{{ containerDisplayName(ctr) }}</span>
                <span class="sub-copy font-mono">{{ ctr.image }}</span>
              </div>
            </td>
            <td>
              <span v-if="containerSlot(ctr)" class="badge font-mono" :class="slotBadgeClass(containerSlot(ctr))">
                {{ containerSlot(ctr)!.toUpperCase() }}
              </span>
              <span v-else class="sub-copy font-mono">--</span>
            </td>
            <td>
              <div class="cell-col">
                <StatusDot :status="ctr.state" :variant="containerTone(ctr.state)" :label="ctr.state" />
                <span class="sub-copy font-mono">{{ ctr.status }}</span>
              </div>
            </td>
            <td class="font-mono text-xs">{{ ctr.ports.join(', ') || '--' }}</td>
            <td v-if="isOperatorOrHigher" class="text-right">
              <div class="row-actions">
                <button
                  type="button"
                  class="btn btn-secondary btn-xs"
                  :disabled="busyContainerId === ctr.id"
                  @click="handleToggleContainer(ctr)"
                >
                  {{ ctr.state.trim().toLowerCase() === CONTAINER_STATE.RUNNING ? 'Stop' : 'Start' }}
                </button>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <p v-if="runtime?.checked_at" class="sub-copy font-mono">
      Inspected {{ formatUtcTimestamp(runtime.checked_at) }}
    </p>
  </section>
</template>

<style scoped>
.rt-stack { display: flex; flex-direction: column; gap: 10px; }
.rt-summary-card { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; padding: 10px 12px; }
.rt-badges, .row-actions { display: inline-flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.row-actions { justify-content: flex-end; }
.cell-col { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.sub-copy { font-size: 11px; color: var(--text-muted); margin: 0; }
.rt-skeleton { display: flex; flex-direction: column; gap: 8px; padding: 14px; }
.notice-inline { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 8px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
</style>
