<script lang="ts">
export const SWARM_DETAIL_TAB = {
  TASKS: 'tasks',
  LOGS: 'logs',
  UPDATE: 'update',
} as const;
export type SwarmDetailTab = (typeof SWARM_DETAIL_TAB)[keyof typeof SWARM_DETAIL_TAB];
</script>

<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import { ApiError } from '@/api/client';
import { CAPABILITY } from '@/api/iam';
import type { ContainerRegistryDto } from '@/api/registries';
import {
  SWARM_LOG_BUFFER_MAX_LINES,
  SWARM_LOG_TAIL_BOUNDS,
  SWARM_TASK_STATE,
  listSwarmTasks,
  streamSwarmServiceLogs,
  updateSwarmService,
  type SwarmTaskSummary,
} from '@/api/swarmOps';
import { extractRawWorkloadId, type WorkloadSummary } from '@/api/workloads';
import BaseIcon from '@/components/common/BaseIcon.vue';
import LiveStreamTerminal from '@/components/common/LiveStreamTerminal.vue';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import { useSseStream } from '@/composables/useSseStream';
import { useAuthStore } from '@/stores/authStore';
import { formatRelativeTime, isAbortError, splitRedactedSegments } from '@/utils/format';

const props = withDefaults(
  defineProps<{
    open: boolean;
    workload: WorkloadSummary | null;
    registries: readonly ContainerRegistryDto[];
    initialTab?: SwarmDetailTab;
  }>(),
  {
    initialTab: 'tasks',
  },
);

const emit = defineEmits<{
  close: [];
  updated: [message: string];
}>();

const auth = useAuthStore();
const logStream = useSseStream({ maxLines: SWARM_LOG_BUFFER_MAX_LINES });

const TAIL_OPTIONS = [100, 200, 500, 1000] as const;

const activeTab = ref<SwarmDetailTab>(props.initialTab);
const tasksLoading = ref(false);
const tasksError = ref<string | null>(null);
const tasks = ref<SwarmTaskSummary[]>([]);

const tailLines = ref<number>(SWARM_LOG_TAIL_BOUNDS.DEFAULT);
const followLogs = ref(true);

const imageDraft = ref('');
const replicasDraft = ref<string>('');
const forceUpdate = ref(false);
const registryIdDraft = ref('');
const envRows = ref<{ key: string; value: string }[]>([]);
const updating = ref(false);
const updateError = ref<string | null>(null);
const updateWarnings = ref<string[]>([]);

let tasksController: AbortController | null = null;
let tasksEpoch = 0;

const rawServiceId = computed(() => (props.workload ? extractRawWorkloadId(props.workload) : ''));
const managerNodeId = computed(() => props.workload?.node_id ?? undefined);
const canReadDocker = computed(() => auth.can(CAPABILITY.DOCKER_READ));
const canWriteDocker = computed(() => auth.can(CAPABILITY.DOCKER_WRITE));

function wipeEnvMemory(): void {
  for (const row of envRows.value) {
    row.key = '';
    row.value = '';
  }
  envRows.value = [];
}

function taskStateBadgeClass(state: string): string {
  const norm = state.trim().toLowerCase();
  if (norm === SWARM_TASK_STATE.RUNNING || norm === SWARM_TASK_STATE.COMPLETE) return 'badge-emerald';
  if (norm === SWARM_TASK_STATE.FAILED || norm === SWARM_TASK_STATE.REJECTED || norm === SWARM_TASK_STATE.ORPHANED) {
    return 'badge-rose';
  }
  if (norm === SWARM_TASK_STATE.PREPARING || norm === SWARM_TASK_STATE.STARTING || norm === SWARM_TASK_STATE.PENDING) {
    return 'badge-amber';
  }
  return 'badge-neutral';
}

async function fetchTasks(): Promise<void> {
  if (!props.open || !props.workload || !canReadDocker.value) return;

  tasksEpoch += 1;
  const myEpoch = tasksEpoch;
  tasksController?.abort();
  const ctrl = new AbortController();
  tasksController = ctrl;

  tasksLoading.value = true;
  tasksError.value = null;

  try {
    const res = await listSwarmTasks(rawServiceId.value, managerNodeId.value, ctrl.signal);
    if (myEpoch !== tasksEpoch || ctrl.signal.aborted) return;
    tasks.value = Array.isArray(res.data?.tasks) ? res.data.tasks : [];
  } catch (err) {
    if (isAbortError(err) || myEpoch !== tasksEpoch) return;
    tasksError.value =
      err instanceof ApiError || err instanceof Error ? err.message : 'Failed to list Swarm service tasks.';
  } finally {
    if (myEpoch === tasksEpoch) {
      tasksLoading.value = false;
      tasksController = null;
    }
  }
}

function startLogs(): void {
  if (!props.open || !props.workload || !canReadDocker.value) return;
  void streamSwarmServiceLogs(logStream, rawServiceId.value, {
    nodeId: managerNodeId.value,
    tailLines: tailLines.value,
    follow: followLogs.value,
  });
}

function selectTab(tab: SwarmDetailTab): void {
  activeTab.value = tab;
  if (tab === SWARM_DETAIL_TAB.TASKS) {
    logStream.stop();
    void fetchTasks();
  } else if (tab === SWARM_DETAIL_TAB.LOGS) {
    startLogs();
  } else {
    logStream.stop();
  }
}

function addEnvRow(): void {
  envRows.value = [...envRows.value, { key: '', value: '' }];
}

function removeEnvRow(idx: number): void {
  const row = envRows.value[idx];
  if (row) {
    row.key = '';
    row.value = '';
  }
  envRows.value = envRows.value.filter((_, i) => i !== idx);
}

async function handleRollingUpdate(): Promise<void> {
  if (!props.workload || !canWriteDocker.value || updating.value) return;
  updating.value = true;
  updateError.value = null;
  updateWarnings.value = [];

  try {
    const parsedReplicas = replicasDraft.value.trim() !== '' ? Number.parseInt(replicasDraft.value.trim(), 10) : undefined;
    const cleanEnv = envRows.value
      .map((r) => ({ key: r.key.trim(), value: r.value }))
      .filter((r) => r.key.length > 0);
    const res = await updateSwarmService(rawServiceId.value, {
      node_id: managerNodeId.value,
      image: imageDraft.value.trim() || undefined,
      replicas: parsedReplicas !== undefined && Number.isInteger(parsedReplicas) ? parsedReplicas : undefined,
      force_update: forceUpdate.value || undefined,
      registry_id: registryIdDraft.value || undefined,
      env: cleanEnv.length > 0 ? cleanEnv : undefined,
    });
    updateWarnings.value = res.data?.warnings ?? [];
    wipeEnvMemory();
    forceUpdate.value = false;
    emit('updated', `Updated Swarm service "${props.workload.name}".`);
    void fetchTasks();
  } catch (err) {
    updateError.value =
      err instanceof ApiError || err instanceof Error ? err.message : 'Swarm service update failed.';
  } finally {
    updating.value = false;
  }
}

async function handleRollback(): Promise<void> {
  if (!props.workload || !canWriteDocker.value || updating.value) return;
  updating.value = true;
  updateError.value = null;
  updateWarnings.value = [];

  try {
    const res = await updateSwarmService(rawServiceId.value, {
      node_id: managerNodeId.value,
      rollback: true,
    });
    updateWarnings.value = res.data?.warnings ?? [];
    emit('updated', `Rolled back Swarm service "${props.workload.name}" to previous spec.`);
    void fetchTasks();
  } catch (err) {
    updateError.value =
      err instanceof ApiError || err instanceof Error ? err.message : 'Swarm service rollback failed.';
  } finally {
    updating.value = false;
  }
}

watch(
  () => [props.open, props.workload?.id ?? '', props.initialTab] as const,
  ([isOpen, _id, initTab]) => {
    tasksEpoch += 1;
    tasksController?.abort();
    tasksController = null;
    logStream.stop();
    updateError.value = null;
    updateWarnings.value = [];

    if (isOpen && props.workload) {
      activeTab.value = initTab;
      imageDraft.value = props.workload.image ?? '';
      replicasDraft.value =
        props.workload.replicas_desired !== null && props.workload.replicas_desired !== undefined
          ? String(props.workload.replicas_desired)
          : '';
      forceUpdate.value = false;
      registryIdDraft.value = '';
      wipeEnvMemory();
      if (initTab === SWARM_DETAIL_TAB.LOGS) {
        startLogs();
      } else if (initTab === SWARM_DETAIL_TAB.TASKS) {
        void fetchTasks();
      }
    } else {
      wipeEnvMemory();
      tasks.value = [];
      logStream.reset();
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  tasksEpoch += 1;
  tasksController?.abort();
  tasksController = null;
  logStream.stop();
  wipeEnvMemory();
});
</script>

<template>
  <SlideOverDrawer
    :open="open"
    :title="workload ? `Swarm Service: ${workload.name}` : 'Swarm Service'"
    :subtitle="workload ? `${workload.node_name || 'Swarm'} · ${workload.image || '--'}` : undefined"
    width="min(880px, 100vw)"
    @close="emit('close')"
  >
    <div class="svc-body" data-testid="swarm-service-detail-drawer">
      <div class="segmented-control" role="tablist" aria-label="Swarm service detail tabs">
        <button
          type="button"
          role="tab"
          class="segmented-btn"
          :class="{ 'is-active': activeTab === SWARM_DETAIL_TAB.TASKS }"
          :aria-selected="activeTab === SWARM_DETAIL_TAB.TASKS"
          data-testid="swarm-svc-tab-tasks"
          @click="selectTab(SWARM_DETAIL_TAB.TASKS)"
        >
          Tasks ({{ tasks.length }})
        </button>
        <button
          type="button"
          role="tab"
          class="segmented-btn"
          :class="{ 'is-active': activeTab === SWARM_DETAIL_TAB.LOGS }"
          :aria-selected="activeTab === SWARM_DETAIL_TAB.LOGS"
          data-testid="swarm-svc-tab-logs"
          @click="selectTab(SWARM_DETAIL_TAB.LOGS)"
        >
          Live Logs
        </button>
        <button
          v-if="canWriteDocker"
          type="button"
          role="tab"
          class="segmented-btn"
          :class="{ 'is-active': activeTab === SWARM_DETAIL_TAB.UPDATE }"
          :aria-selected="activeTab === SWARM_DETAIL_TAB.UPDATE"
          data-testid="swarm-svc-tab-update"
          @click="selectTab(SWARM_DETAIL_TAB.UPDATE)"
        >
          Update &amp; Rollback
        </button>
      </div>

      <!-- Tab 1: Tasks -->
      <template v-if="activeTab === SWARM_DETAIL_TAB.TASKS">
        <div class="tab-bar">
          <span class="text-xs text-[var(--text-muted)]">Placement &amp; slot health</span>
          <button type="button" class="btn btn-secondary btn-xs" :disabled="tasksLoading" @click="fetchTasks">
            <span v-if="tasksLoading" class="spinner" aria-hidden="true" />
            <BaseIcon v-else name="refresh" :size="12" />
            <span>Refresh</span>
          </button>
        </div>
        <div v-if="tasksError" class="alert-banner" role="alert">
          <BaseIcon name="alert-circle" :size="15" />
          <span>{{ tasksError }}</span>
        </div>
        <div v-else-if="tasksLoading && tasks.length === 0" class="empty-copy">Loading Swarm tasks...</div>
        <div v-else-if="tasks.length === 0" class="empty-copy">No tasks reported for this service.</div>
        <div v-else class="table-scroll-wrapper">
          <table class="operational-table">
            <thead>
              <tr>
                <th>Slot</th>
                <th>Node</th>
                <th>State / Desired</th>
                <th>Image</th>
                <th>Error / Message</th>
                <th>Updated</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="task in tasks" :key="task.id">
                <td class="font-mono text-xs">{{ task.slot ?? '--' }}</td>
                <td class="font-mono text-xs font-semibold">{{ task.node_hostname || task.node_id || '--' }}</td>
                <td>
                  <div class="state-pair">
                    <span class="badge font-mono" :class="taskStateBadgeClass(task.current_state)">{{ task.current_state }}</span>
                    <span class="font-mono text-[11px] text-[var(--text-muted)]">→ {{ task.desired_state }}</span>
                  </div>
                </td>
                <td class="font-mono text-xs break-all">{{ task.image }}</td>
                <td class="font-mono text-xs break-word">
                  <template v-if="task.error">
                    <span class="text-[var(--color-status-offline)]">
                      <template v-for="(seg, idx) in splitRedactedSegments(task.error)" :key="idx">
                        <span v-if="seg.redacted" class="redacted-chip" data-testid="redacted-chip">[REDACTED]</span>
                        <template v-else>{{ seg.text }}</template>
                      </template>
                    </span>
                  </template>
                  <span v-else class="text-[var(--text-secondary)]">{{ task.message || '--' }}</span>
                </td>
                <td class="font-mono text-xs">{{ formatRelativeTime(task.updated_at) }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </template>

      <!-- Tab 2: Live Logs -->
      <template v-else-if="activeTab === SWARM_DETAIL_TAB.LOGS">
        <div class="logs-toolbar">
          <label class="inline-field">
            <span class="field-label">Tail</span>
            <select v-model.number="tailLines" class="select select-sm font-mono" @change="startLogs">
              <option v-for="n in TAIL_OPTIONS" :key="n" :value="n">{{ n }} lines</option>
            </select>
          </label>
          <label class="toggle-field">
            <input v-model="followLogs" type="checkbox" @change="startLogs" />
            <span>Follow (-f)</span>
          </label>
          <button
            v-if="logStream.isStreaming.value"
            type="button"
            class="btn btn-secondary btn-xs"
            @click="logStream.stop()"
          >
            Stop
          </button>
          <button v-else type="button" class="btn btn-primary btn-xs" @click="startLogs">
            Reconnect
          </button>
        </div>

        <LiveStreamTerminal
          :title="`service:${workload?.name ?? ''}`"
          :state="logStream.state.value"
          :lines="logStream.lines.value"
          :evicted-lines="logStream.evictedLines.value"
          :auto-scroll="logStream.autoScroll.value"
          :error-message="logStream.errorMessage.value"
          max-height-class="lg"
          @toggle-auto-scroll="logStream.toggleAutoScroll()"
        />
      </template>

      <!-- Tab 3: Rolling Update & Rollback -->
      <template v-else-if="canWriteDocker">
        <div v-if="updateError" class="alert-banner" role="alert" data-testid="swarm-svc-update-error">
          <BaseIcon name="alert-circle" :size="15" />
          <span>{{ updateError }}</span>
        </div>

        <div v-if="updateWarnings.length > 0" class="tone-banner-warning" role="status">
          <BaseIcon name="alert-triangle" :size="15" />
          <span>{{ updateWarnings.join(' · ') }}</span>
        </div>

        <form class="card update-card" @submit.prevent="handleRollingUpdate">
          <h3 class="sec-title">Rolling Service Update</h3>
          <div class="update-grid">
            <label class="field-group field-wide">
              <span class="field-label">Container Image</span>
              <input v-model="imageDraft" type="text" class="input font-mono" placeholder="nginx:1.27-alpine" :disabled="updating" />
            </label>
            <label class="field-group">
              <span class="field-label">Replicas</span>
              <input v-model="replicasDraft" type="number" min="0" max="500" class="input font-mono" :disabled="updating" />
            </label>
            <label v-if="registries.length > 0" class="field-group">
              <span class="field-label">Private Registry (Optional)</span>
              <select v-model="registryIdDraft" class="select font-mono" :disabled="updating">
                <option value="">None (public / node auth)</option>
                <option v-for="reg in registries" :key="reg.id" :value="reg.id">
                  {{ reg.name }} ({{ reg.server_address }})
                </option>
              </select>
            </label>
          </div>

          <label class="toggle-field">
            <input v-model="forceUpdate" type="checkbox" :disabled="updating" />
            <span>Force rolling task restart (<span class="font-mono">force_update</span>)</span>
          </label>

          <div class="env-section">
            <div class="tab-bar">
              <span class="field-label">Environment Overrides (zero plaintext logged; cleared after submit)</span>
              <button type="button" class="btn btn-ghost btn-xs" :disabled="updating" @click="addEnvRow">
                <BaseIcon name="plus" :size="12" />
                <span>Add Env</span>
              </button>
            </div>
            <div v-for="(row, idx) in envRows" :key="idx" class="env-row">
              <input v-model="row.key" type="text" class="input input-sm font-mono" placeholder="KEY" :disabled="updating" />
              <input v-model="row.value" type="password" class="input input-sm font-mono" placeholder="Value" autocomplete="new-password" :disabled="updating" />
              <button type="button" class="btn btn-ghost btn-xs" aria-label="Remove env row" :disabled="updating" @click="removeEnvRow(idx)">
                <BaseIcon name="x" :size="13" />
              </button>
            </div>
          </div>

          <div class="actions-end">
            <button type="submit" class="btn btn-primary btn-sm" data-testid="swarm-svc-update-btn" :disabled="updating" @click.prevent="handleRollingUpdate">
              <span v-if="updating" class="spinner" aria-hidden="true" />
              <span>{{ updating ? 'Updating...' : 'Apply Rolling Update' }}</span>
            </button>
          </div>
        </form>

        <div class="card rollback-card">
          <div>
            <h3 class="sec-title">Instant Rollback</h3>
            <p class="text-xs text-[var(--text-muted)] m-0">
              Revert this Swarm service to its previous specification using Docker Swarm native rollback.
            </p>
          </div>
          <button
            type="button"
            class="btn btn-danger btn-sm"
            data-testid="swarm-svc-rollback-btn"
            :disabled="updating"
            @click="handleRollback"
          >
            <span v-if="updating" class="spinner" aria-hidden="true" />
            <span>Rollback Service</span>
          </button>
        </div>
      </template>
    </div>
  </SlideOverDrawer>
</template>

<style scoped>
.svc-body { display: flex; flex-direction: column; gap: 12px; }
.tab-bar, .logs-toolbar { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.logs-toolbar { justify-content: flex-start; }
.inline-field { display: inline-flex; align-items: center; gap: 6px; }
.toggle-field { display: inline-flex; align-items: center; gap: 8px; font-size: var(--text-caption); color: var(--text-secondary); cursor: pointer; }
.table-scroll { overflow-x: auto; }
.state-pair { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.update-card { padding: 14px; display: flex; flex-direction: column; gap: 12px; }
.rollback-card { padding: 14px; display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; border-color: var(--color-status-warning-border); }
.sec-title { margin: 0; font-size: var(--text-body-sm); font-weight: 600; color: var(--text-primary); }
.update-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 10px; }
.field-wide { grid-column: span 2; }
.field-group { display: flex; flex-direction: column; gap: 4px; }
.env-section { display: flex; flex-direction: column; gap: 8px; }
.env-row { display: grid; grid-template-columns: 1fr 1fr auto; gap: 8px; align-items: center; }
.actions-end { display: flex; justify-content: flex-end; gap: 8px; }
.empty-copy { padding: 24px; text-align: center; color: var(--text-muted); font-size: var(--text-body-sm); }
.tone-banner-warning { display: flex; align-items: center; gap: 8px; padding: 10px 12px; border-radius: var(--rounded-md); background: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border); color: var(--color-status-warning); font-size: var(--text-caption); }
.redacted-chip { display: inline-block; padding: 0 5px; border-radius: var(--rounded-sm); background: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border); color: var(--color-status-warning); font-size: 11px; font-weight: 600; }
@media (max-width: 767px) {
  .field-wide { grid-column: span 1; }
  .env-row { grid-template-columns: 1fr; }
  .btn { min-height: 44px; min-width: 44px; }
}
</style>
