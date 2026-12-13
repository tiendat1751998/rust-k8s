<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import {
  ACTION_SWARM_NODE_AVAILABILITY,
  SWARM_NODE_AVAILABILITY,
  buildSwarmNodeAvailabilityApprovalPayload,
  validateOptionalApprovalUuid,
  type SwarmNodeAvailability,
} from '@/api/approvals';
import { ApiError } from '@/api/client';
import { CAPABILITY } from '@/api/iam';
import {
  SWARM_NODE_ROLE,
  SWARM_NODE_STATE,
  isSwarmAvailabilityPrivileged,
  listSwarmNodes,
  setSwarmNodeAvailability,
  type SwarmNodeAvailabilityResponse,
  type SwarmNodeSummary,
} from '@/api/swarmOps';
import BaseIcon from '@/components/common/BaseIcon.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import { isAbortError } from '@/utils/format';

interface DockerNodeOption {
  id: string;
  hostname: string;
  runtime_kind?: string;
}

const RUNTIME_SWARM = 'docker_swarm' as const;

const props = withDefaults(
  defineProps<{
    open: boolean;
    managerNodeId?: string;
    dockerNodes: readonly DockerNodeOption[];
    requireFourEyes?: boolean;
  }>(),
  {
    managerNodeId: '',
    requireFourEyes: false,
  },
);

const emit = defineEmits<{
  close: [];
  updated: [message: string];
}>();

const auth = useAuthStore();
const app = useAppStore();

const selectedManagerId = ref('');
const loading = ref(false);
const errorMessage = ref<string | null>(null);
const dockerAvailable = ref(true);
const swarmActive = ref(true);
const nodes = ref<SwarmNodeSummary[]>([]);

const pendingTarget = ref<{ node: SwarmNodeSummary; availability: SwarmNodeAvailability } | null>(null);
const approvalId = ref('');
const submitting = ref(false);
const actionError = ref<string | null>(null);
const lastAvailabilityResult = ref<SwarmNodeAvailabilityResponse | null>(null);

let activeController: AbortController | null = null;
let submitController: AbortController | null = null;
let fetchEpoch = 0;
let submitEpoch = 0;
let stepUpPending = false;

const canReadDocker = computed(() => auth.can(CAPABILITY.DOCKER_READ));
const canSetActive = computed(() => auth.can(CAPABILITY.DOCKER_WRITE));
const canPauseOrDrain = computed(() => auth.isAdmin && auth.can(CAPABILITY.DOCKER_WRITE));

const effectiveManagerId = computed(() => selectedManagerId.value.trim() || props.managerNodeId.trim());

const pendingTargetId = computed(() => {
  if (!pendingTarget.value) return '';
  const mgr = effectiveManagerId.value;
  return mgr ? `${mgr}:${pendingTarget.value.node.id}` : pendingTarget.value.node.id;
});

const approvalPayload = computed<Record<string, unknown> | null>(() => {
  if (!pendingTarget.value || !effectiveManagerId.value) return null;
  try {
    return buildSwarmNodeAvailabilityApprovalPayload({
      node_id: effectiveManagerId.value,
      target_node: pendingTarget.value.node.id,
      availability: pendingTarget.value.availability,
    });
  } catch {
    return null;
  }
});

const needsFourEyes = computed(() => props.requireFourEyes && !auth.canBypassFourEyes);
const approvalUuidErr = computed(() => validateOptionalApprovalUuid(approvalId.value));
const canConfirmPrivileged = computed(
  () =>
    canPauseOrDrain.value &&
    !submitting.value &&
    Boolean(pendingTarget.value) &&
    Boolean(effectiveManagerId.value) &&
    Boolean(approvalPayload.value) &&
    !approvalUuidErr.value &&
    (!needsFourEyes.value || Boolean(approvalId.value.trim())),
);

function pickDefaultManager(): void {
  const explicit = props.managerNodeId?.trim();
  if (explicit) {
    selectedManagerId.value = explicit;
    return;
  }
  const swarmNode = props.dockerNodes.find((n) => n.runtime_kind === RUNTIME_SWARM);
  selectedManagerId.value = swarmNode?.id ?? props.dockerNodes[0]?.id ?? '';
}

function normalizeAvail(raw: string): SwarmNodeAvailability {
  const lower = raw.trim().toLowerCase();
  if (lower === SWARM_NODE_AVAILABILITY.DRAIN) return SWARM_NODE_AVAILABILITY.DRAIN;
  if (lower === SWARM_NODE_AVAILABILITY.PAUSE) return SWARM_NODE_AVAILABILITY.PAUSE;
  return SWARM_NODE_AVAILABILITY.ACTIVE;
}

function availBadgeClass(raw: string): string {
  const norm = normalizeAvail(raw);
  if (norm === SWARM_NODE_AVAILABILITY.DRAIN) return 'badge-rose';
  if (norm === SWARM_NODE_AVAILABILITY.PAUSE) return 'badge-amber';
  return 'badge-emerald';
}

function stateBadgeClass(raw: string): string {
  const lower = raw.trim().toLowerCase();
  if (lower === SWARM_NODE_STATE.READY) return 'badge-emerald';
  if (lower === SWARM_NODE_STATE.DOWN || lower === SWARM_NODE_STATE.DISCONNECTED) return 'badge-rose';
  return 'badge-neutral';
}

async function fetchNodes(): Promise<void> {
  if (!props.open || !canReadDocker.value) return;

  fetchEpoch += 1;
  const myEpoch = fetchEpoch;
  activeController?.abort();
  const ctrl = new AbortController();
  activeController = ctrl;

  loading.value = true;
  errorMessage.value = null;

  try {
    const res = await listSwarmNodes(effectiveManagerId.value || undefined, ctrl.signal);
    if (myEpoch !== fetchEpoch || ctrl.signal.aborted) return;
    dockerAvailable.value = Boolean(res.data?.docker_available);
    swarmActive.value = Boolean(res.data?.swarm_active);
    nodes.value = Array.isArray(res.data?.items) ? res.data.items : [];
  } catch (err) {
    if (isAbortError(err) || myEpoch !== fetchEpoch) return;
    errorMessage.value =
      err instanceof ApiError || err instanceof Error
        ? err.message
        : 'Failed to load Docker Swarm cluster nodes.';
  } finally {
    if (myEpoch === fetchEpoch) {
      loading.value = false;
      activeController = null;
    }
  }
}

function requestAvailabilityChange(node: SwarmNodeSummary, availability: SwarmNodeAvailability): void {
  actionError.value = null;
  if (isSwarmAvailabilityPrivileged(availability)) {
    if (!canPauseOrDrain.value) return;
    pendingTarget.value = { node, availability };
    approvalId.value = '';
    return;
  }
  if (!canSetActive.value) return;
  void executeAvailability(node, availability);
}

function cancelPendingSubmit(): void {
  submitEpoch += 1;
  submitController?.abort();
  submitController = null;
  if (stepUpPending) {
    stepUpPending = false;
    app.cancelStepUp();
  }
  submitting.value = false;
}

async function executeAvailability(
  node: SwarmNodeSummary,
  availability: SwarmNodeAvailability,
  opts: { managerId?: string; stepUpToken?: string; approvalRequestId?: string; signal?: AbortSignal; epoch?: number } = {},
): Promise<void> {
  const myEpoch = opts.epoch ?? ++submitEpoch;
  const ctrl = opts.signal ? null : new AbortController();
  if (ctrl) {
    submitController?.abort();
    submitController = ctrl;
  }
  const signal = opts.signal ?? ctrl?.signal;
  const managerId = (opts.managerId ?? effectiveManagerId.value) || undefined;
  submitting.value = true;
  actionError.value = null;
  try {
    const res = await setSwarmNodeAvailability(
      node.id,
      { node_id: managerId, availability },
      { stepUpToken: opts.stepUpToken, approvalRequestId: opts.approvalRequestId, signal },
    );
    if (myEpoch !== submitEpoch || signal?.aborted) return;
    lastAvailabilityResult.value = res.data;
    pendingTarget.value = null;
    approvalId.value = '';
    emit('updated', `Swarm node "${node.hostname}" set to ${availability.toUpperCase()}.`);
    await fetchNodes();
  } catch (err) {
    if (isAbortError(err) || myEpoch !== submitEpoch) return;
    actionError.value =
      err instanceof ApiError || err instanceof Error
        ? err.message
        : `Failed to set Swarm node availability to ${availability}.`;
  } finally {
    if (myEpoch === submitEpoch) {
      submitting.value = false;
      if (ctrl && submitController === ctrl) submitController = null;
    }
  }
}

async function confirmPrivilegedAction(): Promise<void> {
  if (!canConfirmPrivileged.value || !pendingTarget.value || !effectiveManagerId.value) return;
  const snapshotNode = pendingTarget.value.node;
  const snapshotAvail = pendingTarget.value.availability;
  const snapshotManagerId = effectiveManagerId.value;
  const snapshotTargetId = pendingTargetId.value;
  const snapshotApprovalId = approvalId.value.trim() || undefined;

  submitEpoch += 1;
  const myEpoch = submitEpoch;
  submitController?.abort();
  const ctrl = new AbortController();
  submitController = ctrl;
  submitting.value = true;
  actionError.value = null;

  try {
    stepUpPending = true;
    const stepUpToken = await app.requestStepUp({
      action: ACTION_SWARM_NODE_AVAILABILITY,
      targetId: snapshotTargetId,
      actionSummary: `Set Swarm node ${snapshotNode.hostname} availability to ${snapshotAvail.toUpperCase()}`,
    });
    stepUpPending = false;
    if (!stepUpToken || myEpoch !== submitEpoch || ctrl.signal.aborted) {
      return;
    }
    await executeAvailability(snapshotNode, snapshotAvail, {
      managerId: snapshotManagerId,
      stepUpToken,
      approvalRequestId: snapshotApprovalId,
      signal: ctrl.signal,
      epoch: myEpoch,
    });
  } finally {
    stepUpPending = false;
    if (myEpoch === submitEpoch) {
      submitting.value = false;
      if (submitController === ctrl) submitController = null;
    }
  }
}

watch(
  () => [props.open, props.managerNodeId] as const,
  ([isOpen]) => {
    if (isOpen) {
      pickDefaultManager();
      pendingTarget.value = null;
      approvalId.value = '';
      actionError.value = null;
      void fetchNodes();
    } else {
      fetchEpoch += 1;
      activeController?.abort();
      activeController = null;
      cancelPendingSubmit();
      pendingTarget.value = null;
      approvalId.value = '';
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  fetchEpoch += 1;
  activeController?.abort();
  activeController = null;
  cancelPendingSubmit();
});
</script>

<template>
  <SlideOverDrawer
    :open="open"
    title="Docker Swarm Nodes"
    subtitle="Inspect Swarm cluster membership and manage node availability (ACTIVE / PAUSE / DRAIN)."
    width="min(840px, 100vw)"
    @close="emit('close')"
  >
    <template #header-extra>
      <button
        type="button"
        class="btn btn-secondary btn-xs"
        data-testid="swarm-nodes-refresh-btn"
        :disabled="loading || !canReadDocker"
        @click="fetchNodes"
      >
        <span v-if="loading" class="spinner" aria-hidden="true" />
        <BaseIcon v-else name="refresh" :size="13" />
        <span>Refresh</span>
      </button>
    </template>

    <div class="sn-body" data-testid="swarm-nodes-drawer">
      <div v-if="!canReadDocker" class="tone-banner-info" role="status">
        <BaseIcon name="lock" :size="15" />
        <span>Swarm node inspection requires <span class="font-mono">docker:read</span> permission.</span>
      </div>

      <template v-else>
        <div v-if="dockerNodes.length > 1" class="mgr-row">
          <label class="field-group">
            <span class="field-label">Swarm Manager Host</span>
            <select
              v-model="selectedManagerId"
              class="select select-sm font-mono"
              data-testid="swarm-manager-select"
              :disabled="loading"
              @change="fetchNodes"
            >
              <option v-for="dn in dockerNodes" :key="dn.id" :value="dn.id">
                {{ dn.hostname }}
              </option>
            </select>
          </label>
        </div>

        <div
          v-if="lastAvailabilityResult?.maintenance_window_id"
          class="tone-banner-info"
          role="status"
          data-testid="swarm-auto-drain-indicator"
        >
          <BaseIcon name="bell-off" :size="15" />
          <span>
            <strong>Auto-Drain Alert Silence Active</strong> — maintenance window
            <code class="font-mono">{{ lastAvailabilityResult.maintenance_window_id }}</code> suppresses node drain alerts until returned to ACTIVE.
          </span>
        </div>

        <div
          v-else-if="lastAvailabilityResult && lastAvailabilityResult.cancelled_auto_windows > 0"
          class="tone-banner-success"
          role="status"
          data-testid="swarm-auto-drain-indicator"
        >
          <BaseIcon name="check-circle" :size="15" />
          <span>
            Auto-Drain alert silence cleared ({{ lastAvailabilityResult.cancelled_auto_windows }} window(s) cancelled).
          </span>
        </div>

        <div v-if="errorMessage" class="alert-banner" role="alert">
          <BaseIcon name="alert-circle" :size="15" />
          <span>{{ errorMessage }}</span>
        </div>

        <div v-if="actionError" class="alert-banner" role="alert" data-testid="swarm-avail-error">
          <BaseIcon name="alert-circle" :size="15" />
          <span>{{ actionError }}</span>
        </div>

        <div v-if="pendingTarget && canPauseOrDrain" class="card confirm-card" data-testid="swarm-avail-confirm-panel">
          <div class="confirm-head">
            <div>
              <span class="badge font-mono" :class="availBadgeClass(pendingTarget.availability)">
                {{ pendingTarget.availability.toUpperCase() }}
              </span>
              <strong class="ml-2 text-sm text-[var(--text-primary)]">
                {{ pendingTarget.node.hostname }}
              </strong>
            </div>
            <button type="button" class="btn btn-ghost btn-xs" :disabled="submitting" @click="pendingTarget = null">
              Cancel
            </button>
          </div>
          <p class="text-xs text-[var(--text-secondary)] m-0">
            {{
              pendingTarget.availability === SWARM_NODE_AVAILABILITY.DRAIN
                ? 'Draining evicts all running Swarm tasks from this node and opens an Auto-Drain maintenance silence window.'
                : 'Pausing prevents new Swarm tasks from scheduling onto this node while keeping existing tasks running.'
            }}
          </p>

          <div v-if="!effectiveManagerId" class="tone-banner-warning" role="alert" data-testid="swarm-avail-no-manager-alert">
            <BaseIcon name="alert-triangle" :size="15" />
            <span>Select a concrete Swarm Manager host UUID before executing privileged Pause or Drain operations.</span>
          </div>

          <FourEyesApprovalBar
            v-else
            v-model="approvalId"
            :action-kind="ACTION_SWARM_NODE_AVAILABILITY"
            :target-id="pendingTargetId"
            :target-label="pendingTarget.node.hostname"
            :payload="approvalPayload"
            :mandatory="needsFourEyes"
            input-test-id="swarm-avail-approval-input"
            :disabled="submitting"
          />

          <div class="confirm-actions">
            <button
              type="button"
              class="btn btn-sm"
              :class="pendingTarget.availability === SWARM_NODE_AVAILABILITY.DRAIN ? 'btn-danger' : 'btn-primary'"
              data-testid="swarm-avail-confirm-btn"
              :disabled="!canConfirmPrivileged"
              @click="confirmPrivilegedAction"
            >
              <span v-if="submitting" class="spinner" aria-hidden="true" />
              <BaseIcon v-else name="shield" :size="14" />
              <span>{{ submitting ? 'Applying...' : `Confirm ${pendingTarget.availability.toUpperCase()}` }}</span>
            </button>
          </div>
        </div>

        <div v-if="loading && nodes.length === 0" class="sn-empty">Loading Swarm nodes...</div>
        <div v-else-if="!dockerAvailable || !swarmActive" class="sn-empty">
          Docker Swarm mode is not active on the selected host.
        </div>
        <div v-else-if="nodes.length === 0" class="sn-empty">No Swarm nodes returned.</div>
        <div v-else class="table-scroll-wrapper">
          <table class="operational-table">
            <thead>
              <tr>
                <th>Node</th>
                <th>Role</th>
                <th>State</th>
                <th>Availability</th>
                <th>Engine</th>
                <th class="text-right">Controls</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="node in nodes" :key="node.id">
                <td>
                  <div class="node-cell">
                    <span class="font-mono font-semibold text-xs text-[var(--text-primary)]">{{ node.hostname }}</span>
                    <span class="font-mono text-[11px] text-[var(--text-muted)]">{{ node.addr || '--' }}</span>
                  </div>
                </td>
                <td>
                  <div class="badge-row">
                    <span class="badge font-mono" :class="node.role.toLowerCase() === SWARM_NODE_ROLE.MANAGER ? 'badge-sky' : 'badge-neutral'">
                      {{ node.role }}
                    </span>
                    <span v-if="node.is_leader" class="badge badge-amber font-mono">Leader</span>
                  </div>
                </td>
                <td>
                  <span class="badge font-mono" :class="stateBadgeClass(node.state)">{{ node.state }}</span>
                </td>
                <td>
                  <span class="badge font-mono" :class="availBadgeClass(node.availability)">
                    {{ node.availability.toUpperCase() }}
                  </span>
                </td>
                <td class="font-mono text-xs text-[var(--text-secondary)]">{{ node.engine_version || '--' }}</td>
                <td class="text-right">
                  <div class="ctrl-row">
                    <button
                      v-if="canSetActive && normalizeAvail(node.availability) !== SWARM_NODE_AVAILABILITY.ACTIVE"
                      type="button"
                      class="btn btn-secondary btn-xs"
                      :data-testid="`swarm-node-active-${node.id}`"
                      :disabled="submitting"
                      @click="requestAvailabilityChange(node, SWARM_NODE_AVAILABILITY.ACTIVE)"
                    >
                      Active
                    </button>
                    <button
                      v-if="canPauseOrDrain && normalizeAvail(node.availability) !== SWARM_NODE_AVAILABILITY.PAUSE"
                      type="button"
                      class="btn btn-secondary btn-xs"
                      :data-testid="`swarm-node-pause-${node.id}`"
                      :disabled="submitting"
                      @click="requestAvailabilityChange(node, SWARM_NODE_AVAILABILITY.PAUSE)"
                    >
                      Pause
                    </button>
                    <button
                      v-if="canPauseOrDrain && normalizeAvail(node.availability) !== SWARM_NODE_AVAILABILITY.DRAIN"
                      type="button"
                      class="btn btn-danger btn-xs"
                      :data-testid="`swarm-node-drain-${node.id}`"
                      :disabled="submitting"
                      @click="requestAvailabilityChange(node, SWARM_NODE_AVAILABILITY.DRAIN)"
                    >
                      Drain
                    </button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </template>
    </div>
  </SlideOverDrawer>
</template>

<style scoped>
.sn-body { display: flex; flex-direction: column; gap: 12px; }
.mgr-row { display: flex; align-items: center; gap: 10px; }
.field-group { display: flex; flex-direction: column; gap: 4px; min-width: 220px; }
.confirm-card { padding: 14px; display: flex; flex-direction: column; gap: 10px; border-color: var(--color-status-warning-border); }
.confirm-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.confirm-actions { display: flex; justify-content: flex-end; gap: 8px; }
.table-scroll { overflow-x: auto; }
.node-cell { display: flex; flex-direction: column; gap: 2px; }
.badge-row, .ctrl-row { display: inline-flex; align-items: center; gap: 6px; flex-wrap: wrap; justify-content: flex-end; }
.sn-empty { padding: 24px; text-align: center; color: var(--text-muted); font-size: var(--text-body-sm); }
.tone-banner-info, .tone-banner-warning, .tone-banner-success { display: flex; align-items: center; gap: 8px; padding: 10px 12px; border-radius: var(--rounded-md); font-size: var(--text-caption); }
.tone-banner-info { background: var(--bg-pill-sky); border: 1px solid var(--border-pill-sky); color: var(--fg-pill-sky); }
.tone-banner-warning { background: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border); color: var(--color-status-warning); }
.tone-banner-success { background: var(--bg-pill-emerald); border: 1px solid var(--border-pill-emerald); color: var(--fg-pill-emerald); }
@media (max-width: 767px) {
  .btn { min-height: 44px; min-width: 44px; }
}
</style>
