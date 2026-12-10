<script setup lang="ts">
import { computed, onBeforeUnmount, onUnmounted, ref, useId, watch } from 'vue';
import {
  isFourEyesApprovalRequiredError,
  validateOptionalApprovalUuid,
} from '@/api/approvals';
import { NIL_CLUSTER_UUID } from '@/api/k8sExtended';
import {
  ACTION_K8S_KUBE_SYSTEM_MUTATE,
  K8S_WORKLOAD_KIND,
  MAX_K8S_REPLICAS,
  buildK8sLifecycleKubeSystemApprovalPayload,
  isKubeSystemNamespace,
  listK8sWorkloadRevisions,
  restartK8sWorkload,
  rollbackK8sWorkload,
  scaleK8sWorkload,
  toK8sWorkloadKind,
  type K8sWorkloadRevisionDto,
} from '@/api/k8sOps';
import type { K8sExplorerItemDto } from '@/api/workloads';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import { formatRelativeTime, isAbortError, workloadKindLabel } from '@/utils/format';

const ROLLOUT_OP = {
  SCALE: 'scale',
  RESTART: 'restart',
  ROLLBACK: 'rollback',
} as const;
type RolloutOp = (typeof ROLLOUT_OP)[keyof typeof ROLLOUT_OP];

const props = withDefaults(
  defineProps<{
    open: boolean;
    target: K8sExplorerItemDto | null;
    clusterId?: string;
    isAdmin: boolean;
    isOperatorOrHigher: boolean;
    requireFourEyes?: boolean;
  }>(),
  {
    clusterId: 'all',
    requireFourEyes: false,
  },
);

const emit = defineEmits<{
  close: [];
  mutated: [message: string];
}>();

const auth = useAuthStore();
const uid = useId();
const replicasInputId = `k8s-replicas-${uid}`;

const loadingRevs = ref(false);
const mutating = ref(false);
const activeOp = ref<RolloutOp | null>(null);
const revisions = ref<K8sWorkloadRevisionDto[]>([]);
const desiredReplicas = ref(1);
const loadError = ref<string | null>(null);
const actionError = ref<string | null>(null);
const noticeMessage = ref<string | null>(null);

const approvalRequestId = ref('');
const serverRequiresFourEyes = ref(false);
const pendingApprovalOp = ref<RolloutOp>(ROLLOUT_OP.SCALE);
const pendingRollbackRev = ref<number | null>(null);

let revController: AbortController | null = null;
let revEpoch = 0;
let mutationEpoch = 0;

const workloadKind = computed(() =>
  props.target ? toK8sWorkloadKind(props.target.kind) : K8S_WORKLOAD_KIND.DEPLOYMENT,
);
const supportsScale = computed(() => workloadKind.value !== K8S_WORKLOAD_KIND.DAEMON_SET);
const nonCurrentRevisions = computed(() => revisions.value.filter((r) => !r.is_current));
const defaultRolloutOp = (): RolloutOp => (supportsScale.value ? ROLLOUT_OP.SCALE : ROLLOUT_OP.RESTART);

function selectApprovalOp(op: RolloutOp): void {
  if (op === ROLLOUT_OP.SCALE && !supportsScale.value) return;
  pendingApprovalOp.value = op;
  if (op === ROLLOUT_OP.ROLLBACK && pendingRollbackRev.value === null) {
    pendingRollbackRev.value = nonCurrentRevisions.value[0]?.revision ?? null;
  }
}
const targetNamespace = computed(() => props.target?.namespace?.trim() || 'default');
const targetName = computed(() => props.target?.name?.trim() || '');
const isKubeSystem = computed(() => isKubeSystemNamespace(targetNamespace.value));
const canMutate = computed(() => (isKubeSystem.value ? props.isAdmin : props.isOperatorOrHigher));

const resolvedClusterId = computed(() => {
  if (props.target?.cluster_id?.trim()) return props.target.cluster_id.trim();
  if (props.clusterId && props.clusterId !== 'all') return props.clusterId.trim();
  return '';
});

const fourEyesTargetId = computed(() => {
  const cid = resolvedClusterId.value || NIL_CLUSTER_UUID;
  return `${cid}:${workloadKind.value}:${targetNamespace.value}:${targetName.value}`;
});

const showFourEyes = computed(
  () => canMutate.value && (serverRequiresFourEyes.value || (isKubeSystem.value && props.requireFourEyes)),
);

const fourEyesPayload = computed<Record<string, unknown> | null>(() => {
  if (!showFourEyes.value || !props.target) return null;
  if (pendingApprovalOp.value === ROLLOUT_OP.SCALE) {
    return buildK8sLifecycleKubeSystemApprovalPayload({
      clusterId: resolvedClusterId.value || null,
      action: 'scale',
      replicas: clampedReplicas.value,
    });
  }
  if (pendingApprovalOp.value === ROLLOUT_OP.ROLLBACK) {
    return buildK8sLifecycleKubeSystemApprovalPayload({
      clusterId: resolvedClusterId.value || null,
      action: 'rollback',
      revision: pendingRollbackRev.value,
    });
  }
  return buildK8sLifecycleKubeSystemApprovalPayload({
    clusterId: resolvedClusterId.value || null,
    action: 'restart',
  });
});

const clampedReplicas = computed(() => {
  const n = Number(desiredReplicas.value);
  if (!Number.isFinite(n)) return 0;
  return Math.max(0, Math.min(MAX_K8S_REPLICAS, Math.round(n)));
});

function parseInitialReplicasFromSummary(summary: string | null | undefined): number {
  const m = (summary ?? '').match(/\d+\s*\/\s*(\d+)/);
  if (!m?.[1]) return 1;
  const parsed = Number.parseInt(m[1], 10);
  return Number.isFinite(parsed) ? Math.max(0, Math.min(MAX_K8S_REPLICAS, parsed)) : 1;
}

function stepReplicas(delta: number): void {
  desiredReplicas.value = Math.max(0, Math.min(MAX_K8S_REPLICAS, clampedReplicas.value + delta));
  pendingApprovalOp.value = ROLLOUT_OP.SCALE;
}

function abortRevisions(): void {
  revEpoch += 1;
  revController?.abort();
  revController = null;
  loadingRevs.value = false;
}

function resetState(): void {
  abortRevisions();
  mutationEpoch += 1;
  mutating.value = false;
  activeOp.value = null;
  revisions.value = [];
  loadError.value = null;
  actionError.value = null;
  noticeMessage.value = null;
  approvalRequestId.value = '';
  serverRequiresFourEyes.value = false;
  pendingApprovalOp.value = defaultRolloutOp();
  pendingRollbackRev.value = null;
}

async function loadRevisions(): Promise<void> {
  if (!props.open || !props.target) return;
  revController?.abort();
  const ctrl = new AbortController();
  revController = ctrl;
  const myEpoch = ++revEpoch;
  const wsAtStart = auth.workspaceId;
  const targetKey = `${workloadKind.value}:${targetNamespace.value}:${targetName.value}`;
  loadingRevs.value = true;
  loadError.value = null;

  try {
    const res = await listK8sWorkloadRevisions(
      workloadKind.value,
      targetNamespace.value,
      targetName.value,
      resolvedClusterId.value || undefined,
      ctrl.signal,
    );
    if (
      myEpoch !== revEpoch ||
      ctrl.signal.aborted ||
      !props.open ||
      auth.workspaceId !== wsAtStart ||
      `${workloadKind.value}:${targetNamespace.value}:${targetName.value}` !== targetKey
    ) {
      return;
    }
    const list = Array.isArray(res.data?.revisions) ? res.data.revisions : [];
    revisions.value = list;
    const cur = list.find((r) => r.is_current);
    if (cur && typeof cur.replicas === 'number') {
      desiredReplicas.value = Math.max(0, Math.min(MAX_K8S_REPLICAS, cur.replicas));
    }
    if (pendingApprovalOp.value === ROLLOUT_OP.ROLLBACK && pendingRollbackRev.value === null) {
      pendingRollbackRev.value = list.find((r) => !r.is_current)?.revision ?? null;
    }
  } catch (err) {
    if (isAbortError(err) || myEpoch !== revEpoch || !props.open || auth.workspaceId !== wsAtStart) return;
    loadError.value = err instanceof Error ? err.message : 'Failed to load rollout revision history.';
  } finally {
    if (myEpoch === revEpoch) {
      loadingRevs.value = false;
      if (revController === ctrl) revController = null;
    }
  }
}

async function handleScale(): Promise<void> {
  if (!props.target || !supportsScale.value || !canMutate.value || mutating.value) return;
  pendingApprovalOp.value = ROLLOUT_OP.SCALE;
  const aprErr = validateOptionalApprovalUuid(approvalRequestId.value);
  if (aprErr) {
    actionError.value = aprErr;
    return;
  }
  abortRevisions();
  const myMutEpoch = ++mutationEpoch;
  const wsAtStart = auth.workspaceId;
  const kindSnap = workloadKind.value;
  const nsSnap = targetNamespace.value;
  const nameSnap = targetName.value;
  const targetKey = `${kindSnap}:${nsSnap}:${nameSnap}`;
  const isMutCurrent = (): boolean =>
    myMutEpoch === mutationEpoch &&
    props.open &&
    auth.workspaceId === wsAtStart &&
    `${workloadKind.value}:${targetNamespace.value}:${targetName.value}` === targetKey;

  mutating.value = true;
  activeOp.value = ROLLOUT_OP.SCALE;
  actionError.value = null;
  noticeMessage.value = null;

  try {
    const targetReplicas = clampedReplicas.value;
    await scaleK8sWorkload(
      kindSnap,
      nsSnap,
      nameSnap,
      { replicas: targetReplicas, cluster_id: resolvedClusterId.value || undefined },
      undefined,
      { approvalRequestId: approvalRequestId.value.trim() || undefined },
    );
    if (!isMutCurrent()) return;
    approvalRequestId.value = '';
    serverRequiresFourEyes.value = false;
    const msg = `Scaled ${workloadKindLabel(kindSnap)} "${nsSnap}/${nameSnap}" to ${targetReplicas} replica(s).`;
    noticeMessage.value = msg;
    emit('mutated', msg);
    void loadRevisions();
  } catch (err) {
    if (!isMutCurrent()) return;
    if (isFourEyesApprovalRequiredError(err)) serverRequiresFourEyes.value = true;
    actionError.value = err instanceof Error ? err.message : 'Failed to scale workload.';
  } finally {
    if (myMutEpoch === mutationEpoch) {
      mutating.value = false;
      activeOp.value = null;
    }
  }
}

async function handleRestart(): Promise<void> {
  if (!props.target || !canMutate.value || mutating.value) return;
  pendingApprovalOp.value = ROLLOUT_OP.RESTART;
  const aprErr = validateOptionalApprovalUuid(approvalRequestId.value);
  if (aprErr) {
    actionError.value = aprErr;
    return;
  }
  abortRevisions();
  const myMutEpoch = ++mutationEpoch;
  const wsAtStart = auth.workspaceId;
  const kindSnap = workloadKind.value;
  const nsSnap = targetNamespace.value;
  const nameSnap = targetName.value;
  const targetKey = `${kindSnap}:${nsSnap}:${nameSnap}`;
  const isMutCurrent = (): boolean =>
    myMutEpoch === mutationEpoch &&
    props.open &&
    auth.workspaceId === wsAtStart &&
    `${workloadKind.value}:${targetNamespace.value}:${targetName.value}` === targetKey;

  mutating.value = true;
  activeOp.value = ROLLOUT_OP.RESTART;
  actionError.value = null;
  noticeMessage.value = null;

  try {
    await restartK8sWorkload(
      kindSnap,
      nsSnap,
      nameSnap,
      { cluster_id: resolvedClusterId.value || undefined },
      undefined,
      { approvalRequestId: approvalRequestId.value.trim() || undefined },
    );
    if (!isMutCurrent()) return;
    approvalRequestId.value = '';
    serverRequiresFourEyes.value = false;
    const msg = `Triggered rolling restart for ${workloadKindLabel(kindSnap)} "${nsSnap}/${nameSnap}".`;
    noticeMessage.value = msg;
    emit('mutated', msg);
    void loadRevisions();
  } catch (err) {
    if (!isMutCurrent()) return;
    if (isFourEyesApprovalRequiredError(err)) serverRequiresFourEyes.value = true;
    actionError.value = err instanceof Error ? err.message : 'Failed to trigger rolling restart.';
  } finally {
    if (myMutEpoch === mutationEpoch) {
      mutating.value = false;
      activeOp.value = null;
    }
  }
}

async function handleRollback(revision: number): Promise<void> {
  if (!props.target || !canMutate.value || mutating.value) return;
  pendingApprovalOp.value = ROLLOUT_OP.ROLLBACK;
  pendingRollbackRev.value = revision;
  const aprErr = validateOptionalApprovalUuid(approvalRequestId.value);
  if (aprErr) {
    actionError.value = aprErr;
    return;
  }
  abortRevisions();
  const myMutEpoch = ++mutationEpoch;
  const wsAtStart = auth.workspaceId;
  const kindSnap = workloadKind.value;
  const nsSnap = targetNamespace.value;
  const nameSnap = targetName.value;
  const targetKey = `${kindSnap}:${nsSnap}:${nameSnap}`;
  const isMutCurrent = (): boolean =>
    myMutEpoch === mutationEpoch &&
    props.open &&
    auth.workspaceId === wsAtStart &&
    `${workloadKind.value}:${targetNamespace.value}:${targetName.value}` === targetKey;

  mutating.value = true;
  activeOp.value = ROLLOUT_OP.ROLLBACK;
  actionError.value = null;
  noticeMessage.value = null;

  try {
    await rollbackK8sWorkload(
      kindSnap,
      nsSnap,
      nameSnap,
      { revision, cluster_id: resolvedClusterId.value || undefined },
      undefined,
      { approvalRequestId: approvalRequestId.value.trim() || undefined },
    );
    if (!isMutCurrent()) return;
    approvalRequestId.value = '';
    serverRequiresFourEyes.value = false;
    const msg = `Rolled back ${workloadKindLabel(kindSnap)} "${nsSnap}/${nameSnap}" to revision #${revision}.`;
    noticeMessage.value = msg;
    emit('mutated', msg);
    void loadRevisions();
  } catch (err) {
    if (!isMutCurrent()) return;
    if (isFourEyesApprovalRequiredError(err)) serverRequiresFourEyes.value = true;
    actionError.value = err instanceof Error ? err.message : 'Failed to roll back workload.';
  } finally {
    if (myMutEpoch === mutationEpoch) {
      mutating.value = false;
      activeOp.value = null;
    }
  }
}

watch(
  [() => props.open, () => props.target?.kind, () => props.target?.namespace, () => props.target?.name, () => props.clusterId],
  ([isOpen]) => {
    resetState();
    if (isOpen && props.target) {
      desiredReplicas.value = parseInitialReplicasFromSummary(props.target.summary);
      void loadRevisions();
    }
  },
  { immediate: true },
);

watch(
  () => auth.workspaceId,
  () => {
    resetState();
  },
);

onBeforeUnmount(() => {
  resetState();
});

onUnmounted(() => {
  resetState();
});
</script>

<template>
  <SlideOverDrawer
    :open="open"
    title="Workload Scale & Rollout"
    :subtitle="`${workloadKindLabel(workloadKind)} · ${targetNamespace}/${targetName}`"
    width="min(760px, 100vw)"
    @close="!mutating && emit('close')"
  >
    <template #header-extra>
      <span v-if="isKubeSystem" class="badge badge-amber">kube-system (Admin)</span>
      <button
        type="button"
        class="btn btn-secondary btn-xs"
        data-testid="k8s-rollout-refresh-btn"
        :disabled="loadingRevs || mutating"
        @click="loadRevisions"
      >
        <span v-if="loadingRevs" class="spinner" aria-hidden="true" />
        <BaseIcon v-else name="refresh" :size="13" />
        <span>Refresh</span>
      </button>
    </template>

    <div class="rollout-body" data-testid="k8s-rollout-drawer">
      <div v-if="actionError" class="alert-banner" role="alert" data-testid="k8s-rollout-error-banner">
        <BaseIcon name="alert-circle" :size="15" />
        <span class="banner-copy">{{ actionError }}</span>
      </div>

      <div v-if="noticeMessage" class="notice-banner" role="status">
        <span>{{ noticeMessage }}</span>
      </div>

      <!-- Scale & Rolling Restart Controls -->
      <section class="control-card">
        <div v-if="supportsScale" class="scale-row">
          <div class="field-group scale-field">
            <label :for="replicasInputId" class="field-label">Desired Replicas (0–{{ MAX_K8S_REPLICAS }})</label>
            <div class="stepper-row">
              <button
                type="button"
                class="btn btn-secondary btn-sm icon-btn"
                data-testid="k8s-rollout-dec-btn"
                aria-label="Decrease replicas"
                :disabled="!canMutate || mutating || clampedReplicas <= 0"
                @click="stepReplicas(-1)"
              >
                -
              </button>
              <input
                :id="replicasInputId"
                v-model.number="desiredReplicas"
                type="number"
                min="0"
                :max="MAX_K8S_REPLICAS"
                class="input input-sm font-mono replica-input"
                data-testid="k8s-rollout-replicas-input"
                :disabled="!canMutate || mutating"
              />
              <button
                type="button"
                class="btn btn-secondary btn-sm icon-btn"
                data-testid="k8s-rollout-inc-btn"
                aria-label="Increase replicas"
                :disabled="!canMutate || mutating || clampedReplicas >= MAX_K8S_REPLICAS"
                @click="stepReplicas(1)"
              >
                +
              </button>
              <button
                type="button"
                class="btn btn-primary btn-sm"
                data-testid="k8s-rollout-scale-btn"
                :disabled="!canMutate || mutating"
                @click="handleScale"
              >
                <span v-if="activeOp === ROLLOUT_OP.SCALE" class="spinner" aria-hidden="true" />
                <span>Apply Scale</span>
              </button>
            </div>
          </div>
        </div>

        <div class="restart-row">
          <div class="restart-copy">
            <span class="field-label">Rolling Restart</span>
            <span class="sub-copy">Patches <code>kubectl.kubernetes.io/restartedAt</code> on pod template for zero-downtime pod cycling.</span>
          </div>
          <button
            type="button"
            class="btn btn-secondary btn-sm"
            data-testid="k8s-rollout-restart-btn"
            :disabled="!canMutate || mutating"
            @click="handleRestart"
          >
            <span v-if="activeOp === ROLLOUT_OP.RESTART" class="spinner" aria-hidden="true" />
            <BaseIcon v-else name="refresh" :size="13" />
            <span>Rollout Restart</span>
          </button>
        </div>
      </section>

      <section v-if="showFourEyes" class="four-eyes-box" data-testid="k8s-rollout-four-eyes-section">
        <div class="op-selector-row" data-testid="k8s-rollout-approval-op-selector">
          <span class="field-label">Approval Operation</span>
          <div class="segmented-control" role="group" aria-label="4-Eyes Rollout Operation">
            <button
              v-if="supportsScale"
              type="button"
              class="segmented-btn"
              :class="{ 'is-active': pendingApprovalOp === ROLLOUT_OP.SCALE }"
              data-testid="k8s-rollout-op-scale"
              :disabled="mutating"
              @click="selectApprovalOp(ROLLOUT_OP.SCALE)"
            >
              Scale ({{ clampedReplicas }})
            </button>
            <button
              type="button"
              class="segmented-btn"
              :class="{ 'is-active': pendingApprovalOp === ROLLOUT_OP.RESTART }"
              data-testid="k8s-rollout-op-restart"
              :disabled="mutating"
              @click="selectApprovalOp(ROLLOUT_OP.RESTART)"
            >
              Restart
            </button>
            <button
              type="button"
              class="segmented-btn"
              :class="{ 'is-active': pendingApprovalOp === ROLLOUT_OP.ROLLBACK }"
              data-testid="k8s-rollout-op-rollback"
              :disabled="mutating"
              @click="selectApprovalOp(ROLLOUT_OP.ROLLBACK)"
            >
              Rollback
            </button>
          </div>
          <select
            v-if="pendingApprovalOp === ROLLOUT_OP.ROLLBACK && nonCurrentRevisions.length > 0"
            v-model.number="pendingRollbackRev"
            class="select select-sm rev-select font-mono"
            aria-label="Rollback target revision"
            data-testid="k8s-rollout-op-rev-select"
            :disabled="mutating"
          >
            <option v-for="rev in nonCurrentRevisions" :key="rev.revision" :value="rev.revision">
              Rev #{{ rev.revision }}
            </option>
          </select>
        </div>

        <FourEyesApprovalBar
          v-model="approvalRequestId"
          :action-kind="ACTION_K8S_KUBE_SYSTEM_MUTATE"
          :target-id="fourEyesTargetId"
          :target-label="`${targetNamespace}/${targetName}`"
          :payload="fourEyesPayload"
          :mandatory="requireFourEyes || serverRequiresFourEyes"
          input-test-id="k8s-rollout-approval-input"
          :disabled="mutating"
        />
      </section>

      <!-- Revision History Table -->
      <section class="revisions-section">
        <div class="sec-head">
          <span class="field-label">Revision History</span>
          <span class="badge badge-neutral font-mono">{{ revisions.length }} revisions</span>
        </div>

        <div v-if="loadError" class="alert-banner" role="alert">
          <BaseIcon name="alert-circle" :size="15" />
          <span class="banner-copy">{{ loadError }}</span>
          <button type="button" class="btn btn-secondary btn-xs" @click="loadRevisions">Retry</button>
        </div>

        <div v-else-if="loadingRevs && revisions.length === 0" class="rev-skeleton" aria-busy="true">
          <USkeleton class="h-10 w-full" />
          <USkeleton class="h-10 w-full" />
        </div>

        <p v-else-if="revisions.length === 0" class="sub-copy">
          No ReplicaSet or ControllerRevision history found for this workload.
        </p>

        <div v-else class="table-scroll-wrapper">
          <table class="operational-table">
            <thead>
              <tr>
                <th scope="col">Rev</th>
                <th scope="col">Resource &amp; Images</th>
                <th scope="col">Change Cause</th>
                <th scope="col">Created</th>
                <th scope="col" class="text-right">Action</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="rev in revisions" :key="rev.revision">
                <td class="font-mono">
                  <div class="rev-num-cell">
                    <span>#{{ rev.revision }}</span>
                    <span v-if="rev.is_current" class="badge badge-teal">Current</span>
                  </div>
                </td>
                <td>
                  <div class="rev-meta-cell">
                    <span class="font-mono font-semibold text-xs">{{ rev.resource_name }}</span>
                    <span v-for="img in rev.images" :key="img" class="sub-copy font-mono truncate">{{ img }}</span>
                  </div>
                </td>
                <td class="text-xs">{{ rev.change_cause || '--' }}</td>
                <td class="font-mono text-xs">{{ formatRelativeTime(rev.created_at) }}</td>
                <td>
                  <div class="row-actions">
                    <button
                      v-if="!rev.is_current && canMutate"
                      type="button"
                      class="btn btn-secondary btn-xs"
                      :data-testid="`k8s-rollout-rollback-btn-${rev.revision}`"
                      :disabled="mutating"
                      @click="handleRollback(rev.revision)"
                    >
                      Rollback
                    </button>
                    <span v-else class="sub-copy">{{ rev.is_current ? 'Active' : '--' }}</span>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>
    </div>

    <template #footer>
      <button type="button" class="btn btn-secondary" :disabled="mutating" @click="emit('close')">
        Close
      </button>
    </template>
  </SlideOverDrawer>
</template>

<style scoped>
.rollout-body { display: flex; flex-direction: column; gap: 14px; min-width: 0; }
.control-card { display: flex; flex-direction: column; gap: 12px; padding: 14px; border-radius: var(--rounded-md); background-color: var(--surface-1); border: 1px solid var(--color-border-subtle); }
.scale-row { display: flex; align-items: flex-end; gap: 12px; flex-wrap: wrap; padding-bottom: 12px; border-bottom: 1px solid var(--color-border-subtle); }
.scale-field { flex: 1; min-width: 240px; }
.stepper-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.replica-input { width: 92px; text-align: center; }
.restart-row { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.restart-copy { display: flex; flex-direction: column; gap: 2px; min-width: 0; flex: 1; }
.four-eyes-box { display: flex; flex-direction: column; gap: 10px; }
.op-selector-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.rev-select { width: 112px; }
.revisions-section { display: flex; flex-direction: column; gap: 10px; min-width: 0; }
.sec-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.rev-skeleton { display: flex; flex-direction: column; gap: 8px; }
.rev-num-cell { display: inline-flex; align-items: center; gap: 6px; }
.rev-meta-cell { display: flex; flex-direction: column; gap: 2px; max-width: 280px; min-width: 0; }
.row-actions { display: inline-flex; align-items: center; justify-content: flex-end; gap: 6px; }
.sub-copy { font-size: 11px; color: var(--text-muted); }
.banner-copy { flex: 1; min-width: 0; }
.notice-banner { display: flex; align-items: center; gap: 8px; padding: 8px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle); font-size: var(--text-caption); color: var(--text-primary); }
</style>
