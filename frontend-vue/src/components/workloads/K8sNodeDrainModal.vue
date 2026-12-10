<script setup lang="ts">
import { computed, onBeforeUnmount, onUnmounted, ref, useId, watch } from 'vue';
import {
  isFourEyesApprovalRequiredError,
  validateOptionalApprovalUuid,
} from '@/api/approvals';
import {
  ACTION_HOST_DRAIN,
  DEFAULT_K8S_DRAIN_TIMEOUT_SECS,
  DRAIN_POD_DISPOSITION,
  MAX_K8S_DRAIN_GRACE_PERIOD_SECS,
  MAX_K8S_DRAIN_TIMEOUT_SECS,
  MIN_K8S_DRAIN_TIMEOUT_SECS,
  buildK8sNodeDrainApprovalPayload,
  drainK8sNode,
  isConflictError,
  type DrainPodDisposition,
  type K8sNodeDrainResponse,
} from '@/api/k8sOps';
import type { K8sExplorerItemDto } from '@/api/workloads';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import { isAbortError } from '@/utils/format';

const props = withDefaults(
  defineProps<{
    open: boolean;
    node: K8sExplorerItemDto | null;
    clusterId?: string;
    requireFourEyes?: boolean;
  }>(),
  {
    clusterId: 'all',
    requireFourEyes: false,
  },
);

const emit = defineEmits<{
  close: [];
  drained: [message: string];
}>();

const app = useAppStore();
const auth = useAuthStore();
const uid = useId();
const titleId = `k8s-drain-title-${uid}`;
const emptyDirId = `k8s-drain-ed-${uid}`;
const standaloneId = `k8s-drain-sa-${uid}`;
const graceId = `k8s-drain-grace-${uid}`;
const timeoutId = `k8s-drain-timeout-${uid}`;

const ignoreEmptyDir = ref(false);
const forceDeleteStandalone = ref(false);
const gracePeriodRaw = ref('');
const timeoutSecs = ref(DEFAULT_K8S_DRAIN_TIMEOUT_SECS);

const previewing = ref(false);
const draining = ref(false);
const previewResult = ref<K8sNodeDrainResponse | null>(null);
const execResult = ref<K8sNodeDrainResponse | null>(null);
const errorMessage = ref<string | null>(null);
const conflictMessage = ref<string | null>(null);
const approvalRequestId = ref('');
const serverRequiresFourEyes = ref(false);

let previewController: AbortController | null = null;
let previewEpoch = 0;
let drainEpoch = 0;
let awaitingStepUp = false;

const nodeName = computed(() => props.node?.name?.trim() || '');
const resolvedClusterId = computed(() => {
  if (props.node?.cluster_id?.trim()) return props.node.cluster_id.trim();
  if (props.clusterId && props.clusterId !== 'all') return props.clusterId.trim();
  return '';
});

const parsedGracePeriod = computed<number | null>(() => {
  const trimmed = gracePeriodRaw.value.trim();
  if (!trimmed) return null;
  const n = Number(trimmed);
  if (!Number.isFinite(n)) return null;
  return Math.max(0, Math.min(MAX_K8S_DRAIN_GRACE_PERIOD_SECS, Math.round(n)));
});

const clampedTimeoutSecs = computed(() => {
  const n = Number(timeoutSecs.value);
  if (!Number.isFinite(n)) return DEFAULT_K8S_DRAIN_TIMEOUT_SECS;
  return Math.max(MIN_K8S_DRAIN_TIMEOUT_SECS, Math.min(MAX_K8S_DRAIN_TIMEOUT_SECS, Math.round(n)));
});

const activeResult = computed(() => execResult.value ?? previewResult.value);
const isBusy = computed(() => previewing.value || draining.value);

const blockerCount = computed(() =>
  (previewResult.value?.pods ?? []).filter(
    (p) =>
      p.disposition === DRAIN_POD_DISPOSITION.BLOCKED_EMPTY_DIR ||
      p.disposition === DRAIN_POD_DISPOSITION.BLOCKED_STANDALONE,
  ).length,
);

const drainApprovalPayload = computed(() =>
  nodeName.value
    ? buildK8sNodeDrainApprovalPayload({
        clusterId: resolvedClusterId.value || null,
        nodeName: nodeName.value,
        ignoreEmptyDir: ignoreEmptyDir.value,
        forceDeleteStandalone: forceDeleteStandalone.value,
        gracePeriodSecs: parsedGracePeriod.value,
        timeoutSecs: clampedTimeoutSecs.value,
      })
    : null,
);

function dispositionBadgeClass(disp: DrainPodDisposition): string {
  if (disp === DRAIN_POD_DISPOSITION.EVICTED || disp === DRAIN_POD_DISPOSITION.ALREADY_GONE) {
    return 'badge-teal';
  }
  if (disp === DRAIN_POD_DISPOSITION.EVICT) return 'badge-k8s';
  if (
    disp === DRAIN_POD_DISPOSITION.BLOCKED_EMPTY_DIR ||
    disp === DRAIN_POD_DISPOSITION.BLOCKED_STANDALONE ||
    disp === DRAIN_POD_DISPOSITION.PDB_BLOCKED
  ) {
    return 'badge-amber';
  }
  if (disp === DRAIN_POD_DISPOSITION.FAILED) return 'badge-rose';
  return 'badge-neutral';
}

function cancelPendingStepUp(): void {
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
}

function abortPreview(): void {
  previewEpoch += 1;
  previewController?.abort();
  previewController = null;
  previewing.value = false;
}

function resetState(): void {
  abortPreview();
  drainEpoch += 1;
  cancelPendingStepUp();
  ignoreEmptyDir.value = false;
  forceDeleteStandalone.value = false;
  gracePeriodRaw.value = '';
  timeoutSecs.value = DEFAULT_K8S_DRAIN_TIMEOUT_SECS;
  draining.value = false;
  previewResult.value = null;
  execResult.value = null;
  errorMessage.value = null;
  conflictMessage.value = null;
  approvalRequestId.value = '';
  serverRequiresFourEyes.value = false;
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && props.open && !isBusy.value && !app.stepUpPrompt) {
    event.preventDefault();
    emit('close');
  }
}

async function runDryRunPreview(): Promise<void> {
  if (!auth.isAdmin) return;
  if (!nodeName.value || isBusy.value) return;
  previewController?.abort();
  const ctrl = new AbortController();
  previewController = ctrl;
  const myEpoch = ++previewEpoch;
  const wsAtStart = auth.workspaceId;
  const targetNode = nodeName.value;
  const isPreviewCurrent = (): boolean =>
    myEpoch === previewEpoch &&
    !ctrl.signal.aborted &&
    props.open &&
    auth.workspaceId === wsAtStart &&
    nodeName.value === targetNode;

  previewing.value = true;
  errorMessage.value = null;
  conflictMessage.value = null;

  try {
    const res = await drainK8sNode(
      targetNode,
      {
        cluster_id: resolvedClusterId.value || undefined,
        dry_run: true,
        ignore_empty_dir: ignoreEmptyDir.value,
        force_delete_standalone: forceDeleteStandalone.value,
        grace_period_secs: parsedGracePeriod.value,
        timeout_secs: clampedTimeoutSecs.value,
      },
      undefined,
      { signal: ctrl.signal },
    );
    if (!isPreviewCurrent()) return;
    previewResult.value = res.data;
    execResult.value = null;
  } catch (err) {
    if (isAbortError(err) || !isPreviewCurrent()) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to preview node drain plan.';
  } finally {
    if (myEpoch === previewEpoch) {
      previewing.value = false;
      if (previewController === ctrl) previewController = null;
    }
  }
}

async function executeDrain(): Promise<void> {
  if (!auth.isAdmin) return;
  if (!nodeName.value || isBusy.value) return;
  const aprErr = validateOptionalApprovalUuid(approvalRequestId.value);
  if (aprErr) {
    errorMessage.value = aprErr;
    return;
  }
  abortPreview();
  const myDrainEpoch = ++drainEpoch;
  const wsAtStart = auth.workspaceId;
  const targetNode = nodeName.value;
  const isDrainCurrent = (): boolean =>
    myDrainEpoch === drainEpoch &&
    props.open &&
    auth.workspaceId === wsAtStart &&
    nodeName.value === targetNode;

  draining.value = true;
  errorMessage.value = null;
  conflictMessage.value = null;

  try {
    awaitingStepUp = true;
    let token: string | null = null;
    try {
      token = await app.requestStepUp({
        actionSummary: `Drain Kubernetes Node (${targetNode})`,
        resourceId: targetNode,
        action: ACTION_HOST_DRAIN,
        targetId: targetNode,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!token || !isDrainCurrent()) return;

    const res = await drainK8sNode(
      targetNode,
      {
        cluster_id: resolvedClusterId.value || undefined,
        dry_run: false,
        ignore_empty_dir: ignoreEmptyDir.value,
        force_delete_standalone: forceDeleteStandalone.value,
        grace_period_secs: parsedGracePeriod.value,
        timeout_secs: clampedTimeoutSecs.value,
      },
      token,
      { approvalRequestId: approvalRequestId.value.trim() || undefined },
    );
    if (!isDrainCurrent()) return;
    execResult.value = res.data;
    approvalRequestId.value = '';
    serverRequiresFourEyes.value = false;
    emit(
      'drained',
      `Drained node "${targetNode}": ${res.data.evicted_count} evicted, ${res.data.skipped_count} skipped${res.data.pdb_blocked_count > 0 ? `, ${res.data.pdb_blocked_count} PDB-blocked` : ''}.`,
    );
  } catch (err) {
    if (!isDrainCurrent()) return;
    if (isConflictError(err)) {
      conflictMessage.value =
        err instanceof Error ? err.message : 'Another drain is currently active for this node (409).';
    } else {
      if (isFourEyesApprovalRequiredError(err)) {
        serverRequiresFourEyes.value = true;
      }
      errorMessage.value = err instanceof Error ? err.message : 'Node drain execution failed.';
    }
  } finally {
    if (myDrainEpoch === drainEpoch) {
      draining.value = false;
    }
  }
}

watch(
  [() => props.open, () => props.node?.name],
  ([isOpen]) => {
    if (isOpen) {
      resetState();
      window.addEventListener('keydown', onKeydown);
    } else {
      window.removeEventListener('keydown', onKeydown);
      resetState();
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
  window.removeEventListener('keydown', onKeydown);
  resetState();
});

onUnmounted(() => {
  window.removeEventListener('keydown', onKeydown);
  resetState();
});
</script>

<template>
  <Teleport to="body">
    <div v-if="open && node" class="modal-backdrop" @click.self="!isBusy && emit('close')">
      <section class="modal-dialog drain-dialog" role="dialog" aria-modal="true" :aria-labelledby="titleId" data-testid="k8s-node-drain-modal">
        <header class="modal-head">
          <div class="head-meta">
            <h2 :id="titleId" class="modal-title">Drain Kubernetes Node</h2>
            <span class="sub-copy font-mono">{{ nodeName }} · PDB-respecting eviction with PG16 distributed lease</span>
          </div>
          <button
            type="button"
            class="btn btn-ghost icon-btn"
            aria-label="Close drain modal"
            :disabled="isBusy"
            @click="emit('close')"
          >
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <div v-if="errorMessage" class="alert-banner" role="alert" data-testid="k8s-drain-error-banner">
          <BaseIcon name="alert-circle" :size="15" />
          <span class="banner-copy">{{ errorMessage }}</span>
        </div>

        <div v-if="conflictMessage" class="conflict-banner" role="alert" data-testid="k8s-drain-conflict-banner">
          <BaseIcon name="alert-triangle" :size="15" />
          <span class="banner-copy">{{ conflictMessage }}</span>
        </div>

        <div class="drain-controls">
          <label :for="emptyDirId" class="check-row">
            <input
              :id="emptyDirId"
              v-model="ignoreEmptyDir"
              type="checkbox"
              class="ui-switch"
              data-testid="k8s-drain-ignore-emptydir"
              :disabled="isBusy"
            />
            <span>Ignore <code>emptyDir</code> local storage volumes</span>
          </label>
          <label :for="standaloneId" class="check-row">
            <input
              :id="standaloneId"
              v-model="forceDeleteStandalone"
              type="checkbox"
              class="ui-switch"
              data-testid="k8s-drain-force-standalone"
              :disabled="isBusy"
            />
            <span>Force-evict standalone Pods without controller ownerReferences</span>
          </label>
          <div class="num-grid">
            <div class="field-group">
              <label :for="graceId" class="field-label">Grace Period (0–{{ MAX_K8S_DRAIN_GRACE_PERIOD_SECS }}s, optional)</label>
              <input
                :id="graceId"
                v-model="gracePeriodRaw"
                type="number"
                min="0"
                :max="MAX_K8S_DRAIN_GRACE_PERIOD_SECS"
                placeholder="Pod default"
                class="input input-sm font-mono"
                data-testid="k8s-drain-grace-input"
                :disabled="isBusy"
              />
            </div>
            <div class="field-group">
              <label :for="timeoutId" class="field-label">Drain Timeout ({{ MIN_K8S_DRAIN_TIMEOUT_SECS }}–{{ MAX_K8S_DRAIN_TIMEOUT_SECS }}s)</label>
              <input
                :id="timeoutId"
                v-model.number="timeoutSecs"
                type="number"
                :min="MIN_K8S_DRAIN_TIMEOUT_SECS"
                :max="MAX_K8S_DRAIN_TIMEOUT_SECS"
                class="input input-sm font-mono"
                data-testid="k8s-drain-timeout-input"
                :disabled="isBusy"
              />
            </div>
          </div>
        </div>

        <!-- Dry-Run Plan or Post-Drain Summary -->
        <section v-if="activeResult" class="result-section" data-testid="k8s-drain-result-panel">
          <div class="summary-badges">
            <span class="badge" :class="activeResult.dry_run ? 'badge-k8s' : 'badge-teal'">
              {{ activeResult.dry_run ? 'Dry-Run Plan Preview' : 'Drain Executed' }}
            </span>
            <span v-if="activeResult.cordoned" class="badge badge-amber">Cordoned</span>
            <span class="badge badge-teal font-mono">Evicted: {{ activeResult.evicted_count }}</span>
            <span class="badge badge-neutral font-mono">Skipped: {{ activeResult.skipped_count }}</span>
            <span v-if="activeResult.pdb_blocked_count > 0" class="badge badge-amber font-mono">
              PDB Blocked: {{ activeResult.pdb_blocked_count }}
            </span>
            <span v-if="activeResult.failed_count > 0" class="badge badge-rose font-mono">
              Failed: {{ activeResult.failed_count }}
            </span>
            <span v-if="activeResult.timed_out" class="badge badge-rose">Timed Out</span>
          </div>

          <p v-if="activeResult.dry_run && blockerCount > 0" class="blocker-hint">
            {{ blockerCount }} pod(s) are blocked by emptyDir or standalone safety checks. Enable the matching override flag above or remove those pods first.
          </p>

          <div v-if="activeResult.pods.length === 0" class="sub-copy">
            No scheduled pods found on this node.
          </div>
          <div v-else class="table-scroll-wrapper drain-table-wrap">
            <table class="operational-table">
              <thead>
                <tr>
                  <th scope="col">Pod</th>
                  <th scope="col">Disposition</th>
                  <th scope="col">Reason</th>
                  <th scope="col" class="text-right">Attempts</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="pod in activeResult.pods" :key="`${pod.namespace}:${pod.name}`">
                  <td class="font-mono text-xs">{{ pod.namespace }}/{{ pod.name }}</td>
                  <td>
                    <span class="badge font-mono" :class="dispositionBadgeClass(pod.disposition)">
                      {{ pod.disposition }}
                    </span>
                  </td>
                  <td class="text-xs">{{ pod.reason || '--' }}</td>
                  <td class="text-right font-mono text-xs">{{ pod.attempts }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>

        <FourEyesApprovalBar
          v-if="auth.isAdmin && (requireFourEyes || serverRequiresFourEyes)"
          v-model="approvalRequestId"
          :action-kind="ACTION_HOST_DRAIN"
          :target-id="nodeName"
          :target-label="nodeName"
          :payload="drainApprovalPayload"
          :mandatory="requireFourEyes || serverRequiresFourEyes"
          input-test-id="k8s-drain-approval-input"
          queue-btn-test-id="k8s-drain-request-approval-btn"
          :disabled="isBusy"
        />

        <footer class="modal-footer">
          <button type="button" class="btn btn-secondary" :disabled="isBusy" @click="emit('close')">
            Close
          </button>
          <button
            v-if="auth.isAdmin"
            type="button"
            class="btn btn-secondary"
            data-testid="k8s-drain-preview-btn"
            :disabled="isBusy"
            @click="runDryRunPreview"
          >
            <span v-if="previewing" class="spinner" aria-hidden="true" />
            <span>{{ previewing ? 'Analyzing...' : 'Preview Plan (Dry-Run)' }}</span>
          </button>
          <button
            v-if="auth.isAdmin"
            type="button"
            class="btn btn-danger"
            data-testid="k8s-drain-execute-btn"
            :disabled="isBusy"
            @click="executeDrain"
          >
            <span v-if="draining" class="spinner" aria-hidden="true" />
            <span>{{ draining ? 'Draining...' : 'Execute Drain' }}</span>
          </button>
        </footer>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.drain-dialog { width: min(760px, 95vw); max-height: 90vh; overflow-y: auto; display: flex; flex-direction: column; gap: 14px; }
.modal-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; }
.head-meta { display: flex; flex-direction: column; gap: 2px; min-width: 0; flex: 1; }
.modal-title { margin: 0; font-size: var(--text-title-sm); font-weight: 600; }
.sub-copy { font-size: 11px; color: var(--text-muted); }
.banner-copy { flex: 1; min-width: 0; }
.conflict-banner { display: flex; align-items: center; gap: 10px; padding: 10px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border); color: var(--color-status-warning); font-size: var(--text-caption); }
.drain-controls { display: flex; flex-direction: column; gap: 10px; padding: 12px; border-radius: var(--rounded-md); background-color: var(--surface-1); border: 1px solid var(--color-border-subtle); }
.check-row { display: inline-flex; align-items: center; gap: 8px; font-size: var(--text-caption); color: var(--text-secondary); cursor: pointer; }
.num-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
.result-section { display: flex; flex-direction: column; gap: 10px; padding: 12px; border-radius: var(--rounded-md); background-color: var(--surface-1); border: 1px solid var(--color-border-subtle); }
.summary-badges { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.blocker-hint { margin: 0; font-size: var(--text-caption); color: var(--color-status-warning); }
.drain-table-wrap { max-height: 240px; overflow-y: auto; }
.modal-footer { display: flex; justify-content: flex-end; gap: 8px; flex-wrap: wrap; padding-top: 10px; border-top: 1px solid var(--color-border-subtle); }
@media (max-width: 767.98px) {
  .num-grid { grid-template-columns: minmax(0, 1fr); }
}
</style>
