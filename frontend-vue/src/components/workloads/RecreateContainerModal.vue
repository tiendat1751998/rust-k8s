<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import { ApiError } from '@/api/client';
import {
  isFourEyesApprovalRequiredError,
  validateOptionalApprovalUuid,
} from '@/api/approvals';
import {
  ACTION_DOCKER_CONTAINER_BIND_MOUNT,
  DEFAULT_CONTAINER_STOP_TIMEOUT_SECS,
  MAX_CONTAINER_STOP_TIMEOUT_SECS,
  buildRecreateContainerBindApprovalPayload,
  extractRecreateResultFromDetails,
  recreateDockerContainer,
  type RecreateContainerResult,
} from '@/api/dockerOps';
import type { ContainerRegistryDto } from '@/api/registries';
import {
  dockerCompositeContainerId,
  extractRawWorkloadId,
  type WorkloadSummary,
} from '@/api/workloads';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import { isAbortError } from '@/utils/format';

const props = withDefaults(
  defineProps<{
    open: boolean;
    workload: WorkloadSummary | null;
    registries: ContainerRegistryDto[];
    requireFourEyes?: boolean;
  }>(),
  { requireFourEyes: false },
);

const emit = defineEmits<{
  close: [];
  recreated: [result: RecreateContainerResult];
}>();

const app = useAppStore();
const auth = useAuthStore();
const uid = useId();
const titleId = `recreate-ctr-title-${uid}`;
const imageIdAttr = `recreate-ctr-image-${uid}`;
const pullIdAttr = `recreate-ctr-pull-${uid}`;
const timeoutIdAttr = `recreate-ctr-timeout-${uid}`;
const regIdAttr = `recreate-ctr-reg-${uid}`;
const bindsIdAttr = `recreate-ctr-binds-${uid}`;

const newImage = ref('');
const pullImage = ref(true);
const stopTimeoutSecs = ref(String(DEFAULT_CONTAINER_STOP_TIMEOUT_SECS));
const registryId = ref('');
const allowBindMounts = ref(false);
const approvalRequestId = ref('');
const serverRequiresFourEyes = ref(false);
const submitting = ref(false);
const errorMessage = ref<string | null>(null);
const resultSummary = ref<RecreateContainerResult | null>(null);

let controller: AbortController | null = null;
let awaitingStepUp = false;

const rawContainerId = computed(() => (props.workload ? extractRawWorkloadId(props.workload) : ''));
const compositeId = computed(() =>
  props.workload ? dockerCompositeContainerId(props.workload) : '',
);
const showFourEyes = computed(
  () => allowBindMounts.value && (props.requireFourEyes || serverRequiresFourEyes.value),
);

const parsedTimeoutSecs = computed(() => {
  const parsed = Number.parseInt(String(stopTimeoutSecs.value ?? '').trim(), 10);
  if (!Number.isInteger(parsed)) return DEFAULT_CONTAINER_STOP_TIMEOUT_SECS;
  return Math.max(1, Math.min(MAX_CONTAINER_STOP_TIMEOUT_SECS, parsed));
});

const approvalPayload = computed<Record<string, unknown> | null>(() => {
  if (!props.workload || !allowBindMounts.value) return null;
  return buildRecreateContainerBindApprovalPayload({
    nodeId: props.workload.node_id ?? '',
    containerId: rawContainerId.value,
    newImage: newImage.value.trim() || null,
    pullImage: pullImage.value,
    stopTimeoutSecs: parsedTimeoutSecs.value,
    registryId: registryId.value || null,
    allowBindMounts: true,
  });
});

function cancelStepUpIfWaiting(): void {
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
}

async function handleSubmit(): Promise<void> {
  if (!props.workload || submitting.value) return;
  if (allowBindMounts.value && !auth.isAdmin) {
    errorMessage.value = 'Admin role is required to recreate containers with host bind mounts.';
    return;
  }
  const approvalErr = allowBindMounts.value
    ? validateOptionalApprovalUuid(approvalRequestId.value)
    : null;
  if (approvalErr) {
    errorMessage.value = approvalErr;
    return;
  }

  submitting.value = true;
  errorMessage.value = null;
  resultSummary.value = null;
  controller?.abort();
  const ctrl = new AbortController();
  controller = ctrl;

  try {
    let stepUpToken: string | undefined;
    if (allowBindMounts.value && !auth.canUseSoloStepUp) {
      awaitingStepUp = true;
      try {
        const tok = await app.requestStepUp({
          actionSummary: `Recreate Container with Bind Mounts (${props.workload.name})`,
          resourceId: compositeId.value,
          action: ACTION_DOCKER_CONTAINER_BIND_MOUNT,
          targetId: compositeId.value,
        });
        if (!tok) return;
        stepUpToken = tok;
      } finally {
        awaitingStepUp = false;
      }
    }

    const res = await recreateDockerContainer(
      compositeId.value,
      {
        new_image: newImage.value.trim() || null,
        pull_image: pullImage.value,
        stop_timeout_secs: parsedTimeoutSecs.value,
        registry_id: registryId.value || null,
        allow_bind_mounts: allowBindMounts.value,
      },
      stepUpToken,
      {
        approvalRequestId: allowBindMounts.value
          ? approvalRequestId.value.trim() || undefined
          : undefined,
        signal: ctrl.signal,
      },
    );
    if (ctrl.signal.aborted) return;
    resultSummary.value = res.data;
    emit('recreated', res.data);
  } catch (err) {
    if (isAbortError(err)) return;
    if (isFourEyesApprovalRequiredError(err)) {
      serverRequiresFourEyes.value = true;
    }
    if (err instanceof ApiError && err.details) {
      const diag = extractRecreateResultFromDetails(err.details);
      if (diag) {
        resultSummary.value = diag;
      }
    }
    errorMessage.value = err instanceof Error ? err.message : 'Failed to recreate container.';
  } finally {
    if (controller === ctrl) {
      controller = null;
      submitting.value = false;
    }
  }
}

function handleClose(): void {
  if (submitting.value) return;
  controller?.abort();
  cancelStepUpIfWaiting();
  emit('close');
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && props.open && !submitting.value && !app.stepUpPrompt) {
    event.preventDefault();
    handleClose();
  }
}

watch(
  [() => props.open, () => props.workload?.id],
  ([isOpen]) => {
    if (isOpen && props.workload) {
      newImage.value = props.workload.image ?? '';
      pullImage.value = true;
      stopTimeoutSecs.value = String(DEFAULT_CONTAINER_STOP_TIMEOUT_SECS);
      registryId.value = '';
      allowBindMounts.value = false;
      approvalRequestId.value = '';
      serverRequiresFourEyes.value = false;
      errorMessage.value = null;
      resultSummary.value = null;
      window.addEventListener('keydown', onKeydown);
    } else {
      window.removeEventListener('keydown', onKeydown);
      controller?.abort();
      cancelStepUpIfWaiting();
    }
  },
  { immediate: true },
);

watch(
  () => auth.workspaceId,
  () => {
    controller?.abort();
    cancelStepUpIfWaiting();
  },
);

onUnmounted(() => {
  window.removeEventListener('keydown', onKeydown);
  controller?.abort();
  cancelStepUpIfWaiting();
});
</script>

<template>
  <Teleport to="body">
    <div
      v-if="open && workload"
      class="modal-backdrop z-100"
      data-testid="recreate-container-modal"
      @click.self="handleClose"
    >
      <section class="modal-dialog recreate-dialog" role="dialog" aria-modal="true" :aria-labelledby="titleId">
        <header class="modal-head">
          <div class="head-meta">
            <h2 :id="titleId" class="modal-title">Recreate Container · {{ workload.name }}</h2>
            <span class="sub-copy font-mono">
              {{ workload.node_name || workload.node_id || 'Docker host' }} · current: {{ workload.image || '--' }}
            </span>
          </div>
          <button
            type="button"
            class="btn btn-ghost icon-btn"
            aria-label="Close recreate container dialog"
            :disabled="submitting"
            @click="handleClose"
          >
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <div v-if="errorMessage" class="alert-banner" role="alert" data-testid="recreate-ctr-error">
          <BaseIcon name="alert-circle" :size="15" />
          <span>{{ errorMessage }}</span>
        </div>

        <section
          v-if="resultSummary"
          class="summary-card"
          data-testid="recreate-summary-card"
          role="status"
        >
          <div class="summary-head">
            <span
              class="badge font-mono"
              :class="resultSummary.recreated ? 'badge-teal' : 'badge-amber'"
            >
              {{ resultSummary.recreated ? 'Recreated' : resultSummary.rolled_back ? 'Rolled Back' : 'Failed' }}
            </span>
            <span class="font-mono sub-copy">{{ resultSummary.image }}</span>
          </div>
          <dl class="summary-kv font-mono">
            <div><dt>Old ID</dt><dd>{{ resultSummary.old_container_id }}</dd></div>
            <div><dt>New ID</dt><dd>{{ resultSummary.new_container_id ?? '--' }}</dd></div>
            <div><dt>Was Running</dt><dd>{{ resultSummary.was_running ? 'yes' : 'no' }}</dd></div>
          </dl>
          <p v-if="resultSummary.failure_reason" class="warn-copy">{{ resultSummary.failure_reason }}</p>
          <p v-if="resultSummary.rollback_error" class="warn-copy">{{ resultSummary.rollback_error }}</p>
          <ul v-if="(resultSummary.warnings ?? []).length > 0" class="warn-list font-mono">
            <li v-for="(w, idx) in resultSummary.warnings" :key="idx">{{ w }}</li>
          </ul>
        </section>

        <form class="recreate-form" data-testid="recreate-ctr-form" @submit.prevent="handleSubmit">
          <div class="field-group">
            <label :for="imageIdAttr" class="field-label">Target Image Tag</label>
            <input
              :id="imageIdAttr"
              v-model="newImage"
              type="text"
              class="input font-mono"
              placeholder="Leave unchanged to recreate on current tag"
              data-testid="recreate-new-image-input"
              :disabled="submitting"
            />
          </div>

          <div class="grid-two">
            <div class="field-group">
              <label :for="regIdAttr" class="field-label">Private Registry (Optional)</label>
              <select
                :id="regIdAttr"
                v-model="registryId"
                class="select"
                data-testid="recreate-registry-select"
                :disabled="submitting"
              >
                <option value="">Public / Anonymous</option>
                <option v-for="r in registries" :key="r.id" :value="r.id">
                  {{ r.name }} ({{ r.server_address }})
                </option>
              </select>
            </div>
            <div class="field-group">
              <label :for="timeoutIdAttr" class="field-label">Graceful Stop Timeout (secs)</label>
              <input
                :id="timeoutIdAttr"
                v-model="stopTimeoutSecs"
                type="number"
                min="1"
                :max="MAX_CONTAINER_STOP_TIMEOUT_SECS"
                class="input font-mono"
                data-testid="recreate-stop-timeout-input"
                :disabled="submitting"
              />
            </div>
          </div>

          <label :for="pullIdAttr" class="check-row">
            <input
              :id="pullIdAttr"
              v-model="pullImage"
              type="checkbox"
              class="ui-switch"
              data-testid="recreate-pull-image-checkbox"
              :disabled="submitting"
            />
            <span>Pull latest image before stopping the existing container</span>
          </label>

          <label :for="bindsIdAttr" class="check-row">
            <input
              :id="bindsIdAttr"
              v-model="allowBindMounts"
              type="checkbox"
              class="ui-switch"
              data-testid="recreate-allow-binds-checkbox"
              :disabled="submitting"
            />
            <span>Allow existing host bind mounts during recreate (Admin required)</span>
          </label>

          <div v-if="allowBindMounts" class="warn-banner" role="status">
            <BaseIcon name="shield" :size="15" />
            <span>
              Recreating containers with host bind mounts requires <code>allow_bind_mounts: true</code> and Admin authorization.
              Automatic backup-and-rollback restores the previous container if startup fails.
            </span>
          </div>

          <FourEyesApprovalBar
            v-if="showFourEyes"
            v-model="approvalRequestId"
            :action-kind="ACTION_DOCKER_CONTAINER_BIND_MOUNT"
            :target-id="compositeId"
            :target-label="workload.name"
            :payload="approvalPayload"
            :mandatory="showFourEyes"
            input-test-id="recreate-approval-input"
            :disabled="submitting"
          />

          <footer class="modal-actions">
            <button type="button" class="btn btn-secondary" :disabled="submitting" @click="handleClose">
              Close
            </button>
            <button
              type="submit"
              class="btn btn-primary"
              data-testid="recreate-ctr-submit-btn"
              :disabled="submitting"
            >
              <span v-if="submitting" class="spinner" aria-hidden="true" />
              <span>{{ submitting ? 'Recreating...' : 'Pull & Recreate' }}</span>
            </button>
          </footer>
        </form>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.recreate-dialog { width: min(580px, 95vw); max-height: 90vh; overflow-y: auto; display: flex; flex-direction: column; gap: 12px; }
.modal-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; }
.head-meta { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; }
.sub-copy { font-size: 11px; color: var(--text-muted); overflow-wrap: anywhere; }
.recreate-form { display: flex; flex-direction: column; gap: 12px; }
.grid-two { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
.check-row { display: inline-flex; align-items: center; gap: 8px; font-size: var(--text-caption); color: var(--text-secondary); cursor: pointer; }
.warn-banner { display: flex; align-items: flex-start; gap: 8px; padding: 8px 10px; border-radius: var(--rounded-md); background-color: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border); color: var(--color-status-warning); font-size: var(--text-caption); }
.summary-card { display: flex; flex-direction: column; gap: 8px; padding: 10px 12px; border-radius: var(--rounded-md); background-color: var(--surface-1); border: 1px solid var(--color-border-strong); }
.summary-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.summary-kv { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 8px; margin: 0; font-size: 11px; }
.summary-kv dt { color: var(--text-muted); }
.summary-kv dd { margin: 2px 0 0; color: var(--text-primary); word-break: break-all; }
.warn-copy { margin: 0; font-size: var(--text-caption); color: var(--color-status-warning); }
.warn-list { margin: 0; padding-left: 16px; font-size: 11px; color: var(--color-status-warning); }
.modal-actions { display: flex; justify-content: flex-end; gap: 8px; padding-top: 10px; border-top: 1px solid var(--color-border-subtle); }
@media (max-width: 639.98px) {
  .grid-two, .summary-kv { grid-template-columns: minmax(0, 1fr); }
}
</style>
