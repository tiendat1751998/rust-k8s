<script setup lang="ts">
import { computed, onBeforeUnmount, ref, useId, watch } from 'vue';
import {
  buildDockerContainerRemovePayload,
  dockerCompositeContainerId,
  extractRawWorkloadId,
  removeDockerContainer,
  type WorkloadSummary,
} from '@/api/workloads';
import { isFourEyesApprovalRequiredError, validateOptionalApprovalUuid } from '@/api/approvals';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';

const props = defineProps<{
  open: boolean;
  workload: WorkloadSummary | null;
  requireFourEyes: boolean;
}>();

const emit = defineEmits<{
  close: [];
  removed: [name: string];
}>();

const app = useAppStore();
const auth = useAuthStore();
const titleId = `rm-ctr-title-${useId()}`;
const forceRemove = ref(false);
const approvalId = ref('');
const serverRequiresFourEyes = ref(false);
const submitting = ref(false);
const errorMessage = ref<string | null>(null);
let awaitingStepUp = false;

const showFourEyes = computed(() => props.requireFourEyes || serverRequiresFourEyes.value);

function cancelPendingStepUp(): void {
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
}

const compositeId = computed(() =>
  props.workload ? dockerCompositeContainerId(props.workload) : '',
);

const approvalPayload = computed(() =>
  props.workload
    ? buildDockerContainerRemovePayload(
        props.workload.node_id ?? '',
        extractRawWorkloadId(props.workload),
        forceRemove.value,
      )
    : null,
);

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && props.open && !submitting.value && !app.stepUpPrompt) {
    event.preventDefault();
    emit('close');
  }
}

watch(
  [() => props.open, () => props.workload?.id],
  ([isOpen]) => {
    if (isOpen) {
      forceRemove.value = false;
      approvalId.value = '';
      serverRequiresFourEyes.value = false;
      errorMessage.value = null;
      window.addEventListener('keydown', onKeydown);
    } else {
      window.removeEventListener('keydown', onKeydown);
      cancelPendingStepUp();
    }
  },
  { immediate: true },
);

watch(
  () => auth.workspaceId,
  () => {
    cancelPendingStepUp();
    serverRequiresFourEyes.value = false;
  },
);

onBeforeUnmount(() => {
  window.removeEventListener('keydown', onKeydown);
  cancelPendingStepUp();
});

async function submitRemove(): Promise<void> {
  if (!props.workload || submitting.value) return;
  const target = props.workload;
  const approvalErr = validateOptionalApprovalUuid(approvalId.value);
  if (approvalErr) {
    errorMessage.value = approvalErr;
    return;
  }
  const targetComposite = dockerCompositeContainerId(target);
  submitting.value = true;
  errorMessage.value = null;
  try {
    awaitingStepUp = true;
    let token: string | null = null;
    try {
      token = await app.requestStepUp({
        actionSummary: `Remove Docker Container (${target.name})`,
        resourceId: targetComposite,
        action: 'docker.container.remove',
        targetId: targetComposite,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!token) return;
    await removeDockerContainer(targetComposite, {
      force: forceRemove.value,
      stepUpToken: token,
      approvalRequestId: approvalId.value.trim() || undefined,
    });
    emit('removed', target.name);
    emit('close');
  } catch (err) {
    if (isFourEyesApprovalRequiredError(err)) {
      serverRequiresFourEyes.value = true;
    }
    errorMessage.value = err instanceof Error ? err.message : 'Failed to remove container.';
  } finally {
    submitting.value = false;
  }
}
</script>

<template>
  <Teleport to="body">
    <div v-if="open && workload" class="modal-backdrop" @click.self="!submitting && emit('close')">
      <section class="modal-dialog rm-dialog" role="dialog" aria-modal="true" :aria-labelledby="titleId">
        <header class="modal-head">
          <h2 :id="titleId" class="modal-title">Remove Container</h2>
          <button
            type="button"
            class="btn btn-ghost icon-btn"
            aria-label="Close remove container dialog"
            :disabled="submitting"
            @click="!submitting && emit('close')"
          >
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <p class="rm-copy">
          Remove <strong class="font-mono">{{ workload.name }}</strong> from {{ workload.node_name || 'Docker host' }}?
          Requires Admin Step-Up 2FA{{ showFourEyes ? ' and 4-Eyes peer approval' : '' }}.
        </p>

        <label class="force-check">
          <input v-model="forceRemove" type="checkbox" :disabled="submitting" />
          <span>Force remove if container is currently running</span>
        </label>

        <div v-if="errorMessage" class="alert-banner" role="alert">
          <BaseIcon name="alert-circle" :size="15" />
          <span>{{ errorMessage }}</span>
        </div>

        <FourEyesApprovalBar
          v-if="showFourEyes"
          v-model="approvalId"
          action-kind="docker.container.remove"
          :target-id="compositeId"
          :target-label="workload.name"
          :payload="approvalPayload"
          :mandatory="showFourEyes"
          input-test-id="docker-remove-approval-input"
          :disabled="submitting"
        />

        <footer class="rm-footer">
          <button type="button" class="btn btn-secondary" :disabled="submitting" @click="emit('close')">Cancel</button>
          <button
            type="button"
            class="btn btn-danger"
            data-testid="docker-remove-confirm-btn"
            :disabled="submitting"
            @click="submitRemove"
          >
            <span v-if="submitting" class="spinner" aria-hidden="true" />
            <span>Confirm Remove</span>
          </button>
        </footer>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.rm-dialog { width: min(520px, 94vw); display: flex; flex-direction: column; gap: 12px; }
.rm-copy { margin: 0; font-size: var(--text-body-sm); color: var(--text-secondary); line-height: 1.5; }
.force-check { display: inline-flex; align-items: center; gap: 8px; font-size: var(--text-caption); color: var(--text-secondary); }
.rm-footer { display: flex; justify-content: flex-end; gap: 8px; padding-top: 8px; border-top: 1px solid var(--color-border-subtle); }
</style>
