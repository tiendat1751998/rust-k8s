<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import { buildK8sPodExecApprovalPayload, type WorkloadSummary } from '@/api/workloads';
import { validateOptionalApprovalUuid } from '@/api/approvals';
import { NIL_CLUSTER_UUID } from '@/api/k8sExtended';
import BaseIcon from '@/components/common/BaseIcon.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';

const props = defineProps<{
  open: boolean;
  workload: WorkloadSummary | null;
  container?: string;
  clusterId?: string;
}>();

const emit = defineEmits<{
  close: [];
  confirm: [approvalRequestId?: string];
}>();

const titleId = `ks-exec-title-${useId()}`;
const approvalId = ref('');
const errorMessage = ref<string | null>(null);

const effectiveClusterId = computed(() =>
  props.clusterId && props.clusterId !== 'all' ? props.clusterId : NIL_CLUSTER_UUID,
);

const targetId = computed(() =>
  props.workload ? `${effectiveClusterId.value}:pod:kube-system:${props.workload.name}` : '',
);

const payload = computed(() =>
  props.workload ? buildK8sPodExecApprovalPayload(effectiveClusterId.value, props.container) : null,
);

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && props.open) {
    event.preventDefault();
    emit('close');
  }
}

watch(
  [() => props.open, () => props.workload?.id],
  ([isOpen]) => {
    if (isOpen) {
      approvalId.value = '';
      errorMessage.value = null;
      window.addEventListener('keydown', onKeydown);
    } else {
      window.removeEventListener('keydown', onKeydown);
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  window.removeEventListener('keydown', onKeydown);
});

function handleContinue(): void {
  const err = validateOptionalApprovalUuid(approvalId.value);
  if (err) {
    errorMessage.value = err;
    return;
  }
  emit('confirm', approvalId.value.trim() || undefined);
}
</script>

<template>
  <Teleport to="body">
    <div v-if="open && workload" class="modal-backdrop" @click.self="emit('close')">
      <section class="modal-dialog exec-guard" role="dialog" aria-modal="true" :aria-labelledby="titleId">
        <header class="modal-head">
          <h2 :id="titleId" class="modal-title">Privileged Pod Exec (kube-system)</h2>
          <button type="button" class="btn btn-ghost icon-btn" aria-label="Close privileged exec dialog" @click="emit('close')">
            <BaseIcon name="x" :size="16" />
          </button>
        </header>
        <p class="guard-copy">
          Interactive Exec into <strong class="font-mono">kube-system/{{ workload.name }}</strong>
          requires 4-Eyes peer approval before Step-Up 2FA verification.
        </p>
        <div v-if="errorMessage" class="alert-banner" role="alert">
          <BaseIcon name="alert-circle" :size="15" />
          <span>{{ errorMessage }}</span>
        </div>
        <FourEyesApprovalBar
          v-model="approvalId"
          action-kind="k8s.kube_system.mutate"
          :target-id="targetId"
          :target-label="`kube-system/${workload.name}`"
          :payload="payload"
          mandatory
          input-test-id="k8s-exec-approval-input"
        />
        <footer class="guard-footer">
          <button type="button" class="btn btn-secondary" @click="emit('close')">Cancel</button>
          <button type="button" class="btn btn-primary" data-testid="k8s-exec-continue-btn" @click="handleContinue">
            Continue to 2FA Exec
          </button>
        </footer>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.exec-guard { width: min(520px, 94vw); display: flex; flex-direction: column; gap: 12px; }
.guard-copy { margin: 0; font-size: var(--text-body-sm); color: var(--text-secondary); line-height: 1.5; }
.guard-footer { display: flex; justify-content: flex-end; gap: 8px; padding-top: 8px; border-top: 1px solid var(--color-border-subtle); }
</style>
