<script setup lang="ts">
import { computed, onBeforeUnmount, ref, useId, watch } from 'vue';
import {
  buildK8sDeleteApprovalPayload,
  buildK8sDeleteTargetId,
  buildK8sNodeCordonApprovalPayload,
  cordonK8sNode,
  deleteK8sExplorerResource,
  isClusterScopedExplorerKind,
  isElevatedK8sDelete,
  K8S_EXPLORER_KIND,
  normalizeK8sExplorerKind,
  uncordonK8sNode,
  type K8sExplorerItemDto,
  type K8sExplorerKind,
} from '@/api/workloads';
import { isFourEyesApprovalRequiredError, validateOptionalApprovalUuid } from '@/api/approvals';
import { NIL_CLUSTER_UUID } from '@/api/k8sExtended';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import { workloadKindLabel } from '@/utils/format';

const CORDON_OP = { CORDON: 'cordon', UNCORDON: 'uncordon' } as const;

const props = defineProps<{
  deleteTarget: K8sExplorerItemDto | null;
  cordonTarget: K8sExplorerItemDto | null;
  clusterId?: string;
  requireFourEyes: boolean;
}>();

const emit = defineEmits<{
  'close-delete': [];
  'close-cordon': [];
  completed: [message: string];
}>();

const app = useAppStore();
const auth = useAuthStore();
const deleteTitleId = `k8s-del-title-${useId()}`;
const cordonTitleId = `k8s-crd-title-${useId()}`;

const deleteApprovalId = ref('');
const deleteServerRequiresFourEyes = ref(false);
const deleteSubmitting = ref(false);
const deleteError = ref<string | null>(null);

const cordonApprovalId = ref('');
const cordonServerRequiresFourEyes = ref(false);
const cordonSubmitting = ref(false);
const cordonError = ref<string | null>(null);
let awaitingStepUp = false;

function cancelPendingStepUp(): void {
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
}

function effectiveClusterId(item: K8sExplorerItemDto | null): string {
  if (item?.cluster_id) return item.cluster_id;
  if (props.clusterId && props.clusterId !== 'all') return props.clusterId;
  return NIL_CLUSTER_UUID;
}

const deleteKind = computed<K8sExplorerKind>(() =>
  props.deleteTarget ? normalizeK8sExplorerKind(props.deleteTarget.kind) : K8S_EXPLORER_KIND.POD,
);
const deleteElevated = computed(() =>
  props.deleteTarget ? isElevatedK8sDelete(deleteKind.value, props.deleteTarget.namespace) : false,
);
const deleteTargetId = computed(() =>
  props.deleteTarget
    ? buildK8sDeleteTargetId(effectiveClusterId(props.deleteTarget), deleteKind.value, props.deleteTarget.namespace, props.deleteTarget.name)
    : '',
);
const deletePayload = computed(() =>
  props.deleteTarget
    ? buildK8sDeleteApprovalPayload(effectiveClusterId(props.deleteTarget), deleteKind.value, props.deleteTarget.namespace, props.deleteTarget.name)
    : null,
);

const cordonAction = computed<'cordon' | 'uncordon'>(() =>
  props.cordonTarget?.unschedulable ? CORDON_OP.UNCORDON : CORDON_OP.CORDON,
);
const cordonPayload = computed(() =>
  props.cordonTarget
    ? buildK8sNodeCordonApprovalPayload(cordonAction.value, effectiveClusterId(props.cordonTarget), props.cordonTarget.name)
    : null,
);

function onKeydown(event: KeyboardEvent): void {
  if (event.key !== 'Escape' || app.stepUpPrompt) return;
  if (props.deleteTarget && !deleteSubmitting.value) { event.preventDefault(); emit('close-delete'); }
  else if (props.cordonTarget && !cordonSubmitting.value) { event.preventDefault(); emit('close-cordon'); }
}

watch(
  () => props.deleteTarget,
  (next) => {
    deleteApprovalId.value = '';
    deleteServerRequiresFourEyes.value = false;
    deleteError.value = null;
    if (!next) cancelPendingStepUp();
  },
);
watch(
  () => props.cordonTarget,
  (next) => {
    cordonApprovalId.value = '';
    cordonServerRequiresFourEyes.value = false;
    cordonError.value = null;
    if (!next) cancelPendingStepUp();
  },
);
watch(
  () => Boolean(props.deleteTarget || props.cordonTarget),
  (open) => {
    if (open) window.addEventListener('keydown', onKeydown);
    else {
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
    deleteServerRequiresFourEyes.value = false;
    cordonServerRequiresFourEyes.value = false;
  },
);
onBeforeUnmount(() => {
  window.removeEventListener('keydown', onKeydown);
  cancelPendingStepUp();
});

async function confirmDelete(): Promise<void> {
  const target = props.deleteTarget;
  if (!target || deleteSubmitting.value) return;
  const approvalErr = validateOptionalApprovalUuid(deleteApprovalId.value);
  if (approvalErr) { deleteError.value = approvalErr; return; }
  const normKind = normalizeK8sExplorerKind(target.kind);
  const elevated = isElevatedK8sDelete(normKind, target.namespace);
  deleteSubmitting.value = true;
  deleteError.value = null;
  try {
    let stepUpToken: string | undefined;
    if (elevated) {
      const effNs = isClusterScopedExplorerKind(normKind) ? '_' : (target.namespace || 'default');
      awaitingStepUp = true;
      let token: string | null = null;
      try {
        token = await app.requestStepUp({
          actionSummary: `Delete ${workloadKindLabel(normKind)} ${effNs}/${target.name}`,
          resourceId: deleteTargetId.value,
          action: 'k8s.resource.delete',
          targetId: deleteTargetId.value,
        });
      } finally {
        awaitingStepUp = false;
      }
      if (!token) return;
      stepUpToken = token;
    }
    const cid = effectiveClusterId(target);
    await deleteK8sExplorerResource(normKind, target.namespace, target.name, {
      clusterId: cid !== NIL_CLUSTER_UUID ? cid : undefined,
      stepUpToken,
      approvalRequestId: deleteApprovalId.value.trim() || undefined,
    });
    emit('close-delete');
    emit('completed', `Deleted ${workloadKindLabel(normKind)} "${target.name}".`);
  } catch (err) {
    if (isFourEyesApprovalRequiredError(err)) {
      deleteServerRequiresFourEyes.value = true;
    }
    deleteError.value = err instanceof Error ? err.message : 'Failed to delete Kubernetes resource.';
  } finally {
    deleteSubmitting.value = false;
  }
}

async function confirmCordon(): Promise<void> {
  const target = props.cordonTarget;
  if (!target || cordonSubmitting.value) return;
  const approvalErr = validateOptionalApprovalUuid(cordonApprovalId.value);
  if (approvalErr) { cordonError.value = approvalErr; return; }
  const action = cordonAction.value;
  cordonSubmitting.value = true;
  cordonError.value = null;
  try {
    awaitingStepUp = true;
    let token: string | null = null;
    try {
      token = await app.requestStepUp({
        actionSummary: `${action === CORDON_OP.CORDON ? 'Cordon' : 'Uncordon'} Kubernetes Node (${target.name})`,
        resourceId: target.name,
        action: 'host.drain',
        targetId: target.name,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!token) return;
    const cid = effectiveClusterId(target);
    const opts = {
      clusterId: cid !== NIL_CLUSTER_UUID ? cid : undefined,
      stepUpToken: token,
      approvalRequestId: cordonApprovalId.value.trim() || undefined,
    };
    if (action === CORDON_OP.CORDON) await cordonK8sNode(target.name, opts);
    else await uncordonK8sNode(target.name, opts);
    emit('close-cordon');
    emit('completed', `Node "${target.name}" ${action === CORDON_OP.CORDON ? 'cordoned' : 'uncordoned'}.`);
  } catch (err) {
    if (isFourEyesApprovalRequiredError(err)) {
      cordonServerRequiresFourEyes.value = true;
    }
    cordonError.value = err instanceof Error ? err.message : `Failed to ${action} node.`;
  } finally {
    cordonSubmitting.value = false;
  }
}
</script>

<template>
  <Teleport to="body">
    <div v-if="deleteTarget" class="modal-backdrop" @click.self="!deleteSubmitting && emit('close-delete')">
      <section class="modal-dialog guard-dialog" role="dialog" aria-modal="true" :aria-labelledby="deleteTitleId">
        <header class="modal-head">
          <h2 :id="deleteTitleId" class="modal-title">Delete {{ workloadKindLabel(deleteTarget.kind) }}</h2>
          <button
            type="button"
            class="btn btn-ghost icon-btn"
            aria-label="Close delete dialog"
            :disabled="deleteSubmitting"
            @click="!deleteSubmitting && emit('close-delete')"
          >
            <BaseIcon name="x" :size="16" />
          </button>
        </header>
        <p class="guard-copy">
          Delete <strong class="font-mono">{{ deleteTarget.namespace ? `${deleteTarget.namespace}/` : '' }}{{ deleteTarget.name }}</strong> from the cluster?
          <template v-if="deleteElevated || deleteServerRequiresFourEyes">This privileged target requires Admin Step-Up 2FA{{ requireFourEyes || deleteServerRequiresFourEyes ? ' and 4-Eyes peer approval' : '' }}.</template>
        </p>
        <div v-if="deleteError" class="alert-banner" role="alert"><BaseIcon name="alert-circle" :size="15" /><span>{{ deleteError }}</span></div>
        <FourEyesApprovalBar
          v-if="deleteElevated || deleteServerRequiresFourEyes"
          v-model="deleteApprovalId"
          action-kind="k8s.kube_system.mutate"
          :target-id="deleteTargetId"
          :target-label="`${deleteTarget.namespace ?? '_'}/${deleteTarget.name}`"
          :payload="deletePayload"
          :mandatory="requireFourEyes || deleteServerRequiresFourEyes"
          input-test-id="k8s-delete-approval-input"
          :disabled="deleteSubmitting"
        />
        <footer class="modal-footer">
          <button type="button" class="btn btn-secondary" :disabled="deleteSubmitting" @click="emit('close-delete')">Cancel</button>
          <button type="button" class="btn btn-danger" data-testid="k8s-delete-confirm-btn" :disabled="deleteSubmitting" @click="confirmDelete">
            <span v-if="deleteSubmitting" class="spinner" aria-hidden="true" /><span>Confirm Delete</span>
          </button>
        </footer>
      </section>
    </div>

    <div v-if="cordonTarget" class="modal-backdrop" @click.self="!cordonSubmitting && emit('close-cordon')">
      <section class="modal-dialog guard-dialog" role="dialog" aria-modal="true" :aria-labelledby="cordonTitleId">
        <header class="modal-head">
          <h2 :id="cordonTitleId" class="modal-title">{{ cordonAction === CORDON_OP.CORDON ? 'Cordon Node' : 'Uncordon Node' }}</h2>
          <button
            type="button"
            class="btn btn-ghost icon-btn"
            aria-label="Close cordon dialog"
            :disabled="cordonSubmitting"
            @click="!cordonSubmitting && emit('close-cordon')"
          >
            <BaseIcon name="x" :size="16" />
          </button>
        </header>
        <p class="guard-copy">
          {{ cordonAction === CORDON_OP.CORDON ? 'Mark' : 'Restore' }} <strong class="font-mono">{{ cordonTarget.name }}</strong>
          as {{ cordonAction === CORDON_OP.CORDON ? 'unschedulable (blocks new Pods)' : 'schedulable' }}.
          Requires Admin Step-Up 2FA{{ requireFourEyes || cordonServerRequiresFourEyes ? ' and 4-Eyes peer approval' : '' }}.
        </p>
        <div v-if="cordonError" class="alert-banner" role="alert"><BaseIcon name="alert-circle" :size="15" /><span>{{ cordonError }}</span></div>
        <FourEyesApprovalBar
          v-if="requireFourEyes || cordonServerRequiresFourEyes"
          v-model="cordonApprovalId"
          action-kind="host.drain"
          :target-id="cordonTarget.name"
          :target-label="cordonTarget.name"
          :payload="cordonPayload"
          :mandatory="requireFourEyes || cordonServerRequiresFourEyes"
          input-test-id="k8s-cordon-approval-input"
          :disabled="cordonSubmitting"
        />
        <footer class="modal-footer">
          <button type="button" class="btn btn-secondary" :disabled="cordonSubmitting" @click="emit('close-cordon')">Cancel</button>
          <button type="button" class="btn btn-primary" data-testid="k8s-cordon-confirm-btn" :disabled="cordonSubmitting" @click="confirmCordon">
            <span v-if="cordonSubmitting" class="spinner" aria-hidden="true" /><span>{{ cordonAction === CORDON_OP.CORDON ? 'Confirm Cordon' : 'Confirm Uncordon' }}</span>
          </button>
        </footer>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.guard-dialog { width: min(540px, 94vw); display: flex; flex-direction: column; gap: 14px; }
.guard-copy { margin: 0; font-size: var(--text-body-sm); color: var(--text-secondary); line-height: 1.5; }
.modal-footer { display: flex; justify-content: flex-end; gap: 8px; padding-top: 8px; border-top: 1px solid var(--color-border-subtle); }
</style>
