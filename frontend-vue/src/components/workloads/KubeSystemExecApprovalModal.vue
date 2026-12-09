<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import { buildK8sPodExecApprovalPayload, type WorkloadSummary } from '@/api/workloads';
import type { ClusterSummaryDto } from '@/api/hosts';
import { validateOptionalApprovalUuid } from '@/api/approvals';
import BaseIcon from '@/components/common/BaseIcon.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';

const CLUSTER_KIND = { KUBERNETES: 'kubernetes' } as const;
const CLUSTER_HEALTH = { HEALTHY: 'healthy' } as const;

const props = withDefaults(
  defineProps<{
    open: boolean;
    workload: WorkloadSummary | null;
    container?: string;
    clusterId?: string | null;
    clusters?: ClusterSummaryDto[];
  }>(),
  {
    container: undefined,
    clusterId: null,
    clusters: () => [],
  },
);

const emit = defineEmits<{
  close: [];
  confirm: [approvalRequestId: string | undefined, clusterId: string];
}>();

const titleId = `ks-exec-title-${useId()}`;
const clusterSelectId = `ks-exec-cluster-${useId()}`;
const selectedClusterId = ref('');
const approvalId = ref('');
const errorMessage = ref<string | null>(null);

const k8sClusters = computed(() =>
  [...props.clusters]
    .filter((c) => c.kind === CLUSTER_KIND.KUBERNETES)
    .sort((a, b) => {
      const aHealthy = a.status === CLUSTER_HEALTH.HEALTHY ? 0 : 1;
      const bHealthy = b.status === CLUSTER_HEALTH.HEALTHY ? 0 : 1;
      if (aHealthy !== bHealthy) return aHealthy - bHealthy;
      return a.created_at.localeCompare(b.created_at);
    }),
);

function pickInitialClusterId(): string {
  const fromWorkload = props.workload?.cluster_id?.trim() ?? '';
  if (fromWorkload && fromWorkload !== 'all') return fromWorkload;
  const fromProp = props.clusterId?.trim() ?? '';
  if (fromProp && fromProp !== 'all') return fromProp;
  return k8sClusters.value[0]?.id ?? '';
}

const effectiveClusterId = computed(() => {
  const chosen = selectedClusterId.value.trim();
  return chosen && chosen !== 'all' ? chosen : null;
});

const targetId = computed(() =>
  props.workload && effectiveClusterId.value
    ? `${effectiveClusterId.value}:pod:kube-system:${props.workload.name}`
    : '',
);

const payload = computed(() =>
  props.workload && effectiveClusterId.value
    ? buildK8sPodExecApprovalPayload(effectiveClusterId.value, props.container)
    : null,
);

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && props.open) {
    event.preventDefault();
    emit('close');
  }
}

watch(
  [() => props.open, () => props.workload?.id, () => props.clusterId],
  ([isOpen]) => {
    if (isOpen) {
      selectedClusterId.value = pickInitialClusterId();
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
  if (!effectiveClusterId.value) {
    errorMessage.value =
      'A concrete Kubernetes cluster must be selected before requesting kube-system Exec approval.';
    return;
  }
  const err = validateOptionalApprovalUuid(approvalId.value);
  if (err) {
    errorMessage.value = err;
    return;
  }
  emit('confirm', approvalId.value.trim() || undefined, effectiveClusterId.value);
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
          requires 4-Eyes peer approval bound to a concrete cluster before Step-Up 2FA verification.
        </p>

        <div v-if="k8sClusters.length > 1" class="field-group">
          <label :for="clusterSelectId" class="field-label">Target Kubernetes Cluster</label>
          <select
            :id="clusterSelectId"
            v-model="selectedClusterId"
            class="input input-sm font-mono"
            data-testid="k8s-exec-cluster-select"
          >
            <option v-for="c in k8sClusters" :key="c.id" :value="c.id">
              {{ c.name }} ({{ c.status }})
            </option>
          </select>
        </div>

        <div v-if="!effectiveClusterId" class="alert-banner" role="alert" data-testid="k8s-exec-no-cluster-alert">
          <BaseIcon name="alert-circle" :size="15" />
          <span>No concrete Kubernetes cluster could be resolved. Select a specific cluster in the top bar or configure one in Nodes &amp; Clusters first.</span>
        </div>

        <div v-if="errorMessage" class="alert-banner" role="alert">
          <BaseIcon name="alert-circle" :size="15" />
          <span>{{ errorMessage }}</span>
        </div>

        <FourEyesApprovalBar
          v-if="effectiveClusterId"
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
          <button
            type="button"
            class="btn btn-primary"
            data-testid="k8s-exec-continue-btn"
            :disabled="!effectiveClusterId"
            @click="handleContinue"
          >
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
