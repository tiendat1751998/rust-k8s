<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import { APPROVAL_UUID_REGEX } from '@/api/approvals';
import {
  DEFAULT_PROMOTE_WAIT_SECS,
  MAX_PG_PROMOTE_WAIT_SECS,
  MIN_PG_PROMOTE_WAIT_SECS,
  buildPgPromoteApprovalPayload,
  promotePgHaCluster,
  validatePromoteWaitSecs,
  type PgHaClusterDto,
} from '@/api/pgHa';
import type { HostSummaryDto } from '@/api/hosts';
import BaseIcon from '@/components/common/BaseIcon.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import { MODAL_SELECT_UI } from '@/utils/selectUi';

const modalSelectUi = { ...MODAL_SELECT_UI };

const props = defineProps<{
  open: boolean;
  cluster: PgHaClusterDto | null;
  hosts: HostSummaryDto[];
}>();

const emit = defineEmits<{
  close: [];
  promoted: [cluster: PgHaClusterDto];
}>();

const app = useAppStore();
const auth = useAuthStore();

const standbyNodeId = ref('');
const waitSecs = ref<number>(DEFAULT_PROMOTE_WAIT_SECS);
const approvalRequestId = ref('');
const submitting = ref(false);
const errorMessage = ref<string | null>(null);

const hostById = computed(() => {
  const map = new Map<string, HostSummaryDto>();
  for (const h of props.hosts) map.set(h.id, h);
  return map;
});

const standbyItems = computed(() =>
  (props.cluster?.standby_node_ids ?? []).map((id) => ({
    value: id,
    label: `${hostById.value.get(id)?.hostname ?? id.slice(0, 8)} (${id.slice(0, 8)})`,
  })),
);

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && props.open && !submitting.value && !app.stepUpPrompt) {
    event.preventDefault();
    handleClose();
  }
}

watch(
  () => [props.open, props.cluster?.id ?? null] as const,
  ([isOpen]) => {
    if (!isOpen) {
      window.removeEventListener('keydown', onKeydown);
      return;
    }
    window.addEventListener('keydown', onKeydown);
    errorMessage.value = null;
    approvalRequestId.value = '';
    waitSecs.value = DEFAULT_PROMOTE_WAIT_SECS;
    standbyNodeId.value = props.cluster?.standby_node_ids[0] ?? '';
  },
  { immediate: true },
);

onUnmounted(() => {
  window.removeEventListener('keydown', onKeydown);
});

const waitError = computed(() => validatePromoteWaitSecs(waitSecs.value));
const requiresFourEyesTicket = computed(() => !auth.canBypassFourEyes);
const approvalValid = computed(() => {
  const trimmed = approvalRequestId.value.trim();
  if (!trimmed) return !requiresFourEyesTicket.value;
  return APPROVAL_UUID_REGEX.test(trimmed);
});

const promoteApprovalPayload = computed<Record<string, unknown> | null>(() => {
  if (!props.cluster || !standbyNodeId.value) return null;
  return buildPgPromoteApprovalPayload(props.cluster, standbyNodeId.value);
});

const canSubmit = computed(() => {
  if (!props.cluster || submitting.value) return false;
  if (!standbyNodeId.value || !props.cluster.standby_node_ids.includes(standbyNodeId.value)) {
    return false;
  }
  return waitError.value === null && approvalValid.value;
});

function handleClose(): void {
  if (submitting.value) return;
  app.cancelStepUp();
  emit('close');
}

async function handleSubmit(): Promise<void> {
  if (!props.cluster || !canSubmit.value) return;
  submitting.value = true;
  errorMessage.value = null;
  try {
    const stepUpToken = await app.requestStepUp({
      actionSummary: `Promote standby ${standbyNodeId.value} on PG HA cluster ${props.cluster.name}`,
      resourceId: props.cluster.id,
      action: 'pg.promote',
      targetId: props.cluster.id,
    });
    if (!stepUpToken) return;

    const res = await promotePgHaCluster(
      props.cluster.id,
      {
        standby_node_id: standbyNodeId.value,
        wait_secs: Math.trunc(Number(waitSecs.value)),
      },
      approvalRequestId.value.trim() || undefined,
      stepUpToken,
    );
    emit('promoted', res.data);
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Standby promotion failed.';
  } finally {
    submitting.value = false;
  }
}
</script>

<template>
  <Teleport to="body">
    <div
      v-if="open && cluster"
      class="modal-backdrop z-100"
      data-testid="pg-ha-promote-dialog"
      @click.self="handleClose"
    >
      <section class="modal-dialog pg-promote-modal" role="dialog" aria-modal="true" aria-label="Promote PostgreSQL Standby">
        <header class="modal-head">
          <h2 class="modal-title">Promote PostgreSQL Standby · {{ cluster.name }}</h2>
          <button type="button" class="btn btn-ghost icon-btn" aria-label="Close modal" :disabled="submitting" @click="handleClose">
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <div class="split-brain-banner" role="note">
          <BaseIcon name="lucide:alert-triangle" :size="16" />
          <div>
            <strong>Split-Brain Failover Guard:</strong>
            Promoting a standby advances the WAL timeline and grants read-write status. Confirm the previous primary
            (<code class="font-mono">{{ cluster.primary_hostname }}</code>) is fenced or demoted before running. Requires mandatory
            <strong>4-Eyes peer approval</strong> + <strong>Admin TOTP Step-Up</strong>.
          </div>
        </div>

        <div v-if="errorMessage" class="alert-banner modal-alert" role="alert">
          <BaseIcon name="alert-circle" :size="16" />
          <span>{{ errorMessage }}</span>
        </div>

        <form class="pg-promote-form" data-testid="pg-ha-promote-form" @submit.prevent="handleSubmit">
          <div class="form-row-2">
            <div class="field-group">
              <span class="field-label">Target Standby Node</span>
              <USelectMenu
                v-model="standbyNodeId"
                :items="standbyItems"
                value-key="value"
                label-key="label"
                :search-input="false"
                size="sm"
                color="neutral"
                variant="outline"
                data-testid="pg-ha-promote-standby-select"
                aria-label="Target standby node"
                :disabled="submitting || standbyItems.length === 0"
                :ui="modalSelectUi"
              />
            </div>

            <div class="field-group">
              <label for="pg-promote-wait" class="field-label">Wait Timeout</label>
              <div class="input-unit-group">
                <input
                  id="pg-promote-wait"
                  v-model.number="waitSecs"
                  type="number"
                  :min="MIN_PG_PROMOTE_WAIT_SECS"
                  :max="MAX_PG_PROMOTE_WAIT_SECS"
                  class="input font-mono"
                  data-testid="pg-ha-wait-input"
                  :disabled="submitting"
                  required
                />
                <span class="input-unit-addon font-mono">s</span>
              </div>
              <span v-if="waitError" class="field-err">{{ waitError }}</span>
            </div>
          </div>

          <FourEyesApprovalBar
            v-model="approvalRequestId"
            action-kind="pg.promote"
            :target-id="cluster.id"
            :target-label="cluster.name"
            :payload="promoteApprovalPayload"
            :mandatory="true"
            :reason="`Promote standby ${standbyNodeId} on cluster ${cluster.name}`"
            input-test-id="pg-ha-approval-id-input"
            queue-btn-test-id="pg-ha-queue-approval-btn"
            toggle-helper-test-id="pg-ha-toggle-approval-helper"
            helper-test-id="pg-ha-approval-helper"
            :disabled="submitting"
          />

          <div class="modal-actions">
            <button type="button" class="btn btn-secondary" :disabled="submitting" @click="handleClose">
              Cancel
            </button>
            <button
              type="submit"
              class="btn btn-danger"
              data-testid="pg-ha-promote-submit"
              :disabled="!canSubmit"
            >
              <span v-if="submitting" class="spinner" aria-hidden="true" />
              <span>Execute Standby Promotion (Step-Up)</span>
            </button>
          </div>
        </form>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.pg-promote-modal { width: min(620px, 100%); display: flex; flex-direction: column; gap: 12px; }
.split-brain-banner { display: flex; align-items: flex-start; gap: 8px; padding: 12px; border-radius: var(--rounded-md); background-color: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning); color: var(--text-primary); font-size: 12px; line-height: 1.45; }
.pg-promote-form { display: flex; flex-direction: column; gap: 12px; }
.form-row-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
.modal-actions { display: flex; justify-content: flex-end; gap: 8px; flex-wrap: wrap; }
.field-err { font-size: 11px; color: var(--color-status-offline); }

@media (max-width: 639.98px) {
  .form-row-2 { grid-template-columns: minmax(0, 1fr); }
}
</style>
