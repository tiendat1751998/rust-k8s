<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import { APPROVAL_UUID_REGEX, createApproval } from '@/api/approvals';
import {
  DEFAULT_PROMOTE_WAIT_SECS,
  MAX_PG_PROMOTE_WAIT_SECS,
  MIN_PG_PROMOTE_WAIT_SECS,
  buildPgPromoteApprovalHelper,
  buildPgPromoteApprovalPayload,
  promotePgHaCluster,
  validatePromoteWaitSecs,
  type PgHaClusterDto,
} from '@/api/pgHa';
import type { HostSummaryDto } from '@/api/hosts';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import { useAppStore } from '@/stores/appStore';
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

const standbyNodeId = ref('');
const waitSecs = ref<number>(DEFAULT_PROMOTE_WAIT_SECS);
const approvalRequestId = ref('');
const showApprovalHelper = ref(false);
const queueingApproval = ref(false);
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
    showApprovalHelper.value = false;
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
const approvalValid = computed(() => APPROVAL_UUID_REGEX.test(approvalRequestId.value.trim()));

const approvalHelper = computed(() => {
  if (!props.cluster || !standbyNodeId.value) return null;
  return buildPgPromoteApprovalHelper(props.cluster, standbyNodeId.value);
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

async function handleQueueApproval(): Promise<void> {
  if (!props.cluster || !standbyNodeId.value || queueingApproval.value) return;
  queueingApproval.value = true;
  errorMessage.value = null;
  try {
    const res = await createApproval({
      action_kind: 'pg.promote',
      target_id: props.cluster.id,
      payload: buildPgPromoteApprovalPayload(props.cluster, standbyNodeId.value),
      reason: `Promote standby ${standbyNodeId.value} on cluster ${props.cluster.name}`,
    });
    approvalRequestId.value = res.data.id;
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to queue 4-Eyes approval request.';
  } finally {
    queueingApproval.value = false;
  }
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
      approvalRequestId.value,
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

          <div class="field-group">
            <div class="approval-label-row">
              <label for="pg-promote-approval-id" class="field-label">Mandatory 4-Eyes Approval Request ID (UUID)</label>
              <button
                type="button"
                class="btn btn-ghost btn-xs"
                data-testid="pg-ha-toggle-approval-helper"
                @click="showApprovalHelper = !showApprovalHelper"
              >
                {{ showApprovalHelper ? 'Hide 4-Eyes Payload' : 'Canonical 4-Eyes Payload' }}
              </button>
            </div>

            <input
              id="pg-promote-approval-id"
              v-model="approvalRequestId"
              type="text"
              class="input font-mono"
              data-testid="pg-ha-approval-id-input"
              placeholder="xxxxxxxx-xxxx-4xxx-8xxx-xxxxxxxxxxxx"
              :disabled="submitting"
              required
            />
            <span v-if="approvalRequestId.trim() && !approvalValid" class="field-err">
              Enter a valid 4-Eyes approval UUID before promoting.
            </span>
          </div>

          <div v-if="showApprovalHelper && approvalHelper" class="helper-box" data-testid="pg-ha-approval-helper">
            <div class="helper-head">
              <span class="font-mono text-xs">action_kind={{ approvalHelper.action_kind }} · target_id={{ approvalHelper.target_id }}</span>
              <div class="helper-btns">
                <CopyButton :value="approvalHelper.canonical_json" size="sm" label="Copy Payload JSON" />
                <button
                  type="button"
                  class="btn btn-secondary btn-xs"
                  data-testid="pg-ha-queue-approval-btn"
                  :disabled="queueingApproval || submitting"
                  @click="handleQueueApproval"
                >
                  {{ queueingApproval ? 'Submitting...' : 'Submit 4-Eyes Request' }}
                </button>
              </div>
            </div>
            <pre class="helper-pre font-mono">{{ approvalHelper.canonical_json }}</pre>
          </div>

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
.approval-label-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.helper-box { display: flex; flex-direction: column; gap: 8px; padding: 12px; border-radius: var(--rounded-md); background-color: var(--bg-surface); border: 1px solid var(--color-border-subtle); }
.helper-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.helper-btns { display: inline-flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.modal-actions { display: flex; justify-content: flex-end; gap: 8px; flex-wrap: wrap; }
.helper-pre { margin: 0; padding: 8px; border-radius: var(--rounded-sm); background-color: var(--bg-terminal); font-size: 11px; overflow-x: auto; white-space: pre-wrap; word-break: break-all; }
.field-err { font-size: 11px; color: var(--color-status-offline); }

@media (max-width: 639.98px) {
  .form-row-2 { grid-template-columns: minmax(0, 1fr); }
}
</style>
