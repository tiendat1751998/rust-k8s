<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import {
  ACTION_SCRIPT_SCHEDULE_MUTATE,
  APPROVAL_UUID_REGEX,
  buildScriptScheduleMutateApprovalPayload,
} from '@/api/approvals';
import { validateCronFiveFields } from '@/api/backups';
import { sha256HexBytes } from '@/api/hostFiles';
import type { HostSummaryDto } from '@/api/hosts';
import {
  updateScriptTemplate,
  type ScriptTemplateDto,
  type UpdateScriptTemplateRequest,
} from '@/api/scripts';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import { isAbortError } from '@/utils/format';

const props = defineProps<{
  open: boolean;
  template: ScriptTemplateDto | null;
  hosts: HostSummaryDto[];
}>();

const emit = defineEmits<{
  close: [];
  saved: [template: ScriptTemplateDto];
}>();

const auth = useAuthStore();
const appStore = useAppStore();
const uid = useId();
const titleId = `sc-sched-title-${uid}`;
const cronId = `sc-sched-cron-${uid}`;

const cronExpr = ref('');
const cronEnabled = ref(false);
const targetNodeIds = ref<string[]>([]);
const scriptSha256 = ref<string | null>(null);
const approvalRequestId = ref('');
const submitting = ref(false);
const errorMessage = ref<string | null>(null);

let ctrl: AbortController | null = null;
let shaEpoch = 0;
let awaitingStepUp = false;

const isUnrestrictedAdmin = computed(() => auth.isAdmin && !auth.isCustomPolicyOnly);

const requiresFourEyesGov = computed(() => {
  if (!props.template) return false;
  return cronEnabled.value;
});

async function computeTemplateSha(body: string): Promise<void> {
  shaEpoch += 1;
  const myEpoch = shaEpoch;
  try {
    const hash = await sha256HexBytes(new TextEncoder().encode(body));
    if (myEpoch === shaEpoch) scriptSha256.value = hash;
  } catch {
    if (myEpoch === shaEpoch) scriptSha256.value = null;
  }
}

const approvalPayload = computed<Record<string, unknown> | null>(() => {
  if (!props.template || !requiresFourEyesGov.value || !scriptSha256.value) return null;
  const cleanCron = cronExpr.value.trim();
  if (!cleanCron || targetNodeIds.value.length === 0) return null;
  try {
    return buildScriptScheduleMutateApprovalPayload({
      template_id: props.template.id,
      cron_enabled: cronEnabled.value,
      cron_expr: cleanCron,
      target_node_ids: targetNodeIds.value,
      script_sha256: scriptSha256.value,
    });
  } catch {
    return null;
  }
});

const validationError = computed<string | null>(() => {
  if (!props.template) return null;
  if (requiresFourEyesGov.value && !isUnrestrictedAdmin.value) {
    return 'Activating scheduled scripts requires an unrestricted Workspace Admin role.';
  }
  const cleanCron = cronExpr.value.trim();
  if (cronEnabled.value) {
    if (!cleanCron) return 'A 5-field UTC cron expression is required when schedule is enabled.';
    const cronErr = validateCronFiveFields(cleanCron);
    if (cronErr) return cronErr;
    if (targetNodeIds.value.length === 0) {
      return 'Select at least one target node for scheduled script execution.';
    }
    if (!auth.canBypassFourEyes && !APPROVAL_UUID_REGEX.test(approvalRequestId.value.trim())) {
      return 'Approved 4-Eyes ticket UUID is required to activate or modify a scheduled script.';
    }
  } else if (cleanCron) {
    const cronErr = validateCronFiveFields(cleanCron);
    if (cronErr) return cronErr;
  }
  return null;
});

function toggleNode(nodeId: string, checked: boolean): void {
  if (checked) {
    if (!targetNodeIds.value.includes(nodeId)) {
      targetNodeIds.value = [...targetNodeIds.value, nodeId];
    }
  } else {
    targetNodeIds.value = targetNodeIds.value.filter((id) => id !== nodeId);
  }
}

function resetState(): void {
  ctrl?.abort();
  ctrl = null;
  approvalRequestId.value = '';
  errorMessage.value = null;
  if (awaitingStepUp) {
    awaitingStepUp = false;
    appStore.cancelStepUp();
  }
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && props.open && !submitting.value && !appStore.stepUpPrompt) {
    event.preventDefault();
    emit('close');
  }
}

watch(
  [() => props.open, () => props.template?.id],
  ([isOpen]) => {
    resetState();
    if (isOpen && props.template) {
      cronExpr.value = props.template.cron_expr ?? '';
      cronEnabled.value = Boolean(props.template.cron_enabled);
      targetNodeIds.value = Array.isArray(props.template.cron_target_node_ids)
        ? [...props.template.cron_target_node_ids]
        : [];
      void computeTemplateSha(props.template.script_body);
      window.addEventListener('keydown', onKeydown);
    } else {
      window.removeEventListener('keydown', onKeydown);
      cronExpr.value = '';
      cronEnabled.value = false;
      targetNodeIds.value = [];
      scriptSha256.value = null;
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  window.removeEventListener('keydown', onKeydown);
  resetState();
});

async function handleSubmit(): Promise<void> {
  if (!props.template || submitting.value || validationError.value) return;
  submitting.value = true;
  errorMessage.value = null;
  ctrl?.abort();
  const nextCtrl = new AbortController();
  ctrl = nextCtrl;

  try {
    let stepUpToken: string | undefined;
    if (requiresFourEyesGov.value) {
      awaitingStepUp = true;
      try {
        const tok = await appStore.requestStepUp({
          actionSummary: `Schedule Script Template (${props.template.name})`,
          resourceId: props.template.id,
          action: ACTION_SCRIPT_SCHEDULE_MUTATE,
          targetId: props.template.id,
        });
        if (!tok) return;
        stepUpToken = tok;
      } finally {
        awaitingStepUp = false;
      }
    }

    const cleanCron = cronExpr.value.trim();
    const payload: UpdateScriptTemplateRequest = {
      cron_enabled: cronEnabled.value,
      ...(cleanCron ? { cron_expr: cleanCron } : { clear_cron_expr: true }),
      cron_target_node_ids: targetNodeIds.value,
    };

    const res = await updateScriptTemplate(props.template.id, payload, {
      stepUpToken,
      approvalRequestId: requiresFourEyesGov.value ? approvalRequestId.value.trim() || undefined : undefined,
      signal: nextCtrl.signal,
    });
    approvalRequestId.value = '';
    emit('saved', res.data);
    emit('close');
  } catch (err) {
    if (isAbortError(err)) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to update script schedule.';
  } finally {
    submitting.value = false;
  }
}
</script>

<template>
  <Teleport to="body">
    <div v-if="open && template" class="modal-backdrop" @click.self="!submitting && emit('close')">
      <section
        class="modal-dialog sched-dialog"
        role="dialog"
        aria-modal="true"
        :aria-labelledby="titleId"
        data-testid="script-schedule-modal"
      >
        <header class="modal-head">
          <div class="head-copy">
            <h2 :id="titleId" class="modal-title">Schedule Script · {{ template.name }}</h2>
            <span class="sub-copy font-mono">{{ template.shell }} · timeout {{ template.timeout_secs }}s</span>
          </div>
          <button type="button" class="btn btn-ghost btn-xs icon-btn" aria-label="Close modal" :disabled="submitting" @click="emit('close')">
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <div v-if="errorMessage" class="alert-banner" role="alert">
          <BaseIcon name="alert-circle" :size="16" />
          <span>{{ errorMessage }}</span>
        </div>

        <form class="sched-form" @submit.prevent="handleSubmit">
          <label class="switch-card">
            <div class="toggle-copy">
              <span class="toggle-title">Enable Recurring Cron Execution</span>
              <span class="sub-copy">Unrestricted Workspace Admin + Step-Up + 4-Eyes required when active.</span>
            </div>
            <input
              v-model="cronEnabled"
              type="checkbox"
              class="ui-switch"
              data-testid="script-sched-enabled-checkbox"
              :disabled="submitting"
            />
          </label>

          <div class="field-group">
            <label :for="cronId" class="field-label">UTC Cron Expression (5-field)</label>
            <input
              :id="cronId"
              v-model="cronExpr"
              type="text"
              class="input font-mono"
              placeholder="0 3 * * *"
              data-testid="script-sched-cron-input"
              :disabled="submitting"
            />
          </div>

          <div class="field-group">
            <span class="field-label">Target Nodes ({{ targetNodeIds.length }} selected)</span>
            <div class="node-list" role="group" aria-label="Scheduled script target nodes">
              <label v-for="h in hosts" :key="h.id" class="node-check">
                <input
                  type="checkbox"
                  :checked="targetNodeIds.includes(h.id)"
                  :data-testid="`script-sched-node-${h.id}`"
                  :disabled="submitting"
                  @change="toggleNode(h.id, ($event.target as HTMLInputElement).checked)"
                />
                <span class="font-mono">{{ h.hostname }}</span>
              </label>
              <span v-if="hosts.length === 0" class="sub-copy">No enrolled hosts available.</span>
            </div>
          </div>

          <FourEyesApprovalBar
            v-if="requiresFourEyesGov && isUnrestrictedAdmin"
            v-model="approvalRequestId"
            :action-kind="ACTION_SCRIPT_SCHEDULE_MUTATE"
            :target-id="template.id"
            :target-label="template.name"
            :payload="approvalPayload"
            input-test-id="script-sched-approval-input"
            mandatory
            :disabled="submitting"
          />

          <p v-if="validationError" class="field-err" role="alert">{{ validationError }}</p>

          <footer class="modal-foot">
            <button type="button" class="btn btn-secondary btn-sm" :disabled="submitting" @click="emit('close')">
              Cancel
            </button>
            <button
              type="submit"
              class="btn btn-primary btn-sm"
              data-testid="script-sched-save-btn"
              :disabled="submitting || Boolean(validationError)"
            >
              <span v-if="submitting" class="spinner" aria-hidden="true" />
              <span>Save Schedule</span>
            </button>
          </footer>
        </form>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.sched-dialog { width: min(560px, 95vw); display: flex; flex-direction: column; gap: 12px; }
.modal-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 8px; }
.head-copy, .toggle-copy { display: flex; flex-direction: column; gap: 2px; }
.modal-title { margin: 0; font-size: var(--text-title-sm); font-weight: 600; }
.toggle-title { font-size: var(--text-body-sm); font-weight: 500; color: var(--text-primary); }
.sub-copy { font-size: 11px; color: var(--text-muted); }
.sched-form { display: flex; flex-direction: column; gap: 12px; }
.node-list { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 6px; max-height: 160px; overflow-y: auto; padding: 8px; border: 1px solid var(--color-border-subtle); border-radius: var(--rounded-md); background-color: var(--surface-1); }
.node-check { display: inline-flex; align-items: center; gap: 6px; font-size: var(--text-caption); color: var(--text-primary); cursor: pointer; }
.field-err { margin: 0; font-size: var(--text-caption); color: var(--color-status-offline); }
.modal-foot { display: flex; justify-content: flex-end; gap: 8px; }
@media (max-width: 767.98px) {
  .node-list { grid-template-columns: 1fr; }
}
</style>
