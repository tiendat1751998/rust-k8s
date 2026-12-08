<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import {
  APPROVAL_UUID_REGEX,
  createApproval,
  isFourEyesApprovalRequiredError,
  validateOptionalApprovalUuid,
} from '@/api/approvals';
import {
  AGENT_ALLOWED_K8S_REMEDIATIONS,
  AGENT_ALLOWED_SYSTEMD_UNITS,
  FOUR_EYES_ACTION,
  K8S_REMEDIATION_KIND,
  RESCUE_MODAL_TARGET,
  STEP_UP_ACTION,
  SYSTEMD_ACTION,
  buildHostSystemdStopApprovalHelper,
  buildHostSystemdStopApprovalPayload,
  buildK8sRescueApprovalHelper,
  buildK8sRescueApprovalPayload,
  formatRescueModalCommandPreview,
  isAllowlistForbiddenError,
  k8sRemediationAllowlistName,
  remediateK8sNode,
  runHostSystemdOp,
  type K8sNodeRemediationResult,
  type RescueModalTarget,
} from '@/api/k8sRescue';
import type { HostSummaryDto } from '@/api/hosts';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import { splitRedactedSegments } from '@/utils/format';

const props = withDefaults(
  defineProps<{ open: boolean; host: HostSummaryDto | null; target: RescueModalTarget | null; requireFourEyes?: boolean }>(),
  { requireFourEyes: false },
);

const emit = defineEmits<{ close: []; completed: []; 're-inspect': [] }>();

const app = useAppStore();
const auth = useAuthStore();
const uid = useId();
const titleId = `k8s-rem-title-${uid}`;
const approvalInputId = `k8s-rem-apr-${uid}`;

const approvalRequestId = ref('');
const includeUnusedImages = ref(false);
const helperExpanded = ref(false);
const fourEyesRequired = ref(false);
const queueingApproval = ref(false);
const submitting = ref(false);
const errorMessage = ref<string | null>(null);
const allowlistForbidden = ref(false);
const resultSummary = ref<{
  succeeded: boolean;
  summary: string;
  output: string;
  durationMs: number | null;
  dryRun: boolean;
} | null>(null);

let awaitingStepUp = false;
let opController: AbortController | null = null;

const effectiveTarget = computed<RescueModalTarget | null>(() => {
  if (!props.target) return null;
  if (
    props.target.kind === RESCUE_MODAL_TARGET.K8S &&
    props.target.action.kind === K8S_REMEDIATION_KIND.PRUNE_DEAD_CONTAINERS
  ) {
    return {
      ...props.target,
      action: { kind: K8S_REMEDIATION_KIND.PRUNE_DEAD_CONTAINERS, include_unused_images: includeUnusedImages.value },
    };
  }
  return props.target;
});

const mandatoryFourEyes = computed(
  () => Boolean(effectiveTarget.value && (effectiveTarget.value.requiresFourEyes || fourEyesRequired.value)),
);

const showFourEyesSection = computed(() => {
  if (!effectiveTarget.value) return false;
  if (mandatoryFourEyes.value || helperExpanded.value) return true;
  return effectiveTarget.value.kind === RESCUE_MODAL_TARGET.K8S && props.requireFourEyes;
});

const commandPreview = computed(() => (effectiveTarget.value ? formatRescueModalCommandPreview(effectiveTarget.value) : ''));

const allowlistEnvHint = computed(() => {
  if (!effectiveTarget.value) return '';
  if (effectiveTarget.value.kind === RESCUE_MODAL_TARGET.K8S) {
    const token = k8sRemediationAllowlistName(effectiveTarget.value.action);
    return `Requires ${AGENT_ALLOWED_K8S_REMEDIATIONS} on ${props.host?.hostname ?? 'node'} to include "${token}".`;
  }
  return `Requires ${AGENT_ALLOWED_SYSTEMD_UNITS} allowlist (if set) on ${props.host?.hostname ?? 'node'} and non-denylisted unit.`;
});

const approvalHelper = computed(() => {
  if (!props.host || !effectiveTarget.value) return null;
  if (effectiveTarget.value.kind === RESCUE_MODAL_TARGET.K8S) {
    return buildK8sRescueApprovalHelper(props.host.id, effectiveTarget.value.action);
  }
  return effectiveTarget.value.action === SYSTEMD_ACTION.STOP
    ? buildHostSystemdStopApprovalHelper(props.host.id, effectiveTarget.value.unit)
    : null;
});

const approvalError = computed(() => {
  const trimmed = approvalRequestId.value.trim();
  if (!trimmed) return mandatoryFourEyes.value ? 'Mandatory 4-Eyes Approval Request ID (UUID) is required.' : null;
  return validateOptionalApprovalUuid(trimmed);
});

const canSubmit = computed(() => {
  if (!props.host || !effectiveTarget.value || submitting.value || queueingApproval.value) return false;
  if (mandatoryFourEyes.value && !APPROVAL_UUID_REGEX.test(approvalRequestId.value.trim())) return false;
  return approvalError.value === null;
});

function onKeydown(event: KeyboardEvent): void {
  if (
    event.key === 'Escape' &&
    props.open &&
    !submitting.value &&
    !queueingApproval.value &&
    !awaitingStepUp &&
    !app.stepUpPrompt &&
    !document.body.querySelector('.stepup-backdrop')
  ) {
    event.preventDefault();
    handleClose();
  }
}

function resetState(): void {
  opController?.abort();
  opController = null;
  approvalRequestId.value = '';
  helperExpanded.value = false;
  fourEyesRequired.value = false;
  errorMessage.value = null;
  allowlistForbidden.value = false;
  resultSummary.value = null;
  includeUnusedImages.value =
    props.target?.kind === RESCUE_MODAL_TARGET.K8S &&
    props.target.action.kind === K8S_REMEDIATION_KIND.PRUNE_DEAD_CONTAINERS
      ? props.target.action.include_unused_images
      : false;
}

watch(
  () => [props.open, props.host?.id ?? null, props.target] as const,
  ([isOpen]) => {
    resetState();
    if (!isOpen) {
      window.removeEventListener('keydown', onKeydown);
      if (awaitingStepUp) {
        awaitingStepUp = false;
        app.cancelStepUp();
      }
      return;
    }
    window.addEventListener('keydown', onKeydown);
  },
  { immediate: true },
);

watch(
  () => auth.workspaceId,
  () => {
    if (awaitingStepUp) {
      awaitingStepUp = false;
      app.cancelStepUp();
    }
    resetState();
  },
);

onUnmounted(() => {
  window.removeEventListener('keydown', onKeydown);
  opController?.abort();
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
});

function handleClose(): void {
  if (submitting.value || queueingApproval.value) return;
  opController?.abort();
  emit('close');
}

async function handleQueueApproval(): Promise<void> {
  if (!props.host || !effectiveTarget.value || queueingApproval.value || submitting.value) return;
  queueingApproval.value = true;
  errorMessage.value = null;
  allowlistForbidden.value = false;
  try {
    const target = effectiveTarget.value;
    const isK8s = target.kind === RESCUE_MODAL_TARGET.K8S;
    const actionKind = isK8s ? FOUR_EYES_ACTION.K8S_RESCUE_REMEDIATE : FOUR_EYES_ACTION.HOST_SYSTEMD_STOP;
    const payload =
      target.kind === RESCUE_MODAL_TARGET.K8S
        ? buildK8sRescueApprovalPayload(props.host.id, target.action)
        : buildHostSystemdStopApprovalPayload(props.host.id, target.unit);
    const res = await createApproval({
      action_kind: actionKind,
      target_id: props.host.id,
      payload,
      reason: `${target.label} on ${props.host.hostname}`,
    });
    approvalRequestId.value = res.data.id;
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to queue 4-Eyes approval request.';
  } finally {
    queueingApproval.value = false;
  }
}

async function handleSubmit(): Promise<void> {
  if (!props.host || !effectiveTarget.value || !canSubmit.value) return;
  const host = props.host;
  const target = effectiveTarget.value;
  const approvalId = approvalRequestId.value.trim() || undefined;
  submitting.value = true;
  errorMessage.value = null;
  allowlistForbidden.value = false;
  opController?.abort();
  opController = new AbortController();

  try {
    const isK8s = target.kind === RESCUE_MODAL_TARGET.K8S;
    const stepUpAction = isK8s ? STEP_UP_ACTION.K8S_RESCUE : STEP_UP_ACTION.SYSTEMD_OP;
    awaitingStepUp = true;
    let stepUpToken: string | null = null;
    try {
      stepUpToken = await app.requestStepUp({
        actionSummary: `${target.label} (${host.hostname})`,
        resourceId: host.id,
        action: stepUpAction,
        targetId: host.id,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stepUpToken) return;

    if (isK8s) {
      const res = await remediateK8sNode(host.id, target.action, {
        stepUpToken,
        approvalRequestId: approvalId,
        signal: opController.signal,
      });
      const data: K8sNodeRemediationResult = res.data;
      resultSummary.value = {
        succeeded: data.succeeded,
        summary: data.summary,
        output: data.output,
        durationMs: data.duration_ms,
        dryRun: data.dry_run,
      };
    } else {
      const res = await runHostSystemdOp(
        host.id,
        { unit: target.unit, action: target.action },
        { stepUpToken, approvalRequestId: approvalId, signal: opController.signal },
      );
      resultSummary.value = {
        succeeded: true,
        summary: `Systemd ${target.action} completed for ${target.unit}`,
        output: res.data.output,
        durationMs: null,
        dryRun: false,
      };
    }
    emit('completed');
  } catch (err) {
    if (isFourEyesApprovalRequiredError(err)) {
      fourEyesRequired.value = true;
      helperExpanded.value = true;
    }
    allowlistForbidden.value = isAllowlistForbiddenError(err);
    errorMessage.value = err instanceof Error ? err.message : 'Node remediation execution failed.';
  } finally {
    submitting.value = false;
  }
}

function handleReInspect(): void {
  emit('re-inspect');
  emit('close');
}
</script>

<template>
  <Teleport to="body">
    <div v-if="open && host && effectiveTarget" class="modal-backdrop z-100" data-testid="k8s-remediate-dialog" @click.self="handleClose">
      <section class="modal-dialog k8s-rem-modal" role="dialog" aria-modal="true" :aria-labelledby="titleId">
        <header class="modal-head">
          <div>
            <div class="title-row">
              <h2 :id="titleId" class="modal-title">{{ effectiveTarget.label }}</h2>
              <span v-if="mandatoryFourEyes" class="badge badge-rose">4-Eyes + Step-Up</span>
              <span v-else class="badge badge-neutral">Step-Up TOTP</span>
            </div>
            <p class="modal-sub font-mono">{{ host.hostname }} · {{ host.id }}</p>
          </div>
          <button type="button" class="btn btn-ghost icon-btn" aria-label="Close modal" :disabled="submitting || queueingApproval" @click="handleClose">
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <p class="desc-copy">{{ effectiveTarget.description }}</p>

        <div class="preview-box">
          <div class="preview-head">
            <span class="field-label font-mono">ALLOWLISTED COMMAND PREVIEW</span>
            <CopyButton :value="commandPreview" size="xs" aria-label="Copy command preview" />
          </div>
          <code class="preview-code font-mono">{{ commandPreview }}</code>
        </div>

        <UAlert color="info" variant="soft" icon="lucide:info" title="Fail-Closed Agent Allowlist" :description="allowlistEnvHint" />

        <div v-if="errorMessage" class="alert-banner" role="alert">
          <BaseIcon name="alert-circle" :size="16" />
          <div class="err-stack">
            <span>{{ errorMessage }}</span>
            <span v-if="allowlistForbidden" class="sub-copy font-mono">
              Add the action to {{ AGENT_ALLOWED_K8S_REMEDIATIONS }} / {{ AGENT_ALLOWED_SYSTEMD_UNITS }} in k8s-agent environment and restart k8s-agent.
            </span>
          </div>
        </div>

        <div v-if="resultSummary" class="result-panel" data-testid="k8s-remediate-result">
          <div class="result-head">
            <span class="badge" :class="resultSummary.succeeded ? 'badge-agent' : 'badge-rose'">
              {{ resultSummary.succeeded ? (resultSummary.dryRun ? 'Dry-Run Completed' : 'Succeeded') : 'Failed' }}
            </span>
            <span v-if="resultSummary.durationMs !== null" class="sub-copy font-mono tabular-nums">{{ resultSummary.durationMs }} ms</span>
          </div>
          <p class="text-[13px] font-medium">{{ resultSummary.summary }}</p>
          <pre class="terminal-pre font-mono"><template v-for="(seg, idx) in splitRedactedSegments(resultSummary.output || 'No output')" :key="idx"><span v-if="seg.redacted" class="redacted-chip">[REDACTED]</span><template v-else>{{ seg.text }}</template></template></pre>
          <div class="modal-actions">
            <button type="button" class="btn btn-secondary" @click="handleClose">Close</button>
            <button type="button" class="btn btn-primary" data-testid="k8s-remediate-reinspect-btn" @click="handleReInspect">Re-Inspect Health</button>
          </div>
        </div>

        <form v-else class="rem-form" data-testid="k8s-remediate-form" @submit.prevent="handleSubmit">
          <label v-if="effectiveTarget.kind === RESCUE_MODAL_TARGET.K8S && effectiveTarget.action.kind === K8S_REMEDIATION_KIND.PRUNE_DEAD_CONTAINERS" class="check-row">
            <input v-model="includeUnusedImages" type="checkbox" class="ui-switch" :disabled="submitting" />
            <span>Also prune unused container images</span>
          </label>

          <div v-if="!showFourEyesSection && approvalHelper" class="helper-toggle-only">
            <button type="button" class="btn btn-ghost btn-xs" data-testid="k8s-remediate-toggle-helper" @click="helperExpanded = true">Canonical 4-Eyes Payload (Optional)</button>
          </div>

          <div v-if="showFourEyesSection" class="four-eyes-box">
            <div class="approval-label-row">
              <label :for="approvalInputId" class="field-label">{{ mandatoryFourEyes ? 'Mandatory 4-Eyes Approval Request ID (UUID)' : 'Optional 4-Eyes Approval Request ID (UUID)' }}</label>
              <button v-if="approvalHelper" type="button" class="btn btn-ghost btn-xs" data-testid="k8s-remediate-toggle-helper" @click="helperExpanded = !helperExpanded">
                {{ helperExpanded ? 'Hide 4-Eyes Payload' : 'Canonical 4-Eyes Payload' }}
              </button>
            </div>
            <div class="approval-input-row">
              <input :id="approvalInputId" v-model="approvalRequestId" type="text" class="input font-mono flex-1" data-testid="k8s-remediate-approval-id-input" placeholder="xxxxxxxx-xxxx-4xxx-8xxx-xxxxxxxxxxxx" :disabled="submitting" :required="mandatoryFourEyes" />
              <button v-if="approvalHelper" type="button" class="btn btn-secondary" data-testid="k8s-remediate-queue-approval-btn" :disabled="queueingApproval || submitting" @click="handleQueueApproval">
                {{ queueingApproval ? 'Queueing...' : 'Queue Approval Request' }}
              </button>
            </div>
            <span v-if="approvalError && approvalRequestId.trim()" class="field-err">{{ approvalError }}</span>

            <div v-if="helperExpanded && approvalHelper" class="helper-box" data-testid="k8s-remediate-approval-helper">
              <div class="helper-head">
                <span class="font-mono text-[11px]">action_kind={{ approvalHelper.action_kind }} · target_id={{ approvalHelper.target_id }}</span>
                <CopyButton :value="approvalHelper.canonical_json" label="Copy Payload JSON" size="xs" />
              </div>
              <pre class="helper-pre font-mono">{{ approvalHelper.canonical_json }}</pre>
            </div>
          </div>

          <div class="modal-actions">
            <button type="button" class="btn btn-secondary" :disabled="submitting || queueingApproval" @click="handleClose">Cancel</button>
            <button type="submit" class="btn" :class="mandatoryFourEyes ? 'btn-danger' : 'btn-primary'" data-testid="k8s-remediate-submit" :disabled="!canSubmit">
              <span v-if="submitting" class="spinner" aria-hidden="true" /><span>Authorize &amp; Execute (Step-Up)</span>
            </button>
          </div>
        </form>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.k8s-rem-modal { width: min(640px, 95vw); display: flex; flex-direction: column; gap: 12px; }
.modal-head, .preview-head, .approval-label-row, .helper-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.modal-head { align-items: flex-start; }
.title-row, .result-head, .approval-input-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; }
.modal-sub { margin-top: 2px; font-size: var(--text-caption); color: var(--text-muted); word-break: break-all; }
.desc-copy { font-size: var(--text-body-sm); color: var(--text-secondary); }
.preview-box, .four-eyes-box { display: flex; flex-direction: column; gap: 8px; padding: 12px; border-radius: var(--rounded-md); background-color: var(--bg-surface); border: 1px solid var(--color-border-subtle); }
.preview-code { font-size: 12px; color: var(--text-primary); word-break: break-word; }
.err-stack, .rem-form, .result-panel { display: flex; flex-direction: column; gap: 12px; flex: 1; }
.err-stack { gap: 4px; }
.sub-copy { font-size: 11px; color: var(--text-muted); }
.check-row { display: inline-flex; min-height: 24px; align-items: center; gap: 8px; font-size: var(--text-body-sm); cursor: pointer; }
.helper-toggle-only { display: flex; justify-content: flex-start; }
.helper-box { display: flex; flex-direction: column; gap: 8px; padding-top: 8px; border-top: 1px solid var(--color-border-subtle); }
.helper-pre, .terminal-pre { margin: 0; padding: 8px 12px; border-radius: var(--rounded-sm); background-color: var(--bg-terminal); border: 1px solid var(--color-border-subtle); font-size: 12px; max-height: 220px; overflow: auto; white-space: pre-wrap; word-break: break-word; }
.redacted-chip { display: inline-block; padding: 0 5px; margin: 0 1px; border-radius: var(--rounded-sm); background-color: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border); color: var(--color-status-warning); font-size: 11px; font-weight: 600; }
.field-err { font-size: 11px; color: var(--color-status-offline); }
.modal-actions { display: flex; justify-content: flex-end; gap: 8px; flex-wrap: wrap; }
</style>
