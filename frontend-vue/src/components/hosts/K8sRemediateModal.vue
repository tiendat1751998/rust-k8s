<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import {
  ACTION_HOST_K8S_ETCD_RECOVER,
  APPROVAL_UUID_REGEX,
  NODE_LEASE_CAPABILITY,
  isFourEyesApprovalRequiredError,
  validateOptionalApprovalUuid,
  type NodeLeaseCapability,
} from '@/api/approvals';
import {
  FOUR_EYES_ACTION,
  K8S_REMEDIATION_KIND,
  RESCUE_MODAL_TARGET,
  STEP_UP_ACTION,
  SYSTEMD_ACTION,
  buildHostSystemdStopApprovalPayload,
  buildK8sRescueApprovalPayload,
  formatRescueModalCommandPreview,
  isAllowlistForbiddenError,
  remediateK8sNode,
  runHostSystemdOp,
  type K8sNodeRemediationResult,
  type RescueModalTarget,
} from '@/api/k8sRescue';
import type { HostSummaryDto } from '@/api/hosts';
import AgentLeaseQuickBar from '@/components/common/AgentLeaseQuickBar.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import { runtimeLabel, splitRedactedSegments } from '@/utils/format';

const props = withDefaults(
  defineProps<{ open: boolean; host: HostSummaryDto | null; target: RescueModalTarget | null; requireFourEyes?: boolean }>(),
  { requireFourEyes: false },
);

const emit = defineEmits<{ close: []; completed: []; 're-inspect': [] }>();

const app = useAppStore();
const auth = useAuthStore();
const uid = useId();
const titleId = `k8s-rem-title-${uid}`;

const approvalRequestId = ref('');
const includeUnusedImages = ref(false);
const allowCleanRebootstrap = ref(false);
const helperExpanded = ref(false);
const fourEyesRequired = ref(false);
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
  if (
    props.target.kind === RESCUE_MODAL_TARGET.K8S &&
    props.target.action.kind === K8S_REMEDIATION_KIND.REPAIR_ETCD_DATA_DIR
  ) {
    return {
      ...props.target,
      action: {
        kind: K8S_REMEDIATION_KIND.REPAIR_ETCD_DATA_DIR,
        allow_clean_rebootstrap_on_unrecoverable: allowCleanRebootstrap.value,
      },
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

const requiredLeaseCapabilities = computed<readonly NodeLeaseCapability[]>(() => {
  if (!effectiveTarget.value) return [];
  return effectiveTarget.value.kind === RESCUE_MODAL_TARGET.K8S
    ? [NODE_LEASE_CAPABILITY.K8S_CONTROL_PLANE_RESCUE]
    : [NODE_LEASE_CAPABILITY.SYSTEMD_MUTATE];
});

const fourEyesActionKind = computed(() => {
  if (!effectiveTarget.value) return '';
  if (effectiveTarget.value.kind === RESCUE_MODAL_TARGET.K8S) {
    return effectiveTarget.value.action.kind === K8S_REMEDIATION_KIND.REPAIR_ETCD_DATA_DIR
      ? ACTION_HOST_K8S_ETCD_RECOVER
      : FOUR_EYES_ACTION.K8S_RESCUE_REMEDIATE;
  }
  return effectiveTarget.value.action === SYSTEMD_ACTION.STOP
    ? FOUR_EYES_ACTION.HOST_SYSTEMD_STOP
    : '';
});

const fourEyesPayload = computed<Record<string, unknown> | null>(() => {
  if (!props.host || !effectiveTarget.value) return null;
  if (effectiveTarget.value.kind === RESCUE_MODAL_TARGET.K8S) {
    return buildK8sRescueApprovalPayload(props.host.id, effectiveTarget.value.action);
  }
  return effectiveTarget.value.action === SYSTEMD_ACTION.STOP
    ? buildHostSystemdStopApprovalPayload(props.host.id, effectiveTarget.value.unit)
    : null;
});

const requiresFourEyesTicket = computed(
  () => mandatoryFourEyes.value && !auth.canBypassFourEyes,
);

const approvalError = computed(() => {
  const trimmed = approvalRequestId.value.trim();
  if (!trimmed) return requiresFourEyesTicket.value ? 'Mandatory 4-Eyes Approval Request ID (UUID) is required.' : null;
  return validateOptionalApprovalUuid(trimmed);
});

const canSubmit = computed(() => {
  if (!props.host || !effectiveTarget.value || submitting.value) return false;
  if (requiresFourEyesTicket.value && !APPROVAL_UUID_REGEX.test(approvalRequestId.value.trim())) return false;
  return approvalError.value === null;
});

function onKeydown(event: KeyboardEvent): void {
  if (
    event.key === 'Escape' &&
    props.open &&
    !submitting.value &&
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
  allowCleanRebootstrap.value =
    props.target?.kind === RESCUE_MODAL_TARGET.K8S &&
    props.target.action.kind === K8S_REMEDIATION_KIND.REPAIR_ETCD_DATA_DIR
      ? props.target.action.allow_clean_rebootstrap_on_unrecoverable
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
  if (submitting.value) return;
  opController?.abort();
  emit('close');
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
    const isEtcdRepair =
      isK8s && target.action.kind === K8S_REMEDIATION_KIND.REPAIR_ETCD_DATA_DIR;
    const stepUpAction = isEtcdRepair
      ? ACTION_HOST_K8S_ETCD_RECOVER
      : isK8s
        ? STEP_UP_ACTION.K8S_RESCUE
        : STEP_UP_ACTION.SYSTEMD_OP;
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
              <span v-if="mandatoryFourEyes && auth.canBypassFourEyes" class="badge badge-sky">Solo DevOps · Audited</span>
              <span v-else-if="mandatoryFourEyes" class="badge badge-rose">4-Eyes + Step-Up</span>
              <span v-else class="badge badge-neutral">Step-Up TOTP</span>
            </div>
            <p class="modal-sub">{{ host.hostname }} · {{ runtimeLabel(host.runtime_kind) }}</p>
          </div>
          <button type="button" class="btn btn-ghost icon-btn" aria-label="Close modal" :disabled="submitting" @click="handleClose">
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

        <AgentLeaseQuickBar
          :node-id="host.id"
          :hostname="host.hostname"
          :required-capabilities="requiredLeaseCapabilities"
          compact
        />

        <div v-if="errorMessage" class="alert-banner" role="alert">
          <BaseIcon name="alert-circle" :size="16" />
          <div class="err-stack">
            <span>{{ errorMessage }}</span>
            <span v-if="allowlistForbidden" class="sub-copy font-mono">
              Grant a signed JIT or Workspace-Managed capability lease above to unlock this remediation without SSH.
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

          <label v-if="effectiveTarget.kind === RESCUE_MODAL_TARGET.K8S && effectiveTarget.action.kind === K8S_REMEDIATION_KIND.REPAIR_ETCD_DATA_DIR" class="check-row">
            <input
              v-model="allowCleanRebootstrap"
              type="checkbox"
              class="ui-switch"
              data-testid="k8s-remediate-clean-rebootstrap-toggle"
              :disabled="submitting"
            />
            <span>Allow clean etcd re-bootstrap if bbolt is unrecoverable (preserves all PKI &amp; certs)</span>
          </label>

          <div v-if="!showFourEyesSection && fourEyesPayload" class="helper-toggle-only">
            <button type="button" class="btn btn-ghost btn-xs" data-testid="k8s-remediate-toggle-helper" @click="helperExpanded = true">
              4-Eyes Approval &amp; Canonical Payload (Optional)
            </button>
          </div>

          <FourEyesApprovalBar
            v-if="showFourEyesSection && fourEyesActionKind"
            v-model="approvalRequestId"
            :action-kind="fourEyesActionKind"
            :target-id="host.id"
            :target-label="host.hostname"
            :payload="fourEyesPayload"
            :mandatory="mandatoryFourEyes"
            :reason="`${effectiveTarget.label} on ${host.hostname}`"
            input-test-id="k8s-remediate-approval-id-input"
            queue-btn-test-id="k8s-remediate-queue-approval-btn"
            toggle-helper-test-id="k8s-remediate-toggle-helper"
            helper-test-id="k8s-remediate-approval-helper"
            :disabled="submitting"
          />

          <div class="modal-actions">
            <button type="button" class="btn btn-secondary" :disabled="submitting" @click="handleClose">Cancel</button>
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
.modal-head, .preview-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.modal-head { align-items: flex-start; }
.title-row, .result-head { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; }
.modal-sub { margin-top: 2px; font-size: var(--text-caption); color: var(--text-muted); }
.desc-copy { font-size: var(--text-body-sm); color: var(--text-secondary); }
.preview-box { display: flex; flex-direction: column; gap: 8px; padding: 12px; border-radius: var(--rounded-md); background-color: var(--bg-surface); border: 1px solid var(--color-border-subtle); }
.preview-code { font-size: 12px; color: var(--text-primary); word-break: break-word; }
.err-stack, .rem-form, .result-panel { display: flex; flex-direction: column; gap: 12px; flex: 1; }
.err-stack { gap: 4px; }
.sub-copy { font-size: 11px; color: var(--text-muted); }
.check-row { display: inline-flex; min-height: 24px; align-items: center; gap: 8px; font-size: var(--text-body-sm); cursor: pointer; }
.helper-toggle-only { display: flex; justify-content: flex-start; }
.terminal-pre { margin: 0; padding: 8px 12px; border-radius: var(--rounded-sm); background-color: var(--bg-terminal); border: 1px solid var(--color-border-subtle); font-size: 12px; max-height: 220px; overflow: auto; white-space: pre-wrap; word-break: break-word; }
.redacted-chip { display: inline-block; padding: 0 5px; margin: 0 1px; border-radius: var(--rounded-sm); background-color: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border); color: var(--color-status-warning); font-size: 11px; font-weight: 600; }
.modal-actions { display: flex; justify-content: flex-end; gap: 8px; flex-wrap: wrap; }
</style>
