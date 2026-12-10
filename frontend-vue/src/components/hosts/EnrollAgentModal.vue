<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import {
  isFourEyesApprovalRequiredError,
  validateOptionalApprovalUuid,
} from '@/api/approvals';
import { ApiError } from '@/api/client';
import {
  ACTION_AGENT_TOKEN_ISSUE,
  buildAgentTokenIssueApprovalPayload,
  issueAgentToken,
  type ClusterSummaryDto,
  type IssuedAgentTokenResponse,
} from '@/api/hosts';
import type { RuntimeKind } from '@/api/telemetry';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import { isAbortError } from '@/utils/format';
import { MODAL_SELECT_UI } from '@/utils/selectUi';

const modalSelectUi = { ...MODAL_SELECT_UI };

const STANDALONE_SENTINEL = '__standalone__';
const HTTP_STATUS_CONFLICT = 409;
const API_ERROR_CONFLICT = 'CONFLICT' as const;

const RUNTIME_KIND_VALUE = {
  BARE_METAL: 'bare_metal',
  DOCKER: 'docker',
  DOCKER_SWARM: 'docker_swarm',
  KUBERNETES: 'kubernetes',
} as const;

const RUNTIME_ITEMS = [
  { value: RUNTIME_KIND_VALUE.BARE_METAL, label: 'Bare-Metal Linux' },
  { value: RUNTIME_KIND_VALUE.DOCKER, label: 'Standalone Docker' },
  { value: RUNTIME_KIND_VALUE.DOCKER_SWARM, label: 'Docker Swarm' },
  { value: RUNTIME_KIND_VALUE.KUBERNETES, label: 'Kubernetes Node' },
];

const props = withDefaults(
  defineProps<{
    open: boolean;
    clusters: ClusterSummaryDto[];
    requireFourEyes?: boolean;
    isSoloDevops?: boolean;
  }>(),
  {
    requireFourEyes: false,
    isSoloDevops: undefined,
  },
);

const emit = defineEmits<{
  close: [];
  enrolled: [];
}>();

const app = useAppStore();
const auth = useAuthStore();
const titleId = `enroll-title-${useId()}`;
const hostId = `enroll-host-${useId()}`;
const runtimeId = `enroll-rt-${useId()}`;
const clusterIdEl = `enroll-cluster-${useId()}`;

const hostname = ref('');
const runtimeKind = ref<RuntimeKind>(RUNTIME_KIND_VALUE.BARE_METAL);
const clusterId = ref(STANDALONE_SENTINEL);
const approvalRequestId = ref('');
const fourEyesRequired = ref(false);
const conflictError = ref(false);
const submitting = ref(false);
const errorMessage = ref<string | null>(null);
const issued = ref<IssuedAgentTokenResponse | null>(null);

let submitController: AbortController | null = null;

const clusterItems = computed(() => [
  { value: STANDALONE_SENTINEL, label: 'None (Standalone)' },
  ...props.clusters.map((c) => ({ value: c.id, label: `${c.name} (${c.kind})` })),
]);

const normalizedHostname = computed(() => hostname.value.trim().toLowerCase());

const selectedClusterId = computed<string | null>(() =>
  clusterId.value === STANDALONE_SENTINEL ? null : clusterId.value.trim() || null,
);

const effectiveSoloBypass = computed(() =>
  props.isSoloDevops !== undefined ? props.isSoloDevops : auth.canBypassFourEyes,
);

const showFourEyesSection = computed(
  () =>
    fourEyesRequired.value ||
    (props.requireFourEyes && !effectiveSoloBypass.value),
);

const approvalError = computed(() =>
  showFourEyesSection.value ? validateOptionalApprovalUuid(approvalRequestId.value) : null,
);

const approvalPayload = computed<Record<string, unknown> | null>(() =>
  normalizedHostname.value
    ? buildAgentTokenIssueApprovalPayload({
        hostname: normalizedHostname.value,
        runtime_kind: runtimeKind.value,
        cluster_id: selectedClusterId.value,
      })
    : null,
);

function abortInFlight(): void {
  submitController?.abort();
  submitController = null;
}

function wipeSensitiveState(): void {
  issued.value = null;
  approvalRequestId.value = '';
  fourEyesRequired.value = false;
  conflictError.value = false;
}

function resetForm(): void {
  abortInFlight();
  hostname.value = '';
  runtimeKind.value = RUNTIME_KIND_VALUE.BARE_METAL;
  clusterId.value = STANDALONE_SENTINEL;
  errorMessage.value = null;
  wipeSensitiveState();
}

function handleClose(): void {
  if (submitting.value) return;
  resetForm();
  emit('close');
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && props.open && !submitting.value && !app.stepUpPrompt) {
    event.preventDefault();
    handleClose();
  }
}

watch(
  [() => props.open, () => auth.workspaceId],
  ([isOpen, wsId], prev) => {
    const wasOpen = prev?.[0] ?? false;
    const prevWsId = prev?.[1];
    if (isOpen) {
      if (!wasOpen || wsId !== prevWsId) {
        resetForm();
      }
      window.addEventListener('keydown', onKeydown);
    } else {
      abortInFlight();
      wipeSensitiveState();
      errorMessage.value = null;
      window.removeEventListener('keydown', onKeydown);
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  abortInFlight();
  wipeSensitiveState();
  window.removeEventListener('keydown', onKeydown);
});

async function submitEnroll(): Promise<void> {
  const cleanHost = hostname.value.trim();
  if (!cleanHost || submitting.value || approvalError.value) return;
  abortInFlight();
  const ctrl = new AbortController();
  submitController = ctrl;
  submitting.value = true;
  errorMessage.value = null;
  conflictError.value = false;
  try {
    const cleanApprovalId = showFourEyesSection.value
      ? approvalRequestId.value.trim() || undefined
      : undefined;
    const res = await issueAgentToken(
      {
        hostname: cleanHost,
        runtime_kind: runtimeKind.value,
        cluster_id: selectedClusterId.value,
      },
      { approvalRequestId: cleanApprovalId, signal: ctrl.signal },
    );
    if (ctrl.signal.aborted) return;
    issued.value = res.data;
    approvalRequestId.value = '';
    fourEyesRequired.value = false;
    emit('enrolled');
  } catch (err) {
    if (isAbortError(err)) return;
    if (isFourEyesApprovalRequiredError(err)) {
      fourEyesRequired.value = true;
      errorMessage.value =
        err instanceof Error ? err.message : '4-Eyes approval is required to enroll an agent host.';
    } else if (
      err instanceof ApiError &&
      (err.status === HTTP_STATUS_CONFLICT || err.code === API_ERROR_CONFLICT)
    ) {
      conflictError.value = true;
      errorMessage.value = `Host "${cleanHost}" is already enrolled. Use Rotate Token on the existing host instead of re-enrolling.`;
    } else {
      errorMessage.value = err instanceof Error ? err.message : 'Failed to issue enrollment token.';
    }
  } finally {
    if (submitController === ctrl) {
      submitController = null;
    }
    submitting.value = false;
  }
}
</script>

<template>
  <Teleport to="body">
    <div v-if="open" class="modal-backdrop" @click.self="!submitting && handleClose()">
      <section class="modal-dialog enroll-dialog" role="dialog" aria-modal="true" :aria-labelledby="titleId">
        <header class="modal-head">
          <h2 :id="titleId" class="modal-title">Enroll Zero-SSH Edge Host</h2>
          <button type="button" class="btn btn-ghost icon-btn" aria-label="Close modal" @click="handleClose">
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <div
          v-if="errorMessage"
          class="alert-banner modal-alert"
          role="alert"
          :data-testid="conflictError ? 'enroll-conflict-alert' : 'enroll-error-alert'"
        >
          <BaseIcon name="alert-circle" :size="16" />
          <span>{{ errorMessage }}</span>
        </div>

        <form v-if="!issued" class="enroll-form" @submit.prevent="submitEnroll">
          <div class="field-group">
            <label :for="hostId" class="field-label">Hostname</label>
            <input
              :id="hostId"
              v-model="hostname"
              data-testid="enroll-hostname-input"
              type="text"
              class="input font-mono"
              placeholder="edge-node-01.lan"
              required
              :disabled="submitting"
            />
          </div>

          <div class="field-group">
            <span class="field-label">Runtime Kind</span>
            <USelectMenu
              :id="runtimeId"
              v-model="runtimeKind"
              :items="RUNTIME_ITEMS"
              value-key="value"
              label-key="label"
              :search-input="false"
              size="sm"
              color="neutral"
              variant="outline"
              aria-label="Runtime Kind"
              :disabled="submitting"
              :ui="modalSelectUi"
            />
          </div>

          <div v-if="clusters.length > 0" class="field-group">
            <span class="field-label">Cluster Binding</span>
            <USelectMenu
              :id="clusterIdEl"
              v-model="clusterId"
              :items="clusterItems"
              value-key="value"
              label-key="label"
              :search-input="false"
              size="sm"
              color="neutral"
              variant="outline"
              aria-label="Cluster Binding"
              :disabled="submitting"
              :ui="modalSelectUi"
            />
          </div>

          <FourEyesApprovalBar
            v-if="showFourEyesSection"
            v-model="approvalRequestId"
            :action-kind="ACTION_AGENT_TOKEN_ISSUE"
            :target-id="normalizedHostname"
            :target-label="normalizedHostname || 'Agent Host'"
            :payload="approvalPayload"
            :mandatory="requireFourEyes || fourEyesRequired"
            :allow-solo-bypass="!fourEyesRequired"
            :reason="normalizedHostname ? `Issue enrollment token for host '${normalizedHostname}'` : 'Issue agent enrollment token'"
            input-test-id="enroll-approval-id-input"
            queue-btn-test-id="enroll-queue-approval-btn"
            toggle-helper-test-id="enroll-toggle-helper"
            :disabled="submitting"
          />

          <div class="modal-actions">
            <button type="button" class="btn btn-secondary" :disabled="submitting" @click="handleClose">
              Cancel
            </button>
            <button
              type="submit"
              class="btn btn-primary"
              data-testid="enroll-submit-btn"
              :disabled="submitting || !hostname.trim() || Boolean(approvalError)"
            >
              <span v-if="submitting" class="spinner" aria-hidden="true" />
              <span>Generate Single-Use Token</span>
            </button>
          </div>
        </form>

        <div v-else class="issued-box">
          <p class="issued-note">
            Single-use token issued for <strong class="font-mono">{{ issued.hostname }}</strong>; cleared on close.
          </p>
          <div class="snippet-wrap">
            <div class="snippet-bar">
              <span class="font-mono text-xs text-[var(--text-muted)]">Install Command</span>
              <CopyButton :value="issued.enroll_snippet" label="Copy Command" />
            </div>
            <pre class="snippet-pre font-mono">{{ issued.enroll_snippet }}</pre>
          </div>
          <p class="issued-help">
            Place <code class="font-mono">CONTROL_PLANE_URL</code> and <code class="font-mono">AGENT_AUTH_TOKEN</code> in
            <code class="font-mono">/etc/k8s-agent/secrets.env</code> (<code class="font-mono">chmod 0600</code>) and run
            <code class="font-mono">./deploy-agent.sh</code>.
          </p>
          <div class="modal-actions">
            <button type="button" class="btn btn-primary" @click="handleClose">
              Done & Mask Token
            </button>
          </div>
        </div>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.enroll-dialog { width: min(560px, 95vw); max-height: 90vh; overflow-y: auto; }
.modal-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; }
.modal-alert { margin-top: 12px; }
.enroll-form, .issued-box { margin-top: 16px; display: flex; flex-direction: column; gap: 12px; }
.issued-note { font-size: var(--text-body-sm); color: var(--text-secondary); }
.snippet-wrap { display: flex; flex-direction: column; gap: 4px; }
.snippet-bar { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.issued-help { margin: 0; font-size: var(--text-caption); color: var(--text-muted); line-height: 1.45; }
.snippet-pre {
  margin: 0;
  padding: 12px;
  border-radius: var(--rounded-md);
  background-color: var(--bg-terminal);
  border: 1px solid var(--color-border-subtle);
  font-size: 12px;
  white-space: pre-wrap;
  word-break: break-all;
}
.modal-actions { display: flex; justify-content: flex-end; gap: 8px; flex-wrap: wrap; margin-top: 4px; }
</style>
