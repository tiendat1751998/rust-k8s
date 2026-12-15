<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import {
  isFourEyesApprovalRequiredError,
  validateOptionalApprovalUuid,
} from '@/api/approvals';
import { ApiError } from '@/api/client';
import {
  ACTION_AGENT_TOKEN_ISSUE,
  ACTION_HOST_ENROLL_TOKEN,
  buildAgentTokenIssueApprovalPayload,
  getAgentCommandVerifyKey,
  issueAgentToken,
  issueEnrollToken,
  type ClusterSummaryDto,
  type IssueEnrollTokenResponse,
  type IssuedAgentTokenResponse,
} from '@/api/hosts';
import type { RuntimeKind } from '@/api/telemetry';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import { formatRelativeTime, isAbortError } from '@/utils/format';
import { MODAL_SELECT_UI } from '@/utils/selectUi';

const modalSelectUi = { ...MODAL_SELECT_UI };

const STANDALONE_SENTINEL = '__standalone__';
const HTTP_STATUS_CONFLICT = 409;
const API_ERROR_CONFLICT = 'CONFLICT' as const;
const MTLS_PORT = 8443;

const ENROLL_TRANSPORT_MODE = {
  SPIFFE_MTLS: 'spiffe_mtls',
  LEGACY_BEARER: 'legacy_bearer',
} as const;
type EnrollTransportMode =
  (typeof ENROLL_TRANSPORT_MODE)[keyof typeof ENROLL_TRANSPORT_MODE];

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
  }>(),
  {
    requireFourEyes: false,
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

const transportMode = ref<EnrollTransportMode>(ENROLL_TRANSPORT_MODE.SPIFFE_MTLS);
const hostname = ref('');
const runtimeKind = ref<RuntimeKind>(RUNTIME_KIND_VALUE.BARE_METAL);
const clusterId = ref(STANDALONE_SENTINEL);
const approvalRequestId = ref('');
const fourEyesRequired = ref(false);
const conflictError = ref(false);
const submitting = ref(false);
const errorMessage = ref<string | null>(null);
const issuedLegacy = ref<IssuedAgentTokenResponse | null>(null);
const issuedSpiffe = ref<IssueEnrollTokenResponse | null>(null);
const commandVerifyPubkey = ref<string>('');
const loadingVerifyKey = ref(false);

let submitController: AbortController | null = null;
let keyController: AbortController | null = null;
let awaitingStepUp = false;

const isSpiffeMode = computed(
  () => transportMode.value === ENROLL_TRANSPORT_MODE.SPIFFE_MTLS,
);

const hasIssuedResult = computed(() => Boolean(issuedSpiffe.value || issuedLegacy.value));

const clusterItems = computed(() => [
  { value: STANDALONE_SENTINEL, label: 'None (Standalone)' },
  ...props.clusters.map((c) => ({ value: c.id, label: `${c.name} (${c.kind})` })),
]);

const normalizedHostname = computed(() => hostname.value.trim().toLowerCase());

const selectedClusterId = computed<string | null>(() =>
  clusterId.value === STANDALONE_SENTINEL ? null : clusterId.value.trim() || null,
);

const showFourEyesSection = computed(
  () =>
    !isSpiffeMode.value &&
    (fourEyesRequired.value || (props.requireFourEyes && !auth.canBypassFourEyes)),
);

const approvalError = computed(() =>
  showFourEyesSection.value ? validateOptionalApprovalUuid(approvalRequestId.value) : null,
);

const approvalPayload = computed<Record<string, unknown> | null>(() =>
  !isSpiffeMode.value && normalizedHostname.value
    ? buildAgentTokenIssueApprovalPayload({
        hostname: normalizedHostname.value,
        runtime_kind: runtimeKind.value,
        cluster_id: selectedClusterId.value,
      })
    : null,
);

const controlPlaneMtlsUrl = computed(() => {
  const host =
    typeof window !== 'undefined' && window.location?.hostname
      ? window.location.hostname
      : 'control-plane.internal';
  return `wss://${host}:${MTLS_PORT}/api/v1/agent/tunnel`;
});

const spiffeDeploySnippet = computed(() => {
  const issued = issuedSpiffe.value;
  if (!issued) return '';
  const targetHost = issued.node_name?.trim()
    ? `<user>@${issued.node_name.trim()}`
    : '<user>@<host>';
  const lines = [
    `AGENT_ENROLL_TOKEN="${issued.token}" \\`,
    `CONTROL_PLANE_URL="${controlPlaneMtlsUrl.value}" \\`,
  ];
  if (commandVerifyPubkey.value) {
    lines.push(`AGENT_COMMAND_VERIFY_PUBKEY="${commandVerifyPubkey.value}" \\`);
  }
  lines.push(`BUILDER=musl ./deploy-agent.sh ${targetHost}`);
  return lines.join('\n');
});

const canSubmitForm = computed(() => {
  if (submitting.value) return false;
  if (isSpiffeMode.value) return true;
  return Boolean(hostname.value.trim()) && !approvalError.value;
});

function abortInFlight(): void {
  submitController?.abort();
  submitController = null;
  keyController?.abort();
  keyController = null;
}

function wipeSensitiveState(): void {
  issuedLegacy.value = null;
  issuedSpiffe.value = null;
  approvalRequestId.value = '';
  fourEyesRequired.value = false;
  conflictError.value = false;
}

function resetForm(): void {
  abortInFlight();
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
  transportMode.value = ENROLL_TRANSPORT_MODE.SPIFFE_MTLS;
  hostname.value = '';
  runtimeKind.value = RUNTIME_KIND_VALUE.BARE_METAL;
  clusterId.value = STANDALONE_SENTINEL;
  errorMessage.value = null;
  wipeSensitiveState();
}

async function fetchCommandVerifyKey(): Promise<void> {
  if (!auth.isAuthenticated) return;
  keyController?.abort();
  const ctrl = new AbortController();
  keyController = ctrl;
  loadingVerifyKey.value = true;
  try {
    const res = await getAgentCommandVerifyKey(ctrl.signal);
    if (ctrl.signal.aborted) return;
    commandVerifyPubkey.value = res.data?.command_verify_pubkey_hex ?? '';
  } catch (err) {
    if (isAbortError(err)) return;
    commandVerifyPubkey.value = '';
  } finally {
    if (keyController === ctrl) {
      loadingVerifyKey.value = false;
    }
  }
}

function switchTransportMode(next: EnrollTransportMode): void {
  if (submitting.value || hasIssuedResult.value) return;
  transportMode.value = next;
  errorMessage.value = null;
  conflictError.value = false;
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
        void fetchCommandVerifyKey();
      }
      window.addEventListener('keydown', onKeydown);
    } else {
      abortInFlight();
      if (awaitingStepUp) {
        awaitingStepUp = false;
        app.cancelStepUp();
      }
      wipeSensitiveState();
      errorMessage.value = null;
      window.removeEventListener('keydown', onKeydown);
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  abortInFlight();
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
  wipeSensitiveState();
  window.removeEventListener('keydown', onKeydown);
});

async function submitEnroll(): Promise<void> {
  if (!canSubmitForm.value) return;
  const cleanHost = hostname.value.trim();

  submitController?.abort();
  const ctrl = new AbortController();
  submitController = ctrl;
  submitting.value = true;
  errorMessage.value = null;
  conflictError.value = false;

  try {
    if (isSpiffeMode.value) {
      awaitingStepUp = true;
      let stepUpToken: string | null = null;
      try {
        stepUpToken = await app.requestStepUp({
          actionSummary: cleanHost
            ? `Issue SPIFFE mTLS Enroll Token (${cleanHost})`
            : 'Issue SPIFFE mTLS Enroll Token',
          resourceId: auth.workspaceId,
          action: ACTION_HOST_ENROLL_TOKEN,
          targetId: auth.workspaceId,
        });
      } finally {
        awaitingStepUp = false;
      }
      if (!stepUpToken || ctrl.signal.aborted) return;

      const res = await issueEnrollToken(
        { node_name: cleanHost || null },
        { workspaceId: auth.workspaceId, stepUpToken, signal: ctrl.signal },
      );
      if (ctrl.signal.aborted) return;
      issuedSpiffe.value = res.data;
      emit('enrolled');
      return;
    }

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
    issuedLegacy.value = res.data;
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
          <button
            type="button"
            class="btn btn-ghost icon-btn"
            aria-label="Close modal"
            :disabled="submitting"
            @click="handleClose"
          >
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

        <form v-if="!hasIssuedResult" class="enroll-form" @submit.prevent="submitEnroll">
          <div class="field-group is-full-width">
            <span class="field-label">Enrollment Transport</span>
            <div class="segmented-control mode-seg" role="group" aria-label="Agent enrollment mode">
              <button
                type="button"
                class="segmented-btn"
                :class="{ 'is-active': isSpiffeMode }"
                :aria-pressed="isSpiffeMode"
                data-testid="enroll-mode-spiffe"
                :disabled="submitting"
                @click="switchTransportMode(ENROLL_TRANSPORT_MODE.SPIFFE_MTLS)"
              >
                SPIFFE mTLS Bootstrap (k8se_ → :8443)
              </button>
              <button
                type="button"
                class="segmented-btn"
                :class="{ 'is-active': !isSpiffeMode }"
                :aria-pressed="!isSpiffeMode"
                data-testid="enroll-mode-legacy"
                :disabled="submitting"
                @click="switchTransportMode(ENROLL_TRANSPORT_MODE.LEGACY_BEARER)"
              >
                Legacy Bearer Token (k8sa_)
              </button>
            </div>
          </div>

          <div v-if="isSpiffeMode" class="spiffe-callout" role="status" data-testid="enroll-spiffe-callout">
            <div class="spiffe-callout-head">
              <BaseIcon name="shield-check" :size="14" />
              <strong>Recommended Zero-SSH Bootstrap</strong>
            </div>
            <p class="spiffe-callout-copy">
              Issues a single-use 15-minute <code>k8se_</code> token for automatic SPIFFE X.509 mTLS
              provisioning over port <code>:8443</code> with Ed25519 command-lease verification.
            </p>
            <div v-if="commandVerifyPubkey" class="verify-key-row">
              <span class="verify-key-label">Command Verify Pubkey:</span>
              <code class="font-mono verify-key-val" data-testid="enroll-verify-pubkey">{{ commandVerifyPubkey }}</code>
              <CopyButton :value="commandVerifyPubkey" size="xs" aria-label="Copy command verify pubkey" />
            </div>
            <span v-else-if="loadingVerifyKey" class="verify-key-label">Loading Ed25519 verify key...</span>
          </div>

          <div class="field-group">
            <label :for="hostId" class="field-label">
              {{ isSpiffeMode ? 'Target Hostname (Optional Hint)' : 'Hostname' }}
            </label>
            <input
              :id="hostId"
              v-model="hostname"
              data-testid="enroll-hostname-input"
              type="text"
              class="input font-mono"
              placeholder="edge-node-01.lan"
              :required="!isSpiffeMode"
              :disabled="submitting"
            />
          </div>

          <template v-if="!isSpiffeMode">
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
              :allow-solo-bypass="auth.canBypassFourEyes && !fourEyesRequired"
              :reason="normalizedHostname ? `Issue enrollment token for host '${normalizedHostname}'` : 'Issue agent enrollment token'"
              input-test-id="enroll-approval-id-input"
              queue-btn-test-id="enroll-queue-approval-btn"
              toggle-helper-test-id="enroll-toggle-helper"
              :disabled="submitting"
            />
          </template>

          <div class="modal-actions">
            <button type="button" class="btn btn-secondary" :disabled="submitting" @click="handleClose">
              Cancel
            </button>
            <button
              type="submit"
              class="btn btn-primary"
              data-testid="enroll-submit-btn"
              :disabled="!canSubmitForm"
            >
              <span v-if="submitting" class="spinner" aria-hidden="true" />
              <span>{{ isSpiffeMode ? 'Issue SPIFFE mTLS Token' : 'Generate Single-Use Token' }}</span>
            </button>
          </div>
        </form>

        <div v-else-if="issuedSpiffe" class="issued-box" data-testid="enroll-spiffe-issued">
          <p class="issued-note">
            Single-use SPIFFE mTLS bootstrap token issued
            <template v-if="issuedSpiffe.node_name">
              for <strong class="font-mono">{{ issuedSpiffe.node_name }}</strong>
            </template>
            · expires {{ formatRelativeTime(issuedSpiffe.expires_at) }} · wiped on close.
          </p>

          <div class="snippet-wrap">
            <div class="snippet-bar">
              <span class="font-mono text-xs text-[var(--text-muted)]">Bootstrap Token (Single-Use)</span>
              <CopyButton :value="issuedSpiffe.token" label="Copy Token" size="xs" />
            </div>
            <pre class="snippet-pre font-mono" data-testid="enroll-spiffe-token">{{ issuedSpiffe.token }}</pre>
          </div>

          <div class="snippet-wrap">
            <div class="snippet-bar">
              <span class="font-mono text-xs text-[var(--text-muted)]">1-Command Static musl Rollout</span>
              <CopyButton :value="spiffeDeploySnippet" label="Copy Command" size="xs" />
            </div>
            <pre class="snippet-pre font-mono" data-testid="enroll-spiffe-snippet">{{ spiffeDeploySnippet }}</pre>
          </div>

          <p class="issued-help">
            Run this command from your workstation to cross-compile the static <code class="font-mono">musl</code>
            agent binary and bootstrap mTLS automatically. Privileged actions are unlocked afterwards via
            signed Zero-SSH Capability Leases directly in the Node Cockpit.
          </p>

          <div class="modal-actions">
            <button type="button" class="btn btn-primary" @click="handleClose">
              Done &amp; Wipe Token
            </button>
          </div>
        </div>

        <div v-else-if="issuedLegacy" class="issued-box">
          <p class="issued-note">
            Single-use token issued for <strong class="font-mono">{{ issuedLegacy.hostname }}</strong>; cleared on close.
          </p>
          <div class="snippet-wrap">
            <div class="snippet-bar">
              <span class="font-mono text-xs text-[var(--text-muted)]">Install Command</span>
              <CopyButton :value="issuedLegacy.enroll_snippet" label="Copy Command" />
            </div>
            <pre class="snippet-pre font-mono">{{ issuedLegacy.enroll_snippet }}</pre>
          </div>
          <p class="issued-help">
            Deploy via <code class="font-mono">BUILDER=musl ./deploy-agent.sh</code>. Afterwards, manage privileged
            agent operations directly via Zero-SSH Capability Leases in the Node Cockpit.
          </p>
          <div class="modal-actions">
            <button type="button" class="btn btn-primary" @click="handleClose">
              Done &amp; Mask Token
            </button>
          </div>
        </div>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.enroll-dialog { width: min(620px, 95vw); max-height: 90vh; overflow-y: auto; }
.modal-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; }
.modal-alert { margin-top: 12px; }
.enroll-form, .issued-box { margin-top: 16px; display: flex; flex-direction: column; gap: 12px; }
.spiffe-callout {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 10px 12px;
  border-radius: var(--rounded-md);
  background-color: var(--surface-2);
  border: 1px solid var(--color-border-elevated);
}
.spiffe-callout-head {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: var(--text-caption);
  color: var(--text-primary);
}
.spiffe-callout-copy {
  margin: 0;
  font-size: var(--text-caption);
  color: var(--text-secondary);
  line-height: 1.45;
}
.verify-key-row {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.verify-key-label {
  font-size: 11px;
  color: var(--text-muted);
}
.verify-key-val {
  font-size: 11px;
  color: var(--text-primary);
  word-break: break-all;
}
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
