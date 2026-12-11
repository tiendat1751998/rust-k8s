<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import { APPROVAL_UUID_REGEX } from '@/api/approvals';
import {
  ACTION_HOST_NGINX_MUTATE,
  AGENT_ALLOW_CERTBOT_ENV,
  buildNginxCertbotApprovalPayload,
  isCertbotDisabledError,
  issueHostNginxCertbot,
  validateCertbotEmailClient,
  validateRfcFqdnClient,
  type IssueNginxTlsCertResult,
} from '@/api/sysops';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import { isAbortError } from '@/utils/format';

const props = defineProps<{
  open: boolean;
  nodeId: string;
  hostname: string;
  initialDomain?: string;
}>();

const emit = defineEmits<{
  close: [];
  issued: [result: IssueNginxTlsCertResult];
}>();

const app = useAppStore();
const auth = useAuthStore();
const uid = useId();
const titleId = `cb-title-${uid}`;
const domainId = `cb-domain-${uid}`;
const emailId = `cb-email-${uid}`;
const stagingId = `cb-staging-${uid}`;

const domain = ref('');
const email = ref('');
const staging = ref(false);
const approvalRequestId = ref('');
const issuing = ref(false);
const errorMessage = ref<string | null>(null);
const certbotDisabledMessage = ref<string | null>(null);

let issueController: AbortController | null = null;
let awaitingStepUp = false;

const domainError = computed(() => validateRfcFqdnClient(domain.value));
const emailError = computed(() => validateCertbotEmailClient(email.value));

const approvalPayload = computed<Record<string, unknown> | null>(() => {
  if (!props.nodeId || domainError.value || emailError.value) return null;
  return buildNginxCertbotApprovalPayload(props.nodeId, {
    domain: domain.value.trim().toLowerCase(),
    email: email.value.trim(),
    staging: staging.value,
  });
});

const canIssue = computed(() => {
  if (issuing.value || !props.nodeId || Boolean(domainError.value) || Boolean(emailError.value)) {
    return false;
  }
  return auth.canBypassFourEyes || APPROVAL_UUID_REGEX.test(approvalRequestId.value.trim());
});

function cancelStepUpIfWaiting(): void {
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
}

function abortInFlight(): void {
  issueController?.abort();
  issueController = null;
  issuing.value = false;
  cancelStepUpIfWaiting();
}

async function handleIssue(): Promise<void> {
  if (!canIssue.value || !props.nodeId) return;
  issueController?.abort();
  const ctrl = new AbortController();
  issueController = ctrl;
  issuing.value = true;
  errorMessage.value = null;
  certbotDisabledMessage.value = null;
  const cleanDomain = domain.value.trim().toLowerCase();

  try {
    awaitingStepUp = true;
    let stepUpToken: string | null = null;
    try {
      stepUpToken = await app.requestStepUp({
        actionSummary: `Issue TLS certificate via Certbot for ${cleanDomain} on ${props.hostname}`,
        resourceId: props.nodeId,
        action: ACTION_HOST_NGINX_MUTATE,
        targetId: props.nodeId,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stepUpToken || ctrl.signal.aborted) return;

    const res = await issueHostNginxCertbot(
      props.nodeId,
      {
        domain: cleanDomain,
        email: email.value.trim(),
        staging: staging.value,
      },
      {
        stepUpToken,
        approvalRequestId: approvalRequestId.value.trim() || undefined,
        signal: ctrl.signal,
      },
    );
    if (issueController !== ctrl || ctrl.signal.aborted) return;
    approvalRequestId.value = '';
    emit('issued', res.data);
    emit('close');
  } catch (err) {
    if (isAbortError(err) || issueController !== ctrl) return;
    if (isCertbotDisabledError(err)) {
      certbotDisabledMessage.value = err instanceof Error ? err.message : 'Certbot TLS issuance is disabled on this agent.';
    } else {
      errorMessage.value = err instanceof Error ? err.message : 'Failed to issue TLS certificate via Certbot.';
    }
  } finally {
    if (issueController === ctrl) {
      issueController = null;
      issuing.value = false;
    }
  }
}

function handleClose(): void {
  if (issuing.value) return;
  abortInFlight();
  emit('close');
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && props.open && !issuing.value && !app.stepUpPrompt) {
    event.preventDefault();
    handleClose();
  }
}

watch(
  () => [props.open, props.nodeId, props.initialDomain ?? ''] as const,
  ([isOpen, , nextInitial]) => {
    if (isOpen) {
      domain.value = nextInitial.trim();
      errorMessage.value = null;
      certbotDisabledMessage.value = null;
      approvalRequestId.value = '';
      window.addEventListener('keydown', onKeydown);
    } else {
      window.removeEventListener('keydown', onKeydown);
      abortInFlight();
    }
  },
  { immediate: true },
);

watch(
  () => auth.workspaceId,
  () => {
    abortInFlight();
  },
);

onUnmounted(() => {
  window.removeEventListener('keydown', onKeydown);
  abortInFlight();
});
</script>

<template>
  <Teleport to="body">
    <div
      v-if="open"
      class="modal-backdrop certbot-backdrop"
      data-testid="host-certbot-modal"
      @click.self="handleClose"
    >
      <section class="modal-dialog certbot-dialog" role="dialog" aria-modal="true" :aria-labelledby="titleId">
        <header class="modal-head">
          <div class="head-meta">
            <h2 :id="titleId" class="modal-title font-mono">Issue TLS Certificate (Certbot)</h2>
            <span class="sub-copy font-mono">{{ hostname }} · Let's Encrypt HTTP-01 via Nginx</span>
          </div>
          <button
            type="button"
            class="btn btn-ghost icon-btn"
            aria-label="Close Certbot dialog"
            :disabled="issuing"
            @click="handleClose"
          >
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <div
          v-if="certbotDisabledMessage"
          class="certbot-guidance"
          role="alert"
          data-testid="certbot-disabled-guidance"
        >
          <div class="guidance-head">
            <BaseIcon name="lucide:shield-alert" :size="16" />
            <strong>Certbot Issuance Disabled (Fail-Closed Default)</strong>
          </div>
          <p class="guidance-msg">{{ certbotDisabledMessage }}</p>
          <p class="guidance-steps font-mono">
            To opt in on {{ hostname }}, set <code>{{ AGENT_ALLOW_CERTBOT_ENV }}=true</code> in
            <code>/etc/k8s-agent/env</code>, ensure <code>certbot</code> is installed, and restart
            <code>k8s-agent</code>.
          </p>
        </div>

        <div v-if="errorMessage" class="alert-banner" role="alert" data-testid="certbot-error">
          <BaseIcon name="alert-circle" :size="15" />
          <span>{{ errorMessage }}</span>
        </div>

        <div class="certbot-fields">
          <div class="field-group">
            <label :for="domainId" class="field-label">Public Domain (FQDN)</label>
            <input
              :id="domainId"
              v-model="domain"
              type="text"
              class="input input-sm font-mono"
              data-testid="certbot-domain-input"
              placeholder="app.example.com"
              :disabled="issuing"
              autocomplete="off"
            />
            <span v-if="domain.trim() && domainError" class="field-err">{{ domainError }}</span>
            <span v-else class="field-hint">Single public FQDN (no wildcards or reserved local TLDs).</span>
          </div>

          <div class="field-group">
            <label :for="emailId" class="field-label">ACME Contact Email</label>
            <input
              :id="emailId"
              v-model="email"
              type="email"
              class="input input-sm font-mono"
              data-testid="certbot-email-input"
              placeholder="ops@example.com"
              :disabled="issuing"
              autocomplete="email"
            />
            <span v-if="email.trim() && emailError" class="field-err">{{ emailError }}</span>
          </div>

          <label :for="stagingId" class="staging-toggle">
            <input
              :id="stagingId"
              v-model="staging"
              type="checkbox"
              class="ui-switch"
              data-testid="certbot-staging-toggle"
              :disabled="issuing"
            />
            <span class="staging-copy">
              <strong>Use Let's Encrypt Staging CA</strong>
              <span class="field-hint">Recommended while verifying DNS &amp; HTTP-01 reachability to avoid production rate limits.</span>
            </span>
          </label>
        </div>

        <FourEyesApprovalBar
          v-model="approvalRequestId"
          :action-kind="ACTION_HOST_NGINX_MUTATE"
          :target-id="nodeId"
          :target-label="`${hostname}:certbot:${domain.trim() || 'domain'}`"
          :payload="approvalPayload"
          :mandatory="true"
          :reason="`Issue TLS certificate via Certbot for ${domain.trim()} on ${hostname}`"
          input-test-id="certbot-approval-input"
          queue-btn-test-id="certbot-queue-approval-btn"
          :disabled="issuing"
        />

        <footer class="modal-actions">
          <button type="button" class="btn btn-secondary" :disabled="issuing" @click="handleClose">
            Cancel
          </button>
          <button
            type="button"
            class="btn btn-primary"
            data-testid="certbot-issue-btn"
            :disabled="!canIssue"
            @click="handleIssue"
          >
            <span v-if="issuing" class="spinner" aria-hidden="true" />
            <BaseIcon v-else name="lucide:shield-check" :size="14" />
            <span>{{ issuing ? 'Issuing Certificate...' : 'Issue TLS Certificate' }}</span>
          </button>
        </footer>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.certbot-backdrop {
  z-index: 120;
}

.certbot-dialog {
  width: min(560px, 95vw);
  max-height: 90vh;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.modal-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
}

.head-meta {
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
}

.modal-title {
  font-size: var(--text-title-sm);
  font-weight: 600;
}

.sub-copy,
.field-hint {
  font-size: 11px;
  color: var(--text-muted);
}

.field-err {
  font-size: 11px;
  color: var(--color-status-offline);
}

.certbot-fields {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.staging-toggle {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  padding: 10px 12px;
  border-radius: var(--rounded-md);
  border: 1px solid var(--color-border-subtle);
  background-color: var(--surface-1);
  cursor: pointer;
}

.staging-copy {
  display: flex;
  flex-direction: column;
  gap: 2px;
  font-size: var(--text-caption);
  color: var(--text-primary);
}

.certbot-guidance {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 12px;
  border-radius: var(--rounded-md);
  background-color: var(--color-status-warning-bg);
  border: 1px solid var(--color-status-warning-border);
  color: var(--color-status-warning);
  font-size: var(--text-caption);
}

.guidance-head {
  display: flex;
  align-items: center;
  gap: 8px;
}

.guidance-msg,
.guidance-steps {
  margin: 0;
  color: var(--text-primary);
  line-height: 1.45;
}

.guidance-steps {
  font-size: 11px;
  color: var(--text-secondary);
}

.modal-actions {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 8px;
  flex-wrap: wrap;
  padding-top: 8px;
  border-top: 1px solid var(--color-border-subtle);
}

@media (max-width: 767.98px) {
  .modal-actions .btn {
    min-height: 44px;
  }
}
</style>
