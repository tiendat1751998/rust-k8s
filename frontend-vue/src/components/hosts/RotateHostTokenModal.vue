<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref, useId, watch } from 'vue';
import {
  isFourEyesApprovalRequiredError,
  validateOptionalApprovalUuid,
} from '@/api/approvals';
import {
  buildHostRotateTokenApprovalPayload,
  DEFAULT_TOKEN_GRACE_SECS,
  MAX_TOKEN_GRACE_SECS,
  MIN_TOKEN_GRACE_SECS,
  revokePrevHostToken,
  rotateHostToken,
  TOKEN_GRACE_PRESETS,
  validateGraceSecs,
  type RevokePrevHostTokenResponse,
  type RotateHostTokenResponse,
} from '@/api/devsecops';
import type { HostSummaryDto } from '@/api/hosts';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import { formatRelativeTime, formatUtcTimestamp } from '@/utils/format';

const props = withDefaults(
  defineProps<{
    open: boolean;
    host: HostSummaryDto | null;
    requireFourEyes?: boolean;
  }>(),
  {
    requireFourEyes: false,
  },
);

const emit = defineEmits<{
  close: [];
  rotated: [];
}>();

const app = useAppStore();
const auth = useAuthStore();
const uid = useId();
const titleId = `rot-host-title-${uid}`;
const graceId = `rot-host-grace-${uid}`;
const graceErrId = `rot-host-grace-err-${uid}`;

const closeBtnRef = ref<HTMLButtonElement | null>(null);
const graceSecsRaw = ref(String(DEFAULT_TOKEN_GRACE_SECS));
const approvalRequestId = ref('');
const fourEyesRequired = ref(false);
const helperExpanded = ref(false);

const submitting = ref(false);
const revokingPrev = ref(false);
const errorMessage = ref<string | null>(null);
const rotatedResult = ref<RotateHostTokenResponse | null>(null);
const revokedResult = ref<RevokePrevHostTokenResponse | null>(null);

let awaitingStepUp = false;
let previousFocused: HTMLElement | null = null;

const parsedGraceSecs = computed(() => {
  const trimmed = String(graceSecsRaw.value).trim();
  if (!trimmed) return Number.NaN;
  return Number(trimmed);
});

const graceError = computed(() => validateGraceSecs(parsedGraceSecs.value));
const approvalError = computed(() => validateOptionalApprovalUuid(approvalRequestId.value));
const validationError = computed(() => graceError.value ?? approvalError.value ?? null);

const showFourEyesSection = computed(
  () => props.requireFourEyes || fourEyesRequired.value || helperExpanded.value,
);

const rotateApprovalPayload = computed<Record<string, unknown> | null>(() => {
  if (!props.host || graceError.value) return null;
  return buildHostRotateTokenApprovalPayload(props.host.id, parsedGraceSecs.value);
});

function wipeTransientSecrets(): void {
  rotatedResult.value = null;
  revokedResult.value = null;
  approvalRequestId.value = '';
}

function resetModal(): void {
  graceSecsRaw.value = String(DEFAULT_TOKEN_GRACE_SECS);
  fourEyesRequired.value = false;
  helperExpanded.value = false;
  errorMessage.value = null;
  wipeTransientSecrets();
}

function handleClose(): void {
  if (submitting.value || revokingPrev.value) return;
  resetModal();
  emit('close');
}

function onKeydown(event: KeyboardEvent): void {
  if (
    event.key === 'Escape' &&
    props.open &&
    !submitting.value &&
    !revokingPrev.value &&
    !app.stepUpPrompt
  ) {
    event.preventDefault();
    handleClose();
  }
}

watch(
  [() => props.open, () => props.host?.id],
  async ([isOpen]) => {
    if (isOpen) {
      previousFocused =
        document.activeElement instanceof HTMLElement ? document.activeElement : null;
      resetModal();
      window.addEventListener('keydown', onKeydown);
      await nextTick();
      closeBtnRef.value?.focus();
    } else {
      window.removeEventListener('keydown', onKeydown);
      if (awaitingStepUp) {
        awaitingStepUp = false;
        app.cancelStepUp();
      }
      resetModal();
      previousFocused?.focus();
      previousFocused = null;
    }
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
    resetModal();
  },
);

onUnmounted(() => {
  window.removeEventListener('keydown', onKeydown);
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
  resetModal();
});

async function handleRotate(): Promise<void> {
  if (!props.host || submitting.value || revokingPrev.value || validationError.value) return;
  const target = props.host;
  const grace = parsedGraceSecs.value;
  const cleanApproval = approvalRequestId.value.trim() || undefined;

  submitting.value = true;
  errorMessage.value = null;

  try {
    awaitingStepUp = true;
    let stepUpToken: string | null = null;
    try {
      stepUpToken = await app.requestStepUp({
        actionSummary: `Rotate Agent Token (${target.hostname})`,
        resourceId: target.id,
        action: 'host.rotate_token',
        targetId: target.id,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stepUpToken) {
      errorMessage.value = 'Step-up TOTP verification was cancelled.';
      return;
    }

    const res = await rotateHostToken(target.id, grace, stepUpToken, cleanApproval);
    rotatedResult.value = res.data;
    revokedResult.value = null;
    emit('rotated');
  } catch (err) {
    if (isFourEyesApprovalRequiredError(err)) {
      fourEyesRequired.value = true;
      helperExpanded.value = true;
    }
    errorMessage.value =
      err instanceof Error ? err.message : 'Failed to rotate agent token.';
  } finally {
    submitting.value = false;
  }
}

async function handleRevokePrevToken(): Promise<void> {
  if (!props.host || revokingPrev.value || submitting.value) return;
  const target = props.host;
  revokingPrev.value = true;
  errorMessage.value = null;

  try {
    awaitingStepUp = true;
    let stepUpToken: string | null = null;
    try {
      stepUpToken = await app.requestStepUp({
        actionSummary: `Cut Off Previous Agent Token (${target.hostname})`,
        resourceId: target.id,
        action: 'host.revoke_prev_token',
        targetId: target.id,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stepUpToken) {
      errorMessage.value = 'Step-up TOTP verification was cancelled.';
      return;
    }

    const res = await revokePrevHostToken(target.id, stepUpToken);
    revokedResult.value = res.data;
    emit('rotated');
  } catch (err) {
    errorMessage.value =
      err instanceof Error ? err.message : 'Failed to cut off previous agent token.';
  } finally {
    revokingPrev.value = false;
  }
}
</script>

<template>
  <Teleport to="body">
    <div v-if="open && host" class="modal-backdrop" @click.self="handleClose">
      <section
        class="modal-dialog rotate-dialog"
        role="dialog"
        aria-modal="true"
        :aria-labelledby="titleId"
        data-testid="rotate-host-token-dialog"
      >
        <header class="modal-head">
          <h2 :id="titleId" class="modal-title">Rotate Agent Token · {{ host.hostname }}</h2>
          <button
            ref="closeBtnRef"
            type="button"
            class="btn btn-ghost icon-btn"
            aria-label="Close modal"
            :disabled="submitting || revokingPrev"
            @click="handleClose"
          >
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <div v-if="errorMessage" class="alert-banner modal-alert" role="alert">
          <BaseIcon name="alert-circle" :size="16" />
          <span class="err-copy">{{ errorMessage }}</span>
        </div>

        <div v-if="revokedResult" class="notice-banner modal-alert" role="status">
          <span>
            {{
              revokedResult.had_prev_token
                ? 'Previous token hash revoked and pre-rotation tunnel disconnected.'
                : 'Previous token slot cleared (no active previous token was pending).'
            }}
          </span>
        </div>

        <form
          v-if="!rotatedResult"
          class="rot-form"
          data-testid="rotate-host-token-form"
          @submit.prevent="handleRotate"
        >
          <div class="field-group">
            <span class="field-label">Grace Window Presets</span>
            <div class="preset-row" role="group" aria-label="Grace window presets">
              <button
                v-for="p in TOKEN_GRACE_PRESETS"
                :key="p.secs"
                type="button"
                class="btn btn-secondary btn-xs"
                :class="{ 'is-preset-active': parsedGraceSecs === p.secs }"
                :data-testid="`grace-preset-${p.secs}`"
                :disabled="submitting"
                @click="graceSecsRaw = String(p.secs)"
              >
                {{ p.label }} ({{ p.secs }}s)
              </button>
            </div>
          </div>

          <div class="field-group">
            <label :for="graceId" class="field-label">
              Custom Grace Window ({{ MIN_TOKEN_GRACE_SECS }}–{{ MAX_TOKEN_GRACE_SECS }})
            </label>
            <div class="input-unit-group">
              <input
                :id="graceId"
                v-model="graceSecsRaw"
                data-testid="host-rotate-grace-input"
                type="number"
                :min="MIN_TOKEN_GRACE_SECS"
                :max="MAX_TOKEN_GRACE_SECS"
                step="1"
                class="input font-mono"
                :disabled="submitting"
                :aria-invalid="Boolean(graceError)"
                :aria-describedby="graceError ? graceErrId : undefined"
                required
              />
              <span class="input-unit-addon font-mono">s</span>
            </div>
            <span v-if="graceError" :id="graceErrId" class="field-err">{{ graceError }}</span>
          </div>

          <div class="four-eyes-toggle-row">
            <button
              v-if="!showFourEyesSection"
              type="button"
              class="btn btn-ghost btn-xs"
              @click="helperExpanded = true"
            >
              4-Eyes Approval Options
            </button>
          </div>

          <FourEyesApprovalBar
            v-if="showFourEyesSection"
            v-model="approvalRequestId"
            action-kind="host.rotate_token"
            :target-id="host.id"
            :target-label="host.hostname"
            :payload="rotateApprovalPayload"
            :mandatory="requireFourEyes || fourEyesRequired"
            :reason="`Rotate agent token with ${parsedGraceSecs}s grace window for ${host.hostname}`"
            input-test-id="host-rotate-approval-id-input"
            queue-btn-test-id="host-rotate-create-approval-btn"
            toggle-helper-test-id="host-rotate-toggle-helper"
            :disabled="submitting || Boolean(graceError)"
          />

          <div class="cutoff-strip">
            <span class="sub-copy">Revoke previous token immediately before grace expires.</span>
            <button
              type="button"
              class="btn btn-danger btn-xs"
              data-testid="revoke-prev-token-btn"
              :disabled="submitting || revokingPrev"
              @click="handleRevokePrevToken"
            >
              <span v-if="revokingPrev" class="spinner" aria-hidden="true" />
              <span>Cut Off Previous Token</span>
            </button>
          </div>

          <div class="modal-actions">
            <button
              type="button"
              class="btn btn-secondary"
              :disabled="submitting || revokingPrev"
              @click="handleClose"
            >
              Cancel
            </button>
            <button
              type="submit"
              class="btn btn-primary"
              data-testid="host-rotate-submit-btn"
              :disabled="submitting || revokingPrev || Boolean(validationError)"
            >
              <span v-if="submitting" class="spinner" aria-hidden="true" />
              <span>{{ submitting ? 'Rotating...' : 'Rotate Agent Token' }}</span>
            </button>
          </div>
        </form>

        <div v-else class="issued-box">
          <div class="issued-meta-row">
            <StatusDot
              :status="rotatedResult.pushed_to_agent ? 'online' : 'warning'"
              :variant="rotatedResult.pushed_to_agent ? 'online' : 'warning'"
              :label="rotatedResult.pushed_to_agent ? 'Pushed to Agent' : 'Pending Agent Update'"
            />
            <span class="badge badge-neutral font-mono">
              Grace {{ rotatedResult.grace_secs }}s · expires {{ formatRelativeTime(rotatedResult.prev_token_expires_at) }}
            </span>
          </div>

          <p class="issued-note">
            New one-time agent token for <strong class="font-mono">{{ host.hostname }}</strong>. Copy now — cleared from memory on close.
          </p>

          <div class="token-reveal-row">
            <code class="token-code font-mono">{{ rotatedResult.agent_token }}</code>
            <CopyButton
              :value="rotatedResult.agent_token"
              size="xs"
              label="Copy"
              aria-label="Copy rotated agent token"
            />
          </div>

          <p class="sub-copy font-mono">
            Previous token expires at: {{ formatUtcTimestamp(rotatedResult.prev_token_expires_at) }}
            <span v-if="rotatedResult.push_message"> · {{ rotatedResult.push_message }}</span>
          </p>

          <div class="modal-actions">
            <button
              type="button"
              class="btn btn-danger"
              data-testid="revoke-prev-token-btn"
              :disabled="revokingPrev"
              @click="handleRevokePrevToken"
            >
              <span v-if="revokingPrev" class="spinner" aria-hidden="true" />
              <span>Cut Off Previous Token</span>
            </button>
            <button
              type="button"
              class="btn btn-primary"
              data-testid="host-rotate-done-btn"
              :disabled="revokingPrev"
              @click="handleClose"
            >
              Done &amp; Mask Token
            </button>
          </div>
        </div>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.rotate-dialog { width: min(560px, 95vw); }
.modal-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; }
.modal-alert { margin-top: 12px; }
.err-copy { flex: 1; }
.notice-banner {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 8px 12px;
  border-radius: var(--rounded-md);
  background-color: var(--color-status-online-bg);
  border: 1px solid var(--color-border-subtle);
  font-size: var(--text-caption);
}
.rot-form, .issued-box { margin-top: 16px; display: flex; flex-direction: column; gap: 12px; }
.preset-row { display: flex; flex-wrap: wrap; gap: 8px; }
.is-preset-active { border-color: var(--focus-ring); background-color: var(--color-primary-subtle); }
.field-err { font-size: var(--text-caption); color: var(--color-status-offline); }
.four-eyes-toggle-row { display: flex; justify-content: flex-start; }
.cutoff-strip {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
  padding-top: 8px;
  border-top: 1px solid var(--color-border-subtle);
}
.issued-meta-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.issued-note { font-size: var(--text-body-sm); color: var(--text-secondary); }
.token-reveal-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.token-code {
  flex: 1;
  min-width: 0;
  padding: 8px 12px;
  border-radius: var(--rounded-md);
  background-color: var(--bg-terminal);
  border: 1px solid var(--color-border-subtle);
  font-size: 12px;
  word-break: break-all;
}
.sub-copy { font-size: 11px; color: var(--text-muted); overflow-wrap: anywhere; }
.modal-actions { display: flex; justify-content: flex-end; gap: 8px; flex-wrap: wrap; margin-top: 4px; }
</style>
