<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref, useId, watch } from 'vue';
import {
  isFourEyesApprovalRequiredError,
  validateOptionalApprovalUuid,
} from '@/api/approvals';
import {
  buildApiKeyRotateApprovalPayload,
  DEFAULT_TOKEN_GRACE_SECS,
  MAX_TOKEN_GRACE_SECS,
  MIN_TOKEN_GRACE_SECS,
  rotateApiKey,
  TOKEN_GRACE_PRESETS,
  validateGraceSecs,
  type RotatedApiKeyResponse,
} from '@/api/devsecops';
import type { ApiKeySummaryDto } from '@/api/settings';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import {
  formatChronoUtcRfc3339,
  formatRelativeTime,
  formatUtcTimestamp,
} from '@/utils/format';

const props = withDefaults(
  defineProps<{
    open: boolean;
    apiKey: ApiKeySummaryDto | null;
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
const titleId = `rot-ak-title-${uid}`;
const graceId = `rot-ak-grace-${uid}`;
const graceErrId = `rot-ak-grace-err-${uid}`;
const expiresId = `rot-ak-exp-${uid}`;
const expiresErrId = `rot-ak-exp-err-${uid}`;

const closeBtnRef = ref<HTMLButtonElement | null>(null);
const graceSecsRaw = ref(String(DEFAULT_TOKEN_GRACE_SECS));
const expiresAtLocal = ref('');
const approvalRequestId = ref('');
const fourEyesRequired = ref(false);
const helperExpanded = ref(false);

const submitting = ref(false);
const errorMessage = ref<string | null>(null);
const rotatedResult = ref<RotatedApiKeyResponse | null>(null);

let awaitingStepUp = false;
let previousFocused: HTMLElement | null = null;

const parsedGraceSecs = computed(() => {
  const trimmed = String(graceSecsRaw.value).trim();
  if (!trimmed) return Number.NaN;
  return Number(trimmed);
});

const graceError = computed(() => validateGraceSecs(parsedGraceSecs.value));

const parsedExpiresAtUtc = computed<string | null>(() => {
  const raw = expiresAtLocal.value.trim();
  if (!raw) return null;
  const d = new Date(raw);
  if (Number.isNaN(d.getTime())) return null;
  return formatChronoUtcRfc3339(d);
});

const expiresError = computed<string | null>(() => {
  const raw = expiresAtLocal.value.trim();
  if (!raw) return null;
  const ms = Date.parse(raw);
  if (Number.isNaN(ms)) return 'Invalid expiration date/time.';
  if (ms <= Date.now()) return 'New API key expiration must be in the future.';
  return null;
});

const approvalError = computed(() => validateOptionalApprovalUuid(approvalRequestId.value));
const validationError = computed(
  () => graceError.value ?? expiresError.value ?? approvalError.value ?? null,
);

const showFourEyesSection = computed(
  () => props.requireFourEyes || fourEyesRequired.value || helperExpanded.value,
);

const apiKeyApprovalPayload = computed<Record<string, unknown> | null>(() => {
  if (!props.apiKey || graceError.value || expiresError.value) return null;
  return buildApiKeyRotateApprovalPayload(
    props.apiKey.id,
    parsedGraceSecs.value,
    parsedExpiresAtUtc.value,
  );
});

function wipeTransientSecrets(): void {
  rotatedResult.value = null;
  approvalRequestId.value = '';
}

function resetModal(): void {
  graceSecsRaw.value = String(DEFAULT_TOKEN_GRACE_SECS);
  expiresAtLocal.value = '';
  fourEyesRequired.value = false;
  helperExpanded.value = false;
  errorMessage.value = null;
  wipeTransientSecrets();
}

function handleClose(): void {
  if (submitting.value) return;
  resetModal();
  emit('close');
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && props.open && !submitting.value && !app.stepUpPrompt) {
    event.preventDefault();
    handleClose();
  }
}

watch(
  [() => props.open, () => props.apiKey?.id],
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
  if (!props.apiKey || submitting.value || validationError.value) return;
  const target = props.apiKey;
  const grace = parsedGraceSecs.value;
  const expiresUtc = parsedExpiresAtUtc.value;
  const cleanApproval = approvalRequestId.value.trim() || undefined;

  submitting.value = true;
  errorMessage.value = null;

  try {
    awaitingStepUp = true;
    let stepUpToken: string | null = null;
    try {
      stepUpToken = await app.requestStepUp({
        actionSummary: `Rotate API Key (${target.label})`,
        resourceId: target.id,
        action: 'apikey.rotate',
        targetId: target.id,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stepUpToken) {
      errorMessage.value = 'Step-up TOTP verification was cancelled.';
      return;
    }

    const res = await rotateApiKey(
      target.id,
      {
        grace_secs: grace,
        ...(expiresUtc ? { expires_at: expiresUtc } : {}),
      },
      stepUpToken,
      cleanApproval,
    );
    rotatedResult.value = res.data;
    emit('rotated');
  } catch (err) {
    if (isFourEyesApprovalRequiredError(err)) {
      fourEyesRequired.value = true;
      helperExpanded.value = true;
    }
    errorMessage.value = err instanceof Error ? err.message : 'Failed to rotate API key.';
  } finally {
    submitting.value = false;
  }
}
</script>

<template>
  <Teleport to="body">
    <div v-if="open && apiKey" class="modal-backdrop" @click.self="handleClose">
      <section
        class="modal-dialog rotate-ak-dialog"
        role="dialog"
        aria-modal="true"
        :aria-labelledby="titleId"
        data-testid="rotate-apikey-dialog"
      >
        <header class="modal-head">
          <div>
            <h2 :id="titleId" class="modal-title">Rotate API Key · {{ apiKey.label }}</h2>
          </div>
          <button
            ref="closeBtnRef"
            type="button"
            class="btn btn-ghost btn-xs icon-btn"
            aria-label="Close modal"
            :disabled="submitting"
            @click="handleClose"
          >
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <div v-if="errorMessage" class="alert-banner modal-alert" role="alert">
          <BaseIcon name="alert-circle" :size="16" />
          <span class="err-copy">{{ errorMessage }}</span>
        </div>

        <form
          v-if="!rotatedResult"
          class="rot-form"
          data-testid="rotate-apikey-form"
          @submit.prevent="handleRotate"
        >
          <div class="field-group">
            <span class="field-label">Grace Window Presets</span>
            <div class="preset-row" role="group" aria-label="API Key Grace Presets">
              <button
                v-for="p in TOKEN_GRACE_PRESETS"
                :key="p.secs"
                type="button"
                class="btn btn-secondary btn-xs"
                :class="{ 'is-preset-active': parsedGraceSecs === p.secs }"
                :disabled="submitting"
                @click="graceSecsRaw = String(p.secs)"
              >
                {{ p.label }} ({{ p.secs }}s)
              </button>
            </div>
          </div>

          <div class="form-grid-2">
            <div class="field-group">
              <label :for="graceId" class="field-label">
                Grace Window
              </label>
              <div class="input-unit-group">
                <input
                  :id="graceId"
                  v-model="graceSecsRaw"
                  data-testid="apikey-grace-input"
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
                <span class="input-unit-addon">s</span>
              </div>
              <span v-if="graceError" :id="graceErrId" class="field-err">{{ graceError }}</span>
            </div>

            <div class="field-group">
              <label :for="expiresId" class="field-label">
                New Key Expiration (Optional)
              </label>
              <div class="exp-row">
                <input
                  :id="expiresId"
                  v-model="expiresAtLocal"
                  data-testid="apikey-expires-at-input"
                  type="datetime-local"
                  class="input font-mono"
                  :disabled="submitting"
                  :aria-invalid="Boolean(expiresError)"
                  :aria-describedby="expiresError ? expiresErrId : undefined"
                />
                <button
                  v-if="expiresAtLocal"
                  type="button"
                  class="btn btn-secondary"
                  :disabled="submitting"
                  @click="expiresAtLocal = ''"
                >
                  Clear
                </button>
              </div>
              <span v-if="expiresError" :id="expiresErrId" class="field-err">{{ expiresError }}</span>
            </div>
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
            action-kind="apikey.rotate"
            :target-id="apiKey.id"
            :target-label="apiKey.label"
            :payload="apiKeyApprovalPayload"
            :mandatory="requireFourEyes || fourEyesRequired"
            :reason="`Rotate API key '${apiKey.label}' with ${parsedGraceSecs}s grace window`"
            input-test-id="apikey-approval-id-input"
            queue-btn-test-id="apikey-create-approval-btn"
            toggle-helper-test-id="apikey-toggle-helper"
            :disabled="submitting || Boolean(graceError) || Boolean(expiresError)"
          />

          <div class="modal-actions">
            <button
              type="button"
              class="btn btn-secondary"
              :disabled="submitting"
              @click="handleClose"
            >
              Cancel
            </button>
            <button
              type="submit"
              class="btn btn-primary"
              data-testid="apikey-rotate-submit-btn"
              :disabled="submitting || Boolean(validationError)"
            >
              <span v-if="submitting" class="spinner" aria-hidden="true" />
              <span>{{ submitting ? 'Rotating...' : 'Rotate API Key' }}</span>
            </button>
          </div>
        </form>

        <div v-else class="issued-box">
          <div class="issued-meta-row">
            <span class="badge badge-neutral font-mono">
              from:{{ rotatedResult.rotated_from_id.slice(0, 8) }}
            </span>
            <span class="badge badge-amber font-mono">
              Grace {{ rotatedResult.grace_secs }}s · old expires {{ formatRelativeTime(rotatedResult.grace_expires_at) }}
            </span>
          </div>

          <p class="issued-note">
            New one-time API key for <strong>{{ rotatedResult.label }}</strong>. Copy now — masked and cleared on close.
          </p>

          <div class="token-reveal-row">
            <code class="token-code font-mono">{{ rotatedResult.api_key }}</code>
            <CopyButton
              :value="rotatedResult.api_key"
              size="xs"
              label="Copy"
              aria-label="Copy rotated API key"
            />
          </div>

          <p class="sub-copy font-mono">
            Predecessor cutoff: {{ formatUtcTimestamp(rotatedResult.grace_expires_at) }} · New expiry: {{ formatUtcTimestamp(rotatedResult.expires_at) }}
          </p>

          <div class="modal-actions">
            <button
              type="button"
              class="btn btn-primary"
              data-testid="apikey-rotate-done-btn"
              @click="handleClose"
            >
              Done &amp; Mask Key
            </button>
          </div>
        </div>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.rotate-ak-dialog { width: min(580px, 95vw); }
.modal-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 8px; }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; }
.modal-alert { margin-top: 12px; }
.err-copy { flex: 1; }
.rot-form, .issued-box { margin-top: 16px; display: flex; flex-direction: column; gap: 12px; }
.preset-row { display: flex; flex-wrap: wrap; gap: 8px; }
.is-preset-active { border-color: var(--focus-ring); background-color: var(--color-primary-subtle); }
.form-grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
.exp-row { display: flex; align-items: center; gap: 8px; }
.field-err { font-size: var(--text-caption); color: var(--color-status-offline); }
.four-eyes-toggle-row { display: flex; justify-content: flex-start; }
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
@media (max-width: 767.98px) {
  .form-grid-2 { grid-template-columns: 1fr; }
}
</style>
