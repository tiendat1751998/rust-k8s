<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref, useId, watch } from 'vue';
import {
  computeCanonicalSha256Hex,
  createApproval,
  isFourEyesApprovalRequiredError,
  validateOptionalApprovalUuid,
  type ChangeRequestDto,
} from '@/api/approvals';
import {
  buildApiKeyRotateApprovalHelper,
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
import {
  formatChronoUtcRfc3339,
  formatRelativeTime,
  formatUtcTimestamp,
  truncateDigest,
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
const approvalId = `rot-ak-apr-${uid}`;
const approvalErrId = `rot-ak-apr-err-${uid}`;

const closeBtnRef = ref<HTMLButtonElement | null>(null);
const graceSecsRaw = ref(String(DEFAULT_TOKEN_GRACE_SECS));
const expiresAtLocal = ref('');
const approvalRequestId = ref('');
const fourEyesRequired = ref(false);
const helperExpanded = ref(false);
const helperSha256 = ref<string | null>(null);
const createdApproval = ref<ChangeRequestDto | null>(null);
const creatingApproval = ref(false);

const submitting = ref(false);
const errorMessage = ref<string | null>(null);
const rotatedResult = ref<RotatedApiKeyResponse | null>(null);
const copiedField = ref<'key' | 'json' | 'sha' | 'apr' | null>(null);

let awaitingStepUp = false;
let copyTimer: ReturnType<typeof setTimeout> | null = null;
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

const approvalHelper = computed(() => {
  if (!props.apiKey || graceError.value || expiresError.value) return null;
  return buildApiKeyRotateApprovalHelper(
    props.apiKey.id,
    parsedGraceSecs.value,
    parsedExpiresAtUtc.value,
  );
});

watch(
  () => approvalHelper.value?.canonical_json,
  async (jsonStr) => {
    if (!jsonStr) {
      helperSha256.value = null;
      return;
    }
    helperSha256.value = await computeCanonicalSha256Hex(
      JSON.parse(jsonStr) as Record<string, unknown>,
    );
  },
  { immediate: true },
);

function wipeTransientSecrets(): void {
  rotatedResult.value = null;
  createdApproval.value = null;
  approvalRequestId.value = '';
  copiedField.value = null;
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
  if (copyTimer) clearTimeout(copyTimer);
  window.removeEventListener('keydown', onKeydown);
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
  resetModal();
});

async function copyText(
  kind: 'key' | 'json' | 'sha' | 'apr',
  val: string | null | undefined,
): Promise<void> {
  if (!val) return;
  try {
    await navigator.clipboard.writeText(val);
    copiedField.value = kind;
    if (copyTimer) clearTimeout(copyTimer);
    copyTimer = setTimeout(() => {
      copiedField.value = null;
    }, 2000);
  } catch {
    errorMessage.value = 'Clipboard copy unavailable in this browser context.';
  }
}

async function handleCreateApproval(): Promise<void> {
  if (!props.apiKey || graceError.value || expiresError.value || creatingApproval.value) return;
  creatingApproval.value = true;
  errorMessage.value = null;
  try {
    const payload = buildApiKeyRotateApprovalPayload(
      props.apiKey.id,
      parsedGraceSecs.value,
      parsedExpiresAtUtc.value,
    );
    const res = await createApproval({
      action_kind: 'apikey.rotate',
      target_id: props.apiKey.id,
      payload,
      reason: `Rotate API key '${props.apiKey.label}' with ${parsedGraceSecs.value}s grace window`,
    });
    createdApproval.value = res.data;
  } catch (err) {
    errorMessage.value =
      err instanceof Error ? err.message : 'Failed to queue 4-Eyes approval request.';
  } finally {
    creatingApproval.value = false;
  }
}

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
            <p class="modal-sub">
              Issues a successor key while keeping {{ apiKey.key_preview }} valid during the grace window.
            </p>
          </div>
          <button
            ref="closeBtnRef"
            type="button"
            class="btn btn-ghost btn-xs"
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
                Grace Window Seconds ({{ MIN_TOKEN_GRACE_SECS }}–{{ MAX_TOKEN_GRACE_SECS }})
              </label>
              <input
                :id="graceId"
                v-model="graceSecsRaw"
                data-testid="apikey-grace-input"
                type="number"
                :min="MIN_TOKEN_GRACE_SECS"
                :max="MAX_TOKEN_GRACE_SECS"
                step="1"
                class="input input-sm font-mono"
                :disabled="submitting"
                :aria-invalid="Boolean(graceError)"
                :aria-describedby="graceError ? graceErrId : undefined"
                required
              />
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
                  class="input input-sm font-mono"
                  :disabled="submitting"
                  :aria-invalid="Boolean(expiresError)"
                  :aria-describedby="expiresError ? expiresErrId : undefined"
                />
                <button
                  v-if="expiresAtLocal"
                  type="button"
                  class="btn btn-secondary btn-xs"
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

          <div v-if="showFourEyesSection" class="card four-eyes-panel">
            <div class="warn-banner" role="status">
              <BaseIcon name="shield" :size="16" />
              <div class="gate-copy">
                <strong>Step-Up &amp; 4-Eyes Policy Gate</strong>
                <p>
                  Requires 30s Step-Up TOTP (<code>apikey.rotate</code>) and optional 4-Eyes approval when enforced.
                </p>
              </div>
            </div>

            <div v-if="approvalHelper" class="helper-box">
              <div class="approval-actions-row">
                <button
                  type="button"
                  class="btn btn-secondary btn-xs"
                  data-testid="apikey-create-approval-btn"
                  :disabled="creatingApproval || Boolean(graceError) || Boolean(expiresError)"
                  @click="handleCreateApproval"
                >
                  <span v-if="creatingApproval" class="spinner" aria-hidden="true" />
                  <span>Submit 4-Eyes Approval Request</span>
                </button>
                <button
                  type="button"
                  class="btn btn-ghost btn-xs"
                  @click="copyText('json', approvalHelper.canonical_json)"
                >
                  {{ copiedField === 'json' ? 'Copied JSON' : 'Copy Canonical JSON' }}
                </button>
                <button
                  v-if="helperSha256"
                  type="button"
                  class="btn btn-ghost btn-xs"
                  @click="copyText('sha', helperSha256)"
                >
                  {{ copiedField === 'sha' ? 'Copied SHA' : `SHA ${truncateDigest(helperSha256, 10)}` }}
                </button>
              </div>
              <pre class="helper-json font-mono">{{ approvalHelper.canonical_json }}</pre>
            </div>

            <div v-if="createdApproval" class="created-apr-box" role="status">
              <span class="font-semibold">4-Eyes Request Queued ({{ createdApproval.status }})</span>
              <div class="apr-id-row">
                <code class="font-mono">{{ createdApproval.id }}</code>
                <button
                  type="button"
                  class="btn btn-secondary btn-xs"
                  @click="copyText('apr', createdApproval.id)"
                >
                  {{ copiedField === 'apr' ? 'Copied' : 'Copy ID' }}
                </button>
              </div>
            </div>

            <div class="field-group">
              <label :for="approvalId" class="field-label">
                4-Eyes Approval Request ID (X-Approval-Request-Id{{ requireFourEyes ? ' — Required' : ' — Optional' }})
              </label>
              <input
                :id="approvalId"
                v-model="approvalRequestId"
                data-testid="apikey-approval-id-input"
                type="text"
                class="input input-sm font-mono"
                placeholder="01935a7b-4f10-7000-8000-000000000099"
                autocomplete="off"
                :disabled="submitting"
                :aria-invalid="Boolean(approvalError)"
                :aria-describedby="approvalError ? approvalErrId : undefined"
              />
              <span v-if="approvalError" :id="approvalErrId" class="field-err">{{ approvalError }}</span>
            </div>
          </div>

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
            <button
              type="button"
              class="btn btn-secondary btn-xs"
              @click="copyText('key', rotatedResult.api_key)"
            >
              <BaseIcon :name="copiedField === 'key' ? 'check' : 'copy'" :size="13" />
              <span>{{ copiedField === 'key' ? 'Copied' : 'Copy' }}</span>
            </button>
          </div>

          <p class="sub-copy font-mono">
            Predecessor cutoff: {{ formatUtcTimestamp(rotatedResult.grace_expires_at) }} · New expiry: {{ formatUtcTimestamp(rotatedResult.expires_at) }}
          </p>

          <div class="modal-actions">
            <button
              type="button"
              class="btn btn-primary btn-sm"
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
.modal-sub { margin-top: 3px; font-size: var(--text-caption); color: var(--text-muted); }
.modal-alert { margin-top: 12px; }
.err-copy { flex: 1; }
.rot-form, .issued-box { margin-top: 14px; display: flex; flex-direction: column; gap: 12px; }
.preset-row { display: flex; flex-wrap: wrap; gap: 6px; }
.is-preset-active { border-color: var(--focus-ring); background-color: var(--color-primary-subtle); }
.form-grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
.exp-row { display: flex; align-items: center; gap: 6px; }
.field-err { font-size: var(--text-caption); color: var(--color-status-offline); }
.four-eyes-toggle-row { display: flex; justify-content: flex-start; }
.four-eyes-panel { padding: 10px 12px; display: flex; flex-direction: column; gap: 10px; }
.warn-banner {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  padding: 9px 11px;
  border-radius: var(--rounded-md);
  background-color: var(--color-status-warning-bg);
  border: 1px solid var(--color-status-warning-border);
  color: var(--color-status-warning);
  font-size: var(--text-caption);
}
.gate-copy p { margin-top: 3px; }
.helper-box { display: flex; flex-direction: column; gap: 6px; }
.approval-actions-row { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.helper-json {
  margin: 0;
  padding: 8px 10px;
  border-radius: var(--rounded-sm);
  background-color: var(--bg-terminal);
  border: 1px solid var(--color-border-subtle);
  font-size: 11px;
  white-space: pre-wrap;
  word-break: break-all;
}
.created-apr-box {
  padding: 8px 10px;
  border-radius: var(--rounded-sm);
  background-color: var(--color-status-online-bg);
  border: 1px solid var(--color-border-subtle);
  display: flex;
  flex-direction: column;
  gap: 4px;
  font-size: var(--text-caption);
}
.apr-id-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.issued-meta-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.issued-note { font-size: var(--text-body-sm); color: var(--text-secondary); }
.token-reveal-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.token-code {
  flex: 1;
  min-width: 0;
  padding: 8px 10px;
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
