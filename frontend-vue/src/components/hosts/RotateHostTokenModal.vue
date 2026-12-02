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
  buildHostRotateTokenApprovalHelper,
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
import StatusDot from '@/components/common/StatusDot.vue';
import { formatRelativeTime, formatUtcTimestamp, truncateDigest } from '@/utils/format';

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
const approvalId = `rot-host-apr-${uid}`;
const approvalErrId = `rot-host-apr-err-${uid}`;

const closeBtnRef = ref<HTMLButtonElement | null>(null);
const graceSecsRaw = ref(String(DEFAULT_TOKEN_GRACE_SECS));
const approvalRequestId = ref('');
const fourEyesRequired = ref(false);
const helperExpanded = ref(false);
const helperSha256 = ref<string | null>(null);
const createdApproval = ref<ChangeRequestDto | null>(null);
const creatingApproval = ref(false);

const submitting = ref(false);
const revokingPrev = ref(false);
const errorMessage = ref<string | null>(null);
const rotatedResult = ref<RotateHostTokenResponse | null>(null);
const revokedResult = ref<RevokePrevHostTokenResponse | null>(null);
const copiedField = ref<'token' | 'json' | 'sha' | 'apr' | null>(null);

let awaitingStepUp = false;
let copyTimer: ReturnType<typeof setTimeout> | null = null;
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

const approvalHelper = computed(() => {
  if (!props.host || graceError.value) return null;
  return buildHostRotateTokenApprovalHelper(props.host.id, parsedGraceSecs.value);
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
  revokedResult.value = null;
  createdApproval.value = null;
  approvalRequestId.value = '';
  copiedField.value = null;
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
  if (copyTimer) clearTimeout(copyTimer);
  window.removeEventListener('keydown', onKeydown);
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
  resetModal();
});

async function copyText(
  kind: 'token' | 'json' | 'sha' | 'apr',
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
  if (!props.host || graceError.value || creatingApproval.value) return;
  creatingApproval.value = true;
  errorMessage.value = null;
  try {
    const payload = buildHostRotateTokenApprovalPayload(props.host.id, parsedGraceSecs.value);
    const res = await createApproval({
      action_kind: 'host.rotate_token',
      target_id: props.host.id,
      payload,
      reason: `Rotate agent token with ${parsedGraceSecs.value}s grace window for ${props.host.hostname}`,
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
          <div>
            <h2 :id="titleId" class="modal-title">Rotate Agent Token · {{ host.hostname }}</h2>
            <p class="modal-sub">
              Zero-downtime dual-hash grace rotation (60s–86400s). Existing tunnel stays connected during grace window.
            </p>
          </div>
          <button
            ref="closeBtnRef"
            type="button"
            class="btn btn-ghost btn-xs"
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
              Custom Grace Window Seconds ({{ MIN_TOKEN_GRACE_SECS }}–{{ MAX_TOKEN_GRACE_SECS }})
            </label>
            <input
              :id="graceId"
              v-model="graceSecsRaw"
              data-testid="host-rotate-grace-input"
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
                  Requires 30s Step-Up TOTP (<code>host.rotate_token</code>) and optional 4-Eyes approval when enforced.
                </p>
              </div>
            </div>

            <div class="approval-actions-row">
              <button
                type="button"
                class="btn btn-secondary btn-xs"
                data-testid="host-rotate-create-approval-btn"
                :disabled="creatingApproval || Boolean(graceError)"
                @click="handleCreateApproval"
              >
                <span v-if="creatingApproval" class="spinner" aria-hidden="true" />
                <span>Submit 4-Eyes Approval Request</span>
              </button>
              <button
                v-if="approvalHelper"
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
                data-testid="host-rotate-approval-id-input"
                type="text"
                class="input input-sm font-mono"
                placeholder="01935a7b-4f10-7000-8000-000000000088"
                autocomplete="off"
                :disabled="submitting"
                :aria-invalid="Boolean(approvalError)"
                :aria-describedby="approvalError ? approvalErrId : undefined"
              />
              <span v-if="approvalError" :id="approvalErrId" class="field-err">{{ approvalError }}</span>
            </div>
          </div>

          <div class="cutoff-strip">
            <span class="sub-copy">
              Need immediate cutoff of a previously rotated token before grace expires?
            </span>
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
            <button
              type="button"
              class="btn btn-secondary btn-xs"
              @click="copyText('token', rotatedResult.agent_token)"
            >
              <BaseIcon :name="copiedField === 'token' ? 'check' : 'copy'" :size="13" />
              <span>{{ copiedField === 'token' ? 'Copied' : 'Copy' }}</span>
            </button>
          </div>

          <p class="sub-copy font-mono">
            Previous token expires at: {{ formatUtcTimestamp(rotatedResult.prev_token_expires_at) }}
            <span v-if="rotatedResult.push_message"> · {{ rotatedResult.push_message }}</span>
          </p>

          <div class="modal-actions">
            <button
              type="button"
              class="btn btn-danger btn-sm"
              data-testid="revoke-prev-token-btn"
              :disabled="revokingPrev"
              @click="handleRevokePrevToken"
            >
              <span v-if="revokingPrev" class="spinner" aria-hidden="true" />
              <span>Cut Off Previous Token</span>
            </button>
            <button
              type="button"
              class="btn btn-primary btn-sm"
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
.modal-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 8px; }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; }
.modal-sub { margin-top: 3px; font-size: var(--text-caption); color: var(--text-muted); }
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
.rot-form, .issued-box { margin-top: 14px; display: flex; flex-direction: column; gap: 12px; }
.preset-row { display: flex; flex-wrap: wrap; gap: 6px; }
.is-preset-active { border-color: var(--focus-ring); background-color: var(--color-primary-subtle); }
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
.approval-actions-row { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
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
.cutoff-strip {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
  padding-top: 6px;
  border-top: 1px solid var(--color-border-subtle);
}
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
</style>
