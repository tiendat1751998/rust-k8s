<script setup lang="ts">
import { onUnmounted, ref, useId, watch } from 'vue';
import { ApiError } from '@/api/client';
import { enrollTotp, verifyTotp, type TotpEnrollResponse } from '@/api/settings';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import TotpQrCode from '@/components/common/TotpQrCode.vue';

const props = defineProps<{
  open: boolean;
}>();

const emit = defineEmits<{
  close: [];
  enrolled: [];
}>();

const auth = useAuthStore();
const titleId = `totp-en-title-${useId()}`;
const passwordId = `totp-en-pw-${useId()}`;
const codeId = `totp-en-code-${useId()}`;

const loading = ref(false);
const submitting = ref(false);
const currentPassword = ref('');
const showPassword = ref(false);
const enrollment = ref<TotpEnrollResponse | null>(null);
const verifyCode = ref('');
const confirmed = ref(false);
const copiedCodes = ref(false);
const errorMessage = ref<string | null>(null);
let copyTimer: ReturnType<typeof setTimeout> | null = null;
let sessionEpoch = 0;

function wipeSecrets(): void {
  sessionEpoch += 1;
  currentPassword.value = '';
  showPassword.value = false;
  enrollment.value = null;
  verifyCode.value = '';
  confirmed.value = false;
  copiedCodes.value = false;
  errorMessage.value = null;
  loading.value = false;
  submitting.value = false;
}

function handleClose(): void {
  wipeSecrets();
  emit('close');
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && props.open && !submitting.value && !loading.value) {
    event.preventDefault();
    handleClose();
  }
}

async function startEnrollment(): Promise<void> {
  if (loading.value || currentPassword.value.length === 0) return;
  const epoch = sessionEpoch;
  const passwordToConfirm = currentPassword.value;
  loading.value = true;
  errorMessage.value = null;
  try {
    const res = await enrollTotp({ password: passwordToConfirm });
    if (epoch !== sessionEpoch) return;
    currentPassword.value = '';
    showPassword.value = false;
    enrollment.value = res.data;
  } catch (err) {
    if (epoch !== sessionEpoch) return;
    if (err instanceof ApiError && err.status === 429) {
      errorMessage.value = err.retryAfterSeconds
        ? `Too many verification attempts. Retry in ${err.retryAfterSeconds}s.`
        : 'Too many verification attempts. Please wait and try again.';
    } else {
      errorMessage.value = err instanceof Error ? err.message : 'Failed to initialize TOTP enrollment.';
    }
  } finally {
    if (epoch === sessionEpoch) {
      loading.value = false;
    }
  }
}

watch(
  () => props.open,
  (isOpen) => {
    wipeSecrets();
    if (isOpen) {
      window.addEventListener('keydown', onKeydown);
    } else {
      window.removeEventListener('keydown', onKeydown);
    }
  },
  { immediate: true },
);

watch(
  () => auth.workspaceId,
  () => {
    wipeSecrets();
  },
);

onUnmounted(() => {
  if (copyTimer) clearTimeout(copyTimer);
  wipeSecrets();
  window.removeEventListener('keydown', onKeydown);
});

async function submitVerify(): Promise<void> {
  const clean = verifyCode.value.replace(/\D/g, '').slice(0, 6);
  if (clean.length !== 6 || submitting.value) return;
  const epoch = sessionEpoch;
  submitting.value = true;
  errorMessage.value = null;
  try {
    const res = await verifyTotp({ code: clean });
    if (epoch !== sessionEpoch) return;
    if (res.data.totp_enabled) {
      if (auth.user) {
        auth.setUser({ ...auth.user, totp_enabled: true });
      }
      if (enrollment.value) {
        enrollment.value = {
          ...enrollment.value,
          secret_base32: '',
          otpauth_uri: '',
        };
      }
      verifyCode.value = '';
      confirmed.value = true;
      emit('enrolled');
    } else {
      errorMessage.value = 'Two-factor verification did not enable TOTP. Try a fresh code.';
    }
  } catch (err) {
    if (epoch !== sessionEpoch) return;
    errorMessage.value = err instanceof Error ? err.message : 'Invalid authenticator verification code.';
  } finally {
    if (epoch === sessionEpoch) {
      submitting.value = false;
    }
  }
}

async function copyRecoveryCodes(): Promise<void> {
  if (!enrollment.value) return;
  try {
    await navigator.clipboard.writeText(enrollment.value.recovery_codes.join('\n'));
    copiedCodes.value = true;
    if (copyTimer) clearTimeout(copyTimer);
    copyTimer = setTimeout(() => {
      copiedCodes.value = false;
    }, 2000);
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Clipboard copy unavailable.';
  }
}

function downloadRecoveryCodes(): void {
  if (!enrollment.value || typeof document === 'undefined') return;
  const lines = [
    'k8sagents-rust Single-Use 2FA Recovery Codes',
    `Account: ${auth.user?.email ?? 'operator'}`,
    '',
    ...enrollment.value.recovery_codes,
    '',
  ];
  const blob = new Blob([lines.join('\n')], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = 'k8sagents-recovery-codes.txt';
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}
</script>

<template>
  <Teleport to="body">
    <div v-if="open" class="modal-backdrop" @click.self="!submitting && !loading && handleClose()">
      <section class="modal-dialog totp-dialog" role="dialog" aria-modal="true" :aria-labelledby="titleId">
        <header class="modal-head">
          <div class="head-meta">
            <h2 :id="titleId" class="modal-title">Enroll Two-Factor Authentication (TOTP)</h2>
            <span class="step-pill font-mono">{{ enrollment ? 'Step 2 of 2 · Scan & Verify' : 'Step 1 of 2 · Confirm Identity' }}</span>
          </div>
          <button
            type="button"
            class="btn btn-ghost btn-xs icon-btn"
            aria-label="Close modal"
            :disabled="submitting || loading"
            @click="handleClose"
          >
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <div v-if="errorMessage" class="alert-banner modal-alert" role="alert">
          <BaseIcon name="alert-circle" :size="16" /><span>{{ errorMessage }}</span>
        </div>

        <form
          v-if="!enrollment"
          class="password-step"
          data-testid="totp-password-step"
          @submit.prevent="startEnrollment"
        >
          <div class="step-intro">
            <BaseIcon name="shield-check" :size="18" class="shield-icon" />
            <p class="step-copy">
              Confirm your current account password before generating a new encrypted TOTP secret and single-use recovery codes.
            </p>
          </div>

          <div class="field-group">
            <label :for="passwordId" class="field-label">Current Password</label>
            <div class="pw-row">
              <input
                :id="passwordId"
                v-model="currentPassword"
                :type="showPassword ? 'text' : 'password'"
                autocomplete="current-password"
                placeholder="Enter your account password"
                class="input"
                data-testid="totp-current-password-input"
                :disabled="loading"
                required
              />
              <button
                type="button"
                class="btn btn-secondary btn-sm"
                :aria-label="showPassword ? 'Hide password' : 'Show password'"
                @click="showPassword = !showPassword"
              >
                <BaseIcon :name="showPassword ? 'eye-off' : 'eye'" :size="14" />
              </button>
            </div>
          </div>

          <div class="modal-actions">
            <button type="button" class="btn btn-secondary" :disabled="loading" @click="handleClose">Cancel</button>
            <button
              type="submit"
              class="btn btn-primary"
              data-testid="totp-start-enroll-btn"
              :disabled="loading || currentPassword.length === 0"
            >
              <span v-if="loading" class="spinner" aria-hidden="true" />
              <span>Continue to QR Setup</span>
            </button>
          </div>
        </form>

        <div v-else class="totp-stack">
          <div v-if="!confirmed && enrollment.secret_base32" class="qr-stage">
            <div class="qr-pad">
              <TotpQrCode :uri="enrollment.otpauth_uri" :size="184" />
            </div>
            <p class="qr-caption">
              Scan this QR code with your authenticator app (1Password, Bitwarden, Authy, or Google Authenticator).
            </p>
            <details class="manual-disclosure" data-testid="totp-manual-disclosure">
              <summary class="manual-summary">Can't scan QR? Show manual setup key</summary>
              <div class="manual-body">
                <div class="kv-item">
                  <div class="kv-head">
                    <span class="field-label">Manual Secret (Base32)</span>
                    <CopyButton :value="enrollment.secret_base32" size="xs" aria-label="Copy Base32 secret" />
                  </div>
                  <code class="code-box font-mono">{{ enrollment.secret_base32 }}</code>
                </div>
                <div class="kv-item">
                  <div class="kv-head">
                    <span class="field-label">otpauth:// URI</span>
                    <CopyButton :value="enrollment.otpauth_uri" size="xs" aria-label="Copy otpauth URI" />
                  </div>
                  <code class="code-box font-mono uri-wrap">{{ enrollment.otpauth_uri }}</code>
                </div>
              </div>
            </details>
          </div>

          <div class="recovery-card">
            <div class="rec-head">
              <span class="field-label">Single-Use Recovery Codes (8 codes — shown once)</span>
              <div class="rec-actions">
                <button
                  type="button"
                  class="btn btn-secondary btn-xs"
                  data-testid="totp-download-codes-btn"
                  @click="downloadRecoveryCodes"
                >
                  <BaseIcon name="download" :size="13" />
                  <span>Download .txt</span>
                </button>
                <button type="button" class="btn btn-secondary btn-xs" @click="copyRecoveryCodes">
                  <BaseIcon :name="copiedCodes ? 'check' : 'copy'" :size="13" />
                  <span>{{ copiedCodes ? 'Copied' : 'Copy All' }}</span>
                </button>
              </div>
            </div>
            <div class="rec-grid font-mono">
              <span v-for="code in enrollment.recovery_codes" :key="code" class="rec-pill">{{ code }}</span>
            </div>
          </div>

          <div v-if="confirmed" class="notice-banner" role="status">
            <span>TOTP 2FA is now active. Confirm you have saved your recovery codes before closing.</span>
          </div>

          <form v-if="!confirmed" class="verify-form" @submit.prevent="submitVerify">
            <div class="field-group">
              <label :for="codeId" class="field-label">Enter 6-Digit Code to Activate</label>
              <input
                :id="codeId"
                v-model="verifyCode"
                type="text"
                inputmode="numeric"
                maxlength="6"
                autocomplete="one-time-code"
                placeholder="000000"
                class="input font-mono otp-input"
                data-testid="totp-verify-code-input"
              />
            </div>
            <div class="modal-actions">
              <button type="button" class="btn btn-secondary" :disabled="submitting" @click="handleClose">Cancel</button>
              <button
                type="submit"
                class="btn btn-primary"
                data-testid="totp-verify-submit-btn"
                :disabled="submitting || verifyCode.replace(/\D/g, '').length !== 6"
              >
                <span v-if="submitting" class="spinner" aria-hidden="true" />
                <span>Verify &amp; Enable 2FA</span>
              </button>
            </div>
          </form>

          <div v-else class="modal-actions">
            <button type="button" class="btn btn-primary" @click="handleClose">Done</button>
          </div>
        </div>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.totp-dialog { width: min(560px, 95vw); }
.modal-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; }
.head-meta { display: flex; flex-direction: column; gap: 4px; }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; }
.step-pill { font-size: 11px; color: var(--text-muted); letter-spacing: 0.02em; }
.modal-alert { margin-top: 12px; }
.password-step { margin-top: 16px; display: flex; flex-direction: column; gap: 16px; }
.step-intro { display: flex; align-items: flex-start; gap: 10px; padding: 12px; border-radius: var(--rounded-md); background-color: var(--bg-surface); border: 1px solid var(--color-border-subtle); }
.step-copy { font-size: var(--text-caption); color: var(--text-secondary); line-height: 1.5; margin: 0; }
.pw-row { display: flex; align-items: center; gap: 8px; }
.pw-row .input { flex: 1 1 auto; }
.totp-stack { margin-top: 16px; display: flex; flex-direction: column; gap: 16px; }
.qr-stage { padding: 16px; border-radius: var(--rounded-md); background-color: var(--bg-surface); border: 1px solid var(--color-border-subtle); display: flex; flex-direction: column; align-items: center; gap: 12px; }
.qr-pad { display: inline-flex; padding: 12px; border-radius: var(--rounded-md); background-color: var(--qr-surface); border: 1px solid var(--qr-frame-border); }
.qr-caption { font-size: var(--text-caption); color: var(--text-secondary); text-align: center; max-width: 400px; margin: 0; }
.manual-disclosure { width: 100%; border-top: 1px solid var(--color-border-subtle); padding-top: 10px; }
.manual-summary { cursor: pointer; font-size: var(--text-caption); font-weight: 500; color: var(--text-secondary); user-select: none; }
.manual-summary:hover { color: var(--text-primary); }
.manual-body { margin-top: 10px; display: flex; flex-direction: column; gap: 10px; }
.recovery-card { padding: 12px; border-radius: var(--rounded-md); background-color: var(--bg-surface); border: 1px solid var(--color-border-subtle); display: flex; flex-direction: column; gap: 8px; }
.rec-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.rec-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.kv-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.shield-icon { color: var(--color-primary); flex-shrink: 0; margin-top: 2px; }
.kv-item { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
.code-box { padding: 8px; border-radius: var(--rounded-sm); background-color: var(--bg-terminal); border: 1px solid var(--color-border-subtle); font-size: 12px; overflow-wrap: anywhere; }
.uri-wrap { word-break: break-all; }
.rec-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; }
.rec-pill { padding: 4px 8px; border-radius: var(--rounded-sm); background-color: var(--bg-terminal); border: 1px solid var(--color-border-subtle); font-size: 12px; text-align: center; }
.notice-banner { padding: 8px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.verify-form { display: flex; flex-direction: column; gap: 12px; }
.otp-input { text-align: center; font-size: var(--text-title-sm); letter-spacing: 0.35em; }
.modal-actions { display: flex; justify-content: flex-end; gap: 8px; flex-wrap: wrap; }
</style>
