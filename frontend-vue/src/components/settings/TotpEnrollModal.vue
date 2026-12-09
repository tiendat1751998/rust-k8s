<script setup lang="ts">
import { onUnmounted, ref, useId, watch } from 'vue';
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
const codeId = `totp-en-code-${useId()}`;

const loading = ref(false);
const submitting = ref(false);
const enrollment = ref<TotpEnrollResponse | null>(null);
const verifyCode = ref('');
const confirmed = ref(false);
const copiedCodes = ref(false);
const errorMessage = ref<string | null>(null);
let copyTimer: ReturnType<typeof setTimeout> | null = null;

function wipeSecrets(): void {
  enrollment.value = null;
  verifyCode.value = '';
  confirmed.value = false;
  copiedCodes.value = false;
  errorMessage.value = null;
}

function handleClose(): void {
  wipeSecrets();
  emit('close');
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && props.open && !submitting.value) {
    event.preventDefault();
    handleClose();
  }
}

async function startEnrollment(): Promise<void> {
  loading.value = true;
  errorMessage.value = null;
  try {
    const res = await enrollTotp();
    enrollment.value = res.data;
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to initialize TOTP enrollment.';
  } finally {
    loading.value = false;
  }
}

watch(
  () => props.open,
  (isOpen) => {
    if (isOpen) {
      wipeSecrets();
      window.addEventListener('keydown', onKeydown);
      void startEnrollment();
    } else {
      wipeSecrets();
      window.removeEventListener('keydown', onKeydown);
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  if (copyTimer) clearTimeout(copyTimer);
  wipeSecrets();
  window.removeEventListener('keydown', onKeydown);
});

async function submitVerify(): Promise<void> {
  const clean = verifyCode.value.replace(/\D/g, '').slice(0, 6);
  if (clean.length !== 6 || submitting.value) return;
  submitting.value = true;
  errorMessage.value = null;
  try {
    const res = await verifyTotp({ code: clean });
    if (res.data.totp_enabled && auth.user) {
      auth.setUser({ ...auth.user, totp_enabled: true });
    }
    confirmed.value = true;
    emit('enrolled');
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Invalid authenticator verification code.';
  } finally {
    submitting.value = false;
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
</script>

<template>
  <Teleport to="body">
    <div v-if="open" class="modal-backdrop" @click.self="!submitting && handleClose()">
      <section class="modal-dialog totp-dialog" role="dialog" aria-modal="true" :aria-labelledby="titleId">
        <header class="modal-head">
          <h2 :id="titleId" class="modal-title">Enroll Two-Factor Authentication (TOTP)</h2>
          <button type="button" class="btn btn-ghost btn-xs icon-btn" aria-label="Close modal" @click="handleClose">
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <div v-if="errorMessage" class="alert-banner modal-alert" role="alert">
          <BaseIcon name="alert-circle" :size="16" /><span>{{ errorMessage }}</span>
        </div>

        <div v-if="loading" class="loading-box">
          <span class="spinner" aria-hidden="true" /><span>Generating encrypted TOTP secret...</span>
        </div>

        <div v-else-if="enrollment" class="totp-stack">
          <div class="secret-card">
            <div class="secret-head">
              <BaseIcon name="shield" :size="18" class="shield-icon" />
              <span class="font-semibold">Authenticator URI &amp; Base32 Secret</span>
            </div>
            <div class="qr-col">
              <TotpQrCode :uri="enrollment.otpauth_uri" :size="168" />
              <span class="qr-caption">Scan with Authenticator app</span>
            </div>
            <div class="kv-col">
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
          </div>

          <div class="recovery-card">
            <div class="rec-head">
              <span class="field-label">Single-Use Recovery Codes (8 codes — shown once)</span>
              <button type="button" class="btn btn-secondary btn-xs" @click="copyRecoveryCodes">
                <BaseIcon :name="copiedCodes ? 'check' : 'copy'" :size="13" />
                <span>{{ copiedCodes ? 'Copied' : 'Copy All' }}</span>
              </button>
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
              />
            </div>
            <div class="modal-actions">
              <button type="button" class="btn btn-secondary" :disabled="submitting" @click="handleClose">Cancel</button>
              <button
                type="submit"
                class="btn btn-primary"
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
.totp-dialog { width: min(580px, 95vw); }
.modal-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; }
.modal-alert { margin-top: 12px; }
.loading-box { margin-top: 16px; display: flex; align-items: center; gap: 8px; color: var(--text-secondary); }
.totp-stack { margin-top: 16px; display: flex; flex-direction: column; gap: 16px; }
.secret-card { padding: 12px; border-radius: var(--rounded-md); background-color: var(--bg-surface); border: 1px solid var(--color-border-subtle); display: grid; grid-template-columns: auto minmax(0, 1fr); gap: 12px 16px; align-items: start; }
.recovery-card { padding: 12px; border-radius: var(--rounded-md); background-color: var(--bg-surface); border: 1px solid var(--color-border-subtle); display: flex; flex-direction: column; gap: 8px; }
.secret-head { grid-column: 1 / -1; display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.rec-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.qr-col { display: flex; flex-direction: column; align-items: center; gap: 8px; }
.qr-caption { font-size: var(--text-caption); color: var(--text-secondary); text-align: center; }
.kv-col { display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.kv-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.shield-icon { color: var(--color-primary); }
.kv-item { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
.code-box { padding: 8px; border-radius: var(--rounded-sm); background-color: var(--bg-terminal); border: 1px solid var(--color-border-subtle); font-size: 12px; overflow-wrap: anywhere; }
.uri-wrap { word-break: break-all; }
@media (max-width: 519.98px) {
  .secret-card { grid-template-columns: minmax(0, 1fr); }
  .qr-col { justify-self: center; }
}
.rec-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; }
.rec-pill { padding: 4px 8px; border-radius: var(--rounded-sm); background-color: var(--bg-terminal); border: 1px solid var(--color-border-subtle); font-size: 12px; text-align: center; }
.notice-banner { padding: 8px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.verify-form { display: flex; flex-direction: column; gap: 12px; }
.otp-input { text-align: center; font-size: var(--text-title-sm); letter-spacing: 0.35em; }
.modal-actions { display: flex; justify-content: flex-end; gap: 8px; flex-wrap: wrap; }
</style>
