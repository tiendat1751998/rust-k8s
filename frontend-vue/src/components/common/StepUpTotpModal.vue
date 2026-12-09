<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref, useId, watch } from 'vue';
import {
  SOLO_DIRECT_CONFIRMATION_TOKEN,
  canUseSoloStepUpConfirmation,
} from '@/api/governance';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from './BaseIcon.vue';

const props = withDefaults(
  defineProps<{
    open: boolean;
    actionSummary: string;
    resourceId?: string;
    action?: string;
    targetId?: string;
    allowSoloTransition?: boolean;
    forceTotp?: boolean;
    submitting?: boolean;
    error?: string | null;
  }>(),
  {
    resourceId: undefined,
    action: undefined,
    targetId: undefined,
    allowSoloTransition: false,
    forceTotp: false,
    submitting: false,
    error: null,
  },
);

const emit = defineEmits<{
  confirm: [code: string, action?: string, targetId?: string];
  cancel: [];
}>();

const auth = useAuthStore();
const otpCode = ref('');
const inputRef = ref<HTMLInputElement | null>(null);
const soloConfirmBtnRef = ref<HTMLButtonElement | null>(null);
const titleId = `stepup-title-${useId()}`;
let previousFocused: HTMLElement | null = null;

const soloDirectEligible = computed(() => {
  if (props.forceTotp) return false;
  return canUseSoloStepUpConfirmation({
    governanceMode: auth.governanceMode,
    isAdmin: auth.isAdmin,
    totpEnabled: Boolean(auth.user?.totp_enabled),
    requireMfa: auth.requireMfa,
    allowSingleAdminTransition: props.allowSoloTransition,
  });
});

const sanitizedCode = computed(() => otpCode.value.replace(/\D/g, '').slice(0, 6));
const isReady = computed(() => sanitizedCode.value.length === 6 && !props.submitting);

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && props.open && !props.submitting) {
    event.preventDefault();
    emit('cancel');
  }
}

watch(
  () => props.open,
  async (isOpen) => {
    if (isOpen) {
      otpCode.value = '';
      previousFocused =
        document.activeElement instanceof HTMLElement ? document.activeElement : null;
      window.addEventListener('keydown', onKeydown);
      await nextTick();
      if (soloDirectEligible.value) {
        soloConfirmBtnRef.value?.focus();
      } else {
        inputRef.value?.focus();
      }
    } else {
      window.removeEventListener('keydown', onKeydown);
      previousFocused?.focus();
      previousFocused = null;
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  window.removeEventListener('keydown', onKeydown);
});

function handleSubmit(): void {
  if (!isReady.value) return;
  emit('confirm', sanitizedCode.value, props.action, props.targetId);
}

function handleSoloConfirm(): void {
  if (!soloDirectEligible.value || props.submitting) return;
  emit('confirm', SOLO_DIRECT_CONFIRMATION_TOKEN, props.action, props.targetId);
}
</script>

<template>
  <Teleport to="body">
    <div
      v-if="open"
      class="modal-backdrop stepup-backdrop z-[140]"
      @click.self="!submitting && emit('cancel')"
    >
      <section
        class="modal-dialog border-[var(--color-border-strong)] bg-[var(--bg-elevated)] shadow-[var(--shadow-drawer)]"
        role="dialog"
        aria-modal="true"
        :aria-labelledby="titleId"
      >
        <header class="flex items-center justify-between gap-2">
          <div class="flex items-center gap-3">
            <span
              class="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-[var(--border-pill-sky)] bg-[var(--bg-pill-sky)] text-[var(--fg-pill-sky)]"
              aria-hidden="true"
            >
              <BaseIcon name="shield" :size="16" />
            </span>
            <h2 :id="titleId" class="text-base font-semibold text-[var(--text-primary)]">
              {{ soloDirectEligible ? 'Confirm Operation (Solo DevOps)' : 'Step-Up TOTP Verification' }}
            </h2>
          </div>
          <button
            type="button"
            class="btn btn-ghost btn-xs icon-btn"
            aria-label="Cancel step-up verification"
            :disabled="submitting"
            @click="emit('cancel')"
          >
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <p class="mt-3 text-[13px] text-[var(--text-secondary)]">
          {{
            soloDirectEligible
              ? 'Solo DevOps mode is active without MFA enrolled. Confirm to execute this audited operation directly:'
              : 'Confirm a fresh 6-digit authenticator code (30s window) to authorize:'
          }}
        </p>

        <div
          class="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[var(--color-border-subtle)] bg-[var(--bg-field)] px-4 py-3"
        >
          <span class="text-[13px] font-semibold capitalize text-[var(--text-primary)]">
            {{ actionSummary }}
          </span>
          <span v-if="targetId || resourceId" class="badge badge-neutral font-mono">
            {{ targetId ?? resourceId }}
          </span>
        </div>

        <div v-if="error" class="alert-banner mt-3" role="alert">
          <BaseIcon name="alert-circle" :size="16" />
          <span>{{ error }}</span>
        </div>

        <div v-if="soloDirectEligible" class="mt-4 flex flex-col gap-4">
          <div class="flex items-center gap-2 rounded-lg border border-[var(--border-pill-sky)] bg-[var(--bg-pill-sky)] px-3 py-2 text-xs text-[var(--fg-pill-sky)]">
            <BaseIcon name="check-circle" :size="14" />
            <span>Audited under Solo DevOps mode · Enroll TOTP in Settings anytime for 2FA Step-Up.</span>
          </div>
          <div class="flex flex-wrap justify-end gap-2">
            <button
              type="button"
              class="btn btn-secondary"
              :disabled="submitting"
              @click="emit('cancel')"
            >
              Cancel
            </button>
            <button
              ref="soloConfirmBtnRef"
              type="button"
              class="btn btn-primary"
              data-testid="stepup-solo-confirm-btn"
              :disabled="submitting"
              @click="handleSoloConfirm"
            >
              <span v-if="submitting" class="spinner" aria-hidden="true" />
              <span>Confirm &amp; Execute (Solo DevOps)</span>
            </button>
          </div>
        </div>

        <form v-else class="mt-4 flex flex-col gap-4" @submit.prevent="handleSubmit">
          <div class="field-group">
            <label for="step-up-totp-code" class="field-label">
              6-Digit Authenticator Code
            </label>
            <input
              id="step-up-totp-code"
              ref="inputRef"
              v-model="otpCode"
              type="text"
              inputmode="numeric"
              pattern="[0-9]{6}"
              maxlength="6"
              autocomplete="one-time-code"
              placeholder="000000"
              class="input h-10 max-md:h-11 max-md:min-h-11 text-center font-mono text-base tracking-[0.35em]"
              :aria-invalid="Boolean(error)"
              :disabled="submitting"
            />
          </div>

          <div class="flex flex-wrap justify-end gap-2">
            <button
              type="button"
              class="btn btn-secondary"
              :disabled="submitting"
              @click="emit('cancel')"
            >
              Cancel
            </button>
            <button type="submit" class="btn btn-primary" :disabled="!isReady">
              <span v-if="submitting" class="spinner" aria-hidden="true" />
              <span>{{ submitting ? 'Verifying...' : 'Verify & Authorize' }}</span>
            </button>
          </div>
        </form>
      </section>
    </div>
  </Teleport>
</template>
