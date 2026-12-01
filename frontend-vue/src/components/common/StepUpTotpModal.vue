<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref, useId, watch } from 'vue';
import BaseIcon from './BaseIcon.vue';

const props = withDefaults(
  defineProps<{
    open: boolean;
    actionSummary: string;
    resourceId?: string;
    action?: string;
    targetId?: string;
    submitting?: boolean;
    error?: string | null;
  }>(),
  {
    resourceId: undefined,
    action: undefined,
    targetId: undefined,
    submitting: false,
    error: null,
  },
);

const emit = defineEmits<{
  confirm: [code: string, action?: string, targetId?: string];
  cancel: [];
}>();

const otpCode = ref('');
const inputRef = ref<HTMLInputElement | null>(null);
const titleId = `stepup-title-${useId()}`;
let previousFocused: HTMLElement | null = null;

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
      inputRef.value?.focus();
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
</script>

<template>
  <Teleport to="body">
    <div
      v-if="open"
      class="modal-backdrop stepup-backdrop"
      @click.self="!submitting && emit('cancel')"
    >
      <section
        class="modal-dialog"
        role="dialog"
        aria-modal="true"
        :aria-labelledby="titleId"
      >
        <header class="modal-header">
          <div class="modal-title-wrap">
            <BaseIcon name="shield" :size="18" class="shield-icon" />
            <h2 :id="titleId" class="modal-title">Step-Up TOTP Verification</h2>
          </div>
          <button
            type="button"
            class="btn btn-ghost btn-xs"
            aria-label="Cancel step-up verification"
            :disabled="submitting"
            @click="emit('cancel')"
          >
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <p class="modal-desc">
          Confirm a fresh 6-digit authenticator code (30s window) to authorize:
        </p>

        <div class="target-summary">
          <span class="summary-action">{{ actionSummary }}</span>
          <span v-if="targetId || resourceId" class="badge badge-neutral font-mono">
            {{ targetId ?? resourceId }}
          </span>
        </div>

        <div v-if="error" class="alert-banner modal-alert" role="alert">
          <BaseIcon name="alert-circle" :size="16" />
          <span>{{ error }}</span>
        </div>

        <form class="stepup-form" @submit.prevent="handleSubmit">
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
              class="input otp-input font-mono"
              :aria-invalid="Boolean(error)"
              :disabled="submitting"
            />
          </div>

          <div class="modal-actions">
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

<style scoped>
.stepup-backdrop {
  z-index: var(--z-stepup);
}

.modal-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.modal-title-wrap {
  display: flex;
  align-items: center;
  gap: 8px;
}

.shield-icon {
  color: var(--color-primary);
}

.modal-title {
  font-size: var(--text-title-sm);
  font-weight: 600;
}

.modal-desc {
  margin-top: 10px;
  font-size: var(--text-body-sm);
  color: var(--text-secondary);
}

.target-summary {
  margin-top: 10px;
  padding: 10px 12px;
  border-radius: var(--rounded-md);
  background-color: var(--color-surface-inset);
  border: 1px solid var(--color-border-subtle);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}

.summary-action {
  font-size: var(--text-body-sm);
  font-weight: 600;
  text-transform: capitalize;
}

.modal-alert {
  margin-top: 12px;
}

.stepup-form {
  margin-top: 14px;
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.otp-input {
  height: 42px;
  text-align: center;
  font-size: var(--text-title-sm);
  letter-spacing: 0.35em;
}

.modal-actions {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
}
</style>
