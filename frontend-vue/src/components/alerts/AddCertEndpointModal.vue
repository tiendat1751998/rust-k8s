<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref, useId, watch } from 'vue';
import {
  createCertEndpoint,
  MAX_CERT_ENDPOINT_NAME_LEN,
  MAX_CERT_ENDPOINT_URL_LEN,
  validateCertEndpointName,
  validateHttpsEndpointUrl,
  type CertRadarEndpointDto,
} from '@/api/devsecops';
import BaseIcon from '@/components/common/BaseIcon.vue';

const props = defineProps<{
  open: boolean;
}>();

const emit = defineEmits<{
  close: [];
  created: [endpoint: CertRadarEndpointDto];
}>();

const uid = useId();
const titleId = `cert-ep-title-${uid}`;
const nameId = `cert-ep-name-${uid}`;
const nameErrId = `cert-ep-name-err-${uid}`;
const urlId = `cert-ep-url-${uid}`;
const urlErrId = `cert-ep-url-err-${uid}`;

const closeBtnRef = ref<HTMLButtonElement | null>(null);
const name = ref('');
const url = ref('');
const dirtyName = ref(false);
const dirtyUrl = ref(false);
const submitting = ref(false);
const errorMessage = ref<string | null>(null);
let previousFocused: HTMLElement | null = null;

const nameError = computed(() => validateCertEndpointName(name.value));
const urlError = computed(() => validateHttpsEndpointUrl(url.value));
const validationError = computed(() => nameError.value ?? urlError.value ?? null);

function resetForm(): void {
  name.value = '';
  url.value = '';
  dirtyName.value = false;
  dirtyUrl.value = false;
  errorMessage.value = null;
}

function handleClose(): void {
  if (submitting.value) return;
  resetForm();
  emit('close');
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && props.open && !submitting.value) {
    event.preventDefault();
    handleClose();
  }
}

watch(
  () => props.open,
  async (isOpen) => {
    if (isOpen) {
      previousFocused =
        document.activeElement instanceof HTMLElement ? document.activeElement : null;
      resetForm();
      window.addEventListener('keydown', onKeydown);
      await nextTick();
      closeBtnRef.value?.focus();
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

async function submitEndpoint(): Promise<void> {
  dirtyName.value = true;
  dirtyUrl.value = true;
  if (submitting.value || validationError.value) return;

  submitting.value = true;
  errorMessage.value = null;
  try {
    const res = await createCertEndpoint({
      name: name.value.trim(),
      url: url.value.trim(),
    });
    emit('created', res.data);
    resetForm();
    emit('close');
  } catch (err) {
    errorMessage.value =
      err instanceof Error ? err.message : 'Failed to monitor HTTPS endpoint.';
  } finally {
    submitting.value = false;
  }
}
</script>

<template>
  <Teleport to="body">
    <div v-if="open" class="modal-backdrop" @click.self="handleClose">
      <section
        class="modal-dialog cert-ep-dialog"
        role="dialog"
        aria-modal="true"
        :aria-labelledby="titleId"
        data-testid="add-cert-endpoint-dialog"
      >
        <header class="modal-head">
          <div>
            <h2 :id="titleId" class="modal-title">Monitor HTTPS Endpoint</h2>
            <p class="modal-sub">
              SSRF-hardened TLS leaf certificate probe (port 443 or explicit HTTPS port).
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
          class="cert-ep-form"
          data-testid="cert-endpoint-form"
          @submit.prevent="submitEndpoint"
        >
          <div class="field-group">
            <label :for="nameId" class="field-label">Endpoint Name</label>
            <input
              :id="nameId"
              v-model="name"
              data-testid="cert-endpoint-name-input"
              type="text"
              class="input input-sm"
              :maxlength="MAX_CERT_ENDPOINT_NAME_LEN"
              placeholder="prod-ingress-gateway"
              :disabled="submitting"
              :aria-invalid="Boolean(dirtyName && nameError)"
              :aria-describedby="dirtyName && nameError ? nameErrId : undefined"
              required
              @input="dirtyName = true"
            />
            <span v-if="dirtyName && nameError" :id="nameErrId" class="field-err">
              {{ nameError }}
            </span>
          </div>

          <div class="field-group">
            <label :for="urlId" class="field-label">HTTPS URL</label>
            <input
              :id="urlId"
              v-model="url"
              data-testid="cert-endpoint-url-input"
              type="url"
              class="input input-sm font-mono"
              :maxlength="MAX_CERT_ENDPOINT_URL_LEN"
              placeholder="https://api.example.com"
              :disabled="submitting"
              :aria-invalid="Boolean(dirtyUrl && urlError)"
              :aria-describedby="dirtyUrl && urlError ? urlErrId : undefined"
              required
              @input="dirtyUrl = true"
            />
            <span v-if="dirtyUrl && urlError" :id="urlErrId" class="field-err">
              {{ urlError }}
            </span>
            <span class="helper-copy">
              Must begin with <code>https://</code>; private/metadata IPs are blocked unless explicitly allowlisted.
            </span>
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
              data-testid="cert-endpoint-submit-btn"
              :disabled="submitting || Boolean(validationError)"
            >
              <span v-if="submitting" class="spinner" aria-hidden="true" />
              <span>{{ submitting ? 'Adding...' : 'Add Endpoint' }}</span>
            </button>
          </div>
        </form>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.cert-ep-dialog { width: min(480px, 95vw); }
.modal-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 8px; }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; }
.modal-sub { margin-top: 3px; font-size: var(--text-caption); color: var(--text-muted); }
.modal-alert { margin-top: 12px; }
.err-copy { flex: 1; }
.cert-ep-form { margin-top: 14px; display: flex; flex-direction: column; gap: 12px; }
.field-err { font-size: var(--text-caption); color: var(--color-status-offline); }
.helper-copy { font-size: 11px; color: var(--text-muted); overflow-wrap: anywhere; }
.modal-actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 4px; }
</style>
