<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref, useId, watch } from 'vue';
import {
  isFourEyesApprovalRequiredError,
  validateOptionalApprovalUuid,
} from '@/api/approvals';
import {
  ACTION_GIT_PROVIDER_MUTATE,
  DEFAULT_GITHUB_API_BASE_URL,
  DEFAULT_GITLAB_API_BASE_URL,
  GIT_PROVIDER_KIND,
  MAX_GIT_WEBHOOK_SECRET_LEN,
  MIN_GIT_WEBHOOK_SECRET_LEN,
  buildGitProviderCreateApprovalPayload,
  buildGitProviderUpdateApprovalPayload,
  createGitProvider,
  extractUrlOrigin,
  resolveGitProviderApiBaseUrl,
  updateGitProvider,
  validateOptionalWebhookSecret,
  type GitProviderDto,
  type GitProviderKind,
} from '@/api/gitHub';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import { isAbortError } from '@/utils/format';

const props = defineProps<{
  open: boolean;
  provider: GitProviderDto | null;
}>();

const emit = defineEmits<{
  close: [];
  saved: [provider: GitProviderDto];
}>();

const auth = useAuthStore();
const uid = useId();
const titleId = `git-prov-title-${uid}`;
const nameId = `git-prov-name-${uid}`;
const kindId = `git-prov-kind-${uid}`;
const urlId = `git-prov-url-${uid}`;
const tokenId = `git-prov-token-${uid}`;
const secretId = `git-prov-secret-${uid}`;
const rotateId = `git-prov-rotate-${uid}`;

const closeBtnRef = ref<HTMLButtonElement | null>(null);
const name = ref('');
const providerKind = ref<GitProviderKind>(GIT_PROVIDER_KIND.GITHUB);
const apiBaseUrl = ref('');
const authToken = ref('');
const revealToken = ref(false);
const webhookSecret = ref('');
const revealWebhookSecret = ref(false);
const rotateWebhookSecret = ref(false);
const approvalRequestId = ref('');
const forceShowFourEyes = ref(false);
const approvalPayload = ref<Record<string, unknown> | null>(null);
const submitting = ref(false);
const errorMessage = ref<string | null>(null);

let submitController: AbortController | null = null;
let payloadEpoch = 0;
let previousFocused: HTMLElement | null = null;

const isEditMode = computed(() => Boolean(props.provider));

const apiUrlPlaceholder = computed(() => {
  if (providerKind.value === GIT_PROVIDER_KIND.GITHUB) return DEFAULT_GITHUB_API_BASE_URL;
  if (providerKind.value === GIT_PROVIDER_KIND.GITLAB) return DEFAULT_GITLAB_API_BASE_URL;
  return 'https://example.com/api/v1';
});

const effectiveApiBaseUrl = computed(() => {
  if (isEditMode.value && props.provider) {
    return resolveGitProviderApiBaseUrl(
      providerKind.value,
      apiBaseUrl.value.trim() ? apiBaseUrl.value : props.provider.api_base_url,
    );
  }
  return resolveGitProviderApiBaseUrl(providerKind.value, apiBaseUrl.value);
});

const apiUrlError = computed<string | null>(() => {
  const resolved = effectiveApiBaseUrl.value;
  if (!resolved) {
    return providerKind.value === GIT_PROVIDER_KIND.GITEA
      ? 'API Base URL is required for self-hosted Gitea.'
      : null;
  }
  return extractUrlOrigin(resolved)
    ? null
    : 'API Base URL must be a valid https:// or http:// URL.';
});

const originChangedWithoutNewToken = computed<boolean>(() => {
  if (!isEditMode.value || !props.provider) return false;
  const oldOrigin = extractUrlOrigin(props.provider.api_base_url);
  const nextOrigin = extractUrlOrigin(effectiveApiBaseUrl.value);
  if (!oldOrigin || !nextOrigin || oldOrigin === nextOrigin) return false;
  return authToken.value.trim().length === 0;
});

const webhookSecretError = computed<string | null>(() => {
  if (isEditMode.value && !rotateWebhookSecret.value) return null;
  return validateOptionalWebhookSecret(webhookSecret.value);
});

const approvalUuidError = computed(() => validateOptionalApprovalUuid(approvalRequestId.value));

const approvalTargetId = computed(() =>
  isEditMode.value && props.provider ? props.provider.id : name.value.trim(),
);

const canSubmit = computed(() => {
  if (submitting.value) return false;
  if (!name.value.trim()) return false;
  if (apiUrlError.value) return false;
  if (!isEditMode.value && !authToken.value.trim()) return false;
  if (originChangedWithoutNewToken.value) return false;
  if (webhookSecretError.value) return false;
  if (approvalUuidError.value) return false;
  return true;
});

function wipeSecrets(): void {
  authToken.value = '';
  revealToken.value = false;
  webhookSecret.value = '';
  revealWebhookSecret.value = false;
  rotateWebhookSecret.value = false;
  approvalPayload.value = null;
}

function hydrateFromProps(): void {
  const p = props.provider;
  name.value = p?.name ?? '';
  providerKind.value = p?.provider_kind ?? GIT_PROVIDER_KIND.GITHUB;
  apiBaseUrl.value = p?.api_base_url ?? '';
  wipeSecrets();
  approvalRequestId.value = '';
  forceShowFourEyes.value = false;
  errorMessage.value = null;
}

function cancelInFlight(): void {
  submitController?.abort();
  submitController = null;
}

function handleClose(): void {
  if (submitting.value) return;
  cancelInFlight();
  wipeSecrets();
  emit('close');
}

function onKeydown(event: KeyboardEvent): void {
  if (!props.open) return;
  if (event.key === 'Escape') {
    if (document.body.querySelector('.stepup-backdrop')) return;
    event.preventDefault();
    handleClose();
  }
}

watch(
  () => props.open,
  async (isOpen) => {
    if (isOpen) {
      hydrateFromProps();
      previousFocused =
        document.activeElement instanceof HTMLElement ? document.activeElement : null;
      window.addEventListener('keydown', onKeydown);
      await nextTick();
      closeBtnRef.value?.focus();
    } else {
      cancelInFlight();
      wipeSecrets();
      window.removeEventListener('keydown', onKeydown);
      previousFocused?.focus();
      previousFocused = null;
    }
  },
  { immediate: true },
);

watch(
  () => auth.workspaceId,
  () => {
    if (props.open) {
      cancelInFlight();
      wipeSecrets();
      emit('close');
    }
  },
);

watch(rotateWebhookSecret, (checked) => {
  if (isEditMode.value && !checked) {
    webhookSecret.value = '';
    revealWebhookSecret.value = false;
  }
});

watch(
  [
    () => props.open,
    () => props.provider?.id,
    name,
    providerKind,
    apiBaseUrl,
    authToken,
    rotateWebhookSecret,
    webhookSecret,
    originChangedWithoutNewToken,
  ],
  async () => {
    payloadEpoch += 1;
    const epoch = payloadEpoch;
    if (!props.open) {
      approvalPayload.value = null;
      return;
    }
    const cleanName = name.value.trim();
    if (
      !cleanName ||
      apiUrlError.value ||
      originChangedWithoutNewToken.value ||
      webhookSecretError.value
    ) {
      approvalPayload.value = null;
      return;
    }
    try {
      if (isEditMode.value && props.provider) {
        const effectiveSecret = rotateWebhookSecret.value ? webhookSecret.value : null;
        const nextPayload = await buildGitProviderUpdateApprovalPayload({
          provider_id: props.provider.id,
          provider_kind: props.provider.provider_kind,
          existing_name: props.provider.name,
          existing_api_base_url: props.provider.api_base_url,
          name: cleanName,
          api_base_url: apiBaseUrl.value,
          auth_token: authToken.value,
          rotate_webhook_secret: rotateWebhookSecret.value,
          webhook_secret: effectiveSecret,
        });
        if (epoch === payloadEpoch) {
          approvalPayload.value = nextPayload;
        }
      } else {
        if (!authToken.value.trim()) {
          approvalPayload.value = null;
          return;
        }
        const nextPayload = await buildGitProviderCreateApprovalPayload({
          name: cleanName,
          provider_kind: providerKind.value,
          api_base_url: apiBaseUrl.value,
          auth_token: authToken.value,
          webhook_secret: webhookSecret.value,
        });
        if (epoch === payloadEpoch) {
          approvalPayload.value = nextPayload;
        }
      }
    } catch {
      if (epoch === payloadEpoch) {
        approvalPayload.value = null;
      }
    }
  },
  { immediate: true },
);

async function handleSubmit(): Promise<void> {
  if (!canSubmit.value) return;
  cancelInFlight();
  const ctrl = new AbortController();
  submitController = ctrl;
  submitting.value = true;
  errorMessage.value = null;

  try {
    const cleanName = name.value.trim();
    const cleanUrl = apiBaseUrl.value.trim().replace(/\/+$/, '');
    const cleanToken = authToken.value.trim();
    const cleanWhSecret =
      isEditMode.value && !rotateWebhookSecret.value ? '' : webhookSecret.value.trim();
    const callOpts = {
      approvalRequestId: approvalRequestId.value.trim() || undefined,
      signal: ctrl.signal,
    };

    const res =
      isEditMode.value && props.provider
        ? await updateGitProvider(
            props.provider.id,
            {
              name: cleanName,
              ...(cleanUrl ? { api_base_url: cleanUrl } : {}),
              ...(cleanToken ? { auth_token: cleanToken } : {}),
              rotate_webhook_secret: rotateWebhookSecret.value,
              ...(rotateWebhookSecret.value && cleanWhSecret ? { webhook_secret: cleanWhSecret } : {}),
            },
            callOpts,
          )
        : await createGitProvider(
            {
              name: cleanName,
              provider_kind: providerKind.value,
              ...(cleanUrl ? { api_base_url: cleanUrl } : {}),
              auth_token: cleanToken,
              ...(cleanWhSecret ? { webhook_secret: cleanWhSecret } : {}),
            },
            callOpts,
          );

    if (ctrl.signal.aborted) return;
    wipeSecrets();
    emit('saved', res.data);
  } catch (err) {
    if (isAbortError(err)) return;
    if (isFourEyesApprovalRequiredError(err)) {
      forceShowFourEyes.value = true;
    }
    errorMessage.value =
      err instanceof Error ? err.message : 'Failed to save Git provider — check inputs and connection.';
  } finally {
    if (submitController === ctrl) {
      submitController = null;
    }
    submitting.value = false;
  }
}

onUnmounted(() => {
  payloadEpoch += 1;
  cancelInFlight();
  wipeSecrets();
  window.removeEventListener('keydown', onKeydown);
});
</script>

<template>
  <Teleport to="body">
    <div v-if="open" class="modal-backdrop" @click.self="handleClose">
      <section
        class="modal-dialog git-provider-modal"
        role="dialog"
        aria-modal="true"
        :aria-labelledby="titleId"
      >
        <header class="modal-head">
          <div class="min-w-0">
            <h2 :id="titleId" class="modal-title">
              {{ isEditMode ? 'Edit Git Provider' : 'Connect Git Provider' }}
            </h2>
            <p class="modal-sub">
              {{
                isEditMode
                  ? 'Update endpoint, rotate PAT, or regenerate HMAC webhook secret.'
                  : 'Store an encrypted personal access token for GitHub, GitLab, or Gitea.'
              }}
            </p>
          </div>
          <button
            ref="closeBtnRef"
            type="button"
            class="btn btn-ghost btn-xs icon-btn"
            aria-label="Close Git provider modal"
            :disabled="submitting"
            @click="handleClose"
          >
            <BaseIcon name="x" :size="15" />
          </button>
        </header>

        <div v-if="errorMessage" class="alert-banner" role="alert" data-testid="git-provider-modal-error">
          <BaseIcon name="alert-circle" :size="15" />
          <span>{{ errorMessage }}</span>
        </div>

        <form class="modal-form" data-testid="git-provider-form" @submit.prevent="handleSubmit">
          <div class="form-grid-2">
            <div class="field-group">
              <label :for="nameId" class="field-label">Provider Name</label>
              <input
                :id="nameId"
                v-model="name"
                type="text"
                class="input"
                placeholder="Prod GitHub"
                required
                maxlength="128"
                :disabled="submitting"
                data-testid="git-provider-name-input"
              />
            </div>

            <div class="field-group">
              <label :for="kindId" class="field-label">Provider Platform</label>
              <select
                :id="kindId"
                v-model="providerKind"
                class="select"
                :disabled="submitting || isEditMode"
                data-testid="git-provider-kind-select"
              >
                <option :value="GIT_PROVIDER_KIND.GITHUB">GitHub / GitHub Enterprise</option>
                <option :value="GIT_PROVIDER_KIND.GITLAB">GitLab / Self-Managed</option>
                <option :value="GIT_PROVIDER_KIND.GITEA">Gitea / Forgejo</option>
              </select>
            </div>
          </div>

          <div class="field-group">
            <label :for="urlId" class="field-label">
              API Base URL
              <span v-if="providerKind !== GIT_PROVIDER_KIND.GITEA" class="field-hint">
                (blank uses {{ apiUrlPlaceholder }})
              </span>
            </label>
            <input
              :id="urlId"
              v-model="apiBaseUrl"
              type="url"
              class="input font-mono"
              :placeholder="apiUrlPlaceholder"
              :required="providerKind === GIT_PROVIDER_KIND.GITEA"
              :disabled="submitting"
              :aria-invalid="Boolean(apiUrlError)"
              data-testid="git-provider-url-input"
            />
            <span v-if="apiUrlError" class="field-error" role="alert">{{ apiUrlError }}</span>
          </div>

          <div
            v-if="originChangedWithoutNewToken"
            class="origin-warning"
            role="alert"
            data-testid="git-provider-origin-warning"
          >
            <BaseIcon name="alert-triangle" :size="15" />
            <span>
              API Base URL origin changed — enter a new Personal Access Token before saving so existing
              credentials are never sent to a different host.
            </span>
          </div>

          <div class="field-group">
            <label :for="tokenId" class="field-label">
              Personal Access Token (PAT)
              <span v-if="isEditMode" class="field-hint">(leave blank to keep stored token)</span>
            </label>
            <div class="input-secret-group">
              <input
                :id="tokenId"
                v-model="authToken"
                :type="revealToken ? 'text' : 'password'"
                class="input font-mono"
                autocomplete="new-password"
                :placeholder="isEditMode ? 'Enter new token to rotate' : 'Enter provider PAT'"
                :required="!isEditMode"
                :disabled="submitting"
                data-testid="git-provider-token-input"
              />
              <button
                type="button"
                class="input-secret-btn"
                :aria-label="revealToken ? 'Hide access token' : 'Show access token'"
                :disabled="submitting"
                @click="revealToken = !revealToken"
              >
                <BaseIcon :name="revealToken ? 'eye-off' : 'eye'" :size="15" />
              </button>
            </div>
          </div>

          <div v-if="isEditMode" class="switch-card">
            <div class="min-w-0">
              <label :for="rotateId" class="field-label block cursor-pointer">
                Rotate Webhook Signing Secret
              </label>
              <span class="field-hint">Generates a new one-time HMAC secret on save.</span>
            </div>
            <input
              :id="rotateId"
              v-model="rotateWebhookSecret"
              type="checkbox"
              class="ui-switch"
              :disabled="submitting"
              data-testid="git-provider-rotate-secret-cb"
            />
          </div>

          <div v-if="!isEditMode || rotateWebhookSecret" class="field-group">
            <label :for="secretId" class="field-label">
              Custom Webhook Secret
              <span class="field-hint">
                (optional, {{ MIN_GIT_WEBHOOK_SECRET_LEN }}–{{ MAX_GIT_WEBHOOK_SECRET_LEN }} chars — leave blank to auto-generate)
              </span>
            </label>
            <div class="input-secret-group">
              <input
                :id="secretId"
                v-model="webhookSecret"
                :type="revealWebhookSecret ? 'text' : 'password'"
                class="input font-mono"
                autocomplete="new-password"
                :maxlength="MAX_GIT_WEBHOOK_SECRET_LEN"
                placeholder="Auto-generated if blank"
                :disabled="submitting"
                :aria-invalid="Boolean(webhookSecretError)"
                data-testid="git-provider-webhook-secret-input"
              />
              <button
                type="button"
                class="input-secret-btn"
                :aria-label="revealWebhookSecret ? 'Hide webhook secret' : 'Show webhook secret'"
                :disabled="submitting"
                @click="revealWebhookSecret = !revealWebhookSecret"
              >
                <BaseIcon :name="revealWebhookSecret ? 'eye-off' : 'eye'" :size="15" />
              </button>
            </div>
            <span
              v-if="webhookSecretError"
              class="field-error"
              role="alert"
              data-testid="git-provider-webhook-secret-error"
            >
              {{ webhookSecretError }}
            </span>
          </div>

          <FourEyesApprovalBar
            v-if="!auth.canBypassFourEyes || forceShowFourEyes"
            v-model="approvalRequestId"
            :action-kind="ACTION_GIT_PROVIDER_MUTATE"
            :target-id="approvalTargetId"
            :target-label="name.trim() || approvalTargetId"
            :payload="approvalPayload"
            :mandatory="forceShowFourEyes"
            input-test-id="git-provider-approval-input"
            queue-btn-test-id="git-provider-approval-request-btn"
            toggle-helper-test-id="git-provider-approval-toggle-btn"
            helper-test-id="git-provider-approval-helper"
            :disabled="submitting"
          />

          <footer class="modal-footer">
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
              :disabled="!canSubmit"
              data-testid="git-provider-submit-btn"
            >
              <span v-if="submitting" class="spinner" aria-hidden="true" />
              <span>{{ isEditMode ? 'Save Provider' : 'Connect Provider' }}</span>
            </button>
          </footer>
        </form>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.git-provider-modal {
  width: min(560px, 95vw);
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.modal-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
}

.modal-title {
  font-size: var(--text-title-sm);
  font-weight: 600;
  color: var(--text-primary);
}

.modal-sub {
  margin-top: 4px;
  font-size: var(--text-caption);
  color: var(--text-muted);
}

.modal-form {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.form-grid-2 {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
}

.field-hint {
  font-weight: 400;
  color: var(--text-muted);
  font-size: 11px;
}

.field-error {
  font-size: 11px;
  color: var(--color-status-offline);
}

.origin-warning {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  padding: 10px 12px;
  border-radius: var(--rounded-md);
  background-color: var(--color-status-warning-bg);
  border: 1px solid var(--color-status-warning-border);
  color: var(--color-status-warning);
  font-size: var(--text-caption);
  line-height: 1.45;
}

.modal-footer {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 8px;
  padding-top: 8px;
  border-top: 1px solid var(--color-border-subtle);
}

@media (max-width: 639.98px) {
  .form-grid-2 {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
