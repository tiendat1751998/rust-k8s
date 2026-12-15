<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import { CAPABILITY } from '@/api/iam';
import {
  ACTION_VAULT_SECRET_CREATE,
  VAULT_SECRET_KIND,
  VAULT_SECRET_KIND_LABELS,
  createVaultSecret,
  formatVaultSecretKindLabel,
  isLegacyEnvSecretRef,
  isVaultSecretRef,
  listVaultSecrets,
  type VaultSecretKind,
  type VaultSecretMetadataDto,
} from '@/api/vault';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import { isAbortError } from '@/utils/format';
import BaseIcon from '@/components/common/BaseIcon.vue';

const props = withDefaults(
  defineProps<{
    modelValue: string;
    secretKind?: VaultSecretKind;
    scopedNodeId?: string | null;
    placeholder?: string;
    allowLegacyEnv?: boolean;
    disabled?: boolean;
    testId?: string;
    id?: string;
  }>(),
  {
    secretKind: VAULT_SECRET_KIND.GENERIC_SECRET,
    scopedNodeId: null,
    placeholder: 'Select a Vault secret...',
    allowLegacyEnv: true,
    disabled: false,
    testId: 'secret-vault-select',
    id: undefined,
  },
);

const emit = defineEmits<{
  'update:modelValue': [value: string];
  created: [secret: VaultSecretMetadataDto];
}>();

const auth = useAuthStore();
const app = useAppStore();
const uid = useId();
const selectId = computed(() => props.id ?? `vault-sel-${uid}`);
const newNameId = `vault-name-${uid}`;
const newKindId = `vault-kind-${uid}`;
const newValueId = `vault-val-${uid}`;
const legacyEnvId = `vault-env-${uid}`;

const secrets = ref<VaultSecretMetadataDto[]>([]);
const loading = ref(false);
const loadError = ref<string | null>(null);

const createOpen = ref(false);
const saving = ref(false);
const saveError = ref<string | null>(null);
const newName = ref('');
const newKind = ref<VaultSecretKind>(props.secretKind);
const newValue = ref('');
const showSecretValue = ref(false);

let fetchCtrl: AbortController | null = null;
let fetchEpoch = 0;
let createCtrl: AbortController | null = null;
let createEpoch = 0;
let awaitingStepUp = false;

const VAULT_ACCESS_CAPS = [
  CAPABILITY.SETTINGS_MANAGE,
  CAPABILITY.BACKUPS_WRITE,
  CAPABILITY.DB_CONNECTIONS_MANAGE,
] as const;

const canAccessVault = computed(
  () => auth.isAuthenticated && auth.canAny([...VAULT_ACCESS_CAPS]),
);

const canCreateVaultSecret = computed(
  () => auth.isAuthenticated && auth.isAdmin && auth.can(CAPABILITY.SETTINGS_MANAGE),
);

const kindOptions = computed(() =>
  (Object.keys(VAULT_SECRET_KIND_LABELS) as VaultSecretKind[]).map((value) => ({
    value,
    label: VAULT_SECRET_KIND_LABELS[value],
  })),
);

const orderedSecrets = computed(() => {
  const preferred = props.secretKind;
  return [...secrets.value].sort((a, b) => {
    const aMatch = a.secret_kind === preferred ? 0 : 1;
    const bMatch = b.secret_kind === preferred ? 0 : 1;
    if (aMatch !== bMatch) return aMatch - bMatch;
    return a.name.localeCompare(b.name);
  });
});

const selectedVaultRef = computed(() =>
  isVaultSecretRef(props.modelValue) ? props.modelValue.trim() : '',
);

const legacyEnvDraft = computed(() =>
  isLegacyEnvSecretRef(props.modelValue) ? props.modelValue.trim() : '',
);

const canSaveNew = computed(
  () =>
    canCreateVaultSecret.value &&
    Boolean(newName.value.trim() && newValue.value.trim() && !saving.value && !props.disabled),
);

function wipeSecretDraft(): void {
  newName.value = '';
  newValue.value = '';
  newKind.value = props.secretKind;
  showSecretValue.value = false;
  saveError.value = null;
  createOpen.value = false;
}

async function loadSecrets(): Promise<void> {
  fetchEpoch += 1;
  const epoch = fetchEpoch;
  fetchCtrl?.abort();
  fetchCtrl = null;

  if (!canAccessVault.value) {
    secrets.value = [];
    loading.value = false;
    loadError.value = null;
    return;
  }

  const ctrl = new AbortController();
  fetchCtrl = ctrl;
  loading.value = true;
  loadError.value = null;
  try {
    const res = await listVaultSecrets(ctrl.signal);
    if (epoch !== fetchEpoch || ctrl.signal.aborted) return;
    secrets.value = Array.isArray(res.data) ? res.data : [];
  } catch (err) {
    if (isAbortError(err) || epoch !== fetchEpoch) return;
    loadError.value = err instanceof Error ? err.message : 'Unable to load Vault secrets.';
  } finally {
    if (epoch === fetchEpoch) {
      loading.value = false;
    }
  }
}

function onSelectChange(event: Event): void {
  const next = (event.target as HTMLSelectElement | null)?.value ?? '';
  emit('update:modelValue', next);
}

function onLegacyEnvInput(event: Event): void {
  const next = (event.target as HTMLInputElement | null)?.value.trim() ?? '';
  emit('update:modelValue', next);
}

function toggleCreateForm(): void {
  if (!canCreateVaultSecret.value) return;
  if (createOpen.value) {
    wipeSecretDraft();
  } else {
    newKind.value = props.secretKind;
    saveError.value = null;
    createOpen.value = true;
  }
}

async function handleCreateSecret(): Promise<void> {
  if (!canCreateVaultSecret.value || !canSaveNew.value) return;
  const cleanName = newName.value.trim();
  const wsAtStart = auth.workspaceId;
  createEpoch += 1;
  const epoch = createEpoch;
  createCtrl?.abort();
  const ctrl = new AbortController();
  createCtrl = ctrl;
  saving.value = true;
  saveError.value = null;
  try {
    awaitingStepUp = true;
    let stepUpToken: string | null = null;
    try {
      stepUpToken = await app.requestStepUp({
        actionSummary: `Create Vault Secret (${cleanName})`,
        resourceId: cleanName,
        action: ACTION_VAULT_SECRET_CREATE,
        targetId: cleanName,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stepUpToken || epoch !== createEpoch || ctrl.signal.aborted || auth.workspaceId !== wsAtStart) {
      return;
    }

    const res = await createVaultSecret(
      {
        name: cleanName,
        secret_kind: newKind.value,
        secret_value: newValue.value,
        scoped_node_id: props.scopedNodeId ?? null,
      },
      { stepUpToken, signal: ctrl.signal },
    );
    if (epoch !== createEpoch || ctrl.signal.aborted || auth.workspaceId !== wsAtStart) {
      return;
    }
    const created = res.data;
    secrets.value = [created, ...secrets.value.filter((item) => item.id !== created.id)];
    emit('update:modelValue', created.secret_ref);
    emit('created', created);
    wipeSecretDraft();
  } catch (err) {
    if (isAbortError(err) || epoch !== createEpoch || auth.workspaceId !== wsAtStart) return;
    saveError.value =
      err instanceof Error ? err.message : 'Failed to store secret in Control-Plane Vault.';
  } finally {
    if (epoch === createEpoch) {
      saving.value = false;
    }
  }
}

watch(
  () => props.secretKind,
  (kind) => {
    if (!createOpen.value) newKind.value = kind;
  },
);

watch(
  [() => auth.workspaceId, canAccessVault],
  () => {
    createEpoch += 1;
    createCtrl?.abort();
    createCtrl = null;
    saving.value = false;
    if (awaitingStepUp) {
      awaitingStepUp = false;
      app.cancelStepUp();
    }
    // LES-030: immediately wipe any write-only secret draft on workspace switch or permission change.
    wipeSecretDraft();
    void loadSecrets();
  },
  { immediate: true },
);

watch(canCreateVaultSecret, (allowed) => {
  if (!allowed) {
    createEpoch += 1;
    createCtrl?.abort();
    createCtrl = null;
    saving.value = false;
    wipeSecretDraft();
  }
});

onUnmounted(() => {
  fetchEpoch += 1;
  fetchCtrl?.abort();
  fetchCtrl = null;
  createEpoch += 1;
  createCtrl?.abort();
  createCtrl = null;
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
  wipeSecretDraft();
});
</script>

<template>
  <div class="vault-select" :data-testid="testId">
    <div class="vault-select-row">
      <select
        :id="selectId"
        class="select vault-select-control"
        :value="selectedVaultRef"
        :disabled="disabled || loading || !canAccessVault"
        :data-testid="`${testId}-select`"
        @change="onSelectChange"
      >
        <option value="">
          {{
            loading
              ? 'Loading Vault secrets...'
              : !canAccessVault
                ? 'Vault access restricted by workspace IAM'
                : placeholder
          }}
        </option>
        <option
          v-for="item in orderedSecrets"
          :key="item.id"
          :value="item.secret_ref"
        >
          {{ item.name }} ({{ formatVaultSecretKindLabel(item.secret_kind) }}{{ item.secret_hint ? ` · ${item.secret_hint}` : '' }})
        </option>
      </select>

      <button
        v-if="canCreateVaultSecret"
        type="button"
        class="btn btn-secondary btn-sm vault-new-btn"
        :disabled="disabled"
        :data-testid="`${testId}-new-btn`"
        @click="toggleCreateForm"
      >
        <BaseIcon :name="createOpen ? 'x' : 'plus'" :size="13" />
        <span>{{ createOpen ? 'Cancel' : 'New Secret' }}</span>
      </button>
    </div>

    <div v-if="loadError" class="vault-inline-err" role="alert">
      <BaseIcon name="alert-circle" :size="13" />
      <span>{{ loadError }}</span>
    </div>

    <div
      v-if="createOpen && canCreateVaultSecret"
      class="vault-create-card"
      :data-testid="`${testId}-new-form`"
    >
      <div class="vault-create-head">
        <span class="vault-create-title">
          <BaseIcon name="lock" :size="13" />
          <span>Create Encrypted Vault Secret</span>
        </span>
        <span class="vault-create-sub">Encrypted at rest (AES-256-GCM) · Zero SSH env files</span>
      </div>

      <div class="vault-create-grid">
        <div class="field-group is-full-width">
          <label :for="newNameId" class="field-label">Secret Name</label>
          <input
            :id="newNameId"
            v-model="newName"
            type="text"
            class="input"
            maxlength="128"
            autocomplete="off"
            placeholder="e.g. prod-pg-primary-dsn"
            :disabled="saving"
            :data-testid="`${testId}-new-name`"
          />
        </div>
        <div class="field-group is-full-width">
          <label :for="newKindId" class="field-label">Secret Kind</label>
          <select
            :id="newKindId"
            v-model="newKind"
            class="select"
            :disabled="saving"
            :data-testid="`${testId}-new-kind`"
          >
            <option v-for="opt in kindOptions" :key="opt.value" :value="opt.value">
              {{ opt.label }}
            </option>
          </select>
        </div>
      </div>

      <div class="field-group is-full-width">
        <div class="vault-val-head">
          <label :for="newValueId" class="field-label">Secret Value (Write-Only)</label>
          <button
            type="button"
            class="btn btn-ghost btn-xs"
            @click="showSecretValue = !showSecretValue"
          >
            {{ showSecretValue ? 'Hide' : 'Reveal' }}
          </button>
        </div>
        <input
          :id="newValueId"
          v-model="newValue"
          :type="showSecretValue ? 'text' : 'password'"
          class="input font-mono"
          autocomplete="new-password"
          spellcheck="false"
          placeholder="Paste DSN, token, or credential..."
          :disabled="saving"
          :data-testid="`${testId}-new-value`"
        />
      </div>

      <div v-if="saveError" class="vault-inline-err" role="alert">
        <BaseIcon name="alert-circle" :size="13" />
        <span>{{ saveError }}</span>
      </div>

      <div class="vault-create-actions">
        <button
          type="button"
          class="btn btn-ghost btn-sm"
          :disabled="saving"
          @click="wipeSecretDraft"
        >
          Cancel
        </button>
        <button
          type="button"
          class="btn btn-primary btn-sm"
          :disabled="!canSaveNew"
          :data-testid="`${testId}-new-save`"
          @click="handleCreateSecret"
        >
          <span v-if="saving" class="spinner" aria-hidden="true" />
          <span>{{ saving ? 'Encrypting...' : 'Save to Vault' }}</span>
        </button>
      </div>
    </div>

    <details
      v-if="allowLegacyEnv"
      class="vault-legacy-disclosure"
      :open="Boolean(legacyEnvDraft)"
    >
      <summary class="vault-legacy-summary">Advanced: host env ref (legacy)</summary>
      <div class="vault-legacy-body">
        <label :for="legacyEnvId" class="field-label">Legacy Agent Env Reference</label>
        <input
          :id="legacyEnvId"
          type="text"
          class="input font-mono"
          :value="legacyEnvDraft"
          :disabled="disabled"
          placeholder="env:BACKUP_SECRET_KEY"
          autocomplete="off"
          :data-testid="`${testId}-legacy-env`"
          @input="onLegacyEnvInput"
        />
        <span class="vault-legacy-hint">
          Prefer Vault secrets above for zero-SSH rotation and centralized encryption.
        </span>
      </div>
    </details>
  </div>
</template>

<style scoped>
.vault-select {
  display: flex;
  flex-direction: column;
  gap: 8px;
  max-width: 520px;
}

.vault-select-row {
  display: flex;
  align-items: center;
  gap: 8px;
}

.vault-select-control {
  flex: 1;
  min-width: 0;
}

.vault-new-btn {
  flex-shrink: 0;
  white-space: nowrap;
}

.vault-inline-err {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: var(--text-caption);
  color: var(--color-status-offline);
}

.vault-create-card {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 12px;
  border-radius: var(--rounded-md);
  background-color: var(--surface-2);
  border: 1px solid var(--color-border-elevated);
}

.vault-create-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}

.vault-create-title {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: var(--text-caption);
  font-weight: 600;
  color: var(--text-primary);
}

.vault-create-sub {
  font-size: 11px;
  color: var(--text-muted);
}

.vault-create-grid {
  display: grid;
  grid-template-columns: 1fr 180px;
  gap: 8px;
}

.vault-val-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.vault-create-actions {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
}

.vault-legacy-disclosure {
  padding-top: 2px;
}

.vault-legacy-summary {
  font-size: 11px;
  color: var(--text-muted);
  cursor: pointer;
  user-select: none;
}

.vault-legacy-summary:hover {
  color: var(--text-primary);
}

.vault-legacy-body {
  display: flex;
  flex-direction: column;
  gap: 6px;
  margin-top: 6px;
  padding: 10px;
  border-radius: var(--rounded-sm);
  background-color: var(--surface-1);
  border: 1px solid var(--color-border-subtle);
}

.vault-legacy-hint {
  font-size: 11px;
  color: var(--text-muted);
}

@media (max-width: 640px) {
  .vault-select-row {
    flex-wrap: wrap;
  }

  .vault-create-grid {
    grid-template-columns: 1fr;
  }
}
</style>
