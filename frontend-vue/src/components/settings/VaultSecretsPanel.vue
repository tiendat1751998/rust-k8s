<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import { CAPABILITY } from '@/api/iam';
import {
  ACTION_VAULT_SECRET_CREATE,
  ACTION_VAULT_SECRET_DELETE,
  ACTION_VAULT_SECRET_ROTATE,
  MAX_VAULT_SECRET_NAME_LEN,
  VAULT_SECRET_KIND,
  VAULT_SECRET_KIND_LABELS,
  createVaultSecret,
  deleteVaultSecret,
  formatVaultSecretKindLabel,
  listVaultSecrets,
  rotateVaultSecret,
  type VaultSecretKind,
  type VaultSecretMetadataDto,
} from '@/api/vault';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import { formatRelativeTime, formatUtcTimestamp, isAbortError } from '@/utils/format';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';

const auth = useAuthStore();
const app = useAppStore();
const uid = useId();
const createNameId = `vault-mgr-name-${uid}`;
const createKindId = `vault-mgr-kind-${uid}`;
const createNodeId = `vault-mgr-node-${uid}`;
const createValId = `vault-mgr-val-${uid}`;
const rotateValId = `vault-rot-val-${uid}`;
const rotateDescId = `vault-rot-desc-${uid}`;
const rotateTitleId = `vault-rot-title-${uid}`;

const secrets = ref<VaultSecretMetadataDto[]>([]);
const loading = ref(false);
const errorMsg = ref<string | null>(null);
const noticeMsg = ref<string | null>(null);
const busySecretId = ref<string | null>(null);

const createOpen = ref(false);
const createName = ref('');
const createKind = ref<VaultSecretKind>(VAULT_SECRET_KIND.POSTGRES_DSN);
const createScopedNodeId = ref('');
const createValue = ref('');
const showCreateValue = ref(false);
const creating = ref(false);
const createError = ref<string | null>(null);

const rotateTarget = ref<VaultSecretMetadataDto | null>(null);
const rotateValue = ref('');
const rotateDescription = ref('');
const showRotateValue = ref(false);
const rotating = ref(false);
const rotateError = ref<string | null>(null);

let fetchCtrl: AbortController | null = null;
let fetchEpoch = 0;
let mutCtrl: AbortController | null = null;
let mutEpoch = 0;
let awaitingStepUp = false;

const canManageVault = computed(
  () =>
    auth.isAuthenticated &&
    auth.isAdmin &&
    auth.can(CAPABILITY.SETTINGS_MANAGE) &&
    Boolean(auth.workspaceId.trim()),
);

const kindOptions = computed(() =>
  (Object.keys(VAULT_SECRET_KIND_LABELS) as VaultSecretKind[]).map((value) => ({
    value,
    label: VAULT_SECRET_KIND_LABELS[value],
  })),
);

const canSubmitCreate = computed(
  () =>
    canManageVault.value &&
    Boolean(createName.value.trim() && createValue.value.trim()) &&
    !creating.value,
);

const canSubmitRotate = computed(
  () =>
    canManageVault.value &&
    Boolean(rotateTarget.value && rotateValue.value.trim()) &&
    !rotating.value,
);

function wipeCreateDraft(): void {
  createName.value = '';
  createKind.value = VAULT_SECRET_KIND.POSTGRES_DSN;
  createScopedNodeId.value = '';
  createValue.value = '';
  showCreateValue.value = false;
  createError.value = null;
  createOpen.value = false;
}

function wipeRotateDraft(): void {
  rotateTarget.value = null;
  rotateValue.value = '';
  rotateDescription.value = '';
  showRotateValue.value = false;
  rotateError.value = null;
}

function wipeAllSecretDrafts(): void {
  wipeCreateDraft();
  wipeRotateDraft();
}

function abortMutationsAndWipe(): void {
  mutEpoch += 1;
  mutCtrl?.abort();
  mutCtrl = null;
  creating.value = false;
  rotating.value = false;
  busySecretId.value = null;
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
  wipeAllSecretDrafts();
}

async function loadSecrets(): Promise<void> {
  fetchEpoch += 1;
  const epoch = fetchEpoch;
  fetchCtrl?.abort();
  fetchCtrl = null;

  if (!canManageVault.value) {
    secrets.value = [];
    loading.value = false;
    errorMsg.value = null;
    return;
  }

  const ctrl = new AbortController();
  fetchCtrl = ctrl;
  loading.value = true;
  errorMsg.value = null;

  try {
    const res = await listVaultSecrets(ctrl.signal);
    if (epoch !== fetchEpoch || ctrl.signal.aborted) return;
    secrets.value = Array.isArray(res.data) ? res.data : [];
  } catch (err) {
    if (isAbortError(err) || epoch !== fetchEpoch) return;
    errorMsg.value = err instanceof Error ? err.message : 'Failed to load Vault secrets.';
  } finally {
    if (epoch === fetchEpoch) {
      loading.value = false;
    }
  }
}

function toggleCreateForm(): void {
  if (!canManageVault.value || creating.value) return;
  if (createOpen.value) {
    wipeCreateDraft();
  } else {
    createError.value = null;
    createOpen.value = true;
  }
}

function openRotateModal(secret: VaultSecretMetadataDto): void {
  if (!canManageVault.value || rotating.value || Boolean(busySecretId.value)) return;
  rotateValue.value = '';
  rotateDescription.value = '';
  showRotateValue.value = false;
  rotateError.value = null;
  rotateTarget.value = secret;
}

function closeRotateModal(): void {
  if (rotating.value) return;
  wipeRotateDraft();
}

async function handleCreateSecret(): Promise<void> {
  if (!canSubmitCreate.value) return;
  const cleanName = createName.value.trim();
  const cleanNode = createScopedNodeId.value.trim() || null;
  const secretPlaintext = createValue.value;
  const wsAtStart = auth.workspaceId;

  mutEpoch += 1;
  const epoch = mutEpoch;
  mutCtrl?.abort();
  const ctrl = new AbortController();
  mutCtrl = ctrl;
  creating.value = true;
  createError.value = null;
  noticeMsg.value = null;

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
    if (!stepUpToken || epoch !== mutEpoch || ctrl.signal.aborted || auth.workspaceId !== wsAtStart) {
      return;
    }

    const res = await createVaultSecret(
      {
        name: cleanName,
        secret_kind: createKind.value,
        secret_value: secretPlaintext,
        scoped_node_id: cleanNode,
      },
      { stepUpToken, signal: ctrl.signal },
    );
    if (epoch !== mutEpoch || ctrl.signal.aborted || auth.workspaceId !== wsAtStart) return;
    const created = res.data;
    secrets.value = [created, ...secrets.value.filter((item) => item.id !== created.id)];
    wipeCreateDraft();
    noticeMsg.value = `Stored encrypted Vault secret "${created.name}" (${created.secret_ref}).`;
  } catch (err) {
    if (isAbortError(err) || epoch !== mutEpoch || auth.workspaceId !== wsAtStart) return;
    createError.value =
      err instanceof Error ? err.message : 'Failed to create encrypted Vault secret.';
  } finally {
    // LES-030: immediately wipe plaintext secret buffer after submit completes.
    createValue.value = '';
    showCreateValue.value = false;
    if (epoch === mutEpoch) {
      creating.value = false;
    }
  }
}

async function handleRotateSecret(): Promise<void> {
  const target = rotateTarget.value;
  if (!target || !canSubmitRotate.value) return;
  const nextPlaintext = rotateValue.value;
  const nextDescription = rotateDescription.value.trim() || undefined;
  const wsAtStart = auth.workspaceId;

  mutEpoch += 1;
  const epoch = mutEpoch;
  mutCtrl?.abort();
  const ctrl = new AbortController();
  mutCtrl = ctrl;
  rotating.value = true;
  rotateError.value = null;
  noticeMsg.value = null;

  try {
    awaitingStepUp = true;
    let stepUpToken: string | null = null;
    try {
      stepUpToken = await app.requestStepUp({
        actionSummary: `Rotate Vault Secret (${target.name})`,
        resourceId: target.id,
        action: ACTION_VAULT_SECRET_ROTATE,
        targetId: target.id,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stepUpToken || epoch !== mutEpoch || ctrl.signal.aborted || auth.workspaceId !== wsAtStart) {
      return;
    }

    const res = await rotateVaultSecret(
      target.id,
      {
        secret_value: nextPlaintext,
        ...(nextDescription ? { description: nextDescription } : {}),
      },
      stepUpToken,
      ctrl.signal,
    );
    if (epoch !== mutEpoch || ctrl.signal.aborted || auth.workspaceId !== wsAtStart) return;
    const updated = res.data;
    secrets.value = secrets.value.map((item) => (item.id === updated.id ? updated : item));
    wipeRotateDraft();
    noticeMsg.value = `Rotated "${updated.name}" to v${updated.key_version} (reference ${updated.secret_ref} preserved).`;
  } catch (err) {
    if (isAbortError(err) || epoch !== mutEpoch || auth.workspaceId !== wsAtStart) return;
    rotateError.value =
      err instanceof Error ? err.message : 'Failed to rotate Vault secret in place.';
  } finally {
    // LES-030: immediately wipe plaintext secret buffer after rotate submit completes.
    rotateValue.value = '';
    showRotateValue.value = false;
    if (epoch === mutEpoch) {
      rotating.value = false;
    }
  }
}

async function handleDeleteSecret(secret: VaultSecretMetadataDto): Promise<void> {
  if (!canManageVault.value || busySecretId.value || creating.value || rotating.value) return;
  const wsAtStart = auth.workspaceId;

  mutEpoch += 1;
  const epoch = mutEpoch;
  mutCtrl?.abort();
  const ctrl = new AbortController();
  mutCtrl = ctrl;
  busySecretId.value = secret.id;
  errorMsg.value = null;
  noticeMsg.value = null;

  try {
    awaitingStepUp = true;
    let stepUpToken: string | null = null;
    try {
      stepUpToken = await app.requestStepUp({
        actionSummary: `Delete Vault Secret (${secret.name})`,
        resourceId: secret.id,
        action: ACTION_VAULT_SECRET_DELETE,
        targetId: secret.id,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stepUpToken || epoch !== mutEpoch || ctrl.signal.aborted || auth.workspaceId !== wsAtStart) {
      return;
    }

    await deleteVaultSecret(secret.id, { stepUpToken, signal: ctrl.signal });
    if (epoch !== mutEpoch || ctrl.signal.aborted || auth.workspaceId !== wsAtStart) return;
    secrets.value = secrets.value.filter((item) => item.id !== secret.id);
    if (rotateTarget.value?.id === secret.id) {
      wipeRotateDraft();
    }
    noticeMsg.value = `Deleted Vault secret "${secret.name}".`;
  } catch (err) {
    if (isAbortError(err) || epoch !== mutEpoch || auth.workspaceId !== wsAtStart) return;
    errorMsg.value = err instanceof Error ? err.message : 'Failed to delete Vault secret.';
  } finally {
    if (epoch === mutEpoch && busySecretId.value === secret.id) {
      busySecretId.value = null;
    }
  }
}

function onWindowKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && rotateTarget.value && !rotating.value && !app.stepUpPrompt) {
    event.preventDefault();
    closeRotateModal();
  }
}

watch(rotateTarget, (target) => {
  if (typeof window === 'undefined') return;
  if (target) {
    window.addEventListener('keydown', onWindowKeydown);
  } else {
    window.removeEventListener('keydown', onWindowKeydown);
  }
});

watch(
  [() => auth.workspaceId, canManageVault],
  () => {
    noticeMsg.value = null;
    // LES-030: abort in-flight requests and immediately wipe all plaintext secret buffers on workspace switch.
    abortMutationsAndWipe();
    void loadSecrets();
  },
  { immediate: true },
);

onUnmounted(() => {
  if (typeof window !== 'undefined') {
    window.removeEventListener('keydown', onWindowKeydown);
  }
  fetchEpoch += 1;
  fetchCtrl?.abort();
  fetchCtrl = null;
  abortMutationsAndWipe();
});
</script>

<template>
  <section v-if="canManageVault" class="vault-split-section" data-testid="vault-secrets-panel">
    <div class="vault-rail">
      <div class="vault-title-row">
        <span class="vault-card-icon" aria-hidden="true">
          <BaseIcon name="key-round" :size="15" />
        </span>
        <h2 class="vault-title">Encrypted Vault Secrets</h2>
      </div>
      <p class="vault-desc">
        Workspace-scoped AES-256-GCM credentials sealed per RPC with X25519. Rotate secrets in place
        without breaking <code>vault:&lt;uuid&gt;</code> references.
      </p>
    </div>

    <div class="vault-panel">
      <div class="vault-bar">
        <div class="vault-bar-meta">
          <span class="vault-bar-label">Workspace Vault</span>
          <span class="badge badge-neutral font-mono">{{ secrets.length }}</span>
        </div>
        <div class="vault-bar-actions">
          <button
            type="button"
            class="btn btn-secondary btn-sm"
            :disabled="loading"
            @click="loadSecrets"
          >
            <BaseIcon name="refresh" :size="13" />
            <span>Refresh</span>
          </button>
          <button
            type="button"
            class="btn btn-primary btn-sm"
            data-testid="vault-create-open-btn"
            :disabled="creating"
            @click="toggleCreateForm"
          >
            <BaseIcon :name="createOpen ? 'x' : 'plus'" :size="13" />
            <span>{{ createOpen ? 'Close Form' : 'New Secret' }}</span>
          </button>
        </div>
      </div>

      <div v-if="noticeMsg" class="vault-notice" role="status" data-testid="vault-notice">
        <BaseIcon name="check-circle" :size="14" />
        <span>{{ noticeMsg }}</span>
      </div>

      <div v-if="errorMsg" class="vault-banner-wrap">
        <div class="alert-banner" role="alert">
          <BaseIcon name="alert-circle" :size="14" />
          <span class="vault-err-copy">{{ errorMsg }}</span>
          <button type="button" class="btn btn-secondary btn-xs" @click="loadSecrets">Retry</button>
        </div>
      </div>

      <div v-if="createOpen" class="vault-create-box" data-testid="vault-create-form">
        <div class="vault-create-grid">
          <div class="field-group is-full-width">
            <label :for="createNameId" class="field-label">Secret Name</label>
            <input
              :id="createNameId"
              v-model="createName"
              type="text"
              class="input"
              :maxlength="MAX_VAULT_SECRET_NAME_LEN"
              placeholder="e.g. prod-pg-primary-dsn"
              :disabled="creating"
              data-testid="vault-create-name"
            />
          </div>
          <div class="field-group is-full-width">
            <label :for="createKindId" class="field-label">Secret Kind</label>
            <select
              :id="createKindId"
              v-model="createKind"
              class="select"
              :disabled="creating"
              data-testid="vault-create-kind"
            >
              <option v-for="opt in kindOptions" :key="opt.value" :value="opt.value">
                {{ opt.label }}
              </option>
            </select>
          </div>
        </div>

        <div class="vault-create-grid">
          <div class="field-group is-full-width">
            <div class="vault-val-head">
              <label :for="createValId" class="field-label">Secret Value (Write-Only)</label>
              <button
                type="button"
                class="btn btn-ghost btn-xs"
                :disabled="creating"
                @click="showCreateValue = !showCreateValue"
              >
                {{ showCreateValue ? 'Hide' : 'Reveal' }}
              </button>
            </div>
            <input
              :id="createValId"
              v-model="createValue"
              :type="showCreateValue ? 'text' : 'password'"
              class="input font-mono"
              autocomplete="new-password"
              spellcheck="false"
              placeholder="Paste DSN, token, or credential..."
              :disabled="creating"
              data-testid="vault-create-value"
            />
          </div>
          <div class="field-group is-full-width">
            <label :for="createNodeId" class="field-label">Scoped Node UUID (Optional)</label>
            <input
              :id="createNodeId"
              v-model="createScopedNodeId"
              type="text"
              class="input font-mono"
              placeholder="Workspace-wide if blank"
              :disabled="creating"
              data-testid="vault-create-node"
            />
          </div>
        </div>

        <div v-if="createError" class="alert-banner" role="alert">
          <BaseIcon name="alert-circle" :size="14" />
          <span>{{ createError }}</span>
        </div>

        <div class="vault-create-actions">
          <button
            type="button"
            class="btn btn-secondary btn-sm"
            :disabled="creating"
            @click="wipeCreateDraft"
          >
            Cancel
          </button>
          <button
            type="button"
            class="btn btn-primary btn-sm"
            data-testid="vault-create-submit"
            :disabled="!canSubmitCreate"
            @click="handleCreateSecret"
          >
            <span v-if="creating" class="spinner" aria-hidden="true" />
            <span>{{ creating ? 'Encrypting...' : 'Store Secret' }}</span>
          </button>
        </div>
      </div>

      <div v-if="loading && secrets.length === 0" class="vault-empty" role="status">
        <span class="spinner" aria-hidden="true" />
        <span>Loading Vault secrets...</span>
      </div>

      <div v-else-if="secrets.length === 0" class="vault-empty">
        <span>No Vault secrets stored yet. Create one to eliminate host env files.</span>
      </div>

      <div v-else class="vault-table-wrap">
        <table class="operational-table">
          <thead>
            <tr>
              <th scope="col">Secret</th>
              <th scope="col">Kind &amp; Scope</th>
              <th scope="col">Hint</th>
              <th scope="col">Version</th>
              <th scope="col">Rotated</th>
              <th scope="col" class="vault-actions-col">Actions</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="secret in secrets"
              :key="secret.id"
              :data-testid="`vault-row-${secret.id}`"
            >
              <td>
                <div class="vault-name-cell">
                  <strong class="vault-name">{{ secret.name }}</strong>
                  <span class="vault-ref-row font-mono">
                    <code>{{ secret.secret_ref }}</code>
                    <CopyButton :value="secret.secret_ref" size="xs" aria-label="Copy vault reference" />
                  </span>
                </div>
              </td>
              <td>
                <div class="vault-kind-cell">
                  <span class="badge badge-neutral">
                    {{ formatVaultSecretKindLabel(secret.secret_kind) }}
                  </span>
                  <span class="vault-scope font-mono">
                    {{ secret.scoped_node_id ? `node:${secret.scoped_node_id.slice(0, 8)}` : 'Workspace-wide' }}
                  </span>
                </div>
              </td>
              <td class="font-mono vault-hint">{{ secret.secret_hint || '***' }}</td>
              <td>
                <span
                  class="badge badge-sky font-mono"
                  :data-testid="`vault-version-${secret.id}`"
                >
                  v{{ secret.key_version }}
                </span>
              </td>
              <td class="font-mono vault-rotated" :title="formatUtcTimestamp(secret.rotated_at)">
                {{ secret.rotated_at ? formatRelativeTime(secret.rotated_at) : 'Never' }}
              </td>
              <td class="vault-actions-col">
                <div class="vault-row-actions">
                  <button
                    type="button"
                    class="btn btn-secondary btn-xs"
                    :data-testid="`vault-rotate-btn-${secret.id}`"
                    :disabled="Boolean(busySecretId) || rotating"
                    @click="openRotateModal(secret)"
                  >
                    Rotate
                  </button>
                  <button
                    type="button"
                    class="btn btn-danger btn-xs"
                    :data-testid="`vault-delete-btn-${secret.id}`"
                    :disabled="busySecretId === secret.id || rotating"
                    @click="handleDeleteSecret(secret)"
                  >
                    <span v-if="busySecretId === secret.id" class="spinner" aria-hidden="true" />
                    <span>Delete</span>
                  </button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <Teleport to="body">
      <div
        v-if="rotateTarget"
        class="modal-backdrop"
        data-testid="vault-rotate-modal"
        @click.self="closeRotateModal"
      >
        <section
          class="modal-dialog vault-rotate-dialog"
          role="dialog"
          aria-modal="true"
          :aria-labelledby="rotateTitleId"
        >
          <header class="vault-modal-head">
            <div class="vault-title-row">
              <span class="vault-card-icon" aria-hidden="true">
                <BaseIcon name="key-round" :size="15" />
              </span>
              <h3 :id="rotateTitleId" class="vault-title">Rotate Vault Secret In Place</h3>
            </div>
            <button
              type="button"
              class="btn btn-ghost btn-xs icon-btn"
              aria-label="Close rotate modal"
              :disabled="rotating"
              @click="closeRotateModal"
            >
              <BaseIcon name="x" :size="16" />
            </button>
          </header>

          <p class="vault-modal-sub">
            Re-encrypts <strong>{{ rotateTarget.name }}</strong> (currently
            <code class="font-mono">v{{ rotateTarget.key_version }}</code>) while preserving
            <code class="font-mono">{{ rotateTarget.secret_ref }}</code> across all backups and DB
            connections.
          </p>

          <form class="vault-rotate-form" @submit.prevent="handleRotateSecret">
            <div class="field-group is-full-width">
              <div class="vault-val-head">
                <label :for="rotateValId" class="field-label">New Secret Value (Write-Only)</label>
                <button
                  type="button"
                  class="btn btn-ghost btn-xs"
                  :disabled="rotating"
                  @click="showRotateValue = !showRotateValue"
                >
                  {{ showRotateValue ? 'Hide' : 'Reveal' }}
                </button>
              </div>
              <input
                :id="rotateValId"
                v-model="rotateValue"
                :type="showRotateValue ? 'text' : 'password'"
                class="input font-mono"
                autocomplete="new-password"
                spellcheck="false"
                placeholder="Paste rotated credential value..."
                :disabled="rotating"
                data-testid="vault-rotate-value"
              />
            </div>

            <div class="field-group is-full-width">
              <label :for="rotateDescId" class="field-label">Rotation Note (Optional)</label>
              <input
                :id="rotateDescId"
                v-model="rotateDescription"
                type="text"
                class="input"
                maxlength="256"
                placeholder="e.g. Quarterly key rotation"
                :disabled="rotating"
                data-testid="vault-rotate-description"
              />
            </div>

            <div v-if="rotateError" class="alert-banner" role="alert">
              <BaseIcon name="alert-circle" :size="14" />
              <span>{{ rotateError }}</span>
            </div>

            <div class="vault-create-actions">
              <button
                type="button"
                class="btn btn-secondary"
                data-testid="vault-rotate-cancel"
                :disabled="rotating"
                @click="closeRotateModal"
              >
                Cancel
              </button>
              <button
                type="submit"
                class="btn btn-primary"
                data-testid="vault-rotate-submit"
                :disabled="!canSubmitRotate"
              >
                <span v-if="rotating" class="spinner" aria-hidden="true" />
                <span>{{ rotating ? 'Rotating...' : 'Verify Step-Up & Rotate' }}</span>
              </button>
            </div>
          </form>
        </section>
      </div>
    </Teleport>
  </section>
</template>

<style scoped>
.vault-split-section {
  display: grid;
  grid-template-columns: 260px minmax(0, 1fr);
  gap: 24px 36px;
  align-items: start;
  padding: 24px 0 0;
  min-width: 0;
}

.vault-rail {
  display: flex;
  flex-direction: column;
  gap: 8px;
  min-width: 0;
}

.vault-title-row {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}

.vault-card-icon {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 28px;
  height: 28px;
  flex-shrink: 0;
  border-radius: var(--rounded-sm);
  background-color: var(--bg-pill-sky);
  border: 1px solid var(--border-pill-sky);
  color: var(--fg-pill-sky);
}

.vault-title {
  margin: 0;
  font-size: var(--text-title-sm);
  font-weight: 600;
  line-height: 1.3;
  color: var(--text-primary);
}

.vault-desc {
  margin: 0;
  font-size: var(--text-body-sm);
  line-height: 1.45;
  color: var(--text-secondary);
}

.vault-panel {
  background-color: var(--surface-1);
  border: 1px solid var(--color-border-subtle);
  border-radius: var(--rounded-lg);
  box-shadow: var(--shadow-card-specular);
  overflow: hidden;
  min-width: 0;
}

.vault-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  padding: 12px 16px;
  border-bottom: 1px solid var(--color-border-row);
}

.vault-bar-meta,
.vault-bar-actions,
.vault-row-actions,
.vault-create-actions {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.vault-bar-label {
  font-size: var(--text-body-sm);
  font-weight: 500;
  color: var(--text-primary);
}

.vault-notice {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 10px 16px;
  background-color: var(--color-status-online-bg);
  border-bottom: 1px solid var(--color-border-row);
  color: var(--color-status-online);
  font-size: var(--text-caption);
}

.vault-banner-wrap {
  padding: 12px 16px;
  border-bottom: 1px solid var(--color-border-row);
}

.vault-err-copy {
  flex: 1;
}

.vault-create-box {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 16px;
  background-color: var(--surface-2);
  border-bottom: 1px solid var(--color-border-row);
}

.vault-create-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
}

.vault-val-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.vault-create-actions {
  justify-content: flex-end;
  width: 100%;
}

.vault-empty {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 20px 16px;
  font-size: var(--text-caption);
  color: var(--text-muted);
}

.vault-table-wrap {
  width: 100%;
  overflow-x: auto;
}

.vault-name-cell,
.vault-kind-cell {
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
}

.vault-name {
  font-size: var(--text-body-sm);
  color: var(--text-primary);
}

.vault-ref-row {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 11px;
  color: var(--text-muted);
}

.vault-scope,
.vault-hint,
.vault-rotated {
  font-size: 11px;
  color: var(--text-secondary);
}

.vault-actions-col {
  text-align: right;
  white-space: nowrap;
}

.vault-rotate-dialog {
  width: min(480px, 95vw);
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.vault-modal-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}

.vault-modal-sub {
  margin: 0;
  font-size: var(--text-body-sm);
  color: var(--text-secondary);
  line-height: 1.5;
}

.vault-rotate-form {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

@media (max-width: 1023.98px) {
  .vault-split-section {
    grid-template-columns: minmax(0, 1fr);
    gap: 12px;
    padding: 20px 0 0;
  }
}

@media (max-width: 767.98px) {
  .vault-create-grid {
    grid-template-columns: 1fr;
  }
}
</style>
