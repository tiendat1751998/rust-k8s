<script setup lang="ts">
import { computed, onBeforeUnmount, onUnmounted, ref, watch } from 'vue';
import {
  isFourEyesApprovalRequiredError,
  validateOptionalApprovalUuid,
} from '@/api/approvals';
import { NIL_CLUSTER_UUID } from '@/api/k8sExtended';
import {
  ACTION_K8S_KUBE_SYSTEM_MUTATE,
  ACTION_K8S_SECRET_MUTATE,
  MAX_K8S_SECRET_DATA_BYTES,
  SECRET_UPDATE_MODE,
  SECRET_VALUE_ENCODING,
  SECRET_WRITE_ENCODING,
  STEP_UP_K8S_SECRET_MUTATE,
  STEP_UP_K8S_SECRET_REVEAL,
  buildK8sSecretRevealApprovalPayload,
  buildK8sSecretUpdateApprovalPayload,
  isConflictError,
  isElevatedK8sSecret,
  isHelmReleaseSecret,
  listK8sSecrets,
  parseSecretTypeFromSummary,
  revealK8sSecret,
  updateK8sSecret,
  type K8sSecretMetadataDto,
  type SecretEntryInput,
  type SecretUpdateMode,
  type SecretWriteEncoding,
} from '@/api/k8sOps';
import type { K8sExplorerItemDto } from '@/api/workloads';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import { formatBytes, isAbortError } from '@/utils/format';

interface SecretEditorRow {
  id: number;
  key: string;
  encoding: SecretWriteEncoding;
  isBinaryOrigin: boolean;
  value: string;
  visible: boolean;
  sizeBytes: number;
}

const MODE_OPTIONS: ReadonlyArray<{ mode: SecretUpdateMode; label: string; testId: string }> = [
  { mode: SECRET_UPDATE_MODE.MERGE, label: 'Merge Keys', testId: 'k8s-secret-mode-merge' },
  { mode: SECRET_UPDATE_MODE.REPLACE, label: 'Replace All', testId: 'k8s-secret-mode-replace' },
];

const props = withDefaults(
  defineProps<{
    open: boolean;
    target: K8sExplorerItemDto | null;
    clusterId?: string;
    isAdmin: boolean;
    isOperatorOrHigher: boolean;
    requireFourEyes?: boolean;
  }>(),
  {
    clusterId: 'all',
    requireFourEyes: false,
  },
);

const emit = defineEmits<{
  close: [];
  updated: [message: string];
}>();

const app = useAppStore();
const auth = useAuthStore();

let nextRowId = 1;
let metaEpoch = 0;
let payloadEpoch = 0;
let revealEpoch = 0;
let saveEpoch = 0;
let metaController: AbortController | null = null;
let revealController: AbortController | null = null;
let awaitingStepUp = false;

const loadingMeta = ref(false);
const revealing = ref(false);
const saving = ref(false);
const metadata = ref<K8sSecretMetadataDto | null>(null);
const revealed = ref(false);
const editorRows = ref<SecretEditorRow[]>([]);
const removeKeys = ref<string[]>([]);
const updateMode = ref<SecretUpdateMode>(SECRET_UPDATE_MODE.MERGE);

const loadError = ref<string | null>(null);
const actionError = ref<string | null>(null);
const conflictMessage = ref<string | null>(null);
const noticeMessage = ref<string | null>(null);
const revealApprovalId = ref('');
const updateApprovalId = ref('');
const revealRequiresFourEyes = ref(false);
const updateRequiresFourEyes = ref(false);
const updateApprovalPayload = ref<Record<string, unknown> | null>(null);

const secretNamespace = computed(() => props.target?.namespace?.trim() || 'default');
const secretName = computed(() => props.target?.name?.trim() || '');
const secretType = computed(
  () => metadata.value?.secret_type || parseSecretTypeFromSummary(props.target?.summary),
);
const resourceVersion = computed(() => metadata.value?.resource_version ?? null);
const isImmutable = computed(() => Boolean(metadata.value?.immutable));
const isHelmManaged = computed(
  () => Boolean(metadata.value?.managed_by_helm) || isHelmReleaseSecret(secretName.value, secretType.value),
);
const isElevated = computed(() => isElevatedK8sSecret(secretNamespace.value, secretType.value));

const resolvedClusterId = computed(() => {
  if (props.target?.cluster_id?.trim()) return props.target.cluster_id.trim();
  if (props.clusterId && props.clusterId !== 'all') return props.clusterId.trim();
  return '';
});

const targetBinding = computed(() => {
  const cid = resolvedClusterId.value || NIL_CLUSTER_UUID;
  return `${cid}:${secretNamespace.value}:${secretName.value}`;
});

const canMutate = computed(() => {
  if (isHelmManaged.value || isImmutable.value) return false;
  return isElevated.value ? props.isAdmin : props.isOperatorOrHigher;
});

const revealApprovalPayload = computed(() =>
  props.target
    ? buildK8sSecretRevealApprovalPayload({
        clusterId: resolvedClusterId.value || null,
        namespace: secretNamespace.value,
        name: secretName.value,
        secretType: secretType.value,
      })
    : null,
);

const showRevealFourEyes = computed(
  () =>
    !isHelmManaged.value &&
    !revealed.value &&
    props.isAdmin &&
    (revealRequiresFourEyes.value || (isElevated.value && props.requireFourEyes)),
);

const showUpdateFourEyes = computed(
  () =>
    canMutate.value &&
    (revealed.value || editorRows.value.length > 0 || removeKeys.value.length > 0) &&
    (updateRequiresFourEyes.value || props.requireFourEyes),
);

const updateFourEyesAction = computed(() =>
  isElevated.value ? ACTION_K8S_KUBE_SYSTEM_MUTATE : ACTION_K8S_SECRET_MUTATE,
);

const estimatedPayloadBytes = computed(() => {
  const enc = new TextEncoder();
  return editorRows.value.reduce((acc, row) => {
    if (row.encoding === SECRET_WRITE_ENCODING.BASE64) {
      return acc + Math.floor((row.value.trim().length * 3) / 4);
    }
    return acc + enc.encode(row.value).byteLength;
  }, 0);
});

const exceedsByteCap = computed(() => estimatedPayloadBytes.value > MAX_K8S_SECRET_DATA_BYTES);

function cancelPendingStepUp(): void {
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
}

function abortMetaLoad(): void {
  metaEpoch += 1;
  metaController?.abort();
  metaController = null;
  loadingMeta.value = false;
}

/** Zero-retention wipe: clears every revealed plaintext value from reactive memory immediately. */
function wipeSensitiveState(): void {
  revealEpoch += 1;
  revealController?.abort();
  revealController = null;
  revealing.value = false;
  for (const row of editorRows.value) {
    row.value = '';
    row.visible = false;
  }
  editorRows.value = [];
  removeKeys.value = [];
  revealed.value = false;
  revealApprovalId.value = '';
  updateApprovalId.value = '';
  revealRequiresFourEyes.value = false;
  updateRequiresFourEyes.value = false;
  updateApprovalPayload.value = null;
  actionError.value = null;
  conflictMessage.value = null;
  noticeMessage.value = null;
}

function resetAll(): void {
  abortMetaLoad();
  payloadEpoch += 1;
  saveEpoch += 1;
  cancelPendingStepUp();
  saving.value = false;
  metadata.value = null;
  loadError.value = null;
  updateMode.value = SECRET_UPDATE_MODE.MERGE;
  wipeSensitiveState();
}

function computeFinalKeyNames(): string[] {
  const keys = new Set<string>(
    updateMode.value === SECRET_UPDATE_MODE.MERGE ? (metadata.value?.key_names ?? []) : [],
  );
  for (const rm of removeKeys.value) {
    keys.delete(rm);
  }
  for (const row of editorRows.value) {
    const k = row.key.trim();
    if (k) keys.add(k);
  }
  return Array.from(keys).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

async function recomputeUpdateApprovalPayload(): Promise<void> {
  const myEpoch = ++payloadEpoch;
  if (!showUpdateFourEyes.value || !resourceVersion.value || !props.target) {
    updateApprovalPayload.value = null;
    return;
  }
  try {
    const entries: SecretEntryInput[] = editorRows.value
      .filter((r) => r.key.trim().length > 0)
      .map((r) => ({ key: r.key.trim(), encoding: r.encoding, value: r.value }));
    const built = await buildK8sSecretUpdateApprovalPayload({
      clusterId: resolvedClusterId.value || null,
      namespace: secretNamespace.value,
      name: secretName.value,
      secretType: secretType.value,
      mode: updateMode.value,
      expectedResourceVersion: resourceVersion.value,
      entries,
      finalKeyNames: computeFinalKeyNames(),
      removeKeys: updateMode.value === SECRET_UPDATE_MODE.MERGE ? removeKeys.value : [],
    });
    if (myEpoch === payloadEpoch) {
      updateApprovalPayload.value = built;
    }
  } catch {
    if (myEpoch === payloadEpoch) {
      updateApprovalPayload.value = null;
    }
  }
}

async function loadMetadataOnly(): Promise<void> {
  if (!props.open || !props.target) return;
  metaController?.abort();
  const ctrl = new AbortController();
  metaController = ctrl;
  const myEpoch = ++metaEpoch;
  const wsAtStart = auth.workspaceId;
  loadingMeta.value = true;
  loadError.value = null;

  try {
    const res = await listK8sSecrets(
      {
        cluster_id: resolvedClusterId.value || undefined,
        namespace: secretNamespace.value,
        limit: 200,
      },
      ctrl.signal,
    );
    if (myEpoch !== metaEpoch || ctrl.signal.aborted || !props.open || auth.workspaceId !== wsAtStart) return;
    const found = (res.data?.items ?? []).find(
      (s) => s.name === secretName.value && s.namespace === secretNamespace.value,
    );
    metadata.value = found ?? {
      name: secretName.value,
      namespace: secretNamespace.value,
      secret_type: parseSecretTypeFromSummary(props.target.summary),
      key_names: [],
      keys_count: 0,
      resource_version: null,
      immutable: false,
      managed_by_helm: isHelmReleaseSecret(secretName.value, parseSecretTypeFromSummary(props.target.summary)),
      created_at: props.target.created_at,
    };
  } catch (err) {
    if (isAbortError(err) || myEpoch !== metaEpoch || !props.open || auth.workspaceId !== wsAtStart) return;
    loadError.value = err instanceof Error ? err.message : 'Failed to fetch Secret metadata.';
  } finally {
    if (myEpoch === metaEpoch) {
      loadingMeta.value = false;
    }
  }
}

async function handleRevealValues(): Promise<void> {
  if (!props.target || !props.isAdmin || isHelmManaged.value || revealing.value || saving.value) return;
  const aprErr = validateOptionalApprovalUuid(revealApprovalId.value);
  if (aprErr) {
    actionError.value = aprErr;
    return;
  }
  abortMetaLoad();
  revealController?.abort();
  const ctrl = new AbortController();
  revealController = ctrl;
  const myEpoch = ++revealEpoch;
  const wsAtStart = auth.workspaceId;
  const targetKey = `${secretNamespace.value}/${secretName.value}`;
  const isRevealCurrent = (): boolean =>
    myEpoch === revealEpoch &&
    !ctrl.signal.aborted &&
    props.open &&
    auth.workspaceId === wsAtStart &&
    `${secretNamespace.value}/${secretName.value}` === targetKey;

  revealing.value = true;
  actionError.value = null;
  conflictMessage.value = null;
  noticeMessage.value = null;

  try {
    awaitingStepUp = true;
    let token: string | null = null;
    try {
      token = await app.requestStepUp({
        actionSummary: `Reveal Kubernetes Secret (${secretNamespace.value}/${secretName.value})`,
        resourceId: targetBinding.value,
        action: STEP_UP_K8S_SECRET_REVEAL,
        targetId: targetBinding.value,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!token || !isRevealCurrent()) return;

    const res = await revealK8sSecret(
      secretNamespace.value,
      secretName.value,
      { cluster_id: resolvedClusterId.value || undefined },
      token,
      { approvalRequestId: revealApprovalId.value.trim() || undefined, signal: ctrl.signal },
    );

    if (!isRevealCurrent()) return;
    abortMetaLoad();
    if (res.data) {
      metadata.value = {
        name: res.data.name,
        namespace: res.data.namespace,
        secret_type: res.data.secret_type,
        key_names: res.data.entries.map((e) => e.key),
        keys_count: res.data.entries.length,
        resource_version: res.data.resource_version,
        immutable: res.data.immutable,
        managed_by_helm: isHelmReleaseSecret(res.data.name, res.data.secret_type),
        created_at: metadata.value?.created_at ?? null,
      };
      editorRows.value = res.data.entries.map((entry) => ({
        id: nextRowId++,
        key: entry.key,
        encoding:
          entry.encoding === SECRET_VALUE_ENCODING.BASE64_BINARY
            ? SECRET_WRITE_ENCODING.BASE64
            : SECRET_WRITE_ENCODING.UTF8,
        isBinaryOrigin: entry.encoding === SECRET_VALUE_ENCODING.BASE64_BINARY,
        value: entry.value,
        visible: false,
        sizeBytes: entry.size_bytes,
      }));
      removeKeys.value = [];
      revealed.value = true;
      revealApprovalId.value = '';
      revealRequiresFourEyes.value = false;
      void recomputeUpdateApprovalPayload();
    }
  } catch (err) {
    if (isAbortError(err) || !isRevealCurrent()) return;
    if (isFourEyesApprovalRequiredError(err)) {
      revealRequiresFourEyes.value = true;
    }
    actionError.value = err instanceof Error ? err.message : 'Failed to reveal Secret values.';
  } finally {
    if (myEpoch === revealEpoch) {
      revealing.value = false;
      if (revealController === ctrl) revealController = null;
    }
  }
}

function addSecretRow(): void {
  editorRows.value = [
    ...editorRows.value,
    {
      id: nextRowId++,
      key: '',
      encoding: SECRET_WRITE_ENCODING.UTF8,
      isBinaryOrigin: false,
      value: '',
      visible: false,
      sizeBytes: 0,
    },
  ];
}

function removeSecretRow(row: SecretEditorRow): void {
  row.value = '';
  editorRows.value = editorRows.value.filter((r) => r.id !== row.id);
  const k = row.key.trim();
  if (
    k &&
    updateMode.value === SECRET_UPDATE_MODE.MERGE &&
    (metadata.value?.key_names ?? []).includes(k) &&
    !removeKeys.value.includes(k)
  ) {
    removeKeys.value = [...removeKeys.value, k];
  }
}

function toggleRowEncoding(row: SecretEditorRow): void {
  row.encoding =
    row.encoding === SECRET_WRITE_ENCODING.UTF8
      ? SECRET_WRITE_ENCODING.BASE64
      : SECRET_WRITE_ENCODING.UTF8;
}

async function handleSaveSecret(): Promise<void> {
  if (!props.target || !canMutate.value || saving.value || revealing.value || exceedsByteCap.value) return;
  const rv = resourceVersion.value?.trim();
  if (!rv) {
    actionError.value = 'Missing resourceVersion; reload Secret metadata before saving.';
    return;
  }
  const aprErr = validateOptionalApprovalUuid(updateApprovalId.value);
  if (aprErr) {
    actionError.value = aprErr;
    return;
  }

  const entries: SecretEntryInput[] = [];
  const seenKeys = new Set<string>();
  for (const row of editorRows.value) {
    const cleanKey = row.key.trim();
    if (!cleanKey) {
      actionError.value = 'Every Secret entry must have a non-empty key name.';
      return;
    }
    if (seenKeys.has(cleanKey)) {
      actionError.value = `Duplicate Secret key "${cleanKey}".`;
      return;
    }
    seenKeys.add(cleanKey);
    entries.push({ key: cleanKey, encoding: row.encoding, value: row.value });
  }

  abortMetaLoad();
  const mySaveEpoch = ++saveEpoch;
  const myRevealEpoch = revealEpoch;
  const wsAtStart = auth.workspaceId;
  const targetKey = `${secretNamespace.value}/${secretName.value}`;
  const isSaveCurrent = (): boolean =>
    mySaveEpoch === saveEpoch &&
    myRevealEpoch === revealEpoch &&
    props.open &&
    auth.workspaceId === wsAtStart &&
    `${secretNamespace.value}/${secretName.value}` === targetKey;

  saving.value = true;
  actionError.value = null;
  conflictMessage.value = null;
  noticeMessage.value = null;

  try {
    awaitingStepUp = true;
    let token: string | null = null;
    try {
      token = await app.requestStepUp({
        actionSummary: `Update Kubernetes Secret (${secretNamespace.value}/${secretName.value})`,
        resourceId: targetBinding.value,
        action: STEP_UP_K8S_SECRET_MUTATE,
        targetId: targetBinding.value,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!token || !isSaveCurrent()) return;

    const res = await updateK8sSecret(
      secretNamespace.value,
      secretName.value,
      {
        cluster_id: resolvedClusterId.value || undefined,
        expected_resource_version: rv,
        mode: updateMode.value,
        entries,
        remove_keys: updateMode.value === SECRET_UPDATE_MODE.MERGE ? removeKeys.value : [],
      },
      token,
      { approvalRequestId: updateApprovalId.value.trim() || undefined },
    );

    if (!isSaveCurrent()) return;
    abortMetaLoad();
    if (metadata.value && res.data) {
      metadata.value = {
        ...metadata.value,
        resource_version: res.data.resource_version,
        keys_count: res.data.keys_count,
        key_names: res.data.key_names,
      };
    }
    removeKeys.value = [];
    updateApprovalId.value = '';
    updateRequiresFourEyes.value = false;
    const msg = `Updated Secret "${secretNamespace.value}/${secretName.value}" (${res.data?.keys_count ?? entries.length} keys).`;
    noticeMessage.value = msg;
    emit('updated', msg);
  } catch (err) {
    if (!isSaveCurrent()) return;
    if (isConflictError(err)) {
      conflictMessage.value =
        err instanceof Error
          ? err.message
          : 'Secret resourceVersion conflict (409). Reload live metadata and retry.';
    } else {
      if (isFourEyesApprovalRequiredError(err)) {
        updateRequiresFourEyes.value = true;
        void recomputeUpdateApprovalPayload();
      }
      actionError.value = err instanceof Error ? err.message : 'Failed to update Secret.';
    }
  } finally {
    if (mySaveEpoch === saveEpoch) {
      saving.value = false;
    }
  }
}

function handleReloadConflict(): void {
  conflictMessage.value = null;
  void loadMetadataOnly();
}

watch(
  [() => props.open, () => props.target?.namespace, () => props.target?.name, () => props.clusterId],
  ([isOpen]) => {
    resetAll();
    if (isOpen && props.target) {
      void loadMetadataOnly();
    }
  },
  { immediate: true },
);

watch(updateMode, (mode) => {
  if (mode === SECRET_UPDATE_MODE.REPLACE && removeKeys.value.length > 0) {
    removeKeys.value = [];
  }
});

watch(
  [editorRows, removeKeys, updateMode, resourceVersion, showUpdateFourEyes],
  () => {
    void recomputeUpdateApprovalPayload();
  },
  { deep: true },
);

watch(
  () => auth.workspaceId,
  () => {
    resetAll();
  },
);

onBeforeUnmount(() => {
  resetAll();
});

onUnmounted(() => {
  resetAll();
});
</script>

<template>
  <SlideOverDrawer
    :open="open"
    title="Kubernetes Secret Inspector"
    :subtitle="`${secretNamespace}/${secretName}`"
    width="min(780px, 100vw)"
    @close="!saving && !revealing && emit('close')"
  >
    <template #header-extra>
      <span v-if="resourceVersion" class="badge badge-neutral font-mono" data-testid="k8s-secret-rv-badge">
        rv {{ resourceVersion }}
      </span>
      <span class="badge badge-k8s font-mono">{{ secretType }}</span>
    </template>

    <div class="sec-drawer-body" data-testid="k8s-secret-inspector-drawer">
      <div class="meta-card">
        <div class="meta-badges">
          <span class="badge badge-neutral font-mono">{{ secretNamespace }}/{{ secretName }}</span>
          <span class="badge badge-neutral font-mono">{{ metadata?.keys_count ?? 0 }} keys</span>
          <span v-if="isImmutable" class="badge badge-amber">Immutable</span>
          <span v-if="isHelmManaged" class="badge badge-amber">Managed by Helm</span>
          <span v-if="isElevated" class="badge badge-rose">Elevated Scope (Admin)</span>
        </div>
        <div v-if="(metadata?.key_names ?? []).length > 0" class="key-chips">
          <span class="sub-copy">Keys:</span>
          <span v-for="k in metadata?.key_names ?? []" :key="k" class="badge badge-neutral font-mono">{{ k }}</span>
        </div>
      </div>

      <div v-if="isHelmManaged" class="alert-banner" role="alert" data-testid="k8s-secret-helm-blocked">
        <BaseIcon name="lock" :size="15" />
        <span class="banner-copy">
          <code>helm.sh/release.v1</code> Secrets cannot be revealed or edited here. Use the Helm Releases inspector instead.
        </span>
      </div>

      <div v-if="loadError" class="alert-banner" role="alert">
        <BaseIcon name="alert-circle" :size="15" />
        <span class="banner-copy">{{ loadError }}</span>
        <button type="button" class="btn btn-secondary btn-xs" @click="loadMetadataOnly">Retry</button>
      </div>

      <div v-if="actionError" class="alert-banner" role="alert" data-testid="k8s-secret-error-banner">
        <BaseIcon name="alert-circle" :size="15" />
        <span class="banner-copy">{{ actionError }}</span>
      </div>

      <div v-if="conflictMessage" class="conflict-banner" role="alert" data-testid="k8s-secret-conflict-banner">
        <BaseIcon name="alert-triangle" :size="15" />
        <span class="banner-copy">{{ conflictMessage }}</span>
        <button type="button" class="btn btn-secondary btn-xs" data-testid="k8s-secret-reload-btn" @click="handleReloadConflict">
          Reload Metadata
        </button>
      </div>

      <div v-if="noticeMessage" class="notice-banner" role="status">
        <span>{{ noticeMessage }}</span>
      </div>

      <div v-if="loadingMeta" class="sec-skeleton" aria-busy="true">
        <USkeleton class="h-10 w-full" />
        <USkeleton class="h-16 w-full" />
      </div>

      <template v-else-if="!isHelmManaged">
        <!-- Reveal Section (Metadata-Only Until Explicitly Clicked) -->
        <section v-if="!revealed" class="reveal-card">
          <div class="reveal-copy">
            <div class="title-row">
              <BaseIcon name="lock" :size="15" />
              <span class="field-label">Secret Values Masked (Zero Auto-Fetch)</span>
            </div>
            <p class="sub-copy">
              {{
                isAdmin
                  ? 'Revealing Secret values triggers an audited POST /reveal request (Cache-Control: no-store) and clears memory immediately on close.'
                  : 'Admin role is required to reveal Secret values. Operators can still add/overwrite keys in Merge mode below.'
              }}
            </p>
          </div>
          <div class="reveal-actions">
            <button
              v-if="isAdmin"
              type="button"
              class="btn btn-primary btn-sm"
              data-testid="k8s-secret-reveal-btn"
              :disabled="revealing || saving"
              @click="handleRevealValues"
            >
              <span v-if="revealing" class="spinner" aria-hidden="true" />
              <BaseIcon v-else name="eye" :size="14" />
              <span>{{ revealing ? 'Revealing...' : 'Reveal Values' }}</span>
            </button>
            <button
              v-if="canMutate"
              type="button"
              class="btn btn-secondary btn-sm"
              data-testid="k8s-secret-add-blind-btn"
              :disabled="saving"
              @click="addSecretRow"
            >
              <BaseIcon name="plus" :size="13" />
              <span>Add / Overwrite Key</span>
            </button>
          </div>
          <FourEyesApprovalBar
            v-if="showRevealFourEyes"
            v-model="revealApprovalId"
            :action-kind="ACTION_K8S_KUBE_SYSTEM_MUTATE"
            :target-id="targetBinding"
            :target-label="`${secretNamespace}/${secretName}`"
            :payload="revealApprovalPayload"
            :mandatory="requireFourEyes || revealRequiresFourEyes"
            input-test-id="k8s-secret-reveal-approval-input"
            :disabled="revealing"
          />
        </section>

        <!-- Decoded / Write Key-Value Editor -->
        <section v-if="revealed || editorRows.length > 0" class="editor-card" data-testid="k8s-secret-editor">
          <div class="editor-head">
            <div class="title-row">
              <span class="field-label">Key / Value Entries</span>
              <span class="sub-copy font-mono" :class="{ 'text-danger': exceedsByteCap }">
                {{ formatBytes(estimatedPayloadBytes) }} / {{ formatBytes(MAX_K8S_SECRET_DATA_BYTES) }}
              </span>
            </div>
            <div class="segmented-control" role="group" aria-label="Secret update mode">
              <button
                v-for="opt in MODE_OPTIONS"
                :key="opt.mode"
                type="button"
                class="segmented-btn"
                :class="{ 'is-active': updateMode === opt.mode }"
                :data-testid="opt.testId"
                :disabled="!canMutate || saving"
                @click="updateMode = opt.mode"
              >
                {{ opt.label }}
              </button>
            </div>
          </div>

          <div v-if="editorRows.length === 0" class="sub-copy">
            No key entries in draft. Add a key or switch mode.
          </div>

          <div v-for="(row, idx) in editorRows" :key="row.id" class="secret-row">
            <input
              v-model="row.key"
              type="text"
              class="input input-sm font-mono"
              placeholder="SECRET_KEY"
              autocomplete="off"
              :aria-label="`Secret key ${idx + 1}`"
              :data-testid="`k8s-secret-key-${idx}`"
              :disabled="!canMutate || saving"
            />
            <button
              type="button"
              class="badge enc-toggle font-mono"
              :class="row.encoding === SECRET_WRITE_ENCODING.BASE64 ? 'badge-amber' : 'badge-teal'"
              :data-testid="`k8s-secret-enc-${idx}`"
              :disabled="!canMutate || saving"
              title="Toggle UTF-8 vs Base64 (Binary) encoding"
              @click="toggleRowEncoding(row)"
            >
              {{ row.encoding === SECRET_WRITE_ENCODING.BASE64 ? 'Base64 (Binary)' : 'UTF-8' }}
            </button>
            <div class="secret-val-wrap">
              <input
                v-model="row.value"
                :type="row.visible ? 'text' : 'password'"
                class="input input-sm font-mono"
                autocomplete="off"
                placeholder="Value"
                :aria-label="`Secret value ${idx + 1}`"
                :data-testid="`k8s-secret-val-${idx}`"
                :readonly="!canMutate"
                :disabled="saving"
              />
              <button
                type="button"
                class="btn btn-ghost icon-btn"
                :data-testid="`k8s-secret-eye-${idx}`"
                :aria-label="row.visible ? 'Mask value' : 'Show value'"
                @click="row.visible = !row.visible"
              >
                <BaseIcon :name="row.visible ? 'eye-off' : 'eye'" :size="13" />
              </button>
            </div>
            <button
              v-if="canMutate"
              type="button"
              class="btn btn-ghost icon-btn"
              :data-testid="`k8s-secret-rm-${idx}`"
              aria-label="Remove secret key"
              :disabled="saving"
              @click="removeSecretRow(row)"
            >
              <BaseIcon name="trash" :size="13" />
            </button>
          </div>

          <div v-if="removeKeys.length > 0 && updateMode === SECRET_UPDATE_MODE.MERGE" class="rm-strip">
            <span class="sub-copy">Scheduled for removal:</span>
            <span v-for="rk in removeKeys" :key="rk" class="badge badge-rose font-mono">{{ rk }}</span>
          </div>

          <div v-if="canMutate" class="editor-foot-actions">
            <button
              type="button"
              class="btn btn-secondary btn-xs"
              data-testid="k8s-secret-add-btn"
              :disabled="saving"
              @click="addSecretRow"
            >
              <BaseIcon name="plus" :size="12" />
              <span>Add Key</span>
            </button>
            <button
              v-if="revealed"
              type="button"
              class="btn btn-ghost btn-xs"
              data-testid="k8s-secret-wipe-btn"
              :disabled="saving"
              @click="wipeSensitiveState"
            >
              Hide &amp; Wipe Memory
            </button>
          </div>
        </section>

        <FourEyesApprovalBar
          v-if="showUpdateFourEyes"
          v-model="updateApprovalId"
          :action-kind="updateFourEyesAction"
          :target-id="targetBinding"
          :target-label="`${secretNamespace}/${secretName}`"
          :payload="updateApprovalPayload"
          :mandatory="requireFourEyes || updateRequiresFourEyes"
          input-test-id="k8s-secret-update-approval-input"
          queue-btn-test-id="k8s-secret-request-approval-btn"
          :disabled="saving"
        />
      </template>
    </div>

    <template #footer>
      <button type="button" class="btn btn-secondary" :disabled="saving" @click="emit('close')">
        Close
      </button>
      <button
        v-if="canMutate && (revealed || editorRows.length > 0 || removeKeys.length > 0)"
        type="button"
        class="btn btn-primary"
        data-testid="k8s-secret-save-btn"
        :disabled="saving || revealing || !resourceVersion || exceedsByteCap"
        @click="handleSaveSecret"
      >
        <span v-if="saving" class="spinner" aria-hidden="true" />
        <span>{{ saving ? 'Saving...' : 'Save Secret' }}</span>
      </button>
    </template>
  </SlideOverDrawer>
</template>

<style scoped>
.sec-drawer-body { display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.meta-card, .reveal-card, .editor-card { display: flex; flex-direction: column; gap: 10px; padding: 12px; border-radius: var(--rounded-md); background-color: var(--surface-1); border: 1px solid var(--color-border-subtle); }
.meta-badges, .key-chips, .title-row, .reveal-actions, .editor-foot-actions, .rm-strip { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.editor-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.reveal-copy { display: flex; flex-direction: column; gap: 4px; }
.sub-copy { margin: 0; font-size: 11px; color: var(--text-muted); line-height: 1.45; }
.text-danger { color: var(--color-status-offline); }
.banner-copy { flex: 1; min-width: 0; }
.conflict-banner { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; padding: 10px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border); color: var(--color-status-warning); font-size: var(--text-caption); }
.notice-banner { display: flex; align-items: center; gap: 8px; padding: 8px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle); font-size: var(--text-caption); color: var(--text-primary); }
.sec-skeleton { display: flex; flex-direction: column; gap: 8px; }
.secret-row { display: grid; grid-template-columns: minmax(120px, 0.9fr) auto minmax(160px, 1.4fr) auto; gap: 8px; align-items: center; }
.secret-val-wrap { display: flex; align-items: center; gap: 4px; min-width: 0; }
.enc-toggle { cursor: pointer; border: 1px solid var(--color-border-subtle); white-space: nowrap; }
@media (max-width: 767.98px) {
  .secret-row { grid-template-columns: minmax(0, 1fr); }
}
</style>
