<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import {
  APPROVAL_UUID_REGEX,
  isFourEyesApprovalRequiredError,
  validateOptionalApprovalUuid,
} from '@/api/approvals';
import { ApiError } from '@/api/client';
import {
  ACTION_K8S_CONFIGMAP_UPDATE,
  ACTION_K8S_KUBE_SYSTEM_MUTATE,
  CONFIGMAP_UPDATE_MODE,
  buildK8sConfigMapApprovalPayload,
  computeConfigMapDataSha256,
  listK8sConfigMaps,
  updateK8sConfigMap,
  type K8sConfigMapDto,
} from '@/api/k8sExtended';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CodeEditor from '@/components/common/CodeEditor.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import { isAbortError } from '@/utils/format';

const props = withDefaults(
  defineProps<{
    open: boolean;
    clusterId: string;
    namespace: string;
    initialConfigMapName?: string;
    canMutate: boolean;
    isAdmin?: boolean;
    requireFourEyes?: boolean;
  }>(),
  {
    initialConfigMapName: undefined,
    isAdmin: undefined,
    requireFourEyes: undefined,
  },
);

const emit = defineEmits<{
  close: [];
  saved: [cm: K8sConfigMapDto];
}>();

const app = useAppStore();
const auth = useAuthStore();

const loading = ref(false);
const saving = ref(false);
const errorMessage = ref<string | null>(null);
const noticeMessage = ref<string | null>(null);
const configMaps = ref<K8sConfigMapDto[]>([]);
const selectedName = ref('');
const draftData = ref<Record<string, string>>({});
const activeKey = ref('');
const newKeyInput = ref('');
const newKeyError = ref<string | null>(null);
const approvalRequestId = ref('');
const serverRequiresFourEyes = ref(false);
const draftDataSha256 = ref<string | null>(null);

let loadController: AbortController | null = null;
let saveController: AbortController | null = null;
let shaEpoch = 0;
let awaitingStepUp = false;

const activeConfigMap = computed<K8sConfigMapDto | null>(
  () => configMaps.value.find((cm) => cm.name === selectedName.value) ?? null,
);

const effectiveNamespace = computed(
  () => (activeConfigMap.value?.namespace || props.namespace || 'default').trim(),
);
const isKubeSystem = computed(() => effectiveNamespace.value.toLowerCase() === 'kube-system');
const effectiveIsAdmin = computed(() => (props.isAdmin !== undefined ? props.isAdmin : auth.isAdmin));
const effectiveRequireFourEyes = computed(() =>
  props.requireFourEyes !== undefined ? props.requireFourEyes : !auth.canBypassFourEyes,
);
const showKubeSystemFourEyes = computed(
  () => isKubeSystem.value && effectiveIsAdmin.value && (effectiveRequireFourEyes.value || serverRequiresFourEyes.value),
);

const keyList = computed<string[]>(() =>
  Object.keys(draftData.value).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)),
);

const activeValue = computed<string>({
  get: () => (activeKey.value ? (draftData.value[activeKey.value] ?? '') : ''),
  set: (val: string) => {
    if (!activeKey.value) return;
    draftData.value = { ...draftData.value, [activeKey.value]: val };
  },
});

const isImmutable = computed(() => Boolean(activeConfigMap.value?.immutable));
const canEditCurrent = computed(
  () => props.canMutate && !isImmutable.value && (!isKubeSystem.value || effectiveIsAdmin.value),
);

const kubeSystemTargetId = computed(() =>
  activeConfigMap.value
    ? `${props.clusterId.trim()}:${effectiveNamespace.value}:${activeConfigMap.value.name}`
    : '',
);

const kubeSystemApprovalPayload = computed<Record<string, unknown> | null>(() => {
  if (!isKubeSystem.value || !activeConfigMap.value || !draftDataSha256.value) return null;
  return buildK8sConfigMapApprovalPayload({
    clusterId: props.clusterId,
    namespace: effectiveNamespace.value,
    name: activeConfigMap.value.name,
    mode: CONFIGMAP_UPDATE_MODE.REPLACE,
    keys: keyList.value,
    removeKeys: [],
    dataSha256: draftDataSha256.value,
  });
});

const needsFourEyesTicket = computed(
  () =>
    showKubeSystemFourEyes.value &&
    !auth.canBypassFourEyes &&
    !APPROVAL_UUID_REGEX.test(approvalRequestId.value.trim()),
);

async function refreshDraftDataSha(): Promise<void> {
  const myEpoch = ++shaEpoch;
  const digest = await computeConfigMapDataSha256(draftData.value);
  if (myEpoch === shaEpoch) {
    draftDataSha256.value = digest;
  }
}

const isDirty = computed(() => {
  if (!activeConfigMap.value) return false;
  const orig = activeConfigMap.value.data ?? {};
  const origKeys = Object.keys(orig).sort();
  const nextKeys = keyList.value;
  if (origKeys.length !== nextKeys.length) return true;
  for (let i = 0; i < origKeys.length; i += 1) {
    const k = origKeys[i];
    if (k !== nextKeys[i] || orig[k] !== draftData.value[k]) return true;
  }
  return false;
});

function selectConfigMap(name: string): void {
  selectedName.value = name;
  const cm = configMaps.value.find((item) => item.name === name) ?? null;
  draftData.value = cm ? { ...(cm.data ?? {}) } : {};
  const keys = Object.keys(draftData.value).sort();
  activeKey.value = keys[0] ?? '';
  newKeyInput.value = '';
  newKeyError.value = null;
  noticeMessage.value = null;
  approvalRequestId.value = '';
  serverRequiresFourEyes.value = false;
  void refreshDraftDataSha();
}

function handleAddKey(): void {
  const key = newKeyInput.value.trim();
  newKeyError.value = null;
  if (!key) {
    newKeyError.value = 'Key name is required.';
    return;
  }
  if (key === '.' || key === '..') {
    newKeyError.value = 'ConfigMap key cannot be "." or "..".';
    return;
  }
  if (!/^[A-Za-z0-9._-]+$/.test(key)) {
    newKeyError.value = 'ConfigMap keys may contain only letters, digits, dots, dashes, and underscores.';
    return;
  }
  if (Object.prototype.hasOwnProperty.call(draftData.value, key)) {
    newKeyError.value = `Key "${key}" already exists.`;
    return;
  }
  draftData.value = { ...draftData.value, [key]: '' };
  activeKey.value = key;
  newKeyInput.value = '';
}

function handleRemoveKey(key: string): void {
  const copy = { ...draftData.value };
  delete copy[key];
  draftData.value = copy;
  if (activeKey.value === key) {
    activeKey.value = Object.keys(copy).sort()[0] ?? '';
  }
}

function cancelStepUpIfWaiting(): void {
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
}

async function loadConfigMaps(): Promise<void> {
  if (!props.open || !props.clusterId) return;
  loadController?.abort();
  const ctrl = new AbortController();
  loadController = ctrl;
  loading.value = true;
  errorMessage.value = null;
  noticeMessage.value = null;
  try {
    const res = await listK8sConfigMaps(props.clusterId, props.namespace || 'default', ctrl.signal);
    if (loadController !== ctrl || ctrl.signal.aborted) return;
    configMaps.value = res.data.configmaps;
    const preferred =
      (props.initialConfigMapName &&
      res.data.configmaps.some((cm) => cm.name === props.initialConfigMapName)
        ? props.initialConfigMapName
        : null) ??
      (selectedName.value && res.data.configmaps.some((cm) => cm.name === selectedName.value)
        ? selectedName.value
        : null) ??
      res.data.configmaps[0]?.name ??
      '';
    if (preferred) {
      selectConfigMap(preferred);
    } else {
      selectedName.value = '';
      draftData.value = {};
      activeKey.value = '';
    }
  } catch (err) {
    if (isAbortError(err) || loadController !== ctrl) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to load ConfigMaps.';
  } finally {
    if (loadController === ctrl) {
      loadController = null;
      loading.value = false;
    }
  }
}

async function handleSave(): Promise<void> {
  if (!activeConfigMap.value || !canEditCurrent.value || saving.value) return;
  if (isKubeSystem.value && !effectiveIsAdmin.value) {
    errorMessage.value = 'Admin role is required to mutate ConfigMaps in kube-system.';
    return;
  }
  const approvalErr = showKubeSystemFourEyes.value
    ? validateOptionalApprovalUuid(approvalRequestId.value)
    : null;
  if (approvalErr) {
    errorMessage.value = approvalErr;
    return;
  }
  if (needsFourEyesTicket.value) {
    errorMessage.value = 'A peer-approved 4-Eyes ticket UUID is required to mutate kube-system ConfigMaps.';
    return;
  }
  const target = activeConfigMap.value;
  const ns = target.namespace || props.namespace || 'default';
  const targetBinding = `${props.clusterId.trim()}:${ns}:${target.name}`;
  saving.value = true;
  errorMessage.value = null;
  noticeMessage.value = null;
  saveController?.abort();
  const ctrl = new AbortController();
  saveController = ctrl;

  try {
    let stepUpToken: string | undefined;
    if (!auth.canUseSoloStepUp || isKubeSystem.value) {
      awaitingStepUp = true;
      try {
        const tok = await app.requestStepUp({
          actionSummary: `Update ConfigMap ${ns}/${target.name}`,
          resourceId: targetBinding,
          action: ACTION_K8S_CONFIGMAP_UPDATE,
          targetId: targetBinding,
        });
        if (!tok || ctrl.signal.aborted) return;
        stepUpToken = tok;
      } finally {
        awaitingStepUp = false;
      }
    }

    const res = await updateK8sConfigMap(
      props.clusterId,
      ns,
      target.name,
      {
        data: { ...draftData.value },
        expected_resource_version: target.resource_version ?? null,
        mode: CONFIGMAP_UPDATE_MODE.REPLACE,
      },
      {
        stepUpToken,
        approvalRequestId: isKubeSystem.value
          ? approvalRequestId.value.trim() || undefined
          : undefined,
        signal: ctrl.signal,
      },
    );
    if (saveController !== ctrl || ctrl.signal.aborted) return;
    configMaps.value = configMaps.value.map((cm) => (cm.name === res.data.name ? res.data : cm));
    draftData.value = { ...(res.data.data ?? {}) };
    approvalRequestId.value = '';
    serverRequiresFourEyes.value = false;
    noticeMessage.value = `Saved ConfigMap ${res.data.namespace}/${res.data.name} (${Object.keys(res.data.data ?? {}).length} keys).`;
    emit('saved', res.data);
  } catch (err) {
    if (isAbortError(err) || saveController !== ctrl) return;
    if (isFourEyesApprovalRequiredError(err)) {
      serverRequiresFourEyes.value = true;
    }
    if (err instanceof ApiError && err.status === 409) {
      errorMessage.value =
        err.message || 'ConfigMap changed concurrently in cluster (resourceVersion conflict). Reload before saving.';
    } else {
      errorMessage.value = err instanceof Error ? err.message : 'Failed to update ConfigMap.';
    }
  } finally {
    if (saveController === ctrl) {
      saveController = null;
      saving.value = false;
    }
  }
}

function handleClose(): void {
  if (saving.value) return;
  loadController?.abort();
  saveController?.abort();
  cancelStepUpIfWaiting();
  emit('close');
}

watch(
  draftData,
  () => {
    void refreshDraftDataSha();
  },
  { deep: true },
);

watch(
  [() => props.open, () => props.clusterId, () => props.namespace, () => props.initialConfigMapName],
  ([isOpen]) => {
    if (isOpen && props.clusterId) {
      void loadConfigMaps();
    } else {
      loadController?.abort();
      saveController?.abort();
      cancelStepUpIfWaiting();
    }
  },
  { immediate: true },
);

watch(
  () => auth.workspaceId,
  () => {
    loadController?.abort();
    saveController?.abort();
    cancelStepUpIfWaiting();
  },
);

onUnmounted(() => {
  loadController?.abort();
  saveController?.abort();
  cancelStepUpIfWaiting();
});
</script>

<template>
  <SlideOverDrawer
    :open="open"
    :title="activeConfigMap ? `ConfigMap · ${activeConfigMap.name}` : 'Kubernetes ConfigMaps'"
    :subtitle="`Namespace: ${namespace || 'default'}`"
    width="min(780px, 100vw)"
    @close="handleClose"
  >
    <div class="cm-body" data-testid="k8s-configmap-editor-drawer">
      <div class="cm-toolbar">
        <select
          v-if="configMaps.length > 0"
          :value="selectedName"
          class="select select-sm font-mono cm-select"
          aria-label="Select ConfigMap"
          data-testid="cm-name-select"
          :disabled="saving"
          @change="selectConfigMap(($event.target as HTMLSelectElement).value)"
        >
          <option v-for="cm in configMaps" :key="cm.name" :value="cm.name">
            {{ cm.name }} ({{ Object.keys(cm.data ?? {}).length }} keys)
          </option>
        </select>

        <div class="cm-toolbar-actions">
          <span v-if="isImmutable" class="badge badge-amber font-mono">Immutable</span>
          <span v-if="isDirty" class="badge badge-amber">Unsaved Changes</span>
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            data-testid="cm-reload-btn"
            :disabled="loading || saving"
            @click="loadConfigMaps"
          >
            <span v-if="loading" class="spinner" aria-hidden="true" />
            <BaseIcon v-else name="refresh" :size="13" />
            <span>Reload</span>
          </button>
        </div>
      </div>

      <div v-if="errorMessage" class="alert-banner" role="alert" data-testid="cm-error-banner">
        <BaseIcon name="alert-circle" :size="15" />
        <span>{{ errorMessage }}</span>
      </div>

      <div v-if="noticeMessage" class="notice-banner" role="status" data-testid="cm-notice-banner">
        {{ noticeMessage }}
      </div>

      <div v-if="loading && configMaps.length === 0" class="cm-skeleton" aria-busy="true">
        <USkeleton class="h-10 w-full" />
        <USkeleton class="h-56 w-full" />
      </div>

      <p v-else-if="configMaps.length === 0" class="sub-copy">
        No ConfigMaps found in namespace <code class="font-mono">{{ namespace || 'default' }}</code>.
      </p>

      <template v-else-if="activeConfigMap">
        <div class="cm-keys-bar">
          <div class="cm-key-pills" role="tablist" aria-label="ConfigMap data keys">
            <div
              v-for="k in keyList"
              :key="k"
              class="cm-key-chip"
              :class="{ 'is-active': activeKey === k }"
            >
              <button
                type="button"
                role="tab"
                class="cm-key-btn font-mono"
                :aria-selected="activeKey === k"
                :data-testid="`cm-key-tab-${k}`"
                @click="activeKey = k"
              >
                {{ k }}
              </button>
              <button
                v-if="canEditCurrent"
                type="button"
                class="cm-key-del"
                :aria-label="`Remove key ${k}`"
                :data-testid="`cm-key-del-${k}`"
                :disabled="saving"
                @click="handleRemoveKey(k)"
              >
                <BaseIcon name="x" :size="11" />
              </button>
            </div>
          </div>

          <form
            v-if="canEditCurrent"
            class="cm-add-key-form"
            @submit.prevent="handleAddKey"
          >
            <input
              v-model="newKeyInput"
              type="text"
              class="input input-sm font-mono"
              placeholder="new-key.yaml"
              aria-label="New ConfigMap key"
              data-testid="cm-add-key-input"
              :disabled="saving"
            />
            <button
              type="submit"
              class="btn btn-secondary btn-xs"
              data-testid="cm-add-key-btn"
              :disabled="saving || !newKeyInput.trim()"
            >
              Add Key
            </button>
          </form>
          <span v-if="newKeyError" class="field-err" role="alert">{{ newKeyError }}</span>
        </div>

        <div
          v-if="isKubeSystem && !effectiveIsAdmin"
          class="warn-banner"
          role="status"
          data-testid="cm-kubesystem-admin-guard"
        >
          <BaseIcon name="shield" :size="15" />
          <span>Editing ConfigMaps in <code>kube-system</code> requires Workspace Admin privileges (read-only view).</span>
        </div>

        <CodeEditor
          v-if="activeKey"
          v-model="activeValue"
          :filename="activeKey"
          :readonly="!canEditCurrent"
          :disabled="saving"
          textarea-test-id="cm-value-editor-textarea"
          gutter-test-id="cm-value-editor-gutter"
          :aria-label="`ConfigMap value for ${activeKey}`"
          min-height="340px"
          max-height="50vh"
          @save="handleSave"
        />
        <p v-else class="sub-copy">
          This ConfigMap has no string data keys yet. Add a key above to start editing.
        </p>

        <FourEyesApprovalBar
          v-if="showKubeSystemFourEyes"
          v-model="approvalRequestId"
          :action-kind="ACTION_K8S_KUBE_SYSTEM_MUTATE"
          :target-id="kubeSystemTargetId"
          :target-label="`${effectiveNamespace}/${activeConfigMap.name}`"
          :payload="kubeSystemApprovalPayload"
          :mandatory="true"
          :reason="`Update kube-system ConfigMap ${activeConfigMap.name}`"
          input-test-id="cm-approval-input"
          queue-btn-test-id="cm-request-approval-btn"
          :disabled="saving"
        />

        <footer class="cm-footer">
          <button type="button" class="btn btn-secondary" :disabled="saving" @click="handleClose">
            Close
          </button>
          <button
            v-if="canEditCurrent"
            type="button"
            class="btn btn-primary"
            data-testid="cm-save-btn"
            :disabled="saving || !isDirty || needsFourEyesTicket"
            @click="handleSave"
          >
            <span v-if="saving" class="spinner" aria-hidden="true" />
            <span>{{ saving ? 'Saving...' : 'Save ConfigMap (Step-Up)' }}</span>
          </button>
        </footer>
      </template>
    </div>
  </SlideOverDrawer>
</template>

<style scoped>
.cm-body { display: flex; flex-direction: column; gap: 12px; }
.cm-toolbar { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
.cm-select { flex: 1 1 220px; min-width: 180px; }
.cm-toolbar-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.notice-banner { padding: 8px 12px; border-radius: var(--rounded-md); background: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle); font-size: var(--text-caption); color: var(--text-primary); }
.warn-banner { display: flex; align-items: center; gap: 8px; padding: 8px 12px; border-radius: var(--rounded-md); background: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border); color: var(--color-status-warning); font-size: var(--text-caption); }
.cm-skeleton { display: flex; flex-direction: column; gap: 10px; }
.sub-copy { font-size: 12px; color: var(--text-muted); margin: 0; }
.field-err { font-size: 11px; color: var(--color-status-offline); }
.cm-keys-bar { display: flex; flex-direction: column; gap: 8px; padding: 10px; border-radius: var(--rounded-md); border: 1px solid var(--color-border-subtle); background: var(--surface-1); }
.cm-key-pills { display: flex; flex-wrap: wrap; gap: 6px; }
.cm-key-chip { display: inline-flex; align-items: center; border-radius: var(--rounded-sm); border: 1px solid var(--color-border-subtle); background: var(--bg-card); overflow: hidden; }
.cm-key-chip.is-active { border-color: var(--border-interactive-hover); background: var(--color-surface-active); }
.cm-key-btn { border: 0; background: transparent; color: var(--text-primary); padding: 4px 8px; font-size: 12px; cursor: pointer; }
.cm-key-del { border: 0; background: transparent; color: var(--text-muted); padding: 4px 6px; cursor: pointer; display: inline-flex; align-items: center; }
.cm-key-del:hover { color: var(--color-status-offline); }
.cm-add-key-form { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.cm-add-key-form .input { flex: 1 1 180px; }
.cm-footer { display: flex; justify-content: flex-end; gap: 8px; padding-top: 8px; border-top: 1px solid var(--color-border-subtle); }
</style>
