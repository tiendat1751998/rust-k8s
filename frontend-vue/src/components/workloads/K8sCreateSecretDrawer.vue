<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import {
  K8S_SECRET_CREATE_ENCODING,
  buildK8sSecretCreateApprovalPayload,
  validateOptionalApprovalUuid,
  type K8sSecretCreateEncoding,
} from '@/api/approvals';
import { ApiError } from '@/api/client';
import { CAPABILITY } from '@/api/iam';
import {
  ACTION_K8S_SECRET_MUTATE,
  CREATE_K8S_SECRET_TYPE,
  STEP_UP_K8S_SECRET_MUTATE,
  createK8sSecret,
  isKubeSystemNamespace,
  type CreateK8sSecretType,
  type SecretEntryInput,
} from '@/api/k8sOps';
import BaseIcon from '@/components/common/BaseIcon.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import { isAbortError, utf8ToBase64 } from '@/utils/format';

const props = withDefaults(
  defineProps<{
    open: boolean;
    clusterId?: string;
    defaultNamespace?: string;
    requireFourEyes?: boolean;
  }>(),
  {
    clusterId: '',
    defaultNamespace: 'default',
    requireFourEyes: false,
  },
);

const emit = defineEmits<{
  close: [];
  created: [message: string];
}>();

const auth = useAuthStore();
const app = useAppStore();

interface OpaqueRow {
  key: string;
  encoding: K8sSecretCreateEncoding;
  value: string;
}

const namespace = ref('default');
const secretName = ref('');
const secretType = ref<CreateK8sSecretType>(CREATE_K8S_SECRET_TYPE.OPAQUE);
const immutable = ref(false);
const opaqueRows = ref<OpaqueRow[]>([{ key: '', encoding: K8S_SECRET_CREATE_ENCODING.UTF8, value: '' }]);

const dockerServer = ref('');
const dockerUsername = ref('');
const dockerPassword = ref('');
const dockerEmail = ref('');

const tlsCertPem = ref('');
const tlsKeyPem = ref('');

const approvalId = ref('');
const approvalPayload = ref<Record<string, unknown> | null>(null);
const payloadError = ref<string | null>(null);
const submitting = ref(false);
const submitError = ref<string | null>(null);

let payloadEpoch = 0;
let submitEpoch = 0;
let submitController: AbortController | null = null;
let stepUpPending = false;

const canManageSecrets = computed(() => auth.can(CAPABILITY.K8S_SECRETS_MANAGE));

const effectiveClusterId = computed(() => {
  const clean = props.clusterId?.trim() ?? '';
  return clean && clean !== 'all' ? clean : '';
});

const kubeSystemRequiresAdmin = computed(
  () => isKubeSystemNamespace(namespace.value) && !auth.isAdmin,
);

const approvalTargetId = computed(() =>
  effectiveClusterId.value
    ? `${effectiveClusterId.value}:${namespace.value.trim() || 'default'}:${secretName.value.trim() || '_'}`
    : '',
);

const assembledEntries = computed<SecretEntryInput[]>(() => {
  if (secretType.value === CREATE_K8S_SECRET_TYPE.DOCKER_CONFIG_JSON) {
    const server = dockerServer.value.trim();
    const user = dockerUsername.value.trim();
    const pass = dockerPassword.value;
    if (!server || !user || !pass) return [];
    const authToken = utf8ToBase64(`${user}:${pass}`);
    const configObj = {
      auths: {
        [server]: {
          username: user,
          password: pass,
          ...(dockerEmail.value.trim() ? { email: dockerEmail.value.trim() } : {}),
          auth: authToken,
        },
      },
    };
    return [
      {
        key: '.dockerconfigjson',
        encoding: K8S_SECRET_CREATE_ENCODING.UTF8,
        value: JSON.stringify(configObj),
      },
    ];
  }
  if (secretType.value === CREATE_K8S_SECRET_TYPE.TLS) {
    const out: SecretEntryInput[] = [];
    if (tlsCertPem.value.trim()) {
      out.push({ key: 'tls.crt', encoding: K8S_SECRET_CREATE_ENCODING.UTF8, value: tlsCertPem.value });
    }
    if (tlsKeyPem.value.trim()) {
      out.push({ key: 'tls.key', encoding: K8S_SECRET_CREATE_ENCODING.UTF8, value: tlsKeyPem.value });
    }
    return out;
  }
  return opaqueRows.value
    .map((r) => ({ key: r.key.trim(), encoding: r.encoding, value: r.value }))
    .filter((r) => r.key.length > 0);
});

const needsFourEyes = computed(() => props.requireFourEyes && !auth.canBypassFourEyes);
const approvalUuidErr = computed(() => validateOptionalApprovalUuid(approvalId.value));

const canSubmit = computed(
  () =>
    canManageSecrets.value &&
    !kubeSystemRequiresAdmin.value &&
    !submitting.value &&
    Boolean(effectiveClusterId.value) &&
    Boolean(namespace.value.trim()) &&
    Boolean(secretName.value.trim()) &&
    assembledEntries.value.length > 0 &&
    Boolean(approvalPayload.value) &&
    !payloadError.value &&
    !approvalUuidErr.value &&
    (!needsFourEyes.value || Boolean(approvalId.value.trim())),
);

function wipeSecretEntriesOnly(): void {
  for (const row of opaqueRows.value) {
    row.key = '';
    row.value = '';
  }
  opaqueRows.value = [{ key: '', encoding: K8S_SECRET_CREATE_ENCODING.UTF8, value: '' }];
  dockerServer.value = '';
  dockerUsername.value = '';
  dockerPassword.value = '';
  dockerEmail.value = '';
  tlsCertPem.value = '';
  tlsKeyPem.value = '';
  approvalPayload.value = null;
  payloadError.value = null;
}

function wipeSensitiveState(): void {
  wipeSecretEntriesOnly();
  secretName.value = '';
  immutable.value = false;
  approvalId.value = '';
  submitError.value = null;
}

function cancelPendingSubmit(): void {
  submitEpoch += 1;
  submitController?.abort();
  submitController = null;
  if (stepUpPending) {
    stepUpPending = false;
    app.cancelStepUp();
  }
  submitting.value = false;
}

function addOpaqueRow(): void {
  opaqueRows.value = [
    ...opaqueRows.value,
    { key: '', encoding: K8S_SECRET_CREATE_ENCODING.UTF8, value: '' },
  ];
}

function removeOpaqueRow(idx: number): void {
  const row = opaqueRows.value[idx];
  if (row) {
    row.key = '';
    row.value = '';
  }
  if (opaqueRows.value.length <= 1) {
    opaqueRows.value = [{ key: '', encoding: K8S_SECRET_CREATE_ENCODING.UTF8, value: '' }];
    return;
  }
  opaqueRows.value = opaqueRows.value.filter((_, i) => i !== idx);
}

async function recomputeApprovalPayload(): Promise<void> {
  payloadEpoch += 1;
  const myEpoch = payloadEpoch;
  if (
    !props.open ||
    !effectiveClusterId.value ||
    !secretName.value.trim() ||
    !namespace.value.trim() ||
    assembledEntries.value.length === 0
  ) {
    approvalPayload.value = null;
    payloadError.value = null;
    return;
  }
  try {
    const built = await buildK8sSecretCreateApprovalPayload({
      clusterId: effectiveClusterId.value,
      namespace: namespace.value.trim(),
      name: secretName.value.trim(),
      secretType: secretType.value,
      entries: assembledEntries.value,
    });
    if (myEpoch !== payloadEpoch) return;
    approvalPayload.value = built;
    payloadError.value = null;
  } catch (err) {
    if (myEpoch !== payloadEpoch) return;
    approvalPayload.value = null;
    payloadError.value = err instanceof Error ? err.message : 'Invalid Secret entries.';
  }
}

async function handleCreate(): Promise<void> {
  if (!canSubmit.value || !effectiveClusterId.value) return;

  const snapClusterId = effectiveClusterId.value;
  const snapNs = namespace.value.trim();
  const snapName = secretName.value.trim();
  const snapSecretType = secretType.value;
  const snapEntries = assembledEntries.value.map((e) => ({ ...e }));
  const snapImmutable = immutable.value;
  const snapApprovalId = approvalId.value.trim() || undefined;

  submitEpoch += 1;
  const myEpoch = submitEpoch;
  submitController?.abort();
  const ctrl = new AbortController();
  submitController = ctrl;
  submitting.value = true;
  submitError.value = null;

  try {
    stepUpPending = true;
    const stepUpToken = await app.requestStepUp({
      action: STEP_UP_K8S_SECRET_MUTATE,
      targetId: `${snapClusterId}:${snapNs}:${snapName}`,
      actionSummary: `Create Kubernetes Secret ${snapNs}/${snapName} (${snapSecretType})`,
    });
    stepUpPending = false;
    if (!stepUpToken || myEpoch !== submitEpoch || ctrl.signal.aborted) {
      return;
    }

    const res = await createK8sSecret(
      {
        cluster_id: snapClusterId,
        namespace: snapNs,
        name: snapName,
        secret_type: snapSecretType,
        entries: snapEntries,
        immutable: snapImmutable,
      },
      stepUpToken,
      { approvalRequestId: snapApprovalId, signal: ctrl.signal },
    );
    if (myEpoch !== submitEpoch || ctrl.signal.aborted) return;
    const createdLabel = `${res.data.namespace}/${res.data.name}`;
    wipeSensitiveState();
    emit('created', `Created Kubernetes Secret "${createdLabel}".`);
    emit('close');
  } catch (err) {
    if (isAbortError(err) || myEpoch !== submitEpoch) return;
    submitError.value =
      err instanceof ApiError || err instanceof Error ? err.message : 'Failed to create Kubernetes Secret.';
  } finally {
    stepUpPending = false;
    for (const e of snapEntries) {
      e.key = '';
      e.value = '';
    }
    if (myEpoch === submitEpoch) {
      submitting.value = false;
      if (submitController === ctrl) submitController = null;
    }
  }
}

watch(secretType, () => {
  wipeSecretEntriesOnly();
});

watch(
  () => [
    props.open,
    effectiveClusterId.value,
    namespace.value,
    secretName.value,
    secretType.value,
    assembledEntries.value,
  ],
  () => {
    void recomputeApprovalPayload();
  },
  { deep: true },
);

watch(
  () => props.open,
  (isOpen) => {
    if (isOpen) {
      namespace.value =
        props.defaultNamespace && props.defaultNamespace !== 'all'
          ? props.defaultNamespace
          : 'default';
      secretType.value = CREATE_K8S_SECRET_TYPE.OPAQUE;
      submitError.value = null;
    } else {
      cancelPendingSubmit();
      wipeSensitiveState();
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  payloadEpoch += 1;
  cancelPendingSubmit();
  wipeSensitiveState();
});
</script>

<template>
  <SlideOverDrawer
    :open="open"
    title="Create Kubernetes Secret"
    subtitle="Zero-plaintext 4-Eyes governance: approval payload hashes entries with SHA-256 and clears sensitive values on close."
    width="min(680px, 100vw)"
    @close="emit('close')"
  >
    <div class="cs-body" data-testid="k8s-create-secret-drawer">
      <div v-if="!canManageSecrets" class="tone-banner-info" role="status">
        <BaseIcon name="lock" :size="15" />
        <span>Creating Kubernetes Secrets requires <span class="font-mono">k8s:secrets_manage</span> permission.</span>
      </div>

      <template v-else>
        <div v-if="!effectiveClusterId" class="tone-banner-warning" role="alert" data-testid="k8s-create-secret-no-cluster-alert">
          <BaseIcon name="alert-triangle" :size="15" />
          <span>Select a concrete Kubernetes cluster before creating a Secret.</span>
        </div>

        <div v-if="kubeSystemRequiresAdmin" class="tone-banner-warning" role="alert" data-testid="k8s-create-secret-kubesys-admin-alert">
          <BaseIcon name="shield" :size="15" />
          <span>Creating Secrets in <span class="font-mono">kube-system</span> strictly requires Workspace Admin privileges.</span>
        </div>
        <div class="meta-grid">
          <label class="field-group">
            <span class="field-label">Namespace</span>
            <input
              v-model="namespace"
              type="text"
              class="input font-mono"
              data-testid="k8s-create-secret-namespace"
              placeholder="default"
              :disabled="submitting"
            />
          </label>
          <label class="field-group">
            <span class="field-label">Secret Name</span>
            <input
              v-model="secretName"
              type="text"
              class="input font-mono"
              data-testid="k8s-create-secret-name"
              placeholder="app-credentials"
              autocomplete="off"
              :disabled="submitting"
            />
          </label>
          <label class="field-group field-wide">
            <span class="field-label">Secret Type</span>
            <select
              v-model="secretType"
              class="select font-mono"
              data-testid="k8s-create-secret-type"
              :disabled="submitting"
            >
              <option :value="CREATE_K8S_SECRET_TYPE.OPAQUE">Opaque (Key / Value)</option>
              <option :value="CREATE_K8S_SECRET_TYPE.DOCKER_CONFIG_JSON">kubernetes.io/dockerconfigjson (Registry Pull)</option>
              <option :value="CREATE_K8S_SECRET_TYPE.TLS">kubernetes.io/tls (TLS Certificate + Key)</option>
            </select>
          </label>
        </div>

        <label class="toggle-field">
          <input v-model="immutable" type="checkbox" :disabled="submitting" />
          <span>Mark Secret as <span class="font-mono">immutable: true</span></span>
        </label>

        <!-- Opaque entries -->
        <div v-if="secretType === CREATE_K8S_SECRET_TYPE.OPAQUE" class="card entries-card">
          <div class="card-head">
            <span class="field-label">Secret Key / Value Entries</span>
            <button type="button" class="btn btn-ghost btn-xs" :disabled="submitting" @click="addOpaqueRow">
              <BaseIcon name="plus" :size="12" />
              <span>Add Key</span>
            </button>
          </div>
          <div v-for="(row, idx) in opaqueRows" :key="idx" class="opaque-row">
            <input
              v-model="row.key"
              type="text"
              class="input input-sm font-mono"
              placeholder="KEY_NAME"
              autocomplete="off"
              :data-testid="`k8s-create-secret-key-${idx}`"
              :disabled="submitting"
            />
            <select v-model="row.encoding" class="select select-sm font-mono" :disabled="submitting">
              <option :value="K8S_SECRET_CREATE_ENCODING.UTF8">UTF-8</option>
              <option :value="K8S_SECRET_CREATE_ENCODING.BASE64">Base64</option>
            </select>
            <input
              v-model="row.value"
              type="password"
              class="input input-sm font-mono"
              placeholder="Secret value"
              autocomplete="new-password"
              :data-testid="`k8s-create-secret-val-${idx}`"
              :disabled="submitting"
            />
            <button
              type="button"
              class="btn btn-ghost btn-xs"
              aria-label="Remove entry"
              :disabled="submitting"
              @click="removeOpaqueRow(idx)"
            >
              <BaseIcon name="x" :size="13" />
            </button>
          </div>
        </div>

        <!-- Docker Registry JSON -->
        <div v-else-if="secretType === CREATE_K8S_SECRET_TYPE.DOCKER_CONFIG_JSON" class="card entries-card">
          <span class="field-label">Registry Pull Credentials (<span class="font-mono">.dockerconfigjson</span>)</span>
          <div class="meta-grid">
            <label class="field-group">
              <span class="field-label">Registry Server</span>
              <input v-model="dockerServer" type="text" class="input font-mono" placeholder="registry.example.com" :disabled="submitting" />
            </label>
            <label class="field-group">
              <span class="field-label">Username</span>
              <input v-model="dockerUsername" type="text" class="input font-mono" autocomplete="off" :disabled="submitting" />
            </label>
            <label class="field-group">
              <span class="field-label">Password / Token</span>
              <input v-model="dockerPassword" type="password" class="input font-mono" autocomplete="new-password" :disabled="submitting" />
            </label>
            <label class="field-group">
              <span class="field-label">Email (Optional)</span>
              <input v-model="dockerEmail" type="email" class="input font-mono" placeholder="ops@example.com" :disabled="submitting" />
            </label>
          </div>
        </div>

        <!-- TLS Certificate + Private Key -->
        <div v-else class="card entries-card">
          <label class="field-group">
            <span class="field-label">Certificate Chain (<span class="font-mono">tls.crt</span>)</span>
            <textarea v-model="tlsCertPem" rows="4" class="input font-mono text-xs" autocomplete="off" spellcheck="false" placeholder="PEM certificate bundle" :disabled="submitting" />
          </label>
          <label class="field-group">
            <span class="field-label">Private Key (<span class="font-mono">tls.key</span>)</span>
            <textarea v-model="tlsKeyPem" rows="4" class="input font-mono text-xs" autocomplete="off" spellcheck="false" placeholder="PEM private key (cleared on close)" :disabled="submitting" />
          </label>
        </div>

        <div v-if="payloadError" class="alert-banner" role="alert">
          <BaseIcon name="alert-circle" :size="14" />
          <span>{{ payloadError }}</span>
        </div>

        <FourEyesApprovalBar
          v-if="effectiveClusterId"
          v-model="approvalId"
          :action-kind="ACTION_K8S_SECRET_MUTATE"
          :target-id="approvalTargetId"
          :target-label="`${namespace}/${secretName || 'new-secret'}`"
          :payload="approvalPayload"
          :mandatory="needsFourEyes"
          input-test-id="k8s-create-secret-approval-input"
          :disabled="submitting"
        />

        <div v-if="submitError" class="alert-banner" role="alert" data-testid="k8s-create-secret-error">
          <BaseIcon name="alert-circle" :size="15" />
          <span>{{ submitError }}</span>
        </div>
      </template>
    </div>

    <template #footer>
      <button type="button" class="btn btn-secondary btn-sm" :disabled="submitting" @click="emit('close')">
        Cancel
      </button>
      <button
        v-if="canManageSecrets"
        type="button"
        class="btn btn-primary btn-sm"
        data-testid="k8s-create-secret-submit-btn"
        :disabled="!canSubmit"
        @click="handleCreate"
      >
        <span v-if="submitting" class="spinner" aria-hidden="true" />
        <BaseIcon v-else name="shield" :size="14" />
        <span>{{ submitting ? 'Creating...' : 'Verify Step-Up & Create Secret' }}</span>
      </button>
    </template>
  </SlideOverDrawer>
</template>

<style scoped>
.cs-body { display: flex; flex-direction: column; gap: 12px; }
.meta-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 10px; }
.field-wide { grid-column: 1 / -1; }
.field-group { display: flex; flex-direction: column; gap: 4px; }
.toggle-field { display: inline-flex; align-items: center; gap: 8px; font-size: var(--text-caption); color: var(--text-secondary); cursor: pointer; }
.entries-card { padding: 12px; display: flex; flex-direction: column; gap: 10px; }
.card-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.opaque-row { display: grid; grid-template-columns: 1fr 96px 1.2fr auto; gap: 8px; align-items: center; }
.tone-banner-info, .tone-banner-warning { display: flex; align-items: center; gap: 8px; padding: 10px 12px; border-radius: var(--rounded-md); font-size: var(--text-caption); }
.tone-banner-info { background: var(--bg-pill-sky); border: 1px solid var(--border-pill-sky); color: var(--fg-pill-sky); }
.tone-banner-warning { background: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border); color: var(--color-status-warning); }
@media (max-width: 767px) {
  .opaque-row { grid-template-columns: 1fr; }
  .btn { min-height: 44px; min-width: 44px; }
}
</style>
