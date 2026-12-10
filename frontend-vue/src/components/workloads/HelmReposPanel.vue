<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, onUnmounted, ref, useId, watch } from 'vue';
import {
  isFourEyesApprovalRequiredError,
  validateOptionalApprovalUuid,
} from '@/api/approvals';
import {
  ACTION_HELM_REPO_DELETE,
  ACTION_HELM_REPO_MUTATE,
  HELM_REPO_AUTH_KIND,
  HELM_REPO_SYNC_STATUS,
  STEP_UP_HELM_REPO_DELETE,
  STEP_UP_HELM_REPO_MUTATE,
  buildHelmRepoDeleteApprovalPayload,
  buildHelmRepoUpdateApprovalPayload,
  createHelmRepo,
  deleteHelmRepo,
  listHelmRepoCharts,
  listHelmRepos,
  syncHelmRepo,
  updateHelmRepo,
  type HelmChartSummaryDto,
  type HelmRepoAuthKind,
  type HelmRepoDto,
} from '@/api/k8sOps';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import { formatRelativeTime, isAbortError, splitRedactedSegments } from '@/utils/format';

const FORM_MODE = { CLOSED: 'closed', CREATE: 'create', EDIT: 'edit' } as const;
type FormMode = (typeof FORM_MODE)[keyof typeof FORM_MODE];

const AUTH_OPTIONS: ReadonlyArray<{ value: HelmRepoAuthKind; label: string }> = [
  { value: HELM_REPO_AUTH_KIND.NONE, label: 'None (Public)' },
  { value: HELM_REPO_AUTH_KIND.BASIC, label: 'HTTP Basic' },
  { value: HELM_REPO_AUTH_KIND.BEARER, label: 'Bearer Token' },
];

const props = withDefaults(
  defineProps<{
    isAdmin: boolean;
    isOperatorOrHigher: boolean;
    requireFourEyes?: boolean;
    workspaceId: string;
  }>(),
  {
    requireFourEyes: false,
  },
);

const emit = defineEmits<{
  notice: [message: string];
  error: [message: string];
  'deploy-chart': [payload: { repo: HelmRepoDto; chart: HelmChartSummaryDto; version: string }];
}>();

const app = useAppStore();
const auth = useAuthStore();
const uid = useId();
const nameFieldId = `helm-repo-name-${uid}`;
const urlFieldId = `helm-repo-url-${uid}`;
const authFieldId = `helm-repo-auth-${uid}`;
const userFieldId = `helm-repo-user-${uid}`;
const secretFieldId = `helm-repo-sec-${uid}`;
const caFieldId = `helm-repo-ca-${uid}`;
const clearCaFieldId = `helm-repo-clear-ca-${uid}`;
const delTitleId = `helm-repo-del-title-${uid}`;

const repos = ref<HelmRepoDto[]>([]);
const loadingRepos = ref(false);
const reposError = ref<string | null>(null);
const syncingId = ref<string | null>(null);

// Add / Edit form state
const formMode = ref<FormMode>(FORM_MODE.CLOSED);
const editingRepo = ref<HelmRepoDto | null>(null);
const formName = ref('');
const formUrl = ref('');
const formAuthKind = ref<HelmRepoAuthKind>(HELM_REPO_AUTH_KIND.NONE);
const formUsername = ref('');
const formSecret = ref('');
const formSecretVisible = ref(false);
const formCaCertPem = ref('');
const formClearCaCert = ref(false);
const formSubmitting = ref(false);
const formError = ref<string | null>(null);
const editApprovalId = ref('');
const editRequiresFourEyes = ref(false);
const editApprovalPayload = ref<Record<string, unknown> | null>(null);

// Delete dialog state
const deletingRepo = ref<HelmRepoDto | null>(null);
const deleteApprovalId = ref('');
const deleteRequiresFourEyes = ref(false);
const deleteSubmitting = ref(false);
const deleteError = ref<string | null>(null);

// Chart Catalog state
const activeCatalogRepo = ref<HelmRepoDto | null>(null);
const chartQuery = ref('');
const charts = ref<HelmChartSummaryDto[]>([]);
const chartsTotal = ref(0);
const loadingCharts = ref(false);
const chartsError = ref<string | null>(null);
const selectedVersions = ref<Record<string, string>>({});

let reposController: AbortController | null = null;
let catalogController: AbortController | null = null;
let reposEpoch = 0;
let catalogEpoch = 0;
let editPayloadEpoch = 0;
let mutationEpoch = 0;
let isUnmounted = false;
let awaitingStepUp = false;

const isEditMode = computed(() => formMode.value === FORM_MODE.EDIT && Boolean(editingRepo.value));
const showEditFourEyes = computed(
  () => isEditMode.value && (props.requireFourEyes || editRequiresFourEyes.value),
);
const editCaFourEyesAmbiguous = computed(
  () =>
    showEditFourEyes.value &&
    Boolean(editingRepo.value?.has_ca_cert) &&
    !formClearCaCert.value &&
    !formCaCertPem.value.trim(),
);
const deletePayload = computed(() =>
  deletingRepo.value ? buildHelmRepoDeleteApprovalPayload(deletingRepo.value.id) : null,
);

function abortRepos(): void {
  reposEpoch += 1;
  reposController?.abort();
  reposController = null;
  loadingRepos.value = false;
}

function abortCatalog(): void {
  catalogEpoch += 1;
  catalogController?.abort();
  catalogController = null;
  loadingCharts.value = false;
}

function cancelPendingStepUp(): void {
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
}

function wipeFormSecrets(): void {
  formSecret.value = '';
  formSecretVisible.value = false;
  formCaCertPem.value = '';
  formClearCaCert.value = false;
  editApprovalId.value = '';
  editRequiresFourEyes.value = false;
  editApprovalPayload.value = null;
  formError.value = null;
}

function closeForm(): void {
  cancelPendingStepUp();
  formMode.value = FORM_MODE.CLOSED;
  editingRepo.value = null;
  formName.value = '';
  formUrl.value = '';
  formAuthKind.value = HELM_REPO_AUTH_KIND.NONE;
  formUsername.value = '';
  wipeFormSecrets();
}

function openCreateForm(): void {
  closeForm();
  formMode.value = FORM_MODE.CREATE;
}

function openEditForm(repo: HelmRepoDto): void {
  closeForm();
  editingRepo.value = repo;
  formName.value = repo.name;
  formUrl.value = repo.url;
  formAuthKind.value = repo.auth_kind;
  formUsername.value = repo.username ?? '';
  formMode.value = FORM_MODE.EDIT;
  void recomputeEditPayload();
}

function closeDeleteModal(): void {
  cancelPendingStepUp();
  deletingRepo.value = null;
  deleteApprovalId.value = '';
  deleteRequiresFourEyes.value = false;
  deleteError.value = null;
}

async function recomputeEditPayload(): Promise<void> {
  const myEpoch = ++editPayloadEpoch;
  const repo = editingRepo.value;
  if (!showEditFourEyes.value || !repo || editCaFourEyesAmbiguous.value) {
    editApprovalPayload.value = null;
    return;
  }
  const hasCa = formClearCaCert.value
    ? false
    : Boolean(formCaCertPem.value.trim() || repo.has_ca_cert);
  const built = await buildHelmRepoUpdateApprovalPayload({
    repoId: repo.id,
    name: formName.value.trim() || repo.name,
    url: formUrl.value.trim() || repo.url,
    authKind: formAuthKind.value,
    username:
      formAuthKind.value === HELM_REPO_AUTH_KIND.BASIC
        ? formUsername.value.trim() || repo.username || null
        : null,
    secret: formAuthKind.value !== HELM_REPO_AUTH_KIND.NONE && formSecret.value ? formSecret.value : null,
    hasCaCert: hasCa,
    caCertPem: formClearCaCert.value ? null : formCaCertPem.value || null,
  });
  if (myEpoch === editPayloadEpoch) {
    editApprovalPayload.value = built;
  }
}

async function loadRepos(): Promise<void> {
  reposController?.abort();
  const ctrl = new AbortController();
  reposController = ctrl;
  const myEpoch = ++reposEpoch;
  const wsAtStart = props.workspaceId;
  loadingRepos.value = true;
  reposError.value = null;

  try {
    const res = await listHelmRepos({ limit: 100 }, ctrl.signal);
    if (isUnmounted || myEpoch !== reposEpoch || ctrl.signal.aborted || props.workspaceId !== wsAtStart) return;
    repos.value = Array.isArray(res.data) ? res.data : [];
  } catch (err) {
    if (isUnmounted || isAbortError(err) || myEpoch !== reposEpoch || props.workspaceId !== wsAtStart) return;
    reposError.value = err instanceof Error ? err.message : 'Failed to load Helm repositories.';
  } finally {
    if (myEpoch === reposEpoch) {
      loadingRepos.value = false;
      if (reposController === ctrl) reposController = null;
    }
  }
}

async function handleSaveRepo(): Promise<void> {
  if (formSubmitting.value || !props.isAdmin) return;
  if (!formName.value.trim() || !formUrl.value.trim()) {
    formError.value = 'Repository name and HTTPS URL are required.';
    return;
  }
  abortRepos();
  const myMutEpoch = ++mutationEpoch;
  const wsAtStart = props.workspaceId;
  const isMutCurrent = (): boolean => !isUnmounted && myMutEpoch === mutationEpoch && props.workspaceId === wsAtStart;
  formSubmitting.value = true;
  formError.value = null;

  try {
    if (formMode.value === FORM_MODE.CREATE) {
      const createdName = formName.value.trim();
      await createHelmRepo({
        name: createdName,
        url: formUrl.value.trim(),
        auth_kind: formAuthKind.value,
        username: formAuthKind.value === HELM_REPO_AUTH_KIND.BASIC ? formUsername.value.trim() : undefined,
        secret: formAuthKind.value !== HELM_REPO_AUTH_KIND.NONE && formSecret.value ? formSecret.value : undefined,
        ca_cert_pem: formCaCertPem.value.trim() || undefined,
      });
      if (!isMutCurrent()) return;
      closeForm();
      emit('notice', `Added Helm repository "${createdName}".`);
      void loadRepos();
      return;
    }

    const repo = editingRepo.value;
    if (!repo) return;
    const aprErr = validateOptionalApprovalUuid(editApprovalId.value);
    if (aprErr) {
      formError.value = aprErr;
      return;
    }

    awaitingStepUp = true;
    let token: string | null = null;
    try {
      token = await app.requestStepUp({
        actionSummary: `Update Helm Repository (${repo.name})`,
        resourceId: repo.id,
        action: STEP_UP_HELM_REPO_MUTATE,
        targetId: repo.id,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!token || !isMutCurrent()) return;

    const updatedName = formName.value.trim();
    await updateHelmRepo(
      repo.id,
      {
        name: updatedName,
        url: formUrl.value.trim(),
        auth_kind: formAuthKind.value,
        username: formAuthKind.value === HELM_REPO_AUTH_KIND.BASIC ? formUsername.value.trim() : undefined,
        secret: formAuthKind.value !== HELM_REPO_AUTH_KIND.NONE && formSecret.value ? formSecret.value : undefined,
        ca_cert_pem: formClearCaCert.value ? undefined : formCaCertPem.value.trim() || undefined,
        clear_ca_cert: formClearCaCert.value,
      },
      token,
      { approvalRequestId: editApprovalId.value.trim() || undefined },
    );
    if (!isMutCurrent()) return;
    closeForm();
    emit('notice', `Updated Helm repository "${updatedName}".`);
    void loadRepos();
  } catch (err) {
    if (!isMutCurrent()) return;
    if (isFourEyesApprovalRequiredError(err)) {
      editRequiresFourEyes.value = true;
      void recomputeEditPayload();
    }
    formError.value = err instanceof Error ? err.message : 'Failed to save Helm repository.';
  } finally {
    if (myMutEpoch === mutationEpoch) {
      formSubmitting.value = false;
    }
  }
}

async function handleConfirmDelete(): Promise<void> {
  const repo = deletingRepo.value;
  if (!repo || deleteSubmitting.value || !props.isAdmin) return;
  const aprErr = validateOptionalApprovalUuid(deleteApprovalId.value);
  if (aprErr) {
    deleteError.value = aprErr;
    return;
  }
  abortRepos();
  abortCatalog();
  const myMutEpoch = ++mutationEpoch;
  const wsAtStart = props.workspaceId;
  const isMutCurrent = (): boolean => !isUnmounted && myMutEpoch === mutationEpoch && props.workspaceId === wsAtStart;
  deleteSubmitting.value = true;
  deleteError.value = null;

  try {
    awaitingStepUp = true;
    let token: string | null = null;
    try {
      token = await app.requestStepUp({
        actionSummary: `Delete Helm Repository (${repo.name})`,
        resourceId: repo.id,
        action: STEP_UP_HELM_REPO_DELETE,
        targetId: repo.id,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!token || !isMutCurrent()) return;

    await deleteHelmRepo(
      repo.id,
      { approvalRequestId: deleteApprovalId.value.trim() || undefined },
      token,
    );
    if (!isMutCurrent()) return;
    if (activeCatalogRepo.value?.id === repo.id) {
      activeCatalogRepo.value = null;
      charts.value = [];
    }
    const deletedName = repo.name;
    closeDeleteModal();
    emit('notice', `Deleted Helm repository "${deletedName}".`);
    void loadRepos();
  } catch (err) {
    if (!isMutCurrent()) return;
    if (isFourEyesApprovalRequiredError(err)) {
      deleteRequiresFourEyes.value = true;
    }
    deleteError.value = err instanceof Error ? err.message : 'Failed to delete Helm repository.';
  } finally {
    if (myMutEpoch === mutationEpoch) {
      deleteSubmitting.value = false;
    }
  }
}

async function handleSyncRepo(repo: HelmRepoDto): Promise<void> {
  if (!props.isOperatorOrHigher || syncingId.value !== null) return;
  abortRepos();
  const myMutEpoch = ++mutationEpoch;
  const wsAtStart = props.workspaceId;
  const isSyncCurrent = (): boolean => !isUnmounted && myMutEpoch === mutationEpoch && props.workspaceId === wsAtStart;
  syncingId.value = repo.id;
  try {
    const res = await syncHelmRepo(repo.id);
    if (!isSyncCurrent()) return;
    if (res.data?.repo) {
      repos.value = repos.value.map((r) => (r.id === repo.id ? res.data.repo : r));
    }
    emit(
      'notice',
      `Synced "${repo.name}": ${res.data?.charts_count ?? 0} charts (${res.data?.total_versions ?? 0} versions).`,
    );
    if (activeCatalogRepo.value?.id === repo.id) {
      void fetchRepoCharts(res.data?.repo ?? repo);
    }
  } catch (err) {
    if (!isSyncCurrent()) return;
    emit('error', err instanceof Error ? err.message : `Failed to sync "${repo.name}".`);
    void loadRepos();
  } finally {
    if (myMutEpoch === mutationEpoch) {
      syncingId.value = null;
    }
  }
}

async function fetchRepoCharts(repo: HelmRepoDto): Promise<void> {
  activeCatalogRepo.value = repo;
  catalogController?.abort();
  const ctrl = new AbortController();
  catalogController = ctrl;
  const myEpoch = ++catalogEpoch;
  const wsAtStart = props.workspaceId;
  loadingCharts.value = true;
  chartsError.value = null;

  try {
    const res = await listHelmRepoCharts(
      repo.id,
      { q: chartQuery.value.trim() || undefined, limit: 50 },
      ctrl.signal,
    );
    if (isUnmounted || myEpoch !== catalogEpoch || ctrl.signal.aborted || props.workspaceId !== wsAtStart) return;
    const list = Array.isArray(res.data?.charts) ? res.data.charts : [];
    charts.value = list;
    chartsTotal.value = res.data?.total ?? list.length;
    const nextVers: Record<string, string> = {};
    for (const c of list) {
      nextVers[c.name] =
        selectedVersions.value[c.name] && c.versions.some((v) => v.version === selectedVersions.value[c.name])
          ? selectedVersions.value[c.name]
          : c.latest_version;
    }
    selectedVersions.value = nextVers;
  } catch (err) {
    if (isUnmounted || isAbortError(err) || myEpoch !== catalogEpoch || props.workspaceId !== wsAtStart) return;
    chartsError.value = err instanceof Error ? err.message : 'Failed to search Helm chart catalog.';
  } finally {
    if (myEpoch === catalogEpoch) {
      loadingCharts.value = false;
      if (catalogController === ctrl) catalogController = null;
    }
  }
}

function openCatalog(repo: HelmRepoDto): void {
  chartQuery.value = '';
  void fetchRepoCharts(repo);
}

function triggerDeployChart(chart: HelmChartSummaryDto): void {
  if (!activeCatalogRepo.value) return;
  const version = selectedVersions.value[chart.name] || chart.latest_version;
  emit('deploy-chart', { repo: activeCatalogRepo.value, chart, version });
}

watch(formAuthKind, (next) => {
  if (next === HELM_REPO_AUTH_KIND.NONE) {
    formSecret.value = '';
    formSecretVisible.value = false;
  }
  if (next !== HELM_REPO_AUTH_KIND.BASIC) {
    formUsername.value = '';
  }
});

watch(
  [formName, formUrl, formAuthKind, formUsername, formSecret, formCaCertPem, formClearCaCert, showEditFourEyes],
  () => {
    void recomputeEditPayload();
  },
);

watch(
  () => props.workspaceId,
  (nextWs, prevWs) => {
    if (!nextWs || nextWs === prevWs) return;
    mutationEpoch += 1;
    abortRepos();
    abortCatalog();
    syncingId.value = null;
    closeForm();
    closeDeleteModal();
    activeCatalogRepo.value = null;
    charts.value = [];
    void loadRepos();
  },
);

watch(
  () => auth.workspaceId,
  () => {
    cancelPendingStepUp();
  },
);

onMounted(() => {
  isUnmounted = false;
  void loadRepos();
});

onBeforeUnmount(() => {
  isUnmounted = true;
  mutationEpoch += 1;
  abortRepos();
  abortCatalog();
  syncingId.value = null;
  closeForm();
  closeDeleteModal();
});

onUnmounted(() => {
  isUnmounted = true;
  abortRepos();
  abortCatalog();
  wipeFormSecrets();
});

defineExpose({ refresh: loadRepos });
</script>

<template>
  <section class="helm-repos-panel" data-testid="helm-repos-panel">
    <div class="panel-head">
      <div class="head-left">
        <span class="field-label">Saved Helm Chart Repositories</span>
        <span class="badge badge-neutral font-mono">{{ repos.length }} repos</span>
      </div>
      <div class="head-actions">
        <button
          type="button"
          class="btn btn-secondary btn-xs"
          :disabled="loadingRepos"
          @click="loadRepos"
        >
          <span v-if="loadingRepos" class="spinner" aria-hidden="true" />
          <BaseIcon v-else name="refresh" :size="13" />
          <span>Refresh</span>
        </button>
        <button
          v-if="isAdmin"
          type="button"
          class="btn btn-primary btn-xs"
          data-testid="helm-repo-add-btn"
          @click="openCreateForm"
        >
          <BaseIcon name="plus" :size="13" />
          <span>Add Repository</span>
        </button>
      </div>
    </div>

    <!-- Inline Add / Edit Repository Form -->
    <form
      v-if="formMode !== FORM_MODE.CLOSED"
      class="repo-form-card"
      data-testid="helm-repo-form"
      @submit.prevent="handleSaveRepo"
    >
      <div class="panel-head">
        <span class="field-label">{{ isEditMode ? `Edit Repository: ${editingRepo?.name}` : 'Add Helm Repository' }}</span>
        <button type="button" class="btn btn-ghost icon-btn" aria-label="Close repository form" :disabled="formSubmitting" @click="closeForm">
          <BaseIcon name="x" :size="14" />
        </button>
      </div>

      <div v-if="formError" class="alert-banner" role="alert">
        <BaseIcon name="alert-circle" :size="15" />
        <span class="banner-copy">{{ formError }}</span>
      </div>

      <div class="form-grid">
        <div class="field-group">
          <label :for="nameFieldId" class="field-label">Repository Name</label>
          <input
            :id="nameFieldId"
            v-model="formName"
            type="text"
            class="input input-sm font-mono"
            placeholder="bitnami"
            autocomplete="off"
            data-testid="helm-repo-name-input"
            :disabled="formSubmitting"
            required
          />
        </div>
        <div class="field-group">
          <label :for="urlFieldId" class="field-label">Repository HTTPS URL</label>
          <input
            :id="urlFieldId"
            v-model="formUrl"
            type="url"
            class="input input-sm font-mono"
            placeholder="https://example.com/charts"
            autocomplete="off"
            data-testid="helm-repo-url-input"
            :disabled="formSubmitting"
            required
          />
        </div>
        <div class="field-group">
          <label :for="authFieldId" class="field-label">Authentication</label>
          <select
            :id="authFieldId"
            v-model="formAuthKind"
            class="select select-sm"
            data-testid="helm-repo-auth-select"
            :disabled="formSubmitting"
          >
            <option v-for="opt in AUTH_OPTIONS" :key="opt.value" :value="opt.value">{{ opt.label }}</option>
          </select>
        </div>
        <div v-if="formAuthKind === HELM_REPO_AUTH_KIND.BASIC" class="field-group">
          <label :for="userFieldId" class="field-label">Username</label>
          <input
            :id="userFieldId"
            v-model="formUsername"
            type="text"
            class="input input-sm font-mono"
            autocomplete="off"
            data-testid="helm-repo-username-input"
            :disabled="formSubmitting"
          />
        </div>
      </div>

      <div v-if="formAuthKind !== HELM_REPO_AUTH_KIND.NONE" class="field-group">
        <label :for="secretFieldId" class="field-label">
          {{ formAuthKind === HELM_REPO_AUTH_KIND.BASIC ? 'Password' : 'Bearer Token' }}
          {{ isEditMode && editingRepo?.has_auth ? '(leave blank to keep stored secret)' : '' }}
        </label>
        <div class="secret-wrap">
          <input
            :id="secretFieldId"
            v-model="formSecret"
            :type="formSecretVisible ? 'text' : 'password'"
            class="input input-sm font-mono"
            autocomplete="off"
            data-testid="helm-repo-secret-input"
            :disabled="formSubmitting"
          />
          <button type="button" class="btn btn-ghost icon-btn" :aria-label="formSecretVisible ? 'Hide secret' : 'Show secret'" @click="formSecretVisible = !formSecretVisible">
            <BaseIcon :name="formSecretVisible ? 'eye-off' : 'eye'" :size="13" />
          </button>
        </div>
      </div>

      <div class="field-group">
        <label :for="caFieldId" class="field-label">Custom CA Certificate PEM (Optional)</label>
        <textarea
          :id="caFieldId"
          v-model="formCaCertPem"
          rows="3"
          class="textarea font-mono text-xs"
          placeholder="-----BEGIN CERTIFICATE-----"
          data-testid="helm-repo-ca-input"
          :disabled="formSubmitting || formClearCaCert"
        />
        <label v-if="isEditMode && editingRepo?.has_ca_cert" :for="clearCaFieldId" class="check-row">
          <input :id="clearCaFieldId" v-model="formClearCaCert" type="checkbox" class="ui-switch" :disabled="formSubmitting" />
          <span>Clear stored custom CA certificate</span>
        </label>
      </div>

      <div v-if="editCaFourEyesAmbiguous" class="ca-hint-banner" role="status" data-testid="helm-repo-ca-four-eyes-hint">
        <BaseIcon name="alert-triangle" :size="15" />
        <span class="banner-copy">
          This repository has a stored custom CA certificate. For 4-Eyes SHA-256 verification, either re-paste the CA certificate PEM above or check "Clear stored custom CA certificate" before requesting peer approval.
        </span>
      </div>

      <FourEyesApprovalBar
        v-if="showEditFourEyes && editingRepo"
        v-model="editApprovalId"
        :action-kind="ACTION_HELM_REPO_MUTATE"
        :target-id="editingRepo.id"
        :target-label="editingRepo.name"
        :payload="editApprovalPayload"
        :mandatory="requireFourEyes || editRequiresFourEyes"
        input-test-id="helm-repo-edit-approval-input"
        :disabled="formSubmitting || editCaFourEyesAmbiguous"
      />

      <div class="form-foot">
        <button type="button" class="btn btn-secondary btn-sm" :disabled="formSubmitting" @click="closeForm">Cancel</button>
        <button type="submit" class="btn btn-primary btn-sm" data-testid="helm-repo-save-btn" :disabled="formSubmitting">
          <span v-if="formSubmitting" class="spinner" aria-hidden="true" />
          <span>{{ isEditMode ? 'Update Repository' : 'Create Repository' }}</span>
        </button>
      </div>
    </form>

    <div v-if="reposError" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="15" />
      <span class="banner-copy">{{ reposError }}</span>
      <button type="button" class="btn btn-secondary btn-xs" @click="loadRepos">Retry</button>
    </div>

    <div v-else-if="loadingRepos && repos.length === 0" class="skeleton-stack" aria-busy="true">
      <USkeleton class="h-12 w-full" />
      <USkeleton class="h-12 w-full" />
    </div>

    <EmptyState
      v-else-if="repos.length === 0"
      compact
      icon="layers"
      title="No Helm chart repositories configured"
      description="Register an HTTPS Helm repository to sync index.yaml, browse charts, and deploy releases."
    >
      <template v-if="isAdmin" #actions>
        <button type="button" class="btn btn-primary btn-sm" @click="openCreateForm">Add Repository</button>
      </template>
    </EmptyState>

    <div v-else class="table-scroll-wrapper">
      <table class="operational-table">
        <thead>
          <tr>
            <th scope="col">Repository</th>
            <th scope="col">Auth</th>
            <th scope="col" class="text-right">Charts</th>
            <th scope="col">Last Sync</th>
            <th scope="col" class="text-right">Actions</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="repo in repos" :key="repo.id">
            <td>
              <div class="repo-cell">
                <span class="font-semibold">{{ repo.name }}</span>
                <span class="sub-copy font-mono truncate">{{ repo.url }}</span>
                <span v-if="repo.last_sync_error" class="sync-err font-mono">
                  <template v-for="(seg, idx) in splitRedactedSegments(repo.last_sync_error)" :key="idx">
                    <span v-if="seg.redacted" class="redacted-chip">[REDACTED]</span>
                    <template v-else>{{ seg.text }}</template>
                  </template>
                </span>
              </div>
            </td>
            <td>
              <div class="badge-row">
                <span class="badge badge-neutral font-mono">{{ repo.auth_kind }}</span>
                <span v-if="repo.has_ca_cert" class="badge badge-k8s">CA</span>
              </div>
            </td>
            <td class="text-right font-mono">{{ repo.charts_count }}</td>
            <td>
              <div class="repo-cell">
                <span
                  class="badge sync-status-badge"
                  :class="
                    repo.last_sync_status === HELM_REPO_SYNC_STATUS.OK
                      ? 'badge-teal'
                      : repo.last_sync_status === HELM_REPO_SYNC_STATUS.ERROR
                        ? 'badge-rose'
                        : 'badge-neutral'
                  "
                  :data-testid="`helm-repo-sync-status-${repo.id}`"
                >
                  {{ repo.last_sync_status ?? 'never' }}
                </span>
                <span class="sub-copy font-mono">{{ formatRelativeTime(repo.last_synced_at) }}</span>
              </div>
            </td>
            <td>
              <div class="row-actions">
                <button
                  type="button"
                  class="btn btn-secondary btn-xs"
                  :data-testid="`helm-repo-catalog-${repo.id}`"
                  @click="openCatalog(repo)"
                >
                  Catalog
                </button>
                <button
                  v-if="isOperatorOrHigher"
                  type="button"
                  class="btn btn-secondary btn-xs"
                  :data-testid="`helm-repo-sync-${repo.id}`"
                  :disabled="syncingId !== null"
                  @click="handleSyncRepo(repo)"
                >
                  <span v-if="syncingId === repo.id" class="spinner" aria-hidden="true" />
                  <span>Sync Index</span>
                </button>
                <button
                  v-if="isAdmin"
                  type="button"
                  class="btn btn-ghost btn-xs"
                  :data-testid="`helm-repo-edit-${repo.id}`"
                  @click="openEditForm(repo)"
                >
                  Edit
                </button>
                <button
                  v-if="isAdmin"
                  type="button"
                  class="btn btn-danger btn-xs"
                  :data-testid="`helm-repo-delete-${repo.id}`"
                  @click="deletingRepo = repo"
                >
                  Delete
                </button>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <!-- Chart Catalog Search Panel -->
    <section v-if="activeCatalogRepo" class="catalog-card" data-testid="helm-catalog-panel">
      <div class="panel-head">
        <div class="head-left">
          <span class="field-label">Chart Catalog: {{ activeCatalogRepo.name }}</span>
          <span class="badge badge-neutral font-mono">{{ chartsTotal }} matching</span>
        </div>
        <form class="catalog-search-form" @submit.prevent="fetchRepoCharts(activeCatalogRepo)">
          <input
            v-model="chartQuery"
            type="search"
            class="input input-sm"
            placeholder="Search charts..."
            aria-label="Search Helm repository charts"
            data-testid="helm-chart-search-input"
          />
          <button type="submit" class="btn btn-secondary btn-sm" data-testid="helm-chart-search-btn" @click.prevent="fetchRepoCharts(activeCatalogRepo)">
            Search
          </button>
        </form>
      </div>

      <div v-if="chartsError" class="alert-banner" role="alert">
        <BaseIcon name="alert-circle" :size="15" />
        <span class="banner-copy">{{ chartsError }}</span>
      </div>

      <div v-else-if="loadingCharts" class="skeleton-stack" aria-busy="true">
        <USkeleton class="h-10 w-full" />
        <USkeleton class="h-10 w-full" />
      </div>

      <p v-else-if="charts.length === 0" class="sub-copy">No charts matched your query.</p>

      <div v-else class="table-scroll-wrapper">
        <table class="operational-table">
          <thead>
            <tr>
              <th scope="col">Chart</th>
              <th scope="col">Description</th>
              <th scope="col">Version</th>
              <th scope="col" class="text-right">Action</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="ch in charts" :key="ch.name">
              <td>
                <div class="repo-cell">
                  <span class="font-semibold">{{ ch.name }}</span>
                  <span v-if="ch.app_version" class="sub-copy font-mono">App {{ ch.app_version }}</span>
                </div>
              </td>
              <td class="text-xs desc-col">{{ ch.description || '--' }}</td>
              <td>
                <select
                  v-model="selectedVersions[ch.name]"
                  class="select select-sm ver-select font-mono"
                  :aria-label="`Version for ${ch.name}`"
                  :data-testid="`helm-chart-ver-${ch.name}`"
                >
                  <option v-for="v in ch.versions" :key="v.version" :value="v.version">{{ v.version }}</option>
                </select>
              </td>
              <td>
                <div class="row-actions">
                  <button
                    type="button"
                    class="btn btn-primary btn-xs"
                    :data-testid="`helm-chart-deploy-${ch.name}`"
                    @click="triggerDeployChart(ch)"
                  >
                    {{ isAdmin ? 'Inspect / Deploy' : 'Inspect Chart' }}
                  </button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <!-- Delete Repository Confirmation Modal -->
    <Teleport to="body">
      <div v-if="deletingRepo" class="modal-backdrop" @click.self="!deleteSubmitting && closeDeleteModal()">
        <section class="modal-dialog del-dialog" role="dialog" aria-modal="true" :aria-labelledby="delTitleId">
          <header class="panel-head">
            <h2 :id="delTitleId" class="modal-title">Delete Helm Repository</h2>
            <button type="button" class="btn btn-ghost icon-btn" aria-label="Close delete dialog" :disabled="deleteSubmitting" @click="closeDeleteModal">
              <BaseIcon name="x" :size="16" />
            </button>
          </header>
          <p class="sub-copy">
            Remove repository <strong class="font-mono">{{ deletingRepo.name }}</strong> ({{ deletingRepo.url }}) and its stored credentials? Existing Kubernetes releases remain untouched.
          </p>
          <div v-if="deleteError" class="alert-banner" role="alert">
            <BaseIcon name="alert-circle" :size="15" />
            <span class="banner-copy">{{ deleteError }}</span>
          </div>
          <FourEyesApprovalBar
            v-if="requireFourEyes || deleteRequiresFourEyes"
            v-model="deleteApprovalId"
            :action-kind="ACTION_HELM_REPO_DELETE"
            :target-id="deletingRepo.id"
            :target-label="deletingRepo.name"
            :payload="deletePayload"
            :mandatory="requireFourEyes || deleteRequiresFourEyes"
            input-test-id="helm-repo-delete-approval-input"
            :disabled="deleteSubmitting"
          />
          <footer class="form-foot">
            <button type="button" class="btn btn-secondary" :disabled="deleteSubmitting" @click="closeDeleteModal">Cancel</button>
            <button type="button" class="btn btn-danger" data-testid="helm-repo-delete-confirm-btn" :disabled="deleteSubmitting" @click="handleConfirmDelete">
              <span v-if="deleteSubmitting" class="spinner" aria-hidden="true" />
              <span>Confirm Delete</span>
            </button>
          </footer>
        </section>
      </div>
    </Teleport>
  </section>
</template>

<style scoped>
.helm-repos-panel { display: flex; flex-direction: column; gap: 14px; min-width: 0; }
.panel-head, .head-left, .head-actions, .badge-row, .form-foot { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.head-left, .head-actions, .badge-row { justify-content: flex-start; }
.form-foot { justify-content: flex-end; padding-top: 8px; border-top: 1px solid var(--color-border-subtle); }
.repo-form-card, .catalog-card { display: flex; flex-direction: column; gap: 12px; padding: 14px; border-radius: var(--rounded-md); background-color: var(--surface-1); border: 1px solid var(--color-border-subtle); }
.form-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
.secret-wrap { display: flex; align-items: center; gap: 6px; }
.check-row { display: inline-flex; align-items: center; gap: 8px; font-size: var(--text-caption); color: var(--text-secondary); cursor: pointer; }
.repo-cell { display: flex; flex-direction: column; gap: 2px; min-width: 0; max-width: 340px; }
.sync-status-badge { align-self: flex-start; width: fit-content; }
.sub-copy { margin: 0; font-size: 11px; color: var(--text-muted); }
.sync-err { font-size: 11px; color: var(--color-status-offline); white-space: normal; word-break: break-word; }
.redacted-chip { display: inline-block; padding: 0 4px; border-radius: var(--rounded-sm); background-color: var(--bg-pill-amber); color: var(--fg-pill-amber); }
.row-actions { display: inline-flex; align-items: center; justify-content: flex-end; gap: 6px; flex-wrap: nowrap; }
.catalog-search-form { display: flex; align-items: center; gap: 8px; }
.ver-select { width: 120px; }
.desc-col { max-width: 320px; white-space: normal; }
.skeleton-stack { display: flex; flex-direction: column; gap: 8px; }
.banner-copy { flex: 1; min-width: 0; }
.ca-hint-banner { display: flex; align-items: center; gap: 8px; padding: 8px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border); color: var(--color-status-warning); font-size: var(--text-caption); }
.del-dialog { width: min(520px, 94vw); display: flex; flex-direction: column; gap: 12px; }
.modal-title { margin: 0; font-size: var(--text-title-sm); font-weight: 600; }
@media (max-width: 767.98px) {
  .form-grid { grid-template-columns: minmax(0, 1fr); }
}
</style>
