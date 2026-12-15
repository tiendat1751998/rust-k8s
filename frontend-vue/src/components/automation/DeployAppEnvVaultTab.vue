<script setup lang="ts">
import { computed, onBeforeUnmount, onUnmounted, ref, useId, watch } from 'vue';
import { APPROVAL_UUID_REGEX } from '@/api/approvals';
import {
  ACTION_DEPLOY_APP_MUTATE,
  ENV_DIFF_STATUS,
  buildDeployEnvMutateApprovalPayload,
  computeDotEnvDiff,
  deleteDeployEnvVar,
  exportMaskSafeEnvTemplate,
  parseDotEnvText,
  upsertDeployEnvVars,
  type DeployAppDto,
  type DeployEnvVarDto,
  type DeployEnvVarEntryInput,
  type DotEnvParseResult,
  type ParsedDotEnvEntry,
} from '@/api/deployApps';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import { formatRelativeTime, isAbortError } from '@/utils/format';

const ENV_DIFF_DEBOUNCE_MS = 180;

const props = defineProps<{
  app: DeployAppDto;
  envVars: DeployEnvVarDto[];
  loading: boolean;
  canMutateEnv: boolean;
  needsEnvGov: boolean;
  isAdmin: boolean;
}>();

const emit = defineEmits<{
  'update:envVars': [vars: DeployEnvVarDto[]];
  notice: [msg: string];
  error: [msg: string];
}>();

const auth = useAuthStore();
const appStore = useAppStore();
const uid = useId();
const envKeyId = `dep-env-key-${uid}`;
const envValId = `dep-env-val-${uid}`;
const bulkFileId = `dep-env-file-${uid}`;
const bulkAreaId = `dep-env-bulk-${uid}`;

// Single-key draft
const envKeyDraft = ref('');
const envValueDraft = ref('');
const envRevealValue = ref(false);
const envIsSecret = ref(true);
const envIsBuildArg = ref(false);
const envApprovalId = ref('');
const savingEnv = ref(false);

// Single-key delete state
const deleteEnvTarget = ref<string | null>(null);
const deleteEnvApprovalId = ref('');
const deletingEnvKey = ref<string | null>(null);

// Bulk .env import studio state (strictly wiped on close/submit/unmount)
const bulkOpen = ref(false);
const bulkRawText = ref('');
const bulkDebouncedText = ref('');
const bulkDefaultSecret = ref(true);
const bulkRowOverrides = ref<Record<string, { is_secret: boolean; is_build_arg: boolean }>>({});
const bulkApprovalId = ref('');
const bulkSaving = ref(false);
const bulkFileInputRef = ref<HTMLInputElement | null>(null);

let debounceTimer: ReturnType<typeof setTimeout> | null = null;
let mutateController: AbortController | null = null;
let awaitingStepUp = false;
let tabEpoch = 0;

function clearDebounceTimer(): void {
  if (debounceTimer) {
    clearTimeout(debounceTimer);
    debounceTimer = null;
  }
}

watch(bulkRawText, (next) => {
  clearDebounceTimer();
  if (!next.trim()) {
    bulkDebouncedText.value = '';
    return;
  }
  debounceTimer = setTimeout(() => {
    bulkDebouncedText.value = next;
    debounceTimer = null;
  }, ENV_DIFF_DEBOUNCE_MS);
});

watch(envIsSecret, (sec) => {
  if (sec) envIsBuildArg.value = false;
});

const effectiveBulkRaw = computed(() => bulkDebouncedText.value || bulkRawText.value);

const parsedBulk = computed<DotEnvParseResult>(() => {
  const base = parseDotEnvText(effectiveBulkRaw.value, {
    defaultSecret: bulkDefaultSecret.value,
  });
  const entries: ParsedDotEnvEntry[] = base.entries.map((entry) => {
    const ov = bulkRowOverrides.value[entry.key];
    if (!ov) return entry;
    return {
      ...entry,
      is_secret: ov.is_secret,
      is_build_arg: ov.is_secret ? false : ov.is_build_arg,
    };
  });
  return { entries, errors: base.errors, warnings: base.warnings };
});

const bulkDiffRows = computed(() => computeDotEnvDiff(parsedBulk.value.entries, props.envVars));
const bulkAddedCount = computed(
  () => bulkDiffRows.value.filter((r) => r.status === ENV_DIFF_STATUS.ADDED).length,
);
const bulkUpdatedCount = computed(
  () => bulkDiffRows.value.filter((r) => r.status === ENV_DIFF_STATUS.UPDATED).length,
);

const envUpsertApprovalPayload = computed<Record<string, unknown> | null>(() =>
  props.needsEnvGov && envKeyDraft.value.trim()
    ? buildDeployEnvMutateApprovalPayload(props.app.id, [envKeyDraft.value.trim()], 'upsert')
    : null,
);

const deleteEnvApprovalPayload = computed<Record<string, unknown> | null>(() =>
  props.needsEnvGov && deleteEnvTarget.value
    ? buildDeployEnvMutateApprovalPayload(props.app.id, [deleteEnvTarget.value], 'delete')
    : null,
);

const bulkUpsertApprovalPayload = computed<Record<string, unknown> | null>(() => {
  if (!props.needsEnvGov) return null;
  const live = parseDotEnvText(bulkRawText.value, {
    defaultSecret: bulkDefaultSecret.value,
  });
  if (live.entries.length === 0) return null;
  return buildDeployEnvMutateApprovalPayload(
    props.app.id,
    live.entries.map((e) => e.key),
    'upsert',
  );
});

function wipeBulkDrafts(): void {
  clearDebounceTimer();
  bulkRawText.value = '';
  bulkDebouncedText.value = '';
  bulkRowOverrides.value = {};
  bulkApprovalId.value = '';
  if (bulkFileInputRef.value) bulkFileInputRef.value.value = '';
}

function wipeAllDrafts(): void {
  envKeyDraft.value = '';
  envValueDraft.value = '';
  envRevealValue.value = false;
  envIsSecret.value = true;
  envIsBuildArg.value = false;
  envApprovalId.value = '';
  deleteEnvTarget.value = null;
  deleteEnvApprovalId.value = '';
  bulkOpen.value = false;
  wipeBulkDrafts();
}

function closeBulkModal(): void {
  if (bulkSaving.value) return;
  bulkOpen.value = false;
  wipeBulkDrafts();
}

function toggleBulkRowSecret(key: string, nextSecret: boolean): void {
  const cur = bulkRowOverrides.value[key] ?? {
    is_secret: bulkDefaultSecret.value,
    is_build_arg: false,
  };
  bulkRowOverrides.value = {
    ...bulkRowOverrides.value,
    [key]: { is_secret: nextSecret, is_build_arg: nextSecret ? false : cur.is_build_arg },
  };
}

function toggleBulkRowBuildArg(key: string, nextBuildArg: boolean): void {
  const cur = bulkRowOverrides.value[key] ?? {
    is_secret: bulkDefaultSecret.value,
    is_build_arg: false,
  };
  if (cur.is_secret) return;
  bulkRowOverrides.value = {
    ...bulkRowOverrides.value,
    [key]: { is_secret: false, is_build_arg: nextBuildArg },
  };
}

async function handleDotEnvFilePicked(event: Event): Promise<void> {
  const input = event.target as HTMLInputElement | null;
  const file = input?.files?.[0];
  if (!file) return;
  try {
    const text = await file.text();
    bulkRawText.value = text;
    bulkDebouncedText.value = text;
  } catch (err) {
    emit('error', err instanceof Error ? err.message : 'Failed to read selected .env file.');
  }
}

function handleExportTemplate(): void {
  const content = exportMaskSafeEnvTemplate(props.envVars);
  if (typeof URL !== 'undefined' && typeof URL.createObjectURL === 'function') {
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    try {
      const a = document.createElement('a');
      a.href = url;
      a.download = `${props.app.slug}.env.template`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
    } finally {
      URL.revokeObjectURL(url);
    }
  }
  emit('notice', `Exported mask-safe .env template for ${props.app.slug} (${props.envVars.length} keys, secrets omitted).`);
}

async function acquireStepUp(actionSummary: string): Promise<string | null> {
  awaitingStepUp = true;
  try {
    return await appStore.requestStepUp({
      actionSummary,
      resourceId: props.app.id,
      action: ACTION_DEPLOY_APP_MUTATE,
      targetId: props.app.id,
    });
  } finally {
    awaitingStepUp = false;
  }
}

async function handleSaveEnvVar(): Promise<void> {
  if (savingEnv.value || !props.canMutateEnv) return;
  const key = envKeyDraft.value.trim();
  const val = envValueDraft.value;
  if (!key) {
    emit('error', 'Environment variable key is required.');
    return;
  }
  if (envIsSecret.value && envIsBuildArg.value) {
    emit('error', 'Secret environment variables cannot also be marked as build args.');
    return;
  }
  if (props.needsEnvGov && !props.isAdmin) {
    emit('error', 'Workspace Admin role is required to mutate env vars on this app.');
    return;
  }
  if (
    props.needsEnvGov &&
    !auth.canBypassFourEyes &&
    !APPROVAL_UUID_REGEX.test(envApprovalId.value.trim())
  ) {
    emit('error', 'Approved 4-Eyes ticket UUID is required to modify env vars.');
    return;
  }
  const appId = props.app.id;
  const myEpoch = tabEpoch;
  savingEnv.value = true;
  mutateController?.abort();
  const ctrl = new AbortController();
  mutateController = ctrl;
  try {
    let stepUpToken: string | undefined;
    if (props.needsEnvGov) {
      const tok = await acquireStepUp(`Update Env Var ${key}`);
      if (!tok || myEpoch !== tabEpoch) return;
      stepUpToken = tok;
    }
    const res = await upsertDeployEnvVars(
      appId,
      [
        {
          key,
          ...(val.length > 0 ? { value: val } : {}),
          is_secret: envIsSecret.value,
          is_build_arg: envIsSecret.value ? false : envIsBuildArg.value,
        },
      ],
      stepUpToken,
      { approvalRequestId: envApprovalId.value.trim() || undefined, signal: ctrl.signal },
    );
    if (myEpoch !== tabEpoch) return;
    if (Array.isArray(res.data)) emit('update:envVars', res.data);
    envKeyDraft.value = '';
    envValueDraft.value = '';
    envRevealValue.value = false;
    envApprovalId.value = '';
    emit('notice', `Saved environment variable ${key}.`);
  } catch (err) {
    if (isAbortError(err) || myEpoch !== tabEpoch) return;
    emit('error', err instanceof Error ? err.message : 'Failed to save environment variable.');
  } finally {
    if (myEpoch === tabEpoch) savingEnv.value = false;
  }
}

async function handleApplyBulkImport(): Promise<void> {
  if (bulkSaving.value || !props.canMutateEnv) return;
  const result = parseDotEnvText(bulkRawText.value, { defaultSecret: bulkDefaultSecret.value });
  if (result.errors.length > 0) {
    emit('error', result.errors[0]);
    return;
  }
  if (result.entries.length === 0) {
    emit('error', 'Paste at least one KEY=VALUE entry to import.');
    return;
  }
  if (props.needsEnvGov && !props.isAdmin) {
    emit('error', 'Workspace Admin role is required to bulk-import env vars on this app.');
    return;
  }
  if (
    props.needsEnvGov &&
    !auth.canBypassFourEyes &&
    !APPROVAL_UUID_REGEX.test(bulkApprovalId.value.trim())
  ) {
    emit('error', 'Approved 4-Eyes ticket UUID is required for bulk env import on this app.');
    return;
  }

  const entries: DeployEnvVarEntryInput[] = result.entries.map((entry) => {
    const ov = bulkRowOverrides.value[entry.key];
    const isSec = ov ? ov.is_secret : entry.is_secret;
    const isArg = isSec ? false : (ov ? ov.is_build_arg : entry.is_build_arg);
    return {
      key: entry.key,
      value: entry.value,
      is_secret: isSec,
      is_build_arg: isArg,
    };
  });

  const appId = props.app.id;
  const myEpoch = tabEpoch;
  bulkSaving.value = true;
  mutateController?.abort();
  const ctrl = new AbortController();
  mutateController = ctrl;
  try {
    let stepUpToken: string | undefined;
    if (props.needsEnvGov) {
      const tok = await acquireStepUp(`Bulk Import ${entries.length} Env Vars (${props.app.slug})`);
      if (!tok || myEpoch !== tabEpoch) return;
      stepUpToken = tok;
    }
    const res = await upsertDeployEnvVars(appId, entries, stepUpToken, {
      approvalRequestId: bulkApprovalId.value.trim() || undefined,
      signal: ctrl.signal,
    });
    if (myEpoch !== tabEpoch) return;
    if (Array.isArray(res.data)) emit('update:envVars', res.data);
    bulkOpen.value = false;
    wipeBulkDrafts();
    emit('notice', `Imported ${entries.length} environment variables.`);
  } catch (err) {
    if (isAbortError(err) || myEpoch !== tabEpoch) return;
    emit('error', err instanceof Error ? err.message : 'Bulk .env import failed.');
  } finally {
    if (myEpoch === tabEpoch) bulkSaving.value = false;
  }
}

async function handleDeleteEnvVar(envKey: string): Promise<void> {
  if (deletingEnvKey.value || !props.canMutateEnv) return;
  if (props.needsEnvGov && !props.isAdmin) return;
  if (props.needsEnvGov && !auth.canBypassFourEyes) {
    if (deleteEnvTarget.value !== envKey) {
      deleteEnvTarget.value = envKey;
      deleteEnvApprovalId.value = '';
      return;
    }
    if (!APPROVAL_UUID_REGEX.test(deleteEnvApprovalId.value.trim())) {
      emit('error', 'Approved 4-Eyes ticket UUID is required to delete this env var.');
      return;
    }
  }
  const appId = props.app.id;
  const myEpoch = tabEpoch;
  deletingEnvKey.value = envKey;
  mutateController?.abort();
  const ctrl = new AbortController();
  mutateController = ctrl;
  try {
    let stepUpToken: string | undefined;
    if (props.needsEnvGov) {
      const tok = await acquireStepUp(`Delete Env Var ${envKey}`);
      if (!tok || myEpoch !== tabEpoch) return;
      stepUpToken = tok;
    }
    await deleteDeployEnvVar(appId, envKey, stepUpToken, {
      approvalRequestId: props.needsEnvGov ? deleteEnvApprovalId.value.trim() || undefined : undefined,
      signal: ctrl.signal,
    });
    if (myEpoch !== tabEpoch) return;
    emit(
      'update:envVars',
      props.envVars.filter((v) => v.env_key !== envKey),
    );
    if (deleteEnvTarget.value === envKey) {
      deleteEnvTarget.value = null;
      deleteEnvApprovalId.value = '';
    }
    emit('notice', `Deleted environment variable ${envKey}.`);
  } catch (err) {
    if (isAbortError(err) || myEpoch !== tabEpoch) return;
    emit('error', err instanceof Error ? err.message : 'Failed to delete environment variable.');
  } finally {
    if (myEpoch === tabEpoch) deletingEnvKey.value = null;
  }
}

watch(
  () => props.app.id,
  () => {
    tabEpoch += 1;
    mutateController?.abort();
    mutateController = null;
    wipeAllDrafts();
  },
);

watch(
  () => auth.workspaceId,
  () => {
    cleanup();
  },
);

function cleanup(): void {
  tabEpoch += 1;
  clearDebounceTimer();
  mutateController?.abort();
  mutateController = null;
  if (awaitingStepUp) {
    awaitingStepUp = false;
    appStore.cancelStepUp();
  }
  wipeAllDrafts();
}

onBeforeUnmount(cleanup);
onUnmounted(cleanup);
</script>

<template>
  <section class="section-stack" data-testid="deploy-env-vault-tab">
    <div class="toolbar-row">
      <span class="sub-copy">
        Encrypted at rest (AES-256-GCM). Secret values are write-only and never returned.
      </span>
      <div class="btn-row">
        <button
          type="button"
          class="btn btn-secondary btn-xs"
          data-testid="env-export-template-btn"
          :disabled="envVars.length === 0"
          @click="handleExportTemplate"
        >
          <BaseIcon name="file-text" :size="13" />
          <span>Export Key Template</span>
        </button>
        <button
          v-if="canMutateEnv"
          type="button"
          class="btn btn-xs"
          :class="bulkOpen ? 'btn-secondary' : 'btn-primary'"
          :data-icon="bulkOpen ? 'x' : 'plus'"
          data-testid="env-bulk-import-open-btn"
          :disabled="bulkSaving"
          @click="bulkOpen ? closeBulkModal() : (bulkOpen = true)"
        >
          <BaseIcon :name="bulkOpen ? 'x' : 'plus'" :size="13" />
          <span>{{ bulkOpen ? 'Close Studio' : 'Bulk .env Import' }}</span>
        </button>
      </div>
    </div>

    <!-- Bulk .env Import & Diff Preview Studio -->
    <div v-if="bulkOpen && canMutateEnv" class="card pad-card bulk-card" data-testid="env-bulk-studio">
      <div class="toolbar-row">
        <strong>Bulk .env Import &amp; Diff Preview</strong>
        <div class="btn-row">
          <label :for="bulkFileId" class="btn btn-secondary btn-xs file-btn">
            Load .env File
            <input
              :id="bulkFileId"
              ref="bulkFileInputRef"
              type="file"
              accept=".env,.txt,text/plain"
              class="sr-only"
              data-testid="env-bulk-file-input"
              @change="handleDotEnvFilePicked"
            />
          </label>
          <button type="button" class="btn btn-ghost btn-xs" :disabled="bulkSaving" @click="closeBulkModal">
            Close
          </button>
        </div>
      </div>

      <div class="field-group">
        <label :for="bulkAreaId" class="field-label">
          Paste KEY=VALUE lines (cleared from memory on submit or close)
        </label>
        <textarea
          :id="bulkAreaId"
          v-model="bulkRawText"
          rows="5"
          class="input font-mono bulk-textarea"
          autocomplete="off"
          spellcheck="false"
          placeholder="LOG_LEVEL=info&#10;API_KEY=..."
          data-testid="env-bulk-textarea"
          :disabled="bulkSaving"
        />
      </div>

      <label class="flag-check">
        <input v-model="bulkDefaultSecret" type="checkbox" data-testid="env-bulk-default-secret" :disabled="bulkSaving" />
        <span>Mark imported variables as write-only Secrets by default</span>
      </label>

      <div v-if="parsedBulk.errors.length > 0" class="alert-banner" role="alert" data-testid="env-bulk-errors">
        <BaseIcon name="alert-circle" :size="15" />
        <span>{{ parsedBulk.errors[0] }}</span>
      </div>

      <div v-if="parsedBulk.warnings.length > 0" class="warn-hint font-mono">
        {{ parsedBulk.warnings.join(' · ') }}
      </div>

      <div v-if="bulkDiffRows.length > 0" class="bulk-diff-box" data-testid="env-bulk-diff-preview">
        <div class="toolbar-row">
          <span class="field-label">Diff Preview ({{ bulkDiffRows.length }} keys)</span>
          <div class="meta-pills">
            <span class="badge badge-emerald font-mono">+{{ bulkAddedCount }} Added</span>
            <span class="badge badge-amber font-mono">~{{ bulkUpdatedCount }} Updated</span>
          </div>
        </div>
        <div class="table-scroll-wrapper">
          <table class="operational-table">
            <thead>
              <tr>
                <th scope="col">Key</th>
                <th scope="col">Change</th>
                <th scope="col">Secret</th>
                <th scope="col">Build Arg</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="row in bulkDiffRows" :key="row.key">
                <td class="font-mono font-semibold">{{ row.key }}</td>
                <td>
                  <span
                    class="badge font-mono"
                    :class="
                      row.status === ENV_DIFF_STATUS.ADDED
                        ? 'badge-emerald'
                        : row.status === ENV_DIFF_STATUS.UPDATED
                          ? 'badge-amber'
                          : 'badge-neutral'
                    "
                  >
                    {{ row.status }}
                  </span>
                </td>
                <td>
                  <input
                    type="checkbox"
                    :checked="row.is_secret"
                    :aria-label="`Mark ${row.key} as secret`"
                    :disabled="bulkSaving"
                    @change="toggleBulkRowSecret(row.key, ($event.target as HTMLInputElement).checked)"
                  />
                </td>
                <td>
                  <input
                    type="checkbox"
                    :checked="row.is_build_arg"
                    :aria-label="`Mark ${row.key} as build arg`"
                    :disabled="bulkSaving || row.is_secret"
                    @change="toggleBulkRowBuildArg(row.key, ($event.target as HTMLInputElement).checked)"
                  />
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <FourEyesApprovalBar
        v-if="needsEnvGov && isAdmin && parsedBulk.entries.length > 0"
        v-model="bulkApprovalId"
        :action-kind="ACTION_DEPLOY_APP_MUTATE"
        :target-id="app.id"
        :payload="bulkUpsertApprovalPayload"
        input-test-id="env-bulk-approval-input"
        mandatory
        :disabled="bulkSaving"
      />

      <div class="btn-row-end">
        <button
          type="button"
          class="btn btn-primary btn-xs"
          data-testid="env-bulk-apply-btn"
          :disabled="bulkSaving || parsedBulk.errors.length > 0 || parsedBulk.entries.length === 0"
          @click="handleApplyBulkImport"
        >
          <span v-if="bulkSaving" class="spinner" aria-hidden="true" />
          <span>Apply {{ parsedBulk.entries.length }} Env Vars</span>
        </button>
      </div>
    </div>

    <!-- Single Env Var Form -->
    <div v-if="canMutateEnv" class="card pad-card">
      <div class="form-grid-2">
        <div class="field-group">
          <label :for="envKeyId" class="field-label">Variable Key</label>
          <input
            :id="envKeyId"
            v-model="envKeyDraft"
            type="text"
            class="input font-mono"
            autocomplete="off"
            placeholder="DATABASE_URL"
            data-testid="env-key-input"
            :disabled="savingEnv"
          />
        </div>
        <div class="field-group">
          <label :for="envValId" class="field-label">Value (Encrypted at Rest)</label>
          <div class="input-secret-group">
            <input
              :id="envValId"
              v-model="envValueDraft"
              :type="envRevealValue ? 'text' : 'password'"
              class="input font-mono"
              autocomplete="off"
              placeholder="Enter value"
              data-testid="env-value-input"
              :disabled="savingEnv"
            />
            <button
              type="button"
              class="input-secret-btn"
              :aria-label="envRevealValue ? 'Hide value' : 'Show value'"
              @click="envRevealValue = !envRevealValue"
            >
              <BaseIcon :name="envRevealValue ? 'eye-off' : 'eye'" :size="14" />
            </button>
          </div>
        </div>
      </div>
      <div class="env-flags-row">
        <label class="flag-check">
          <input v-model="envIsSecret" type="checkbox" data-testid="env-is-secret-checkbox" :disabled="savingEnv" />
          <span>Secret (Write-Only, Never Returned)</span>
        </label>
        <label class="flag-check">
          <input v-model="envIsBuildArg" type="checkbox" data-testid="env-is-build-arg-checkbox" :disabled="savingEnv || envIsSecret" />
          <span>Docker Build Arg {{ envIsSecret ? '(Disabled for Secrets)' : '' }}</span>
        </label>
        <button
          type="button"
          class="btn btn-primary btn-xs"
          data-testid="env-save-btn"
          :disabled="savingEnv || !envKeyDraft.trim()"
          @click="handleSaveEnvVar"
        >
          <span v-if="savingEnv" class="spinner" aria-hidden="true" />
          <span>Save Env Var</span>
        </button>
      </div>
      <FourEyesApprovalBar
        v-if="needsEnvGov && isAdmin"
        v-model="envApprovalId"
        :action-kind="ACTION_DEPLOY_APP_MUTATE"
        :target-id="app.id"
        :payload="envUpsertApprovalPayload"
        mandatory
        :disabled="savingEnv"
      />
    </div>

    <div v-if="deleteEnvTarget && needsEnvGov && isAdmin" class="card pad-card" data-testid="env-delete-confirm-card">
      <div class="toolbar-row">
        <strong>Confirm 4-Eyes Delete Env Var <code class="font-mono">{{ deleteEnvTarget }}</code></strong>
        <button type="button" class="btn btn-ghost btn-xs" @click="deleteEnvTarget = null; deleteEnvApprovalId = ''">Cancel</button>
      </div>
      <FourEyesApprovalBar
        v-model="deleteEnvApprovalId"
        :action-kind="ACTION_DEPLOY_APP_MUTATE"
        :target-id="app.id"
        :payload="deleteEnvApprovalPayload"
        input-test-id="env-delete-approval-input"
        mandatory
        :disabled="Boolean(deletingEnvKey)"
      />
      <div class="btn-row-end">
        <button
          type="button"
          class="btn btn-danger btn-xs"
          data-testid="confirm-delete-env-btn"
          :disabled="Boolean(deletingEnvKey)"
          @click="handleDeleteEnvVar(deleteEnvTarget)"
        >
          Confirm Delete
        </button>
      </div>
    </div>

    <div class="table-scroll-wrapper">
      <table class="operational-table">
        <thead>
          <tr>
            <th scope="col">Key</th>
            <th scope="col">Value</th>
            <th scope="col">Flags</th>
            <th scope="col" class="text-right">Updated</th>
            <th scope="col" class="text-right">Actions</th>
          </tr>
        </thead>
        <tbody>
          <tr v-if="!loading && envVars.length === 0">
            <td colspan="5" class="empty-cell">No environment variables configured.</td>
          </tr>
          <tr v-for="v in envVars" :key="v.id">
            <td class="font-mono font-semibold">{{ v.env_key }}</td>
            <td class="font-mono">{{ v.is_secret ? '•••••••• (encrypted)' : (v.value ?? '--') }}</td>
            <td>
              <div class="meta-pills">
                <span v-if="v.is_secret" class="badge badge-amber">Secret</span>
                <span v-if="v.is_build_arg" class="badge badge-sky">Build Arg</span>
                <span v-if="!v.is_secret && !v.is_build_arg" class="badge badge-neutral">Runtime</span>
              </div>
            </td>
            <td class="text-right font-mono">{{ formatRelativeTime(v.updated_at) }}</td>
            <td class="text-right">
              <div class="row-actions">
                <button
                  v-if="canMutateEnv"
                  type="button"
                  class="btn btn-danger btn-xs"
                  :data-testid="`delete-env-${v.env_key}`"
                  :disabled="deletingEnvKey === v.env_key"
                  @click="handleDeleteEnvVar(v.env_key)"
                >
                  Delete
                </button>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </section>
</template>

<style scoped>
.section-stack { display: flex; flex-direction: column; gap: 12px; }
.toolbar-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.meta-pills, .btn-row, .row-actions { display: inline-flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.btn-row-end { display: flex; justify-content: flex-end; gap: 8px; }
.pad-card { padding: 14px; display: flex; flex-direction: column; gap: 10px; }
.bulk-card { background-color: var(--surface-2); }
.bulk-textarea { min-height: 110px; resize: vertical; }
.bulk-diff-box { display: flex; flex-direction: column; gap: 8px; }
.file-btn { cursor: pointer; }
.form-grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
.env-flags-row { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.flag-check { display: inline-flex; align-items: center; gap: 6px; font-size: var(--text-caption); color: var(--text-secondary); }
.sub-copy { font-size: 11px; color: var(--text-muted); margin: 0; }
.warn-hint { font-size: 11px; color: var(--color-status-warning); }
.empty-cell { text-align: center; color: var(--text-muted); padding: 20px 12px; }
@media (max-width: 767.98px) {
  .form-grid-2 { grid-template-columns: 1fr; }
}
</style>
