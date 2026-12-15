<script setup lang="ts">
import { computed, onBeforeUnmount, onUnmounted, ref, useId, watch } from 'vue';
import { APPROVAL_UUID_REGEX, NODE_LEASE_CAPABILITY } from '@/api/approvals';
import {
  ACTION_DB_RESTORE_COMMIT,
  DB_RESTORE_CHUNK_BYTES,
  MAX_DB_RESTORE_TIMEOUT_SECS,
  MIN_DB_RESTORE_TIMEOUT_SECS,
  abortHostDbRestore,
  beginHostDbRestore,
  buildHostDbRestoreCommitApprovalPayload,
  bytesToBase64,
  commitHostDbRestore,
  computeBlobSha256Hex,
  isDbMutationsDisabledError,
  readBlobAsUint8Array,
  uploadHostDbRestoreChunk,
  validateRestoreFile,
  type DbConnectionDto,
  type DbRestoreCommittedResult,
} from '@/api/dbOps';
import AgentLeaseQuickBar from '@/components/common/AgentLeaseQuickBar.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import MetricBar from '@/components/common/MetricBar.vue';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import { formatBytes, isAbortError } from '@/utils/format';

const DB_MUTATION_REQUIRED_CAPS = [NODE_LEASE_CAPABILITY.DB_MUTATIONS] as const;

const RESTORE_PHASE = {
  IDLE: 'idle',
  HASHING: 'hashing',
  UPLOADING: 'uploading',
  STAGED: 'staged',
  COMMITTING: 'committing',
  COMPLETED: 'completed',
} as const;
type RestorePhase = (typeof RESTORE_PHASE)[keyof typeof RESTORE_PHASE];

const props = defineProps<{
  open: boolean;
  connection: DbConnectionDto | null;
}>();

const emit = defineEmits<{
  close: [];
  restored: [result: DbRestoreCommittedResult];
}>();

const auth = useAuthStore();
const appStore = useAppStore();
const uid = useId();
const titleId = `pg-restore-title-${uid}`;
const fileInputId = `pg-restore-file-${uid}`;
const timeoutInputId = `pg-restore-timeout-${uid}`;

const selectedFile = ref<File | null>(null);
const fileSha256 = ref<string | null>(null);
const fileValidationError = ref<string | null>(null);
const timeoutSecs = ref(MAX_DB_RESTORE_TIMEOUT_SECS);
const approvalId = ref('');

const phase = ref<RestorePhase>(RESTORE_PHASE.IDLE);
const activeRestoreId = ref<string | null>(null);
const stagedTargetSha256 = ref<string | null>(null);
const bytesSent = ref(0);
const committedResult = ref<DbRestoreCommittedResult | null>(null);
const errorMessage = ref<string | null>(null);
const mutationsDisabled = ref(false);

let uploadCtrl: AbortController | null = null;
let epoch = 0;
let awaitingStepUp = false;
let isUnmounted = false;

const isRunning = computed(
  () => phase.value === RESTORE_PHASE.UPLOADING || phase.value === RESTORE_PHASE.COMMITTING,
);

const isStaged = computed(
  () => phase.value === RESTORE_PHASE.STAGED && Boolean(activeRestoreId.value),
);

const progressPct = computed(() => {
  const total = selectedFile.value?.size ?? 0;
  if (total <= 0) return 0;
  return Math.min(100, Math.round((bytesSent.value / total) * 100));
});

const timeoutValid = computed(
  () =>
    Number.isInteger(timeoutSecs.value) &&
    timeoutSecs.value >= MIN_DB_RESTORE_TIMEOUT_SECS &&
    timeoutSecs.value <= MAX_DB_RESTORE_TIMEOUT_SECS,
);

const commitTargetId = computed(() =>
  props.connection && activeRestoreId.value
    ? `${props.connection.node_id}:${activeRestoreId.value}`
    : '',
);

const commitApprovalPayload = computed<Record<string, unknown> | null>(() => {
  if (!props.connection || !activeRestoreId.value || !fileSha256.value || !timeoutValid.value) {
    return null;
  }
  return buildHostDbRestoreCommitApprovalPayload({
    node_id: props.connection.node_id,
    restore_id: activeRestoreId.value,
    target_sha256: stagedTargetSha256.value ?? '',
    expected_sha256: fileSha256.value,
    timeout_secs: timeoutSecs.value,
  });
});

const canStage = computed(
  () =>
    Boolean(props.connection) &&
    Boolean(selectedFile.value) &&
    Boolean(fileSha256.value) &&
    !fileValidationError.value &&
    timeoutValid.value &&
    !isRunning.value &&
    !isStaged.value &&
    phase.value !== RESTORE_PHASE.HASHING,
);

const canCommitStaged = computed(
  () =>
    Boolean(props.connection) &&
    isStaged.value &&
    Boolean(fileSha256.value) &&
    timeoutValid.value &&
    !isRunning.value,
);

function abortActiveStagedBestEffort(): void {
  const hostId = props.connection?.node_id;
  const rid = activeRestoreId.value;
  activeRestoreId.value = null;
  stagedTargetSha256.value = null;
  if (hostId && rid) {
    void sendBestEffortAbort(hostId, rid);
  }
}

function resetState(): void {
  epoch += 1;
  uploadCtrl?.abort();
  uploadCtrl = null;
  if (awaitingStepUp) {
    awaitingStepUp = false;
    appStore.cancelStepUp();
  }
  selectedFile.value = null;
  fileSha256.value = null;
  fileValidationError.value = null;
  timeoutSecs.value = MAX_DB_RESTORE_TIMEOUT_SECS;
  approvalId.value = '';
  phase.value = RESTORE_PHASE.IDLE;
  activeRestoreId.value = null;
  stagedTargetSha256.value = null;
  bytesSent.value = 0;
  committedResult.value = null;
  errorMessage.value = null;
  mutationsDisabled.value = false;
}

async function handleFileChange(ev: Event): Promise<void> {
  if (activeRestoreId.value) {
    abortActiveStagedBestEffort();
    phase.value = RESTORE_PHASE.IDLE;
  }
  const input = ev.target as HTMLInputElement;
  const file = input.files?.[0] ?? null;
  committedResult.value = null;
  errorMessage.value = null;
  mutationsDisabled.value = false;
  bytesSent.value = 0;
  fileSha256.value = null;
  approvalId.value = '';

  if (!file) {
    selectedFile.value = null;
    fileValidationError.value = null;
    return;
  }

  const err = validateRestoreFile(file);
  selectedFile.value = file;
  fileValidationError.value = err;
  if (err) return;

  const myEpoch = epoch;
  phase.value = RESTORE_PHASE.HASHING;
  const sha = await computeBlobSha256Hex(file);
  if (myEpoch !== epoch) return;
  fileSha256.value = sha;
  if (!sha) {
    fileValidationError.value = 'Unable to compute SHA-256 checksum for archive in this browser context.';
  }
  phase.value = RESTORE_PHASE.IDLE;
}

async function sendBestEffortAbort(hostId: string, restoreId: string): Promise<void> {
  try {
    await abortHostDbRestore(hostId, { restore_id: restoreId });
  } catch {
    // Best-effort agent cleanup; idle TTL also reaps staged restore files.
  }
}

async function handleCancelUpload(): Promise<void> {
  const hostId = props.connection?.node_id;
  const rid = activeRestoreId.value;
  epoch += 1;
  uploadCtrl?.abort();
  uploadCtrl = null;
  if (awaitingStepUp) {
    awaitingStepUp = false;
    appStore.cancelStepUp();
  }
  activeRestoreId.value = null;
  stagedTargetSha256.value = null;
  approvalId.value = '';
  if (hostId && rid) {
    await sendBestEffortAbort(hostId, rid);
  }
  phase.value = RESTORE_PHASE.IDLE;
  errorMessage.value = 'Restore upload cancelled and staged archive aborted.';
}

async function handleCommitStaged(): Promise<void> {
  if (!canCommitStaged.value || !props.connection || !activeRestoreId.value || !fileSha256.value) {
    return;
  }
  if (!auth.canBypassFourEyes && !APPROVAL_UUID_REGEX.test(approvalId.value.trim())) {
    errorMessage.value = 'Approved 4-Eyes ticket UUID is required in Team 4-Eyes mode.';
    return;
  }

  const conn = props.connection;
  const restoreId = activeRestoreId.value;
  const expectedSha = fileSha256.value;
  const myEpoch = epoch;
  errorMessage.value = null;
  mutationsDisabled.value = false;

  const ctrl = new AbortController();
  uploadCtrl = ctrl;

  try {
    const commitTarget = `${conn.node_id}:${restoreId}`;
    awaitingStepUp = true;
    let commitStepUpToken: string | null = null;
    try {
      commitStepUpToken = await appStore.requestStepUp({
        actionSummary: `Commit PG16 Restore (${conn.name})`,
        resourceId: commitTarget,
        action: ACTION_DB_RESTORE_COMMIT,
        targetId: commitTarget,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!commitStepUpToken || myEpoch !== epoch || ctrl.signal.aborted || !props.open || isUnmounted) {
      return;
    }

    phase.value = RESTORE_PHASE.COMMITTING;
    const commitRes = await commitHostDbRestore(
      conn.node_id,
      {
        restore_id: restoreId,
        expected_sha256: expectedSha,
        timeout_secs: timeoutSecs.value,
      },
      commitStepUpToken,
      {
        approvalRequestId: approvalId.value.trim() || undefined,
        signal: ctrl.signal,
      },
    );
    if (myEpoch !== epoch || isUnmounted) return;

    activeRestoreId.value = null;
    stagedTargetSha256.value = null;
    committedResult.value = commitRes.data;
    phase.value = RESTORE_PHASE.COMPLETED;
    approvalId.value = '';
    emit('restored', commitRes.data);
  } catch (err) {
    if (isAbortError(err) || myEpoch !== epoch || isUnmounted) return;
    mutationsDisabled.value = isDbMutationsDisabledError(err);
    errorMessage.value = err instanceof Error ? err.message : 'Failed to commit staged database restore.';
    if (auth.canBypassFourEyes && activeRestoreId.value === restoreId) {
      activeRestoreId.value = null;
      stagedTargetSha256.value = null;
      await sendBestEffortAbort(conn.node_id, restoreId);
      phase.value = RESTORE_PHASE.IDLE;
    } else if (activeRestoreId.value === restoreId) {
      phase.value = RESTORE_PHASE.STAGED;
    } else {
      phase.value = RESTORE_PHASE.IDLE;
    }
  } finally {
    if (uploadCtrl === ctrl) uploadCtrl = null;
  }
}

async function handleStageRestore(): Promise<void> {
  if (!canStage.value || !props.connection || !selectedFile.value || !fileSha256.value) return;

  const conn = props.connection;
  const file = selectedFile.value;
  const expectedSha = fileSha256.value;
  const myEpoch = epoch;
  errorMessage.value = null;
  mutationsDisabled.value = false;
  committedResult.value = null;
  bytesSent.value = 0;
  activeRestoreId.value = null;
  stagedTargetSha256.value = null;
  approvalId.value = '';

  const ctrl = new AbortController();
  uploadCtrl = ctrl;

  try {
    awaitingStepUp = true;
    let stageStepUpToken: string | null = null;
    try {
      stageStepUpToken = await appStore.requestStepUp({
        actionSummary: `Stage PG16 Dump (${conn.name})`,
        resourceId: conn.node_id,
        action: ACTION_DB_RESTORE_COMMIT,
        targetId: conn.node_id,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stageStepUpToken || myEpoch !== epoch || ctrl.signal.aborted || !props.open || isUnmounted) {
      return;
    }

    phase.value = RESTORE_PHASE.UPLOADING;
    const beginRes = await beginHostDbRestore(
      conn.node_id,
      {
        connection_id: conn.id,
        total_compressed_bytes: file.size,
        expected_sha256: expectedSha,
      },
      stageStepUpToken,
      { signal: ctrl.signal },
    );
    const restoreId = beginRes.data.restore_id;
    const targetSha = beginRes.data.target_sha256 ?? '';
    if (myEpoch !== epoch || ctrl.signal.aborted || !props.open || isUnmounted) {
      await sendBestEffortAbort(conn.node_id, restoreId);
      return;
    }

    activeRestoreId.value = restoreId;
    stagedTargetSha256.value = targetSha;

    try {
      for (let offset = 0; offset < file.size; offset += DB_RESTORE_CHUNK_BYTES) {
        if (myEpoch !== epoch || ctrl.signal.aborted || !props.open || isUnmounted) {
          if (activeRestoreId.value === restoreId) {
            activeRestoreId.value = null;
            stagedTargetSha256.value = null;
          }
          await sendBestEffortAbort(conn.node_id, restoreId);
          return;
        }
        const chunkBlob = file.slice(offset, Math.min(file.size, offset + DB_RESTORE_CHUNK_BYTES));
        const chunkBytes = await readBlobAsUint8Array(chunkBlob);
        const dataB64 = bytesToBase64(chunkBytes);

        await uploadHostDbRestoreChunk(
          conn.node_id,
          { restore_id: restoreId, offset, data_b64: dataB64 },
          { signal: ctrl.signal },
        );
        if (myEpoch !== epoch || ctrl.signal.aborted || !props.open || isUnmounted) {
          if (activeRestoreId.value === restoreId) {
            activeRestoreId.value = null;
            stagedTargetSha256.value = null;
          }
          await sendBestEffortAbort(conn.node_id, restoreId);
          return;
        }
        bytesSent.value = Math.min(file.size, offset + chunkBytes.byteLength);
      }

      phase.value = RESTORE_PHASE.STAGED;
      if (uploadCtrl === ctrl) uploadCtrl = null;

      if (auth.canBypassFourEyes) {
        await handleCommitStaged();
      }
    } catch (chunkErr) {
      if (activeRestoreId.value === restoreId) {
        activeRestoreId.value = null;
        stagedTargetSha256.value = null;
        await sendBestEffortAbort(conn.node_id, restoreId);
      }
      throw chunkErr;
    }
  } catch (err) {
    if (isAbortError(err) || myEpoch !== epoch || isUnmounted) return;
    mutationsDisabled.value = isDbMutationsDisabledError(err);
    errorMessage.value = err instanceof Error ? err.message : 'Chunked database restore failed.';
    phase.value = RESTORE_PHASE.IDLE;
  } finally {
    if (uploadCtrl === ctrl) uploadCtrl = null;
  }
}

function onKeydown(ev: KeyboardEvent): void {
  if (ev.key === 'Escape' && props.open && !isRunning.value) {
    ev.preventDefault();
    emit('close');
  }
}

watch(
  () => props.open,
  (isOpen) => {
    if (isOpen) {
      window.addEventListener('keydown', onKeydown);
    } else {
      window.removeEventListener('keydown', onKeydown);
      abortActiveStagedBestEffort();
      resetState();
    }
  },
  { immediate: true },
);

onBeforeUnmount(() => {
  isUnmounted = true;
  window.removeEventListener('keydown', onKeydown);
  abortActiveStagedBestEffort();
  resetState();
});
onUnmounted(() => window.removeEventListener('keydown', onKeydown));
</script>

<template>
  <Teleport to="body">
    <div v-if="open && connection" class="modal-backdrop" @click.self="!isRunning && emit('close')">
      <section class="modal-dialog restore-dialog" role="dialog" aria-modal="true" :aria-labelledby="titleId">
        <header class="modal-head">
          <div>
            <h2 :id="titleId" class="modal-title">Restore PostgreSQL 16 Archive (.sql.gz)</h2>
            <p class="sub-copy font-mono">
              Target: {{ connection.name }} ({{ connection.database_name ?? 'default db' }})
            </p>
          </div>
          <button
            type="button"
            class="btn btn-ghost btn-xs icon-btn"
            aria-label="Close restore modal"
            :disabled="isRunning"
            @click="emit('close')"
          >
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <div class="restore-body">
          <div v-if="errorMessage" class="alert-banner" role="alert" data-testid="pg-restore-error">
            <BaseIcon name="alert-circle" :size="16" />
            <span>{{ errorMessage }}</span>
          </div>

          <div
            v-if="mutationsDisabled"
            class="card guidance-card"
            role="status"
            data-testid="pg-restore-mutations-disabled"
          >
            <strong>Agent DB Mutations Lease Required</strong>
            <p class="sub-copy">
              Zero-SSH fail-closed guard: grant a signed <strong>DB Mutations</strong> capability lease on this node
              to enable chunked `.sql.gz` restores.
            </p>
            <AgentLeaseQuickBar
              :node-id="connection.node_id"
              :required-capabilities="DB_MUTATION_REQUIRED_CAPS"
              compact
              test-id="pg-restore-lease-bar"
            />
          </div>

          <div class="field-group">
            <label :for="fileInputId" class="field-label">Compressed SQL Archive (.sql.gz / .gz, max 256 MiB)</label>
            <input
              :id="fileInputId"
              type="file"
              accept=".gz,.sql.gz,application/gzip"
              class="input file-input"
              data-testid="pg-restore-file-input"
              :disabled="isRunning"
              @change="handleFileChange"
            />
            <p v-if="fileValidationError" class="field-err" role="alert">{{ fileValidationError }}</p>
          </div>

          <div v-if="selectedFile && !fileValidationError" class="card meta-card">
            <div class="meta-line font-mono">
              <span>File: <strong>{{ selectedFile.name }}</strong></span>
              <span>Size: {{ formatBytes(selectedFile.size) }}</span>
            </div>
            <div class="meta-line font-mono">
              <span>SHA-256:</span>
              <code v-if="phase === RESTORE_PHASE.HASHING">Computing SHA-256...</code>
              <span v-else class="sha-wrap">
                <code data-testid="pg-restore-sha256">{{ fileSha256 ?? '--' }}</code>
                <CopyButton v-if="fileSha256" :value="fileSha256" size="xs" />
              </span>
            </div>
          </div>

          <div class="field-group">
            <label :for="timeoutInputId" class="field-label">Execution Timeout (15–300 seconds)</label>
            <div class="input-unit-group">
              <input
                :id="timeoutInputId"
                v-model.number="timeoutSecs"
                type="number"
                :min="MIN_DB_RESTORE_TIMEOUT_SECS"
                :max="MAX_DB_RESTORE_TIMEOUT_SECS"
                step="1"
                class="input font-mono text-right"
                data-testid="pg-restore-timeout-input"
                :disabled="isRunning"
              />
              <span class="input-unit-addon">s</span>
            </div>
          </div>

          <div v-if="isStaged && activeRestoreId" class="card meta-card" role="status" data-testid="pg-restore-staged-card">
            <div class="meta-line">
              <strong>Phase 1 Complete — Archive Staged on Agent</strong>
              <span class="badge badge-sky font-mono">Restore {{ activeRestoreId.slice(0, 8) }}</span>
            </div>
            <div v-if="stagedTargetSha256" class="sha-wrap font-mono sub-copy">
              <span>Target SHA-256: <code data-testid="pg-restore-target-sha256">{{ stagedTargetSha256 }}</code></span>
              <CopyButton :value="stagedTargetSha256" size="xs" />
            </div>
            <p class="sub-copy">
              Review the staged archive details and complete 4-Eyes approval below to commit the PostgreSQL restore.
            </p>
          </div>

          <FourEyesApprovalBar
            v-if="isStaged && activeRestoreId"
            v-model="approvalId"
            :action-kind="ACTION_DB_RESTORE_COMMIT"
            :target-id="commitTargetId"
            :payload="commitApprovalPayload"
            input-test-id="pg-restore-approval-input"
            mandatory
            :disabled="isRunning"
          />
          <p v-else-if="!auth.canBypassFourEyes" class="sub-copy" data-testid="pg-restore-two-phase-hint">
            2-Phase Safe Restore: Phase 1 uploads chunks to obtain a server-generated restore ID; Phase 2 binds 4-Eyes approval before committing.
          </p>

          <div v-if="isRunning" class="card progress-card" role="status" data-testid="pg-restore-progress">
            <div class="meta-line font-mono">
              <span>
                {{ phase === RESTORE_PHASE.COMMITTING ? 'Executing psql restore...' : 'Uploading 512 KiB chunks...' }}
              </span>
              <span>{{ progressPct }}% ({{ formatBytes(bytesSent) }} / {{ formatBytes(selectedFile?.size) }})</span>
            </div>
            <MetricBar :value="progressPct" label="Chunked restore upload progress" tone="sky" :show-value="false" />
          </div>

          <div v-if="committedResult" class="card result-card" role="status" data-testid="pg-restore-result">
            <div class="meta-line">
              <strong>Restore Committed (exit {{ committedResult.exit_code }})</strong>
              <span class="badge badge-emerald font-mono">{{ committedResult.duration_ms }} ms</span>
            </div>
            <div class="meta-line font-mono sub-copy">
              <span>Compressed: {{ formatBytes(committedResult.bytes_compressed) }}</span>
              <span>Decompressed: {{ formatBytes(committedResult.bytes_decompressed) }}</span>
            </div>
            <div class="sha-wrap font-mono sub-copy">
              <span>Verified SHA-256: <code>{{ committedResult.sha256_hex }}</code></span>
              <CopyButton :value="committedResult.sha256_hex" size="xs" />
            </div>
            <pre v-if="committedResult.output" class="output-pre font-mono">{{ committedResult.output }}</pre>
          </div>
        </div>

        <footer class="modal-actions">
          <button
            v-if="isRunning || isStaged"
            type="button"
            class="btn btn-danger"
            data-testid="pg-restore-abort-btn"
            @click="handleCancelUpload"
          >
            {{ isStaged ? 'Abort Staged Archive' : 'Cancel & Abort' }}
          </button>
          <button
            v-else
            type="button"
            class="btn btn-secondary"
            @click="emit('close')"
          >
            Close
          </button>
          <button
            v-if="isStaged"
            type="button"
            class="btn btn-primary"
            data-testid="pg-restore-commit-btn"
            :disabled="!canCommitStaged"
            @click="handleCommitStaged"
          >
            <span v-if="phase === RESTORE_PHASE.COMMITTING" class="spinner" aria-hidden="true" />
            <span>Commit Staged Restore</span>
          </button>
          <button
            v-else
            type="button"
            class="btn btn-primary"
            data-testid="pg-restore-start-btn"
            :disabled="!canStage"
            @click="handleStageRestore"
          >
            <span v-if="isRunning" class="spinner" aria-hidden="true" />
            <span>
              {{
                isRunning
                  ? 'Restoring...'
                  : auth.canBypassFourEyes
                    ? 'Upload & Restore'
                    : 'Stage Archive (Phase 1)'
              }}
            </span>
          </button>
        </footer>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.restore-dialog { width: min(620px, 95vw); }
.modal-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; margin: 0; }
.restore-body { margin-top: 14px; display: flex; flex-direction: column; gap: 12px; }
.file-input { padding-top: 6px; padding-bottom: 6px; }
.meta-card, .progress-card, .result-card { padding: 12px; display: flex; flex-direction: column; gap: 8px; }
.guidance-card { padding: 12px; display: flex; flex-direction: column; gap: 6px; background-color: var(--color-status-warning-bg); border-color: var(--color-status-warning-border); }
.meta-line { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; font-size: var(--text-caption); }
.sha-wrap { display: inline-flex; align-items: center; gap: 6px; word-break: break-all; }
.output-pre { margin: 0; padding: 10px; border-radius: var(--rounded-md); background-color: var(--bg-terminal); border: 1px solid var(--color-border-subtle); font-size: 11px; max-height: 180px; overflow: auto; white-space: pre-wrap; word-break: break-word; }
.sub-copy { font-size: 11px; color: var(--text-muted); margin: 0; }
.field-err { font-size: var(--text-caption); color: var(--color-status-offline); margin: 0; }
.modal-actions { margin-top: 16px; display: flex; justify-content: flex-end; gap: 8px; flex-wrap: wrap; }
</style>
