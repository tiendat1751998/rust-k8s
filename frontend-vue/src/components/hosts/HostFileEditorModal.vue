<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import { ApiError } from '@/api/client';
import { APPROVAL_UUID_REGEX, validateOptionalApprovalUuid } from '@/api/approvals';
import {
  ACTION_HOST_FILE_MUTATE,
  DIFF_LINE_KIND,
  MAX_HOST_FILE_EDIT_BYTES,
  buildHostFileWriteApprovalPayload,
  computeUnifiedLineDiff,
  readHostFileContent,
  sha256HexBytes,
  writeHostFileContent,
  type HostFileContentResponse,
  type HostFileWriteResult,
} from '@/api/hostFiles';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import { formatBytes, isAbortError, truncateDigest } from '@/utils/format';

const EDITOR_VIEW = {
  EDIT: 'edit',
  DIFF: 'diff',
} as const;
type EditorView = (typeof EDITOR_VIEW)[keyof typeof EDITOR_VIEW];

const props = withDefaults(
  defineProps<{
    open: boolean;
    nodeId: string;
    hostname: string;
    filePath: string;
    requireFourEyes?: boolean;
  }>(),
  { requireFourEyes: false },
);

const emit = defineEmits<{
  close: [];
  saved: [result: HostFileWriteResult];
  download: [path: string];
}>();

const app = useAppStore();
const auth = useAuthStore();
const uid = useId();
const titleId = `file-edit-title-${uid}`;
const backupId = `file-edit-bak-${uid}`;

const loading = ref(false);
const saving = ref(false);
const loadError = ref<string | null>(null);
const saveError = ref<string | null>(null);
const conflictMessage = ref<string | null>(null);
const saveNotice = ref<string | null>(null);
const loadedFile = ref<HostFileContentResponse | null>(null);
const originalContent = ref('');
const draftContent = ref('');
const createBackup = ref(true);
const activeView = ref<EditorView>(EDITOR_VIEW.EDIT);
const approvalRequestId = ref('');
const draftSha256 = ref<string | null>(null);
const gutterRef = ref<HTMLDivElement | null>(null);

function syncGutterScroll(event: Event): void {
  const ta = event.target as HTMLTextAreaElement | null;
  if (ta && gutterRef.value) {
    gutterRef.value.scrollTop = ta.scrollTop;
  }
}

let loadController: AbortController | null = null;
let saveController: AbortController | null = null;
let loadEpoch = 0;
let shaEpoch = 0;
let awaitingStepUp = false;

const lineCount = computed(() => Math.max(1, draftContent.value.split('\n').length));
const draftByteLength = computed(() => new TextEncoder().encode(draftContent.value).byteLength);
const exceedsEditLimit = computed(() => draftByteLength.value > MAX_HOST_FILE_EDIT_BYTES);
const isDirty = computed(() => draftContent.value !== originalContent.value);
const isBinaryFile = computed(() =>
  Boolean(loadedFile.value && (loadedFile.value.is_binary || loadedFile.value.content_utf8 === null)),
);
const isTruncatedFile = computed(() => Boolean(loadedFile.value?.truncated));

const diffSummary = computed(() => computeUnifiedLineDiff(originalContent.value, draftContent.value));

const approvalPayload = computed<Record<string, unknown> | null>(() => {
  if (!loadedFile.value || !draftSha256.value) return null;
  return buildHostFileWriteApprovalPayload({
    nodeId: props.nodeId,
    path: loadedFile.value.path,
    contentSha256: draftSha256.value,
    expectedSha256: loadedFile.value.sha256,
    createBackup: createBackup.value,
    mode: null,
  });
});

const requiresFourEyesTicket = computed(() => !auth.canBypassFourEyes);

const approvalError = computed(() => {
  const trimmed = approvalRequestId.value.trim();
  if (!trimmed) return null;
  return validateOptionalApprovalUuid(trimmed);
});

const canSave = computed(() => {
  if (
    loading.value ||
    saving.value ||
    !loadedFile.value ||
    isBinaryFile.value ||
    isTruncatedFile.value ||
    exceedsEditLimit.value ||
    Boolean(approvalError.value)
  ) {
    return false;
  }
  if (requiresFourEyesTicket.value && !APPROVAL_UUID_REGEX.test(approvalRequestId.value.trim())) {
    return false;
  }
  return true;
});

function cancelStepUpIfWaiting(): void {
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
}

async function refreshDraftSha(): Promise<void> {
  const myEpoch = ++shaEpoch;
  const digest = await sha256HexBytes(draftContent.value);
  if (myEpoch === shaEpoch) {
    draftSha256.value = digest;
  }
}

async function loadFile(): Promise<void> {
  if (!props.open || !props.nodeId || !props.filePath) return;
  loadEpoch += 1;
  const myEpoch = loadEpoch;
  loadController?.abort();
  const ctrl = new AbortController();
  loadController = ctrl;
  loading.value = true;
  loadError.value = null;
  saveError.value = null;
  conflictMessage.value = null;
  saveNotice.value = null;
  approvalRequestId.value = '';
  try {
    const res = await readHostFileContent(props.nodeId, props.filePath, ctrl.signal);
    if (myEpoch !== loadEpoch || ctrl.signal.aborted) return;
    loadedFile.value = res.data;
    const text = res.data.content_utf8 ?? '';
    originalContent.value = text;
    draftContent.value = text;
    activeView.value = EDITOR_VIEW.EDIT;
    await refreshDraftSha();
  } catch (err) {
    if (isAbortError(err) || myEpoch !== loadEpoch) return;
    loadedFile.value = null;
    loadError.value = err instanceof Error ? err.message : 'Failed to load file contents.';
  } finally {
    if (myEpoch === loadEpoch) loading.value = false;
  }
}

async function handleSave(): Promise<void> {
  if (!canSave.value || !loadedFile.value) return;
  const targetFile = loadedFile.value;
  saving.value = true;
  saveError.value = null;
  conflictMessage.value = null;
  saveNotice.value = null;
  saveController?.abort();
  const ctrl = new AbortController();
  saveController = ctrl;

  try {
    awaitingStepUp = true;
    let stepUpToken: string | null = null;
    try {
      stepUpToken = await app.requestStepUp({
        actionSummary: `Save ${targetFile.path} on ${props.hostname}`,
        resourceId: props.nodeId,
        action: ACTION_HOST_FILE_MUTATE,
        targetId: props.nodeId,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stepUpToken) return;

    const cleanApproval = approvalRequestId.value.trim() || undefined;
    const res = await writeHostFileContent(
      props.nodeId,
      {
        path: targetFile.path,
        content_utf8: draftContent.value,
        expected_sha256: targetFile.sha256,
        create_backup: createBackup.value,
      },
      {
        stepUpToken,
        approvalRequestId: cleanApproval,
        signal: ctrl.signal,
      },
    );
    originalContent.value = draftContent.value;
    loadedFile.value = {
      ...targetFile,
      sha256: res.data.sha256,
      size_bytes: res.data.bytes_written,
      mode: res.data.mode,
      mode_octal: res.data.mode_octal,
    };
    approvalRequestId.value = '';
    saveNotice.value = res.data.backup_path
      ? `Saved (${formatBytes(res.data.bytes_written)}) · backup created at ${res.data.backup_path}.`
      : `Saved (${formatBytes(res.data.bytes_written)}).`;
    emit('saved', res.data);
  } catch (err) {
    if (isAbortError(err)) return;
    if (err instanceof ApiError && (err.status === 409 || err.code === 'CONFLICT')) {
      conflictMessage.value =
        err.message ||
        'File changed concurrently on the host (SHA-256 mismatch). Reload latest before saving.';
    } else {
      saveError.value = err instanceof Error ? err.message : 'Failed to save host file.';
    }
  } finally {
    saving.value = false;
  }
}

function handleClose(): void {
  if (saving.value) return;
  loadController?.abort();
  saveController?.abort();
  cancelStepUpIfWaiting();
  emit('close');
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && props.open && !saving.value && !app.stepUpPrompt) {
    event.preventDefault();
    handleClose();
  }
}

watch(draftContent, () => {
  void refreshDraftSha();
});

watch(
  () => [props.open, props.nodeId, props.filePath] as const,
  ([isOpen]) => {
    if (isOpen) {
      createBackup.value = true;
      window.addEventListener('keydown', onKeydown);
      void loadFile();
    } else {
      window.removeEventListener('keydown', onKeydown);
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
  window.removeEventListener('keydown', onKeydown);
  loadController?.abort();
  saveController?.abort();
  cancelStepUpIfWaiting();
});
</script>

<template>
  <Teleport to="body">
    <div
      v-if="open"
      class="modal-backdrop z-100"
      data-testid="host-file-editor-modal"
      @click.self="handleClose"
    >
      <section class="modal-dialog file-editor-dialog" role="dialog" aria-modal="true" :aria-labelledby="titleId">
        <header class="modal-head">
          <div class="head-meta">
            <div class="title-row">
              <h2 :id="titleId" class="modal-title font-mono">{{ filePath }}</h2>
              <span v-if="loadedFile" class="badge badge-neutral font-mono">{{ loadedFile.mode_octal }}</span>
              <span v-if="isDirty && !isBinaryFile" class="badge badge-amber">Modified</span>
            </div>
            <div class="sub-row font-mono">
              <span>{{ hostname }}</span>
              <template v-if="loadedFile">
                <span>· {{ formatBytes(loadedFile.size_bytes) }}</span>
                <span>· sha:{{ truncateDigest(loadedFile.sha256, 12) }}</span>
                <CopyButton :value="loadedFile.sha256" size="xs" aria-label="Copy file SHA-256" />
              </template>
            </div>
          </div>
          <button
            type="button"
            class="btn btn-ghost icon-btn"
            data-testid="file-editor-close-btn"
            aria-label="Close file editor"
            :disabled="saving"
            @click="handleClose"
          >
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <div v-if="loadError" class="alert-banner" role="alert">
          <BaseIcon name="alert-circle" :size="16" />
          <span class="flex-1">{{ loadError }}</span>
          <button type="button" class="btn btn-secondary btn-xs" @click="loadFile">Retry</button>
        </div>

        <div v-if="conflictMessage" class="conflict-banner" role="alert" data-testid="file-editor-conflict-banner">
          <BaseIcon name="alert-triangle" :size="16" />
          <div class="conflict-copy">
            <strong>Optimistic Lock Conflict (409)</strong>
            <span>{{ conflictMessage }}</span>
          </div>
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            data-testid="file-editor-reload-btn"
            :disabled="loading || saving"
            @click="loadFile"
          >
            <BaseIcon name="refresh" :size="13" />
            <span>Reload Latest</span>
          </button>
        </div>

        <div v-if="saveError" class="alert-banner" role="alert">
          <BaseIcon name="alert-circle" :size="16" />
          <span>{{ saveError }}</span>
        </div>

        <div v-if="saveNotice" class="notice-banner" role="status">{{ saveNotice }}</div>

        <div v-if="loading" class="editor-skeleton" aria-busy="true">
          <USkeleton class="h-10 w-full" />
          <USkeleton class="h-64 w-full" />
        </div>

        <div v-else-if="isBinaryFile && loadedFile" class="binary-panel" data-testid="file-editor-binary-state">
          <BaseIcon name="lucide:file-warning" :size="24" />
          <div class="binary-copy">
            <strong>Binary file detected</strong>
            <p class="sub-copy">
              Inline UTF-8 editing is disabled for binary files ({{ formatBytes(loadedFile.size_bytes) }}). Download the file to inspect it locally.
            </p>
          </div>
          <button
            type="button"
            class="btn btn-primary btn-sm"
            data-testid="file-editor-binary-download-btn"
            @click="emit('download', loadedFile.path)"
          >
            <BaseIcon name="arrow-down" :size="14" />
            <span>Download File</span>
          </button>
        </div>

        <template v-else-if="loadedFile">
          <div v-if="isTruncatedFile" class="conflict-banner" role="alert">
            <BaseIcon name="alert-triangle" :size="16" />
            <div class="conflict-copy">
              <strong>File exceeds {{ formatBytes(MAX_HOST_FILE_EDIT_BYTES) }} inline editor cap</strong>
              <span>Preview is truncated — inline save is disabled to prevent data loss. Download to edit safely.</span>
            </div>
            <button type="button" class="btn btn-secondary btn-xs" @click="emit('download', loadedFile.path)">
              Download
            </button>
          </div>

          <div class="editor-toolbar">
            <div class="segmented-control" role="tablist" aria-label="Editor view mode">
              <button
                type="button"
                role="tab"
                class="segmented-btn"
                :class="{ 'is-active': activeView === EDITOR_VIEW.EDIT }"
                :aria-selected="activeView === EDITOR_VIEW.EDIT"
                data-testid="file-editor-tab-edit"
                @click="activeView = EDITOR_VIEW.EDIT"
              >
                Editor
              </button>
              <button
                type="button"
                role="tab"
                class="segmented-btn"
                :class="{ 'is-active': activeView === EDITOR_VIEW.DIFF }"
                :aria-selected="activeView === EDITOR_VIEW.DIFF"
                data-testid="file-editor-tab-diff"
                @click="activeView = EDITOR_VIEW.DIFF"
              >
                Diff Preview (+{{ diffSummary.added }} / -{{ diffSummary.removed }})
              </button>
            </div>
            <span class="sub-copy font-mono" :class="{ 'text-danger': exceedsEditLimit }">
              {{ formatBytes(draftByteLength) }} / {{ formatBytes(MAX_HOST_FILE_EDIT_BYTES) }} · {{ lineCount }} lines
            </span>
          </div>

          <div v-if="activeView === EDITOR_VIEW.EDIT" class="code-editor-shell">
            <div ref="gutterRef" class="line-gutter font-mono" aria-hidden="true">
              <span v-for="n in lineCount" :key="n" class="gutter-num">{{ n }}</span>
            </div>
            <textarea
              v-model="draftContent"
              class="code-textarea font-mono"
              data-testid="file-editor-textarea"
              spellcheck="false"
              wrap="off"
              :readonly="isTruncatedFile"
              :disabled="saving"
              aria-label="File content editor"
              @scroll="syncGutterScroll"
            />
          </div>

          <div v-else class="diff-view font-mono" data-testid="file-editor-diff-view">
            <div v-if="diffSummary.added === 0 && diffSummary.removed === 0" class="diff-empty">
              No unsaved modifications compared to the loaded host snapshot.
            </div>
            <div
              v-for="(line, idx) in diffSummary.lines"
              :key="idx"
              class="diff-row"
              :class="{
                'diff-add': line.kind === DIFF_LINE_KIND.ADD,
                'diff-rem': line.kind === DIFF_LINE_KIND.REMOVE,
              }"
            >
              <span class="diff-ln">{{ line.oldLine ?? '' }}</span>
              <span class="diff-ln">{{ line.newLine ?? '' }}</span>
              <span class="diff-code">{{ line.kind === DIFF_LINE_KIND.ADD ? '+' : line.kind === DIFF_LINE_KIND.REMOVE ? '-' : ' ' }}{{ line.text }}</span>
            </div>
          </div>

          <div class="save-controls">
            <label :for="backupId" class="backup-check">
              <input
                :id="backupId"
                v-model="createBackup"
                type="checkbox"
                class="ui-switch"
                data-testid="file-editor-backup-toggle"
                :disabled="saving || isTruncatedFile"
              />
              <span>Create <code>.bak</code> backup before overwriting</span>
            </label>

            <FourEyesApprovalBar
              v-model="approvalRequestId"
              :action-kind="ACTION_HOST_FILE_MUTATE"
              :target-id="nodeId"
              :target-label="`${hostname}:${loadedFile.path}`"
              :payload="approvalPayload"
              :mandatory="true"
              :reason="`Edit ${loadedFile.path} on ${hostname}`"
              input-test-id="file-editor-approval-input"
              queue-btn-test-id="file-editor-queue-approval-btn"
              :disabled="saving"
            />
          </div>

          <footer class="modal-actions">
            <button type="button" class="btn btn-secondary" :disabled="saving" @click="handleClose">
              Close
            </button>
            <button
              type="button"
              class="btn btn-primary"
              data-testid="file-editor-save-btn"
              :disabled="!canSave"
              @click="handleSave"
            >
              <span v-if="saving" class="spinner" aria-hidden="true" />
              <span>{{ saving ? 'Saving...' : 'Save Changes' }}</span>
            </button>
          </footer>
        </template>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.file-editor-dialog { width: min(920px, 96vw); max-height: 92vh; overflow-y: auto; display: flex; flex-direction: column; gap: 12px; }
.modal-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; }
.head-meta { display: flex; flex-direction: column; gap: 4px; min-width: 0; flex: 1; }
.title-row, .sub-row, .editor-toolbar, .modal-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.editor-toolbar { justify-content: space-between; }
.modal-actions { justify-content: flex-end; padding-top: 8px; border-top: 1px solid var(--color-border-subtle); }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; word-break: break-all; }
.sub-row, .sub-copy { font-size: 11px; color: var(--text-muted); }
.text-danger { color: var(--color-status-offline); }
.notice-banner { padding: 10px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.conflict-banner { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; padding: 10px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border); color: var(--color-status-warning); font-size: var(--text-caption); }
.conflict-copy { display: flex; flex-direction: column; gap: 2px; flex: 1; min-width: 0; }
.editor-skeleton { display: flex; flex-direction: column; gap: 10px; }
.binary-panel { display: flex; flex-direction: column; align-items: center; text-align: center; gap: 12px; padding: 32px 16px; border-radius: var(--rounded-md); border: 1px solid var(--color-border-subtle); background-color: var(--surface-1); color: var(--text-secondary); }
.binary-copy { display: flex; flex-direction: column; gap: 4px; max-width: 460px; }
.code-editor-shell { display: grid; grid-template-columns: 48px minmax(0, 1fr); border: 1px solid var(--color-border-strong); border-radius: var(--rounded-md); background-color: var(--bg-terminal); overflow: hidden; height: min(400px, 46vh); }
.line-gutter { padding: 10px 8px; border-right: 1px solid var(--color-border-subtle); background-color: var(--surface-1); color: var(--text-muted); font-size: 12px; line-height: 1.5; text-align: right; overflow: hidden; user-select: none; display: flex; flex-direction: column; }
.gutter-num { display: block; }
.code-textarea { width: 100%; height: 100%; margin: 0; padding: 10px 12px; border: 0; background-color: transparent; color: var(--text-primary); font-size: 12px; line-height: 1.5; resize: none; overflow: auto; }
.code-textarea:focus { outline: none; }
.diff-view { border: 1px solid var(--color-border-strong); border-radius: var(--rounded-md); background-color: var(--bg-terminal); max-height: min(400px, 46vh); overflow: auto; font-size: 12px; line-height: 1.5; }
.diff-empty { padding: 16px; color: var(--text-muted); text-align: center; }
.diff-row { display: grid; grid-template-columns: 44px 44px minmax(0, 1fr); gap: 8px; padding: 1px 10px; white-space: pre; }
.diff-ln { color: var(--text-muted); text-align: right; user-select: none; }
.diff-code { overflow-x: visible; }
.diff-add { background-color: var(--bg-pill-emerald); color: var(--fg-pill-emerald); }
.diff-rem { background-color: var(--bg-pill-rose); color: var(--fg-pill-rose); }
.save-controls { display: flex; flex-direction: column; gap: 10px; }
.backup-check { display: inline-flex; align-items: center; gap: 8px; font-size: var(--text-body-sm); color: var(--text-primary); cursor: pointer; }
</style>
