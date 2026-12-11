<script lang="ts">
export const HOST_FILE_OP_KIND = {
  NEW_FILE: 'new_file',
  MOVE: 'move',
  COPY: 'copy',
  CHMOD: 'chmod',
  COMPRESS: 'compress',
  EXTRACT: 'extract',
} as const;

export type HostFileOpKind = (typeof HOST_FILE_OP_KIND)[keyof typeof HOST_FILE_OP_KIND];
</script>

<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import { APPROVAL_UUID_REGEX } from '@/api/approvals';
import {
  ACTION_HOST_FILE_MUTATE,
  HOST_FILE_ENTRY_KIND,
  buildHostFileChmodApprovalPayload,
  buildHostFileCompressApprovalPayload,
  buildHostFileCopyApprovalPayload,
  buildHostFileExtractApprovalPayload,
  buildHostFileMoveApprovalPayload,
  buildHostFileWriteApprovalPayload,
  chmodHostPath,
  compressHostPaths,
  copyHostPath,
  extractHostArchive,
  formatOctalMode,
  isSupportedArchivePath,
  joinHostPath,
  moveHostPath,
  normalizeHostPath,
  sha256HexBytes,
  validateChmodHostModeClient,
  validateHostFilePathClient,
  writeHostFileContent,
  type HostFileEntryDto,
} from '@/api/hostFiles';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import { isAbortError } from '@/utils/format';

const CHMOD_PRESETS = [
  { label: '0600 (Owner RW)', mode: 0o0600 },
  { label: '0640 (Group R)', mode: 0o0640 },
  { label: '0644 (Standard File)', mode: 0o0644 },
  { label: '0750 (Group RX)', mode: 0o0750 },
  { label: '0755 (Executable / Dir)', mode: 0o0755 },
  { label: '0775 (Group RWX)', mode: 0o0775 },
] as const;

const props = defineProps<{
  op: HostFileOpKind | null;
  nodeId: string;
  hostname: string;
  currentPath: string;
  targetEntry?: HostFileEntryDto | null;
  selectedPaths?: string[];
}>();

const emit = defineEmits<{
  close: [];
  completed: [notice: string];
  'created-file': [path: string];
}>();

const app = useAppStore();
const auth = useAuthStore();
const uid = useId();
const titleId = `fm-op-title-${uid}`;

const busy = ref(false);
const errorMessage = ref<string | null>(null);
const approvalId = ref('');

// New File state
const newFileName = ref('');
const newFileInitialContent = ref('');
const newFileSha256 = ref<string | null>(null);

// Move / Copy state
const dstPath = ref('');
const recursive = ref(false);
const overwrite = ref(false);

// Chmod state
const chmodOctalInput = ref('0644');

// Compress / Extract state
const archivePath = ref('');
const extractDestDir = ref('');

let opController: AbortController | null = null;
let shaEpoch = 0;
let awaitingStepUp = false;

const isOpen = computed(() => props.op !== null);

const modalTitle = computed(() => {
  switch (props.op) {
    case HOST_FILE_OP_KIND.NEW_FILE:
      return 'Create New File';
    case HOST_FILE_OP_KIND.MOVE:
      return 'Move / Rename Path';
    case HOST_FILE_OP_KIND.COPY:
      return 'Copy Path';
    case HOST_FILE_OP_KIND.CHMOD:
      return 'Change Permissions (chmod)';
    case HOST_FILE_OP_KIND.COMPRESS:
      return 'Compress to .tar.gz';
    case HOST_FILE_OP_KIND.EXTRACT:
      return 'Extract .tar.gz Archive';
    default:
      return 'Host File Operation';
  }
});

const newFileFullPath = computed(() =>
  newFileName.value.trim() ? joinHostPath(props.currentPath, newFileName.value.trim()) : '',
);

const parsedChmodMode = computed<number | null>(() => {
  const cleaned = chmodOctalInput.value.trim();
  if (!/^0?[0-7]{3,4}$/.test(cleaned)) return null;
  const parsed = Number.parseInt(cleaned, 8);
  return Number.isInteger(parsed) ? parsed : null;
});

const chmodValidationError = computed<string | null>(() => {
  if (props.op !== HOST_FILE_OP_KIND.CHMOD) return null;
  if (parsedChmodMode.value === null) {
    return 'Enter a valid 3- or 4-digit octal mode (e.g. 0644 or 0755).';
  }
  return validateChmodHostModeClient(parsedChmodMode.value);
});

const chmodModeBits = computed(() => parsedChmodMode.value ?? 0o0644);

function hasPermBit(mask: number): boolean {
  return (chmodModeBits.value & mask) !== 0;
}

function togglePermBit(mask: number): void {
  const next = chmodModeBits.value ^ mask;
  chmodOctalInput.value = formatOctalMode(next);
}

function applyPresetMode(mode: number): void {
  chmodOctalInput.value = formatOctalMode(mode);
}

const sourcePathsForCompress = computed<string[]>(() => {
  if (props.selectedPaths && props.selectedPaths.length > 0) {
    return props.selectedPaths;
  }
  if (props.targetEntry) {
    return [props.targetEntry.path];
  }
  return [];
});

const validationError = computed<string | null>(() => {
  if (!props.op) return null;
  switch (props.op) {
    case HOST_FILE_OP_KIND.NEW_FILE: {
      if (!newFileName.value.trim()) return 'File name is required.';
      if (newFileName.value.includes('/')) return 'Enter a filename inside the current folder.';
      return validateHostFilePathClient(newFileFullPath.value);
    }
    case HOST_FILE_OP_KIND.MOVE:
    case HOST_FILE_OP_KIND.COPY: {
      if (!props.targetEntry) return 'Source entry is required.';
      const dstErr = validateHostFilePathClient(dstPath.value);
      if (dstErr) return dstErr;
      if (normalizeHostPath(dstPath.value) === normalizeHostPath(props.targetEntry.path)) {
        return 'Destination path must differ from source path.';
      }
      return null;
    }
    case HOST_FILE_OP_KIND.CHMOD:
      return chmodValidationError.value;
    case HOST_FILE_OP_KIND.COMPRESS: {
      if (sourcePathsForCompress.value.length === 0) return 'Select at least one file or directory.';
      const archErr = validateHostFilePathClient(archivePath.value);
      if (archErr) return archErr;
      if (!isSupportedArchivePath(archivePath.value)) {
        return 'Archive path must end with .tar.gz or .tgz.';
      }
      return null;
    }
    case HOST_FILE_OP_KIND.EXTRACT: {
      if (!props.targetEntry) return 'Archive entry is required.';
      if (!isSupportedArchivePath(props.targetEntry.path)) {
        return 'Only .tar.gz and .tgz archives can be extracted.';
      }
      return validateHostFilePathClient(extractDestDir.value);
    }
  }
});

const approvalTargetLabel = computed(() => {
  switch (props.op) {
    case HOST_FILE_OP_KIND.NEW_FILE:
      return newFileFullPath.value || props.currentPath;
    case HOST_FILE_OP_KIND.MOVE:
    case HOST_FILE_OP_KIND.COPY:
    case HOST_FILE_OP_KIND.CHMOD:
    case HOST_FILE_OP_KIND.EXTRACT:
      return props.targetEntry?.path ?? props.currentPath;
    case HOST_FILE_OP_KIND.COMPRESS:
      return archivePath.value || props.currentPath;
    default:
      return props.currentPath;
  }
});

const approvalPayload = computed<Record<string, unknown> | null>(() => {
  if (!props.nodeId || !props.op || validationError.value) return null;
  switch (props.op) {
    case HOST_FILE_OP_KIND.NEW_FILE:
      if (!newFileSha256.value) return null;
      return buildHostFileWriteApprovalPayload({
        nodeId: props.nodeId,
        path: newFileFullPath.value,
        contentSha256: newFileSha256.value,
        expectedSha256: null,
        createBackup: false,
        mode: null,
      });
    case HOST_FILE_OP_KIND.MOVE:
      if (!props.targetEntry) return null;
      return buildHostFileMoveApprovalPayload(props.nodeId, {
        src_path: props.targetEntry.path,
        dst_path: dstPath.value,
        overwrite: overwrite.value,
      });
    case HOST_FILE_OP_KIND.COPY:
      if (!props.targetEntry) return null;
      return buildHostFileCopyApprovalPayload(props.nodeId, {
        src_path: props.targetEntry.path,
        dst_path: dstPath.value,
        recursive: recursive.value,
        overwrite: overwrite.value,
      });
    case HOST_FILE_OP_KIND.CHMOD:
      if (!props.targetEntry || parsedChmodMode.value === null) return null;
      return buildHostFileChmodApprovalPayload(props.nodeId, {
        path: props.targetEntry.path,
        mode: parsedChmodMode.value,
      });
    case HOST_FILE_OP_KIND.COMPRESS:
      return buildHostFileCompressApprovalPayload(props.nodeId, {
        source_paths: sourcePathsForCompress.value,
        archive_path: archivePath.value,
        overwrite: overwrite.value,
      });
    case HOST_FILE_OP_KIND.EXTRACT:
      if (!props.targetEntry) return null;
      return buildHostFileExtractApprovalPayload(props.nodeId, {
        archive_path: props.targetEntry.path,
        destination_dir: extractDestDir.value,
        overwrite: overwrite.value,
      });
  }
});

const needsTicket = computed(() => {
  if (auth.canBypassFourEyes) return false;
  return !APPROVAL_UUID_REGEX.test(approvalId.value.trim());
});

const canSubmit = computed(() => !busy.value && !validationError.value && !needsTicket.value);

async function refreshNewFileSha(): Promise<void> {
  const myEpoch = ++shaEpoch;
  const digest = await sha256HexBytes(newFileInitialContent.value);
  if (myEpoch === shaEpoch) {
    newFileSha256.value = digest;
  }
}

function cancelStepUpIfWaiting(): void {
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
}

function handleClose(): void {
  if (busy.value) return;
  opController?.abort();
  opController = null;
  cancelStepUpIfWaiting();
  emit('close');
}

async function handleSubmit(): Promise<void> {
  if (!canSubmit.value || !props.op || !props.nodeId) return;
  busy.value = true;
  errorMessage.value = null;
  opController?.abort();
  const ctrl = new AbortController();
  opController = ctrl;

  try {
    awaitingStepUp = true;
    let stepUpToken: string | null = null;
    try {
      stepUpToken = await app.requestStepUp({
        actionSummary: `${modalTitle.value}: ${approvalTargetLabel.value} on ${props.hostname}`,
        resourceId: props.nodeId,
        action: ACTION_HOST_FILE_MUTATE,
        targetId: props.nodeId,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stepUpToken || ctrl.signal.aborted) return;

    const opts = {
      stepUpToken,
      approvalRequestId: approvalId.value.trim() || undefined,
      signal: ctrl.signal,
    };

    switch (props.op) {
      case HOST_FILE_OP_KIND.NEW_FILE: {
        const res = await writeHostFileContent(
          props.nodeId,
          {
            path: newFileFullPath.value,
            content_utf8: newFileInitialContent.value,
            create_backup: false,
          },
          opts,
        );
        emit('created-file', res.data.path);
        emit('completed', `Created ${res.data.path} — opened in CodeEditor.`);
        return;
      }
      case HOST_FILE_OP_KIND.MOVE: {
        if (!props.targetEntry) return;
        const res = await moveHostPath(
          props.nodeId,
          {
            src_path: props.targetEntry.path,
            dst_path: dstPath.value,
            overwrite: overwrite.value,
          },
          opts,
        );
        emit('completed', `Moved ${res.data.src_path} → ${res.data.dst_path}.`);
        return;
      }
      case HOST_FILE_OP_KIND.COPY: {
        if (!props.targetEntry) return;
        const res = await copyHostPath(
          props.nodeId,
          {
            src_path: props.targetEntry.path,
            dst_path: dstPath.value,
            recursive: recursive.value,
            overwrite: overwrite.value,
          },
          opts,
        );
        emit(
          'completed',
          `Copied ${res.data.src_path} → ${res.data.dst_path} (${res.data.entries_copied} entries).`,
        );
        return;
      }
      case HOST_FILE_OP_KIND.CHMOD: {
        if (!props.targetEntry || parsedChmodMode.value === null) return;
        const res = await chmodHostPath(
          props.nodeId,
          {
            path: props.targetEntry.path,
            mode: parsedChmodMode.value,
          },
          opts,
        );
        emit('completed', `Updated permissions on ${res.data.path} to ${res.data.mode_octal}.`);
        return;
      }
      case HOST_FILE_OP_KIND.COMPRESS: {
        const res = await compressHostPaths(
          props.nodeId,
          {
            source_paths: sourcePathsForCompress.value,
            archive_path: archivePath.value,
            overwrite: overwrite.value,
          },
          opts,
        );
        emit(
          'completed',
          `Created ${res.data.archive_path} (${res.data.entries_archived} entries archived).`,
        );
        return;
      }
      case HOST_FILE_OP_KIND.EXTRACT: {
        if (!props.targetEntry) return;
        const res = await extractHostArchive(
          props.nodeId,
          {
            archive_path: props.targetEntry.path,
            destination_dir: extractDestDir.value,
            overwrite: overwrite.value,
          },
          opts,
        );
        emit(
          'completed',
          `Extracted ${res.data.entries_extracted} entries into ${res.data.destination_dir}.`,
        );
        return;
      }
    }
  } catch (err) {
    if (isAbortError(err)) return;
    errorMessage.value = err instanceof Error ? err.message : 'Host file operation failed.';
  } finally {
    if (opController === ctrl) {
      opController = null;
      busy.value = false;
    }
  }
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && isOpen.value && !busy.value && !app.stepUpPrompt) {
    event.preventDefault();
    handleClose();
  }
}

watch(newFileInitialContent, () => {
  void refreshNewFileSha();
});

watch(
  () => [props.op, props.targetEntry?.path ?? '', props.currentPath] as const,
  ([nextOp]) => {
    errorMessage.value = null;
    approvalId.value = '';
    overwrite.value = false;
    if (nextOp) {
      window.addEventListener('keydown', onKeydown);
      if (nextOp === HOST_FILE_OP_KIND.NEW_FILE) {
        newFileName.value = '';
        newFileInitialContent.value = '';
        void refreshNewFileSha();
      } else if (nextOp === HOST_FILE_OP_KIND.MOVE && props.targetEntry) {
        dstPath.value = props.targetEntry.path;
      } else if (nextOp === HOST_FILE_OP_KIND.COPY && props.targetEntry) {
        dstPath.value = `${props.targetEntry.path}.copy`;
        recursive.value = props.targetEntry.kind === HOST_FILE_ENTRY_KIND.DIR;
      } else if (nextOp === HOST_FILE_OP_KIND.CHMOD && props.targetEntry) {
        const currentMode = props.targetEntry.mode & 0o7777;
        chmodOctalInput.value = formatOctalMode(currentMode >= 0o0600 ? currentMode : 0o0644);
      } else if (nextOp === HOST_FILE_OP_KIND.COMPRESS) {
        const baseName = props.targetEntry ? `${props.targetEntry.name}.tar.gz` : 'archive.tar.gz';
        archivePath.value = joinHostPath(props.currentPath, baseName);
      } else if (nextOp === HOST_FILE_OP_KIND.EXTRACT) {
        extractDestDir.value = props.currentPath;
      }
    } else {
      window.removeEventListener('keydown', onKeydown);
      opController?.abort();
      cancelStepUpIfWaiting();
    }
  },
  { immediate: true },
);

watch(
  () => auth.workspaceId,
  () => {
    opController?.abort();
    cancelStepUpIfWaiting();
  },
);

onUnmounted(() => {
  window.removeEventListener('keydown', onKeydown);
  opController?.abort();
  cancelStepUpIfWaiting();
});
</script>

<template>
  <Teleport to="body">
    <div
      v-if="isOpen"
      class="modal-backdrop z-100"
      data-testid="host-file-ops-modal"
      @click.self="handleClose"
    >
      <section class="modal-dialog fm-ops-dialog" role="dialog" aria-modal="true" :aria-labelledby="titleId">
        <header class="modal-head">
          <h2 :id="titleId" class="modal-title">{{ modalTitle }}</h2>
          <button
            type="button"
            class="btn btn-ghost icon-btn"
            aria-label="Close operation modal"
            :disabled="busy"
            @click="handleClose"
          >
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <div v-if="errorMessage" class="alert-banner" role="alert" data-testid="file-ops-error">
          <BaseIcon name="alert-circle" :size="15" />
          <span>{{ errorMessage }}</span>
        </div>

        <template v-if="op === HOST_FILE_OP_KIND.NEW_FILE">
          <div class="field-group">
            <label class="field-label">File Name (inside <code class="font-mono">{{ currentPath }}</code>)</label>
            <input
              v-model="newFileName"
              type="text"
              class="input font-mono"
              placeholder="app.yaml"
              data-testid="file-ops-new-name-input"
              :disabled="busy"
            />
          </div>
          <div class="field-group">
            <label class="field-label">Initial Content (optional — opens immediately in CodeEditor)</label>
            <textarea
              v-model="newFileInitialContent"
              class="input font-mono fm-initial-textarea"
              rows="4"
              placeholder="# Leave empty to create a blank file"
              data-testid="file-ops-new-content-input"
              :disabled="busy"
            />
          </div>
        </template>

        <template v-else-if="op === HOST_FILE_OP_KIND.MOVE || op === HOST_FILE_OP_KIND.COPY">
          <div class="field-group">
            <label class="field-label">Source Path</label>
            <input
              :value="targetEntry?.path ?? ''"
              type="text"
              class="input font-mono"
              readonly
              data-testid="file-ops-src-path"
            />
          </div>
          <div class="field-group">
            <label class="field-label">Destination Absolute Path</label>
            <input
              v-model="dstPath"
              type="text"
              class="input font-mono"
              data-testid="file-ops-dst-path-input"
              :disabled="busy"
            />
          </div>
          <label
            v-if="op === HOST_FILE_OP_KIND.COPY && targetEntry?.kind === HOST_FILE_ENTRY_KIND.DIR"
            class="check-row"
          >
            <input
              v-model="recursive"
              type="checkbox"
              class="ui-switch"
              data-testid="file-ops-recursive-toggle"
              :disabled="busy"
            />
            <span>Copy directory contents recursively</span>
          </label>
          <label class="check-row">
            <input
              v-model="overwrite"
              type="checkbox"
              class="ui-switch"
              data-testid="file-ops-overwrite-toggle"
              :disabled="busy"
            />
            <span>Overwrite destination if it already exists</span>
          </label>
        </template>

        <template v-else-if="op === HOST_FILE_OP_KIND.CHMOD">
          <p class="sub-copy font-mono">Target: {{ targetEntry?.path }}</p>
          <div class="field-group">
            <label class="field-label">Octal Mode (allowed: 0600..0775 — Admin + Step-Up)</label>
            <input
              v-model="chmodOctalInput"
              type="text"
              class="input font-mono"
              placeholder="0644"
              data-testid="file-ops-chmod-input"
              :disabled="busy"
            />
          </div>
          <div class="chmod-presets">
            <button
              v-for="preset in CHMOD_PRESETS"
              :key="preset.mode"
              type="button"
              class="btn btn-ghost btn-xs font-mono"
              :class="{ 'is-preset-active': parsedChmodMode === preset.mode }"
              :disabled="busy"
              @click="applyPresetMode(preset.mode)"
            >
              {{ preset.label }}
            </button>
          </div>
          <div class="chmod-matrix" data-testid="file-ops-chmod-matrix">
            <div class="chmod-head">Scope</div>
            <div class="chmod-head">Read (4)</div>
            <div class="chmod-head">Write (2)</div>
            <div class="chmod-head">Exec (1)</div>

            <div class="chmod-scope">Owner</div>
            <label class="chmod-cell"><input type="checkbox" :checked="hasPermBit(0o400)" :disabled="busy" @change="togglePermBit(0o400)" /></label>
            <label class="chmod-cell"><input type="checkbox" :checked="hasPermBit(0o200)" :disabled="busy" @change="togglePermBit(0o200)" /></label>
            <label class="chmod-cell"><input type="checkbox" :checked="hasPermBit(0o100)" :disabled="busy" @change="togglePermBit(0o100)" /></label>

            <div class="chmod-scope">Group</div>
            <label class="chmod-cell"><input type="checkbox" :checked="hasPermBit(0o040)" :disabled="busy" @change="togglePermBit(0o040)" /></label>
            <label class="chmod-cell"><input type="checkbox" :checked="hasPermBit(0o020)" :disabled="busy" @change="togglePermBit(0o020)" /></label>
            <label class="chmod-cell"><input type="checkbox" :checked="hasPermBit(0o010)" :disabled="busy" @change="togglePermBit(0o010)" /></label>

            <div class="chmod-scope">Other</div>
            <label class="chmod-cell"><input type="checkbox" :checked="hasPermBit(0o004)" :disabled="busy" @change="togglePermBit(0o004)" /></label>
            <label class="chmod-cell"><input type="checkbox" :checked="hasPermBit(0o002)" :disabled="busy" data-testid="file-ops-chmod-other-w" @change="togglePermBit(0o002)" /></label>
            <label class="chmod-cell"><input type="checkbox" :checked="hasPermBit(0o001)" :disabled="busy" @change="togglePermBit(0o001)" /></label>
          </div>
        </template>

        <template v-else-if="op === HOST_FILE_OP_KIND.COMPRESS">
          <div class="field-group">
            <label class="field-label">Selected Sources ({{ sourcePathsForCompress.length }})</label>
            <ul class="source-list font-mono">
              <li v-for="src in sourcePathsForCompress" :key="src">{{ src }}</li>
            </ul>
          </div>
          <div class="field-group">
            <label class="field-label">Destination Archive Path (<code>.tar.gz</code> or <code>.tgz</code>)</label>
            <input
              v-model="archivePath"
              type="text"
              class="input font-mono"
              data-testid="file-ops-archive-path-input"
              :disabled="busy"
            />
          </div>
          <label class="check-row">
            <input
              v-model="overwrite"
              type="checkbox"
              class="ui-switch"
              data-testid="file-ops-overwrite-toggle"
              :disabled="busy"
            />
            <span>Overwrite archive if it already exists</span>
          </label>
        </template>

        <template v-else-if="op === HOST_FILE_OP_KIND.EXTRACT">
          <div class="field-group">
            <label class="field-label">Archive Source</label>
            <input
              :value="targetEntry?.path ?? ''"
              type="text"
              class="input font-mono"
              readonly
              data-testid="file-ops-extract-src"
            />
          </div>
          <div class="field-group">
            <label class="field-label">Destination Directory</label>
            <input
              v-model="extractDestDir"
              type="text"
              class="input font-mono"
              data-testid="file-ops-extract-dest-input"
              :disabled="busy"
            />
          </div>
          <label class="check-row">
            <input
              v-model="overwrite"
              type="checkbox"
              class="ui-switch"
              data-testid="file-ops-overwrite-toggle"
              :disabled="busy"
            />
            <span>Overwrite existing files during extraction</span>
          </label>
        </template>

        <div v-if="validationError" class="validation-note" role="alert" data-testid="file-ops-validation-error">
          <BaseIcon name="alert-triangle" :size="14" />
          <span>{{ validationError }}</span>
        </div>

        <FourEyesApprovalBar
          v-model="approvalId"
          :action-kind="ACTION_HOST_FILE_MUTATE"
          :target-id="nodeId"
          :target-label="approvalTargetLabel"
          :payload="approvalPayload"
          :mandatory="true"
          :disabled="busy"
        />

        <footer class="modal-actions">
          <button type="button" class="btn btn-secondary" :disabled="busy" @click="handleClose">Cancel</button>
          <button
            type="button"
            class="btn btn-primary"
            data-testid="file-ops-submit-btn"
            :disabled="!canSubmit"
            @click="handleSubmit"
          >
            <span v-if="busy" class="spinner" aria-hidden="true" />
            <span>{{ busy ? 'Applying...' : 'Confirm' }}</span>
          </button>
        </footer>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.fm-ops-dialog { width: min(560px, 95vw); max-height: 90vh; overflow-y: auto; display: flex; flex-direction: column; gap: 12px; }
.modal-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; }
.modal-actions { display: flex; justify-content: flex-end; gap: 8px; padding-top: 8px; border-top: 1px solid var(--color-border-subtle); }
.sub-copy { font-size: 11px; color: var(--text-muted); word-break: break-all; }
.fm-initial-textarea { resize: vertical; min-height: 90px; }
.check-row { display: inline-flex; align-items: center; gap: 8px; font-size: var(--text-body-sm); color: var(--text-primary); cursor: pointer; }
.chmod-presets { display: flex; flex-wrap: wrap; gap: 6px; }
.is-preset-active { background: var(--color-surface-active); color: var(--color-primary); border-color: var(--border-interactive-hover); }
.chmod-matrix { display: grid; grid-template-columns: 90px repeat(3, minmax(0, 1fr)); gap: 6px; padding: 10px 12px; border-radius: var(--rounded-md); border: 1px solid var(--color-border-subtle); background: var(--surface-1); align-items: center; }
.chmod-head { font-size: 11px; font-weight: 600; color: var(--text-muted); text-align: center; }
.chmod-head:first-child { text-align: left; }
.chmod-scope { font-size: 12px; font-weight: 600; color: var(--text-primary); }
.chmod-cell { display: flex; justify-content: center; align-items: center; cursor: pointer; }
.source-list { margin: 0; padding: 8px 12px; list-style: none; max-height: 120px; overflow-y: auto; border-radius: var(--rounded-md); border: 1px solid var(--color-border-subtle); background: var(--surface-1); font-size: 11px; color: var(--text-secondary); display: flex; flex-direction: column; gap: 4px; }
.validation-note { display: flex; align-items: center; gap: 8px; padding: 8px 10px; border-radius: var(--rounded-md); background: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border); color: var(--color-status-warning); font-size: var(--text-caption); }
</style>
