<script lang="ts">
export const UPLOAD_ITEM_STATUS = {
  QUEUED: 'queued',
  UPLOADING: 'uploading',
  DONE: 'done',
  ERROR: 'error',
  CANCELLED: 'cancelled',
} as const;

export type UploadItemStatus = (typeof UPLOAD_ITEM_STATUS)[keyof typeof UPLOAD_ITEM_STATUS];

export interface UploadQueueItem {
  id: string;
  file: File;
  targetPath: string;
  status: UploadItemStatus;
  progressPct: number;
  error: string | null;
}
</script>

<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import {
  ACTION_HOST_FILE_MUTATE,
  MAX_HOST_FILE_TRANSFER_BYTES,
  joinHostPath,
  uploadHostFile,
} from '@/api/hostFiles';
import { sanitizeStepUpToken } from '@/api/dockerOps';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import { formatBytes, isAbortError } from '@/utils/format';

const MAX_QUEUE_FILES = 20;

const props = defineProps<{
  nodeId: string;
  hostname: string;
  currentPath: string;
  workspaceId: string;
}>();

const emit = defineEmits<{
  'batch-complete': [uploadedCount: number];
}>();

const app = useAppStore();
const auth = useAuthStore();
const multiInputRef = ref<HTMLInputElement | null>(null);
const isDragActive = ref(false);
const createBackup = ref(true);
const running = ref(false);
const queueError = ref<string | null>(null);
const items = ref<UploadQueueItem[]>([]);

let activeItemId: string | null = null;
let activeController: AbortController | null = null;
let awaitingStepUp = false;
let batchCancelled = false;
let itemSeq = 0;

const pendingCount = computed(
  () => items.value.filter((item) => item.status === UPLOAD_ITEM_STATUS.QUEUED).length,
);
const completedCount = computed(
  () => items.value.filter((item) => item.status === UPLOAD_ITEM_STATUS.DONE).length,
);

function enqueueFiles(incoming: FileList | File[]): void {
  queueError.value = null;
  const list = Array.from(incoming);
  if (list.length === 0) return;

  const remainingSlots = MAX_QUEUE_FILES - items.value.length;
  if (remainingSlots <= 0) {
    queueError.value = `Upload queue is capped at ${MAX_QUEUE_FILES} files. Clear finished entries first.`;
    return;
  }

  const accepted = list.slice(0, remainingSlots);
  if (list.length > remainingSlots) {
    queueError.value = `Only the first ${remainingSlots} file(s) were queued (max ${MAX_QUEUE_FILES}).`;
  }

  for (const file of accepted) {
    itemSeq += 1;
    const tooLarge = file.size > MAX_HOST_FILE_TRANSFER_BYTES;
    items.value.push({
      id: `up-${itemSeq}`,
      file,
      targetPath: joinHostPath(props.currentPath, file.name),
      status: tooLarge ? UPLOAD_ITEM_STATUS.ERROR : UPLOAD_ITEM_STATUS.QUEUED,
      progressPct: 0,
      error: tooLarge
        ? `Exceeds ${formatBytes(MAX_HOST_FILE_TRANSFER_BYTES)} transfer limit.`
        : null,
    });
  }
}

function handleFileInput(event: Event): void {
  const input = event.target as HTMLInputElement;
  if (input.files && input.files.length > 0) {
    enqueueFiles(input.files);
  }
  input.value = '';
}

function handleDragOver(event: DragEvent): void {
  event.preventDefault();
  isDragActive.value = true;
}

function handleDragLeave(): void {
  isDragActive.value = false;
}

function handleDrop(event: DragEvent): void {
  event.preventDefault();
  isDragActive.value = false;
  if (event.dataTransfer?.files && event.dataTransfer.files.length > 0) {
    enqueueFiles(event.dataTransfer.files);
  }
}

function cancelItem(itemId: string): void {
  const target = items.value.find((item) => item.id === itemId);
  if (!target) return;
  if (activeItemId === itemId) {
    activeController?.abort();
  }
  if (target.status === UPLOAD_ITEM_STATUS.QUEUED || target.status === UPLOAD_ITEM_STATUS.UPLOADING) {
    target.status = UPLOAD_ITEM_STATUS.CANCELLED;
    target.error = 'Cancelled by user.';
  }
}

function removeItem(itemId: string): void {
  if (activeItemId === itemId) {
    cancelItem(itemId);
  }
  items.value = items.value.filter((item) => item.id !== itemId);
}

function cancelAll(): void {
  batchCancelled = true;
  activeController?.abort();
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
  for (const item of items.value) {
    if (item.status === UPLOAD_ITEM_STATUS.QUEUED || item.status === UPLOAD_ITEM_STATUS.UPLOADING) {
      item.status = UPLOAD_ITEM_STATUS.CANCELLED;
      item.error = 'Cancelled by user.';
    }
  }
}

function clearFinished(): void {
  items.value = items.value.filter(
    (item) =>
      item.status === UPLOAD_ITEM_STATUS.QUEUED || item.status === UPLOAD_ITEM_STATUS.UPLOADING,
  );
}

async function startQueue(): Promise<void> {
  if (running.value || pendingCount.value === 0 || !props.nodeId) return;
  if (!auth.canBypassFourEyes) {
    queueError.value =
      'Team 4-Eyes mode requires single-file upload approval tickets. Use the single-file Upload button above.';
    return;
  }

  running.value = true;
  batchCancelled = false;
  queueError.value = null;
  let uploadedNow = 0;

  try {
    for (const item of items.value) {
      if (batchCancelled) break;
      if (item.status !== UPLOAD_ITEM_STATUS.QUEUED) continue;

      let stepUpToken: string | undefined;
      if (!auth.canUseSoloStepUp) {
        awaitingStepUp = true;
        try {
          const requested = await app.requestStepUp({
            actionSummary: `Upload ${item.file.name} to ${props.hostname}:${props.currentPath}`,
            resourceId: props.nodeId,
            action: ACTION_HOST_FILE_MUTATE,
            targetId: props.nodeId,
          });
          if (!requested || batchCancelled) {
            item.status = UPLOAD_ITEM_STATUS.CANCELLED;
            item.error = 'Step-up authentication cancelled.';
            break;
          }
          stepUpToken = sanitizeStepUpToken(requested);
        } finally {
          awaitingStepUp = false;
        }
      }

      const ctrl = new AbortController();
      activeItemId = item.id;
      activeController = ctrl;
      item.status = UPLOAD_ITEM_STATUS.UPLOADING;
      item.progressPct = 25;
      item.error = null;

      try {
        const buffer = await item.file.arrayBuffer();
        if (ctrl.signal.aborted) {
          item.status = UPLOAD_ITEM_STATUS.CANCELLED;
          continue;
        }
        item.progressPct = 60;
        await uploadHostFile(props.nodeId, item.targetPath, buffer, {
          createBackup: createBackup.value,
          ...(stepUpToken ? { stepUpToken } : {}),
          signal: ctrl.signal,
        });
        item.status = UPLOAD_ITEM_STATUS.DONE;
        item.progressPct = 100;
        uploadedNow += 1;
      } catch (err) {
        if (isAbortError(err) || ctrl.signal.aborted) {
          item.status = UPLOAD_ITEM_STATUS.CANCELLED;
          item.error = 'Cancelled by user.';
        } else {
          item.status = UPLOAD_ITEM_STATUS.ERROR;
          item.error = err instanceof Error ? err.message : 'Upload failed.';
        }
      } finally {
        if (activeController === ctrl) {
          activeController = null;
          activeItemId = null;
        }
      }
    }

    if (uploadedNow > 0) {
      emit('batch-complete', uploadedNow);
    }
  } finally {
    running.value = false;
  }
}

watch(
  () => [props.nodeId, props.workspaceId] as const,
  () => {
    cancelAll();
    items.value = [];
    queueError.value = null;
  },
);

onUnmounted(() => {
  cancelAll();
});

defineExpose({ enqueueFiles });
</script>

<template>
  <section class="card upload-queue-card" data-testid="host-file-upload-queue">
    <div
      class="dropzone"
      :class="{ 'is-drag-active': isDragActive }"
      data-testid="files-dropzone"
      @dragenter="handleDragOver"
      @dragover="handleDragOver"
      @dragleave="handleDragLeave"
      @drop="handleDrop"
    >
      <div class="dropzone-copy">
        <BaseIcon name="lucide:upload" :size="16" />
        <span>
          Drag &amp; drop multiple files here to upload into <code class="font-mono">{{ currentPath }}</code>
          (max {{ formatBytes(MAX_HOST_FILE_TRANSFER_BYTES) }} each)
        </span>
      </div>
      <div class="dropzone-actions">
        <label class="backup-inline">
          <input v-model="createBackup" type="checkbox" class="ui-switch" :disabled="running" />
          <span><code>.bak</code></span>
        </label>
        <button
          type="button"
          class="btn btn-secondary btn-xs"
          data-testid="files-multi-upload-pick-btn"
          :disabled="!nodeId || running"
          @click="multiInputRef?.click()"
        >
          Select Files
        </button>
        <input
          ref="multiInputRef"
          type="file"
          multiple
          class="sr-only"
          data-testid="files-multi-upload-input"
          aria-label="Select multiple files to upload"
          @change="handleFileInput"
        />
      </div>
    </div>

    <div v-if="queueError" class="alert-banner" role="alert" data-testid="files-upload-queue-error">
      <BaseIcon name="alert-circle" :size="15" />
      <span>{{ queueError }}</span>
    </div>

    <div v-if="items.length > 0" class="queue-body">
      <div class="queue-bar">
        <span class="queue-summary font-mono">
          {{ completedCount }}/{{ items.length }} uploaded · {{ pendingCount }} queued
        </span>
        <div class="queue-bar-actions">
          <button
            v-if="running"
            type="button"
            class="btn btn-danger btn-xs"
            data-testid="files-upload-cancel-all-btn"
            @click="cancelAll"
          >
            Cancel All
          </button>
          <button
            v-else
            type="button"
            class="btn btn-primary btn-xs"
            data-testid="files-upload-start-queue-btn"
            :disabled="pendingCount === 0 || !nodeId"
            @click="startQueue"
          >
            Upload {{ pendingCount }} Queued
          </button>
          <button
            type="button"
            class="btn btn-ghost btn-xs"
            :disabled="running"
            @click="clearFinished"
          >
            Clear Done
          </button>
        </div>
      </div>

      <ul class="queue-list">
        <li
          v-for="item in items"
          :key="item.id"
          class="queue-row"
          data-testid="files-upload-queue-item"
        >
          <div class="queue-item-main">
            <div class="queue-item-head">
              <span class="font-mono queue-item-name">{{ item.file.name }}</span>
              <span class="font-mono queue-item-size">{{ formatBytes(item.file.size) }}</span>
              <span
                class="badge font-mono"
                :class="
                  item.status === UPLOAD_ITEM_STATUS.DONE
                    ? 'badge-agent'
                    : item.status === UPLOAD_ITEM_STATUS.ERROR
                      ? 'badge-rose'
                      : item.status === UPLOAD_ITEM_STATUS.UPLOADING
                        ? 'badge-sky'
                        : 'badge-neutral'
                "
              >
                {{ item.status }}
              </span>
            </div>
            <div class="meter-track" role="progressbar" :aria-valuenow="item.progressPct" aria-valuemin="0" aria-valuemax="100">
              <div class="meter-fill" :style="{ width: `${item.progressPct}%` }" />
            </div>
            <span v-if="item.error" class="queue-item-error">{{ item.error }}</span>
          </div>
          <button
            v-if="item.status === UPLOAD_ITEM_STATUS.QUEUED || item.status === UPLOAD_ITEM_STATUS.UPLOADING"
            type="button"
            class="btn btn-ghost btn-xs"
            data-testid="files-upload-item-cancel-btn"
            @click="cancelItem(item.id)"
          >
            Cancel
          </button>
          <button
            v-else
            type="button"
            class="btn btn-ghost btn-xs"
            aria-label="Remove item"
            @click="removeItem(item.id)"
          >
            <BaseIcon name="x" :size="13" />
          </button>
        </li>
      </ul>
    </div>
  </section>
</template>

<style scoped>
.upload-queue-card { display: flex; flex-direction: column; gap: 10px; padding: 12px 14px; }
.dropzone { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; padding: 10px 12px; border: 1px dashed var(--border-interactive); border-radius: var(--rounded-md); background: var(--surface-1); transition: border-color 140ms ease, background-color 140ms ease; }
.dropzone.is-drag-active { border-color: var(--color-primary); background: var(--color-surface-active); }
.dropzone-copy { display: flex; align-items: center; gap: 8px; font-size: var(--text-caption); color: var(--text-secondary); }
.dropzone-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.backup-inline { display: inline-flex; align-items: center; gap: 6px; font-size: 11px; color: var(--text-muted); cursor: pointer; }
.queue-body { display: flex; flex-direction: column; gap: 8px; }
.queue-bar { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.queue-summary { font-size: 11px; color: var(--text-muted); }
.queue-bar-actions { display: flex; align-items: center; gap: 8px; }
.queue-list { margin: 0; padding: 0; list-style: none; display: flex; flex-direction: column; gap: 6px; max-height: 220px; overflow-y: auto; }
.queue-row { display: flex; align-items: center; justify-content: space-between; gap: 10px; padding: 8px 10px; border-radius: var(--rounded-sm); border: 1px solid var(--color-border-subtle); background: var(--surface-1); }
.queue-item-main { display: flex; flex-direction: column; gap: 4px; flex: 1; min-width: 0; }
.queue-item-head { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.queue-item-name { font-size: 12px; color: var(--text-primary); word-break: break-all; }
.queue-item-size { font-size: 11px; color: var(--text-muted); }
.meter-track { width: 100%; height: 6px; border-radius: 999px; background: var(--bg-meter-track); overflow: hidden; }
.meter-fill { height: 100%; border-radius: 999px; background: var(--fill-meter-sky); transition: width 160ms ease; }
.queue-item-error { font-size: 11px; color: var(--color-status-offline); }
</style>
