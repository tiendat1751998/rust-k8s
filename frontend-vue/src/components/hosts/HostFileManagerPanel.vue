<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { APPROVAL_UUID_REGEX } from '@/api/approvals';
import {
  ACTION_HOST_FILE_MUTATE,
  DEFAULT_HOST_FILES_PATH,
  HOST_FILE_ENTRY_KIND,
  MAX_HOST_FILE_TRANSFER_BYTES,
  QUICK_ROOT_PATHS,
  buildHostFileDeleteApprovalPayload,
  buildHostFileMkdirApprovalPayload,
  buildHostFileUploadApprovalPayload,
  createHostDir,
  deleteHostPath,
  downloadHostFile,
  isSupportedArchivePath,
  joinHostPath,
  listHostDir,
  normalizeHostPath,
  parentHostPath,
  sha256HexBytes,
  splitPathBreadcrumbs,
  uploadHostFile,
  validateHostFilePathClient,
  type HostDirListing,
  type HostFileEntryDto,
  type HostFileSearchHit,
} from '@/api/hostFiles';
import type { HostSummaryDto } from '@/api/hosts';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import HostFileEditorModal from '@/components/hosts/HostFileEditorModal.vue';
import HostFileOpsModal, {
  HOST_FILE_OP_KIND,
  type HostFileOpKind,
} from '@/components/hosts/HostFileOpsModal.vue';
import HostFileSearchPanel from '@/components/hosts/HostFileSearchPanel.vue';
import HostFileUploadQueue from '@/components/hosts/HostFileUploadQueue.vue';
import { formatBytes, formatRelativeTime, isAbortError } from '@/utils/format';

const HOST_STATUS = {
  ONLINE: 'online',
} as const;

const props = defineProps<{
  hosts: HostSummaryDto[];
  isAdmin: boolean;
  initialNodeId?: string;
  workspaceId: string;
}>();

const route = useRoute();
const router = useRouter();
const app = useAppStore();
const auth = useAuthStore();
const uid = useId();
const hostSelectId = `fm-host-${uid}`;
const pathInputId = `fm-path-${uid}`;
const mkdirInputId = `fm-mkdir-${uid}`;
const uploadBakId = `fm-upbak-${uid}`;

const selectedNodeId = ref('');
const currentPath = ref(DEFAULT_HOST_FILES_PATH);
const pathDraft = ref(DEFAULT_HOST_FILES_PATH);
const searchFilter = ref('');
const loading = ref(false);
const busy = ref(false);
const errorMessage = ref<string | null>(null);
const subDialogError = ref<string | null>(null);
const actionNotice = ref<string | null>(null);
const listing = ref<HostDirListing | null>(null);
const editingFilePath = ref<string | null>(null);
const editingFileSizeBytes = ref<number | null>(null);
const uploadInputRef = ref<HTMLInputElement | null>(null);

const mkdirOpen = ref(false);
const mkdirName = ref('');
const mkdirApprovalId = ref('');

const deleteTarget = ref<HostFileEntryDto | null>(null);
const deleteRecursive = ref(false);
const deleteApprovalId = ref('');

const uploadFile = ref<File | null>(null);
const uploadSha256 = ref<string | null>(null);
const uploadCreateBackup = ref(true);
const uploadApprovalId = ref('');

const searchPanelOpen = ref(false);
const selectedPaths = ref<string[]>([]);
const activeFileOp = ref<HostFileOpKind | null>(null);
const fileOpTarget = ref<HostFileEntryDto | null>(null);

let dirController: AbortController | null = null;
let opController: AbortController | null = null;
let dirEpoch = 0;
let uploadShaEpoch = 0;
let awaitingStepUp = false;

const selectedHost = computed<HostSummaryDto | null>(
  () => props.hosts.find((h) => h.id === selectedNodeId.value) ?? null,
);

const breadcrumbs = computed(() => splitPathBreadcrumbs(currentPath.value));

const filteredEntries = computed<HostFileEntryDto[]>(() => {
  const rows = listing.value?.entries ?? [];
  const q = searchFilter.value.trim().toLowerCase();
  return q ? rows.filter((e) => e.name.toLowerCase().includes(q)) : rows;
});

const mkdirFullPath = computed(() =>
  mkdirName.value.trim() ? joinHostPath(currentPath.value, mkdirName.value.trim()) : '',
);
const mkdirPayload = computed(() =>
  selectedNodeId.value && mkdirFullPath.value
    ? buildHostFileMkdirApprovalPayload(selectedNodeId.value, mkdirFullPath.value, null)
    : null,
);

const deletePayload = computed(() =>
  selectedNodeId.value && deleteTarget.value
    ? buildHostFileDeleteApprovalPayload(
        selectedNodeId.value,
        deleteTarget.value.path,
        deleteRecursive.value,
      )
    : null,
);

const uploadTargetPath = computed(() =>
  uploadFile.value ? joinHostPath(currentPath.value, uploadFile.value.name) : '',
);
const uploadPayload = computed(() =>
  selectedNodeId.value && uploadTargetPath.value && uploadSha256.value
    ? buildHostFileUploadApprovalPayload({
        nodeId: selectedNodeId.value,
        path: uploadTargetPath.value,
        contentSha256: uploadSha256.value,
        expectedSha256: null,
        createBackup: uploadCreateBackup.value,
        mode: null,
      })
    : null,
);

function needsTicket(approvalId: string): boolean {
  if (auth.canBypassFourEyes) return false;
  return !APPROVAL_UUID_REGEX.test(approvalId.trim());
}

function cancelPendingStepUp(): void {
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
}

function syncUrlQuery(nodeId: string, path: string): void {
  if (route.path !== '/hosts' || route.query.tab !== 'files') return;
  if (route.query.node === nodeId && route.query.path === path) return;
  void router.replace({
    query: { ...route.query, tab: 'files', node: nodeId || undefined, path },
  });
}

function pickInitialNode(): void {
  const qNode = typeof route.query.node === 'string' ? route.query.node.trim() : '';
  if (qNode && props.hosts.some((h) => h.id === qNode)) {
    selectedNodeId.value = qNode;
    return;
  }
  const initNode = props.initialNodeId?.trim() ?? '';
  if (initNode && props.hosts.some((h) => h.id === initNode)) {
    selectedNodeId.value = initNode;
    return;
  }
  if (selectedNodeId.value && props.hosts.some((h) => h.id === selectedNodeId.value)) {
    return;
  }
  const preferred =
    props.hosts.find((h) => h.status === HOST_STATUS.ONLINE && h.file_manager_enabled) ??
    props.hosts.find((h) => h.status === HOST_STATUS.ONLINE) ??
    props.hosts[0];
  selectedNodeId.value = preferred?.id ?? '';
}

async function refreshDir(targetPath?: string): Promise<void> {
  if (!props.isAdmin || !selectedNodeId.value) {
    listing.value = null;
    return;
  }
  const nextPath = normalizeHostPath(targetPath ?? currentPath.value);
  const pathErr = validateHostFilePathClient(nextPath);
  if (pathErr) {
    errorMessage.value = pathErr;
    return;
  }
  currentPath.value = nextPath;
  pathDraft.value = nextPath;
  syncUrlQuery(selectedNodeId.value, nextPath);

  dirEpoch += 1;
  const myEpoch = dirEpoch;
  dirController?.abort();
  const ctrl = new AbortController();
  dirController = ctrl;
  loading.value = true;
  errorMessage.value = null;
  try {
    const res = await listHostDir(selectedNodeId.value, nextPath, ctrl.signal);
    if (myEpoch !== dirEpoch || ctrl.signal.aborted) return;
    listing.value = res.data;
    currentPath.value = res.data.path;
    pathDraft.value = res.data.path;
  } catch (err) {
    if (isAbortError(err) || myEpoch !== dirEpoch) return;
    listing.value = null;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to list host directory.';
  } finally {
    if (myEpoch === dirEpoch) loading.value = false;
  }
}

function navigateToPath(nextPath: string): void {
  searchFilter.value = '';
  void refreshDir(nextPath);
}

function handlePathSubmit(): void {
  navigateToPath(pathDraft.value);
}

function openEntry(entry: HostFileEntryDto): void {
  if (entry.kind === HOST_FILE_ENTRY_KIND.DIR) {
    navigateToPath(entry.path);
  } else {
    editingFileSizeBytes.value = entry.size_bytes;
    editingFilePath.value = entry.path;
  }
}

async function handleDownload(path: string): Promise<void> {
  if (!selectedNodeId.value || busy.value) return;
  busy.value = true;
  errorMessage.value = null;
  opController?.abort();
  const ctrl = new AbortController();
  opController = ctrl;
  try {
    const result = await downloadHostFile(selectedNodeId.value, path, ctrl.signal);
    if (ctrl.signal.aborted) return;
    const objUrl = URL.createObjectURL(result.blob);
    const link = document.createElement('a');
    link.href = objUrl;
    link.download = result.filename ?? path.split('/').pop() ?? 'download.bin';
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(objUrl);
    actionNotice.value = `Downloaded ${link.download}.`;
  } catch (err) {
    if (!isAbortError(err)) {
      errorMessage.value = err instanceof Error ? err.message : 'Failed to download host file.';
    }
  } finally {
    busy.value = false;
  }
}

async function requestFileMutationStepUp(summary: string): Promise<string | null> {
  awaitingStepUp = true;
  try {
    return await app.requestStepUp({
      actionSummary: summary,
      resourceId: selectedNodeId.value,
      action: ACTION_HOST_FILE_MUTATE,
      targetId: selectedNodeId.value,
    });
  } finally {
    awaitingStepUp = false;
  }
}

function openMkdirDialog(): void {
  subDialogError.value = null;
  mkdirName.value = '';
  mkdirApprovalId.value = '';
  mkdirOpen.value = true;
}

function openDeleteDialog(entry: HostFileEntryDto): void {
  subDialogError.value = null;
  deleteTarget.value = entry;
  deleteRecursive.value = false;
  deleteApprovalId.value = '';
}

async function submitMkdir(): Promise<void> {
  if (!selectedNodeId.value || !mkdirFullPath.value || busy.value || needsTicket(mkdirApprovalId.value)) return;
  const pathErr = validateHostFilePathClient(mkdirFullPath.value);
  if (pathErr) {
    subDialogError.value = pathErr;
    return;
  }
  busy.value = true;
  subDialogError.value = null;
  opController?.abort();
  opController = new AbortController();
  try {
    const token = await requestFileMutationStepUp(`Create folder ${mkdirFullPath.value}`);
    if (!token) return;
    await createHostDir(
      selectedNodeId.value,
      { path: mkdirFullPath.value },
      {
        stepUpToken: token,
        approvalRequestId: mkdirApprovalId.value.trim() || undefined,
        signal: opController.signal,
      },
    );
    actionNotice.value = `Created folder ${mkdirFullPath.value}.`;
    mkdirOpen.value = false;
    mkdirName.value = '';
    mkdirApprovalId.value = '';
    subDialogError.value = null;
    await refreshDir();
  } catch (err) {
    if (!isAbortError(err)) {
      subDialogError.value = err instanceof Error ? err.message : 'Failed to create folder.';
    }
  } finally {
    busy.value = false;
  }
}

async function submitDelete(): Promise<void> {
  if (!selectedNodeId.value || !deleteTarget.value || busy.value || needsTicket(deleteApprovalId.value)) return;
  const target = deleteTarget.value;
  busy.value = true;
  subDialogError.value = null;
  opController?.abort();
  opController = new AbortController();
  try {
    const token = await requestFileMutationStepUp(`Delete ${target.path}`);
    if (!token) return;
    await deleteHostPath(selectedNodeId.value, target.path, deleteRecursive.value, {
      stepUpToken: token,
      approvalRequestId: deleteApprovalId.value.trim() || undefined,
      signal: opController.signal,
    });
    actionNotice.value = `Deleted ${target.path}.`;
    deleteTarget.value = null;
    deleteRecursive.value = false;
    deleteApprovalId.value = '';
    subDialogError.value = null;
    await refreshDir();
  } catch (err) {
    if (!isAbortError(err)) {
      subDialogError.value = err instanceof Error ? err.message : 'Failed to delete host path.';
    }
  } finally {
    busy.value = false;
  }
}

async function handleUploadSelected(event: Event): Promise<void> {
  const input = event.target as HTMLInputElement | null;
  const file = input?.files?.[0] ?? null;
  if (input) input.value = '';
  if (!file) return;
  if (file.size > MAX_HOST_FILE_TRANSFER_BYTES) {
    errorMessage.value = `File "${file.name}" (${formatBytes(file.size)}) exceeds the ${formatBytes(MAX_HOST_FILE_TRANSFER_BYTES)} upload limit.`;
    return;
  }
  errorMessage.value = null;
  subDialogError.value = null;
  const myShaEpoch = ++uploadShaEpoch;
  uploadSha256.value = null;
  uploadFile.value = file;
  uploadCreateBackup.value = true;
  uploadApprovalId.value = '';
  const buf = new Uint8Array(await file.arrayBuffer());
  const digest = await sha256HexBytes(buf);
  if (myShaEpoch === uploadShaEpoch && uploadFile.value === file) {
    uploadSha256.value = digest;
  }
}

async function submitUpload(): Promise<void> {
  if (!selectedNodeId.value || !uploadFile.value || busy.value || needsTicket(uploadApprovalId.value)) return;
  const file = uploadFile.value;
  const destPath = uploadTargetPath.value;
  busy.value = true;
  subDialogError.value = null;
  opController?.abort();
  opController = new AbortController();
  try {
    const token = await requestFileMutationStepUp(`Upload ${destPath}`);
    if (!token) return;
    const res = await uploadHostFile(selectedNodeId.value, destPath, file, {
      createBackup: uploadCreateBackup.value,
      stepUpToken: token,
      approvalRequestId: uploadApprovalId.value.trim() || undefined,
      signal: opController.signal,
    });
    actionNotice.value = `Uploaded ${res.data.path} (${formatBytes(res.data.bytes_written)}).`;
    uploadShaEpoch += 1;
    uploadFile.value = null;
    uploadSha256.value = null;
    uploadApprovalId.value = '';
    subDialogError.value = null;
    await refreshDir();
  } catch (err) {
    if (!isAbortError(err)) {
      subDialogError.value = err instanceof Error ? err.message : 'Failed to upload file.';
    }
  } finally {
    busy.value = false;
  }
}

function closeSubDialogs(): void {
  if (busy.value) return;
  uploadShaEpoch += 1;
  mkdirOpen.value = false;
  deleteTarget.value = null;
  uploadFile.value = null;
  uploadSha256.value = null;
  subDialogError.value = null;
  cancelPendingStepUp();
}

function onKeydown(event: KeyboardEvent): void {
  if (
    event.key === 'Escape' &&
    (mkdirOpen.value || Boolean(deleteTarget.value) || Boolean(uploadFile.value)) &&
    !busy.value &&
    !app.stepUpPrompt
  ) {
    event.preventDefault();
    closeSubDialogs();
  }
}

function entryIcon(kind: HostFileEntryDto['kind']): string {
  if (kind === HOST_FILE_ENTRY_KIND.DIR) return 'lucide:folder';
  if (kind === HOST_FILE_ENTRY_KIND.SYMLINK) return 'lucide:link-2';
  return 'file-text';
}

function toggleSelectPath(path: string): void {
  if (selectedPaths.value.includes(path)) {
    selectedPaths.value = selectedPaths.value.filter((p) => p !== path);
  } else {
    selectedPaths.value = [...selectedPaths.value, path];
  }
}

function openFileOp(op: HostFileOpKind, entry: HostFileEntryDto | null = null): void {
  fileOpTarget.value = entry;
  activeFileOp.value = op;
}

function handleFileOpCompleted(notice: string): void {
  activeFileOp.value = null;
  fileOpTarget.value = null;
  selectedPaths.value = [];
  actionNotice.value = notice;
  void refreshDir();
}

function handleCreatedFile(path: string): void {
  editingFileSizeBytes.value = null;
  editingFilePath.value = path;
}

function handleOpenSearchHit(hit: HostFileSearchHit): void {
  if (hit.kind === HOST_FILE_ENTRY_KIND.DIR) {
    navigateToPath(hit.path);
  } else {
    editingFileSizeBytes.value = hit.size_bytes;
    editingFilePath.value = hit.path;
  }
}

function handleBatchUploadComplete(count: number): void {
  actionNotice.value = `Uploaded ${count} file(s) into ${currentPath.value}.`;
  void refreshDir();
}

watch(
  () => props.hosts,
  () => {
    pickInitialNode();
  },
  { immediate: true },
);

watch(
  [() => route.query.node, () => props.initialNodeId],
  ([qNode, initNode]) => {
    const requested =
      (typeof qNode === 'string' ? qNode.trim() : '') || (initNode?.trim() ?? '');
    if (requested && props.hosts.some((h) => h.id === requested) && selectedNodeId.value !== requested) {
      selectedNodeId.value = requested;
    }
  },
);

watch(
  () => route.query.path,
  (qPath, oldPath) => {
    const raw = typeof qPath === 'string' ? qPath.trim() : '';
    const candidate =
      raw && !validateHostFilePathClient(raw) ? normalizeHostPath(raw) : DEFAULT_HOST_FILES_PATH;
    if ((raw || oldPath !== undefined) && candidate !== currentPath.value) {
      currentPath.value = candidate;
      pathDraft.value = candidate;
      if (oldPath !== undefined && selectedNodeId.value && props.isAdmin) {
        void refreshDir(candidate);
      }
    }
  },
  { immediate: true },
);

watch(
  [selectedNodeId, () => props.isAdmin],
  ([nodeId, admin]) => {
    if (nodeId && admin) {
      void refreshDir(currentPath.value);
    }
  },
  { immediate: true },
);

watch(
  () => props.workspaceId,
  () => {
    dirEpoch += 1;
    uploadShaEpoch += 1;
    dirController?.abort();
    dirController = null;
    opController?.abort();
    opController = null;
    loading.value = false;
    cancelPendingStepUp();
    listing.value = null;
    editingFilePath.value = null;
    editingFileSizeBytes.value = null;
    mkdirOpen.value = false;
    deleteTarget.value = null;
    uploadFile.value = null;
    uploadSha256.value = null;
    subDialogError.value = null;
    searchPanelOpen.value = false;
    selectedPaths.value = [];
    activeFileOp.value = null;
    fileOpTarget.value = null;
  },
);

watch(
  () => mkdirOpen.value || Boolean(deleteTarget.value) || Boolean(uploadFile.value),
  (hasDialog) => {
    if (hasDialog) window.addEventListener('keydown', onKeydown);
    else window.removeEventListener('keydown', onKeydown);
  },
);

onUnmounted(() => {
  dirEpoch += 1;
  window.removeEventListener('keydown', onKeydown);
  dirController?.abort();
  opController?.abort();
  cancelPendingStepUp();
});

defineExpose({ refreshDir });
</script>

<template>
  <div class="fm-root" data-testid="host-file-manager-panel">
    <div v-if="!isAdmin" class="card fm-guard-card">
      <BaseIcon name="lock" :size="16" />
      <span>Host File Manager requires Workspace Admin permissions.</span>
    </div>

    <template v-else>
      <div class="card fm-toolbar">
        <div class="fm-host-row">
          <div class="fm-host-picker">
            <label :for="hostSelectId" class="field-label fm-host-label">Target Host</label>
            <select
              :id="hostSelectId"
              v-model="selectedNodeId"
              class="select select-sm font-mono"
              data-testid="files-host-select"
            >
              <option v-if="hosts.length === 0" value="">No hosts enrolled</option>
              <option v-for="h in hosts" :key="h.id" :value="h.id">
                {{ h.hostname }} ({{ h.status }}{{ h.file_manager_enabled ? ' · files enabled' : ' · files disabled' }})
              </option>
            </select>
          </div>
          <div v-if="selectedHost" class="fm-posture-badges">
            <span
              class="badge font-mono"
              :class="selectedHost.file_manager_enabled ? 'badge-agent' : 'badge-amber'"
              data-testid="files-host-posture-badge"
            >
              {{ selectedHost.file_manager_enabled ? 'File Manager Enabled' : 'Disabled on Agent' }}
            </span>
          </div>
          <div class="fm-action-btns">
            <button
              type="button"
              class="btn btn-primary btn-sm"
              data-testid="files-new-file-btn"
              :disabled="!selectedNodeId || busy"
              @click="openFileOp(HOST_FILE_OP_KIND.NEW_FILE)"
            >
              <BaseIcon name="lucide:file-plus" :size="14" />
              <span>New File</span>
            </button>
            <button
              type="button"
              class="btn btn-secondary btn-sm"
              data-testid="files-mkdir-btn"
              :disabled="!selectedNodeId || busy"
              @click="openMkdirDialog"
            >
              <BaseIcon name="plus" :size="14" />
              <span>New Folder</span>
            </button>
            <button
              type="button"
              class="btn btn-secondary btn-sm"
              :class="{ 'is-shortcut-active': searchPanelOpen }"
              data-testid="files-search-toggle-btn"
              :disabled="!selectedNodeId"
              @click="searchPanelOpen = !searchPanelOpen"
            >
              <BaseIcon name="search" :size="14" />
              <span>Search</span>
            </button>
            <button
              v-if="selectedPaths.length > 0"
              type="button"
              class="btn btn-secondary btn-sm"
              data-testid="files-compress-selected-btn"
              :disabled="!selectedNodeId || busy"
              @click="openFileOp(HOST_FILE_OP_KIND.COMPRESS)"
            >
              <BaseIcon name="lucide:archive" :size="14" />
              <span>Compress ({{ selectedPaths.length }})</span>
            </button>
            <button
              type="button"
              class="btn btn-secondary btn-sm"
              data-testid="files-upload-trigger-btn"
              :disabled="!selectedNodeId || busy"
              @click="uploadInputRef?.click()"
            >
              <BaseIcon name="arrow-up" :size="14" />
              <span>Upload</span>
            </button>
            <input
              ref="uploadInputRef"
              type="file"
              class="sr-only"
              data-testid="files-upload-input"
              aria-label="Upload file to host"
              @change="handleUploadSelected"
            />
            <button
              type="button"
              class="btn btn-secondary btn-sm"
              data-testid="files-refresh-btn"
              :disabled="!selectedNodeId || loading"
              @click="refreshDir()"
            >
              <span v-if="loading" class="spinner" aria-hidden="true" />
              <BaseIcon v-else name="refresh" :size="14" />
              <span>Refresh</span>
            </button>
          </div>
        </div>

        <div class="fm-nav-row">
          <div class="fm-shortcuts" role="group" aria-label="Quick root shortcuts">
            <button
              v-for="rootPath in QUICK_ROOT_PATHS"
              :key="rootPath"
              type="button"
              class="btn btn-ghost btn-xs font-mono"
              :class="{ 'is-shortcut-active': currentPath === rootPath }"
              :data-testid="`files-root-shortcut-${rootPath.slice(1).replace('/', '-')}`"
              :disabled="!selectedNodeId"
              @click="navigateToPath(rootPath)"
            >
              {{ rootPath }}
            </button>
          </div>
          <form class="fm-path-form" @submit.prevent="handlePathSubmit">
            <label :for="pathInputId" class="sr-only">Directory path</label>
            <input
              :id="pathInputId"
              v-model="pathDraft"
              type="text"
              class="input input-sm font-mono"
              data-testid="files-path-input"
              placeholder="/etc"
            />
            <button type="submit" class="btn btn-secondary btn-xs" :disabled="!selectedNodeId || loading">Go</button>
          </form>
        </div>

        <div class="fm-crumb-search-row">
          <nav class="fm-breadcrumbs font-mono" aria-label="Directory breadcrumbs">
            <template v-for="(crumb, idx) in breadcrumbs" :key="crumb.path">
              <span v-if="idx > 1" class="crumb-sep" aria-hidden="true">/</span>
              <button
                type="button"
                class="crumb-btn"
                :data-testid="`files-crumb-${idx}`"
                @click="navigateToPath(crumb.path)"
              >
                {{ crumb.label }}
              </button>
            </template>
          </nav>
          <input
            v-model="searchFilter"
            type="search"
            class="input input-sm fm-search"
            data-testid="files-search-input"
            placeholder="Filter entries..."
            aria-label="Filter files in current directory"
          />
        </div>
      </div>

      <div v-if="selectedHost && selectedHost.file_manager_enabled === false" class="fm-warn-banner" role="status">
        <BaseIcon name="alert-triangle" :size="15" />
        <span>
          <code>AGENT_ENABLE_FILE_MANAGER=true</code> and <code>AGENT_ALLOWED_FILE_ROOTS</code> are not active on
          <strong class="font-mono">{{ selectedHost.hostname }}</strong>. Directory queries may return 403 Forbidden until enabled on the agent.
        </span>
      </div>

      <div v-if="actionNotice" class="notice-banner" role="status">
        <span>{{ actionNotice }}</span>
        <button type="button" class="btn btn-ghost btn-xs" @click="actionNotice = null">Dismiss</button>
      </div>

      <div v-if="errorMessage" class="alert-banner" role="alert">
        <BaseIcon name="alert-circle" :size="16" />
        <span class="flex-1">{{ errorMessage }}</span>
        <button type="button" class="btn btn-secondary btn-xs" @click="refreshDir()">Retry</button>
      </div>

      <div v-if="listing?.truncated" class="fm-warn-banner" role="status">
        <BaseIcon name="info" :size="15" />
        <span>Directory listing truncated at {{ listing.entries.length }} of {{ listing.total_entries }} entries.</span>
      </div>

      <HostFileSearchPanel
        v-if="searchPanelOpen && selectedNodeId"
        :node-id="selectedNodeId"
        :root-path="currentPath"
        :workspace-id="workspaceId"
        @open-hit="handleOpenSearchHit"
        @close="searchPanelOpen = false"
      />

      <HostFileUploadQueue
        v-if="selectedNodeId"
        :node-id="selectedNodeId"
        :hostname="selectedHost?.hostname ?? selectedNodeId"
        :current-path="currentPath"
        :workspace-id="workspaceId"
        @batch-complete="handleBatchUploadComplete"
      />

      <div v-if="loading && !listing" class="card fm-skeleton" aria-busy="true">
        <USkeleton class="h-10 w-full" />
        <USkeleton class="h-10 w-full" />
        <USkeleton class="h-10 w-full" />
      </div>

      <EmptyState
        v-else-if="!selectedNodeId"
        icon="server"
        title="No host selected"
        description="Enroll an online Linux agent with File Manager enabled to browse configuration files."
      />

      <EmptyState
        v-else-if="listing && filteredEntries.length === 0 && currentPath === '/'"
        icon="inbox"
        title="No matching entries"
        description="Adjust your filter or navigate to another allowed root directory."
      />

      <div v-else-if="listing" class="table-scroll-wrapper">
        <table class="operational-table" data-testid="files-table">
          <thead>
            <tr>
              <th scope="col" class="sel-col">Sel</th>
              <th scope="col">Name</th>
              <th scope="col" class="text-right">Size</th>
              <th scope="col">Mode / Owner</th>
              <th scope="col">Modified</th>
              <th scope="col" class="text-right">Actions</th>
            </tr>
          </thead>
          <tbody>
            <tr v-if="currentPath !== '/'">
              <td colspan="6">
                <div class="file-name-cell">
                  <BaseIcon name="lucide:corner-left-up" :size="14" />
                  <button type="button" class="entry-link font-mono" @click="navigateToPath(parentHostPath(currentPath))">
                    .. (Parent Directory)
                  </button>
                </div>
              </td>
            </tr>
            <tr v-for="entry in filteredEntries" :key="entry.path">
              <td class="sel-col">
                <input
                  type="checkbox"
                  :checked="selectedPaths.includes(entry.path)"
                  :aria-label="`Select ${entry.name}`"
                  :data-testid="`file-select-${entry.name}`"
                  @change="toggleSelectPath(entry.path)"
                />
              </td>
              <td>
                <div class="file-name-cell">
                  <BaseIcon :name="entryIcon(entry.kind)" :size="15" />
                  <div class="entry-title-col">
                    <button
                      type="button"
                      class="entry-link font-mono"
                      :data-testid="`file-open-${entry.name}`"
                      @click="openEntry(entry)"
                    >
                      {{ entry.name }}<template v-if="entry.kind === HOST_FILE_ENTRY_KIND.DIR">/</template>
                    </button>
                    <span v-if="entry.is_symlink && entry.symlink_target" class="sub-copy font-mono">
                      → {{ entry.symlink_target }}
                    </span>
                  </div>
                </div>
              </td>
              <td class="text-right font-mono tabular-nums">
                {{ entry.kind === HOST_FILE_ENTRY_KIND.DIR ? '--' : formatBytes(entry.size_bytes) }}
              </td>
              <td class="font-mono text-xs">
                <span>{{ entry.mode_octal }}</span>
                <span v-if="entry.owner || entry.group" class="sub-copy">
                  · {{ entry.owner ?? entry.uid }}:{{ entry.group ?? entry.gid }}
                </span>
              </td>
              <td class="font-mono text-xs">{{ formatRelativeTime(entry.modified_at) }}</td>
              <td class="text-right">
                <div class="row-actions">
                  <button
                    v-if="entry.kind === HOST_FILE_ENTRY_KIND.DIR"
                    type="button"
                    class="btn btn-secondary btn-xs"
                    @click="navigateToPath(entry.path)"
                  >
                    Open
                  </button>
                  <template v-else>
                    <button
                      type="button"
                      class="btn btn-secondary btn-xs"
                      :data-testid="`file-edit-${entry.name}`"
                      @click="editingFileSizeBytes = entry.size_bytes; editingFilePath = entry.path"
                    >
                      Edit
                    </button>
                    <button
                      type="button"
                      class="btn btn-ghost btn-xs"
                      :data-testid="`file-download-${entry.name}`"
                      :disabled="busy"
                      @click="handleDownload(entry.path)"
                    >
                      Download
                    </button>
                  </template>
                  <button
                    type="button"
                    class="btn btn-ghost btn-xs"
                    :data-testid="`file-move-${entry.name}`"
                    :disabled="busy"
                    @click="openFileOp(HOST_FILE_OP_KIND.MOVE, entry)"
                  >
                    Move
                  </button>
                  <button
                    type="button"
                    class="btn btn-ghost btn-xs"
                    :data-testid="`file-copy-${entry.name}`"
                    :disabled="busy"
                    @click="openFileOp(HOST_FILE_OP_KIND.COPY, entry)"
                  >
                    Copy
                  </button>
                  <button
                    type="button"
                    class="btn btn-ghost btn-xs"
                    :data-testid="`file-chmod-${entry.name}`"
                    :disabled="busy"
                    @click="openFileOp(HOST_FILE_OP_KIND.CHMOD, entry)"
                  >
                    Chmod
                  </button>
                  <button
                    v-if="entry.kind === HOST_FILE_ENTRY_KIND.FILE && isSupportedArchivePath(entry.name)"
                    type="button"
                    class="btn btn-ghost btn-xs"
                    :data-testid="`file-extract-${entry.name}`"
                    :disabled="busy"
                    @click="openFileOp(HOST_FILE_OP_KIND.EXTRACT, entry)"
                  >
                    Extract
                  </button>
                  <button
                    type="button"
                    class="btn btn-danger btn-xs"
                    :data-testid="`file-delete-${entry.name}`"
                    :disabled="busy"
                    @click="openDeleteDialog(entry)"
                  >
                    Delete
                  </button>
                </div>
              </td>
            </tr>
            <tr v-if="filteredEntries.length === 0">
              <td colspan="6" class="empty-row-cell">Directory is empty (or no entries match your search filter).</td>
            </tr>
          </tbody>
        </table>
      </div>

      <HostFileEditorModal
        :open="Boolean(editingFilePath)"
        :node-id="selectedNodeId"
        :hostname="selectedHost?.hostname ?? selectedNodeId"
        :file-path="editingFilePath ?? ''"
        :file-size-bytes="editingFileSizeBytes"
        @close="editingFilePath = null; editingFileSizeBytes = null"
        @saved="refreshDir()"
        @download="handleDownload"
      />

      <HostFileOpsModal
        :op="activeFileOp"
        :node-id="selectedNodeId"
        :hostname="selectedHost?.hostname ?? selectedNodeId"
        :current-path="currentPath"
        :target-entry="fileOpTarget"
        :selected-paths="selectedPaths"
        @close="activeFileOp = null"
        @completed="handleFileOpCompleted"
        @created-file="handleCreatedFile"
      />

      <Teleport to="body">
        <div v-if="mkdirOpen" class="modal-backdrop z-100" @click.self="closeSubDialogs">
          <section class="modal-dialog fm-submodal" role="dialog" aria-modal="true" aria-label="Create Folder">
            <header class="modal-head">
              <h2 class="modal-title">Create Folder</h2>
              <button type="button" class="btn btn-ghost icon-btn" aria-label="Close modal" :disabled="busy" @click="closeSubDialogs">
                <BaseIcon name="x" :size="16" />
              </button>
            </header>
            <div v-if="subDialogError" class="alert-banner" role="alert" data-testid="files-submodal-error">
              <BaseIcon name="alert-circle" :size="15" />
              <span>{{ subDialogError }}</span>
            </div>
            <div class="field-group">
              <label :for="mkdirInputId" class="field-label">Folder Name (inside <code class="font-mono">{{ currentPath }}</code>)</label>
              <input :id="mkdirInputId" v-model="mkdirName" type="text" class="input font-mono" data-testid="files-mkdir-name-input" placeholder="conf.d" :disabled="busy" />
            </div>
            <FourEyesApprovalBar
              v-model="mkdirApprovalId"
              :action-kind="ACTION_HOST_FILE_MUTATE"
              :target-id="selectedNodeId"
              :target-label="mkdirFullPath || currentPath"
              :payload="mkdirPayload"
              :mandatory="true"
              :disabled="busy"
            />
            <div class="modal-actions">
              <button type="button" class="btn btn-secondary" :disabled="busy" @click="closeSubDialogs">Cancel</button>
              <button type="button" class="btn btn-primary" data-testid="files-mkdir-submit-btn" :disabled="busy || !mkdirName.trim() || needsTicket(mkdirApprovalId)" @click="submitMkdir">
                Create Folder
              </button>
            </div>
          </section>
        </div>

        <div v-if="uploadFile" class="modal-backdrop z-100" @click.self="closeSubDialogs">
          <section class="modal-dialog fm-submodal" role="dialog" aria-modal="true" aria-label="Confirm File Upload">
            <header class="modal-head">
              <h2 class="modal-title">Upload File</h2>
              <button type="button" class="btn btn-ghost icon-btn" aria-label="Close modal" :disabled="busy" @click="closeSubDialogs">
                <BaseIcon name="x" :size="16" />
              </button>
            </header>
            <div v-if="subDialogError" class="alert-banner" role="alert" data-testid="files-submodal-error">
              <BaseIcon name="alert-circle" :size="15" />
              <span>{{ subDialogError }}</span>
            </div>
            <p class="sub-copy font-mono">Destination: {{ uploadTargetPath }} ({{ formatBytes(uploadFile.size) }})</p>
            <label :for="uploadBakId" class="backup-check">
              <input :id="uploadBakId" v-model="uploadCreateBackup" type="checkbox" class="ui-switch" :disabled="busy" />
              <span>Create <code>.bak</code> backup if destination exists</span>
            </label>
            <FourEyesApprovalBar
              v-model="uploadApprovalId"
              :action-kind="ACTION_HOST_FILE_MUTATE"
              :target-id="selectedNodeId"
              :target-label="uploadTargetPath"
              :payload="uploadPayload"
              :mandatory="true"
              :disabled="busy"
            />
            <div class="modal-actions">
              <button type="button" class="btn btn-secondary" :disabled="busy" @click="closeSubDialogs">Cancel</button>
              <button type="button" class="btn btn-primary" data-testid="files-upload-submit-btn" :disabled="busy || needsTicket(uploadApprovalId)" @click="submitUpload">
                Confirm Upload
              </button>
            </div>
          </section>
        </div>

        <div v-if="deleteTarget" class="modal-backdrop z-100" @click.self="closeSubDialogs">
          <section class="modal-dialog fm-submodal" role="dialog" aria-modal="true" aria-label="Confirm Delete Path">
            <header class="modal-head">
              <h2 class="modal-title">Delete Host Path</h2>
              <button type="button" class="btn btn-ghost icon-btn" aria-label="Close modal" :disabled="busy" @click="closeSubDialogs">
                <BaseIcon name="x" :size="16" />
              </button>
            </header>
            <div v-if="subDialogError" class="alert-banner" role="alert" data-testid="files-submodal-error">
              <BaseIcon name="alert-circle" :size="15" />
              <span>{{ subDialogError }}</span>
            </div>
            <p class="sub-copy">Permanently remove <code class="font-mono">{{ deleteTarget.path }}</code> on <strong class="font-mono">{{ selectedHost?.hostname }}</strong>?</p>
            <label v-if="deleteTarget.kind === HOST_FILE_ENTRY_KIND.DIR" class="backup-check">
              <input v-model="deleteRecursive" type="checkbox" class="ui-switch" :disabled="busy" />
              <span>Delete directory contents recursively</span>
            </label>
            <FourEyesApprovalBar
              v-model="deleteApprovalId"
              :action-kind="ACTION_HOST_FILE_MUTATE"
              :target-id="selectedNodeId"
              :target-label="deleteTarget.path"
              :payload="deletePayload"
              :mandatory="true"
              :disabled="busy"
            />
            <div class="modal-actions">
              <button type="button" class="btn btn-secondary" :disabled="busy" @click="closeSubDialogs">Cancel</button>
              <button type="button" class="btn btn-danger" data-testid="files-delete-submit-btn" :disabled="busy || needsTicket(deleteApprovalId)" @click="submitDelete">
                Confirm Delete
              </button>
            </div>
          </section>
        </div>
      </Teleport>
    </template>
  </div>
</template>

<style scoped>
.fm-root { display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.fm-guard-card { display: flex; align-items: center; gap: 10px; padding: 16px; font-size: var(--text-body-sm); color: var(--text-secondary); }
.fm-toolbar { display: flex; flex-direction: column; gap: 10px; padding: 14px 16px; }
.fm-host-row, .fm-nav-row, .fm-crumb-search-row, .fm-action-btns, .fm-shortcuts, .fm-path-form, .fm-breadcrumbs { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.fm-host-row, .fm-nav-row, .fm-crumb-search-row { justify-content: space-between; }
.fm-host-picker { display: flex; align-items: center; gap: 8px; flex: 1; min-width: 220px; max-width: 440px; }
.fm-host-label { white-space: nowrap; flex-shrink: 0; }
.fm-posture-badges { display: flex; align-items: center; gap: 6px; }
.fm-path-form { flex: 1; min-width: 200px; max-width: 420px; flex-wrap: nowrap; }
.fm-search { width: min(260px, 100%); }
.is-shortcut-active { background-color: var(--color-surface-active); color: var(--color-primary); }
.crumb-btn { background: transparent; border: 0; padding: 2px 4px; border-radius: var(--rounded-sm); color: var(--text-primary); font-size: 12px; cursor: pointer; }
.crumb-btn:hover { background-color: var(--bg-tonal-subtle); color: var(--color-primary); }
.crumb-btn:focus-visible, .entry-link:focus-visible { outline: var(--focus-ring-width) solid var(--focus-ring); outline-offset: 2px; border-radius: var(--rounded-sm); }
.crumb-sep { color: var(--text-muted); font-size: 12px; }
.fm-warn-banner { display: flex; align-items: center; gap: 8px; padding: 10px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border); color: var(--color-status-warning); font-size: var(--text-caption); }
.notice-banner { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 10px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.fm-skeleton { display: flex; flex-direction: column; gap: 8px; padding: 16px; }
.file-name-cell { display: flex; align-items: center; gap: 8px; min-width: 0; }
.sel-col { width: 36px; text-align: center; }
.entry-title-col { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.entry-link { background: transparent; border: 0; padding: 0; color: var(--text-primary); font-weight: 500; text-align: left; cursor: pointer; word-break: break-all; }
.entry-link:hover { color: var(--color-primary); text-decoration: underline; }
.row-actions { display: inline-flex; align-items: center; justify-content: flex-end; gap: 8px; flex-wrap: wrap; }
.empty-row-cell { text-align: center; color: var(--text-muted); font-size: var(--text-caption); padding: 18px; }
.fm-submodal { width: min(520px, 95vw); display: flex; flex-direction: column; gap: 12px; }
.modal-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; }
.modal-actions { display: flex; justify-content: flex-end; gap: 8px; }
.backup-check { display: inline-flex; align-items: center; gap: 8px; font-size: var(--text-body-sm); color: var(--text-primary); cursor: pointer; }
.sub-copy { font-size: 11px; color: var(--text-muted); }
</style>
