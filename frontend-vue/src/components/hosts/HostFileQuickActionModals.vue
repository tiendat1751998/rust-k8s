<script setup lang="ts">
import { useId } from 'vue';
import {
  ACTION_HOST_FILE_MUTATE,
  HOST_FILE_ENTRY_KIND,
  type HostFileEntryDto,
} from '@/api/hostFiles';
import BaseIcon from '@/components/common/BaseIcon.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import { formatBytes } from '@/utils/format';

defineProps<{
  busy: boolean;
  selectedNodeId: string;
  selectedHostname: string;
  currentPath: string;
  subDialogError: string | null;
  mkdirOpen: boolean;
  mkdirName: string;
  mkdirFullPath: string;
  mkdirApprovalId: string;
  mkdirPayload: Record<string, unknown> | null;
  mkdirNeedsTicket: boolean;
  uploadFile: File | null;
  uploadTargetPath: string;
  uploadCreateBackup: boolean;
  uploadApprovalId: string;
  uploadPayload: Record<string, unknown> | null;
  uploadNeedsTicket: boolean;
  deleteTarget: HostFileEntryDto | null;
  deleteRecursive: boolean;
  deleteApprovalId: string;
  deletePayload: Record<string, unknown> | null;
  deleteNeedsTicket: boolean;
}>();

const emit = defineEmits<{
  close: [];
  'update:mkdirName': [val: string];
  'update:mkdirApprovalId': [val: string];
  'submit-mkdir': [];
  'update:uploadCreateBackup': [val: boolean];
  'update:uploadApprovalId': [val: string];
  'submit-upload': [];
  'update:deleteRecursive': [val: boolean];
  'update:deleteApprovalId': [val: string];
  'submit-delete': [];
}>();

const uid = useId();
const mkdirInputId = `fm-mkdir-${uid}`;
const uploadBakId = `fm-upbak-${uid}`;
</script>

<template>
  <Teleport to="body">
    <div v-if="mkdirOpen" class="modal-backdrop z-100" @click.self="emit('close')">
      <section class="modal-dialog fm-submodal" role="dialog" aria-modal="true" aria-label="Create Folder">
        <header class="modal-head">
          <h2 class="modal-title">Create Folder</h2>
          <button type="button" class="btn btn-ghost icon-btn" aria-label="Close modal" :disabled="busy" @click="emit('close')">
            <BaseIcon name="x" :size="16" />
          </button>
        </header>
        <div v-if="subDialogError" class="alert-banner" role="alert" data-testid="files-submodal-error">
          <BaseIcon name="alert-circle" :size="15" />
          <span>{{ subDialogError }}</span>
        </div>
        <div class="field-group">
          <label :for="mkdirInputId" class="field-label">Folder Name (inside <code class="font-mono">{{ currentPath }}</code>)</label>
          <input
            :id="mkdirInputId"
            :value="mkdirName"
            type="text"
            class="input font-mono"
            data-testid="files-mkdir-name-input"
            placeholder="conf.d"
            :disabled="busy"
            @input="emit('update:mkdirName', ($event.target as HTMLInputElement).value)"
          />
        </div>
        <FourEyesApprovalBar
          :model-value="mkdirApprovalId"
          :action-kind="ACTION_HOST_FILE_MUTATE"
          :target-id="selectedNodeId"
          :target-label="mkdirFullPath || currentPath"
          :payload="mkdirPayload"
          :mandatory="true"
          :disabled="busy"
          @update:model-value="emit('update:mkdirApprovalId', $event)"
        />
        <div class="modal-actions">
          <button type="button" class="btn btn-secondary" :disabled="busy" @click="emit('close')">Cancel</button>
          <button
            type="button"
            class="btn btn-primary"
            data-testid="files-mkdir-submit-btn"
            :disabled="busy || !mkdirName.trim() || mkdirNeedsTicket"
            @click="emit('submit-mkdir')"
          >
            Create Folder
          </button>
        </div>
      </section>
    </div>

    <div v-if="uploadFile" class="modal-backdrop z-100" @click.self="emit('close')">
      <section class="modal-dialog fm-submodal" role="dialog" aria-modal="true" aria-label="Confirm File Upload">
        <header class="modal-head">
          <h2 class="modal-title">Upload File</h2>
          <button type="button" class="btn btn-ghost icon-btn" aria-label="Close modal" :disabled="busy" @click="emit('close')">
            <BaseIcon name="x" :size="16" />
          </button>
        </header>
        <div v-if="subDialogError" class="alert-banner" role="alert" data-testid="files-submodal-error">
          <BaseIcon name="alert-circle" :size="15" />
          <span>{{ subDialogError }}</span>
        </div>
        <p class="sub-copy font-mono">Destination: {{ uploadTargetPath }} ({{ formatBytes(uploadFile.size) }})</p>
        <label :for="uploadBakId" class="backup-check">
          <input
            :id="uploadBakId"
            :checked="uploadCreateBackup"
            type="checkbox"
            class="ui-switch"
            :disabled="busy"
            @change="emit('update:uploadCreateBackup', ($event.target as HTMLInputElement).checked)"
          />
          <span>Create <code>.bak</code> backup if destination exists</span>
        </label>
        <FourEyesApprovalBar
          :model-value="uploadApprovalId"
          :action-kind="ACTION_HOST_FILE_MUTATE"
          :target-id="selectedNodeId"
          :target-label="uploadTargetPath"
          :payload="uploadPayload"
          :mandatory="true"
          :disabled="busy"
          @update:model-value="emit('update:uploadApprovalId', $event)"
        />
        <div class="modal-actions">
          <button type="button" class="btn btn-secondary" :disabled="busy" @click="emit('close')">Cancel</button>
          <button
            type="button"
            class="btn btn-primary"
            data-testid="files-upload-submit-btn"
            :disabled="busy || uploadNeedsTicket"
            @click="emit('submit-upload')"
          >
            Confirm Upload
          </button>
        </div>
      </section>
    </div>

    <div v-if="deleteTarget" class="modal-backdrop z-100" @click.self="emit('close')">
      <section class="modal-dialog fm-submodal" role="dialog" aria-modal="true" aria-label="Confirm Delete Path">
        <header class="modal-head">
          <h2 class="modal-title">Delete Host Path</h2>
          <button type="button" class="btn btn-ghost icon-btn" aria-label="Close modal" :disabled="busy" @click="emit('close')">
            <BaseIcon name="x" :size="16" />
          </button>
        </header>
        <div v-if="subDialogError" class="alert-banner" role="alert" data-testid="files-submodal-error">
          <BaseIcon name="alert-circle" :size="15" />
          <span>{{ subDialogError }}</span>
        </div>
        <p class="sub-copy">Permanently remove <code class="font-mono">{{ deleteTarget.path }}</code> on <strong class="font-mono">{{ selectedHostname }}</strong>?</p>
        <label v-if="deleteTarget.kind === HOST_FILE_ENTRY_KIND.DIR" class="backup-check">
          <input
            :checked="deleteRecursive"
            type="checkbox"
            class="ui-switch"
            :disabled="busy"
            @change="emit('update:deleteRecursive', ($event.target as HTMLInputElement).checked)"
          />
          <span>Delete directory contents recursively</span>
        </label>
        <FourEyesApprovalBar
          :model-value="deleteApprovalId"
          :action-kind="ACTION_HOST_FILE_MUTATE"
          :target-id="selectedNodeId"
          :target-label="deleteTarget.path"
          :payload="deletePayload"
          :mandatory="true"
          :disabled="busy"
          @update:model-value="emit('update:deleteApprovalId', $event)"
        />
        <div class="modal-actions">
          <button type="button" class="btn btn-secondary" :disabled="busy" @click="emit('close')">Cancel</button>
          <button
            type="button"
            class="btn btn-danger"
            data-testid="files-delete-submit-btn"
            :disabled="busy || deleteNeedsTicket"
            @click="emit('submit-delete')"
          >
            Confirm Delete
          </button>
        </div>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.fm-submodal { width: min(520px, 95vw); display: flex; flex-direction: column; gap: 12px; }
.modal-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; }
.modal-actions { display: flex; justify-content: flex-end; gap: 8px; }
.backup-check { display: inline-flex; align-items: center; gap: 8px; font-size: var(--text-body-sm); color: var(--text-primary); cursor: pointer; }
.sub-copy { font-size: 11px; color: var(--text-muted); }
</style>
