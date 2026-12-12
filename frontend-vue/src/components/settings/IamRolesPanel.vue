<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref, useId, watch } from 'vue';
import { isFourEyesApprovalRequiredError, validateOptionalApprovalUuid } from '@/api/approvals';
import {
  ACTION_IAM_ROLE_DELETE, ACTION_IAM_ROLE_MUTATE, CAPABILITY_GROUPS,
  buildIamRoleCreateApprovalPayload, buildIamRoleDeleteApprovalPayload, buildIamRoleUpdateApprovalPayload,
  createIamRole, deleteIamRole, isPrivilegedCapability, listIamRoles,
  normalizeSortedCapabilities, updateIamRole,
  type Capability, type CapabilityGroupMeta, type IamRoleDto,
} from '@/api/iam';
import { invalidateSwrKey, useSwrQuery } from '@/composables/useSwrQuery';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import { isAbortError } from '@/utils/format';

const ROLE_MODAL_MODE = { CREATE: 'create', EDIT: 'edit' } as const;
type RoleModalMode = (typeof ROLE_MODAL_MODE)[keyof typeof ROLE_MODAL_MODE];
const SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,62}[a-z0-9]$/;

const props = withDefaults(defineProps<{ requireFourEyes?: boolean }>(), { requireFourEyes: false });
const emit = defineEmits<{ changed: [] }>();

const app = useAppStore();
const auth = useAuthStore();
const uid = useId();
const modalTitleId = `iam-role-title-${uid}`;
const deleteTitleId = `iam-role-del-title-${uid}`;
const nameInputId = `iam-role-name-${uid}`;
const slugInputId = `iam-role-slug-${uid}`;
const descInputId = `iam-role-desc-${uid}`;

const rolesQuery = useSwrQuery<IamRoleDto[]>(
  () => (auth.isAuthenticated && auth.workspaceId.trim() ? 'iam:roles' : null),
  async (signal) => {
    const res = await listIamRoles(signal);
    return Array.isArray(res.data) ? res.data : [];
  },
  { revalidateOnFocus: false },
);

const roles = computed<IamRoleDto[]>(() => rolesQuery.data.value ?? []);
const asRole = (row: Record<string, unknown>): IamRoleDto => row as unknown as IamRoleDto;
const roleColumns: TableColumn[] = [
  { key: 'name', label: 'Role & Slug' },
  { key: 'capabilities', label: 'Capabilities' },
  { key: 'member_count', label: 'Members', mono: true },
  { key: 'actions', label: 'Actions', align: 'right' },
];

const editorOpen = ref(false);
const editorMode = ref<RoleModalMode>(ROLE_MODAL_MODE.CREATE);
const editingRole = ref<IamRoleDto | null>(null);
const slugTouched = ref(false);
const roleName = ref('');
const roleSlug = ref('');
const roleDescription = ref('');
const selectedCaps = ref<Capability[]>([]);
const editorApprovalId = ref('');
const editorFourEyesRequired = ref(false);
const editorHelperExpanded = ref(false);
const editorSubmitting = ref(false);
const editorError = ref<string | null>(null);
const editorCloseBtnRef = ref<HTMLButtonElement | null>(null);

const deletingRole = ref<IamRoleDto | null>(null);
const deleteApprovalId = ref('');
const deleteFourEyesRequired = ref(false);
const deleteSubmitting = ref(false);
const deleteError = ref<string | null>(null);
const deleteCloseBtnRef = ref<HTMLButtonElement | null>(null);

let activeController: AbortController | null = null;
let awaitingStepUp = false;
let previousFocused: HTMLElement | null = null;

const selectedCapSet = computed(() => new Set<Capability>(selectedCaps.value));
const isEditMode = computed(() => editorMode.value === ROLE_MODAL_MODE.EDIT);
const isReadOnlyRole = computed(() => Boolean(editingRole.value?.is_builtin));

const slugError = computed<string | null>(() => {
  if (isEditMode.value) return null;
  const clean = roleSlug.value.trim();
  if (!clean) return 'Role slug is required.';
  return SLUG_RE.test(clean)
    ? null
    : 'Slug must be 2–64 lowercase alphanumeric chars (hyphens/underscores inside only).';
});

const showEditorFourEyes = computed(
  () => !isReadOnlyRole.value && (props.requireFourEyes || editorFourEyesRequired.value || editorHelperExpanded.value),
);
const showDeleteFourEyes = computed(() => props.requireFourEyes || deleteFourEyesRequired.value);
const editorApprovalError = computed(() =>
  showEditorFourEyes.value ? validateOptionalApprovalUuid(editorApprovalId.value) : null,
);
const deleteApprovalError = computed(() =>
  showDeleteFourEyes.value ? validateOptionalApprovalUuid(deleteApprovalId.value) : null,
);
const editorApprovalTargetId = computed(() =>
  isEditMode.value ? (editingRole.value?.id ?? '') : roleSlug.value.trim(),
);

const editorApprovalPayload = computed<Record<string, unknown> | null>(() => {
  if (isReadOnlyRole.value) return null;
  const cleanName = roleName.value.trim();
  if (!cleanName || selectedCaps.value.length === 0) return null;
  if (isEditMode.value) {
    if (!editingRole.value) return null;
    return buildIamRoleUpdateApprovalPayload({
      role_id: editingRole.value.id,
      name: cleanName,
      description: roleDescription.value,
      capabilities: selectedCaps.value,
    });
  }
  if (slugError.value) return null;
  return buildIamRoleCreateApprovalPayload({
    slug: roleSlug.value.trim(),
    name: cleanName,
    description: roleDescription.value,
    capabilities: selectedCaps.value,
  });
});

const deleteApprovalPayload = computed<Record<string, unknown> | null>(() =>
  deletingRole.value
    ? buildIamRoleDeleteApprovalPayload({ role_id: deletingRole.value.id, slug: deletingRole.value.slug })
    : null,
);

const canSubmitEditor = computed(
  () =>
    !isReadOnlyRole.value &&
    !editorSubmitting.value &&
    roleName.value.trim().length > 0 &&
    !slugError.value &&
    selectedCaps.value.length > 0 &&
    !editorApprovalError.value,
);

function onNameInput(): void {
  if (editorMode.value === ROLE_MODAL_MODE.CREATE && !slugTouched.value) {
    roleSlug.value = roleName.value
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, '-')
      .slice(0, 64)
      .replace(/^[_-]+|[_-]+$/g, '');
  }
}

function toggleCapability(cap: Capability): void {
  if (isReadOnlyRole.value || editorSubmitting.value) return;
  selectedCaps.value = selectedCapSet.value.has(cap)
    ? selectedCaps.value.filter((item) => item !== cap)
    : normalizeSortedCapabilities([...selectedCaps.value, cap]);
}

function selectGroupAll(group: CapabilityGroupMeta): void {
  if (isReadOnlyRole.value || editorSubmitting.value) return;
  const next = new Set<Capability>(selectedCaps.value);
  for (const item of group.items) next.add(item.value);
  selectedCaps.value = normalizeSortedCapabilities(Array.from(next));
}

function clearGroup(group: CapabilityGroupMeta): void {
  if (isReadOnlyRole.value || editorSubmitting.value) return;
  const groupSet = new Set<Capability>(group.items.map((item) => item.value));
  selectedCaps.value = selectedCaps.value.filter((cap) => !groupSet.has(cap));
}

function groupSelectedCount(group: CapabilityGroupMeta): number {
  return group.items.reduce((acc, item) => acc + (selectedCapSet.value.has(item.value) ? 1 : 0), 0);
}

function openRoleModal(role: IamRoleDto | null): void {
  previousFocused = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  editorMode.value = role ? ROLE_MODAL_MODE.EDIT : ROLE_MODAL_MODE.CREATE;
  editingRole.value = role;
  slugTouched.value = Boolean(role);
  roleName.value = role?.name ?? '';
  roleSlug.value = role?.slug ?? '';
  roleDescription.value = role?.description ?? '';
  selectedCaps.value = role ? normalizeSortedCapabilities(role.capabilities) : [];
  editorApprovalId.value = '';
  editorFourEyesRequired.value = false;
  editorHelperExpanded.value = false;
  editorError.value = null;
  editorOpen.value = true;
  void nextTick(() => editorCloseBtnRef.value?.focus());
}

function closeEditorModal(): void {
  if (editorSubmitting.value) return;
  editorOpen.value = false;
  editingRole.value = null;
  editorError.value = null;
  previousFocused?.focus();
  previousFocused = null;
}

function openDeleteModal(role: IamRoleDto): void {
  if (role.is_builtin) return;
  previousFocused = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  deletingRole.value = role;
  deleteApprovalId.value = '';
  deleteFourEyesRequired.value = false;
  deleteError.value = null;
  void nextTick(() => deleteCloseBtnRef.value?.focus());
}

function closeDeleteModal(): void {
  if (deleteSubmitting.value) return;
  deletingRole.value = null;
  deleteError.value = null;
  previousFocused?.focus();
  previousFocused = null;
}

async function requestStepUpToken(actionSummary: string, action: string, targetId: string): Promise<string | null> {
  awaitingStepUp = true;
  try {
    return await app.requestStepUp({ actionSummary, resourceId: targetId, action, targetId });
  } finally {
    awaitingStepUp = false;
  }
}

async function submitRoleForm(): Promise<void> {
  if (!canSubmitEditor.value) return;
  editorSubmitting.value = true;
  editorError.value = null;
  activeController?.abort();
  const ctrl = new AbortController();
  activeController = ctrl;
  try {
    const cleanTarget = editorApprovalTargetId.value;
    const summary = `${isEditMode.value ? 'Update' : 'Create'} IAM Role (${roleName.value.trim()})`;
    const stepUpToken = await requestStepUpToken(summary, ACTION_IAM_ROLE_MUTATE, cleanTarget);
    if (!stepUpToken) {
      editorError.value = 'Step-up verification was cancelled.';
      return;
    }
    const cleanApproval = showEditorFourEyes.value ? editorApprovalId.value.trim() || undefined : undefined;
    const callOpts = { stepUpToken, approvalRequestId: cleanApproval, signal: ctrl.signal };
    if (isEditMode.value && editingRole.value) {
      await updateIamRole(
        editingRole.value.id,
        { name: roleName.value.trim(), description: roleDescription.value.trim(), capabilities: selectedCaps.value },
        callOpts,
      );
    } else {
      await createIamRole(
        { slug: roleSlug.value.trim(), name: roleName.value.trim(), description: roleDescription.value.trim(), capabilities: selectedCaps.value },
        callOpts,
      );
    }
    if (ctrl.signal.aborted) return;
    invalidateSwrKey('iam:roles');
    await rolesQuery.refresh();
    editorOpen.value = false;
    editingRole.value = null;
    emit('changed');
  } catch (err) {
    if (isAbortError(err)) return;
    if (isFourEyesApprovalRequiredError(err)) {
      editorFourEyesRequired.value = true;
      editorHelperExpanded.value = true;
    }
    editorError.value = err instanceof Error ? err.message : 'Failed to save IAM role.';
  } finally {
    if (activeController === ctrl) activeController = null;
    editorSubmitting.value = false;
  }
}

async function confirmDeleteRole(): Promise<void> {
  const target = deletingRole.value;
  if (!target || deleteSubmitting.value || deleteApprovalError.value) return;
  deleteSubmitting.value = true;
  deleteError.value = null;
  activeController?.abort();
  const ctrl = new AbortController();
  activeController = ctrl;
  try {
    const stepUpToken = await requestStepUpToken(`Delete IAM Role (${target.name})`, ACTION_IAM_ROLE_DELETE, target.id);
    if (!stepUpToken) {
      deleteError.value = 'Step-up verification was cancelled.';
      return;
    }
    const cleanApproval = showDeleteFourEyes.value ? deleteApprovalId.value.trim() || undefined : undefined;
    await deleteIamRole(target.id, { stepUpToken, approvalRequestId: cleanApproval, signal: ctrl.signal });
    if (ctrl.signal.aborted) return;
    invalidateSwrKey('iam:roles');
    await rolesQuery.refresh();
    deletingRole.value = null;
    emit('changed');
  } catch (err) {
    if (isAbortError(err)) return;
    if (isFourEyesApprovalRequiredError(err)) deleteFourEyesRequired.value = true;
    deleteError.value = err instanceof Error ? err.message : 'Failed to delete IAM role.';
  } finally {
    if (activeController === ctrl) activeController = null;
    deleteSubmitting.value = false;
  }
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key !== 'Escape' || app.stepUpPrompt) return;
  if (deletingRole.value && !deleteSubmitting.value) {
    event.preventDefault();
    closeDeleteModal();
  } else if (editorOpen.value && !editorSubmitting.value) {
    event.preventDefault();
    closeEditorModal();
  }
}

watch([editorOpen, deletingRole], ([isEditor, delTarget]) => {
  if (isEditor || delTarget) window.addEventListener('keydown', onKeydown);
  else window.removeEventListener('keydown', onKeydown);
}, { immediate: true });

watch(() => auth.workspaceId, () => {
  activeController?.abort();
  activeController = null;
  if (awaitingStepUp) { awaitingStepUp = false; app.cancelStepUp(); }
  editorOpen.value = false;
  editingRole.value = null;
  deletingRole.value = null;
});

onUnmounted(() => {
  window.removeEventListener('keydown', onKeydown);
  activeController?.abort();
  activeController = null;
  if (awaitingStepUp) { awaitingStepUp = false; app.cancelStepUp(); }
});
</script>

<template>
  <section class="iam-roles-section" data-testid="iam-roles-panel">
    <div class="iam-roles-head">
      <div class="iam-roles-title-group">
        <h2 class="section-heading">Custom IAM Roles</h2>
        <p class="sub-copy">Compose least-privilege capability sets and assign them to workspace members.</p>
      </div>
      <div class="iam-roles-head-actions">
        <button type="button" class="btn btn-secondary btn-sm" :disabled="rolesQuery.isValidating.value" @click="rolesQuery.refresh()">
          <span v-if="rolesQuery.isValidating.value" class="spinner" aria-hidden="true" />
          <BaseIcon v-else name="refresh" :size="14" />
          <span>Refresh</span>
        </button>
        <button type="button" class="btn btn-primary btn-sm" data-testid="iam-create-role-btn" @click="openRoleModal(null)">
          <BaseIcon name="plus" :size="14" />
          <span>Create Role</span>
        </button>
      </div>
    </div>

    <OperationalTable
      :columns="roleColumns"
      :rows="(roles as unknown as Record<string, unknown>[])"
      row-key="id"
      :loading="rolesQuery.isLoading.value"
      :error="rolesQuery.error.value?.message ?? null"
      @retry="rolesQuery.refresh()"
    >
      <template #empty>
        <EmptyState icon="shield" title="No custom IAM roles yet" description="Define scoped capability bundles for deployers, DB analysts, or Nginx operators.">
          <template #actions>
            <button type="button" class="btn btn-primary btn-sm" @click="openRoleModal(null)">Create Role</button>
          </template>
        </EmptyState>
      </template>

      <template #cell-name="{ row }">
        <div class="cell-col">
          <div class="role-name-row">
            <span class="font-semibold">{{ asRole(row).name }}</span>
            <span v-if="asRole(row).is_builtin" class="badge badge-sky">Built-in</span>
          </div>
          <span class="sub-copy font-mono">{{ asRole(row).slug }}</span>
        </div>
      </template>

      <template #cell-capabilities="{ row }">
        <div class="cap-cell">
          <span class="badge badge-neutral tabular-nums">
            {{ asRole(row).capabilities.length }} {{ asRole(row).capabilities.length === 1 ? 'capability' : 'capabilities' }}
          </span>
          <span
            v-for="cap in asRole(row).capabilities.slice(0, 3)"
            :key="cap"
            class="badge font-mono"
            :class="isPrivilegedCapability(cap) ? 'badge-amber' : 'badge-teal'"
          >{{ cap }}</span>
          <span v-if="asRole(row).capabilities.length > 3" class="sub-copy font-mono">+{{ asRole(row).capabilities.length - 3 }}</span>
        </div>
      </template>

      <template #cell-member_count="{ row }">
        <span class="tabular-nums">{{ asRole(row).member_count }}</span>
      </template>

      <template #cell-actions="{ row }">
        <div class="row-actions">
          <button type="button" class="btn btn-secondary btn-xs" :data-testid="`iam-edit-role-btn-${asRole(row).id}`" @click="openRoleModal(asRole(row))">
            {{ asRole(row).is_builtin ? 'Inspect' : 'Edit' }}
          </button>
          <button
            type="button"
            class="btn btn-danger btn-xs"
            :data-testid="`iam-delete-role-btn-${asRole(row).id}`"
            :disabled="asRole(row).is_builtin"
            :title="asRole(row).is_builtin ? 'Built-in roles cannot be deleted' : 'Delete custom role'"
            @click="openDeleteModal(asRole(row))"
          >Delete</button>
        </div>
      </template>

      <template #mobile-card="{ row }">
        <div class="m-head">
          <div class="cell-col">
            <div class="role-name-row">
              <span class="font-semibold">{{ asRole(row).name }}</span>
              <span v-if="asRole(row).is_builtin" class="badge badge-sky">Built-in</span>
            </div>
            <span class="sub-copy font-mono">{{ asRole(row).slug }}</span>
          </div>
          <span class="badge badge-neutral tabular-nums">{{ asRole(row).capabilities.length }} caps</span>
        </div>
        <div class="m-meta"><span class="tabular-nums">{{ asRole(row).member_count }} assigned</span></div>
        <div class="row-actions m-actions">
          <button type="button" class="btn btn-secondary btn-xs" @click="openRoleModal(asRole(row))">{{ asRole(row).is_builtin ? 'Inspect' : 'Edit' }}</button>
          <button type="button" class="btn btn-danger btn-xs" :disabled="asRole(row).is_builtin" @click="openDeleteModal(asRole(row))">Delete</button>
        </div>
      </template>
    </OperationalTable>

    <Teleport to="body">
      <div v-if="editorOpen" class="modal-backdrop" @click.self="closeEditorModal">
        <section class="modal-dialog iam-role-dialog" role="dialog" aria-modal="true" :aria-labelledby="modalTitleId" data-testid="iam-role-modal">
          <header class="modal-head">
            <div>
              <h2 :id="modalTitleId" class="modal-title">
                {{ isReadOnlyRole ? `Inspect Built-in Role · ${editingRole?.name}` : isEditMode ? `Edit IAM Role · ${editingRole?.name}` : 'Create Custom IAM Role' }}
              </h2>
              <p class="sub-copy">{{ selectedCaps.length }} of 36 capabilities selected</p>
            </div>
            <button ref="editorCloseBtnRef" type="button" class="btn btn-ghost btn-xs icon-btn" aria-label="Close role dialog" :disabled="editorSubmitting" @click="closeEditorModal">
              <BaseIcon name="x" :size="16" />
            </button>
          </header>

          <div v-if="editorError" class="alert-banner modal-alert" role="alert">
            <BaseIcon name="alert-circle" :size="16" /><span class="err-copy">{{ editorError }}</span>
          </div>

          <form class="iam-role-form" @submit.prevent="submitRoleForm">
            <div class="form-grid-2">
              <div class="field-group">
                <label :for="nameInputId" class="field-label">Role Name</label>
                <input :id="nameInputId" v-model="roleName" data-testid="iam-role-name-input" type="text" class="input" placeholder="e.g. Deploy Lead" :disabled="editorSubmitting || isReadOnlyRole" required @input="onNameInput" />
              </div>
              <div class="field-group">
                <label :for="slugInputId" class="field-label">Slug</label>
                <input :id="slugInputId" v-model="roleSlug" data-testid="iam-role-slug-input" type="text" class="input font-mono" placeholder="e.g. deploy-lead" :disabled="editorSubmitting || isEditMode || isReadOnlyRole" :aria-invalid="Boolean(slugError)" required @input="slugTouched = true" />
                <span v-if="slugError" class="field-err">{{ slugError }}</span>
              </div>
            </div>

            <div class="field-group">
              <label :for="descInputId" class="field-label">Description</label>
              <input :id="descInputId" v-model="roleDescription" data-testid="iam-role-desc-input" type="text" class="input" placeholder="Explain intended operational scope" :disabled="editorSubmitting || isReadOnlyRole" />
            </div>

            <div class="cap-matrix" aria-label="Capability Matrix">
              <fieldset v-for="group in CAPABILITY_GROUPS" :key="group.id" class="cap-group-card">
                <div class="cap-group-head">
                  <legend class="cap-group-title">
                    <span>{{ group.label }}</span>
                    <span class="badge badge-neutral tabular-nums">{{ groupSelectedCount(group) }} / {{ group.items.length }}</span>
                  </legend>
                  <div v-if="!isReadOnlyRole" class="cap-group-actions">
                    <button type="button" class="btn btn-ghost btn-xs" :data-testid="`iam-group-select-all-${group.id}`" :disabled="editorSubmitting" @click="selectGroupAll(group)">Select all</button>
                    <button type="button" class="btn btn-ghost btn-xs" :data-testid="`iam-group-clear-${group.id}`" :disabled="editorSubmitting" @click="clearGroup(group)">Clear</button>
                  </div>
                </div>
                <div class="cap-items-grid">
                  <label v-for="item in group.items" :key="item.value" class="cap-item" :class="{ 'is-selected': selectedCapSet.has(item.value) }">
                    <input type="checkbox" class="cap-checkbox" :data-testid="`iam-cap-checkbox-${item.value}`" :checked="selectedCapSet.has(item.value)" :disabled="editorSubmitting || isReadOnlyRole" @change="toggleCapability(item.value)" />
                    <span class="cap-item-copy">
                      <span class="cap-item-head">
                        <span class="cap-item-label">{{ item.label }}</span>
                        <span v-if="item.privileged" class="badge badge-amber" data-testid="iam-privileged-badge">Privileged</span>
                      </span>
                      <code class="cap-item-code font-mono">{{ item.value }}</code>
                    </span>
                  </label>
                </div>
              </fieldset>
            </div>

            <div v-if="!isReadOnlyRole && !showEditorFourEyes" class="fe-toggle-row">
              <button type="button" class="btn btn-ghost btn-xs" @click="editorHelperExpanded = true">4-Eyes Approval Options</button>
            </div>

            <FourEyesApprovalBar
              v-if="showEditorFourEyes"
              v-model="editorApprovalId"
              :action-kind="ACTION_IAM_ROLE_MUTATE"
              :target-id="editorApprovalTargetId"
              :target-label="roleName.trim() || roleSlug.trim() || 'IAM Role'"
              :payload="editorApprovalPayload"
              :mandatory="requireFourEyes || editorFourEyesRequired"
              :allow-solo-bypass="!editorFourEyesRequired"
              :reason="`${isEditMode ? 'Update' : 'Create'} IAM role '${roleSlug.trim() || roleName.trim()}'`"
              input-test-id="iam-role-approval-id-input"
              queue-btn-test-id="iam-role-request-approval-btn"
              toggle-helper-test-id="iam-role-toggle-helper"
              :disabled="editorSubmitting || !editorApprovalPayload"
            />

            <div class="modal-actions">
              <button type="button" class="btn btn-secondary" :disabled="editorSubmitting" @click="closeEditorModal">{{ isReadOnlyRole ? 'Close' : 'Cancel' }}</button>
              <button v-if="!isReadOnlyRole" type="submit" class="btn btn-primary" data-testid="iam-save-role-btn" :disabled="!canSubmitEditor">
                <span v-if="editorSubmitting" class="spinner" aria-hidden="true" />
                <span>{{ editorSubmitting ? 'Saving...' : isEditMode ? 'Save Role' : 'Create Role' }}</span>
              </button>
            </div>
          </form>
        </section>
      </div>
    </Teleport>

    <Teleport to="body">
      <div v-if="deletingRole" class="modal-backdrop" @click.self="closeDeleteModal">
        <section class="modal-dialog iam-del-dialog" role="dialog" aria-modal="true" :aria-labelledby="deleteTitleId" data-testid="iam-delete-role-modal">
          <header class="modal-head">
            <h2 :id="deleteTitleId" class="modal-title">Delete IAM Role · {{ deletingRole.name }}</h2>
            <button ref="deleteCloseBtnRef" type="button" class="btn btn-ghost btn-xs icon-btn" aria-label="Close delete confirmation" :disabled="deleteSubmitting" @click="closeDeleteModal">
              <BaseIcon name="x" :size="16" />
            </button>
          </header>

          <div v-if="deleteError" class="alert-banner modal-alert" role="alert">
            <BaseIcon name="alert-circle" :size="16" /><span class="err-copy">{{ deleteError }}</span>
          </div>

          <p class="del-copy">
            Deleting <code class="font-mono">{{ deletingRole.slug }}</code> immediately removes it from
            <strong class="tabular-nums">{{ deletingRole.member_count }}</strong> assigned member(s).
          </p>

          <FourEyesApprovalBar
            v-if="showDeleteFourEyes"
            v-model="deleteApprovalId"
            :action-kind="ACTION_IAM_ROLE_DELETE"
            :target-id="deletingRole.id"
            :target-label="deletingRole.name"
            :payload="deleteApprovalPayload"
            :mandatory="requireFourEyes || deleteFourEyesRequired"
            :allow-solo-bypass="!deleteFourEyesRequired"
            :reason="`Delete IAM role '${deletingRole.slug}'`"
            input-test-id="iam-del-role-approval-id-input"
            queue-btn-test-id="iam-del-role-request-approval-btn"
            :disabled="deleteSubmitting"
          />

          <div class="modal-actions">
            <button type="button" class="btn btn-secondary" :disabled="deleteSubmitting" @click="closeDeleteModal">Cancel</button>
            <button type="button" class="btn btn-danger" data-testid="iam-confirm-delete-role-btn" :disabled="deleteSubmitting || Boolean(deleteApprovalError)" @click="confirmDeleteRole">
              <span v-if="deleteSubmitting" class="spinner" aria-hidden="true" />
              <span>{{ deleteSubmitting ? 'Deleting...' : 'Delete Role' }}</span>
            </button>
          </div>
        </section>
      </div>
    </Teleport>
  </section>
</template>

<style scoped>
.iam-roles-section { display: flex; flex-direction: column; gap: 12px; margin-top: 8px; min-width: 0; }
.iam-roles-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.iam-roles-title-group, .cell-col, .iam-role-form { display: flex; flex-direction: column; gap: 8px; min-width: 0; }
.iam-roles-title-group, .cell-col { gap: 4px; }
.iam-roles-head-actions, .role-name-row, .cap-cell, .cap-group-actions, .cap-item-head { display: inline-flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.section-heading, .modal-title { font-size: var(--text-title-sm); font-weight: 600; }
.row-actions { display: inline-flex; align-items: center; justify-content: flex-end; gap: 8px; flex-wrap: wrap; }
.sub-copy { font-size: 11px; color: var(--text-muted); overflow-wrap: anywhere; margin: 0; }
.m-head, .modal-head, .cap-group-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.m-meta { font-size: var(--text-caption); color: var(--text-secondary); }
.m-actions { justify-content: flex-start; }
.iam-role-dialog { width: min(820px, 95vw); display: flex; flex-direction: column; gap: 12px; }
.iam-del-dialog { width: min(500px, 95vw); display: flex; flex-direction: column; gap: 12px; }
.modal-alert { margin: 0; }
.err-copy { flex: 1; }
.form-grid-2, .cap-items-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
.field-err { font-size: var(--text-caption); color: var(--color-status-offline); }
.cap-matrix { display: flex; flex-direction: column; gap: 12px; max-height: 46dvh; overflow-y: auto; padding-right: 4px; }
.cap-group-card { margin: 0; padding: 12px; border-radius: var(--rounded-md); border: 1px solid var(--color-border-subtle); background-color: var(--surface-1); display: flex; flex-direction: column; gap: 8px; }
.cap-group-title { display: inline-flex; align-items: center; gap: 8px; font-size: var(--text-body-sm); font-weight: 600; color: var(--text-primary); }
.cap-item { display: flex; align-items: flex-start; gap: 8px; padding: 8px 12px; border-radius: var(--rounded-sm); border: 1px solid var(--color-border-subtle); background-color: var(--bg-field); cursor: pointer; transition: border-color 0.14s ease, background-color 0.14s ease; }
.cap-item:hover { border-color: var(--border-interactive-hover); }
.cap-item.is-selected { border-color: var(--border-pill-sky); background-color: var(--bg-tonal-subtle); }
.cap-checkbox { margin-top: 2px; accent-color: var(--color-primary); flex-shrink: 0; }
.cap-item-copy { display: flex; flex-direction: column; gap: 2px; min-width: 0; flex: 1; }
.cap-item-label { font-size: var(--text-caption); font-weight: 500; color: var(--text-primary); }
.cap-item-code { font-size: 11px; color: var(--text-muted); word-break: break-all; }
.fe-toggle-row { display: flex; justify-content: flex-start; }
.del-copy { font-size: var(--text-body-sm); color: var(--text-secondary); margin: 0; }
.modal-actions { display: flex; justify-content: flex-end; gap: 8px; flex-wrap: wrap; margin-top: 4px; }
@media (max-width: 767.98px) { .form-grid-2, .cap-items-grid { grid-template-columns: 1fr; } }
</style>
