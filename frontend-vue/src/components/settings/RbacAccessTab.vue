<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import {
  isFourEyesApprovalRequiredError,
  validateOptionalApprovalUuid,
} from '@/api/approvals';
import { WORKSPACE_ROLE, type TelegramMemberDto } from '@/api/m6Gov';
import {
  ACTION_APIKEY_CREATE,
  addWorkspaceMember,
  buildApiKeyCreateApprovalPayload,
  createApiKey,
  inviteWorkspaceMember,
  removeWorkspaceMember,
  revokeApiKey,
  updateWorkspaceMemberRole,
  type AddWorkspaceMemberRequest,
  type ApiKeySummaryDto,
  type CreatedApiKeyDto,
  type WorkspaceMemberDto,
} from '@/api/settings';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore, type WorkspaceRole } from '@/stores/authStore';
import CopyButton from '@/components/common/CopyButton.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import BindTelegramUidModal from '@/components/settings/BindTelegramUidModal.vue';
import IamRolesPanel from '@/components/settings/IamRolesPanel.vue';
import MemberIamPolicyDrawer from '@/components/settings/MemberIamPolicyDrawer.vue';
import RotateApiKeyModal from '@/components/settings/RotateApiKeyModal.vue';
import { formatRelativeTime, isAbortError } from '@/utils/format';
import { FORM_SELECT_UI, PAGE_SELECT_UI } from '@/utils/selectUi';

const props = withDefaults(
  defineProps<{
    members: WorkspaceMemberDto[];
    telegramMembers?: TelegramMemberDto[];
    apiKeys: ApiKeySummaryDto[];
    loading: boolean;
    error: string | null;
    requireFourEyes?: boolean;
  }>(),
  {
    telegramMembers: () => [],
    requireFourEyes: false,
  },
);

const ROLE_FILTER_ITEMS: { label: string; value: 'all' | WorkspaceRole }[] = [
  { label: 'All Roles', value: 'all' },
  { label: 'Admin', value: WORKSPACE_ROLE.ADMIN },
  { label: 'Operator', value: WORKSPACE_ROLE.OPERATOR },
  { label: 'Viewer', value: WORKSPACE_ROLE.VIEWER },
];

const MEMBER_ROLE_ITEMS: { label: string; value: WorkspaceRole }[] = [
  { label: 'Admin', value: WORKSPACE_ROLE.ADMIN },
  { label: 'Operator', value: WORKSPACE_ROLE.OPERATOR },
  { label: 'Viewer', value: WORKSPACE_ROLE.VIEWER },
];

const emit = defineEmits<{
  reload: [];
}>();

const MEMBER_FORM_MODE = {
  ADD: 'add',
  INVITE: 'invite',
} as const;
type MemberFormMode = (typeof MEMBER_FORM_MODE)[keyof typeof MEMBER_FORM_MODE];

const MIN_LOCAL_PASSWORD_LEN = 12;

const app = useAppStore();
const auth = useAuthStore();
const inviteEmailId = `rbac-email-${useId()}`;
const inviteDisplayNameId = `rbac-display-name-${useId()}`;
const invitePasswordId = `rbac-password-${useId()}`;
const invitePasswordErrorId = `rbac-password-err-${useId()}`;
const inviteRoleId = `rbac-role-${useId()}`;
const keyLabelId = `ak-label-${useId()}`;

const search = ref('');
const roleFilter = ref<'all' | WorkspaceRole>('all');
const inviteOpen = ref(false);
const inviteMode = ref<MemberFormMode>(MEMBER_FORM_MODE.ADD);
const inviteEmail = ref('');
const inviteDisplayName = ref('');
const invitePassword = ref('');
const inviteRole = ref<WorkspaceRole>(WORKSPACE_ROLE.OPERATOR);
const issuedInviteToken = ref<string | null>(null);
const keyFormOpen = ref(false);
const keyLabel = ref('');
const createKeyApprovalId = ref('');
const createKeyFourEyesRequired = ref(false);
const createdApiKey = ref<CreatedApiKeyDto | null>(null);
const rotateTargetKey = ref<ApiKeySummaryDto | null>(null);
const bindTelegramTarget = ref<TelegramMemberDto | null>(null);
const iamTargetMember = ref<WorkspaceMemberDto | null>(null);
const busyId = ref<string | null>(null);
const localError = ref<string | null>(null);

let createKeyController: AbortController | null = null;

const trimmedKeyLabel = computed(() => keyLabel.value.trim());

const showCreateKeyFourEyes = computed(
  () =>
    createKeyFourEyesRequired.value ||
    (props.requireFourEyes && !auth.canBypassFourEyes),
);

const createKeyApprovalError = computed(() =>
  showCreateKeyFourEyes.value ? validateOptionalApprovalUuid(createKeyApprovalId.value) : null,
);

const DEFAULT_CREATE_KEY_MAX_ROLE: WorkspaceRole | null = null;
const DEFAULT_CREATE_KEY_ALLOWED_CIDRS: string[] | null = null;

const createKeyApprovalPayload = computed<Record<string, unknown> | null>(() =>
  trimmedKeyLabel.value
    ? buildApiKeyCreateApprovalPayload(
        trimmedKeyLabel.value,
        null,
        DEFAULT_CREATE_KEY_MAX_ROLE,
        DEFAULT_CREATE_KEY_ALLOWED_CIDRS,
      )
    : null,
);

function resetCreateKeyApprovalState(): void {
  createKeyController?.abort();
  createKeyController = null;
  createKeyApprovalId.value = '';
  createKeyFourEyesRequired.value = false;
}

function toggleKeyForm(): void {
  if (keyFormOpen.value) {
    keyFormOpen.value = false;
    resetCreateKeyApprovalState();
  } else {
    localError.value = null;
    resetCreateKeyApprovalState();
    keyFormOpen.value = true;
  }
}

const asMember = (row: Record<string, unknown>): WorkspaceMemberDto => row as unknown as WorkspaceMemberDto;
const asKey = (row: Record<string, unknown>): ApiKeySummaryDto => row as unknown as ApiKeySummaryDto;

const memberColumns: TableColumn[] = [
  { key: 'user', label: 'User Email & Display Name' },
  { key: 'role', label: 'Role' },
  { key: 'totp', label: '2FA Status' },
  { key: 'telegram_uid', label: 'Telegram UID', mono: true },
  { key: 'actions', label: 'Actions', align: 'right' },
];

const telegramByUserId = computed(() => {
  const map = new Map<string, TelegramMemberDto>();
  for (const tm of props.telegramMembers) {
    map.set(tm.user_id, tm);
  }
  return map;
});

function memberTelegramUid(member: WorkspaceMemberDto): number | null {
  return telegramByUserId.value.get(member.user_id)?.telegram_user_id ?? null;
}

function isMemberFourEyesReady(member: WorkspaceMemberDto): boolean {
  return (
    member.role === WORKSPACE_ROLE.ADMIN &&
    member.is_active &&
    memberTelegramUid(member) !== null
  );
}

function openBindTelegram(member: WorkspaceMemberDto): void {
  const existing = telegramByUserId.value.get(member.user_id);
  bindTelegramTarget.value = existing ?? {
    user_id: member.user_id,
    email: member.email,
    display_name: member.display_name,
    role: member.role,
    is_active: member.is_active,
    telegram_user_id: null,
    created_at: member.created_at,
  };
}

const keyColumns: TableColumn[] = [
  { key: 'label', label: 'Label' },
  { key: 'key_preview', label: 'Key Preview', mono: true },
  { key: 'expires_at', label: 'Expires', mono: true },
  { key: 'status', label: 'Status' },
  { key: 'actions', label: 'Actions', align: 'right' },
];

const filteredMembers = computed(() => {
  const q = search.value.trim().toLowerCase();
  return props.members.filter((m) => {
    if (roleFilter.value !== 'all' && m.role !== roleFilter.value) return false;
    return !q || m.email.toLowerCase().includes(q) || m.display_name.toLowerCase().includes(q);
  });
});

const showLocalProvisionFields = computed(
  () =>
    inviteMode.value === MEMBER_FORM_MODE.ADD &&
    auth.isAdmin &&
    Boolean(auth.user?.is_superadmin),
);

const invitePasswordError = computed<string | null>(() => {
  if (!showLocalProvisionFields.value) return null;
  if (invitePassword.value.length > 0 && invitePassword.value.length < MIN_LOCAL_PASSWORD_LEN) {
    return `Initial password must be at least ${MIN_LOCAL_PASSWORD_LEN} characters.`;
  }
  return null;
});

function clearMemberDraftSecrets(): void {
  invitePassword.value = '';
  inviteDisplayName.value = '';
}

function openMemberForm(mode: MemberFormMode): void {
  clearMemberDraftSecrets();
  if (inviteOpen.value && inviteMode.value === mode) {
    inviteOpen.value = false;
  } else {
    inviteMode.value = mode;
    inviteOpen.value = true;
  }
}

async function submitInvite(): Promise<void> {
  const trimmedEmail = inviteEmail.value.trim();
  if (!trimmedEmail || busyId.value === 'invite') return;
  if (invitePasswordError.value) {
    localError.value = invitePasswordError.value;
    return;
  }
  const wsAtStart = auth.workspaceId;
  const isInvite = inviteMode.value === MEMBER_FORM_MODE.INVITE;
  const draftDisplayName = showLocalProvisionFields.value ? inviteDisplayName.value.trim() : '';
  const draftPassword = showLocalProvisionFields.value ? invitePassword.value : '';
  localError.value = null;
  busyId.value = 'invite';
  try {
    const normalizedEmail = trimmedEmail.toLowerCase();
    let stepUpToken: string | undefined;
    if (inviteRole.value === WORKSPACE_ROLE.ADMIN) {
      const action = isInvite ? 'member.invite_admin' : 'member.add_admin';
      const token = await app.requestStepUp({
        actionSummary: `${isInvite ? 'Invite' : 'Add'} Admin (${normalizedEmail})`,
        resourceId: normalizedEmail,
        action,
        targetId: normalizedEmail,
      });
      if (!token || auth.workspaceId !== wsAtStart) return;
      stepUpToken = token;
    }
    if (isInvite) {
      const res = await inviteWorkspaceMember({ email: trimmedEmail, role: inviteRole.value }, stepUpToken);
      if (auth.workspaceId !== wsAtStart) return;
      issuedInviteToken.value = res.data.token;
    } else {
      const payload: AddWorkspaceMemberRequest = {
        email: trimmedEmail,
        role: inviteRole.value,
        ...(draftDisplayName ? { display_name: draftDisplayName } : {}),
        ...(draftPassword ? { password: draftPassword } : {}),
      };
      await addWorkspaceMember(payload, stepUpToken);
    }
    if (auth.workspaceId !== wsAtStart) return;
    inviteEmail.value = '';
    inviteOpen.value = false;
    emit('reload');
  } catch (err) {
    if (auth.workspaceId === wsAtStart) {
      localError.value = err instanceof Error ? err.message : 'Failed to add workspace member.';
    }
  } finally {
    clearMemberDraftSecrets();
    busyId.value = null;
  }
}

async function onRoleChange(member: WorkspaceMemberDto, nextRoleRaw: string | undefined): Promise<void> {
  const nextRole = nextRoleRaw as WorkspaceRole;
  if (!nextRole || nextRole === member.role) return;
  localError.value = null;
  busyId.value = member.user_id;
  try {
    let stepUpToken: string | undefined;
    if (member.role !== WORKSPACE_ROLE.ADMIN && nextRole === WORKSPACE_ROLE.ADMIN) {
      const token = await app.requestStepUp({
        actionSummary: `Promote ${member.email} to Admin`,
        resourceId: member.user_id,
        action: 'member.promote_admin',
        targetId: member.user_id,
      });
      if (!token) {
        return;
      }
      stepUpToken = token;
    }
    await updateWorkspaceMemberRole(member.user_id, nextRole, stepUpToken);
    emit('reload');
  } catch (err) {
    localError.value = err instanceof Error ? err.message : 'Failed to update member role.';
  } finally {
    busyId.value = null;
  }
}

async function handleRemoveMember(member: WorkspaceMemberDto): Promise<void> {
  localError.value = null;
  busyId.value = member.user_id;
  try {
    await removeWorkspaceMember(member.user_id);
    emit('reload');
  } catch (err) {
    localError.value = err instanceof Error ? err.message : 'Failed to remove workspace member.';
  } finally {
    busyId.value = null;
  }
}

async function submitCreateKey(): Promise<void> {
  const cleanLabel = trimmedKeyLabel.value;
  if (!cleanLabel || busyId.value === 'create-key' || createKeyApprovalError.value) return;
  localError.value = null;
  busyId.value = 'create-key';
  createKeyController?.abort();
  const ctrl = new AbortController();
  createKeyController = ctrl;
  try {
    const cleanApprovalId = showCreateKeyFourEyes.value
      ? createKeyApprovalId.value.trim() || undefined
      : undefined;
    const res = await createApiKey(
      {
        label: cleanLabel,
        max_role: DEFAULT_CREATE_KEY_MAX_ROLE,
        allowed_cidrs: DEFAULT_CREATE_KEY_ALLOWED_CIDRS,
      },
      { approvalRequestId: cleanApprovalId, signal: ctrl.signal },
    );
    if (ctrl.signal.aborted) return;
    createdApiKey.value = res.data;
    keyLabel.value = '';
    createKeyApprovalId.value = '';
    createKeyFourEyesRequired.value = false;
    keyFormOpen.value = false;
    emit('reload');
  } catch (err) {
    if (isAbortError(err)) return;
    if (isFourEyesApprovalRequiredError(err)) {
      createKeyFourEyesRequired.value = true;
    }
    localError.value = err instanceof Error ? err.message : 'Failed to create API key.';
  } finally {
    if (createKeyController === ctrl) {
      createKeyController = null;
    }
    if (busyId.value === 'create-key') {
      busyId.value = null;
    }
  }
}

async function handleRevokeKey(key: ApiKeySummaryDto): Promise<void> {
  localError.value = null;
  busyId.value = key.id;
  try {
    await revokeApiKey(key.id);
    emit('reload');
  } catch (err) {
    localError.value = err instanceof Error ? err.message : 'Failed to revoke API key.';
  } finally {
    busyId.value = null;
  }
}

function isKeyExpired(key: ApiKeySummaryDto): boolean {
  const ms = Date.parse(key.expires_at);
  return !Number.isNaN(ms) && ms <= Date.now();
}

function isOwnActiveKey(key: ApiKeySummaryDto): boolean {
  return (
    !key.revoked_at &&
    !isKeyExpired(key) &&
    Boolean(auth.user?.id && key.user_id === auth.user.id)
  );
}

watch(
  () => auth.workspaceId,
  () => {
    resetCreateKeyApprovalState();
    clearMemberDraftSecrets();
    inviteEmail.value = '';
    inviteOpen.value = false;
    issuedInviteToken.value = null;
    keyLabel.value = '';
    keyFormOpen.value = false;
    createdApiKey.value = null;
    rotateTargetKey.value = null;
    bindTelegramTarget.value = null;
    iamTargetMember.value = null;
  },
);

onUnmounted(() => {
  resetCreateKeyApprovalState();
  clearMemberDraftSecrets();
  inviteEmail.value = '';
  createdApiKey.value = null;
  rotateTargetKey.value = null;
  bindTelegramTarget.value = null;
  iamTargetMember.value = null;
  issuedInviteToken.value = null;
});
</script>

<template>
  <div class="rbac-stack">
    <div v-if="localError" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="16" /><span>{{ localError }}</span>
    </div>

    <FilterToolbar v-model:search="search" search-placeholder="Search members by email or name...">
      <template #filters>
        <USelect
          v-model="roleFilter"
          :items="ROLE_FILTER_ITEMS"
          value-key="value"
          label-key="label"
          size="sm"
          class="role-sel"
          :ui="{ ...PAGE_SELECT_UI }"
          aria-label="Filter by role"
          data-testid="rbac-role-filter"
        />
      </template>
      <template #actions>
        <button type="button" class="btn btn-secondary btn-sm" data-testid="add-member-toggle-btn" @click="openMemberForm(MEMBER_FORM_MODE.ADD)">
          Add Member
        </button>
        <button type="button" class="btn btn-secondary btn-sm" data-testid="invite-member-toggle-btn" @click="openMemberForm(MEMBER_FORM_MODE.INVITE)">
          Invite Member
        </button>
        <button type="button" class="btn btn-primary btn-sm" @click="toggleKeyForm">
          Create API Key
        </button>
      </template>
    </FilterToolbar>

    <form v-if="inviteOpen" class="card inline-form" data-testid="member-submit-form" @submit.prevent="submitInvite">
      <div class="field-group inline-grow">
        <label :for="inviteEmailId" class="field-label">
          {{ inviteMode === MEMBER_FORM_MODE.INVITE ? 'Invite Email' : showLocalProvisionFields ? 'User Email' : 'Existing User Email' }}
        </label>
        <input :id="inviteEmailId" v-model="inviteEmail" data-testid="member-email-input" type="email" class="input" placeholder="operator@local" required />
      </div>
      <div v-if="showLocalProvisionFields" class="field-group inline-grow">
        <label :for="inviteDisplayNameId" class="field-label">
          Display Name <span class="optional-hint">(optional)</span>
        </label>
        <input
          :id="inviteDisplayNameId"
          v-model="inviteDisplayName"
          data-testid="rbac-add-display-name"
          type="text"
          class="input"
          placeholder="Jane Operator"
          maxlength="120"
          :disabled="busyId === 'invite'"
        />
      </div>
      <div v-if="showLocalProvisionFields" class="field-group inline-grow">
        <label :for="invitePasswordId" class="field-label">
          Initial Password (creates local account if new — min 12 chars)
        </label>
        <input
          :id="invitePasswordId"
          v-model="invitePassword"
          data-testid="rbac-add-password"
          type="password"
          autocomplete="new-password"
          class="input"
          placeholder="Leave blank for existing user"
          maxlength="128"
          :aria-invalid="Boolean(invitePasswordError)"
          :aria-describedby="invitePasswordError ? invitePasswordErrorId : undefined"
          :disabled="busyId === 'invite'"
        />
      </div>
      <div class="field-group">
        <label :for="inviteRoleId" class="field-label">Role</label>
        <USelect
          :id="inviteRoleId"
          v-model="inviteRole"
          :items="MEMBER_ROLE_ITEMS"
          value-key="value"
          label-key="label"
          class="role-sel"
          :ui="{ ...FORM_SELECT_UI }"
          data-testid="member-role-select"
          aria-label="Member role"
        />
      </div>
      <button type="submit" class="btn btn-primary" :disabled="busyId === 'invite' || Boolean(invitePasswordError)">
        {{ inviteMode === MEMBER_FORM_MODE.INVITE ? 'Invite' : 'Add' }}
      </button>
      <div
        v-if="invitePasswordError"
        :id="invitePasswordErrorId"
        class="inline-full-row field-error"
        role="alert"
        data-testid="rbac-add-password-error"
      >
        {{ invitePasswordError }}
      </div>
    </form>

    <div v-if="issuedInviteToken" class="card reveal-box" role="status">
      <div class="reveal-head">
        <span class="font-semibold">Invitation Token Issued (shown once)</span>
        <button type="button" class="btn btn-ghost btn-xs" @click="issuedInviteToken = null">Dismiss</button>
      </div>
      <div class="reveal-row">
        <code class="font-mono key-plain">{{ issuedInviteToken }}</code>
        <CopyButton :value="issuedInviteToken" size="xs" label="Copy" aria-label="Copy invitation token" />
      </div>
    </div>

    <form
      v-if="keyFormOpen"
      class="card inline-form"
      data-testid="create-api-key-form"
      @submit.prevent="submitCreateKey"
    >
      <div class="field-group inline-grow">
        <label :for="keyLabelId" class="field-label">API Key Label</label>
        <input
          :id="keyLabelId"
          v-model="keyLabel"
          data-testid="create-api-key-label-input"
          type="text"
          class="input"
          placeholder="ci-deploy-readonly"
          :disabled="busyId === 'create-key'"
          required
        />
      </div>
      <button
        type="submit"
        class="btn btn-primary"
        data-testid="create-api-key-submit-btn"
        :disabled="busyId === 'create-key' || !trimmedKeyLabel || Boolean(createKeyApprovalError)"
      >
        Issue Key
      </button>
      <div v-if="showCreateKeyFourEyes" class="inline-full-row">
        <FourEyesApprovalBar
          v-model="createKeyApprovalId"
          :action-kind="ACTION_APIKEY_CREATE"
          :target-id="trimmedKeyLabel"
          :target-label="trimmedKeyLabel || 'API Key'"
          :payload="createKeyApprovalPayload"
          :mandatory="requireFourEyes || createKeyFourEyesRequired"
          :allow-solo-bypass="!createKeyFourEyesRequired"
          :reason="trimmedKeyLabel ? `Create scoped API key '${trimmedKeyLabel}'` : 'Create scoped API key'"
          input-test-id="create-apikey-approval-id-input"
          queue-btn-test-id="create-apikey-queue-approval-btn"
          toggle-helper-test-id="create-apikey-toggle-helper"
          :disabled="busyId === 'create-key'"
        />
      </div>
    </form>

    <div v-if="createdApiKey" class="card reveal-box" role="status">
      <div class="reveal-head">
        <span class="font-semibold">New API Key Issued (shown once): {{ createdApiKey.label }}</span>
        <button type="button" class="btn btn-ghost btn-xs" @click="createdApiKey = null">Dismiss</button>
      </div>
      <div class="reveal-row">
        <code class="font-mono key-plain">{{ createdApiKey.api_key }}</code>
        <CopyButton :value="createdApiKey.api_key" size="xs" label="Copy" aria-label="Copy issued API key" />
      </div>
    </div>

    <OperationalTable
      :columns="memberColumns"
      :rows="(filteredMembers as unknown as Record<string, unknown>[])"
      row-key="user_id"
      :loading="loading"
      :error="error"
      @retry="emit('reload')"
    >
      <template #empty>
        <EmptyState
          icon="users"
          title="No workspace members"
          description="Add an existing user to grant workspace RBAC access."
        />
      </template>
      <template #cell-user="{ row }">
        <div class="cell-col">
          <span class="font-semibold">{{ asMember(row).display_name }}</span>
          <span class="sub-copy font-mono">{{ asMember(row).email }}</span>
        </div>
      </template>
      <template #cell-role="{ row }">
        <USelect
          :model-value="asMember(row).role"
          :items="MEMBER_ROLE_ITEMS"
          value-key="value"
          label-key="label"
          size="sm"
          class="role-sel"
          :ui="{ ...PAGE_SELECT_UI }"
          :aria-label="`Role for ${asMember(row).email}`"
          :data-testid="`member-role-select-${asMember(row).user_id}`"
          :disabled="busyId === asMember(row).user_id"
          @update:model-value="onRoleChange(asMember(row), $event as string)"
        />
      </template>
      <template #cell-totp="{ row }">
        <StatusDot
          :status="asMember(row).totp_enabled ? 'enrolled' : 'pending'"
          :label="asMember(row).totp_enabled ? 'Enrolled' : 'Pending'"
        />
      </template>
      <template #cell-telegram_uid="{ row }">
        <div v-if="memberTelegramUid(asMember(row)) !== null" class="tg-uid-cell">
          <span class="tg-uid-pill tabular-nums font-mono">{{ memberTelegramUid(asMember(row)) }}</span>
          <CopyButton
            :value="String(memberTelegramUid(asMember(row)))"
            size="xs"
            :aria-label="`Copy Telegram UID for ${asMember(row).email}`"
          />
          <span v-if="isMemberFourEyesReady(asMember(row))" class="badge badge-agent">
            <span class="status-dot-6px dot-success" aria-hidden="true" />
            <span>4-Eyes Ready</span>
          </span>
        </div>
        <span v-else class="sub-copy">--</span>
      </template>
      <template #cell-actions="{ row }">
        <div class="row-actions">
          <span
            v-if="asMember(row).role === WORKSPACE_ROLE.ADMIN"
            class="badge badge-sky"
            :data-testid="`member-iam-admin-badge-${asMember(row).user_id}`"
            title="Workspace Admins inherit full access across all resources"
          >
            Full Access
          </span>
          <button
            v-else
            type="button"
            class="btn btn-secondary btn-xs"
            :data-testid="`member-iam-btn-${asMember(row).user_id}`"
            :disabled="busyId === asMember(row).user_id"
            @click="iamTargetMember = asMember(row)"
          >
            Permissions / IAM
          </button>
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            :data-testid="`bind-telegram-btn-${asMember(row).user_id}`"
            :disabled="busyId === asMember(row).user_id"
            @click="openBindTelegram(asMember(row))"
          >
            Bind Telegram
          </button>
          <button
            type="button"
            class="btn btn-danger btn-xs"
            data-testid="remove-member-btn"
            :disabled="busyId === asMember(row).user_id"
            @click="handleRemoveMember(asMember(row))"
          >
            Remove
          </button>
        </div>
      </template>
      <template #mobile-card="{ row }">
        <div class="m-head">
          <div class="cell-col">
            <span class="font-semibold m-title">{{ asMember(row).display_name }}</span>
            <span class="sub-copy font-mono">{{ asMember(row).email }}</span>
          </div>
          <StatusDot
            :status="asMember(row).totp_enabled ? 'enrolled' : 'pending'"
            :label="asMember(row).totp_enabled ? 'Enrolled' : 'Pending'"
          />
        </div>
        <div class="m-meta">
          <USelect
            :model-value="asMember(row).role"
            :items="MEMBER_ROLE_ITEMS"
            value-key="value"
            label-key="label"
            size="sm"
            class="role-sel"
            :ui="{ ...PAGE_SELECT_UI, base: `${PAGE_SELECT_UI.base} max-md:h-11 max-md:min-h-11` }"
            :aria-label="`Role for ${asMember(row).email}`"
            :disabled="busyId === asMember(row).user_id"
            @update:model-value="onRoleChange(asMember(row), $event as string)"
          />
          <div v-if="memberTelegramUid(asMember(row)) !== null" class="tg-uid-cell">
            <span class="tg-uid-pill tabular-nums font-mono">{{ memberTelegramUid(asMember(row)) }}</span>
            <span v-if="isMemberFourEyesReady(asMember(row))" class="badge badge-agent">
              <span class="status-dot-6px dot-success" aria-hidden="true" />
              <span>4-Eyes Ready</span>
            </span>
          </div>
        </div>
        <div class="row-actions mobile-actions m-actions">
          <span
            v-if="asMember(row).role === WORKSPACE_ROLE.ADMIN"
            class="badge badge-sky"
            title="Workspace Admins inherit full access across all resources"
          >
            Full Access
          </span>
          <button
            v-else
            type="button"
            class="btn btn-secondary btn-xs"
            :disabled="busyId === asMember(row).user_id"
            @click="iamTargetMember = asMember(row)"
          >
            Permissions / IAM
          </button>
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            :disabled="busyId === asMember(row).user_id"
            @click="openBindTelegram(asMember(row))"
          >
            Bind Telegram
          </button>
          <button
            type="button"
            class="btn btn-danger btn-xs"
            :disabled="busyId === asMember(row).user_id"
            @click="handleRemoveMember(asMember(row))"
          >
            Remove
          </button>
        </div>
      </template>
    </OperationalTable>

    <section class="keys-section">
      <h2 class="section-heading">Scoped Workspace API Keys</h2>
      <OperationalTable
        :columns="keyColumns"
        :rows="(apiKeys as unknown as Record<string, unknown>[])"
        :loading="loading"
      >
        <template #empty>
          <EmptyState
            icon="key-round"
            title="No scoped API keys"
            description="Issue a workspace-scoped API key for CI or CLI automation."
          />
        </template>
        <template #cell-label="{ row }">
          <div class="cell-col">
            <span class="font-semibold">{{ asKey(row).label }}</span>
            <span v-if="asKey(row).rotated_from_id" class="badge badge-neutral font-mono lineage-badge">
              from:{{ asKey(row).rotated_from_id!.slice(0, 8) }}
            </span>
          </div>
        </template>
        <template #cell-expires_at="{ row }">{{ formatRelativeTime(asKey(row).expires_at) }}</template>
        <template #cell-status="{ row }">
          <StatusDot
            :status="asKey(row).revoked_at ? 'neutral' : 'online'"
            :label="asKey(row).revoked_at ? 'Revoked' : 'Active'"
          />
        </template>
        <template #cell-actions="{ row }">
          <div class="row-actions">
            <button
              v-if="isOwnActiveKey(asKey(row))"
              type="button"
              class="btn btn-secondary btn-xs"
              data-testid="rotate-api-key-btn"
              :disabled="busyId === asKey(row).id"
              @click="rotateTargetKey = asKey(row)"
            >
              Rotate
            </button>
            <button
              type="button"
              class="btn btn-danger btn-xs"
              :disabled="Boolean(asKey(row).revoked_at) || busyId === asKey(row).id"
              @click="handleRevokeKey(asKey(row))"
            >
              {{ asKey(row).revoked_at ? 'Revoked' : 'Revoke' }}
            </button>
          </div>
        </template>
        <template #mobile-card="{ row }">
          <div class="m-head">
            <span class="font-semibold m-title">{{ asKey(row).label }}</span>
            <StatusDot
              :status="asKey(row).revoked_at ? 'neutral' : 'online'"
              :label="asKey(row).revoked_at ? 'Revoked' : 'Active'"
            />
          </div>
          <div class="m-meta font-mono">
            <span>{{ asKey(row).key_preview }}</span>
            <span>expires {{ formatRelativeTime(asKey(row).expires_at) }}</span>
            <span v-if="asKey(row).rotated_from_id" class="badge badge-neutral">
              from:{{ asKey(row).rotated_from_id!.slice(0, 8) }}
            </span>
          </div>
          <div class="row-actions mobile-actions m-actions">
            <button
              v-if="isOwnActiveKey(asKey(row))"
              type="button"
              class="btn btn-secondary btn-xs"
              :disabled="busyId === asKey(row).id"
              @click="rotateTargetKey = asKey(row)"
            >
              Rotate
            </button>
            <button
              type="button"
              class="btn btn-danger btn-xs"
              :disabled="Boolean(asKey(row).revoked_at) || busyId === asKey(row).id"
              @click="handleRevokeKey(asKey(row))"
            >
              {{ asKey(row).revoked_at ? 'Revoked' : 'Revoke' }}
            </button>
          </div>
        </template>
      </OperationalTable>
    </section>

    <IamRolesPanel
      :require-four-eyes="requireFourEyes"
      @changed="emit('reload')"
    />

    <MemberIamPolicyDrawer
      :open="Boolean(iamTargetMember)"
      :member="iamTargetMember"
      :require-four-eyes="requireFourEyes"
      @close="iamTargetMember = null"
      @saved="emit('reload')"
    />

    <RotateApiKeyModal
      :open="Boolean(rotateTargetKey)"
      :api-key="rotateTargetKey"
      :require-four-eyes="requireFourEyes"
      @close="rotateTargetKey = null"
      @rotated="emit('reload')"
    />

    <BindTelegramUidModal
      :open="Boolean(bindTelegramTarget)"
      :member="bindTelegramTarget"
      :current-user-id="auth.user?.id ?? ''"
      @close="bindTelegramTarget = null"
      @saved="emit('reload')"
    />
  </div>
</template>

<style scoped>
.rbac-stack { display: flex; flex-direction: column; gap: 16px; min-width: 0; }
.role-sel { width: auto; min-width: 112px; max-width: 100%; }
.inline-form { padding: 16px; border-radius: var(--rounded-xl); background-color: var(--surface-2); box-shadow: var(--shadow-card-specular); display: flex; align-items: flex-end; gap: 12px; flex-wrap: wrap; min-width: 0; }
.inline-grow { flex: 1; min-width: 220px; }
.inline-full-row { flex: 1 0 100%; min-width: 0; }
.optional-hint { color: var(--text-muted); font-weight: 400; }
.field-error { color: var(--color-status-offline); font-size: var(--text-caption); }
.reveal-box { padding: 16px; border-radius: var(--rounded-lg); box-shadow: var(--shadow-card-specular); display: flex; flex-direction: column; gap: 8px; background-color: var(--color-status-online-bg); min-width: 0; }
.reveal-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.reveal-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; min-width: 0; }
.key-plain { padding: 4px 8px; border-radius: var(--rounded-sm); background-color: var(--bg-terminal); border: 1px solid var(--color-border-subtle); font-size: 12px; word-break: break-all; }
.cell-col { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
.sub-copy { font-size: 11px; color: var(--text-muted); overflow-wrap: anywhere; }
.keys-section { display: flex; flex-direction: column; gap: 8px; margin-top: 8px; min-width: 0; }
.section-heading { font-size: var(--text-title-sm); font-weight: 600; }
.lineage-badge { width: fit-content; }
.tg-uid-cell { display: inline-flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.tg-uid-pill {
  padding: 4px 8px;
  border-radius: var(--rounded-sm);
  background-color: var(--bg-field);
  border: 1px solid var(--color-border-subtle);
  font-size: 12px;
  color: var(--text-primary);
}
.row-actions { display: inline-flex; align-items: center; justify-content: flex-end; gap: 8px; flex-wrap: wrap; }
.m-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; min-width: 0; }
.m-title { min-width: 0; overflow-wrap: anywhere; }
.m-meta { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 12px; font-size: var(--text-caption); color: var(--text-secondary); min-width: 0; }
.m-actions { justify-content: flex-start; }

@media (max-width: 767.98px) {
  .inline-grow {
    min-width: 0;
    flex-basis: 100%;
  }
}
</style>
