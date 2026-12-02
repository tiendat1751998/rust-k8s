<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import {
  addWorkspaceMember,
  createApiKey,
  inviteWorkspaceMember,
  removeWorkspaceMember,
  revokeApiKey,
  updateWorkspaceMemberRole,
  type ApiKeySummaryDto,
  type CreatedApiKeyDto,
  type WorkspaceMemberDto,
} from '@/api/settings';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore, type WorkspaceRole } from '@/stores/authStore';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import RotateApiKeyModal from '@/components/settings/RotateApiKeyModal.vue';
import { formatRelativeTime } from '@/utils/format';

const props = withDefaults(
  defineProps<{
    members: WorkspaceMemberDto[];
    apiKeys: ApiKeySummaryDto[];
    loading: boolean;
    error: string | null;
    requireFourEyes?: boolean;
  }>(),
  {
    requireFourEyes: false,
  },
);

const emit = defineEmits<{
  reload: [];
}>();

const app = useAppStore();
const auth = useAuthStore();
const inviteEmailId = `rbac-email-${useId()}`;
const inviteRoleId = `rbac-role-${useId()}`;
const keyLabelId = `ak-label-${useId()}`;

const search = ref('');
const roleFilter = ref<'all' | WorkspaceRole>('all');
const inviteOpen = ref(false);
const inviteMode = ref<'add' | 'invite'>('add');
const inviteEmail = ref('');
const inviteRole = ref<WorkspaceRole>('operator');
const issuedInviteToken = ref<string | null>(null);
const keyFormOpen = ref(false);
const keyLabel = ref('');
const createdApiKey = ref<CreatedApiKeyDto | null>(null);
const rotateTargetKey = ref<ApiKeySummaryDto | null>(null);
const copiedKey = ref(false);
const busyId = ref<string | null>(null);
const localError = ref<string | null>(null);
let copyTimer: ReturnType<typeof setTimeout> | null = null;

const asMember = (row: Record<string, unknown>): WorkspaceMemberDto => row as unknown as WorkspaceMemberDto;
const asKey = (row: Record<string, unknown>): ApiKeySummaryDto => row as unknown as ApiKeySummaryDto;

const memberColumns: TableColumn[] = [
  { key: 'user', label: 'User Email & Display Name' },
  { key: 'role', label: 'Role' },
  { key: 'totp', label: '2FA Status' },
  { key: 'actions', label: 'Actions', align: 'right' },
];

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

function openMemberForm(mode: 'add' | 'invite'): void {
  if (inviteOpen.value && inviteMode.value === mode) {
    inviteOpen.value = false;
  } else {
    inviteMode.value = mode;
    inviteOpen.value = true;
  }
}

async function submitInvite(): Promise<void> {
  const trimmedEmail = inviteEmail.value.trim();
  if (!trimmedEmail) return;
  localError.value = null;
  busyId.value = 'invite';
  try {
    const normalizedEmail = trimmedEmail.toLowerCase();
    let stepUpToken: string | undefined;
    if (inviteRole.value === 'admin') {
      const action = inviteMode.value === 'invite' ? 'member.invite_admin' : 'member.add_admin';
      const token = await app.requestStepUp({
        actionSummary: `${inviteMode.value === 'invite' ? 'Invite' : 'Add'} Admin (${normalizedEmail})`,
        resourceId: normalizedEmail,
        action,
        targetId: normalizedEmail,
      });
      if (!token) return;
      stepUpToken = token;
    }
    if (inviteMode.value === 'invite') {
      const res = await inviteWorkspaceMember({ email: trimmedEmail, role: inviteRole.value }, stepUpToken);
      issuedInviteToken.value = res.data.token;
    } else {
      await addWorkspaceMember({ email: trimmedEmail, role: inviteRole.value }, stepUpToken);
    }
    inviteEmail.value = '';
    inviteOpen.value = false;
    emit('reload');
  } catch (err) {
    localError.value = err instanceof Error ? err.message : 'Failed to add workspace member.';
  } finally {
    busyId.value = null;
  }
}

async function onRoleChange(member: WorkspaceMemberDto, event: Event): Promise<void> {
  const select = event.target as HTMLSelectElement;
  const nextRole = select.value as WorkspaceRole;
  if (nextRole === member.role) return;
  localError.value = null;
  busyId.value = member.user_id;
  try {
    let stepUpToken: string | undefined;
    if (member.role !== 'admin' && nextRole === 'admin') {
      const token = await app.requestStepUp({
        actionSummary: `Promote ${member.email} to Admin`,
        resourceId: member.user_id,
        action: 'member.promote_admin',
        targetId: member.user_id,
      });
      if (!token) {
        select.value = member.role;
        return;
      }
      stepUpToken = token;
    }
    await updateWorkspaceMemberRole(member.user_id, nextRole, stepUpToken);
    emit('reload');
  } catch (err) {
    select.value = member.role;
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
  if (!keyLabel.value.trim()) return;
  localError.value = null;
  busyId.value = 'create-key';
  try {
    const res = await createApiKey({ label: keyLabel.value.trim() });
    createdApiKey.value = res.data;
    keyLabel.value = '';
    keyFormOpen.value = false;
    emit('reload');
  } catch (err) {
    localError.value = err instanceof Error ? err.message : 'Failed to create API key.';
  } finally {
    busyId.value = null;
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

async function copyNewKey(): Promise<void> {
  if (!createdApiKey.value) return;
  try {
    await navigator.clipboard.writeText(createdApiKey.value.api_key);
    copiedKey.value = true;
    if (copyTimer) clearTimeout(copyTimer);
    copyTimer = setTimeout(() => {
      copiedKey.value = false;
    }, 2000);
  } catch (err) {
    localError.value = err instanceof Error ? err.message : 'Clipboard copy unavailable.';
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
    rotateTargetKey.value = null;
  },
);

onUnmounted(() => {
  if (copyTimer) clearTimeout(copyTimer);
  createdApiKey.value = null;
  rotateTargetKey.value = null;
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
        <select v-model="roleFilter" class="select select-sm role-sel" aria-label="Filter by role">
          <option value="all">All Roles</option>
          <option value="admin">Admin</option>
          <option value="operator">Operator</option>
          <option value="viewer">Viewer</option>
        </select>
      </template>
      <template #actions>
        <button type="button" class="btn btn-secondary btn-sm" data-testid="add-member-toggle-btn" @click="openMemberForm('add')">
          Add Member
        </button>
        <button type="button" class="btn btn-secondary btn-sm" data-testid="invite-member-toggle-btn" @click="openMemberForm('invite')">
          Invite Member
        </button>
        <button type="button" class="btn btn-primary btn-sm" @click="keyFormOpen = !keyFormOpen">
          Create API Key
        </button>
      </template>
    </FilterToolbar>

    <form v-if="inviteOpen" class="card inline-form" data-testid="member-submit-form" @submit.prevent="submitInvite">
      <div class="field-group inline-grow">
        <label :for="inviteEmailId" class="field-label">{{ inviteMode === 'invite' ? 'Invite Email' : 'Existing User Email' }}</label>
        <input :id="inviteEmailId" v-model="inviteEmail" data-testid="member-email-input" type="email" class="input input-sm" placeholder="operator@local" required />
      </div>
      <div class="field-group">
        <label :for="inviteRoleId" class="field-label">Role</label>
        <select :id="inviteRoleId" v-model="inviteRole" data-testid="member-role-select" class="select select-sm">
          <option value="viewer">Viewer</option>
          <option value="operator">Operator</option>
          <option value="admin">Admin</option>
        </select>
      </div>
      <button type="submit" class="btn btn-primary btn-sm" :disabled="busyId === 'invite'">
        {{ inviteMode === 'invite' ? 'Invite' : 'Add' }}
      </button>
    </form>

    <div v-if="issuedInviteToken" class="card reveal-box" role="status">
      <div class="reveal-head">
        <span class="font-semibold">Invitation Token Issued (shown once)</span>
        <button type="button" class="btn btn-ghost btn-xs" @click="issuedInviteToken = null">Dismiss</button>
      </div>
      <code class="font-mono key-plain">{{ issuedInviteToken }}</code>
    </div>

    <form v-if="keyFormOpen" class="card inline-form" @submit.prevent="submitCreateKey">
      <div class="field-group inline-grow">
        <label :for="keyLabelId" class="field-label">API Key Label</label>
        <input :id="keyLabelId" v-model="keyLabel" type="text" class="input input-sm" placeholder="ci-deploy-readonly" required />
      </div>
      <button type="submit" class="btn btn-primary btn-sm" :disabled="busyId === 'create-key'">Issue Key</button>
    </form>

    <div v-if="createdApiKey" class="card reveal-box" role="status">
      <div class="reveal-head">
        <span class="font-semibold">New API Key Issued (shown once): {{ createdApiKey.label }}</span>
        <button type="button" class="btn btn-ghost btn-xs" @click="createdApiKey = null">Dismiss</button>
      </div>
      <div class="reveal-row">
        <code class="font-mono key-plain">{{ createdApiKey.api_key }}</code>
        <button type="button" class="btn btn-secondary btn-xs" @click="copyNewKey">
          <BaseIcon :name="copiedKey ? 'check' : 'copy'" :size="13" /><span>{{ copiedKey ? 'Copied' : 'Copy' }}</span>
        </button>
      </div>
    </div>

    <OperationalTable
      :columns="memberColumns"
      :rows="(filteredMembers as unknown as Record<string, unknown>[])"
      row-key="user_id"
      :loading="loading"
      :error="error"
      empty-title="No workspace members"
      empty-description="Add an existing user to grant workspace RBAC access."
      @retry="emit('reload')"
    >
      <template #cell-user="{ row }">
        <div class="cell-col">
          <span class="font-semibold">{{ asMember(row).display_name }}</span>
          <span class="sub-copy font-mono">{{ asMember(row).email }}</span>
        </div>
      </template>
      <template #cell-role="{ row }">
        <select
          :value="asMember(row).role"
          class="select select-sm role-sel"
          :aria-label="`Role for ${asMember(row).email}`"
          :disabled="busyId === asMember(row).user_id"
          @change="onRoleChange(asMember(row), $event)"
        >
          <option value="admin">Admin</option>
          <option value="operator">Operator</option>
          <option value="viewer">Viewer</option>
        </select>
      </template>
      <template #cell-totp="{ row }">
        <StatusDot
          :status="asMember(row).totp_enabled ? 'enrolled' : 'pending'"
          :label="asMember(row).totp_enabled ? 'Enrolled' : 'Pending'"
        />
      </template>
      <template #cell-actions="{ row }">
        <button
          type="button"
          class="btn btn-danger btn-xs"
          data-testid="remove-member-btn"
          :disabled="busyId === asMember(row).user_id"
          @click="handleRemoveMember(asMember(row))"
        >
          Remove
        </button>
      </template>
    </OperationalTable>

    <section class="keys-section">
      <h2 class="section-heading">Scoped Workspace API Keys</h2>
      <OperationalTable
        :columns="keyColumns"
        :rows="(apiKeys as unknown as Record<string, unknown>[])"
        :loading="loading"
        empty-title="No scoped API keys"
        empty-description="Issue a revocable workspace-scoped API key for CLI or CI automation."
      >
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
          <div class="row-actions m-actions">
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

    <RotateApiKeyModal
      :open="Boolean(rotateTargetKey)"
      :api-key="rotateTargetKey"
      :require-four-eyes="requireFourEyes"
      @close="rotateTargetKey = null"
      @rotated="emit('reload')"
    />
  </div>
</template>

<style scoped>
.rbac-stack { display: flex; flex-direction: column; gap: 14px; min-width: 0; }
.role-sel { width: auto; min-width: 112px; max-width: 100%; }
.inline-form { padding: 12px; display: flex; align-items: flex-end; gap: 10px; flex-wrap: wrap; min-width: 0; }
.inline-grow { flex: 1; min-width: 220px; }
.reveal-box { padding: 12px; display: flex; flex-direction: column; gap: 8px; background-color: var(--color-status-online-bg); min-width: 0; }
.reveal-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.reveal-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; min-width: 0; }
.key-plain { padding: 4px 8px; border-radius: var(--rounded-sm); background-color: var(--bg-terminal); border: 1px solid var(--color-border-subtle); font-size: 12px; word-break: break-all; }
.cell-col { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.sub-copy { font-size: 11px; color: var(--text-muted); overflow-wrap: anywhere; }
.keys-section { display: flex; flex-direction: column; gap: 8px; margin-top: 6px; min-width: 0; }
.section-heading { font-size: var(--text-title-sm); font-weight: 600; }
.lineage-badge { width: fit-content; }
.row-actions { display: inline-flex; align-items: center; justify-content: flex-end; gap: 6px; flex-wrap: wrap; }
.m-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; min-width: 0; }
.m-title { min-width: 0; overflow-wrap: anywhere; }
.m-meta { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 10px; font-size: var(--text-caption); color: var(--text-secondary); min-width: 0; }
.m-actions { justify-content: flex-start; }

@media (max-width: 767.98px) {
  .inline-grow {
    min-width: 0;
    flex-basis: 100%;
  }
}
</style>
