<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import {
  getWorkspaceSettings,
  listApiKeys,
  listAuditEvents,
  listWorkspaceMembers,
  type ApiKeySummaryDto,
  type AuditEventDto,
  type WorkspaceMemberDto,
  type WorkspaceSettingsDto,
} from '@/api/settings';
import { useAuthStore } from '@/stores/authStore';
import PageHeader from '@/components/common/PageHeader.vue';
import UnderlineTabs from '@/components/common/UnderlineTabs.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import GeneralSecurityTab from '@/components/settings/GeneralSecurityTab.vue';
import TotpEnrollModal from '@/components/settings/TotpEnrollModal.vue';
import RbacAccessTab from '@/components/settings/RbacAccessTab.vue';
import ChannelsTab from '@/components/settings/ChannelsTab.vue';
import AuditLedgerTab from '@/components/settings/AuditLedgerTab.vue';
import AuditDiffDrawer from '@/components/settings/AuditDiffDrawer.vue';
import { isAbortError } from '@/utils/format';

type SettingsTab = 'general' | 'access' | 'channels' | 'audit';

const route = useRoute();
const router = useRouter();
const auth = useAuthStore();

function normalizeTab(raw: unknown): SettingsTab {
  if (raw === 'access' || raw === 'channels' || raw === 'audit') return raw;
  return 'general';
}

const activeTab = ref<SettingsTab>(normalizeTab(route.query.tab));
const settings = ref<WorkspaceSettingsDto | null>(null);
const members = ref<WorkspaceMemberDto[]>([]);
const apiKeys = ref<ApiKeySummaryDto[]>([]);
const auditEvents = ref<AuditEventDto[]>([]);
const auditCursor = ref<string | null>(null);
const auditHasMore = ref(false);
const auditSearch = ref('');
const auditStepUpOnly = ref(false);
const inspectAudit = ref<AuditEventDto | null>(null);
const totpEnrollOpen = ref(false);
const loading = ref(false);
const errorMessage = ref<string | null>(null);

let controller: AbortController | null = null;

const tabs = computed(() => [
  { id: 'general', label: 'General & Security' },
  { id: 'access', label: 'Users & RBAC', count: members.value.length },
  { id: 'channels', label: 'Notification Channels' },
  { id: 'audit', label: 'Audit Ledger' },
]);

watch(
  () => route.query.tab,
  (q) => {
    if (!auth.isAdmin && q !== 'security') {
      void router.replace('/');
      return;
    }
    activeTab.value = normalizeTab(q);
  },
);

async function loadAdminData(): Promise<void> {
  if (!auth.isAdmin) return;
  controller?.abort();
  controller = new AbortController();
  loading.value = true;
  errorMessage.value = null;
  try {
    const [setRes, memRes, keyRes, audRes] = await Promise.all([
      getWorkspaceSettings(controller.signal),
      listWorkspaceMembers({ limit: 100 }, controller.signal),
      listApiKeys(controller.signal),
      listAuditEvents(
        {
          limit: 50,
          ...(auditStepUpOnly.value ? { step_up: true } : {}),
          ...(auditSearch.value.trim() ? { q: auditSearch.value.trim() } : {}),
        },
        controller.signal,
      ),
    ]);
    settings.value = setRes.data;
    auth.syncWorkspaceName(setRes.data.workspace_id, setRes.data.name);
    members.value = Array.isArray(memRes.data) ? memRes.data : [];
    apiKeys.value = Array.isArray(keyRes.data) ? keyRes.data : [];
    auditEvents.value = Array.isArray(audRes.data) ? audRes.data : [];
    auditCursor.value = audRes.meta.next_cursor ?? null;
    auditHasMore.value = Boolean(audRes.meta.has_more);
  } catch (err) {
    if (isAbortError(err)) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to load workspace settings.';
  } finally {
    loading.value = false;
  }
}

async function reloadAudit(): Promise<void> {
  if (!auth.isAdmin) return;
  loading.value = true;
  errorMessage.value = null;
  try {
    const res = await listAuditEvents({
      limit: 50,
      ...(auditStepUpOnly.value ? { step_up: true } : {}),
      ...(auditSearch.value.trim() ? { q: auditSearch.value.trim() } : {}),
    });
    auditEvents.value = Array.isArray(res.data) ? res.data : [];
    auditCursor.value = res.meta.next_cursor ?? null;
    auditHasMore.value = Boolean(res.meta.has_more);
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to load audit events.';
  } finally {
    loading.value = false;
  }
}

async function loadMoreAudit(): Promise<void> {
  if (!auth.isAdmin || !auditCursor.value) return;
  loading.value = true;
  try {
    const res = await listAuditEvents({
      cursor: auditCursor.value,
      limit: 50,
      ...(auditStepUpOnly.value ? { step_up: true } : {}),
      ...(auditSearch.value.trim() ? { q: auditSearch.value.trim() } : {}),
    });
    auditEvents.value = [...auditEvents.value, ...(res.data ?? [])];
    auditCursor.value = res.meta.next_cursor ?? null;
    auditHasMore.value = Boolean(res.meta.has_more);
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to load more audit events.';
  } finally {
    loading.value = false;
  }
}

watch([auditSearch, auditStepUpOnly], () => {
  if (auth.isAdmin && activeTab.value === 'audit') {
    void reloadAudit();
  }
});

function handleSettingsUpdated(next: WorkspaceSettingsDto): void {
  settings.value = next;
  auth.syncWorkspaceName(next.workspace_id, next.name);
}

onMounted(() => {
  if (!auth.isAdmin) {
    if (route.query.tab !== 'security') {
      void router.replace('/');
    }
    return;
  }
  void loadAdminData();
});

onUnmounted(() => controller?.abort());
</script>

<template>
  <div class="view-container">
    <PageHeader
      :title="auth.isAdmin ? 'Settings' : 'Account Security'"
      :description="
        auth.isAdmin
          ? 'Workspace configuration, TOTP 2FA enrollment, RBAC members, notification channels, and immutable audit ledger.'
          : 'Manage your personal TOTP two-factor authentication and recovery codes.'
      "
    >
      <template v-if="auth.isAdmin" #actions>
        <button type="button" class="btn btn-secondary btn-sm" :disabled="loading" @click="loadAdminData">
          <span v-if="loading" class="spinner" aria-hidden="true" /><BaseIcon v-else name="refresh" :size="14" />
          <span>Sync</span>
        </button>
      </template>
    </PageHeader>

    <div v-if="errorMessage" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="16" /><span class="err-copy">{{ errorMessage }}</span>
      <button type="button" class="btn btn-secondary btn-xs" @click="loadAdminData">Retry</button>
    </div>

    <template v-if="auth.isAdmin">
      <UnderlineTabs v-model="activeTab" :tabs="tabs" query-param="tab" sync-url />

      <GeneralSecurityTab
        v-if="activeTab === 'general'"
        :is-admin="true"
        :settings="settings"
        @updated="handleSettingsUpdated"
        @open-enroll="totpEnrollOpen = true"
      />

      <RbacAccessTab
        v-else-if="activeTab === 'access'"
        :members="members"
        :api-keys="apiKeys"
        :loading="loading"
        :error="errorMessage"
        @reload="loadAdminData"
      />

      <ChannelsTab
        v-else-if="activeTab === 'channels'"
        :settings="settings"
        @updated="handleSettingsUpdated"
      />

      <AuditLedgerTab
        v-else
        :events="auditEvents"
        :loading="loading"
        :error="errorMessage"
        :has-more="auditHasMore"
        :search="auditSearch"
        :step-up-only="auditStepUpOnly"
        @update:search="auditSearch = $event"
        @update:step-up-only="auditStepUpOnly = $event"
        @inspect="inspectAudit = $event"
        @retry="reloadAudit"
        @load-more="loadMoreAudit"
      />

      <AuditDiffDrawer :open="Boolean(inspectAudit)" :event="inspectAudit" @close="inspectAudit = null" />
    </template>

    <GeneralSecurityTab
      v-else-if="route.query.tab === 'security'"
      :is-admin="false"
      :settings="null"
      @open-enroll="totpEnrollOpen = true"
    />

    <TotpEnrollModal :open="totpEnrollOpen" @close="totpEnrollOpen = false" />
  </div>
</template>

<style scoped>
.err-copy { flex: 1; }
</style>
