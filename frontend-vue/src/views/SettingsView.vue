<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { CAPABILITY } from '@/api/iam';
import { WORKSPACE_ROLE, listTelegramMembers, type TelegramMemberDto } from '@/api/m6Gov';
import { findFirstPermittedRoute } from '@/router';
import {
  exportAuditEvents,
  getWorkspaceSettings,
  listApiKeys,
  listAuditEvents,
  listWorkspaceMembers,
  type ApiKeySummaryDto,
  type AuditEventDto,
  type AuditExportFormat,
  type ListAuditFilter,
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

const SETTINGS_TAB = {
  GENERAL: 'general',
  ACCESS: 'access',
  CHANNELS: 'channels',
  AUDIT: 'audit',
} as const;
type SettingsTab = (typeof SETTINGS_TAB)[keyof typeof SETTINGS_TAB];

const LEGACY_RBAC_TAB = 'rbac';
const PERSONAL_SECURITY_TAB = 'security';

const SETTINGS_TAB_MAP: Record<string, SettingsTab> = {
  general: SETTINGS_TAB.GENERAL,
  access: SETTINGS_TAB.ACCESS,
  rbac: SETTINGS_TAB.ACCESS,
  channels: SETTINGS_TAB.CHANNELS,
  audit: SETTINGS_TAB.AUDIT,
};

const route = useRoute();
const router = useRouter();
const auth = useAuthStore();

function normalizeTab(raw: unknown): SettingsTab {
  return typeof raw === 'string' && raw in SETTINGS_TAB_MAP
    ? SETTINGS_TAB_MAP[raw]
    : SETTINGS_TAB.GENERAL;
}

const activeTab = ref<SettingsTab>(normalizeTab(route.query.tab));
const settings = ref<WorkspaceSettingsDto | null>(null);
const members = ref<WorkspaceMemberDto[]>([]);
const telegramMembers = ref<TelegramMemberDto[]>([]);
const apiKeys = ref<ApiKeySummaryDto[]>([]);
const auditEvents = ref<AuditEventDto[]>([]);
const auditCursor = ref<string | null>(null);
const auditHasMore = ref(false);
const auditSearch = ref('');
const auditStepUpOnly = ref(false);
const auditFromDate = ref('');
const auditToDate = ref('');
const auditActionFilter = ref('');
const auditTargetTypeFilter = ref('');
const auditActorUserId = ref('');
const auditExporting = ref(false);
const inspectAudit = ref<AuditEventDto | null>(null);
const totpEnrollOpen = ref(false);
const loading = ref(false);
const errorMessage = ref<string | null>(null);

let controller: AbortController | null = null;
let auditController: AbortController | null = null;

const canManageSettings = computed(() => auth.isAdmin || auth.can(CAPABILITY.SETTINGS_MANAGE));
const canManageIam = computed(() => auth.isAdmin || auth.can(CAPABILITY.IAM_MANAGE));
const canReadAudit = computed(() => auth.isAdmin || auth.can(CAPABILITY.AUDIT_READ));
const canAccessAdminSettings = computed(
  () => canManageSettings.value || canManageIam.value || canReadAudit.value,
);
const showAdminLayout = computed(
  () => canAccessAdminSettings.value && !(route.query.tab === PERSONAL_SECURITY_TAB && !auth.isAdmin),
);

const tabs = computed(() => {
  const items: { id: SettingsTab; label: string; count?: number }[] = [];
  if (canManageSettings.value) {
    items.push({ id: SETTINGS_TAB.GENERAL, label: 'General & Security' });
  }
  if (canManageIam.value) {
    items.push({ id: SETTINGS_TAB.ACCESS, label: 'Users & RBAC', count: members.value.length });
  }
  if (canManageSettings.value) {
    items.push({ id: SETTINGS_TAB.CHANNELS, label: 'Notification Channels' });
  }
  if (canReadAudit.value) {
    items.push({ id: SETTINGS_TAB.AUDIT, label: 'Audit Ledger' });
  }
  return items;
});

function isTabPermitted(tab: SettingsTab): boolean {
  if (tab === SETTINGS_TAB.GENERAL || tab === SETTINGS_TAB.CHANNELS) return canManageSettings.value;
  if (tab === SETTINGS_TAB.ACCESS) return canManageIam.value;
  return canReadAudit.value;
}

function redirectUnauthorizedSettings(): void {
  const fallback = auth.isCustomPolicyOnly
    ? findFirstPermittedRoute((caps) => auth.canAny(caps))
    : '/';
  if (!fallback || fallback === '/settings') {
    void router.replace({ path: '/settings', query: { tab: PERSONAL_SECURITY_TAB } });
  } else {
    void router.replace(fallback);
  }
}

const boundTelegramAdminCount = computed(
  () =>
    telegramMembers.value.filter(
      (m) => m.role === WORKSPACE_ROLE.ADMIN && m.is_active && m.telegram_user_id !== null,
    ).length,
);

watch(
  [() => route.query.tab, canManageSettings, canManageIam, canReadAudit],
  ([q]) => {
    if (!canAccessAdminSettings.value) {
      if (q !== PERSONAL_SECURITY_TAB) {
        redirectUnauthorizedSettings();
      }
      return;
    }
    if (q === PERSONAL_SECURITY_TAB && !auth.isAdmin) {
      return;
    }
    const normalized = normalizeTab(q);
    if (!isTabPermitted(normalized)) {
      const firstPermitted = tabs.value[0]?.id ?? SETTINGS_TAB.GENERAL;
      activeTab.value = firstPermitted;
      if (q !== firstPermitted) {
        void router.replace({ query: { ...route.query, tab: firstPermitted } });
      }
      return;
    }
    activeTab.value = normalized;
    if (q === LEGACY_RBAC_TAB) {
      void router.replace({ query: { ...route.query, tab: SETTINGS_TAB.ACCESS } });
    }
  },
  { immediate: true },
);

function toOptionalUtcIso(localVal: string): string | undefined {
  const clean = localVal.trim();
  if (!clean) return undefined;
  const parsed = new Date(clean);
  return Number.isNaN(parsed.getTime()) ? undefined : parsed.toISOString();
}

function buildCurrentAuditFilter(): Omit<ListAuditFilter, 'cursor' | 'limit'> {
  const fromIso = toOptionalUtcIso(auditFromDate.value);
  const toIso = toOptionalUtcIso(auditToDate.value);
  return {
    ...(auditStepUpOnly.value ? { step_up: true } : {}),
    ...(auditSearch.value.trim() ? { q: auditSearch.value.trim() } : {}),
    ...(auditActionFilter.value.trim() ? { action: auditActionFilter.value.trim() } : {}),
    ...(auditTargetTypeFilter.value.trim() ? { target_type: auditTargetTypeFilter.value.trim() } : {}),
    ...(auditActorUserId.value.trim() ? { actor_user_id: auditActorUserId.value.trim() } : {}),
    ...(fromIso ? { from: fromIso } : {}),
    ...(toIso ? { to: toIso } : {}),
  };
}

function clearAuditFilters(): void {
  auditSearch.value = '';
  auditStepUpOnly.value = false;
  auditFromDate.value = '';
  auditToDate.value = '';
  auditActionFilter.value = '';
  auditTargetTypeFilter.value = '';
  auditActorUserId.value = '';
}

async function handleExportAudit(format: AuditExportFormat): Promise<void> {
  if (!canReadAudit.value || auditExporting.value) return;
  auditExporting.value = true;
  errorMessage.value = null;
  try {
    const res = await exportAuditEvents(format, buildCurrentAuditFilter());
    const url = URL.createObjectURL(res.blob);
    try {
      const a = document.createElement('a');
      a.href = url;
      a.download = res.filename ?? `audit-ledger.${format}`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
    } finally {
      URL.revokeObjectURL(url);
    }
  } catch (err) {
    if (!isAbortError(err)) {
      errorMessage.value = err instanceof Error ? err.message : `Failed to export audit ledger (${format}).`;
    }
  } finally {
    auditExporting.value = false;
  }
}

async function loadAdminData(): Promise<void> {
  if (!canAccessAdminSettings.value) return;
  controller?.abort();
  controller = new AbortController();
  const signal = controller.signal;
  loading.value = true;
  errorMessage.value = null;
  try {
    const [setRes, memRes, keyRes, audRes, tgRes] = await Promise.all([
      canManageSettings.value ? getWorkspaceSettings(signal) : Promise.resolve(null),
      canManageIam.value ? listWorkspaceMembers({ limit: 100 }, signal) : Promise.resolve(null),
      canManageIam.value ? listApiKeys(signal) : Promise.resolve(null),
      canReadAudit.value
        ? listAuditEvents({ limit: 50, ...buildCurrentAuditFilter() }, signal)
        : Promise.resolve(null),
      canManageSettings.value || canManageIam.value
        ? listTelegramMembers(signal).catch(() => null)
        : Promise.resolve(null),
    ]);
    if (setRes) {
      settings.value = setRes.data;
      auth.syncWorkspaceName(setRes.data.workspace_id, setRes.data.name);
    }
    if (memRes) {
      members.value = Array.isArray(memRes.data) ? memRes.data : [];
    }
    if (tgRes) {
      telegramMembers.value = Array.isArray(tgRes.data) ? tgRes.data : [];
    }
    if (keyRes) {
      apiKeys.value = Array.isArray(keyRes.data) ? keyRes.data : [];
    }
    if (audRes) {
      auditEvents.value = Array.isArray(audRes.data) ? audRes.data : [];
      auditCursor.value = audRes.meta.next_cursor ?? null;
      auditHasMore.value = Boolean(audRes.meta.has_more);
    }
  } catch (err) {
    if (isAbortError(err)) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to load workspace settings.';
  } finally {
    loading.value = false;
  }
}

async function reloadAudit(): Promise<void> {
  if (!canReadAudit.value) return;
  auditController?.abort();
  auditController = new AbortController();
  loading.value = true;
  errorMessage.value = null;
  try {
    const res = await listAuditEvents(
      {
        limit: 50,
        ...buildCurrentAuditFilter(),
      },
      auditController.signal,
    );
    auditEvents.value = Array.isArray(res.data) ? res.data : [];
    auditCursor.value = res.meta.next_cursor ?? null;
    auditHasMore.value = Boolean(res.meta.has_more);
  } catch (err) {
    if (isAbortError(err)) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to load audit events.';
  } finally {
    loading.value = false;
  }
}

async function loadMoreAudit(): Promise<void> {
  if (!canReadAudit.value || !auditCursor.value) return;
  loading.value = true;
  try {
    const res = await listAuditEvents(
      {
        cursor: auditCursor.value,
        limit: 50,
        ...buildCurrentAuditFilter(),
      },
      auditController?.signal,
    );
    auditEvents.value = [...auditEvents.value, ...(res.data ?? [])];
    auditCursor.value = res.meta.next_cursor ?? null;
    auditHasMore.value = Boolean(res.meta.has_more);
  } catch (err) {
    if (isAbortError(err)) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to load more audit events.';
  } finally {
    loading.value = false;
  }
}

watch(
  [
    auditSearch,
    auditStepUpOnly,
    auditFromDate,
    auditToDate,
    auditActionFilter,
    auditTargetTypeFilter,
    auditActorUserId,
  ],
  () => {
    if (canReadAudit.value && activeTab.value === SETTINGS_TAB.AUDIT) {
      void reloadAudit();
    }
  },
);

function handleSettingsUpdated(next: WorkspaceSettingsDto): void {
  settings.value = next;
  auth.syncWorkspaceGovernance(next.workspace_id, {
    name: next.name,
    governance_mode: next.governance_mode,
    active_admin_count: next.active_admin_count,
    require_mfa: next.require_mfa,
  });
}

watch(showAdminLayout, (active, prev) => {
  if (active && !prev) {
    void loadAdminData();
  }
});

onMounted(() => {
  if (!canAccessAdminSettings.value) {
    if (route.query.tab !== PERSONAL_SECURITY_TAB) {
      redirectUnauthorizedSettings();
    }
    return;
  }
  if (showAdminLayout.value) {
    void loadAdminData();
  }
});

onUnmounted(() => {
  controller?.abort();
  auditController?.abort();
});
</script>

<template>
  <div class="view-container">
    <PageHeader :title="showAdminLayout ? 'Settings' : 'Account Security'">
      <template v-if="showAdminLayout" #actions>
        <button type="button" class="btn btn-secondary btn-sm" :disabled="loading" @click="loadAdminData">
          <span v-if="loading" class="spinner" aria-hidden="true" /><BaseIcon v-else name="refresh" :size="14" />
          <span>Refresh</span>
        </button>
      </template>
    </PageHeader>

    <div v-if="showAdminLayout" class="settings-content" data-testid="settings-unified-layout">
      <UnderlineTabs v-model="activeTab" :tabs="tabs" query-param="tab" sync-url />

      <div v-if="errorMessage" class="alert-banner" role="alert">
        <BaseIcon name="alert-circle" :size="16" /><span class="err-copy">{{ errorMessage }}</span>
        <button type="button" class="btn btn-secondary btn-xs" @click="loadAdminData">Retry</button>
      </div>

      <GeneralSecurityTab
        v-if="activeTab === SETTINGS_TAB.GENERAL && canManageSettings"
        :is-admin="canManageSettings"
        :settings="settings"
        @updated="handleSettingsUpdated"
        @open-enroll="totpEnrollOpen = true"
      />

      <RbacAccessTab
        v-else-if="activeTab === SETTINGS_TAB.ACCESS && canManageIam"
        :members="members"
        :telegram-members="telegramMembers"
        :api-keys="apiKeys"
        :loading="loading"
        :error="errorMessage"
        :require-four-eyes="Boolean(settings?.require_four_eyes)"
        @reload="loadAdminData"
      />

      <ChannelsTab
        v-else-if="activeTab === SETTINGS_TAB.CHANNELS && canManageSettings"
        :settings="settings"
        :bound-admin-count="boundTelegramAdminCount"
        @updated="handleSettingsUpdated"
      />

      <AuditLedgerTab
        v-else-if="activeTab === SETTINGS_TAB.AUDIT && canReadAudit"
        :events="auditEvents"
        :loading="loading"
        :error="errorMessage"
        :has-more="auditHasMore"
        :search="auditSearch"
        :step-up-only="auditStepUpOnly"
        :from-date="auditFromDate"
        :to-date="auditToDate"
        :action-filter="auditActionFilter"
        :target-type-filter="auditTargetTypeFilter"
        :actor-user-id="auditActorUserId"
        :members="members"
        :exporting="auditExporting"
        @update:search="auditSearch = $event"
        @update:step-up-only="auditStepUpOnly = $event"
        @update:from-date="auditFromDate = $event"
        @update:to-date="auditToDate = $event"
        @update:action-filter="auditActionFilter = $event"
        @update:target-type-filter="auditTargetTypeFilter = $event"
        @update:actor-user-id="auditActorUserId = $event"
        @clear-filters="clearAuditFilters"
        @export="handleExportAudit"
        @inspect="inspectAudit = $event"
        @retry="reloadAudit"
        @load-more="loadMoreAudit"
      />

      <AuditDiffDrawer :open="Boolean(inspectAudit)" :event="inspectAudit" @close="inspectAudit = null" />
    </div>

    <div v-else-if="route.query.tab === 'security'" class="settings-nonadmin">
      <GeneralSecurityTab
        :is-admin="false"
        :settings="null"
        @open-enroll="totpEnrollOpen = true"
      />
    </div>

    <TotpEnrollModal :open="totpEnrollOpen" @close="totpEnrollOpen = false" />
  </div>
</template>

<style scoped>
.err-copy { flex: 1; }

.settings-content {
  min-width: 0;
  width: 100%;
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.settings-nonadmin {
  width: 100%;
  max-width: 1360px;
  min-width: 0;
}
</style>
