<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import {
  BACKUP_DEST_KIND,
  BACKUP_DRIVER,
  deleteBackupPolicy,
  getBackupStorageSummary,
  listBackupPolicies,
  listBackupRuns,
  triggerBackupPolicy,
  updateBackupPolicy,
  verifyBackupRun,
  type BackupPolicyDto,
  type BackupRunDto,
  type BackupRunStatus,
  type BackupStorageSummaryDto,
  type RestoreRunResponse,
} from '@/api/backups';
import { listHosts, type HostSummaryDto } from '@/api/hosts';
import { CAPABILITY } from '@/api/iam';
import { getWorkspaceSettings, type WorkspaceSettingsDto } from '@/api/settings';
import { useAuthStore } from '@/stores/authStore';
import { useAppStore } from '@/stores/appStore';
import PageHeader from '@/components/common/PageHeader.vue';
import CompactSummaryStrip, { type SummaryStripItem } from '@/components/common/CompactSummaryStrip.vue';
import UnderlineTabs from '@/components/common/UnderlineTabs.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import SnapshotsTab from '@/components/backups/SnapshotsTab.vue';
import PoliciesTab from '@/components/backups/PoliciesTab.vue';
import StorageTab from '@/components/backups/StorageTab.vue';
import BackupPolicyDrawer from '@/components/backups/BackupPolicyDrawer.vue';
import BackupJobLogDrawer from '@/components/backups/BackupJobLogDrawer.vue';
import RestoreBackupModal from '@/components/backups/RestoreBackupModal.vue';
import DbOpsPanel from '@/components/backups/DbOpsPanel.vue';
import { computeRatioPct, formatBytes, formatRelativeTime, isAbortError } from '@/utils/format';

const BACKUP_STATUS = {
  SUCCEEDED: 'succeeded',
  FAILED: 'failed',
  QUEUED: 'queued',
  RUNNING: 'running',
} as const;

const BACKUPS_TAB = {
  SNAPSHOTS: 'snapshots',
  POLICIES: 'policies',
  STORAGE: 'storage',
  DB_OPS: 'db-ops',
} as const;
type BackupsTab = (typeof BACKUPS_TAB)[keyof typeof BACKUPS_TAB];

function normalizeBackupsTab(raw: unknown): BackupsTab {
  if (raw === BACKUPS_TAB.POLICIES || raw === BACKUPS_TAB.STORAGE || raw === BACKUPS_TAB.DB_OPS) {
    return raw;
  }
  return BACKUPS_TAB.SNAPSHOTS;
}

const route = useRoute();
const router = useRouter();
const auth = useAuthStore();
const app = useAppStore();

const canReadBackups = computed(() => auth.can(CAPABILITY.BACKUPS_READ));
const canReadHosts = computed(() => auth.can(CAPABILITY.HOSTS_READ));
const canReadSettings = computed(() => auth.isAdmin && auth.can(CAPABILITY.SETTINGS_MANAGE));
const canAccessDbOps = computed(() =>
  auth.canAny([
    CAPABILITY.POSTGRES_READ,
    CAPABILITY.POSTGRES_WRITE,
    CAPABILITY.REDIS_READ,
    CAPABILITY.REDIS_WRITE,
    CAPABILITY.DB_CONNECTIONS_MANAGE,
  ]),
);
const canViewPgHa = computed(() => auth.canAny([CAPABILITY.HOSTS_READ, CAPABILITY.POSTGRES_READ]));

function resolveAllowedTab(raw: unknown): BackupsTab {
  const normalized = normalizeBackupsTab(raw);
  if (!canReadBackups.value && canAccessDbOps.value) {
    return BACKUPS_TAB.DB_OPS;
  }
  if (normalized === BACKUPS_TAB.DB_OPS && !canAccessDbOps.value && canReadBackups.value) {
    return BACKUPS_TAB.SNAPSHOTS;
  }
  return normalized;
}

const activeTab = ref<BackupsTab>(resolveAllowedTab(route.query.tab));
const dbOpsRef = ref<InstanceType<typeof DbOpsPanel> | null>(null);
const runs = ref<BackupRunDto[]>([]);
const runsCursor = ref<string | null>(null);
const runsHasMore = ref(false);
const policies = ref<BackupPolicyDto[]>([]);
const hosts = ref<HostSummaryDto[]>([]);
const settings = ref<WorkspaceSettingsDto | null>(null);
const storageSummary = ref<BackupStorageSummaryDto | null>(null);

const loading = ref(true);
const busyId = ref<string | null>(null);
const errorMessage = ref<string | null>(null);
const actionNotice = ref<string | null>(null);
const search = ref('');
const statusFilter = ref<'all' | BackupRunStatus>('all');
const policyDrawerOpen = ref(false);
const editingPolicy = ref<BackupPolicyDto | null>(null);
const restoreTarget = ref<BackupRunDto | null>(null);
const restoreModalMode = ref<'restore' | 'rollback'>('restore');
const logTargetId = ref<string | null>(null);
const logTargetSnapshot = ref<BackupRunDto | null>(null);

let controller: AbortController | null = null;
let pollTimer: ReturnType<typeof setInterval> | null = null;
let pollInFlight = false;

function isValidStorageSummary(raw: unknown): raw is BackupStorageSummaryDto {
  return Boolean(
    raw &&
      typeof raw === 'object' &&
      !Array.isArray(raw) &&
      Array.isArray((raw as BackupStorageSummaryDto).destinations),
  );
}

function upsertRunInList(nextRun: BackupRunDto): void {
  const idx = runs.value.findIndex((r) => r.id === nextRun.id);
  if (idx >= 0) {
    runs.value = runs.value.map((r) => (r.id === nextRun.id ? nextRun : r));
  } else {
    runs.value = [nextRun, ...runs.value];
  }
}

watch(
  () => route.query.tab,
  (q) => {
    activeTab.value = resolveAllowedTab(q);
  },
);

watch(
  [canReadBackups, canAccessDbOps],
  ([readsBackups, hasDbOps]) => {
    const allowed = resolveAllowedTab(activeTab.value);
    if (allowed !== activeTab.value) {
      activeTab.value = allowed;
    }
    if (!readsBackups && hasDbOps && route.query.tab !== BACKUPS_TAB.DB_OPS) {
      void router.replace({ query: { ...route.query, tab: BACKUPS_TAB.DB_OPS } });
    }
  },
  { immediate: true },
);

const hostNames = computed(() => {
  const m = new Map<string, string>();
  for (const h of hosts.value) m.set(h.id, h.hostname);
  return m;
});

const policiesById = computed(() => {
  const m = new Map<string, BackupPolicyDto>();
  for (const p of policies.value) m.set(p.id, p);
  return m;
});

const activeLogRun = computed(() => {
  if (!logTargetId.value) return null;
  return runs.value.find((r) => r.id === logTargetId.value) ?? logTargetSnapshot.value;
});

const activeLogPolicy = computed(() =>
  activeLogRun.value ? policiesById.value.get(activeLogRun.value.policy_id) ?? null : null,
);

const restorePolicy = computed(() =>
  restoreTarget.value ? policiesById.value.get(restoreTarget.value.policy_id) ?? null : null,
);

const hasActiveRuns = computed(() =>
  runs.value.some(
    (r) => r.status === BACKUP_STATUS.QUEUED || r.status === BACKUP_STATUS.RUNNING,
  ),
);

watch(hasActiveRuns, (active, prevActive) => {
  if (active && !pollTimer) {
    pollTimer = setInterval(() => {
      void refreshRunsOnly();
    }, 2000);
  } else if (!active && pollTimer) {
    clearInterval(pollTimer);
    pollTimer = null;
    if (prevActive) {
      void refreshStorageSummaryOnly();
    }
  }
});

const summaryItems = computed<SummaryStripItem[]>(() => {
  const succeeded = runs.value.filter((r) => r.status === BACKUP_STATUS.SUCCEEDED).length;
  const failed = runs.value.filter((r) => r.status === BACKUP_STATUS.FAILED).length;
  const verified = runs.value.filter((r) => Boolean(r.verified_at)).length;
  const enabledPols = policies.value.filter((p) => p.enabled).length;
  const autoVerifyPols = policies.value.filter((p) => p.auto_verify ?? true).length;
  const s3Count = policies.value.filter(
    (p) => p.dest_kind === BACKUP_DEST_KIND.S3_WORM || p.dest_kind === BACKUP_DEST_KIND.S3_STANDARD,
  ).length;
  const nfsCount = policies.value.filter((p) => p.dest_kind === BACKUP_DEST_KIND.LOCAL_NFS).length;
  const totalBytes = storageSummary.value
    ? storageSummary.value.total_bytes_compressed
    : runs.value.reduce((acc, r) => acc + (r.bytes_compressed ?? 0), 0);
  const pausedPols = policies.value.length - enabledPols;
  const runSubtitle =
    runs.value.length > 0
      ? failed > 0
        ? `${failed} failed · ${verified} verified`
        : verified > 0
          ? `${verified} verified`
          : undefined
      : undefined;
  const policySubtitle =
    policies.value.length > 0
      ? [
          autoVerifyPols > 0 ? `${autoVerifyPols} auto-verify` : '',
          pausedPols > 0 ? `${pausedPols} paused` : '',
        ]
          .filter(Boolean)
          .join(' · ') || undefined
      : undefined;
  const bytesSubtitle = storageSummary.value?.last_verified_at
    ? `Last verified ${formatRelativeTime(storageSummary.value.last_verified_at)}`
    : undefined;

  return [
    {
      key: 'runs',
      label: 'Succeeded Runs',
      value: `${succeeded} / ${runs.value.length}`,
      tone: failed > 0 ? 'warning' : succeeded > 0 ? 'success' : 'neutral',
      icon: 'database',
      ...(runSubtitle ? { subtitle: runSubtitle } : {}),
      ratioTone: 'emerald',
      ...(runs.value.length > 0 ? { ratio: computeRatioPct(succeeded, runs.value.length) } : {}),
    },
    {
      key: 'policies',
      label: 'Active Policies',
      value: `${enabledPols} / ${policies.value.length}`,
      tone: enabledPols > 0 ? 'success' : 'neutral',
      icon: 'shield',
      ...(policySubtitle ? { subtitle: policySubtitle } : {}),
      ratioTone: 'sky',
      ...(policies.value.length > 0 ? { ratio: computeRatioPct(enabledPols, policies.value.length) } : {}),
    },
    {
      key: 'dests',
      label: 'Destinations',
      value: `${s3Count} S3 / ${nfsCount} NFS`,
      tone: 'neutral',
      icon: 'hard-drive',
    },
    {
      key: 'bytes',
      label: 'Total Compressed',
      value: totalBytes > 0 ? formatBytes(totalBytes) : storageSummary.value ? '0 B' : '--',
      tone: 'neutral',
      icon: 'layers',
      ...(bytesSubtitle ? { subtitle: bytesSubtitle } : {}),
    },
  ];
});

const tabs = computed(() => {
  const items: Array<{ id: BackupsTab; label: string; count?: number }> = [];
  if (canReadBackups.value) {
    items.push(
      { id: BACKUPS_TAB.SNAPSHOTS, label: 'Snapshots', count: runs.value.length },
      { id: BACKUPS_TAB.POLICIES, label: 'Policies', count: policies.value.length },
      { id: BACKUPS_TAB.STORAGE, label: 'Storage & X25519 Keys' },
    );
  }
  if (canAccessDbOps.value) {
    items.push({ id: BACKUPS_TAB.DB_OPS, label: 'Database Ops' });
  }
  return items;
});

const isDbOpsTab = computed(() => activeTab.value === BACKUPS_TAB.DB_OPS);

function handleSyncOrRefresh(): void {
  if (isDbOpsTab.value) {
    void dbOpsRef.value?.refreshAll();
    return;
  }
  void loadAll();
}

async function refreshStorageSummaryOnly(): Promise<void> {
  if (!canReadBackups.value) return;
  const reqWs = auth.workspaceId;
  const reqSignal = controller?.signal;
  try {
    const res = await getBackupStorageSummary(reqSignal);
    if (reqSignal?.aborted || auth.workspaceId !== reqWs) return;
    if (isValidStorageSummary(res.data)) {
      storageSummary.value = res.data;
    }
  } catch {
    // Non-fatal background refresh; primary loadAll surfaces errors with Retry.
  }
}

async function refreshRunsOnly(): Promise<void> {
  if (!canReadBackups.value || pollInFlight) return;
  const reqWs = auth.workspaceId;
  const reqController = controller;
  pollInFlight = true;
  try {
    const res = await listBackupRuns({ limit: 100 }, reqController?.signal);
    if (reqController?.signal.aborted || auth.workspaceId !== reqWs) return;
    runs.value = Array.isArray(res.data) ? res.data : [];
    runsCursor.value = res.meta.next_cursor ?? null;
    runsHasMore.value = Boolean(res.meta.has_more);
  } catch (err) {
    if (!isAbortError(err) && auth.workspaceId === reqWs && !reqController?.signal.aborted) {
      errorMessage.value = err instanceof Error ? err.message : 'Failed to refresh backup runs.';
    }
  } finally {
    if (controller === reqController) {
      pollInFlight = false;
    }
  }
}

async function loadAll(): Promise<void> {
  controller?.abort();
  const reqController = new AbortController();
  controller = reqController;
  const reqWs = auth.workspaceId;
  errorMessage.value = null;

  if (!canReadBackups.value && !canReadHosts.value && !canReadSettings.value) {
    runs.value = [];
    policies.value = [];
    storageSummary.value = null;
    hosts.value = [];
    settings.value = null;
    loading.value = false;
    return;
  }

  loading.value = true;
  try {
    const [runRes, polRes, sumRes, hostRes, setRes] = await Promise.all([
      canReadBackups.value ? listBackupRuns({ limit: 100 }, reqController.signal) : Promise.resolve(null),
      canReadBackups.value ? listBackupPolicies({ limit: 100 }, reqController.signal) : Promise.resolve(null),
      canReadBackups.value ? getBackupStorageSummary(reqController.signal).catch(() => null) : Promise.resolve(null),
      canReadHosts.value ? listHosts({ limit: 100 }, reqController.signal).catch(() => null) : Promise.resolve(null),
      canReadSettings.value ? getWorkspaceSettings(reqController.signal).catch(() => null) : Promise.resolve(null),
    ]);
    if (reqController.signal.aborted || auth.workspaceId !== reqWs) return;
    if (runRes) {
      runs.value = Array.isArray(runRes.data) ? runRes.data : [];
      runsCursor.value = runRes.meta.next_cursor ?? null;
      runsHasMore.value = Boolean(runRes.meta.has_more);
    } else {
      runs.value = [];
      runsCursor.value = null;
      runsHasMore.value = false;
    }
    policies.value = polRes && Array.isArray(polRes.data) ? polRes.data : [];
    storageSummary.value = sumRes && isValidStorageSummary(sumRes.data) ? sumRes.data : null;
    if (hostRes?.data) hosts.value = hostRes.data;
    settings.value = setRes?.data ?? null;
  } catch (err) {
    if (isAbortError(err) || reqController.signal.aborted || auth.workspaceId !== reqWs) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to load backup vault.';
  } finally {
    if (controller === reqController) {
      loading.value = false;
    }
  }
}

watch(
  () => auth.workspaceId,
  (nextWs, prevWs) => {
    if (!nextWs || nextWs === prevWs) return;
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
    pollInFlight = false;
    controller?.abort();
    runs.value = [];
    runsCursor.value = null;
    runsHasMore.value = false;
    policies.value = [];
    hosts.value = [];
    settings.value = null;
    storageSummary.value = null;
    actionNotice.value = null;
    errorMessage.value = null;
    busyId.value = null;
    policyDrawerOpen.value = false;
    editingPolicy.value = null;
    restoreTarget.value = null;
    logTargetId.value = null;
    logTargetSnapshot.value = null;
    void loadAll();
  },
);

async function loadMoreRuns(): Promise<void> {
  if (!canReadBackups.value || !runsCursor.value) return;
  try {
    const res = await listBackupRuns({ cursor: runsCursor.value, limit: 100 });
    runs.value = [...runs.value, ...(res.data ?? [])];
    runsCursor.value = res.meta.next_cursor ?? null;
    runsHasMore.value = Boolean(res.meta.has_more);
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to load older runs.';
  }
}

async function handleVerify(run: BackupRunDto): Promise<void> {
  busyId.value = run.id;
  errorMessage.value = null;
  try {
    const res = await verifyBackupRun(run.id);
    const lockInfo = res.data.object_lock_mode ? ` (Object Lock: ${res.data.object_lock_mode})` : '';
    actionNotice.value = `Verified snapshot ${run.id.slice(0, 8)}${lockInfo}.`;
    await refreshRunsOnly();
    await refreshStorageSummaryOnly();
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Snapshot verification failed.';
  } finally {
    busyId.value = null;
  }
}

async function handleTriggerPolicy(pol: BackupPolicyDto): Promise<void> {
  busyId.value = pol.id;
  errorMessage.value = null;
  try {
    const res = await triggerBackupPolicy(pol.id);
    if (res.data && typeof res.data === 'object' && 'id' in res.data) {
      upsertRunInList(res.data);
      actionNotice.value = `Queued backup run ${res.data.id.slice(0, 8)} for "${pol.name}".`;
    }
    await refreshRunsOnly();
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to trigger backup policy.';
  } finally {
    busyId.value = null;
  }
}

async function handleTogglePolicy(pol: BackupPolicyDto): Promise<void> {
  if (pol.driver === BACKUP_DRIVER.ETCD) {
    openEditPolicy(pol);
    return;
  }
  busyId.value = pol.id;
  errorMessage.value = null;
  try {
    const res = await updateBackupPolicy(pol.id, { enabled: !pol.enabled });
    policies.value = policies.value.map((p) => (p.id === pol.id ? res.data : p));
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to update backup policy.';
  } finally {
    busyId.value = null;
  }
}

async function handleDeletePolicy(pol: BackupPolicyDto): Promise<void> {
  busyId.value = pol.id;
  errorMessage.value = null;
  try {
    const token = await app.requestStepUp({
      actionSummary: `Delete Backup Policy (${pol.name})`,
      resourceId: pol.id,
      action: 'backup_policy.delete',
      targetId: pol.id,
    });
    if (!token) return;
    await deleteBackupPolicy(pol.id, token);
    policies.value = policies.value.filter((p) => p.id !== pol.id);
    actionNotice.value = `Deleted backup policy "${pol.name}".`;
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to delete backup policy.';
  } finally {
    busyId.value = null;
  }
}

function handleOpenRestore(run: BackupRunDto): void {
  restoreModalMode.value = 'restore';
  restoreTarget.value = run;
}

function handleRollback(run: BackupRunDto): void {
  restoreModalMode.value = 'rollback';
  restoreTarget.value = run;
}

function handleOpenLogs(run: BackupRunDto): void {
  logTargetSnapshot.value = run;
  logTargetId.value = run.id;
}

function handleCloseLogs(): void {
  logTargetId.value = null;
  logTargetSnapshot.value = null;
}

function handleRestored(res: RestoreRunResponse): void {
  if (res.run && typeof res.run === 'object' && 'id' in res.run) {
    upsertRunInList(res.run);
  }
  const verb = restoreModalMode.value === 'rollback'
    ? 'Rollback'
    : res.dry_run
      ? 'Dry-run restore'
      : 'Live restore';
  actionNotice.value = `${verb} ${res.run.status}: ${res.message ?? res.run.id}`;
  void refreshRunsOnly();
}

function openCreatePolicy(): void {
  editingPolicy.value = null;
  policyDrawerOpen.value = true;
}

function openPoliciesFromEmptyState(): void {
  activeTab.value = 'policies';
  openCreatePolicy();
  void router.replace({ query: { ...route.query, tab: 'policies' } });
}

function openEditPolicy(pol: BackupPolicyDto): void {
  editingPolicy.value = pol;
  policyDrawerOpen.value = true;
}

onMounted(() => void loadAll());
onUnmounted(() => {
  if (pollTimer) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
  controller?.abort();
});
</script>

<template>
  <div class="view-container">
    <PageHeader title="Backups">
      <template #actions>
        <router-link
          v-if="canViewPgHa"
          to="/hosts?tab=pg-ha"
          class="btn btn-secondary btn-sm"
          data-testid="backups-pg-ha-link"
        >
          <BaseIcon name="database" :size="14" />
          <span>PG HA Replication</span>
        </router-link>
        <button
          v-if="auth.isAdmin && canReadBackups && activeTab === BACKUPS_TAB.POLICIES"
          type="button"
          class="btn btn-primary btn-sm"
          data-testid="new-policy-btn"
          @click="openCreatePolicy"
        >
          <BaseIcon name="plus" :size="14" /><span>New Policy</span>
        </button>
        <button type="button" class="btn btn-secondary btn-sm" :disabled="loading && !isDbOpsTab" @click="handleSyncOrRefresh">
          <span v-if="loading && !isDbOpsTab" class="spinner" aria-hidden="true" /><BaseIcon v-else name="refresh" :size="14" />
          <span>Refresh</span>
        </button>
      </template>
    </PageHeader>

    <UnderlineTabs v-model="activeTab" :tabs="tabs" query-param="tab" sync-url />

    <div v-if="actionNotice && !isDbOpsTab" class="notice-banner" role="status">
      <span>{{ actionNotice }}</span>
      <button type="button" class="btn btn-ghost btn-xs" @click="actionNotice = null">Dismiss</button>
    </div>

    <div v-if="errorMessage && !isDbOpsTab" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="16" /><span class="err-copy">{{ errorMessage }}</span>
      <button type="button" class="btn btn-secondary btn-xs" @click="loadAll">Retry</button>
    </div>

    <CompactSummaryStrip
      v-if="activeTab === BACKUPS_TAB.SNAPSHOTS || activeTab === BACKUPS_TAB.POLICIES"
      :items="summaryItems"
    />

    <SnapshotsTab
      v-if="activeTab === 'snapshots'"
      :runs="runs"
      :policies-by-id="policiesById"
      :host-names="hostNames"
      :loading="loading"
      :error="errorMessage"
      :has-more="runsHasMore"
      :busy-run-id="busyId"
      :is-admin="auth.isAdmin"
      :is-operator-or-higher="auth.isOperatorOrHigher"
      :search="search"
      :status-filter="statusFilter"
      @update:search="search = $event"
      @update:status-filter="statusFilter = $event"
      @verify="handleVerify"
      @restore="handleOpenRestore"
      @rollback="handleRollback"
      @logs="handleOpenLogs"
      @open-policies="openPoliciesFromEmptyState"
      @retry="loadAll"
      @load-more="loadMoreRuns"
    />

    <PoliciesTab
      v-else-if="activeTab === 'policies'"
      :policies="policies"
      :host-names="hostNames"
      :loading="loading"
      :error="errorMessage"
      :busy-policy-id="busyId"
      :is-admin="auth.isAdmin"
      :is-operator-or-higher="auth.isOperatorOrHigher"
      :search="search"
      @update:search="search = $event"
      @create="openCreatePolicy"
      @edit="openEditPolicy"
      @delete="handleDeletePolicy"
      @trigger="handleTriggerPolicy"
      @toggle-enabled="handleTogglePolicy"
      @retry="loadAll"
    />

    <DbOpsPanel
      v-else-if="activeTab === BACKUPS_TAB.DB_OPS"
      ref="dbOpsRef"
      :hosts="hosts"
      :policies="policies"
      :is-admin="auth.isAdmin"
      :is-operator-or-higher="auth.isOperatorOrHigher"
      :workspace-id="auth.workspaceId"
    />

    <StorageTab
      v-else
      :policies="policies"
      :settings="settings"
      :summary="storageSummary"
      :loading="loading"
      :error="errorMessage"
      @retry="loadAll"
    />

    <BackupPolicyDrawer
      :open="policyDrawerOpen"
      :policy="editingPolicy"
      :hosts="hosts"
      :default-public-key="settings?.x25519_public_key"
      @close="policyDrawerOpen = false"
      @saved="loadAll"
    />

    <BackupJobLogDrawer
      :open="Boolean(activeLogRun)"
      :run="activeLogRun"
      :policy="activeLogPolicy"
      :host-name="activeLogRun ? hostNames.get(activeLogRun.node_id) : undefined"
      @close="handleCloseLogs"
      @updated="upsertRunInList"
    />

    <RestoreBackupModal
      :open="Boolean(restoreTarget)"
      :run="restoreTarget"
      :mode="restoreModalMode"
      :hosts="hosts"
      :policy="restorePolicy"
      :require-four-eyes="Boolean(settings?.require_four_eyes)"
      @close="restoreTarget = null"
      @restored="handleRestored"
    />
  </div>
</template>

<style scoped>
.notice-banner {
  display: flex; align-items: center; justify-content: space-between; gap: 8px;
  padding: 12px 16px; border-radius: var(--rounded-lg); background-color: var(--color-status-online-bg);
  border: 1px solid var(--color-border-subtle); box-shadow: var(--shadow-card-specular);
  font-size: var(--text-caption);
}
.err-copy { flex: 1; }
</style>
