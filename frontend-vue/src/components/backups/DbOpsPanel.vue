<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, onUnmounted, ref, watch } from 'vue';
import { APPROVAL_UUID_REGEX } from '@/api/approvals';
import type { BackupPolicyDto } from '@/api/backups';
import {
  ACTION_DB_CONN_DELETE,
  DB_ACCESS_MODE,
  DB_CONN_STATUS,
  DB_ENGINE,
  buildDbConnDeleteApprovalPayload,
  dbAccessModeLabel,
  dbEngineLabel,
  deleteDbConnection,
  listDbConnections,
  type DbConnectionDto,
  type DbConnectionStatus,
  type DbEngine,
} from '@/api/dbOps';
import type { HostSummaryDto } from '@/api/hosts';
import { CAPABILITY, RESOURCE_KIND } from '@/api/iam';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import KpiTelemetryRibbon, { type KpiRibbonItem } from '@/components/common/KpiTelemetryRibbon.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import DbConnectionModal from '@/components/backups/DbConnectionModal.vue';
import DbWorkbenchDrawer from '@/components/backups/DbWorkbenchDrawer.vue';
import { capitalizeLabel, formatRelativeTime, isAbortError } from '@/utils/format';

const props = defineProps<{
  hosts: HostSummaryDto[];
  policies: BackupPolicyDto[];
  isAdmin?: boolean;
  isOperatorOrHigher?: boolean;
  workspaceId: string;
}>();

const auth = useAuthStore();
const appStore = useAppStore();

const dbConnTarget = (conn: DbConnectionDto) => ({
  resourceKind: RESOURCE_KIND.DB_CONNECTION,
  resourceId: conn.id,
  nodeId: conn.node_id,
});

const canCreateConn = computed(() => auth.can(CAPABILITY.DB_CONNECTIONS_MANAGE));

function canManageConn(conn: DbConnectionDto): boolean {
  return auth.can(CAPABILITY.DB_CONNECTIONS_MANAGE, dbConnTarget(conn));
}

function canReadDb(conn: DbConnectionDto): boolean {
  return auth.can(
    conn.db_engine === DB_ENGINE.REDIS ? CAPABILITY.REDIS_READ : CAPABILITY.POSTGRES_READ,
    dbConnTarget(conn),
  );
}

const connections = ref<DbConnectionDto[]>([]);
const loading = ref(true);
const busyId = ref<string | null>(null);
const errorMessage = ref<string | null>(null);
const actionNotice = ref<string | null>(null);
const search = ref('');
const engineFilter = ref<'all' | DbEngine>('all');

const modalOpen = ref(false);
const editingConn = ref<DbConnectionDto | null>(null);
const workbenchConn = ref<DbConnectionDto | null>(null);
const deleteTarget = ref<DbConnectionDto | null>(null);
const deleteApprovalId = ref('');

let loadController: AbortController | null = null;
let mutateController: AbortController | null = null;
let loadEpoch = 0;
let mutateEpoch = 0;
let awaitingStepUp = false;

function abortAllAsync(): void {
  loadEpoch += 1;
  mutateEpoch += 1;
  loadController?.abort();
  loadController = null;
  mutateController?.abort();
  mutateController = null;
  loading.value = false;
  busyId.value = null;
  if (awaitingStepUp) {
    awaitingStepUp = false;
    appStore.cancelStepUp();
  }
}

const asConn = (row: Record<string, unknown>): DbConnectionDto => row as unknown as DbConnectionDto;
const hostMap = computed(() => new Map(props.hosts.map((h) => [h.id, h.hostname])));

const ENGINE_FILTERS: readonly { value: 'all' | DbEngine; label: string }[] = [
  { value: 'all', label: 'All Engines' },
  { value: DB_ENGINE.POSTGRES, label: 'PostgreSQL' },
  { value: DB_ENGINE.REDIS, label: 'Redis' },
];

const columns: TableColumn[] = [
  { key: 'name', label: 'Connection' },
  { key: 'engine', label: 'Engine' },
  { key: 'access', label: 'Access Mode' },
  { key: 'target', label: 'Host & Target', mono: true },
  { key: 'database', label: 'Database', mono: true },
  { key: 'status', label: 'Status' },
  { key: 'inspected', label: 'Last Inspected', mono: true },
  { key: 'actions', label: 'Actions', align: 'right' },
];

const filteredConnections = computed(() => {
  const q = search.value.trim().toLowerCase();
  return connections.value.filter((c) => {
    if (engineFilter.value !== 'all' && c.db_engine !== engineFilter.value) return false;
    return (
      !q ||
      c.name.toLowerCase().includes(q) ||
      (c.container_name ?? '').toLowerCase().includes(q) ||
      (c.database_name ?? '').toLowerCase().includes(q)
    );
  });
});

const summaryItems = computed<KpiRibbonItem[]>(() => {
  const total = connections.value.length;
  const pgCount = connections.value.filter((c) => c.db_engine === DB_ENGINE.POSTGRES).length;
  const redisCount = connections.value.filter((c) => c.db_engine === DB_ENGINE.REDIS).length;
  const healthy = connections.value.filter((c) => c.last_status === DB_CONN_STATUS.HEALTHY).length;
  return [
    { key: 'total', label: 'DB Connections', value: total, tone: 'neutral', icon: 'database' },
    { key: 'pg', label: 'PostgreSQL', value: pgCount, tone: 'neutral', icon: 'layers' },
    { key: 'redis', label: 'Redis', value: redisCount, tone: 'neutral', icon: 'zap' },
    { key: 'healthy', label: 'Healthy', value: `${healthy} / ${total}`, tone: healthy > 0 ? 'success' : 'neutral', icon: 'check-circle' },
  ];
});

function statusBadgeClass(st: DbConnectionStatus): string {
  if (st === DB_CONN_STATUS.HEALTHY) return 'badge-emerald';
  if (st === DB_CONN_STATUS.UNREACHABLE) return 'badge-rose';
  return 'badge-neutral';
}

function targetSummary(c: DbConnectionDto): string {
  const host = hostMap.value.get(c.node_id) ?? c.node_id.slice(0, 8);
  const endpoint =
    c.access_mode === DB_ACCESS_MODE.DOCKER_CONTAINER && c.container_name
      ? c.container_name
      : `${c.host}:${c.port}`;
  return `${host} · ${endpoint}`;
}

async function refreshAll(): Promise<void> {
  loadEpoch += 1;
  const myEpoch = loadEpoch;
  const reqWs = props.workspaceId;
  loadController?.abort();
  const ctrl = new AbortController();
  loadController = ctrl;
  loading.value = true;
  errorMessage.value = null;
  try {
    const res = await listDbConnections({ limit: 100 }, ctrl.signal);
    if (myEpoch !== loadEpoch || ctrl.signal.aborted || props.workspaceId !== reqWs) return;
    connections.value = Array.isArray(res.data) ? res.data : [];
    if (workbenchConn.value) {
      workbenchConn.value =
        connections.value.find((c) => c.id === workbenchConn.value?.id) ?? workbenchConn.value;
    }
  } catch (err) {
    if (isAbortError(err) || myEpoch !== loadEpoch || props.workspaceId !== reqWs) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to load DB connections.';
  } finally {
    if (myEpoch === loadEpoch) loading.value = false;
  }
}

function handleConnSaved(saved: DbConnectionDto): void {
  modalOpen.value = false;
  editingConn.value = null;
  const exists = connections.value.some((c) => c.id === saved.id);
  connections.value = exists
    ? connections.value.map((c) => (c.id === saved.id ? saved : c))
    : [saved, ...connections.value];
  actionNotice.value = exists
    ? `Updated DB connection "${saved.name}".`
    : `Added DB connection "${saved.name}".`;
}

function handleInspected(connId: string, nextStatus: DbConnectionStatus): void {
  const nowIso = new Date().toISOString();
  connections.value = connections.value.map((c) =>
    c.id === connId ? { ...c, last_status: nextStatus, last_inspected_at: nowIso } : c,
  );
}

async function handleDeleteConn(conn: DbConnectionDto): Promise<void> {
  if (!canManageConn(conn) || busyId.value) return;
  if (!auth.canBypassFourEyes) {
    if (deleteTarget.value?.id !== conn.id) {
      deleteTarget.value = conn;
      deleteApprovalId.value = '';
      errorMessage.value = null;
      return;
    }
    if (!APPROVAL_UUID_REGEX.test(deleteApprovalId.value.trim())) {
      errorMessage.value = 'Approved 4-Eyes ticket UUID is required to delete this DB connection.';
      return;
    }
  }
  const reqWs = props.workspaceId;
  mutateEpoch += 1;
  const myEpoch = mutateEpoch;
  loadController?.abort();
  mutateController?.abort();
  const ctrl = new AbortController();
  mutateController = ctrl;
  busyId.value = conn.id;
  errorMessage.value = null;
  try {
    awaitingStepUp = true;
    let stepUpToken: string | null = null;
    try {
      stepUpToken = await appStore.requestStepUp({
        actionSummary: `Delete DB Connection (${conn.name})`,
        resourceId: conn.id,
        action: ACTION_DB_CONN_DELETE,
        targetId: conn.id,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stepUpToken || myEpoch !== mutateEpoch || ctrl.signal.aborted || props.workspaceId !== reqWs) return;
    await deleteDbConnection(conn.id, stepUpToken, {
      approvalRequestId: deleteApprovalId.value.trim() || undefined,
      signal: ctrl.signal,
    });
    if (myEpoch !== mutateEpoch || ctrl.signal.aborted || props.workspaceId !== reqWs) return;
    connections.value = connections.value.filter((c) => c.id !== conn.id);
    if (workbenchConn.value?.id === conn.id) workbenchConn.value = null;
    deleteTarget.value = null;
    deleteApprovalId.value = '';
    actionNotice.value = `Deleted DB connection "${conn.name}".`;
  } catch (err) {
    if (isAbortError(err) || myEpoch !== mutateEpoch || props.workspaceId !== reqWs) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to delete DB connection.';
  } finally {
    if (myEpoch === mutateEpoch) busyId.value = null;
  }
}

watch(
  () => props.workspaceId,
  (nextWs, prevWs) => {
    if (!nextWs || nextWs === prevWs) return;
    abortAllAsync();
    workbenchConn.value = null;
    modalOpen.value = false;
    deleteTarget.value = null;
    deleteApprovalId.value = '';
    connections.value = [];
    void refreshAll();
  },
);

onMounted(() => void refreshAll());
onBeforeUnmount(() => abortAllAsync());
onUnmounted(() => abortAllAsync());

defineExpose({ refreshAll });
</script>

<template>
  <div class="panel-stack">
    <KpiTelemetryRibbon :items="summaryItems" />

    <div v-if="actionNotice" class="notice-banner" role="status">
      <span>{{ actionNotice }}</span>
      <button type="button" class="btn btn-ghost btn-xs" @click="actionNotice = null">Dismiss</button>
    </div>

    <div v-if="errorMessage" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="16" />
      <span class="err-copy">{{ errorMessage }}</span>
      <button type="button" class="btn btn-secondary btn-xs" @click="refreshAll">Retry</button>
    </div>

    <div v-if="deleteTarget" class="card delete-confirm-card">
      <div class="banner-head">
        <strong>Confirm 4-Eyes Deletion of "{{ deleteTarget.name }}"</strong>
        <button type="button" class="btn btn-ghost btn-xs" @click="deleteTarget = null; deleteApprovalId = ''">Cancel</button>
      </div>
      <FourEyesApprovalBar
        v-model="deleteApprovalId"
        :action-kind="ACTION_DB_CONN_DELETE"
        :target-id="deleteTarget.id"
        :payload="buildDbConnDeleteApprovalPayload(deleteTarget)"
        input-test-id="db-delete-approval-input"
        mandatory
        :disabled="busyId === deleteTarget.id"
      />
      <div class="row-actions">
        <button type="button" class="btn btn-danger btn-xs" :disabled="busyId === deleteTarget.id" @click="handleDeleteConn(deleteTarget)">
          Confirm Delete
        </button>
      </div>
    </div>

    <FilterToolbar v-model:search="search" search-placeholder="Search DB connections, containers, or databases...">
      <template #filters>
        <div class="segmented-control" role="group" aria-label="Database engine filter">
          <button
            v-for="opt in ENGINE_FILTERS"
            :key="opt.value"
            type="button"
            class="segmented-btn"
            :class="{ 'is-active': engineFilter === opt.value }"
            @click="engineFilter = opt.value"
          >
            {{ opt.label }}
          </button>
        </div>
        <button
          v-if="canCreateConn"
          type="button"
          class="btn btn-primary btn-sm"
          data-testid="add-db-conn-btn"
          @click="editingConn = null; modalOpen = true"
        >
          <BaseIcon name="plus" :size="14" /><span>Add DB Connection</span>
        </button>
      </template>
    </FilterToolbar>

    <OperationalTable
      :columns="columns"
      :rows="(filteredConnections as unknown as Record<string, unknown>[])"
      :loading="loading"
      :error="errorMessage"
      @retry="refreshAll"
    >
      <template #empty>
        <EmptyState
          icon="database"
          title="No saved PostgreSQL or Redis connections"
          description="Register a strictly read-only database target to inspect schema health, run bounded queries, or stream logical dumps."
        >
          <template v-if="canCreateConn" #actions>
            <button type="button" class="btn btn-primary btn-sm" @click="editingConn = null; modalOpen = true">
              + Add DB Connection
            </button>
          </template>
        </EmptyState>
      </template>

      <template #cell-name="{ row }">
        <div class="cell-col">
          <span class="font-semibold">{{ asConn(row).name }}</span>
          <span class="sub-copy">
            {{ asConn(row).read_only_only ? 'Strict Read-Only' : 'Read-Write (Governed)' }}
          </span>
        </div>
      </template>
      <template #cell-engine="{ row }">
        <div class="cell-col">
          <span class="badge compact-badge" :class="asConn(row).db_engine === DB_ENGINE.POSTGRES ? 'badge-sky' : 'badge-amber'">
            {{ dbEngineLabel(asConn(row).db_engine) }}
          </span>
        </div>
      </template>
      <template #cell-access="{ row }">
        <div class="cell-col">
          <span class="badge compact-badge" :class="asConn(row).access_mode === DB_ACCESS_MODE.DOCKER_CONTAINER ? 'badge-docker' : 'badge-neutral'">
            {{ dbAccessModeLabel(asConn(row).access_mode) }}
          </span>
        </div>
      </template>
      <template #cell-target="{ row }">{{ targetSummary(asConn(row)) }}</template>
      <template #cell-database="{ row }">{{ asConn(row).database_name ?? '--' }}</template>
      <template #cell-status="{ row }">
        <div class="cell-col">
          <span class="badge compact-badge" :class="statusBadgeClass(asConn(row).last_status)">
            {{ capitalizeLabel(asConn(row).last_status) }}
          </span>
        </div>
      </template>
      <template #cell-inspected="{ row }">{{ formatRelativeTime(asConn(row).last_inspected_at) }}</template>
      <template #cell-actions="{ row }">
        <div class="row-actions">
          <button
            v-if="canReadDb(asConn(row))"
            type="button"
            class="btn btn-primary btn-xs"
            :data-testid="`open-db-workbench-${asConn(row).id}`"
            @click="workbenchConn = asConn(row)"
          >
            Open Workbench
          </button>
          <button
            v-if="canManageConn(asConn(row))"
            type="button"
            class="btn btn-secondary btn-xs"
            :data-testid="`edit-db-conn-${asConn(row).id}`"
            @click="editingConn = asConn(row); modalOpen = true"
          >
            Edit
          </button>
          <button
            v-if="canManageConn(asConn(row))"
            type="button"
            class="btn btn-danger btn-xs"
            :data-testid="`delete-db-conn-${asConn(row).id}`"
            :disabled="busyId === asConn(row).id"
            @click="handleDeleteConn(asConn(row))"
          >
            Delete
          </button>
        </div>
      </template>
    </OperationalTable>

    <DbConnectionModal
      :open="modalOpen"
      :connection="editingConn"
      :hosts="hosts"
      @close="modalOpen = false; editingConn = null"
      @saved="handleConnSaved"
    />

    <DbWorkbenchDrawer
      :open="Boolean(workbenchConn)"
      :connection="workbenchConn"
      :policies="policies"
      :is-admin="isAdmin"
      :is-operator-or-higher="isOperatorOrHigher"
      @close="workbenchConn = null"
      @inspected="handleInspected"
    />
  </div>
</template>

<style scoped>
.panel-stack { display: flex; flex-direction: column; gap: 16px; min-width: 0; }
.delete-confirm-card { padding: 14px; display: flex; flex-direction: column; gap: 10px; }
.banner-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.notice-banner { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 12px 16px; border-radius: var(--rounded-lg); background-color: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.err-copy { flex: 1; }
.cell-col { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.sub-copy { font-size: 11px; color: var(--text-muted); }
.compact-badge { align-self: flex-start; width: fit-content; }
.row-actions { display: inline-flex; align-items: center; justify-content: flex-end; gap: 8px; flex-wrap: wrap; }
</style>
