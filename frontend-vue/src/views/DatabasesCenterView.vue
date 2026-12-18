<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { listBackupPolicies, type BackupPolicyDto } from '@/api/backups';
import {
  DB_CONN_STATUS,
  DB_ENGINE,
  dbAccessModeLabel,
  dbEngineLabel,
  listDbConnections,
  type DbConnectionDto,
} from '@/api/dbOps';
import { listAllWorkspaceHosts, type HostSummaryDto } from '@/api/hosts';
import { CAPABILITY, RESOURCE_KIND } from '@/api/iam';
import {
  deletePgHaCluster,
  inspectPgHaCluster,
  listPgHaClusters,
  type PgHaClusterDto,
} from '@/api/pgHa';
import DbOpsPanel from '@/components/backups/DbOpsPanel.vue';
import PgActivityPanel from '@/components/backups/db/PgActivityPanel.vue';
import PgLocksInspector from '@/components/backups/db/PgLocksInspector.vue';
import PgMultiTabSqlStudio from '@/components/backups/db/PgMultiTabSqlStudio.vue';
import PgTableExplorer from '@/components/backups/db/PgTableExplorer.vue';
import RedisDiagnosticsPanel from '@/components/backups/db/RedisDiagnosticsPanel.vue';
import RedisKeyStudioPanel from '@/components/backups/db/RedisKeyStudioPanel.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import KpiTelemetryRibbon, { type KpiRibbonItem } from '@/components/common/KpiTelemetryRibbon.vue';
import PageHeader from '@/components/common/PageHeader.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import UnderlineTabs, { type TabOption } from '@/components/common/UnderlineTabs.vue';
import PgHaClusterModal from '@/components/hosts/PgHaClusterModal.vue';
import PgHaTab from '@/components/hosts/PgHaTab.vue';
import PromotePgStandbyModal from '@/components/hosts/PromotePgStandbyModal.vue';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import { isAbortError } from '@/utils/format';

const DB_CENTER_TAB = {
  WORKBENCH: 'workbench',
  CONNECTIONS: 'connections',
  PG_HA: 'pg-ha',
} as const;

const SETTLED_STATUS = { FULFILLED: 'fulfilled' } as const;
type DbCenterTab = (typeof DB_CENTER_TAB)[keyof typeof DB_CENTER_TAB];

const PG_STUDIO_TAB = {
  SQL: 'sql',
  TABLES: 'tables',
  LOCKS: 'locks',
  ACTIVITY: 'activity',
} as const;
type PgStudioTab = (typeof PG_STUDIO_TAB)[keyof typeof PG_STUDIO_TAB];

const REDIS_STUDIO_TAB = {
  KEYS: 'keys',
  DIAGNOSTICS: 'diagnostics',
} as const;
type RedisStudioTab = (typeof REDIS_STUDIO_TAB)[keyof typeof REDIS_STUDIO_TAB];

const route = useRoute();
const router = useRouter();
const auth = useAuthStore();
const app = useAppStore();
const uid = useId();
const mobileConnSelectId = `db-mob-sel-${uid}`;
const railSearchId = `db-rail-search-${uid}`;

const canReadPg = computed(() => auth.can(CAPABILITY.POSTGRES_READ));
const canReadRedis = computed(() => auth.can(CAPABILITY.REDIS_READ));
const canManageConns = computed(() => auth.can(CAPABILITY.DB_CONNECTIONS_MANAGE));
const canAccessConnections = computed(
  () =>
    canReadPg.value ||
    canReadRedis.value ||
    auth.can(CAPABILITY.POSTGRES_WRITE) ||
    auth.can(CAPABILITY.REDIS_WRITE) ||
    canManageConns.value,
);
const canReadHosts = computed(() => auth.can(CAPABILITY.HOSTS_READ));
const canReadBackups = computed(() => auth.can(CAPABILITY.BACKUPS_READ));
const canReadPgHa = computed(() => canReadPg.value);

const connections = ref<DbConnectionDto[]>([]);
const hosts = ref<HostSummaryDto[]>([]);
const policies = ref<BackupPolicyDto[]>([]);
const pgHaClusters = ref<PgHaClusterDto[]>([]);

const loading = ref(false);
const errorMessage = ref<string | null>(null);
const loadWarnings = ref<string[]>([]);
const railSearch = ref('');
const selectedConnId = ref('');
const pgStudioTab = ref<PgStudioTab>(PG_STUDIO_TAB.SQL);
const redisStudioTab = ref<RedisStudioTab>(REDIS_STUDIO_TAB.KEYS);

// PG HA modal & action states
const pgHaLoading = ref(false);
const pgHaError = ref<string | null>(null);
const pgHaBusyId = ref<string | null>(null);
const pgHaModalOpen = ref(false);
const editingPgHaCluster = ref<PgHaClusterDto | null>(null);
const promoteTargetCluster = ref<PgHaClusterDto | null>(null);

let loadCtrl: AbortController | null = null;
let pgHaCtrl: AbortController | null = null;
let pgHaInspectCtrl: AbortController | null = null;
let loadEpoch = 0;
let pgHaLoadSeq = 0;
let pgHaBusySeq = 0;
let awaitingStepUp = false;

function resetPgHaActions(): void {
  pgHaLoadSeq += 1;
  pgHaBusySeq += 1;
  pgHaCtrl?.abort();
  pgHaCtrl = null;
  pgHaInspectCtrl?.abort();
  pgHaInspectCtrl = null;
  pgHaLoading.value = false;
  pgHaBusyId.value = null;
  pgHaError.value = null;
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
}

const filteredConnections = computed<DbConnectionDto[]>(() => {
  const q = railSearch.value.trim().toLowerCase();
  if (!q) return connections.value;
  return connections.value.filter(
    (c) =>
      c.name.toLowerCase().includes(q) ||
      (c.database_name ?? '').toLowerCase().includes(q) ||
      (c.container_name ?? '').toLowerCase().includes(q) ||
      c.host.toLowerCase().includes(q),
  );
});

const selectedConn = computed<DbConnectionDto | null>(
  () => connections.value.find((c) => c.id === selectedConnId.value) ?? null,
);

const selectedConnTarget = computed(() =>
  selectedConn.value
    ? {
        resourceKind: RESOURCE_KIND.DB_CONNECTION,
        resourceId: selectedConn.value.id,
        nodeId: selectedConn.value.node_id,
      }
    : undefined,
);

const selectedIsPostgres = computed(() => selectedConn.value?.db_engine === DB_ENGINE.POSTGRES);
const selectedIsRedis = computed(() => selectedConn.value?.db_engine === DB_ENGINE.REDIS);

const selectedCanRead = computed<boolean>(() => {
  if (!selectedConn.value || !selectedConnTarget.value) return false;
  return auth.can(
    selectedIsRedis.value ? CAPABILITY.REDIS_READ : CAPABILITY.POSTGRES_READ,
    selectedConnTarget.value,
  );
});

const selectedCanWrite = computed<boolean>(() => {
  if (!selectedConn.value || !selectedConnTarget.value) return false;
  return auth.can(
    selectedIsRedis.value ? CAPABILITY.REDIS_WRITE : CAPABILITY.POSTGRES_WRITE,
    selectedConnTarget.value,
  );
});

const pgCount = computed(() => connections.value.filter((c) => c.db_engine === DB_ENGINE.POSTGRES).length);
const redisCount = computed(() => connections.value.filter((c) => c.db_engine === DB_ENGINE.REDIS).length);

const visibleTabs = computed<TabOption[]>(() => {
  const list: TabOption[] = [];
  if (canReadPg.value || canReadRedis.value) {
    list.push({
      id: DB_CENTER_TAB.WORKBENCH,
      label: 'Studio Workbench',
      count: connections.value.length,
    });
  }
  if (canAccessConnections.value) {
    list.push({
      id: DB_CENTER_TAB.CONNECTIONS,
      label: 'Saved Connections',
      count: connections.value.length,
    });
  }
  if (canReadPgHa.value) {
    list.push({
      id: DB_CENTER_TAB.PG_HA,
      label: 'PG HA Replication',
      count: pgHaClusters.value.length,
    });
  }
  return list;
});

const visibleTabKey = computed(() => visibleTabs.value.map((t) => t.id).join(','));

function isAllowedTab(raw: unknown): raw is DbCenterTab {
  return typeof raw === 'string' && visibleTabs.value.some((t) => t.id === raw);
}

function defaultTab(): DbCenterTab {
  return (visibleTabs.value[0]?.id as DbCenterTab) ?? DB_CENTER_TAB.WORKBENCH;
}

const activeTab = ref<DbCenterTab>(
  isAllowedTab(route.query.tab) ? route.query.tab : defaultTab(),
);

function selectTab(next: string): void {
  if (!isAllowedTab(next)) return;
  activeTab.value = next;
  if (route.query.tab !== next) {
    void router.replace({ query: { ...route.query, tab: next } });
  }
}

const kpiItems = computed<KpiRibbonItem[]>(() => [
  {
    key: 'saved-conns',
    label: 'Saved Connections',
    value: connections.value.length,
    tone: 'neutral',
    icon: 'database',
  },
  {
    key: 'pg-conns',
    label: 'PostgreSQL',
    value: pgCount.value,
    tone: 'neutral',
    icon: 'layers',
  },
  {
    key: 'redis-conns',
    label: 'Redis',
    value: redisCount.value,
    tone: 'neutral',
    icon: 'zap',
  },
  {
    key: 'pg-ha',
    label: 'PG HA Clusters',
    value: pgHaClusters.value.length,
    tone: pgHaClusters.value.length > 0 ? 'success' : 'neutral',
    icon: 'server',
  },
]);

function connStatusTone(status: string): 'online' | 'offline' | 'neutral' {
  if (status === DB_CONN_STATUS.HEALTHY) return 'online';
  if (status === DB_CONN_STATUS.UNREACHABLE) return 'offline';
  return 'neutral';
}

async function loadAll(): Promise<void> {
  loadEpoch += 1;
  const myEpoch = loadEpoch;
  loadCtrl?.abort();
  loadCtrl = null;

  if (!auth.isAuthenticated || !auth.workspaceId.trim()) {
    connections.value = [];
    hosts.value = [];
    policies.value = [];
    pgHaClusters.value = [];
    loading.value = false;
    return;
  }

  const ctrl = new AbortController();
  loadCtrl = ctrl;
  loading.value = true;
  errorMessage.value = null;
  loadWarnings.value = [];

  try {
    const [connsSettled, hostsSettled, policiesSettled, pgHaSettled] = await Promise.allSettled([
      canAccessConnections.value ? listDbConnections({ limit: 100 }, ctrl.signal) : Promise.resolve(null),
      canReadHosts.value ? listAllWorkspaceHosts(ctrl.signal) : Promise.resolve(null),
      canReadBackups.value ? listBackupPolicies({ limit: 100 }, ctrl.signal) : Promise.resolve(null),
      canReadPgHa.value ? listPgHaClusters(ctrl.signal) : Promise.resolve(null),
    ]);
    if (myEpoch !== loadEpoch || ctrl.signal.aborted) return;

    const partialWarnings: string[] = [];
    if (connsSettled.status === SETTLED_STATUS.FULFILLED) {
      connections.value = connsSettled.value?.data ?? [];
    } else if (!isAbortError(connsSettled.reason)) {
      throw connsSettled.reason;
    }

    if (hostsSettled.status === SETTLED_STATUS.FULFILLED) {
      if (hostsSettled.value?.data) hosts.value = hostsSettled.value.data;
    } else if (!isAbortError(hostsSettled.reason)) {
      const msg = hostsSettled.reason instanceof Error ? hostsSettled.reason.message : 'unavailable';
      partialWarnings.push(`Host inventory could not be loaded: ${msg}`);
    }

    if (policiesSettled.status === SETTLED_STATUS.FULFILLED) {
      if (policiesSettled.value?.data) policies.value = policiesSettled.value.data;
    } else if (!isAbortError(policiesSettled.reason)) {
      const msg =
        policiesSettled.reason instanceof Error ? policiesSettled.reason.message : 'unavailable';
      partialWarnings.push(`Backup policies could not be loaded: ${msg}`);
    }

    if (pgHaSettled.status === SETTLED_STATUS.FULFILLED) {
      if (pgHaSettled.value?.data) pgHaClusters.value = pgHaSettled.value.data;
    } else if (!isAbortError(pgHaSettled.reason)) {
      const msg = pgHaSettled.reason instanceof Error ? pgHaSettled.reason.message : 'unavailable';
      partialWarnings.push(`PG HA clusters could not be loaded: ${msg}`);
    }
    loadWarnings.value = partialWarnings;

    if (!connections.value.some((c) => c.id === selectedConnId.value)) {
      selectedConnId.value = connections.value[0]?.id ?? '';
    }
  } catch (err) {
    if (isAbortError(err) || myEpoch !== loadEpoch) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to load database connections.';
  } finally {
    if (myEpoch === loadEpoch) loading.value = false;
  }
}

async function loadPgHaClustersOnly(): Promise<void> {
  if (!canReadPgHa.value) return;
  pgHaLoadSeq += 1;
  const myLoadSeq = pgHaLoadSeq;
  pgHaCtrl?.abort();
  const ctrl = new AbortController();
  pgHaCtrl = ctrl;
  pgHaLoading.value = true;
  pgHaError.value = null;
  try {
    const res = await listPgHaClusters(ctrl.signal);
    if (myLoadSeq !== pgHaLoadSeq || ctrl.signal.aborted) return;
    pgHaClusters.value = res.data;
  } catch (err) {
    if (isAbortError(err) || myLoadSeq !== pgHaLoadSeq) return;
    pgHaError.value = err instanceof Error ? err.message : 'Failed to load PG HA clusters.';
  } finally {
    if (pgHaCtrl === ctrl) pgHaCtrl = null;
    if (myLoadSeq === pgHaLoadSeq) pgHaLoading.value = false;
  }
}

async function handleInspectPgHa(cluster: PgHaClusterDto): Promise<void> {
  if (pgHaBusyId.value) return;
  pgHaBusySeq += 1;
  const myBusySeq = pgHaBusySeq;
  pgHaInspectCtrl?.abort();
  const ctrl = new AbortController();
  pgHaInspectCtrl = ctrl;
  pgHaBusyId.value = cluster.id;
  pgHaError.value = null;
  try {
    const res = await inspectPgHaCluster(cluster.id, ctrl.signal);
    if (myBusySeq !== pgHaBusySeq || ctrl.signal.aborted) return;
    pgHaClusters.value = pgHaClusters.value.map((c) => (c.id === cluster.id ? res.data : c));
  } catch (err) {
    if (isAbortError(err) || myBusySeq !== pgHaBusySeq) return;
    pgHaError.value = err instanceof Error ? err.message : 'Failed to inspect PG HA cluster.';
  } finally {
    if (pgHaInspectCtrl === ctrl) pgHaInspectCtrl = null;
    if (myBusySeq === pgHaBusySeq) pgHaBusyId.value = null;
  }
}

async function handleDeletePgHa(cluster: PgHaClusterDto): Promise<void> {
  if (!auth.isAdmin || pgHaBusyId.value) return;
  pgHaBusySeq += 1;
  const myBusySeq = pgHaBusySeq;
  pgHaBusyId.value = cluster.id;
  pgHaError.value = null;
  try {
    awaitingStepUp = true;
    let stepUpToken: string | null = null;
    try {
      stepUpToken = await app.requestStepUp({
        actionSummary: `Delete PostgreSQL HA cluster ${cluster.name}`,
        resourceId: cluster.id,
        action: 'pg.delete_cluster',
        targetId: cluster.id,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stepUpToken || myBusySeq !== pgHaBusySeq) return;
    await deletePgHaCluster(cluster.id, cluster.name, stepUpToken);
    if (myBusySeq !== pgHaBusySeq) return;
    pgHaClusters.value = pgHaClusters.value.filter((c) => c.id !== cluster.id);
  } catch (err) {
    if (isAbortError(err) || myBusySeq !== pgHaBusySeq) return;
    pgHaError.value = err instanceof Error ? err.message : 'Failed to delete PG HA cluster.';
  } finally {
    if (myBusySeq === pgHaBusySeq) pgHaBusyId.value = null;
  }
}

function handlePgHaSaved(saved: PgHaClusterDto): void {
  const exists = pgHaClusters.value.some((c) => c.id === saved.id);
  pgHaClusters.value = exists
    ? pgHaClusters.value.map((c) => (c.id === saved.id ? saved : c))
    : [saved, ...pgHaClusters.value];
  pgHaModalOpen.value = false;
  editingPgHaCluster.value = null;
}

function handlePgHaPromoted(updated: PgHaClusterDto): void {
  pgHaClusters.value = pgHaClusters.value.map((c) => (c.id === updated.id ? updated : c));
  promoteTargetCluster.value = null;
}

watch(
  () => route.query.tab,
  (raw) => {
    if (isAllowedTab(raw)) activeTab.value = raw;
  },
);

watch(visibleTabKey, () => {
  if (!isAllowedTab(activeTab.value)) activeTab.value = defaultTab();
});

watch(
  () => auth.workspaceId,
  () => {
    resetPgHaActions();
    pgHaModalOpen.value = false;
    editingPgHaCluster.value = null;
    promoteTargetCluster.value = null;
  },
);

watch(
  [() => auth.workspaceId, canAccessConnections, canReadHosts, canReadPgHa],
  () => {
    pgHaModalOpen.value = false;
    editingPgHaCluster.value = null;
    promoteTargetCluster.value = null;
    void loadAll();
  },
  { immediate: true },
);

onUnmounted(() => {
  loadEpoch += 1;
  loadCtrl?.abort();
  loadCtrl = null;
  resetPgHaActions();
});
</script>

<template>
  <main class="view-container" data-testid="databases-center-view">
    <PageHeader
      title="Databases Center"
      description="Full-width PostgreSQL 16 & Redis 8 Studio Workbench, live database stats, saved connections, and PG HA replication."
    >
      <template #actions>
        <button
          type="button"
          class="btn btn-secondary btn-sm"
          data-testid="db-center-refresh-btn"
          :disabled="loading"
          @click="loadAll"
        >
          <span v-if="loading" class="spinner" aria-hidden="true" />
          <BaseIcon v-else name="refresh" :size="14" />
          <span>Refresh</span>
        </button>
      </template>
    </PageHeader>

    <KpiTelemetryRibbon :items="kpiItems" aria-label="Databases Summary" />

    <div v-if="errorMessage" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="16" />
      <span class="flex-1">{{ errorMessage }}</span>
      <button type="button" class="btn btn-ghost btn-xs" @click="loadAll">Retry</button>
    </div>

    <div
      v-if="loadWarnings.length > 0"
      class="warning-banner"
      role="status"
      data-testid="db-warnings-banner"
    >
      <div class="warning-head">
        <BaseIcon name="alert-triangle" :size="15" />
        <strong>Partial data warnings ({{ loadWarnings.length }})</strong>
      </div>
      <ul class="warning-list">
        <li v-for="(w, idx) in loadWarnings" :key="idx">{{ w }}</li>
      </ul>
    </div>

    <EmptyState
      v-if="visibleTabs.length === 0"
      icon="database"
      title="Databases Center access restricted"
      description="Your IAM policy does not grant postgres:read, redis:read, or db_connections:manage."
    />

    <template v-else>
      <UnderlineTabs
        :tabs="visibleTabs"
        :model-value="activeTab"
        @update:model-value="selectTab"
      />

      <!-- TAB 1: INLINE STUDIO WORKBENCH -->
      <section v-if="activeTab === DB_CENTER_TAB.WORKBENCH" class="workbench-shell" data-testid="db-workbench-tab">
        <EmptyState
          v-if="!loading && connections.length === 0"
          icon="database"
          title="No saved database connections"
          description="Register a PostgreSQL 16 or Redis 8 target in Saved Connections to launch the Studio Workbench."
        >
          <template #actions>
            <button
              v-if="canAccessConnections"
              type="button"
              class="btn btn-primary btn-sm"
              @click="selectTab(DB_CENTER_TAB.CONNECTIONS)"
            >
              Open Saved Connections
            </button>
          </template>
        </EmptyState>

        <template v-else-if="connections.length > 0">
          <!-- Compact switcher for tablet/mobile (<1024px) -->
          <div class="mobile-switcher">
            <label :for="mobileConnSelectId" class="field-label">Active Connection</label>
            <select
              :id="mobileConnSelectId"
              v-model="selectedConnId"
              class="select select-sm"
              data-testid="db-mobile-conn-select"
            >
              <option v-for="c in connections" :key="c.id" :value="c.id">
                {{ c.name }} ({{ dbEngineLabel(c.db_engine) }})
              </option>
            </select>
          </div>

          <div class="studio-split">
            <!-- Left 240px connection switcher rail (desktop >=1024px) -->
            <aside class="card conn-rail" aria-label="Database Connections">
              <div class="rail-head">
                <label :for="railSearchId" class="sr-only">Filter connections</label>
                <input
                  :id="railSearchId"
                  v-model="railSearch"
                  type="search"
                  class="input input-sm"
                  placeholder="Filter connections..."
                />
              </div>

              <div class="rail-list" role="listbox" aria-label="Saved database connections">
                <button
                  v-for="conn in filteredConnections"
                  :key="conn.id"
                  type="button"
                  role="option"
                  class="rail-item"
                  :class="{ 'is-active': selectedConnId === conn.id }"
                  :aria-selected="selectedConnId === conn.id"
                  :data-testid="`db-rail-conn-${conn.name}`"
                  @click="selectedConnId = conn.id"
                >
                  <div class="rail-item-top">
                    <StatusDot :status="connStatusTone(conn.last_status)" />
                    <span class="rail-conn-name">{{ conn.name }}</span>
                  </div>
                  <div class="rail-item-meta font-mono">
                    <span class="badge" :class="conn.db_engine === DB_ENGINE.REDIS ? 'badge-rose' : 'badge-sky'">
                      {{ dbEngineLabel(conn.db_engine) }}
                    </span>
                    <span class="rail-target">
                      {{ conn.container_name || `${conn.host}:${conn.port}` }}
                    </span>
                  </div>
                </button>
              </div>
            </aside>

            <!-- Right full-width inline Studio Workspace -->
            <div v-if="selectedConn" class="studio-main">
              <div class="card studio-header">
                <div class="studio-conn-meta">
                  <strong class="studio-conn-title">{{ selectedConn.name }}</strong>
                  <span class="sub-copy font-mono">
                    {{ dbEngineLabel(selectedConn.db_engine) }} ·
                    {{ dbAccessModeLabel(selectedConn.access_mode) }} ·
                    {{ selectedConn.container_name || `${selectedConn.host}:${selectedConn.port}` }}
                    <template v-if="selectedConn.database_name"> / {{ selectedConn.database_name }}</template>
                  </span>
                </div>

                <div v-if="selectedIsPostgres && selectedCanRead" class="segmented-control" role="tablist">
                  <button
                    type="button"
                    role="tab"
                    class="segmented-btn"
                    :class="{ 'is-active': pgStudioTab === PG_STUDIO_TAB.SQL }"
                    :aria-selected="pgStudioTab === PG_STUDIO_TAB.SQL"
                    data-testid="db-pg-tab-sql"
                    @click="pgStudioTab = PG_STUDIO_TAB.SQL"
                  >
                    SQL &amp; EXPLAIN
                  </button>
                  <button
                    type="button"
                    role="tab"
                    class="segmented-btn"
                    :class="{ 'is-active': pgStudioTab === PG_STUDIO_TAB.TABLES }"
                    :aria-selected="pgStudioTab === PG_STUDIO_TAB.TABLES"
                    data-testid="db-pg-tab-tables"
                    @click="pgStudioTab = PG_STUDIO_TAB.TABLES"
                  >
                    Tables
                  </button>
                  <button
                    type="button"
                    role="tab"
                    class="segmented-btn"
                    :class="{ 'is-active': pgStudioTab === PG_STUDIO_TAB.LOCKS }"
                    :aria-selected="pgStudioTab === PG_STUDIO_TAB.LOCKS"
                    data-testid="db-pg-tab-locks"
                    @click="pgStudioTab = PG_STUDIO_TAB.LOCKS"
                  >
                    Locks
                  </button>
                  <button
                    type="button"
                    role="tab"
                    class="segmented-btn"
                    :class="{ 'is-active': pgStudioTab === PG_STUDIO_TAB.ACTIVITY }"
                    :aria-selected="pgStudioTab === PG_STUDIO_TAB.ACTIVITY"
                    data-testid="db-pg-tab-activity"
                    @click="pgStudioTab = PG_STUDIO_TAB.ACTIVITY"
                  >
                    Live Stats &amp; Activity
                  </button>
                </div>

                <div v-else-if="selectedIsRedis && selectedCanRead" class="segmented-control" role="tablist">
                  <button
                    type="button"
                    role="tab"
                    class="segmented-btn"
                    :class="{ 'is-active': redisStudioTab === REDIS_STUDIO_TAB.KEYS }"
                    :aria-selected="redisStudioTab === REDIS_STUDIO_TAB.KEYS"
                    data-testid="db-redis-tab-keys"
                    @click="redisStudioTab = REDIS_STUDIO_TAB.KEYS"
                  >
                    Key Studio
                  </button>
                  <button
                    type="button"
                    role="tab"
                    class="segmented-btn"
                    :class="{ 'is-active': redisStudioTab === REDIS_STUDIO_TAB.DIAGNOSTICS }"
                    :aria-selected="redisStudioTab === REDIS_STUDIO_TAB.DIAGNOSTICS"
                    data-testid="db-redis-tab-diagnostics"
                    @click="redisStudioTab = REDIS_STUDIO_TAB.DIAGNOSTICS"
                  >
                    Diagnostics &amp; Slowlog
                  </button>
                </div>
              </div>

              <EmptyState
                v-if="!selectedCanRead"
                icon="lock"
                title="Read capability required"
                description="Your IAM policy does not allow reading this database connection."
                compact
              />

              <template v-else-if="selectedIsPostgres">
                <PgMultiTabSqlStudio
                  v-if="pgStudioTab === PG_STUDIO_TAB.SQL"
                  :connection="selectedConn"
                  :can-read-db="selectedCanRead"
                  :workspace-id="auth.workspaceId"
                  :open="true"
                />
                <PgTableExplorer
                  v-else-if="pgStudioTab === PG_STUDIO_TAB.TABLES"
                  :connection="selectedConn"
                />
                <PgLocksInspector
                  v-else-if="pgStudioTab === PG_STUDIO_TAB.LOCKS"
                  :connection="selectedConn"
                  :can-write-db="selectedCanWrite"
                  :open="true"
                />
                <PgActivityPanel
                  v-else
                  :connection="selectedConn"
                  :is-admin="auth.isAdmin && selectedCanWrite"
                />
              </template>

              <template v-else-if="selectedIsRedis">
                <RedisKeyStudioPanel
                  v-if="redisStudioTab === REDIS_STUDIO_TAB.KEYS"
                  :connection="selectedConn"
                  :can-write-db="selectedCanWrite"
                  :open="true"
                />
                <RedisDiagnosticsPanel
                  v-else
                  :connection="selectedConn"
                />
              </template>
            </div>
          </div>
        </template>
      </section>

      <!-- TAB 2: SAVED CONNECTIONS -->
      <DbOpsPanel
        v-else-if="activeTab === DB_CENTER_TAB.CONNECTIONS && canAccessConnections"
        :hosts="hosts"
        :policies="policies"
        :is-admin="auth.isAdmin"
        :is-operator-or-higher="auth.isOperatorOrHigher"
        :workspace-id="auth.workspaceId"
      />

      <!-- TAB 3: PG HA REPLICATION -->
      <PgHaTab
        v-else-if="activeTab === DB_CENTER_TAB.PG_HA && canReadPgHa"
        :clusters="pgHaClusters"
        :hosts="hosts"
        :loading="pgHaLoading"
        :error="pgHaError"
        :busy-id="pgHaBusyId"
        :is-admin="auth.isAdmin"
        :is-operator-or-higher="auth.isOperatorOrHigher"
        @retry="loadPgHaClustersOnly"
        @create="editingPgHaCluster = null; pgHaModalOpen = true"
        @edit="editingPgHaCluster = $event; pgHaModalOpen = true"
        @inspect="handleInspectPgHa"
        @promote="promoteTargetCluster = $event"
        @delete="handleDeletePgHa"
      />
    </template>

    <PgHaClusterModal
      :open="pgHaModalOpen"
      :editing="editingPgHaCluster"
      :hosts="hosts"
      :workspace-id="auth.workspaceId"
      @close="pgHaModalOpen = false; editingPgHaCluster = null"
      @saved="handlePgHaSaved"
    />

    <PromotePgStandbyModal
      :open="Boolean(promoteTargetCluster)"
      :cluster="promoteTargetCluster"
      :hosts="hosts"
      @close="promoteTargetCluster = null"
      @promoted="handlePgHaPromoted"
    />
  </main>
</template>

<style scoped>
.workbench-shell { display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.mobile-switcher { display: none; flex-direction: column; gap: 6px; }
.studio-split { display: grid; grid-template-columns: 240px minmax(0, 1fr); gap: 14px; align-items: start; }
.conn-rail { padding: 10px; display: flex; flex-direction: column; gap: 8px; min-width: 0; }
.rail-head { min-width: 0; }
.rail-list { display: flex; flex-direction: column; gap: 4px; max-height: 620px; overflow-y: auto; }
.rail-item {
  width: 100%; text-align: left; padding: 8px 10px; border-radius: var(--rounded-md);
  border: 1px solid transparent; background: transparent; color: var(--text-primary);
  display: flex; flex-direction: column; gap: 4px; cursor: pointer;
  transition: background-color var(--duration-micro) ease, border-color var(--duration-micro) ease;
}
.rail-item:hover { background-color: var(--bg-card-hover); }
.rail-item.is-active {
  background-color: var(--color-surface-active); border-color: var(--border-pill-sky);
}
.rail-item-top { display: flex; align-items: center; gap: 8px; min-width: 0; }
.rail-conn-name { font-size: var(--text-body-sm); font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.rail-item-meta { display: flex; align-items: center; gap: 6px; font-size: 11px; color: var(--text-muted); min-width: 0; }
.rail-target { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.studio-main { display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.studio-header {
  padding: 12px 14px; display: flex; align-items: center; justify-content: space-between;
  gap: 12px; flex-wrap: wrap;
}
.studio-conn-meta { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.studio-conn-title { font-size: var(--text-title-sm); color: var(--text-primary); }
.sub-copy { font-size: 11px; color: var(--text-muted); }
.warning-banner {
  padding: 10px 14px; border-radius: var(--rounded-md);
  background-color: var(--bg-pill-amber); border: 1px solid var(--border-pill-amber);
  color: var(--fg-pill-amber); display: flex; flex-direction: column; gap: 6px;
}
.warning-head { display: flex; align-items: center; gap: 8px; font-size: var(--text-body-sm); }
.warning-list { margin: 0; padding-left: 20px; font-size: var(--text-caption); display: flex; flex-direction: column; gap: 2px; }
@media (max-width: 1023.98px) {
  .mobile-switcher { display: flex; }
  .conn-rail { display: none; }
  .studio-split { grid-template-columns: minmax(0, 1fr); }
}
@media (max-width: 767.98px) {
  .segmented-btn, .rail-item { min-height: 44px; }
}
</style>
