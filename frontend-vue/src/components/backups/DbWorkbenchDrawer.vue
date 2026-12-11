<script setup lang="ts">
import { computed, onBeforeUnmount, onUnmounted, ref, useId, watch } from 'vue';
import { APPROVAL_UUID_REGEX } from '@/api/approvals';
import type { BackupPolicyDto } from '@/api/backups';
import {
  ACTION_DB_CONN_DUMP,
  DB_DUMP_DESTINATION,
  DB_ENGINE,
  REDIS_CMD,
  REDIS_READONLY_COMMANDS,
  buildDbConnDumpApprovalPayload,
  buildHostDbStreamDumpApprovalPayload,
  computeDbTargetSha256,
  dbAccessModeLabel,
  dbConnectionToTargetShaInput,
  dbEngineLabel,
  dumpDbConnection,
  inspectDbConnection,
  parseRedisArgsLine,
  queryDbConnection,
  resolveDefaultDumpS3Uri,
  streamHostDbDump,
  type DbConnectionDto,
  type DbConnectionStatus,
  type DbDumpDestination,
  type DbInspectSnapshot,
  type DbQueryOutput,
  type RedisReadOnlyCommand,
} from '@/api/dbOps';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import PgTableExplorer from '@/components/backups/db/PgTableExplorer.vue';
import PgActivityPanel from '@/components/backups/db/PgActivityPanel.vue';
import PgRestoreModal from '@/components/backups/db/PgRestoreModal.vue';
import RedisKeyBrowser from '@/components/backups/db/RedisKeyBrowser.vue';
import { formatBytes, isAbortError } from '@/utils/format';

const SUBTAB = {
  OVERVIEW: 'overview',
  TABLES: 'tables',
  ACTIVITY: 'activity',
  REDIS_KEYS: 'redis_keys',
  CONSOLE: 'console',
  DUMP: 'dump',
} as const;
type WorkbenchSubTab = (typeof SUBTAB)[keyof typeof SUBTAB];

const PG_SAMPLE_CHIPS: readonly { id: string; label: string; sql: string }[] = [
  {
    id: 'tables',
    label: 'Tables',
    sql: 'SELECT schemaname, relname, n_live_tup FROM pg_stat_user_tables ORDER BY n_live_tup DESC LIMIT 50',
  },
  {
    id: 'size',
    label: 'DB Size',
    sql: 'SELECT current_database() AS db, pg_size_pretty(pg_database_size(current_database())) AS size',
  },
  {
    id: 'queries',
    label: 'Active Queries',
    sql: "SELECT pid, usename, state, left(query, 120) AS query FROM pg_stat_activity WHERE state <> 'idle' LIMIT 25",
  },
];

const props = defineProps<{
  open: boolean;
  connection: DbConnectionDto | null;
  policies: BackupPolicyDto[];
  isAdmin: boolean;
  isOperatorOrHigher: boolean;
}>();

const emit = defineEmits<{
  close: [];
  inspected: [connId: string, status: DbConnectionStatus];
}>();

const auth = useAuthStore();
const appStore = useAppStore();
const uid = useId();
const sqlInputId = `db-sql-${uid}`;
const redisCmdId = `db-rcmd-${uid}`;
const redisArgsId = `db-rargs-${uid}`;
const s3UriId = `db-s3uri-${uid}`;

const DUMP_MODE = {
  DOWNLOAD: DB_DUMP_DESTINATION.DOWNLOAD,
  S3: DB_DUMP_DESTINATION.S3,
  STREAM: 'stream',
} as const;
type DumpMode = (typeof DUMP_MODE)[keyof typeof DUMP_MODE];

const activeSubTab = ref<WorkbenchSubTab>(SUBTAB.OVERVIEW);
const snapshot = ref<DbInspectSnapshot | null>(null);
const queryOutput = ref<DbQueryOutput | null>(null);
const sqlDraft = ref(PG_SAMPLE_CHIPS[0].sql);
const redisCmd = ref<RedisReadOnlyCommand>(REDIS_CMD.PING);
const redisArgsDraft = ref('');
const dumpMode = ref<DumpMode>(DUMP_MODE.DOWNLOAD);
const s3UriDraft = ref('');
const dumpApprovalId = ref('');
const dumpSummary = ref<{
  filename: string;
  sha256: string;
  compressedBytes: number;
  s3Uri?: string;
  s3Key?: string;
  truncated?: boolean;
} | null>(null);

const inspecting = ref(false);
const querying = ref(false);
const dumping = ref(false);
const streamingDump = ref(false);
const restoreModalOpen = ref(false);
const errorMessage = ref<string | null>(null);
const queryError = ref<string | null>(null);
const dumpError = ref<string | null>(null);

let drawerEpoch = 0;
let targetHashSeq = 0;
let inspectCtrl: AbortController | null = null;
let queryCtrl: AbortController | null = null;
let dumpCtrl: AbortController | null = null;
let awaitingStepUp = false;

const targetSha256 = ref<string | null>(null);

watch(
  () =>
    props.connection
      ? [
          props.connection.node_id,
          props.connection.db_engine,
          props.connection.access_mode,
          props.connection.container_name,
          props.connection.host,
          props.connection.port,
          props.connection.database_name,
        ]
      : null,
  async () => {
    const seq = ++targetHashSeq;
    const conn = props.connection;
    if (!conn) {
      targetSha256.value = null;
      return;
    }
    try {
      const sha = await computeDbTargetSha256(dbConnectionToTargetShaInput(conn));
      if (seq === targetHashSeq) {
        targetSha256.value = sha;
      }
    } catch {
      if (seq === targetHashSeq) {
        targetSha256.value = null;
      }
    }
  },
  { immediate: true },
);

const isPostgres = computed(() => props.connection?.db_engine === DB_ENGINE.POSTGRES);
const isRedis = computed(() => props.connection?.db_engine === DB_ENGINE.REDIS);
const defaultS3Uri = computed(() =>
  props.connection ? resolveDefaultDumpS3Uri(props.policies, props.connection.node_id) : null,
);
const activeRedisCmdMeta = computed(
  () => REDIS_READONLY_COMMANDS.find((c) => c.value === redisCmd.value) ?? REDIS_READONLY_COMMANDS[0],
);

const redisHitRate = computed(() => {
  const stats = snapshot.value?.redis_info_sections?.stats;
  if (!stats) return '--';
  const hits = Number.parseInt(stats.keyspace_hits ?? '0', 10);
  const misses = Number.parseInt(stats.keyspace_misses ?? '0', 10);
  const total = hits + misses;
  return total > 0 ? `${((hits / total) * 100).toFixed(1)}%` : '--';
});

const redisKeyspaceEntries = computed(() => {
  const ks = snapshot.value?.redis_info_sections?.keyspace;
  if (!ks) return [];
  return Object.entries(ks).map(([db, summary]) => ({ db, summary }));
});

const effectiveS3Uri = computed(() =>
  dumpMode.value === DUMP_MODE.S3
    ? s3UriDraft.value.trim() || defaultS3Uri.value || null
    : null,
);

const dumpTargetId = computed(() =>
  props.connection ? props.connection.id || props.connection.node_id : '',
);

const dumpApprovalPayload = computed<Record<string, unknown> | null>(() => {
  if (!props.connection || !props.isAdmin) return null;
  if (dumpMode.value === DUMP_MODE.STREAM) {
    if (!targetSha256.value) return null;
    return buildHostDbStreamDumpApprovalPayload(props.connection, targetSha256.value);
  }
  const dest: DbDumpDestination =
    dumpMode.value === DUMP_MODE.S3 ? DB_DUMP_DESTINATION.S3 : DB_DUMP_DESTINATION.DOWNLOAD;
  return buildDbConnDumpApprovalPayload(props.connection, dest, effectiveS3Uri.value);
});

function isCurrent(epoch: number, connId: string | undefined): boolean {
  return epoch === drawerEpoch && props.open && props.connection?.id === connId;
}

function formatUptime(secs: number | null | undefined): string {
  if (secs === null || secs === undefined) return '--';
  if (secs < 3600) return `${Math.floor(secs / 60)}m`;
  if (secs < 86_400) return `${Math.floor(secs / 3600)}h`;
  return `${Math.floor(secs / 86_400)}d`;
}

function abortAllAsync(): void {
  drawerEpoch += 1;
  inspectCtrl?.abort();
  inspectCtrl = null;
  queryCtrl?.abort();
  queryCtrl = null;
  dumpCtrl?.abort();
  dumpCtrl = null;
  inspecting.value = false;
  querying.value = false;
  dumping.value = false;
  streamingDump.value = false;
  if (awaitingStepUp) {
    awaitingStepUp = false;
    appStore.cancelStepUp();
  }
}

watch(
  () => [props.open, props.connection?.id, auth.workspaceId] as const,
  ([isOpen]) => {
    abortAllAsync();
    snapshot.value = null;
    queryOutput.value = null;
    errorMessage.value = null;
    queryError.value = null;
    dumpError.value = null;
    dumpSummary.value = null;
    dumpApprovalId.value = '';
    dumpMode.value = DUMP_MODE.DOWNLOAD;
    s3UriDraft.value = defaultS3Uri.value ?? '';
    restoreModalOpen.value = false;
    activeSubTab.value = SUBTAB.OVERVIEW;
    if (isOpen && props.connection) {
      sqlDraft.value = PG_SAMPLE_CHIPS[0].sql;
      redisCmd.value = REDIS_CMD.PING;
      redisArgsDraft.value = '';
    }
  },
  { immediate: true },
);

onBeforeUnmount(() => abortAllAsync());
onUnmounted(() => abortAllAsync());

async function handleInspect(): Promise<void> {
  if (!props.connection || inspecting.value) return;
  const connId = props.connection.id;
  const myEpoch = drawerEpoch;
  inspecting.value = true;
  errorMessage.value = null;
  inspectCtrl?.abort();
  const ctrl = new AbortController();
  inspectCtrl = ctrl;
  try {
    const res = await inspectDbConnection(connId, ctrl.signal);
    if (!isCurrent(myEpoch, connId) || ctrl.signal.aborted) return;
    snapshot.value = res.data;
    emit('inspected', connId, res.data.status);
  } catch (err) {
    if (isAbortError(err) || !isCurrent(myEpoch, connId)) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to inspect database connection.';
  } finally {
    if (myEpoch === drawerEpoch) inspecting.value = false;
  }
}

async function handleRunQuery(): Promise<void> {
  if (!props.connection || querying.value || !props.isOperatorOrHigher) return;
  const connId = props.connection.id;
  const myEpoch = drawerEpoch;
  querying.value = true;
  queryError.value = null;
  queryCtrl?.abort();
  const ctrl = new AbortController();
  queryCtrl = ctrl;
  try {
    const body = isPostgres.value
      ? { sql: sqlDraft.value }
      : { redis_command: redisCmd.value, redis_args: parseRedisArgsLine(redisArgsDraft.value) };
    const res = await queryDbConnection(connId, body, ctrl.signal);
    if (!isCurrent(myEpoch, connId) || ctrl.signal.aborted) return;
    queryOutput.value = res.data;
  } catch (err) {
    if (isAbortError(err) || !isCurrent(myEpoch, connId)) return;
    queryError.value = err instanceof Error ? err.message : 'Read-only query failed.';
  } finally {
    if (myEpoch === drawerEpoch) querying.value = false;
  }
}

function triggerBrowserDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  try {
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
  } finally {
    URL.revokeObjectURL(url);
  }
}

async function handleStartDump(): Promise<void> {
  if (dumpMode.value === DUMP_MODE.STREAM) {
    await handleStreamPgDump();
    return;
  }
  if (!props.connection || dumping.value) return;
  if (!props.isAdmin) {
    dumpError.value = 'Workspace Admin role is required to trigger logical database dumps.';
    return;
  }
  if (!auth.canBypassFourEyes && !APPROVAL_UUID_REGEX.test(dumpApprovalId.value.trim())) {
    dumpError.value = 'Approved 4-Eyes ticket UUID is required in Team 4-Eyes mode.';
    return;
  }
  if (dumpMode.value === DUMP_MODE.S3 && !effectiveS3Uri.value) {
    dumpError.value = 'Provide an S3 URI (s3://bucket/prefix) or enable a workspace S3 backup policy.';
    return;
  }

  const dest: DbDumpDestination =
    dumpMode.value === DUMP_MODE.S3 ? DB_DUMP_DESTINATION.S3 : DB_DUMP_DESTINATION.DOWNLOAD;
  const connId = props.connection.id;
  const connName = props.connection.name;
  const myEpoch = drawerEpoch;
  dumping.value = true;
  dumpError.value = null;
  dumpSummary.value = null;
  dumpCtrl?.abort();
  const ctrl = new AbortController();
  dumpCtrl = ctrl;

  try {
    awaitingStepUp = true;
    let stepUpToken: string | null = null;
    try {
      stepUpToken = await appStore.requestStepUp({
        actionSummary: `Logical DB Dump (${connName})`,
        resourceId: connId,
        action: ACTION_DB_CONN_DUMP,
        targetId: connId,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stepUpToken || !isCurrent(myEpoch, connId)) return;

    const result = await dumpDbConnection(
      connId,
      {
        destination: dest,
        ...(dest === DB_DUMP_DESTINATION.S3 && s3UriDraft.value.trim()
          ? { s3_uri: s3UriDraft.value.trim() }
          : {}),
      },
      stepUpToken,
      { approvalRequestId: dumpApprovalId.value.trim() || undefined, signal: ctrl.signal },
    );
    if (!isCurrent(myEpoch, connId)) return;

    if (result.kind === DB_DUMP_DESTINATION.DOWNLOAD) {
      triggerBrowserDownload(result.blob, result.filename);
      dumpSummary.value = {
        filename: result.filename,
        sha256: result.sha256 ?? '--',
        compressedBytes: result.compressedBytes,
      };
    } else {
      dumpSummary.value = {
        filename: result.meta.filename,
        sha256: result.meta.sha256,
        compressedBytes: result.meta.compressed_bytes,
        s3Uri: result.meta.s3_uri,
        s3Key: result.meta.s3_key,
        truncated: result.meta.truncated,
      };
    }
    dumpApprovalId.value = '';
  } catch (err) {
    if (isAbortError(err) || !isCurrent(myEpoch, connId)) return;
    dumpError.value = err instanceof Error ? err.message : 'Logical database dump failed.';
  } finally {
    if (myEpoch === drawerEpoch) dumping.value = false;
  }
}

async function handleStreamPgDump(): Promise<void> {
  if (!props.connection || !isPostgres.value || streamingDump.value || dumping.value) return;
  dumpMode.value = DUMP_MODE.STREAM;
  if (!props.isAdmin) {
    dumpError.value = 'Workspace Admin role is required to stream logical database dumps.';
    return;
  }
  if (!auth.canBypassFourEyes && !APPROVAL_UUID_REGEX.test(dumpApprovalId.value.trim())) {
    dumpError.value = 'Approved 4-Eyes ticket UUID is required in Team 4-Eyes mode.';
    return;
  }

  const conn = props.connection;
  const targetBinding = conn.id || conn.node_id;
  const myEpoch = drawerEpoch;
  streamingDump.value = true;
  dumpError.value = null;
  dumpSummary.value = null;
  dumpCtrl?.abort();
  const ctrl = new AbortController();
  dumpCtrl = ctrl;

  try {
    awaitingStepUp = true;
    let stepUpToken: string | null = null;
    try {
      stepUpToken = await appStore.requestStepUp({
        actionSummary: `Stream PG16 .sql.gz Dump (${conn.name})`,
        resourceId: targetBinding,
        action: ACTION_DB_CONN_DUMP,
        targetId: targetBinding,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stepUpToken || !isCurrent(myEpoch, conn.id)) return;

    const result = await streamHostDbDump(
      conn.node_id,
      { connection_id: conn.id },
      stepUpToken,
      { approvalRequestId: dumpApprovalId.value.trim() || undefined, signal: ctrl.signal },
    );
    if (!isCurrent(myEpoch, conn.id)) return;
    triggerBrowserDownload(result.blob, result.filename);
    dumpSummary.value = {
      filename: result.filename,
      sha256: result.sha256 ?? '--',
      compressedBytes: result.compressedBytes,
    };
    dumpApprovalId.value = '';
  } catch (err) {
    if (isAbortError(err) || !isCurrent(myEpoch, conn.id)) return;
    dumpError.value = err instanceof Error ? err.message : 'Streaming .sql.gz dump failed.';
  } finally {
    if (myEpoch === drawerEpoch) streamingDump.value = false;
  }
}
</script>

<template>
  <SlideOverDrawer
    :open="open"
    :title="connection ? `${connection.name} · Workbench` : 'Database Workbench'"
    :subtitle="connection ? `${dbEngineLabel(connection.db_engine)} · ${dbAccessModeLabel(connection.access_mode)} · ${connection.container_name || `${connection.host}:${connection.port}`}` : ''"
    width="min(960px, 100vw)"
    @close="emit('close')"
  >
    <div v-if="connection" class="wb-stack">
      <div class="subtab-bar" role="tablist" aria-label="Database workbench sections">
        <button type="button" role="tab" class="subtab-btn" :aria-selected="activeSubTab === SUBTAB.OVERVIEW" data-testid="db-subtab-overview" @click="activeSubTab = SUBTAB.OVERVIEW">
          Overview &amp; Schema
        </button>
        <button v-if="isPostgres" type="button" role="tab" class="subtab-btn" :aria-selected="activeSubTab === SUBTAB.TABLES" data-testid="db-subtab-tables" @click="activeSubTab = SUBTAB.TABLES">
          Table Explorer
        </button>
        <button v-if="isPostgres" type="button" role="tab" class="subtab-btn" :aria-selected="activeSubTab === SUBTAB.ACTIVITY" data-testid="db-subtab-activity" @click="activeSubTab = SUBTAB.ACTIVITY">
          Active Sessions
        </button>
        <button v-if="isRedis" type="button" role="tab" class="subtab-btn" :aria-selected="activeSubTab === SUBTAB.REDIS_KEYS" data-testid="db-subtab-redis-keys" @click="activeSubTab = SUBTAB.REDIS_KEYS">
          Key Browser
        </button>
        <button type="button" role="tab" class="subtab-btn" :aria-selected="activeSubTab === SUBTAB.CONSOLE" data-testid="db-subtab-console" @click="activeSubTab = SUBTAB.CONSOLE">
          Read-Only Console
        </button>
        <button v-if="isAdmin" type="button" role="tab" class="subtab-btn" :aria-selected="activeSubTab === SUBTAB.DUMP" data-testid="db-subtab-dump" @click="activeSubTab = SUBTAB.DUMP">
          {{ isPostgres ? 'Dump & Restore' : 'Logical Dump' }}
        </button>
      </div>

      <!-- SUBTAB 1: OVERVIEW & SCHEMA -->
      <section v-if="activeSubTab === SUBTAB.OVERVIEW" class="section-stack">
        <div class="toolbar-row">
          <span class="badge badge-emerald"><BaseIcon name="lock" :size="12" /><span>Strict Read-Only</span></span>
          <button type="button" class="btn btn-primary btn-xs" data-testid="db-inspect-now-btn" :disabled="inspecting" @click="handleInspect">
            <span v-if="inspecting" class="spinner" aria-hidden="true" />
            <BaseIcon v-else name="activity" :size="13" />
            <span>Inspect Now</span>
          </button>
        </div>

        <div v-if="errorMessage" class="alert-banner" role="alert">
          <BaseIcon name="alert-circle" :size="16" /><span>{{ errorMessage }}</span>
        </div>

        <div v-if="!snapshot" class="card pad-card muted-empty">
          Click <strong>Inspect Now</strong> to capture live server metadata, table stats, or Redis keyspace preview.
        </div>

        <template v-else-if="isPostgres">
          <div class="kpi-grid">
            <div class="card kpi-card"><span class="kpi-lbl">Server Version</span><strong class="kpi-val font-mono">{{ snapshot.server_version }}</strong></div>
            <div class="card kpi-card"><span class="kpi-lbl">DB Size</span><strong class="kpi-val font-mono">{{ formatBytes(snapshot.db_size_bytes) }}</strong></div>
            <div class="card kpi-card"><span class="kpi-lbl">Active / Idle</span><strong class="kpi-val font-mono">{{ snapshot.active_connections ?? 0 }} / {{ snapshot.idle_connections ?? 0 }}</strong></div>
          </div>

          <div class="table-scroll-wrapper">
            <table class="operational-table">
              <thead>
                <tr>
                  <th scope="col">Schema.Table</th>
                  <th scope="col" class="text-right">Est. Rows</th>
                  <th scope="col" class="text-right">Total Size</th>
                </tr>
              </thead>
              <tbody>
                <tr v-if="snapshot.pg_tables.length === 0"><td colspan="3" class="empty-cell">No user tables returned.</td></tr>
                <tr v-for="t in snapshot.pg_tables" :key="`${t.schema}.${t.name}`">
                  <td class="font-mono">{{ t.schema }}.{{ t.name }}</td>
                  <td class="text-right font-mono">{{ t.row_estimate.toLocaleString() }}</td>
                  <td class="text-right font-mono">{{ formatBytes(t.total_bytes) }}</td>
                </tr>
              </tbody>
            </table>
          </div>

          <div class="card pad-card">
            <span class="field-label">Active Queries (Redacted)</span>
            <p v-if="snapshot.pg_active_queries.length === 0" class="sub-copy">No active queries observed.</p>
            <div v-for="q in snapshot.pg_active_queries" :key="q.pid" class="query-item font-mono">
              <span class="badge badge-neutral">PID {{ q.pid }} · {{ q.username }} · {{ q.duration_ms }}ms</span>
              <code>{{ q.query_preview }}</code>
            </div>
          </div>
        </template>

        <template v-else-if="isRedis">
          <div class="kpi-grid">
            <div class="card kpi-card"><span class="kpi-lbl">Version</span><strong class="kpi-val font-mono">{{ snapshot.server_version }}</strong></div>
            <div class="card kpi-card"><span class="kpi-lbl">Used Memory</span><strong class="kpi-val font-mono">{{ formatBytes(snapshot.redis_used_memory_bytes) }}</strong></div>
            <div class="card kpi-card"><span class="kpi-lbl">Clients / Ops/s</span><strong class="kpi-val font-mono">{{ snapshot.redis_connected_clients ?? 0 }} · {{ snapshot.redis_ops_per_sec ?? 0 }}/s</strong></div>
            <div class="card kpi-card"><span class="kpi-lbl">Hit Rate · Uptime</span><strong class="kpi-val font-mono">{{ redisHitRate }} · {{ formatUptime(snapshot.redis_uptime_secs) }}</strong></div>
          </div>

          <div v-if="redisKeyspaceEntries.length > 0" class="card pad-card">
            <span class="field-label">Keyspace Databases</span>
            <div class="chip-row">
              <span v-for="ks in redisKeyspaceEntries" :key="ks.db" class="badge badge-sky font-mono">{{ ks.db }}: {{ ks.summary }}</span>
            </div>
          </div>

          <div class="table-scroll-wrapper">
            <table class="operational-table">
              <thead>
                <tr>
                  <th scope="col">Key</th>
                  <th scope="col">Type</th>
                  <th scope="col" class="text-right">TTL (s)</th>
                </tr>
              </thead>
              <tbody>
                <tr v-if="snapshot.redis_key_preview.length === 0"><td colspan="3" class="empty-cell">No keys sampled by SCAN.</td></tr>
                <tr v-for="k in snapshot.redis_key_preview" :key="k.key">
                  <td class="font-mono">{{ k.key }}</td>
                  <td><span class="badge badge-neutral font-mono">{{ k.key_type }}</span></td>
                  <td class="text-right font-mono">{{ k.ttl_secs }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </template>
      </section>

      <!-- SUBTAB: PG TABLE EXPLORER -->
      <section v-else-if="activeSubTab === SUBTAB.TABLES && isPostgres" class="section-stack">
        <PgTableExplorer :connection="connection" />
      </section>

      <!-- SUBTAB: PG ACTIVE SESSIONS -->
      <section v-else-if="activeSubTab === SUBTAB.ACTIVITY && isPostgres" class="section-stack">
        <PgActivityPanel :connection="connection" :is-admin="isAdmin" />
      </section>

      <!-- SUBTAB: REDIS KEY BROWSER -->
      <section v-else-if="activeSubTab === SUBTAB.REDIS_KEYS && isRedis" class="section-stack">
        <RedisKeyBrowser :connection="connection" :is-admin="isAdmin" />
      </section>

      <!-- SUBTAB 2: READ-ONLY CONSOLE -->
      <section v-else-if="activeSubTab === SUBTAB.CONSOLE" class="section-stack">
        <div v-if="!isOperatorOrHigher" class="card pad-card">
          Operator or Admin role is required to execute read-only console queries.
        </div>

        <template v-if="isPostgres">
          <div class="chip-row">
            <button
              v-for="chip in PG_SAMPLE_CHIPS"
              :key="chip.id"
              type="button"
              class="btn btn-secondary btn-xs"
              :data-testid="`pg-chip-${chip.id}`"
              @click="sqlDraft = chip.sql"
            >
              {{ chip.label }}
            </button>
          </div>
          <div class="field-group">
            <label :for="sqlInputId" class="field-label">Read-Only PostgreSQL Statement (SELECT / WITH / EXPLAIN / SHOW)</label>
            <textarea :id="sqlInputId" v-model="sqlDraft" class="textarea font-mono" rows="4" data-testid="pg-sql-textarea" :disabled="querying || !isOperatorOrHigher" />
          </div>
        </template>

        <template v-else>
          <div class="form-grid-2">
            <div class="field-group">
              <label :for="redisCmdId" class="field-label">Allowlisted Read-Only Command (19 Verbs)</label>
              <select :id="redisCmdId" v-model="redisCmd" class="select font-mono" data-testid="redis-cmd-select" :disabled="querying || !isOperatorOrHigher">
                <option v-for="cmd in REDIS_READONLY_COMMANDS" :key="cmd.value" :value="cmd.value">{{ cmd.label }}</option>
              </select>
            </div>
            <div class="field-group">
              <label :for="redisArgsId" class="field-label">Arguments</label>
              <input :id="redisArgsId" v-model="redisArgsDraft" type="text" class="input font-mono" :placeholder="activeRedisCmdMeta.argsHint" data-testid="redis-args-input" :disabled="querying || !isOperatorOrHigher" />
            </div>
          </div>
        </template>

        <div class="toolbar-row">
          <span class="sub-copy">Bounded output: max 200 rows / 256 KiB; strict read-only transaction enforced server-side.</span>
          <button type="button" class="btn btn-primary btn-xs" data-testid="db-run-query-btn" :disabled="querying || !isOperatorOrHigher" @click="handleRunQuery">
            <span v-if="querying" class="spinner" aria-hidden="true" />
            <span>{{ isPostgres ? 'Run Read-Only Query' : 'Execute' }}</span>
          </button>
        </div>

        <div v-if="queryError" class="alert-banner" role="alert" data-testid="db-query-error">
          <BaseIcon name="alert-circle" :size="16" /><span>{{ queryError }}</span>
        </div>

        <div v-if="queryOutput" class="section-stack" data-testid="db-query-result">
          <div class="chip-row">
            <span class="badge badge-neutral font-mono">{{ queryOutput.row_count }} rows</span>
            <span class="badge badge-neutral font-mono">{{ queryOutput.duration_ms }} ms</span>
            <span v-if="queryOutput.truncated" class="badge badge-amber">Truncated</span>
          </div>
          <div v-if="queryOutput.columns.length > 0" class="table-scroll-wrapper">
            <table class="operational-table">
              <thead>
                <tr><th v-for="col in queryOutput.columns" :key="col" scope="col">{{ col }}</th></tr>
              </thead>
              <tbody>
                <tr v-for="(r, rIdx) in queryOutput.rows" :key="rIdx">
                  <td v-for="(cell, cIdx) in r" :key="cIdx" class="font-mono">{{ cell ?? 'NULL' }}</td>
                </tr>
              </tbody>
            </table>
          </div>
          <pre v-else class="output-pre font-mono">{{ queryOutput.raw_output ?? '(empty output)' }}</pre>
        </div>
      </section>

      <!-- SUBTAB 3: LOGICAL DUMP (ADMIN-ONLY) -->
      <section v-else-if="isAdmin" class="section-stack">
        <div class="card pad-card">
          <span class="field-label">Logical Dump Destination</span>
          <div class="radio-row">
            <label class="flag-check">
              <input v-model="dumpMode" type="radio" :value="DUMP_MODE.DOWNLOAD" data-testid="db-dump-dest-download" :disabled="dumping || streamingDump" />
              <span>Download .gz (Bounded &lt;= 16 MiB)</span>
            </label>
            <label class="flag-check">
              <input v-model="dumpMode" type="radio" :value="DUMP_MODE.S3" data-testid="db-dump-dest-s3" :disabled="dumping || streamingDump" />
              <span>Stream to S3 Bucket</span>
            </label>
            <label v-if="isPostgres" class="flag-check">
              <input v-model="dumpMode" type="radio" :value="DUMP_MODE.STREAM" data-testid="db-dump-dest-stream" :disabled="dumping || streamingDump" />
              <span>Stream Download .sql.gz (&gt;16 MiB)</span>
            </label>
          </div>
          <div v-if="dumpMode === DUMP_MODE.S3" class="field-group">
            <label :for="s3UriId" class="field-label">Target S3 URI (Optional if workspace S3 policy exists)</label>
            <input :id="s3UriId" v-model="s3UriDraft" type="text" class="input font-mono" placeholder="s3://bucket/prefix/db-dumps" data-testid="db-dump-s3-input" :disabled="dumping || streamingDump" />
          </div>
        </div>

        <FourEyesApprovalBar
          v-model="dumpApprovalId"
          :action-kind="ACTION_DB_CONN_DUMP"
          :target-id="dumpTargetId"
          :payload="dumpApprovalPayload"
          input-test-id="db-dump-approval-input"
          mandatory
          :disabled="dumping || streamingDump"
        />

        <div class="toolbar-row">
          <span class="sub-copy">Bounded logical dump (&lt;= 16 MiB gzipped) or streaming &gt;16 MiB `.sql.gz`; hash-chain audited.</span>
          <div class="chip-row">
            <button
              v-if="isPostgres"
              type="button"
              class="btn btn-secondary btn-xs"
              data-testid="db-stream-dump-btn"
              :disabled="dumping || streamingDump"
              @click="handleStreamPgDump"
            >
              <span v-if="streamingDump" class="spinner" aria-hidden="true" />
              <BaseIcon v-else name="arrow-down" :size="13" />
              <span>Stream Download .sql.gz (&gt;16 MiB)</span>
            </button>
            <button
              v-if="isPostgres"
              type="button"
              class="btn btn-secondary btn-xs"
              data-testid="db-open-restore-btn"
              :disabled="dumping || streamingDump"
              @click="restoreModalOpen = true"
            >
              <BaseIcon name="arrow-up" :size="13" />
              <span>Restore .sql.gz</span>
            </button>
            <button type="button" class="btn btn-primary btn-xs" data-testid="db-start-dump-btn" :disabled="dumping || streamingDump" @click="handleStartDump">
              <span v-if="dumping || streamingDump" class="spinner" aria-hidden="true" />
              <BaseIcon v-else name="database" :size="13" />
              <span>
                {{
                  dumpMode === DUMP_MODE.S3
                    ? 'Stream Dump to S3'
                    : dumpMode === DUMP_MODE.STREAM
                      ? 'Stream .sql.gz Dump'
                      : 'Download .gz Dump'
                }}
              </span>
            </button>
          </div>
        </div>

        <div v-if="dumpError" class="alert-banner" role="alert">
          <BaseIcon name="alert-circle" :size="16" /><span>{{ dumpError }}</span>
        </div>

        <div v-if="dumpSummary" class="card pad-card" role="status" data-testid="db-dump-summary">
          <strong>Logical Dump Completed</strong>
          <div class="summary-meta font-mono">
            <span>File: {{ dumpSummary.filename }}</span>
            <span>Size: {{ formatBytes(dumpSummary.compressedBytes) }}</span>
            <span class="sha-row">SHA-256: <code>{{ dumpSummary.sha256 }}</code> <CopyButton v-if="dumpSummary.sha256 && dumpSummary.sha256 !== '--'" :value="dumpSummary.sha256" size="xs" /></span>
            <span v-if="dumpSummary.s3Uri">S3 URI: <code>{{ dumpSummary.s3Uri }}</code></span>
          </div>
        </div>
      </section>
    </div>

    <PgRestoreModal
      v-if="isAdmin && isPostgres"
      :open="restoreModalOpen"
      :connection="connection"
      @close="restoreModalOpen = false"
    />
  </SlideOverDrawer>
</template>

<style scoped>
.wb-stack, .section-stack { display: flex; flex-direction: column; gap: 12px; }
.subtab-bar { display: flex; gap: 8px; border-bottom: 1px solid var(--color-border-subtle); padding-bottom: 8px; flex-wrap: wrap; }
.subtab-btn { height: 32px; padding: 0 12px; border-radius: var(--rounded-md); border: 1px solid transparent; background: transparent; color: var(--text-secondary); font-size: var(--text-caption); font-weight: 500; }
.subtab-btn:focus-visible { outline: 2px solid var(--focus-ring); outline-offset: 2px; }
.subtab-btn[aria-selected="true"] { background-color: var(--bg-card); border-color: var(--color-border-strong); color: var(--text-primary); font-weight: 600; }
.toolbar-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.chip-row, .radio-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.flag-check { display: inline-flex; align-items: center; gap: 6px; font-size: var(--text-caption); color: var(--text-primary); }
.kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 10px; }
.kpi-card { padding: 12px; display: flex; flex-direction: column; gap: 4px; }
.kpi-lbl { font-size: 11px; color: var(--text-muted); text-transform: uppercase; }
.kpi-val { font-size: var(--text-body-sm); color: var(--text-primary); word-break: break-word; }
.pad-card { padding: 14px; display: flex; flex-direction: column; gap: 8px; }
.muted-empty { color: var(--text-secondary); font-size: var(--text-body-sm); }
.form-grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
.query-item { display: flex; flex-direction: column; gap: 4px; padding: 8px; border-radius: var(--rounded-sm); background-color: var(--bg-field); font-size: 12px; }
.output-pre { margin: 0; padding: 12px; border-radius: var(--rounded-md); background-color: var(--bg-terminal); border: 1px solid var(--color-border-subtle); color: var(--text-secondary); font-size: 12px; max-height: 280px; overflow: auto; white-space: pre-wrap; word-break: break-word; }
.summary-meta { display: flex; flex-direction: column; gap: 4px; font-size: 12px; color: var(--text-secondary); word-break: break-all; }
.sha-row { display: inline-flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.sub-copy { font-size: 11px; color: var(--text-muted); }
.empty-cell { text-align: center; color: var(--text-muted); padding: 18px 12px; }
@media (max-width: 767.98px) {
  .form-grid-2 { grid-template-columns: 1fr; }
  .subtab-btn { min-height: 44px; }
}
</style>
