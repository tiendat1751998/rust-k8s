<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, useId, watch } from 'vue';
import { APPROVAL_UUID_REGEX, NODE_LEASE_CAPABILITY } from '@/api/approvals';
import {
  ACTION_DB_SESSION_SIGNAL,
  PG_SESSION_SIGNAL,
  buildHostDbSessionSignalApprovalPayload,
  computeDbTargetSha256,
  dbConnectionToTargetShaInput,
  isDbMutationsDisabledError,
  listHostDbActivity,
  signalHostDbSession,
  type DbActivityListResult,
  type DbConnectionDto,
  type PgSessionActivityDto,
  type PgSessionSignalKind,
} from '@/api/dbOps';
import AgentLeaseQuickBar from '@/components/common/AgentLeaseQuickBar.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import KpiTelemetryRibbon, { type KpiRibbonItem } from '@/components/common/KpiTelemetryRibbon.vue';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import { formatBytes, formatPct, formatUtcTimestamp, isAbortError } from '@/utils/format';

const PG_STATE = {
  ACTIVE: 'active',
  IDLE: 'idle',
  IDLE_IN_TX: 'idle in transaction',
} as const;

const DB_MUTATION_REQUIRED_CAPS = [NODE_LEASE_CAPABILITY.DB_MUTATIONS] as const;

const props = defineProps<{
  connection: DbConnectionDto;
  isAdmin: boolean;
}>();

const auth = useAuthStore();
const appStore = useAppStore();
const idleToggleId = `pg-idle-${useId()}`;

const includeIdle = ref(false);
const activity = ref<DbActivityListResult | null>(null);
const loading = ref(false);
const busyPid = ref<number | null>(null);
const errorMessage = ref<string | null>(null);
const mutationsDisabled = ref(false);
const noticeMessage = ref<string | null>(null);

const pendingSignal = ref<{ session: PgSessionActivityDto; signal: PgSessionSignalKind } | null>(null);
const approvalId = ref('');
const targetSha256 = ref<string | null>(null);

let loadCtrl: AbortController | null = null;
let signalCtrl: AbortController | null = null;
let epoch = 0;
let targetHashSeq = 0;
let awaitingStepUp = false;

watch(
  () => [
    props.connection.node_id,
    props.connection.db_engine,
    props.connection.access_mode,
    props.connection.container_name,
    props.connection.host,
    props.connection.port,
    props.connection.database_name,
  ],
  async () => {
    const seq = ++targetHashSeq;
    // LES-030: synchronously clear stale target digest so approvalPayload becomes null before WebCrypto SHA-256.
    targetSha256.value = null;
    try {
      const sha = await computeDbTargetSha256(dbConnectionToTargetShaInput(props.connection));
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

const dbStatsItems = computed<KpiRibbonItem[]>(() => {
  const stats = activity.value?.db_stats;
  if (!stats) return [];
  const hit = stats.cache_hit_ratio_pct;
  const hitTone: KpiRibbonItem['tone'] =
    hit === null || hit === undefined
      ? 'neutral'
      : hit >= 98
        ? 'success'
        : hit >= 90
          ? 'warning'
          : 'danger';
  const totalXact = stats.xact_commit + stats.xact_rollback;
  const rollbackHigh = totalXact > 0 && stats.xact_rollback / totalXact > 0.05;
  const usedConns = stats.active_connections + stats.idle_connections + stats.idle_in_tx_connections;
  const connUtil = stats.max_connections > 0 ? usedConns / stats.max_connections : 0;
  const connTone: KpiRibbonItem['tone'] =
    connUtil >= 0.9 || stats.idle_in_tx_connections >= 5
      ? 'danger'
      : connUtil >= 0.75 || stats.idle_in_tx_connections > 0
        ? 'warning'
        : 'success';

  return [
    {
      key: 'db-size',
      label: 'DB Size',
      value: formatBytes(stats.database_size_bytes),
      subtitle: stats.temp_bytes > 0 ? `Temp ${formatBytes(stats.temp_bytes)}` : undefined,
      tone: 'neutral',
      icon: 'database',
    },
    {
      key: 'cache-hit',
      label: 'Cache Hit',
      value: hit !== null && hit !== undefined ? formatPct(hit, 1) : '--',
      tone: hitTone,
      icon: 'zap',
    },
    {
      key: 'xact',
      label: 'Commits / Rollbacks',
      value: `${stats.xact_commit.toLocaleString()} / ${stats.xact_rollback.toLocaleString()}`,
      tone: rollbackHigh ? 'warning' : 'neutral',
      icon: 'activity',
    },
    {
      key: 'deadlocks',
      label: 'Deadlocks',
      value: stats.deadlocks,
      tone: stats.deadlocks > 0 ? 'danger' : 'success',
      mutedZero: false,
      icon: 'shield-alert',
    },
    {
      key: 'conns',
      label: 'Connections',
      value: `${stats.active_connections} / ${stats.max_connections}`,
      subtitle: `Idle ${stats.idle_connections} · In-TX ${stats.idle_in_tx_connections}`,
      tone: connTone,
      icon: 'layers',
    },
  ];
});

const approvalPayload = computed<Record<string, unknown> | null>(() => {
  if (!pendingSignal.value || !targetSha256.value) return null;
  return buildHostDbSessionSignalApprovalPayload(
    props.connection,
    pendingSignal.value.session.pid,
    pendingSignal.value.signal,
    targetSha256.value,
  );
});

function stateBadgeClass(raw: string): string {
  const norm = raw.trim().toLowerCase();
  if (norm === PG_STATE.ACTIVE) return 'badge-emerald';
  if (norm.startsWith(PG_STATE.IDLE_IN_TX)) return 'badge-amber';
  if (norm === PG_STATE.IDLE) return 'badge-neutral';
  return 'badge-sky';
}

function abortAll(): void {
  epoch += 1;
  loadCtrl?.abort();
  loadCtrl = null;
  signalCtrl?.abort();
  signalCtrl = null;
  loading.value = false;
  busyPid.value = null;
  if (awaitingStepUp) {
    awaitingStepUp = false;
    appStore.cancelStepUp();
  }
}

async function loadActivity(): Promise<void> {
  const myEpoch = epoch;
  const conn = props.connection;
  loadCtrl?.abort();
  const ctrl = new AbortController();
  loadCtrl = ctrl;
  loading.value = true;
  errorMessage.value = null;
  try {
    const res = await listHostDbActivity(
      conn.node_id,
      { connection_id: conn.id, include_idle: includeIdle.value },
      ctrl.signal,
    );
    if (myEpoch !== epoch || ctrl.signal.aborted) return;
    activity.value = res.data;
  } catch (err) {
    if (isAbortError(err) || myEpoch !== epoch) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to load pg_stat_activity.';
  } finally {
    if (myEpoch === epoch) loading.value = false;
  }
}

async function handleSignal(session: PgSessionActivityDto, signalKind: PgSessionSignalKind): Promise<void> {
  if (!props.isAdmin || busyPid.value !== null || session.is_current_backend) return;

  if (!auth.canBypassFourEyes) {
    if (pendingSignal.value?.session.pid !== session.pid || pendingSignal.value?.signal !== signalKind) {
      pendingSignal.value = { session, signal: signalKind };
      approvalId.value = '';
      errorMessage.value = null;
      return;
    }
    if (!APPROVAL_UUID_REGEX.test(approvalId.value.trim())) {
      errorMessage.value = 'Approved 4-Eyes ticket UUID is required in Team 4-Eyes mode.';
      return;
    }
  }

  const myEpoch = epoch;
  const conn = props.connection;
  busyPid.value = session.pid;
  errorMessage.value = null;
  noticeMessage.value = null;
  mutationsDisabled.value = false;
  signalCtrl?.abort();
  const ctrl = new AbortController();
  signalCtrl = ctrl;

  try {
    awaitingStepUp = true;
    let stepUpToken: string | null = null;
    try {
      const signalTarget = `${conn.node_id}:${session.pid}`;
      stepUpToken = await appStore.requestStepUp({
        actionSummary: `${signalKind === PG_SESSION_SIGNAL.TERMINATE ? 'Terminate' : 'Cancel'} PG Session PID ${session.pid}`,
        resourceId: signalTarget,
        action: ACTION_DB_SESSION_SIGNAL,
        targetId: signalTarget,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stepUpToken || myEpoch !== epoch) return;

    const res = await signalHostDbSession(
      conn.node_id,
      { connection_id: conn.id, pid: session.pid, signal: signalKind },
      stepUpToken,
      { approvalRequestId: approvalId.value.trim() || undefined, signal: ctrl.signal },
    );
    if (myEpoch !== epoch || ctrl.signal.aborted) return;
    noticeMessage.value = `PID ${res.data.pid}: ${res.data.message}`;
    pendingSignal.value = null;
    approvalId.value = '';
    void loadActivity();
  } catch (err) {
    if (isAbortError(err) || myEpoch !== epoch) return;
    mutationsDisabled.value = isDbMutationsDisabledError(err);
    errorMessage.value = err instanceof Error ? err.message : 'Failed to signal PostgreSQL session.';
  } finally {
    if (myEpoch === epoch) busyPid.value = null;
  }
}

watch(includeIdle, () => void loadActivity());
watch(
  () => [props.connection.id, auth.workspaceId] as const,
  () => {
    abortAll();
    activity.value = null;
    pendingSignal.value = null;
    approvalId.value = '';
    errorMessage.value = null;
    mutationsDisabled.value = false;
    noticeMessage.value = null;
    void loadActivity();
  },
);

onMounted(() => void loadActivity());
onBeforeUnmount(() => abortAll());
</script>

<template>
  <div class="activity-stack">
    <div class="activity-toolbar">
      <label :for="idleToggleId" class="idle-switch">
        <input
          :id="idleToggleId"
          v-model="includeIdle"
          type="checkbox"
          class="ui-switch"
          data-testid="pg-include-idle-toggle"
        />
        <span>Include Idle Sessions</span>
      </label>
      <div class="toolbar-right">
        <span v-if="activity" class="sub-copy font-mono">
          {{ activity.sessions.length }} sessions · {{ formatUtcTimestamp(activity.captured_at) }}
        </span>
        <button
          type="button"
          class="btn btn-secondary btn-sm"
          data-testid="pg-activity-refresh-btn"
          :disabled="loading"
          @click="loadActivity"
        >
          <span v-if="loading" class="spinner" aria-hidden="true" />
          <BaseIcon v-else name="refresh" :size="13" />
          <span>Refresh</span>
        </button>
      </div>
    </div>

    <div v-if="dbStatsItems.length > 0" class="live-stats-wrap" data-testid="pg-live-stats-strip">
      <KpiTelemetryRibbon
        :items="dbStatsItems"
        aria-label="PostgreSQL Live Database Stats"
      />
    </div>

    <div v-if="noticeMessage" class="notice-banner" role="status">
      <span>{{ noticeMessage }}</span>
      <button type="button" class="btn btn-ghost btn-xs" @click="noticeMessage = null">Dismiss</button>
    </div>

    <div v-if="errorMessage" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="16" />
      <span class="err-copy">{{ errorMessage }}</span>
    </div>

    <div
      v-if="mutationsDisabled"
      class="card guidance-card"
      role="status"
      data-testid="db-mutations-disabled-hint"
    >
      <strong class="guidance-title">Agent DB Mutations Lease Required</strong>
      <p class="sub-copy">
        Zero-SSH fail-closed guard: grant a signed <strong>DB Mutations</strong> capability lease on this node
        to permit Admin session signaling, chunked restores, or Redis writes.
      </p>
      <AgentLeaseQuickBar
        :node-id="connection.node_id"
        :required-capabilities="DB_MUTATION_REQUIRED_CAPS"
        compact
        test-id="pg-activity-lease-bar"
      />
    </div>

    <div v-if="pendingSignal && isAdmin" class="card approval-box">
      <div class="approval-head">
        <strong>
          Confirm 4-Eyes {{ pendingSignal.signal === PG_SESSION_SIGNAL.TERMINATE ? 'Terminate' : 'Cancel' }}
          for PID {{ pendingSignal.session.pid }}
        </strong>
        <button
          type="button"
          class="btn btn-ghost btn-xs"
          @click="pendingSignal = null; approvalId = ''"
        >
          Cancel
        </button>
      </div>
      <FourEyesApprovalBar
        v-model="approvalId"
        :action-kind="ACTION_DB_SESSION_SIGNAL"
        :target-id="`${connection.node_id}:${pendingSignal.session.pid}`"
        :payload="approvalPayload"
        input-test-id="pg-signal-approval-input"
        mandatory
        :disabled="busyPid !== null"
      />
      <div class="row-actions">
        <button
          type="button"
          class="btn btn-danger btn-xs"
          data-testid="pg-signal-confirm-btn"
          :disabled="busyPid !== null"
          @click="handleSignal(pendingSignal.session, pendingSignal.signal)"
        >
          Confirm Signal
        </button>
      </div>
    </div>

    <div class="table-scroll-wrapper">
      <table class="operational-table">
        <thead>
          <tr>
            <th scope="col">PID</th>
            <th scope="col">User / App</th>
            <th scope="col">State</th>
            <th scope="col">Wait Event</th>
            <th scope="col" class="text-right">Duration</th>
            <th scope="col">Query Preview</th>
            <th v-if="isAdmin" scope="col" class="text-right">Actions</th>
          </tr>
        </thead>
        <tbody>
          <tr v-if="loading && !activity">
            <td :colspan="isAdmin ? 7 : 6" class="empty-cell">Loading active sessions...</td>
          </tr>
          <tr v-else-if="!activity || activity.sessions.length === 0">
            <td :colspan="isAdmin ? 7 : 6" class="empty-cell">No matching sessions in pg_stat_activity.</td>
          </tr>
          <tr v-for="s in activity?.sessions ?? []" :key="s.pid">
            <td class="font-mono">
              <div class="cell-col">
                <strong>{{ s.pid }}</strong>
                <span v-if="s.client_addr" class="sub-copy">{{ s.client_addr }}</span>
              </div>
            </td>
            <td class="font-mono">
              <div class="cell-col">
                <span>{{ s.username }}</span>
                <span v-if="s.application_name" class="sub-copy">{{ s.application_name }}</span>
              </div>
            </td>
            <td>
              <span class="badge font-mono" :class="stateBadgeClass(s.state)">{{ s.state }}</span>
            </td>
            <td class="font-mono">
              {{ s.wait_event_type ? `${s.wait_event_type}:${s.wait_event ?? ''}` : '--' }}
            </td>
            <td class="text-right font-mono">{{ s.duration_ms }} ms</td>
            <td class="font-mono query-col">
              <code>{{ s.query_preview || '--' }}</code>
            </td>
            <td v-if="isAdmin" class="text-right">
              <div v-if="!s.is_current_backend" class="row-actions">
                <button
                  type="button"
                  class="btn btn-secondary btn-xs"
                  :data-testid="`pg-signal-cancel-${s.pid}`"
                  :disabled="busyPid === s.pid"
                  @click="handleSignal(s, PG_SESSION_SIGNAL.CANCEL)"
                >
                  Cancel Query
                </button>
                <button
                  type="button"
                  class="btn btn-danger btn-xs"
                  :data-testid="`pg-signal-terminate-${s.pid}`"
                  :disabled="busyPid === s.pid"
                  @click="handleSignal(s, PG_SESSION_SIGNAL.TERMINATE)"
                >
                  Terminate
                </button>
              </div>
              <span v-else class="badge badge-neutral">Inspector</span>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</template>

<style scoped>
.activity-stack { display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.live-stats-wrap { min-width: 0; }
.activity-toolbar { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.idle-switch { display: inline-flex; align-items: center; gap: 8px; font-size: var(--text-caption); color: var(--text-primary); cursor: pointer; }
.toolbar-right, .row-actions { display: inline-flex; align-items: center; gap: 8px; flex-wrap: wrap; justify-content: flex-end; }
.cell-col { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.query-col { max-width: 260px; word-break: break-word; font-size: 11px; }
.notice-banner { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 10px 14px; border-radius: var(--rounded-md); background-color: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.guidance-card, .approval-box { padding: 12px 14px; display: flex; flex-direction: column; gap: 8px; border-color: var(--color-status-warning-border); background-color: var(--color-status-warning-bg); }
.guidance-title { font-size: var(--text-caption); color: var(--text-primary); }
.approval-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.sub-copy { font-size: 11px; color: var(--text-muted); margin: 0; }
.empty-cell { text-align: center; color: var(--text-muted); padding: 16px 12px; }
.err-copy { flex: 1; }
</style>
