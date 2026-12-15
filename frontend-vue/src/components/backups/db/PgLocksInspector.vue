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
  signalHostDbSession,
  type DbConnectionDto,
  type PgSessionSignalKind,
} from '@/api/dbOps';
import {
  listHostDbLocks,
  type DbLocksResult,
  type PgLockSessionDto,
} from '@/api/dbStudio';
import AgentLeaseQuickBar from '@/components/common/AgentLeaseQuickBar.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import PgActivityPanel from '@/components/backups/db/PgActivityPanel.vue';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import { formatUtcTimestamp, isAbortError } from '@/utils/format';

const LOCKS_VIEW_TAB = {
  LOCKS: 'locks',
  ACTIVITY: 'activity',
} as const;
type LocksViewTab = (typeof LOCKS_VIEW_TAB)[keyof typeof LOCKS_VIEW_TAB];

const DB_MUTATION_REQUIRED_CAPS = [NODE_LEASE_CAPABILITY.DB_MUTATIONS] as const;

const props = withDefaults(
  defineProps<{
    connection: DbConnectionDto;
    canWriteDb: boolean;
    open?: boolean;
  }>(),
  { open: true },
);

const auth = useAuthStore();
const appStore = useAppStore();
const onlyBlockingId = `pg-blk-${useId()}`;

const activeView = ref<LocksViewTab>(LOCKS_VIEW_TAB.LOCKS);
const onlyBlocking = ref(false);
const locksData = ref<DbLocksResult | null>(null);
const loading = ref(false);
const busyPid = ref<number | null>(null);
const errorMessage = ref<string | null>(null);
const noticeMessage = ref<string | null>(null);
const mutationsDisabled = ref(false);

const pendingSignal = ref<{ lock: PgLockSessionDto; signal: PgSessionSignalKind } | null>(null);
const approvalId = ref('');
const targetSha256 = ref<string | null>(null);

let loadCtrl: AbortController | null = null;
let signalCtrl: AbortController | null = null;
let epoch = 0;
let targetSeq = 0;
let awaitingStepUp = false;

const rootBlockerSet = computed(() => new Set(locksData.value?.blocking_root_pids ?? []));

const approvalPayload = computed<Record<string, unknown> | null>(() => {
  if (!pendingSignal.value || !targetSha256.value) return null;
  return buildHostDbSessionSignalApprovalPayload(
    props.connection,
    pendingSignal.value.lock.pid,
    pendingSignal.value.signal,
    targetSha256.value,
  );
});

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
    const seq = ++targetSeq;
    try {
      const sha = await computeDbTargetSha256(dbConnectionToTargetShaInput(props.connection));
      if (seq === targetSeq) targetSha256.value = sha;
    } catch {
      if (seq === targetSeq) targetSha256.value = null;
    }
  },
  { immediate: true },
);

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

async function loadLocks(): Promise<void> {
  const myEpoch = epoch;
  const conn = props.connection;
  loadCtrl?.abort();
  const ctrl = new AbortController();
  loadCtrl = ctrl;
  loading.value = true;
  errorMessage.value = null;

  try {
    const res = await listHostDbLocks(
      conn.node_id,
      { connection_id: conn.id, only_blocking: onlyBlocking.value },
      ctrl.signal,
    );
    if (myEpoch !== epoch || ctrl.signal.aborted) return;
    locksData.value = res.data;
  } catch (err) {
    if (isAbortError(err) || myEpoch !== epoch) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to inspect PostgreSQL locks.';
  } finally {
    if (myEpoch === epoch) loading.value = false;
  }
}

async function handleSignal(lock: PgLockSessionDto, signalKind: PgSessionSignalKind): Promise<void> {
  if (!props.canWriteDb || busyPid.value !== null || lock.is_current_backend) return;

  if (!auth.canBypassFourEyes) {
    if (pendingSignal.value?.lock.pid !== lock.pid || pendingSignal.value?.signal !== signalKind) {
      pendingSignal.value = { lock, signal: signalKind };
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
  busyPid.value = lock.pid;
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
      const targetBinding = `${conn.node_id}:${lock.pid}`;
      stepUpToken = await appStore.requestStepUp({
        actionSummary: `${signalKind === PG_SESSION_SIGNAL.TERMINATE ? 'Terminate' : 'Cancel'} PG Session PID ${lock.pid}`,
        resourceId: targetBinding,
        action: ACTION_DB_SESSION_SIGNAL,
        targetId: targetBinding,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stepUpToken || myEpoch !== epoch || ctrl.signal.aborted) return;

    const res = await signalHostDbSession(
      conn.node_id,
      { connection_id: conn.id, pid: lock.pid, signal: signalKind },
      stepUpToken,
      { approvalRequestId: approvalId.value.trim() || undefined, signal: ctrl.signal },
    );
    if (myEpoch !== epoch || ctrl.signal.aborted) return;
    noticeMessage.value = `PID ${res.data.pid}: ${res.data.message}`;
    pendingSignal.value = null;
    approvalId.value = '';
    void loadLocks();
  } catch (err) {
    if (isAbortError(err) || myEpoch !== epoch) return;
    mutationsDisabled.value = isDbMutationsDisabledError(err);
    errorMessage.value = err instanceof Error ? err.message : 'Failed to signal PostgreSQL PID.';
  } finally {
    if (myEpoch === epoch) busyPid.value = null;
  }
}

watch(onlyBlocking, () => {
  if (activeView.value === LOCKS_VIEW_TAB.LOCKS) void loadLocks();
});

watch(
  () => [props.connection.id, auth.workspaceId] as const,
  () => {
    abortAll();
    locksData.value = null;
    pendingSignal.value = null;
    approvalId.value = '';
    errorMessage.value = null;
    noticeMessage.value = null;
    mutationsDisabled.value = false;
    if (props.open && activeView.value === LOCKS_VIEW_TAB.LOCKS) {
      void loadLocks();
    }
  },
);

watch(
  () => props.open,
  (isOpen) => {
    if (!isOpen) abortAll();
  },
);

onMounted(() => {
  if (props.open) void loadLocks();
});
onBeforeUnmount(() => abortAll());
</script>

<template>
  <div class="locks-stack">
    <div class="locks-head">
      <div class="segmented-control" role="group" aria-label="Locks and activity view">
        <button
          type="button"
          class="segmented-btn"
          :class="{ 'is-active': activeView === LOCKS_VIEW_TAB.LOCKS }"
          data-testid="pg-locks-mode-locks"
          @click="activeView = LOCKS_VIEW_TAB.LOCKS; loadLocks()"
        >
          Locks &amp; Blocking Tree
        </button>
        <button
          type="button"
          class="segmented-btn"
          :class="{ 'is-active': activeView === LOCKS_VIEW_TAB.ACTIVITY }"
          data-testid="pg-locks-mode-activity"
          @click="activeView = LOCKS_VIEW_TAB.ACTIVITY"
        >
          All Sessions (pg_stat_activity)
        </button>
      </div>

      <div v-if="activeView === LOCKS_VIEW_TAB.LOCKS" class="head-right">
        <label :for="onlyBlockingId" class="toggle-inline">
          <input
            :id="onlyBlockingId"
            v-model="onlyBlocking"
            type="checkbox"
            class="ui-switch"
            data-testid="pg-locks-only-blocking-toggle"
          />
          <span>Only Blocking</span>
        </label>
        <button
          type="button"
          class="btn btn-secondary btn-sm"
          data-testid="pg-locks-refresh-btn"
          :disabled="loading"
          @click="loadLocks"
        >
          <span v-if="loading" class="spinner" aria-hidden="true" />
          <BaseIcon v-else name="refresh" :size="13" />
          <span>Refresh</span>
        </button>
      </div>
    </div>

    <template v-if="activeView === LOCKS_VIEW_TAB.LOCKS">
      <div v-if="locksData" class="chip-row">
        <span class="badge font-mono" :class="locksData.waiting_count > 0 ? 'badge-amber' : 'badge-emerald'">
          Waiting: {{ locksData.waiting_count }}
        </span>
        <span class="badge font-mono" :class="locksData.blocking_root_pids.length > 0 ? 'badge-rose' : 'badge-neutral'">
          Root Blockers: {{ locksData.blocking_root_pids.length }}
        </span>
        <span class="sub-copy font-mono">
          {{ locksData.locks.length }} lock rows · {{ formatUtcTimestamp(locksData.captured_at) }}
        </span>
        <span v-if="locksData.truncated" class="badge badge-amber">Truncated</span>
      </div>

      <div v-if="noticeMessage" class="notice-banner" role="status">
        <span>{{ noticeMessage }}</span>
        <button type="button" class="btn btn-ghost btn-xs" @click="noticeMessage = null">Dismiss</button>
      </div>

      <div v-if="errorMessage" class="alert-banner" role="alert">
        <BaseIcon name="alert-circle" :size="16" /><span class="err-copy">{{ errorMessage }}</span>
      </div>

      <div
        v-if="mutationsDisabled"
        class="card guidance-card"
        role="status"
        data-testid="pg-locks-mutations-disabled-hint"
      >
        <strong>Agent DB Mutations Lease Required</strong>
        <p class="sub-copy">
          Zero-SSH fail-closed guard: grant a signed <strong>DB Mutations</strong> capability lease on this node
          to enable Cancel / Terminate PID signaling.
        </p>
        <AgentLeaseQuickBar
          :node-id="connection.node_id"
          :required-capabilities="DB_MUTATION_REQUIRED_CAPS"
          compact
          test-id="pg-locks-lease-bar"
        />
      </div>

      <div v-if="pendingSignal && canWriteDb" class="card approval-box">
        <div class="approval-head">
          <strong>
            Confirm 4-Eyes {{ pendingSignal.signal === PG_SESSION_SIGNAL.TERMINATE ? 'Terminate' : 'Cancel' }}
            for PID {{ pendingSignal.lock.pid }}
          </strong>
          <button type="button" class="btn btn-ghost btn-xs" @click="pendingSignal = null; approvalId = ''">
            Cancel
          </button>
        </div>
        <FourEyesApprovalBar
          v-model="approvalId"
          :action-kind="ACTION_DB_SESSION_SIGNAL"
          :target-id="`${connection.node_id}:${pendingSignal.lock.pid}`"
          :payload="approvalPayload"
          input-test-id="pg-lock-signal-approval-input"
          mandatory
          :disabled="busyPid !== null"
        />
        <div class="row-actions">
          <button
            type="button"
            class="btn btn-danger btn-xs"
            data-testid="pg-lock-signal-confirm-btn"
            :disabled="busyPid !== null"
            @click="handleSignal(pendingSignal.lock, pendingSignal.signal)"
          >
            Confirm Signal
          </button>
        </div>
      </div>

      <div class="table-scroll-wrapper">
        <table class="operational-table">
          <thead>
            <tr>
              <th scope="col">PID &amp; Role</th>
              <th scope="col">User / DB</th>
              <th scope="col">Lock Mode &amp; Relation</th>
              <th scope="col">State / Wait</th>
              <th scope="col" class="text-right">Duration</th>
              <th scope="col">Query Preview</th>
              <th v-if="canWriteDb" scope="col" class="text-right">Actions</th>
            </tr>
          </thead>
          <tbody>
            <tr v-if="loading && !locksData">
              <td :colspan="canWriteDb ? 7 : 6" class="empty-cell">Inspecting pg_locks &amp; blocking chains...</td>
            </tr>
            <tr v-else-if="!locksData || locksData.locks.length === 0">
              <td :colspan="canWriteDb ? 7 : 6" class="empty-cell">No lock contention detected.</td>
            </tr>
            <tr v-for="(lock, idx) in locksData?.locks ?? []" :key="`${lock.pid}-${idx}`">
              <td class="font-mono">
                <div class="cell-col">
                  <strong>{{ lock.pid }}</strong>
                  <span
                    v-if="lock.is_blocker || rootBlockerSet.has(lock.pid)"
                    class="badge badge-rose compact-badge"
                    :data-testid="`lock-root-blocker-${lock.pid}`"
                  >
                    Root Blocker
                  </span>
                  <span
                    v-if="lock.blocking_pids.length > 0"
                    class="badge badge-amber compact-badge"
                    :data-testid="`lock-waiting-${lock.pid}`"
                  >
                    Blocked by {{ lock.blocking_pids.join(', ') }}
                  </span>
                </div>
              </td>
              <td class="font-mono">
                <div class="cell-col">
                  <span>{{ lock.usename ?? '--' }}</span>
                  <span class="sub-copy">{{ lock.datname ?? '--' }}</span>
                </div>
              </td>
              <td class="font-mono">
                <div class="cell-col">
                  <span>{{ lock.lock_mode ?? '--' }}</span>
                  <span class="sub-copy">
                    {{ lock.relation_name ?? lock.lock_type ?? '--' }} · {{ lock.granted ? 'Granted' : 'Waiting' }}
                  </span>
                </div>
              </td>
              <td class="font-mono">
                <div class="cell-col">
                  <span>{{ lock.state ?? '--' }}</span>
                  <span v-if="lock.wait_event_type" class="sub-copy">
                    {{ lock.wait_event_type }}:{{ lock.wait_event ?? '' }}
                  </span>
                </div>
              </td>
              <td class="text-right font-mono">{{ lock.duration_ms }} ms</td>
              <td class="font-mono query-col"><code>{{ lock.query_preview || '--' }}</code></td>
              <td v-if="canWriteDb" class="text-right">
                <div v-if="!lock.is_current_backend" class="row-actions">
                  <button
                    type="button"
                    class="btn btn-secondary btn-xs"
                    :data-testid="`pg-lock-cancel-${lock.pid}`"
                    :disabled="busyPid === lock.pid"
                    @click="handleSignal(lock, PG_SESSION_SIGNAL.CANCEL)"
                  >
                    Cancel
                  </button>
                  <button
                    type="button"
                    class="btn btn-danger btn-xs"
                    :data-testid="`pg-lock-terminate-${lock.pid}`"
                    :disabled="busyPid === lock.pid"
                    @click="handleSignal(lock, PG_SESSION_SIGNAL.TERMINATE)"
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
    </template>

    <PgActivityPanel
      v-else
      :connection="connection"
      :is-admin="canWriteDb"
    />
  </div>
</template>

<style scoped>
.locks-stack { display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.locks-head, .approval-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
.head-right, .chip-row, .row-actions { display: inline-flex; align-items: center; gap: 8px; flex-wrap: wrap; justify-content: flex-end; }
.toggle-inline { display: inline-flex; align-items: center; gap: 8px; font-size: var(--text-caption); color: var(--text-primary); cursor: pointer; }
.cell-col { display: flex; flex-direction: column; gap: 3px; min-width: 0; }
.compact-badge { width: fit-content; }
.query-col { max-width: 240px; word-break: break-word; font-size: 11px; }
.notice-banner { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 10px 14px; border-radius: var(--rounded-md); background-color: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.guidance-card, .approval-box { padding: 12px 14px; display: flex; flex-direction: column; gap: 8px; border-color: var(--color-status-warning-border); background-color: var(--color-status-warning-bg); }
.sub-copy { font-size: 11px; color: var(--text-muted); margin: 0; }
.empty-cell { text-align: center; color: var(--text-muted); padding: 16px 12px; }
.err-copy { flex: 1; }
</style>
