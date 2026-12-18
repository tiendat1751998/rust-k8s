<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import {
  listActiveSessions,
  revokeOtherSessions,
  revokeSession,
  type ActiveSessionDto,
} from '@/api/sessions';
import { useAuthStore } from '@/stores/authStore';
import { formatRelativeTime, formatUtcTimestamp, isAbortError } from '@/utils/format';
import BaseIcon from '@/components/common/BaseIcon.vue';

const auth = useAuthStore();

const sessions = ref<ActiveSessionDto[]>([]);
const loading = ref(false);
const errorMsg = ref<string | null>(null);
const noticeMsg = ref<string | null>(null);
const busySessionId = ref<string | null>(null);
const confirmRevokeOthers = ref(false);
const revokingOthers = ref(false);

let fetchCtrl: AbortController | null = null;
let fetchEpoch = 0;
let mutCtrl: AbortController | null = null;

const canLoadSessions = computed(
  () => auth.isAuthenticated && Boolean(auth.workspaceId.trim()),
);

const otherSessionCount = computed(
  () => sessions.value.filter((item) => !item.is_current).length,
);

function sessionDisplayLabel(session: ActiveSessionDto): string {
  return session.label?.trim() || 'Web Session';
}

function sessionLastActiveAt(session: ActiveSessionDto): string {
  return session.last_used_at || session.created_at;
}

function parseTimestampMs(iso: string | null | undefined): number {
  if (!iso) return 0;
  const ms = Date.parse(iso);
  return Number.isNaN(ms) ? 0 : ms;
}

const sortedSessions = computed(() =>
  [...sessions.value].sort((a, b) => {
    if (a.is_current !== b.is_current) return a.is_current ? -1 : 1;
    return parseTimestampMs(sessionLastActiveAt(b)) - parseTimestampMs(sessionLastActiveAt(a));
  }),
);

async function loadSessions(): Promise<void> {
  fetchEpoch += 1;
  const epoch = fetchEpoch;
  fetchCtrl?.abort();
  fetchCtrl = null;

  if (!canLoadSessions.value) {
    sessions.value = [];
    loading.value = false;
    errorMsg.value = null;
    return;
  }

  const ctrl = new AbortController();
  fetchCtrl = ctrl;
  loading.value = true;
  errorMsg.value = null;

  try {
    const res = await listActiveSessions(ctrl.signal);
    if (epoch !== fetchEpoch || ctrl.signal.aborted) return;
    const raw = res.data;
    if (raw && Array.isArray(raw.sessions)) {
      sessions.value = raw.sessions;
    } else if (Array.isArray(raw)) {
      sessions.value = raw as unknown as ActiveSessionDto[];
    } else {
      sessions.value = [];
    }
  } catch (err) {
    if (isAbortError(err) || epoch !== fetchEpoch) return;
    errorMsg.value =
      err instanceof Error ? err.message : 'Failed to load active device sessions.';
  } finally {
    if (epoch === fetchEpoch) {
      loading.value = false;
    }
  }
}

async function handleRevokeSession(session: ActiveSessionDto): Promise<void> {
  if (session.is_current || busySessionId.value || revokingOthers.value) return;
  busySessionId.value = session.id;
  errorMsg.value = null;
  noticeMsg.value = null;
  mutCtrl?.abort();
  const ctrl = new AbortController();
  mutCtrl = ctrl;

  try {
    await revokeSession(session.id, ctrl.signal);
    if (ctrl.signal.aborted) return;
    sessions.value = sessions.value.filter((item) => item.id !== session.id);
    if (otherSessionCount.value === 0) {
      confirmRevokeOthers.value = false;
    }
    noticeMsg.value = `Revoked session "${sessionDisplayLabel(session)}".`;
  } catch (err) {
    if (isAbortError(err)) return;
    errorMsg.value = err instanceof Error ? err.message : 'Failed to revoke session.';
  } finally {
    if (busySessionId.value === session.id) {
      busySessionId.value = null;
    }
  }
}

async function handleRevokeOtherSessions(): Promise<void> {
  if (otherSessionCount.value === 0 || revokingOthers.value || busySessionId.value) return;
  revokingOthers.value = true;
  errorMsg.value = null;
  noticeMsg.value = null;
  mutCtrl?.abort();
  const ctrl = new AbortController();
  mutCtrl = ctrl;

  try {
    const res = await revokeOtherSessions(ctrl.signal);
    if (ctrl.signal.aborted) return;
    const count =
      typeof res.data?.revoked_count === 'number'
        ? res.data.revoked_count
        : otherSessionCount.value;
    sessions.value = sessions.value.filter((item) => item.is_current);
    confirmRevokeOthers.value = false;
    noticeMsg.value = `Revoked ${count} other active device session${count === 1 ? '' : 's'}.`;
  } catch (err) {
    if (isAbortError(err)) return;
    errorMsg.value = err instanceof Error ? err.message : 'Failed to revoke other sessions.';
  } finally {
    revokingOthers.value = false;
  }
}

watch(
  [() => auth.user?.id, () => auth.workspaceId, canLoadSessions],
  () => {
    confirmRevokeOthers.value = false;
    noticeMsg.value = null;
    mutCtrl?.abort();
    mutCtrl = null;
    void loadSessions();
  },
  { immediate: true },
);

onUnmounted(() => {
  fetchEpoch += 1;
  fetchCtrl?.abort();
  fetchCtrl = null;
  mutCtrl?.abort();
  mutCtrl = null;
});
</script>

<template>
  <section class="sessions-split-section" data-testid="active-sessions-panel">
    <div class="sessions-rail">
      <div class="sessions-title-row">
        <span class="sessions-card-icon" aria-hidden="true">
          <BaseIcon name="globe" :size="15" />
        </span>
        <h2 class="sessions-title">Active Devices &amp; Sessions</h2>
      </div>
      <p class="sessions-desc">
        User-Agent-bound sign-in sessions for your account. Revoke lost or unfamiliar devices
        immediately across all control-plane replicas.
      </p>
    </div>

    <div class="sessions-panel">
      <div class="sessions-bar">
        <div class="sessions-bar-meta">
          <span class="sessions-bar-label">Signed-In Sessions</span>
          <span class="badge badge-neutral font-mono">{{ sortedSessions.length }}</span>
        </div>
        <div class="sessions-bar-actions">
          <button
            type="button"
            class="btn btn-secondary btn-sm"
            data-testid="sessions-refresh-btn"
            :disabled="loading || revokingOthers"
            @click="loadSessions"
          >
            <BaseIcon name="refresh" :size="13" />
            <span>Refresh</span>
          </button>
          <button
            type="button"
            class="btn btn-danger btn-sm"
            data-testid="sessions-revoke-others-btn"
            :disabled="otherSessionCount === 0 || revokingOthers || Boolean(busySessionId)"
            @click="confirmRevokeOthers = true"
          >
            <BaseIcon name="logout" :size="13" />
            <span>Revoke Other Devices</span>
          </button>
        </div>
      </div>

      <div
        v-if="confirmRevokeOthers"
        class="sessions-confirm-bar"
        role="region"
        aria-label="Confirm revoking other sessions"
        data-testid="sessions-revoke-others-confirm-bar"
      >
        <span class="sessions-confirm-copy">
          Sign out all {{ otherSessionCount }} other active device{{ otherSessionCount === 1 ? '' : 's' }}?
          Your current session will remain signed in.
        </span>
        <div class="sessions-bar-actions">
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            data-testid="sessions-cancel-revoke-others-btn"
            :disabled="revokingOthers"
            @click="confirmRevokeOthers = false"
          >
            Cancel
          </button>
          <button
            type="button"
            class="btn btn-danger btn-xs"
            data-testid="sessions-confirm-revoke-others-btn"
            :disabled="revokingOthers"
            @click="handleRevokeOtherSessions"
          >
            <span v-if="revokingOthers" class="spinner" aria-hidden="true" />
            <span>{{ revokingOthers ? 'Revoking...' : `Confirm Revoke (${otherSessionCount})` }}</span>
          </button>
        </div>
      </div>

      <div v-if="noticeMsg" class="sessions-notice" role="status" data-testid="sessions-notice">
        <BaseIcon name="check-circle" :size="14" />
        <span>{{ noticeMsg }}</span>
      </div>

      <div v-if="errorMsg" class="sessions-error-wrap">
        <div class="alert-banner" role="alert">
          <BaseIcon name="alert-circle" :size="14" />
          <span class="sessions-err-copy">{{ errorMsg }}</span>
          <button type="button" class="btn btn-secondary btn-xs" @click="loadSessions">Retry</button>
        </div>
      </div>

      <div v-if="loading && sortedSessions.length === 0" class="sessions-empty" role="status">
        <span class="spinner" aria-hidden="true" />
        <span>Loading active sessions...</span>
      </div>

      <div v-else-if="sortedSessions.length === 0" class="sessions-empty">
        <span>No active refresh sessions reported for this account.</span>
      </div>

      <div v-else class="sessions-list">
        <article
          v-for="session in sortedSessions"
          :key="session.id"
          class="session-row"
          :data-testid="`session-row-${session.id}`"
        >
          <div class="session-info">
            <div class="session-head">
              <strong class="session-label">{{ sessionDisplayLabel(session) }}</strong>
              <span
                v-if="session.is_current"
                class="badge badge-emerald"
                data-testid="session-current-badge"
              >
                Current device
              </span>
              <span
                class="badge"
                :class="session.totp_verified ? 'badge-sky' : 'badge-neutral'"
              >
                {{ session.totp_verified ? 'TOTP Verified' : 'Password Session' }}
              </span>
            </div>

            <div v-if="session.user_agent_hint" class="session-ua font-mono">
              {{ session.user_agent_hint }}
            </div>

            <div class="session-meta font-mono">
              <span v-if="session.last_ip || session.created_ip">
                IP: {{ session.last_ip || session.created_ip }}
                <template v-if="session.created_ip && session.last_ip && session.created_ip !== session.last_ip">
                  (origin {{ session.created_ip }})
                </template>
              </span>
              <span :title="formatUtcTimestamp(sessionLastActiveAt(session))">
                Last active {{ formatRelativeTime(sessionLastActiveAt(session)) }}
              </span>
              <span :title="formatUtcTimestamp(session.expires_at)">
                Expires {{ formatRelativeTime(session.expires_at) }}
              </span>
            </div>
          </div>

          <div class="session-action">
            <button
              type="button"
              class="btn btn-xs"
              :class="session.is_current ? 'btn-secondary' : 'btn-danger'"
              :data-testid="`session-revoke-${session.id}`"
              :disabled="session.is_current || busySessionId === session.id || revokingOthers"
              :aria-label="
                session.is_current
                  ? 'Current session cannot be revoked here'
                  : `Revoke session ${sessionDisplayLabel(session)}`
              "
              @click="handleRevokeSession(session)"
            >
              <span v-if="busySessionId === session.id" class="spinner" aria-hidden="true" />
              <span>{{ session.is_current ? 'Current' : 'Revoke' }}</span>
            </button>
          </div>
        </article>
      </div>
    </div>
  </section>
</template>

<style scoped>
.sessions-split-section {
  display: grid;
  grid-template-columns: 260px minmax(0, 1fr);
  gap: 24px 36px;
  align-items: start;
  padding: 24px 0;
  border-bottom: 1px solid var(--color-border-subtle);
  min-width: 0;
}

.sessions-split-section:last-child {
  border-bottom: 0;
}

.sessions-rail {
  display: flex;
  flex-direction: column;
  gap: 8px;
  min-width: 0;
}

.sessions-title-row {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}

.sessions-card-icon {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 28px;
  height: 28px;
  flex-shrink: 0;
  border-radius: var(--rounded-sm);
  background-color: var(--bg-pill-teal);
  border: 1px solid var(--border-pill-teal);
  color: var(--fg-pill-teal);
}

.sessions-title {
  margin: 0;
  font-size: var(--text-title-sm);
  font-weight: 600;
  line-height: 1.3;
  color: var(--text-primary);
}

.sessions-desc {
  margin: 0;
  font-size: var(--text-body-sm);
  line-height: 1.45;
  color: var(--text-secondary);
}

.sessions-panel {
  background-color: var(--surface-1);
  border: 1px solid var(--color-border-subtle);
  border-radius: var(--rounded-lg);
  box-shadow: var(--shadow-card-specular);
  overflow: hidden;
  min-width: 0;
}

.sessions-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  padding: 12px 16px;
  border-bottom: 1px solid var(--color-border-row);
}

.sessions-bar-meta,
.sessions-bar-actions {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.sessions-bar-label {
  font-size: var(--text-body-sm);
  font-weight: 500;
  color: var(--text-primary);
}

.sessions-confirm-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  padding: 12px 16px;
  background-color: var(--color-status-warning-bg);
  border-bottom: 1px solid var(--color-status-warning-border);
}

.sessions-confirm-copy {
  font-size: var(--text-caption);
  color: var(--color-status-warning);
  font-weight: 500;
}

.sessions-notice {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 10px 16px;
  background-color: var(--color-status-online-bg);
  border-bottom: 1px solid var(--color-border-row);
  color: var(--color-status-online);
  font-size: var(--text-caption);
}

.sessions-error-wrap {
  padding: 12px 16px;
  border-bottom: 1px solid var(--color-border-row);
}

.sessions-err-copy {
  flex: 1;
}

.sessions-empty {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 20px 16px;
  font-size: var(--text-caption);
  color: var(--text-muted);
}

.sessions-list {
  display: flex;
  flex-direction: column;
}

.session-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 12px 16px;
  border-bottom: 1px solid var(--color-border-row);
  min-width: 0;
}

.session-row:last-child {
  border-bottom: 0;
}

.session-info {
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
  flex: 1;
}

.session-head {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.session-label {
  font-size: var(--text-body-sm);
  color: var(--text-primary);
}

.session-ua {
  font-size: 11px;
  color: var(--text-muted);
  overflow-wrap: anywhere;
}

.session-meta {
  display: flex;
  align-items: center;
  gap: 8px 12px;
  flex-wrap: wrap;
  font-size: 11px;
  color: var(--text-secondary);
}

.session-action {
  flex-shrink: 0;
}

@media (max-width: 1023.98px) {
  .sessions-split-section {
    grid-template-columns: minmax(0, 1fr);
    gap: 12px;
    padding: 20px 0;
  }
}

@media (max-width: 767.98px) {
  .session-row {
    flex-direction: column;
    align-items: flex-start;
  }

  .session-action {
    width: 100%;
  }

  .session-action .btn {
    width: 100%;
  }
}
</style>
