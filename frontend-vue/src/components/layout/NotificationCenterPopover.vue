<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref, watch } from 'vue';
import { ackIncident, listIncidents, type IncidentDto } from '@/api/alerts';
import { listApprovals, type ChangeRequestDto } from '@/api/approvals';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import { formatRelativeTime, isAbortError } from '@/utils/format';
import BaseIcon from '@/components/common/BaseIcon.vue';

const auth = useAuthStore();
const app = useAppStore();

const open = ref(false);
const loading = ref(false);
const hasLoaded = ref(false);
const fetchError = ref<string | null>(null);
const actionError = ref<string | null>(null);
const incidents = ref<IncidentDto[]>([]);
const approvals = ref<ChangeRequestDto[]>([]);
const ackingIds = ref<Set<string>>(new Set());

const triggerRef = ref<HTMLButtonElement | null>(null);
const popoverRef = ref<HTMLElement | null>(null);
let activeController: AbortController | null = null;

const badgeCount = computed(() => {
  if (!hasLoaded.value) return app.alertCount;
  return incidents.value.length + (auth.isOperatorOrHigher ? approvals.value.length : 0);
});

const hasItems = computed(
  () => incidents.value.length > 0 || (auth.isOperatorOrHigher && approvals.value.length > 0),
);

function abortInFlight(): void {
  if (activeController) {
    activeController.abort();
    activeController = null;
  }
}

async function refreshNotifications(): Promise<void> {
  if (!auth.isAuthenticated || !auth.workspaceId.trim()) {
    incidents.value = [];
    approvals.value = [];
    hasLoaded.value = false;
    return;
  }

  abortInFlight();
  const controller = new AbortController();
  activeController = controller;
  loading.value = true;
  fetchError.value = null;

  try {
    const canViewApprovals = auth.isOperatorOrHigher;
    const [incRes, aprRes] = await Promise.all([
      listIncidents({ status: 'open', limit: 10 }, controller.signal).catch((err) => {
        if (!isAbortError(err)) throw err;
        return null;
      }),
      canViewApprovals
        ? listApprovals({ status: 'pending', limit: 10 }, controller.signal).catch((err) => {
            if (!isAbortError(err)) throw err;
            return null;
          })
        : Promise.resolve(null),
    ]);

    if (controller.signal.aborted) return;

    if (incRes && Array.isArray(incRes.data)) {
      incidents.value = incRes.data.filter((item) => item.status === 'open');
      app.alertCount = incidents.value.length;
      hasLoaded.value = true;
    }
    if (canViewApprovals && aprRes && Array.isArray(aprRes.data)) {
      approvals.value = aprRes.data.filter((item) => item.status === 'pending');
      hasLoaded.value = true;
    } else if (!canViewApprovals) {
      approvals.value = [];
    }
  } catch (err) {
    if (!controller.signal.aborted) {
      fetchError.value =
        err instanceof Error && err.message
          ? err.message
          : 'Failed to load notifications — check connection.';
    }
  } finally {
    if (activeController === controller) {
      activeController = null;
    }
    loading.value = false;
  }
}

async function handleAck(incidentId: string): Promise<void> {
  if (!auth.isOperatorOrHigher || ackingIds.value.has(incidentId)) return;
  const nextBusy = new Set(ackingIds.value);
  nextBusy.add(incidentId);
  ackingIds.value = nextBusy;
  actionError.value = null;

  try {
    await ackIncident(incidentId);
    incidents.value = incidents.value.filter((item) => item.id !== incidentId);
    app.alertCount = incidents.value.length;
  } catch (err) {
    actionError.value =
      err instanceof Error && err.message
        ? err.message
        : 'Unable to acknowledge incident.';
  } finally {
    const doneBusy = new Set(ackingIds.value);
    doneBusy.delete(incidentId);
    ackingIds.value = doneBusy;
  }
}

function closePopover(restoreFocus = false): void {
  if (!open.value) return;
  open.value = false;
  if (restoreFocus) {
    void nextTick(() => triggerRef.value?.focus());
  }
}

function togglePopover(): void {
  if (open.value) {
    closePopover(true);
    return;
  }
  open.value = true;
  void refreshNotifications();
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && open.value) {
    event.preventDefault();
    closePopover(true);
  }
}

function onPointerDown(event: PointerEvent): void {
  if (!open.value) return;
  const target = event.target;
  if (!(target instanceof Node)) return;
  if (popoverRef.value?.contains(target) || triggerRef.value?.contains(target)) {
    return;
  }
  closePopover(false);
}

watch(open, (isOpen) => {
  if (typeof window === 'undefined') return;
  if (isOpen) {
    window.addEventListener('keydown', onKeydown);
    window.addEventListener('pointerdown', onPointerDown);
  } else {
    window.removeEventListener('keydown', onKeydown);
    window.removeEventListener('pointerdown', onPointerDown);
  }
});

watch(
  [() => auth.isAuthenticated, () => auth.workspaceId, () => auth.isOperatorOrHigher],
  ([isAuth, wsId]) => {
    incidents.value = [];
    approvals.value = [];
    hasLoaded.value = false;
    fetchError.value = null;
    actionError.value = null;
    if (isAuth && wsId.trim()) {
      void refreshNotifications();
    } else {
      abortInFlight();
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  abortInFlight();
  if (typeof window !== 'undefined') {
    window.removeEventListener('keydown', onKeydown);
    window.removeEventListener('pointerdown', onPointerDown);
  }
});
</script>

<template>
  <div class="notif-anchor">
    <button
      ref="triggerRef"
      type="button"
      class="btn btn-ghost btn-sm alert-bell-btn"
      :aria-expanded="open"
      aria-haspopup="dialog"
      aria-label="Open notifications"
      @click="togglePopover"
    >
      <BaseIcon name="bell" :size="16" />
      <span v-if="badgeCount > 0" class="badge badge-rose font-mono">
        {{ badgeCount }}
      </span>
    </button>

    <Teleport to="body">
      <section
        v-if="open"
        ref="popoverRef"
        class="notification-popover"
        role="dialog"
        aria-modal="false"
        aria-label="Notification Center"
      >
        <header class="notif-header">
          <div class="notif-title-group">
            <h2 class="notif-title">Notifications</h2>
            <span v-if="badgeCount > 0" class="badge badge-neutral font-mono">
              {{ badgeCount }}
            </span>
          </div>
          <div class="notif-header-actions">
            <button
              type="button"
              class="btn btn-ghost btn-xs"
              aria-label="Refresh notifications"
              :disabled="loading"
              @click="refreshNotifications"
            >
              <span v-if="loading" class="spinner" aria-hidden="true" />
              <BaseIcon v-else name="refresh" :size="13" />
            </button>
            <button
              type="button"
              class="btn btn-ghost btn-xs"
              aria-label="Close notifications"
              @click="closePopover(true)"
            >
              <BaseIcon name="x" :size="14" />
            </button>
          </div>
        </header>

        <div class="notif-body">
          <div v-if="fetchError" class="alert-banner notif-alert" role="alert">
            <BaseIcon name="alert-circle" :size="14" />
            <span class="notif-err-msg">{{ fetchError }}</span>
            <button type="button" class="btn btn-secondary btn-xs" @click="refreshNotifications">
              Retry
            </button>
          </div>

          <div v-if="actionError" class="alert-banner notif-alert" role="alert">
            <BaseIcon name="alert-circle" :size="14" />
            <span>{{ actionError }}</span>
          </div>

          <div v-if="!hasItems && !loading && !fetchError" class="notif-empty">
            <BaseIcon name="bell-off" :size="20" class="notif-empty-icon" />
            <p class="notif-empty-title">All clear</p>
            <p class="notif-empty-desc">
              No open incidents or pending 4-eyes approvals right now.
            </p>
          </div>

          <div v-if="incidents.length > 0" class="notif-section">
            <div class="notif-section-label font-mono">Open Incidents</div>
            <ul class="notif-list">
              <li v-for="inc in incidents" :key="inc.id" class="notif-item">
                <div class="notif-item-main">
                  <div class="notif-item-top">
                    <span
                      class="status-dot-6px"
                      :class="inc.severity === 'critical' ? 'dot-danger' : 'dot-warning'"
                      aria-hidden="true"
                    />
                    <router-link
                      :to="`/alerts?tab=incidents&incident=${encodeURIComponent(inc.id)}`"
                      class="notif-item-title truncate"
                      @click="closePopover(false)"
                    >
                      {{ inc.title }}
                    </router-link>
                  </div>
                  <div class="notif-item-meta">
                    <span class="truncate">{{ inc.summary }}</span>
                    <span class="font-mono">{{ formatRelativeTime(inc.opened_at) }}</span>
                  </div>
                </div>
                <button
                  v-if="auth.isOperatorOrHigher"
                  type="button"
                  class="btn btn-secondary btn-xs"
                  :data-testid="`notif-ack-${inc.id}`"
                  :disabled="ackingIds.has(inc.id)"
                  @click="handleAck(inc.id)"
                >
                  {{ ackingIds.has(inc.id) ? '...' : 'Ack' }}
                </button>
              </li>
            </ul>
          </div>

          <div v-if="auth.isOperatorOrHigher && approvals.length > 0" class="notif-section">
            <div class="notif-section-label font-mono">Pending 4-Eyes Approvals</div>
            <ul class="notif-list">
              <li v-for="apr in approvals" :key="apr.id" class="notif-item">
                <div class="notif-item-main">
                  <div class="notif-item-top">
                    <span class="status-dot-6px dot-warning" aria-hidden="true" />
                    <span class="notif-item-title font-mono truncate">{{ apr.action_kind }}</span>
                  </div>
                  <div class="notif-item-meta">
                    <span class="font-mono truncate">{{ apr.target_id }}</span>
                    <span class="font-mono">expires {{ formatRelativeTime(apr.expires_at) }}</span>
                  </div>
                </div>
                <span class="badge badge-amber font-mono">pending</span>
              </li>
            </ul>
          </div>
        </div>

        <footer class="notif-footer">
          <router-link
            to="/alerts"
            class="notif-footer-link"
            @click="closePopover(false)"
          >
            <span>View all alerts</span>
            <BaseIcon name="arrow-right" :size="13" />
          </router-link>
        </footer>
      </section>
    </Teleport>
  </div>
</template>

<style scoped>
.notif-anchor {
  display: inline-flex;
  align-items: center;
}

.alert-bell-btn {
  min-width: 32px;
  height: 32px;
  padding: 0 6px;
  gap: 5px;
}

.notification-popover {
  position: fixed;
  top: calc(var(--topbar-height) + 8px);
  right: 16px;
  z-index: var(--z-popover);
  width: 380px;
  max-width: calc(100vw - 24px);
  max-height: min(520px, calc(100dvh - var(--topbar-height) - 24px));
  display: flex;
  flex-direction: column;
  background-color: var(--bg-elevated);
  border: 1px solid var(--color-border-strong);
  border-radius: var(--rounded-lg);
  box-shadow: var(--shadow-elevated);
  overflow: hidden;
}

.notif-header {
  padding: 10px 14px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  background-color: var(--surface-2);
  border-bottom: 1px solid var(--color-border-subtle);
}

.notif-title-group {
  display: inline-flex;
  align-items: center;
  gap: 8px;
}

.notif-title {
  font-size: var(--text-body-md);
  font-weight: 600;
  color: var(--text-primary);
}

.notif-header-actions {
  display: inline-flex;
  align-items: center;
  gap: 4px;
}

.notif-body {
  flex: 1;
  min-height: 0;
  overflow-y: auto;
  padding: 10px 14px;
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.notif-alert {
  align-items: center;
  justify-content: space-between;
}

.notif-err-msg {
  flex: 1;
  min-width: 0;
}

.notif-empty {
  padding: 20px 10px;
  text-align: center;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 6px;
}

.notif-empty-icon {
  color: var(--text-muted);
}

.notif-empty-title {
  font-size: var(--text-body-sm);
  font-weight: 600;
  color: var(--text-primary);
}

.notif-empty-desc {
  font-size: var(--text-caption);
  color: var(--text-muted);
}

.notif-section {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.notif-section-label {
  font-size: 10.5px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--text-muted);
}

.notif-list {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.notif-item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 8px 10px;
  border-radius: var(--rounded-md);
  background-color: var(--surface-1);
  border: 1px solid var(--color-border-subtle);
  transition: border-color 0.12s ease;
}

.notif-item:hover {
  border-color: var(--color-border-strong);
}

.notif-item-main {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 3px;
}

.notif-item-top {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
}

.notif-item-title {
  font-size: var(--text-body-sm);
  font-weight: 500;
  color: var(--text-primary);
}

.notif-item-title:hover {
  text-decoration: underline;
}

.notif-item-meta {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: 11px;
  color: var(--text-muted);
}

.notif-footer {
  padding: 10px 14px;
  background-color: var(--surface-2);
  border-top: 1px solid var(--color-border-subtle);
}

.notif-footer-link {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: var(--text-caption);
  font-weight: 500;
  color: var(--focus-ring);
}

.notif-footer-link:hover {
  text-decoration: underline;
}

@media (max-width: 767.98px) {
  .notification-popover {
    left: 12px;
    right: 12px;
    width: auto;
    max-width: none;
  }
}
</style>
