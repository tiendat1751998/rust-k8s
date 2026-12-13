<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref, watch } from 'vue';
import { ackIncident, type IncidentDto } from '@/api/alerts';
import {
  APPROVAL_STATUS,
  approveApproval,
  formatApprovalActionLabel,
  listApprovals,
  rejectApproval,
  type ChangeRequestDto,
} from '@/api/approvals';
import { CAPABILITY, canRequestApprovals } from '@/api/iam';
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
const decidingApprovalIds = ref<Set<string>>(new Set());

const triggerRef = ref<HTMLButtonElement | null>(null);
let activeController: AbortController | null = null;

const canReadAlerts = computed<boolean>(() => auth.can(CAPABILITY.ALERTS_READ));
const canAckAlerts = computed<boolean>(() => auth.can(CAPABILITY.ALERTS_WRITE));
const canViewApprovals = computed<boolean>(() =>
  canRequestApprovals(auth.effectivePermissions),
);

const badgeCount = computed(() => {
  if (!hasLoaded.value) return canReadAlerts.value ? app.alertCount : 0;
  return (
    (canReadAlerts.value ? incidents.value.length : 0) +
    (canViewApprovals.value ? approvals.value.length : 0)
  );
});

const hasItems = computed(
  () =>
    (canReadAlerts.value && incidents.value.length > 0) ||
    (canViewApprovals.value && approvals.value.length > 0),
);

function abortInFlight(): void {
  if (activeController) {
    activeController.abort();
    activeController = null;
  }
}

async function refreshNotifications(force = false): Promise<void> {
  if (!auth.isAuthenticated || !auth.workspaceId.trim()) {
    incidents.value = [];
    approvals.value = [];
    hasLoaded.value = false;
    return;
  }

  if (!canReadAlerts.value && !canViewApprovals.value) {
    abortInFlight();
    incidents.value = [];
    approvals.value = [];
    hasLoaded.value = true;
    loading.value = false;
    fetchError.value = null;
    return;
  }

  abortInFlight();
  const controller = new AbortController();
  activeController = controller;
  loading.value = true;
  fetchError.value = null;

  try {
    const readAlerts = canReadAlerts.value;
    const viewApprovals = canViewApprovals.value;
    const [openList, aprRes] = await Promise.all([
      readAlerts
        ? app.refreshOpenIncidents({ force, signal: controller.signal }).catch((err) => {
            if (!isAbortError(err)) throw err;
            return null;
          })
        : Promise.resolve(null),
      viewApprovals
        ? listApprovals({ status: APPROVAL_STATUS.PENDING, limit: 10 }, controller.signal).catch((err) => {
            if (!isAbortError(err)) throw err;
            return null;
          })
        : Promise.resolve(null),
    ]);

    if (controller.signal.aborted) return;

    if (readAlerts && openList) {
      incidents.value = openList.slice(0, 10);
      hasLoaded.value = true;
    } else if (!readAlerts) {
      incidents.value = [];
    }
    if (viewApprovals && aprRes && Array.isArray(aprRes.data)) {
      approvals.value = aprRes.data.filter((item) => item.status === APPROVAL_STATUS.PENDING);
      hasLoaded.value = true;
    } else if (!viewApprovals) {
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
  if (!canAckAlerts.value || ackingIds.value.has(incidentId)) return;
  const nextBusy = new Set(ackingIds.value);
  nextBusy.add(incidentId);
  ackingIds.value = nextBusy;
  actionError.value = null;

  try {
    await ackIncident(incidentId);
    app.removeOpenIncident(incidentId);
    incidents.value = incidents.value.filter((item) => item.id !== incidentId);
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

function canPeerApprove(apr: ChangeRequestDto): boolean {
  return Boolean(auth.isAdmin && auth.user?.id && apr.requested_by !== auth.user.id);
}

async function handleApprovalDecision(
  apr: ChangeRequestDto,
  approve: boolean,
): Promise<void> {
  if (!auth.isAdmin || !auth.user?.id || decidingApprovalIds.value.has(apr.id)) return;
  if (approve && apr.requested_by === auth.user.id) return;
  const nextBusy = new Set(decidingApprovalIds.value);
  nextBusy.add(apr.id);
  decidingApprovalIds.value = nextBusy;
  actionError.value = null;

  try {
    if (approve) {
      await approveApproval(apr.id);
    } else {
      await rejectApproval(apr.id);
    }
    approvals.value = approvals.value.filter((item) => item.id !== apr.id);
  } catch (err) {
    actionError.value =
      err instanceof Error && err.message
        ? err.message
        : approve
          ? 'Unable to approve 4-Eyes request.'
          : 'Unable to reject 4-Eyes request.';
  } finally {
    const doneBusy = new Set(decidingApprovalIds.value);
    doneBusy.delete(apr.id);
    decidingApprovalIds.value = doneBusy;
  }
}

function openInboxDrawer(): void {
  closePopover(false);
  app.openApprovalsInbox();
}

function focusTrigger(): void {
  const el =
    triggerRef.value instanceof HTMLElement
      ? triggerRef.value
      : typeof document !== 'undefined'
        ? document.querySelector<HTMLButtonElement>('button[aria-label="Open notifications"]')
        : null;
  el?.focus();
}

function closePopover(restoreFocus = false): void {
  if (!open.value) return;
  if (restoreFocus) {
    focusTrigger();
  }
  open.value = false;
  if (restoreFocus) {
    void nextTick(() => focusTrigger());
  }
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && open.value) {
    event.preventDefault();
    closePopover(true);
  }
}

watch(
  open,
  (isOpen) => {
    if (isOpen) {
      void refreshNotifications(false);
      if (typeof window !== 'undefined') {
        window.addEventListener('keydown', onKeydown);
      }
    } else if (typeof window !== 'undefined') {
      window.removeEventListener('keydown', onKeydown);
    }
  },
  { flush: 'sync' },
);

watch(
  [() => auth.isAuthenticated, () => auth.workspaceId, canReadAlerts, canViewApprovals],
  ([isAuth, wsId, readsAlerts, viewsApprovals]) => {
    incidents.value = [];
    approvals.value = [];
    hasLoaded.value = false;
    fetchError.value = null;
    actionError.value = null;
    if (isAuth && wsId.trim() && (readsAlerts || viewsApprovals)) {
      void refreshNotifications(false);
    } else {
      abortInFlight();
      if (isAuth && wsId.trim()) {
        hasLoaded.value = true;
      }
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  abortInFlight();
  if (typeof window !== 'undefined') {
    window.removeEventListener('keydown', onKeydown);
  }
});
</script>

<template>
  <UPopover
    v-model:open="open"
    :content="{ side: 'bottom', align: 'end', sideOffset: 8 }"
    :ui="{
      content:
        'z-[35] w-[380px] max-w-[calc(100vw-24px)] p-0 bg-[var(--bg-elevated)] border border-[var(--color-border-strong)] rounded-xl shadow-[var(--shadow-drawer)] overflow-hidden',
    }"
  >
    <button
      ref="triggerRef"
      type="button"
      class="btn btn-ghost btn-sm relative h-8 min-w-8 gap-2 rounded-lg max-md:h-11 max-md:min-h-11 max-md:min-w-11"
      :class="badgeCount > 0 ? 'w-auto px-2 max-md:px-3' : 'w-8 max-md:w-11 px-0'"
      aria-haspopup="dialog"
      aria-label="Open notifications"
    >
      <span class="relative inline-flex items-center justify-center">
        <BaseIcon name="bell" :size="16" />
        <span v-if="badgeCount > 0" class="notif-ping-dot" aria-hidden="true">
          <span class="notif-ping-ring" />
          <span class="notif-ping-core" />
        </span>
      </span>
      <span v-if="badgeCount > 0" class="badge badge-rose font-mono">
        {{ badgeCount }}
      </span>
    </button>

    <template #content>
      <section
        v-if="open"
        class="flex max-h-[min(520px,calc(100dvh-var(--topbar-height)-24px))] flex-col"
        role="dialog"
        aria-modal="false"
        aria-label="Notification Center"
      >
        <header
          class="flex items-center justify-between gap-2 border-b border-[var(--color-border-subtle)] bg-[var(--surface-2)] px-4 py-3"
        >
          <div class="inline-flex items-center gap-2">
            <h2 class="text-sm font-semibold text-[var(--text-primary)]">Notifications</h2>
            <span v-if="badgeCount > 0" class="badge badge-neutral font-mono">
              {{ badgeCount }}
            </span>
          </div>
          <div class="inline-flex items-center gap-2">
            <button
              type="button"
              class="btn btn-ghost btn-xs icon-btn"
              aria-label="Refresh notifications"
              :disabled="loading || (!canReadAlerts && !canViewApprovals)"
              @click="refreshNotifications(true)"
            >
              <span v-if="loading" class="spinner" aria-hidden="true" />
              <BaseIcon v-else name="refresh" :size="13" />
            </button>
            <button
              type="button"
              class="btn btn-ghost btn-xs icon-btn"
              aria-label="Close notifications"
              @click="closePopover(true)"
            >
              <BaseIcon name="x" :size="14" />
            </button>
          </div>
        </header>

        <div class="flex flex-1 flex-col gap-3 overflow-y-auto p-3">
          <div v-if="fetchError" class="alert-banner" role="alert">
            <BaseIcon name="alert-circle" :size="14" />
            <span class="flex-1">{{ fetchError }}</span>
            <button type="button" class="btn btn-secondary btn-xs" @click="refreshNotifications(true)">
              Retry
            </button>
          </div>

          <div v-if="actionError" class="alert-banner" role="alert">
            <BaseIcon name="alert-circle" :size="14" />
            <span>{{ actionError }}</span>
          </div>

          <div
            v-if="!hasItems && !loading && !fetchError"
            class="flex flex-col items-center gap-2 px-4 py-6 text-center text-[var(--text-muted)]"
          >
            <BaseIcon name="bell-off" :size="20" class="opacity-70" />
            <p class="text-[13px] font-semibold text-[var(--text-primary)]">All clear</p>
            <p class="text-xs leading-relaxed">
              No open incidents or pending 4-eyes approvals right now.
            </p>
          </div>

          <div v-if="incidents.length > 0" class="flex flex-col gap-2">
            <div
              class="font-mono text-[11px] font-semibold uppercase tracking-wider text-[var(--text-muted)]"
            >
              Open Incidents
            </div>
            <ul class="m-0 flex list-none flex-col gap-2 p-0">
              <li
                v-for="inc in incidents"
                :key="inc.id"
                class="flex items-center justify-between gap-3 rounded-lg border border-[var(--color-border-subtle)] bg-[var(--bg-field)] px-3 py-2"
              >
                <div class="flex min-w-0 flex-1 flex-col gap-1">
                  <div class="flex min-w-0 items-center gap-2">
                    <span
                      class="status-dot-6px"
                      :class="inc.severity === 'critical' ? 'dot-danger' : 'dot-warning'"
                      aria-hidden="true"
                    />
                    <router-link
                      :to="`/alerts?tab=incidents&incident=${encodeURIComponent(inc.id)}`"
                      class="truncate text-[13px] font-semibold text-[var(--text-primary)] hover:text-[var(--color-primary)]"
                      @click="closePopover(false)"
                    >
                      {{ inc.title }}
                    </router-link>
                  </div>
                  <div class="flex justify-between gap-2 text-[12px] text-[var(--text-muted)]">
                    <span class="truncate">{{ inc.summary }}</span>
                    <span class="font-mono tabular-nums">
                      {{ formatRelativeTime(inc.opened_at) }}
                    </span>
                  </div>
                </div>
                <button
                  v-if="canAckAlerts"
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

          <div v-if="canViewApprovals && approvals.length > 0" class="flex flex-col gap-2">
            <div
              class="font-mono text-[11px] font-semibold uppercase tracking-wider text-[var(--text-muted)]"
            >
              Pending 4-Eyes Approvals
            </div>
            <ul class="m-0 flex list-none flex-col gap-2 p-0">
              <li
                v-for="apr in approvals"
                :key="apr.id"
                class="flex flex-col gap-2 rounded-lg border border-[var(--color-border-subtle)] bg-[var(--bg-field)] px-3 py-2"
              >
                <div class="flex min-w-0 items-center justify-between gap-2">
                  <div class="flex min-w-0 items-center gap-2">
                    <span class="status-dot-6px dot-warning" aria-hidden="true" />
                    <span class="truncate text-[13px] font-semibold text-[var(--text-primary)]">
                      {{ formatApprovalActionLabel(apr.action_kind) }}
                    </span>
                  </div>
                  <span class="font-mono text-[11px] tabular-nums text-[var(--text-muted)]">
                    expires {{ formatRelativeTime(apr.expires_at) }}
                  </span>
                </div>
                <div class="flex items-center justify-between gap-2 text-[11px] text-[var(--text-muted)]">
                  <span class="truncate font-mono">{{ apr.action_kind }} · {{ apr.target_id }}</span>
                </div>
                <div class="flex flex-wrap items-center justify-end gap-2">
                  <template v-if="canPeerApprove(apr)">
                    <button
                      type="button"
                      class="btn btn-primary btn-xs"
                      :data-testid="`notif-approve-${apr.id}`"
                      :disabled="decidingApprovalIds.has(apr.id)"
                      @click="handleApprovalDecision(apr, true)"
                    >
                      Approve
                    </button>
                    <button
                      type="button"
                      class="btn btn-danger btn-xs"
                      :data-testid="`notif-reject-${apr.id}`"
                      :disabled="decidingApprovalIds.has(apr.id)"
                      @click="handleApprovalDecision(apr, false)"
                    >
                      Reject
                    </button>
                  </template>
                  <span v-else class="badge badge-amber font-mono">
                    {{ apr.requested_by === auth.user?.id ? 'Awaiting 2nd Admin' : 'pending' }}
                  </span>
                </div>
              </li>
            </ul>
          </div>
        </div>

        <footer
          v-if="canViewApprovals || canReadAlerts"
          class="flex items-center justify-between gap-2 border-t border-[var(--color-border-subtle)] bg-[var(--surface-2)] px-4 py-2"
        >
          <button
            v-if="canViewApprovals"
            type="button"
            class="btn btn-ghost btn-xs"
            data-testid="open-approvals-inbox-btn"
            @click="openInboxDrawer"
          >
            <BaseIcon name="shield" :size="13" />
            <span>Open Approvals Inbox</span>
          </button>
          <router-link
            v-if="canReadAlerts"
            to="/alerts"
            class="ml-auto inline-flex items-center gap-2 text-xs font-semibold text-[var(--color-primary)] hover:underline"
            @click="closePopover(false)"
          >
            <span>View all alerts</span>
            <BaseIcon name="arrow-right" :size="13" />
          </router-link>
        </footer>
      </section>
    </template>
  </UPopover>
</template>

<style scoped>
.notif-ping-dot {
  position: absolute;
  top: -2px;
  right: -2px;
  width: 7px;
  height: 7px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  pointer-events: none;
}

.notif-ping-core {
  position: relative;
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background-color: var(--color-status-offline);
}

.notif-ping-ring {
  position: absolute;
  inset: -2px;
  border-radius: 50%;
  background-color: var(--color-status-offline);
  opacity: 0.6;
  animation: notif-ping 1.8s cubic-bezier(0, 0, 0.2, 1) infinite;
}

@keyframes notif-ping {
  0% {
    transform: scale(0.9);
    opacity: 0.7;
  }
  75%,
  100% {
    transform: scale(2.1);
    opacity: 0;
  }
}

@media (prefers-reduced-motion: reduce) {
  .notif-ping-ring {
    animation: none;
    opacity: 0;
  }
}
</style>
