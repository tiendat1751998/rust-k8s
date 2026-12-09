<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import {
  APPROVAL_STATUS,
  APPROVAL_UUID_REGEX,
  approveApproval,
  formatApprovalActionLabel,
  listApprovals,
  rejectApproval,
  type ChangeRequestDto,
} from '@/api/approvals';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import { formatActorReference, formatRelativeTime, formatUtcTimestamp, isAbortError } from '@/utils/format';

const INBOX_TAB = {
  PENDING: 'pending',
  APPROVED: 'approved',
  HISTORY: 'history',
} as const;

type InboxTab = (typeof INBOX_TAB)[keyof typeof INBOX_TAB];

const EMBEDDED_UUID_REGEX = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi;

interface TargetDisplay {
  label: 'Target' | 'Ref';
  text: string;
  title?: string;
}

const props = defineProps<{ open: boolean }>();
const emit = defineEmits<{ close: [] }>();

const app = useAppStore();
const auth = useAuthStore();
const activeTab = ref<InboxTab>(INBOX_TAB.PENDING);
const items = ref<ChangeRequestDto[]>([]);
const loading = ref(false);
const errorMessage = ref<string | null>(null);
const actionNotice = ref<string | null>(null);
const busyIds = ref<Set<string>>(new Set());

let controller: AbortController | null = null;
let loadEpoch = 0;

function abortInFlight(): void {
  loadEpoch += 1;
  controller?.abort();
  controller = null;
}

const pendingItems = computed(() =>
  items.value.filter((req) => req.status === APPROVAL_STATUS.PENDING),
);

const approvedItems = computed(() =>
  items.value.filter((req) => req.status === APPROVAL_STATUS.APPROVED),
);

const historyItems = computed(() =>
  items.value.filter(
    (req) =>
      req.status === APPROVAL_STATUS.REJECTED ||
      req.status === APPROVAL_STATUS.CONSUMED ||
      req.status === APPROVAL_STATUS.EXPIRED,
  ),
);

const visibleItems = computed(() => {
  if (activeTab.value === INBOX_TAB.PENDING) return pendingItems.value;
  if (activeTab.value === INBOX_TAB.APPROVED) return approvedItems.value;
  return historyItems.value;
});

const clusterNameById = computed(() => {
  const map = new Map<string, string>();
  for (const cluster of app.availableClusters) {
    if (cluster.id && cluster.name) {
      map.set(cluster.id.toLowerCase(), cluster.name);
    }
  }
  return map;
});

function formatTargetReference(targetId: string | null | undefined): TargetDisplay {
  const clean = (targetId ?? '').trim();
  if (!clean) return { label: 'Ref', text: '--' };
  if (APPROVAL_UUID_REGEX.test(clean)) {
    const resolved = clusterNameById.value.get(clean.toLowerCase());
    if (resolved) {
      return { label: 'Target', text: resolved, title: clean };
    }
    return { label: 'Ref', text: `#${clean.slice(0, 8)}`, title: clean };
  }
  const replaced = clean.replace(EMBEDDED_UUID_REGEX, (uuid) => {
    const resolved = clusterNameById.value.get(uuid.toLowerCase());
    return resolved ?? `#${uuid.slice(0, 8)}`;
  });
  return { label: 'Target', text: replaced, title: clean };
}

const visibleRows = computed(() =>
  visibleItems.value.map((req) => ({
    req,
    target: formatTargetReference(req.target_id),
    requester: formatActorReference(req.requested_by, auth.user),
    approver: req.approved_by ? formatActorReference(req.approved_by, auth.user) : null,
  })),
);

function isSelfRequested(req: ChangeRequestDto): boolean {
  return Boolean(req.requested_by && auth.user?.id && req.requested_by === auth.user.id);
}

function canApprove(req: ChangeRequestDto): boolean {
  return req.status === APPROVAL_STATUS.PENDING && auth.isAdmin && !isSelfRequested(req);
}

function canReject(req: ChangeRequestDto): boolean {
  return req.status === APPROVAL_STATUS.PENDING && auth.isAdmin;
}

function statusBadgeClass(status: string): string {
  if (status === APPROVAL_STATUS.APPROVED) return 'badge-agent';
  if (status === APPROVAL_STATUS.PENDING) return 'badge-amber';
  if (status === APPROVAL_STATUS.REJECTED || status === APPROVAL_STATUS.EXPIRED) return 'badge-rose';
  return 'badge-neutral';
}

function setBusy(id: string, busy: boolean): void {
  const next = new Set(busyIds.value);
  if (busy) next.add(id);
  else next.delete(id);
  busyIds.value = next;
}

async function loadApprovals(): Promise<void> {
  if (!props.open || !auth.isAuthenticated || !auth.isOperatorOrHigher) return;
  abortInFlight();
  const myEpoch = loadEpoch;
  const ctrl = new AbortController();
  controller = ctrl;
  loading.value = true;
  errorMessage.value = null;

  try {
    const res = await listApprovals({ limit: 100 }, ctrl.signal);
    if (myEpoch !== loadEpoch || ctrl.signal.aborted) return;
    items.value = Array.isArray(res.data) ? res.data : [];
  } catch (err) {
    if (isAbortError(err) || myEpoch !== loadEpoch) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to load 4-Eyes approvals.';
  } finally {
    if (myEpoch === loadEpoch) loading.value = false;
  }
}

async function handleApprove(req: ChangeRequestDto): Promise<void> {
  if (!canApprove(req) || busyIds.value.has(req.id)) return;
  setBusy(req.id, true);
  errorMessage.value = null;
  actionNotice.value = null;
  try {
    const res = await approveApproval(req.id);
    items.value = items.value.map((item) =>
      item.id === req.id ? { ...item, ...res.data, status: APPROVAL_STATUS.APPROVED } : item,
    );
    actionNotice.value = `Approved ${formatApprovalActionLabel(req.action_kind)} request.`;
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to approve request.';
  } finally {
    setBusy(req.id, false);
  }
}

async function handleReject(req: ChangeRequestDto): Promise<void> {
  if (!canReject(req) || busyIds.value.has(req.id)) return;
  setBusy(req.id, true);
  errorMessage.value = null;
  actionNotice.value = null;
  try {
    const res = await rejectApproval(req.id);
    items.value = items.value.map((item) =>
      item.id === req.id ? { ...item, ...res.data, status: APPROVAL_STATUS.REJECTED } : item,
    );
    actionNotice.value = `Rejected ${formatApprovalActionLabel(req.action_kind)} request.`;
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to reject request.';
  } finally {
    setBusy(req.id, false);
  }
}

watch(
  [() => props.open, () => auth.workspaceId],
  ([isOpen]) => {
    if (isOpen) {
      actionNotice.value = null;
      void loadApprovals();
    } else {
      abortInFlight();
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  abortInFlight();
});
</script>

<template>
  <SlideOverDrawer
    :open="open"
    title="4-Eyes Approvals Inbox"
    subtitle="Independent dual-admin review queue"
    width="min(620px, 100vw)"
    @close="emit('close')"
  >
    <template #header-extra>
      <button
        type="button"
        class="btn btn-secondary btn-sm"
        data-testid="inbox-refresh-btn"
        :disabled="loading"
        @click="loadApprovals"
      >
        <span v-if="loading" class="spinner" aria-hidden="true" />
        <BaseIcon v-else name="refresh" :size="13" />
        <span>Refresh</span>
      </button>
    </template>

    <div class="inbox-stack" data-testid="approvals-inbox-drawer">
      <div class="segmented-control" role="tablist" aria-label="Approval status tabs">
        <button
          type="button"
          role="tab"
          class="segmented-btn"
          :class="{ 'is-active': activeTab === INBOX_TAB.PENDING }"
          :aria-selected="activeTab === INBOX_TAB.PENDING"
          data-testid="inbox-tab-pending"
          @click="activeTab = INBOX_TAB.PENDING"
        >
          Pending ({{ pendingItems.length }})
        </button>
        <button
          type="button"
          role="tab"
          class="segmented-btn"
          :class="{ 'is-active': activeTab === INBOX_TAB.APPROVED }"
          :aria-selected="activeTab === INBOX_TAB.APPROVED"
          data-testid="inbox-tab-approved"
          @click="activeTab = INBOX_TAB.APPROVED"
        >
          Approved ({{ approvedItems.length }})
        </button>
        <button
          type="button"
          role="tab"
          class="segmented-btn"
          :class="{ 'is-active': activeTab === INBOX_TAB.HISTORY }"
          :aria-selected="activeTab === INBOX_TAB.HISTORY"
          data-testid="inbox-tab-history"
          @click="activeTab = INBOX_TAB.HISTORY"
        >
          History ({{ historyItems.length }})
        </button>
      </div>

      <div v-if="actionNotice" class="notice-banner" role="status">
        <span>{{ actionNotice }}</span>
        <button type="button" class="btn btn-ghost btn-xs" @click="actionNotice = null">Dismiss</button>
      </div>

      <div v-if="errorMessage" class="alert-banner" role="alert">
        <BaseIcon name="alert-circle" :size="15" />
        <span class="flex-1">{{ errorMessage }}</span>
        <button type="button" class="btn btn-secondary btn-xs" @click="loadApprovals">Retry</button>
      </div>

      <div v-if="loading && items.length === 0" class="inbox-skeleton">
        <USkeleton class="h-16 w-full" />
        <USkeleton class="h-16 w-full" />
      </div>

      <EmptyState
        v-else-if="visibleItems.length === 0"
        compact
        icon="shield"
        :title="activeTab === INBOX_TAB.PENDING ? 'No pending 4-Eyes requests' : 'No matching approval records'"
        :description="
          activeTab === INBOX_TAB.PENDING
            ? 'Destructive operations queued by operators will appear here for independent peer review.'
            : 'Completed, approved, or expired change requests appear in this tab.'
        "
      />

      <ul v-else class="inbox-list">
        <li v-for="{ req, target, requester, approver } in visibleRows" :key="req.id" class="inbox-card">
          <div class="inbox-card-head">
            <div class="inbox-badges">
              <span class="badge badge-sky">{{ formatApprovalActionLabel(req.action_kind) }}</span>
              <span class="badge font-mono" :class="statusBadgeClass(req.status)">{{ req.status }}</span>
            </div>
            <span class="inbox-time font-mono tabular-nums">
              {{
                req.status === APPROVAL_STATUS.PENDING || req.status === APPROVAL_STATUS.APPROVED
                  ? `expires ${formatRelativeTime(req.expires_at)}`
                  : formatUtcTimestamp(req.decided_at ?? req.created_at)
              }}
            </span>
          </div>

          <p v-if="req.reason" class="inbox-reason">{{ req.reason }}</p>

          <div class="inbox-meta font-mono">
            <span data-testid="inbox-target-ref" :title="target.title">{{ target.label }}: {{ target.text }}</span>
            <span :title="requester.title">Requester: {{ requester.text }}</span>
            <span v-if="approver" :title="approver.title">Approver: {{ approver.text }}</span>
          </div>

          <div v-if="req.status === APPROVAL_STATUS.PENDING" class="inbox-actions">
            <template v-if="canApprove(req)">
              <button
                type="button"
                class="btn btn-primary btn-xs"
                :data-testid="`inbox-approve-${req.id}`"
                :disabled="busyIds.has(req.id)"
                @click="handleApprove(req)"
              >
                <span v-if="busyIds.has(req.id)" class="spinner" aria-hidden="true" />
                <span>Approve</span>
              </button>
              <button
                type="button"
                class="btn btn-danger btn-xs"
                :data-testid="`inbox-reject-${req.id}`"
                :disabled="busyIds.has(req.id)"
                @click="handleReject(req)"
              >
                Reject
              </button>
            </template>
            <template v-else-if="isSelfRequested(req)">
              <span class="badge badge-amber">Awaiting 2nd Admin</span>
              <span class="inbox-note">Self-approval is blocked by 4-Eyes policy.</span>
              <button
                v-if="canReject(req)"
                type="button"
                class="btn btn-ghost btn-xs"
                :data-testid="`inbox-reject-${req.id}`"
                :disabled="busyIds.has(req.id)"
                @click="handleReject(req)"
              >
                Cancel Request
              </button>
            </template>
            <span v-else class="badge badge-neutral">Admin review required</span>
          </div>
        </li>
      </ul>
    </div>
  </SlideOverDrawer>
</template>

<style scoped>
.inbox-stack { display: flex; flex-direction: column; gap: 12px; }
.notice-banner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 8px 12px;
  border-radius: var(--rounded-md);
  background-color: var(--color-status-online-bg);
  border: 1px solid var(--color-border-subtle);
  font-size: var(--text-caption);
}
.inbox-skeleton { display: flex; flex-direction: column; gap: 10px; }
.inbox-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 10px; }
.inbox-card {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 12px 14px;
  border-radius: var(--rounded-lg);
  background-color: var(--surface-2);
  border: 1px solid var(--color-border-subtle);
  box-shadow: var(--shadow-card-specular);
}
.inbox-card-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.inbox-badges,
.inbox-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.inbox-time { font-size: 11px; color: var(--text-muted); }
.inbox-reason { margin: 0; font-size: var(--text-body-sm); color: var(--text-primary); }
.inbox-meta { display: flex; flex-wrap: wrap; gap: 4px 12px; font-size: 11px; color: var(--text-muted); overflow-wrap: anywhere; }
.inbox-note { font-size: 11px; color: var(--text-muted); }
</style>
