<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import {
  GIT_DELIVERY_STATUS,
  gitDeliveryStatusBadgeClass,
  gitDeliveryStatusLabel,
  isDeliveryReplayable,
  listGitWebhookDeliveries,
  replayGitWebhookDelivery,
  type GitDeliveryStatus,
  type GitProviderDto,
  type GitWebhookDeliveryDto,
} from '@/api/gitHub';
import { CAPABILITY, RESOURCE_KIND } from '@/api/iam';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import { formatRelativeTime, isAbortError } from '@/utils/format';

const props = defineProps<{
  providers: GitProviderDto[];
}>();

const auth = useAuthStore();
const uid = useId();
const providerFilterId = `git-del-provider-${uid}`;
const statusFilterId = `git-del-status-${uid}`;

const STATUS_OPTIONS: readonly GitDeliveryStatus[] = [
  GIT_DELIVERY_STATUS.RECEIVED,
  GIT_DELIVERY_STATUS.MATCHED,
  GIT_DELIVERY_STATUS.DEPLOY_QUEUED,
  GIT_DELIVERY_STATUS.APPROVAL_PENDING,
  GIT_DELIVERY_STATUS.IGNORED,
  GIT_DELIVERY_STATUS.DUPLICATE,
  GIT_DELIVERY_STATUS.FAILED,
];

const providerFilter = ref<string>('');
const repoFilter = ref<string>('');
const statusFilter = ref<'' | GitDeliveryStatus>('');
const deliveries = ref<GitWebhookDeliveryDto[]>([]);
const nextCursor = ref<string | null>(null);
const loading = ref(true);
const loadingMore = ref(false);
const errorMessage = ref<string | null>(null);
const replayNotice = ref<string | null>(null);
const busyReplayId = ref<string | null>(null);
const expandedIds = ref<Set<string>>(new Set());

function canReplayDelivery(row: GitWebhookDeliveryDto): boolean {
  const providerAllowed = row.provider_id
    ? auth.can(CAPABILITY.GITHUB_MANAGE, {
        resourceKind: RESOURCE_KIND.GIT_PROVIDER,
        resourceId: row.provider_id,
      })
    : auth.can(CAPABILITY.GITHUB_MANAGE);
  return providerAllowed && auth.can(CAPABILITY.DEPLOY_TRIGGER);
}

async function handleReplay(delivery: GitWebhookDeliveryDto): Promise<void> {
  if (!canReplayDelivery(delivery) || !isDeliveryReplayable(delivery) || busyReplayId.value) return;
  busyReplayId.value = delivery.id;
  errorMessage.value = null;
  replayNotice.value = null;
  try {
    const res = await replayGitWebhookDelivery(delivery.id, {
      linkedDeployAppId: delivery.linked_deploy_app_id,
    });
    const data = res.data;
    const triggeredCount = data.triggered_releases.length;
    const parts = [`Replay completed: ${triggeredCount} triggered`];
    if (data.skipped_unauthorized_count > 0) {
      parts.push(`${data.skipped_unauthorized_count} skipped (unauthorized)`);
    }
    if (data.skipped_conflict_count > 0) {
      parts.push(`${data.skipped_conflict_count} skipped (conflict)`);
    }
    replayNotice.value = parts.join(' · ');
    void fetchDeliveries(false);
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to replay webhook delivery.';
  } finally {
    if (busyReplayId.value === delivery.id) {
      busyReplayId.value = null;
    }
  }
}

let activeController: AbortController | null = null;
let loadEpoch = 0;

const providerNames = computed(
  () => new Map(props.providers.map((p) => [p.id, p.name])),
);

const asDelivery = (row: Record<string, unknown>): GitWebhookDeliveryDto =>
  row as unknown as GitWebhookDeliveryDto;

const columns: TableColumn[] = [
  { key: 'event', label: 'Event & Delivery', mono: true },
  { key: 'repo', label: 'Repository & Ref', mono: true },
  { key: 'commit', label: 'Commit & Actor', mono: true },
  { key: 'signature', label: 'HMAC' },
  { key: 'status', label: 'Outcome' },
  { key: 'linked', label: 'Linked Deploy', mono: true },
  { key: 'actions', label: 'Payload', align: 'right' },
];

const expandedDeliveries = computed(() =>
  deliveries.value.filter((d) => expandedIds.value.has(d.id)),
);

function toggleExpand(id: string): void {
  const next = new Set(expandedIds.value);
  if (next.has(id)) {
    next.delete(id);
  } else {
    next.add(id);
  }
  expandedIds.value = next;
}

function formatSummaryJson(summary: Record<string, unknown>): string {
  try {
    return JSON.stringify(summary ?? {}, null, 2);
  } catch {
    return '{}';
  }
}

async function fetchDeliveries(append: boolean): Promise<void> {
  if (!auth.isAuthenticated || !auth.workspaceId.trim()) {
    deliveries.value = [];
    nextCursor.value = null;
    loading.value = false;
    return;
  }
  if (append && (!nextCursor.value || loadingMore.value)) return;

  loadEpoch += 1;
  const epoch = loadEpoch;
  activeController?.abort();
  const ctrl = new AbortController();
  activeController = ctrl;

  if (append) {
    loadingMore.value = true;
  } else {
    loading.value = true;
    errorMessage.value = null;
  }

  try {
    const res = await listGitWebhookDeliveries(
      {
        provider_id: providerFilter.value || undefined,
        repo: repoFilter.value.trim() || undefined,
        status: statusFilter.value || undefined,
        cursor: append ? (nextCursor.value ?? undefined) : undefined,
        limit: 50,
      },
      ctrl.signal,
    );
    if (ctrl.signal.aborted || epoch !== loadEpoch) return;
    const incoming = Array.isArray(res.data?.items) ? res.data.items : [];
    deliveries.value = append ? [...deliveries.value, ...incoming] : incoming;
    nextCursor.value = res.data?.next_cursor ?? null;
    errorMessage.value = null;
  } catch (err) {
    if (isAbortError(err) || epoch !== loadEpoch) return;
    errorMessage.value =
      err instanceof Error ? err.message : 'Failed to load webhook deliveries.';
  } finally {
    if (activeController === ctrl) {
      activeController = null;
    }
    if (epoch === loadEpoch) {
      loading.value = false;
      loadingMore.value = false;
    }
  }
}

watch(
  () => auth.workspaceId,
  () => {
    providerFilter.value = '';
    repoFilter.value = '';
    statusFilter.value = '';
    expandedIds.value = new Set();
    replayNotice.value = null;
    nextCursor.value = null;
  },
);

watch(
  [() => auth.workspaceId, providerFilter, repoFilter, statusFilter],
  () => {
    expandedIds.value = new Set();
    replayNotice.value = null;
    nextCursor.value = null;
    void fetchDeliveries(false);
  },
  { immediate: true },
);

onUnmounted(() => {
  loadEpoch += 1;
  activeController?.abort();
  activeController = null;
});
</script>

<template>
  <section class="deliveries-tab" aria-label="Webhook Deliveries">
    <FilterToolbar
      :search="repoFilter"
      search-placeholder="Filter by repo (owner/repo)..."
      search-test-id="git-deliveries-repo-input"
      @update:search="repoFilter = $event"
    >
      <template #filters>
        <div class="inline-select">
          <label :for="providerFilterId" class="sr-only">Filter by Provider</label>
          <select
            :id="providerFilterId"
            v-model="providerFilter"
            class="select select-sm"
            data-testid="git-deliveries-provider-select"
          >
            <option value="">All Providers</option>
            <option v-for="p in providers" :key="p.id" :value="p.id">
              {{ p.name }}
            </option>
          </select>
        </div>

        <div class="inline-select">
          <label :for="statusFilterId" class="sr-only">Filter by Delivery Status</label>
          <select
            :id="statusFilterId"
            v-model="statusFilter"
            class="select select-sm"
            data-testid="git-deliveries-status-select"
          >
            <option value="">All Statuses</option>
            <option v-for="st in STATUS_OPTIONS" :key="st" :value="st">
              {{ gitDeliveryStatusLabel(st) }}
            </option>
          </select>
        </div>
      </template>

      <template #actions>
        <button
          type="button"
          class="btn btn-secondary btn-sm"
          :disabled="loading"
          @click="fetchDeliveries(false)"
        >
          <BaseIcon name="refresh" :size="14" />
          <span>Refresh</span>
        </button>
      </template>
    </FilterToolbar>

    <div v-if="replayNotice" class="replay-notice" role="status" data-testid="delivery-replay-notice">
      <span>{{ replayNotice }}</span>
      <button type="button" class="btn btn-ghost btn-xs" @click="replayNotice = null">Dismiss</button>
    </div>

    <OperationalTable
      :columns="columns"
      :rows="deliveries as unknown as Record<string, unknown>[]"
      :loading="loading"
      :error="errorMessage"
      empty-title="No webhook deliveries recorded"
      empty-description="Deliveries appear here as GitHub, GitLab, or Gitea send signed webhook events."
      @retry="fetchDeliveries(false)"
    >
      <template #cell-event="{ row }">
        <div class="cell-stack">
          <div class="cell-row">
            <span class="badge badge-sky">{{ asDelivery(row).event_kind }}</span>
            <span class="text-[11px] text-[var(--text-muted)]">
              {{ formatRelativeTime(asDelivery(row).received_at) }}
            </span>
          </div>
          <span class="text-[11px] text-[var(--text-secondary)] truncate">
            {{ asDelivery(row).external_delivery_id || asDelivery(row).id.slice(0, 8) }}
            · {{ providerNames.get(asDelivery(row).provider_id) ?? asDelivery(row).provider_id.slice(0, 8) }}
          </span>
        </div>
      </template>

      <template #cell-repo="{ row }">
        <div class="cell-stack">
          <span class="text-xs text-[var(--text-primary)] truncate">
            {{ asDelivery(row).repo_full_name || '--' }}
          </span>
          <span v-if="asDelivery(row).ref_name" class="text-[11px] text-[var(--text-muted)] truncate">
            {{ asDelivery(row).ref_name }}
          </span>
        </div>
      </template>

      <template #cell-commit="{ row }">
        <div class="cell-stack">
          <div v-if="asDelivery(row).commit_sha" class="cell-row">
            <code class="text-xs">{{ asDelivery(row).commit_sha?.slice(0, 7) }}</code>
            <CopyButton
              :value="asDelivery(row).commit_sha ?? ''"
              size="xs"
              aria-label="Copy delivery commit SHA"
            />
          </div>
          <span v-else class="text-xs text-[var(--text-muted)]">--</span>
          <span v-if="asDelivery(row).actor_login" class="text-[11px] text-[var(--text-muted)]">
            @{{ asDelivery(row).actor_login }}
          </span>
        </div>
      </template>

      <template #cell-signature="{ row }">
        <span
          class="badge"
          :class="asDelivery(row).signature_valid ? 'badge-emerald' : 'badge-rose'"
        >
          {{ asDelivery(row).signature_valid ? 'Valid' : 'Invalid' }}
        </span>
      </template>

      <template #cell-status="{ row }">
        <span class="badge" :class="gitDeliveryStatusBadgeClass(asDelivery(row).status)">
          {{ gitDeliveryStatusLabel(asDelivery(row).status) }}
        </span>
      </template>

      <template #cell-linked="{ row }">
        <div class="cell-row">
          <span
            v-if="asDelivery(row).linked_deploy_app_id"
            class="badge badge-teal font-mono"
            :title="asDelivery(row).linked_deploy_app_id ?? undefined"
          >
            app:{{ asDelivery(row).linked_deploy_app_id?.slice(0, 8) }}
          </span>
          <span
            v-if="asDelivery(row).linked_release_id"
            class="badge badge-neutral font-mono"
            :title="asDelivery(row).linked_release_id ?? undefined"
          >
            rel:{{ asDelivery(row).linked_release_id?.slice(0, 8) }}
          </span>
          <span
            v-if="!asDelivery(row).linked_deploy_app_id && !asDelivery(row).linked_release_id"
            class="text-xs text-[var(--text-muted)]"
          >
            --
          </span>
        </div>
      </template>

      <template #cell-actions="{ row }">
        <div class="cell-row">
          <button
            v-if="canReplayDelivery(asDelivery(row)) && isDeliveryReplayable(asDelivery(row))"
            type="button"
            class="btn btn-secondary btn-xs"
            :data-testid="`delivery-replay-btn-${asDelivery(row).id}`"
            :disabled="busyReplayId !== null"
            @click="handleReplay(asDelivery(row))"
          >
            <span v-if="busyReplayId === asDelivery(row).id" class="spinner" aria-hidden="true" />
            <span>Replay</span>
          </button>
          <button
            type="button"
            class="btn btn-ghost btn-xs"
            :data-testid="`delivery-expand-btn-${asDelivery(row).id}`"
            @click="toggleExpand(asDelivery(row).id)"
          >
            {{ expandedIds.has(asDelivery(row).id) ? 'Hide JSON' : 'Inspect JSON' }}
          </button>
        </div>
      </template>
    </OperationalTable>

    <div v-if="expandedDeliveries.length > 0" class="expanded-json-stack">
      <article
        v-for="item in expandedDeliveries"
        :key="`json-${item.id}`"
        class="card json-card"
        :data-testid="`delivery-json-${item.id}`"
      >
        <div class="json-card-head">
          <span class="font-mono text-xs text-[var(--text-secondary)]">
            Sanitized Payload Summary · {{ item.external_delivery_id || item.id }} ({{ item.event_kind }})
          </span>
          <button
            type="button"
            class="btn btn-ghost btn-xs"
            @click="toggleExpand(item.id)"
          >
            Close
          </button>
        </div>
        <pre class="json-pre font-mono">{{ formatSummaryJson(item.payload_summary_json) }}</pre>
      </article>
    </div>

    <div v-if="nextCursor" class="load-more-row">
      <button
        type="button"
        class="btn btn-secondary btn-sm"
        :disabled="loadingMore"
        data-testid="deliveries-load-more-btn"
        @click="fetchDeliveries(true)"
      >
        <span v-if="loadingMore" class="spinner" aria-hidden="true" />
        <span>Load More Deliveries</span>
      </button>
    </div>
  </section>
</template>

<style scoped>
.deliveries-tab {
  display: flex;
  flex-direction: column;
  gap: 12px;
  min-width: 0;
}

.inline-select {
  min-width: 165px;
}

.cell-stack {
  display: flex;
  flex-direction: column;
  gap: 3px;
  max-width: 240px;
}

.cell-row {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.expanded-json-stack {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.json-card {
  padding: 12px 14px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.json-card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}

.json-pre {
  margin: 0;
  padding: 10px 12px;
  border-radius: var(--rounded-sm);
  background-color: var(--bg-terminal);
  border: 1px solid var(--color-border-subtle);
  font-size: 11px;
  color: var(--text-primary);
  max-height: 220px;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-word;
}

.load-more-row {
  display: flex;
  justify-content: center;
}

.replay-notice {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 10px 14px;
  border-radius: var(--rounded-lg);
  background-color: var(--color-status-online-bg);
  border: 1px solid var(--color-border-subtle);
  font-size: var(--text-caption);
}
</style>
