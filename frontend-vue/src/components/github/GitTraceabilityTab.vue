<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import { deployStatusBadgeClass } from '@/api/deployApps';
import {
  GIT_TRACEABILITY_SYNC_STATE,
  gitProviderKindBadgeClass,
  gitProviderKindLabel,
  gitSyncStateBadgeClass,
  gitSyncStateLabel,
  listGitTraceability,
  type GitTraceabilityReleaseDto,
  type GitTraceabilityRowDto,
  type GitTraceabilitySyncState,
} from '@/api/gitHub';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import { formatActorReference, formatRelativeTime, isAbortError } from '@/utils/format';

const props = defineProps<{
  rows: GitTraceabilityRowDto[];
  nextCursor: string | null;
  loading: boolean;
  error: string | null;
}>();

const emit = defineEmits<{
  refresh: [];
}>();

const auth = useAuthStore();
const uid = useId();
const syncFilterId = `git-trace-sync-${uid}`;

const SYNC_STATE_OPTIONS: readonly GitTraceabilitySyncState[] = [
  GIT_TRACEABILITY_SYNC_STATE.IN_SYNC,
  GIT_TRACEABILITY_SYNC_STATE.BEHIND,
  GIT_TRACEABILITY_SYNC_STATE.DEPLOYING,
  GIT_TRACEABILITY_SYNC_STATE.FAILED,
  GIT_TRACEABILITY_SYNC_STATE.NEVER_DEPLOYED,
  GIT_TRACEABILITY_SYNC_STATE.UNLINKED,
];

const search = ref('');
const syncStateFilter = ref<'' | GitTraceabilitySyncState>('');
const extraRows = ref<GitTraceabilityRowDto[]>([]);
const cursorTail = ref<string | null>(null);
const loadingMore = ref(false);
const loadMoreError = ref<string | null>(null);
const expandedAppIds = ref<Set<string>>(new Set());

let moreController: AbortController | null = null;

watch(
  () => [props.rows, props.nextCursor, auth.workspaceId] as const,
  () => {
    moreController?.abort();
    moreController = null;
    extraRows.value = [];
    cursorTail.value = props.nextCursor;
    loadMoreError.value = null;
  },
  { immediate: true },
);

watch(
  () => auth.workspaceId,
  () => {
    expandedAppIds.value = new Set();
    search.value = '';
    syncStateFilter.value = '';
  },
);

const allRows = computed<GitTraceabilityRowDto[]>(() => {
  const seen = new Set<string>();
  const combined: GitTraceabilityRowDto[] = [];
  for (const row of [...props.rows, ...extraRows.value]) {
    if (!seen.has(row.app_id)) {
      seen.add(row.app_id);
      combined.push(row);
    }
  }
  return combined;
});

const filteredRows = computed<GitTraceabilityRowDto[]>(() => {
  const q = search.value.trim().toLowerCase();
  return allRows.value.filter((row) => {
    if (syncStateFilter.value && row.sync_state !== syncStateFilter.value) {
      return false;
    }
    if (!q) return true;
    return (
      row.app_name.toLowerCase().includes(q) ||
      (row.repo_full_name?.toLowerCase().includes(q) ?? false) ||
      row.branch.toLowerCase().includes(q) ||
      (row.latest_delivery_commit_sha?.toLowerCase().includes(q) ?? false) ||
      (row.latest_release?.commit_sha?.toLowerCase().includes(q) ?? false) ||
      (row.latest_release?.triggered_by_email?.toLowerCase().includes(q) ?? false)
    );
  });
});

const expandedRows = computed(() =>
  filteredRows.value.filter((r) => expandedAppIds.value.has(r.app_id)),
);

const asRow = (row: Record<string, unknown>): GitTraceabilityRowDto =>
  row as unknown as GitTraceabilityRowDto;

const columns: TableColumn[] = [
  { key: 'app_name', label: 'Deploy Application', sortable: true },
  { key: 'repo', label: 'Linked Repository & Branch', mono: true },
  { key: 'sync_state', label: 'Sync State' },
  { key: 'delivery', label: 'Latest Git Delivery', mono: true },
  { key: 'release', label: 'Latest Deploy Release', mono: true },
  { key: 'history', label: 'Audit History', align: 'right' },
];

function toggleExpand(appId: string): void {
  const next = new Set(expandedAppIds.value);
  if (next.has(appId)) {
    next.delete(appId);
  } else {
    next.add(appId);
  }
  expandedAppIds.value = next;
}

function actorLabel(rel: GitTraceabilityReleaseDto | null | undefined): string {
  if (!rel) return '--';
  if (rel.triggered_by_email?.trim()) return rel.triggered_by_email.trim();
  return formatActorReference(rel.triggered_by, auth.user).text;
}

function releaseStatusClass(status: string): string {
  return deployStatusBadgeClass(status as Parameters<typeof deployStatusBadgeClass>[0]);
}

async function handleLoadMore(): Promise<void> {
  if (!cursorTail.value || loadingMore.value) return;
  moreController?.abort();
  const ctrl = new AbortController();
  moreController = ctrl;
  loadingMore.value = true;
  loadMoreError.value = null;

  try {
    const res = await listGitTraceability({ cursor: cursorTail.value, limit: 50 }, ctrl.signal);
    if (ctrl.signal.aborted) return;
    const incoming = Array.isArray(res.data?.items) ? res.data.items : [];
    extraRows.value = [...extraRows.value, ...incoming];
    cursorTail.value = res.data?.next_cursor ?? null;
  } catch (err) {
    if (isAbortError(err)) return;
    loadMoreError.value =
      err instanceof Error ? err.message : 'Failed to load additional traceability rows.';
  } finally {
    if (moreController === ctrl) {
      moreController = null;
    }
    loadingMore.value = false;
  }
}

onUnmounted(() => {
  moreController?.abort();
  moreController = null;
});
</script>

<template>
  <section class="traceability-tab" aria-label="Commit to Deploy Release Traceability">
    <div class="audit-callout" role="note">
      <BaseIcon name="shield" :size="14" />
      <span>
        Read-only Commit ↔ Release Audit Matrix — verify which Git commit was deployed, by whom, and on
        which slot without mutating live deployments.
      </span>
    </div>

    <FilterToolbar
      :search="search"
      search-placeholder="Filter by app, repo, branch, commit SHA, or actor email..."
      search-test-id="git-traceability-search-input"
      @update:search="search = $event"
    >
      <template #filters>
        <div class="inline-select">
          <label :for="syncFilterId" class="sr-only">Filter by Sync State</label>
          <select
            :id="syncFilterId"
            v-model="syncStateFilter"
            class="select select-sm"
            data-testid="git-traceability-sync-select"
          >
            <option value="">All Sync States</option>
            <option v-for="st in SYNC_STATE_OPTIONS" :key="st" :value="st">
              {{ gitSyncStateLabel(st) }}
            </option>
          </select>
        </div>
      </template>

      <template #actions>
        <button
          type="button"
          class="btn btn-secondary btn-sm"
          :disabled="loading"
          @click="emit('refresh')"
        >
          <BaseIcon name="refresh" :size="14" />
          <span>Refresh</span>
        </button>
      </template>
    </FilterToolbar>

    <div v-if="loadMoreError" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="14" />
      <span>{{ loadMoreError }}</span>
    </div>

    <OperationalTable
      :columns="columns"
      :rows="filteredRows as unknown as Record<string, unknown>[]"
      row-key="app_id"
      :loading="loading"
      :error="error"
      empty-title="No deploy apps found"
      empty-description="Deploy applications visible to your policy scope will appear here with commit-to-release traceability."
      @retry="emit('refresh')"
    >
      <template #cell-app_name="{ row }">
        <div class="cell-stack">
          <span class="font-medium text-[var(--text-primary)]">{{ asRow(row).app_name }}</span>
          <div class="cell-row">
            <span class="badge" :class="asRow(row).auto_deploy ? 'badge-teal' : 'badge-neutral'">
              {{ asRow(row).auto_deploy ? 'Auto-Deploy' : 'Manual' }}
            </span>
            <span v-if="asRow(row).active_slot" class="badge badge-sky font-mono">
              slot:{{ asRow(row).active_slot }}
            </span>
          </div>
        </div>
      </template>

      <template #cell-repo="{ row }">
        <div class="cell-stack">
          <div class="cell-row">
            <span
              v-if="asRow(row).provider_kind"
              class="badge"
              :class="gitProviderKindBadgeClass(asRow(row).provider_kind)"
            >
              {{ gitProviderKindLabel(asRow(row).provider_kind) }}
            </span>
            <span class="text-xs text-[var(--text-primary)] truncate">
              {{ asRow(row).repo_full_name || 'Unlinked' }}
            </span>
          </div>
          <span class="text-[11px] text-[var(--text-muted)]">
            branch: {{ asRow(row).branch }}
          </span>
        </div>
      </template>

      <template #cell-sync_state="{ row }">
        <span class="badge" :class="gitSyncStateBadgeClass(asRow(row).sync_state)">
          {{ gitSyncStateLabel(asRow(row).sync_state) }}
        </span>
      </template>

      <template #cell-delivery="{ row }">
        <div v-if="asRow(row).latest_delivery_commit_sha" class="cell-stack">
          <div class="cell-row">
            <code class="text-xs">{{ asRow(row).latest_delivery_commit_sha?.slice(0, 7) }}</code>
            <CopyButton
              :value="asRow(row).latest_delivery_commit_sha ?? ''"
              size="xs"
              aria-label="Copy latest delivery commit SHA"
            />
          </div>
          <span class="text-[11px] text-[var(--text-muted)]">
            {{ asRow(row).latest_delivery_actor ? `@${asRow(row).latest_delivery_actor}` : 'webhook' }}
            · {{ formatRelativeTime(asRow(row).latest_delivery_at) }}
          </span>
        </div>
        <span v-else class="text-xs text-[var(--text-muted)]">No deliveries</span>
      </template>

      <template #cell-release="{ row }">
        <div v-if="asRow(row).latest_release" class="cell-stack">
          <div class="cell-row">
            <span class="badge" :class="releaseStatusClass(asRow(row).latest_release!.status)">
              {{ asRow(row).latest_release!.status }}
            </span>
            <code v-if="asRow(row).latest_release!.commit_sha" class="text-xs">
              {{ asRow(row).latest_release!.commit_sha?.slice(0, 7) }}
            </code>
            <CopyButton
              v-if="asRow(row).latest_release!.commit_sha"
              :value="asRow(row).latest_release!.commit_sha ?? ''"
              size="xs"
              aria-label="Copy deployed release commit SHA"
            />
          </div>
          <span class="text-[11px] text-[var(--text-muted)] truncate">
            {{ actorLabel(asRow(row).latest_release) }}
            · {{ formatRelativeTime(asRow(row).latest_release!.started_at) }}
          </span>
        </div>
        <span v-else class="text-xs text-[var(--text-muted)]">Never deployed</span>
      </template>

      <template #cell-history="{ row }">
        <button
          type="button"
          class="btn btn-secondary btn-xs"
          data-testid="traceability-expand-btn"
          @click="toggleExpand(asRow(row).app_id)"
        >
          <BaseIcon
            :name="expandedAppIds.has(asRow(row).app_id) ? 'chevron-up' : 'chevron-down'"
            :size="13"
          />
          <span>Releases ({{ asRow(row).recent_releases.length }})</span>
        </button>
      </template>
    </OperationalTable>

    <div v-if="expandedRows.length > 0" class="releases-panels">
      <article
        v-for="row in expandedRows"
        :key="`rels-${row.app_id}`"
        class="card releases-card"
        :data-testid="`traceability-releases-${row.app_id}`"
      >
        <header class="releases-head">
          <div class="cell-row">
            <BaseIcon name="git-merge" :size="14" class="text-[var(--color-primary)]" />
            <strong class="text-xs text-[var(--text-primary)]">
              Recent Releases — {{ row.app_name }}
            </strong>
            <span class="font-mono text-[11px] text-[var(--text-muted)]">
              ({{ row.recent_releases.length }} latest)
            </span>
          </div>
          <button
            type="button"
            class="btn btn-ghost btn-xs"
            @click="toggleExpand(row.app_id)"
          >
            Hide
          </button>
        </header>

        <p v-if="row.recent_releases.length === 0" class="text-xs text-[var(--text-muted)]">
          No releases recorded for this application yet.
        </p>

        <ul v-else class="release-list">
          <li v-for="rel in row.recent_releases" :key="rel.id" class="release-item">
            <div class="cell-row">
              <span class="badge" :class="releaseStatusClass(rel.status)">{{ rel.status }}</span>
              <code v-if="rel.commit_sha" class="font-mono text-xs text-[var(--text-primary)]">
                {{ rel.commit_sha.slice(0, 7) }}
              </code>
              <CopyButton
                v-if="rel.commit_sha"
                :value="rel.commit_sha"
                size="xs"
                aria-label="Copy release commit SHA"
              />
              <span v-if="rel.branch" class="badge badge-neutral font-mono">{{ rel.branch }}</span>
              <span v-if="rel.target_slot" class="badge badge-sky font-mono">
                slot:{{ rel.target_slot }}
              </span>
            </div>
            <div class="cell-row font-mono text-[11px] text-[var(--text-muted)]">
              <span>by {{ actorLabel(rel) }}</span>
              <span>· started {{ formatRelativeTime(rel.started_at) }}</span>
              <span v-if="rel.finished_at">· finished {{ formatRelativeTime(rel.finished_at) }}</span>
            </div>
          </li>
        </ul>
      </article>
    </div>

    <div v-if="cursorTail" class="load-more-row">
      <button
        type="button"
        class="btn btn-secondary btn-sm"
        :disabled="loadingMore"
        data-testid="traceability-load-more-btn"
        @click="handleLoadMore"
      >
        <span v-if="loadingMore" class="spinner" aria-hidden="true" />
        <span>Load More Apps</span>
      </button>
    </div>
  </section>
</template>

<style scoped>
.traceability-tab {
  display: flex;
  flex-direction: column;
  gap: 12px;
  min-width: 0;
}

.audit-callout {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 10px 12px;
  border-radius: var(--rounded-md);
  background-color: var(--surface-1);
  border: 1px solid var(--color-border-subtle);
  color: var(--text-secondary);
  font-size: var(--text-caption);
}

.inline-select {
  min-width: 170px;
}

.cell-stack {
  display: flex;
  flex-direction: column;
  gap: 3px;
  max-width: 260px;
}

.cell-row {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.releases-panels {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.releases-card {
  padding: 12px 14px;
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.releases-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}

.release-list {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.release-item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
  padding: 8px 10px;
  border-radius: var(--rounded-sm);
  background-color: var(--surface-1);
  border: 1px solid var(--color-border-row);
}

.load-more-row {
  display: flex;
  justify-content: center;
}
</style>
