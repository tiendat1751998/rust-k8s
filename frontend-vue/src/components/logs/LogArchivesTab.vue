<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, useId, watch } from 'vue';
import { ApiError } from '@/api/client';
import type { HostSummaryDto } from '@/api/hosts';
import {
  listLogArchives,
  shipLogArchives,
  type LogArchiveDto,
} from '@/api/logs';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import CompactSummaryStrip, { type SummaryStripItem } from '@/components/common/CompactSummaryStrip.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import LogArchiveQueryDrawer from '@/components/logs/LogArchiveQueryDrawer.vue';
import {
  capitalizeLabel,
  formatBytes,
  formatUtcTimestamp,
  isAbortError,
  truncateDigest,
} from '@/utils/format';
import { PAGE_SELECT_UI } from '@/utils/selectUi';

const pageSelectUi = { ...PAGE_SELECT_UI };

const props = defineProps<{
  hosts: HostSummaryDto[];
  isOperatorOrHigher: boolean;
  workspaceId: string;
}>();

const nodeSelectId = `archives-node-${useId()}`;
const sourceSelectId = `archives-source-${useId()}`;

const archives = ref<LogArchiveDto[]>([]);
const nextCursor = ref<string | null>(null);
const hasMore = ref(false);
const loading = ref(false);
const loadingMore = ref(false);
const shipping = ref(false);
const loadError = ref<string | null>(null);
const shipError = ref<string | null>(null);
const shipNotice = ref<string | null>(null);

const selectedNodeId = ref('all');
const selectedSource = ref('all');
const search = ref('');
const inspectedArchive = ref<LogArchiveDto | null>(null);

let controller: AbortController | null = null;
let shipController: AbortController | null = null;
let loadEpoch = 0;

const hostNames = computed(() => {
  const map = new Map<string, string>();
  for (const h of props.hosts) map.set(h.id, h.hostname);
  return map;
});

const onlineHosts = computed(() =>
  props.hosts.filter((h) => h.status !== 'offline'),
);

const effectiveShipNodeId = computed(() => {
  if (selectedNodeId.value !== 'all') return selectedNodeId.value;
  return onlineHosts.value[0]?.id ?? props.hosts[0]?.id ?? '';
});

const discoveredSources = computed(() => {
  const set = new Set<string>();
  for (const a of archives.value) {
    if (a.source) set.add(a.source);
  }
  if (selectedSource.value !== 'all') set.add(selectedSource.value);
  return Array.from(set).sort();
});

const visibleArchives = computed(() => {
  const q = search.value.trim().toLowerCase();
  return archives.value.filter((a) => {
    if (!q) return true;
    const hostLabel = (hostNames.value.get(a.node_id) ?? '').toLowerCase();
    return (
      a.source.toLowerCase().includes(q) ||
      a.object_key.toLowerCase().includes(q) ||
      a.bucket.toLowerCase().includes(q) ||
      a.sha256_hex.toLowerCase().includes(q) ||
      hostLabel.includes(q)
    );
  });
});

const summaryItems = computed<SummaryStripItem[]>(() => {
  const totalLines = visibleArchives.value.reduce((acc, a) => acc + Math.max(0, a.line_count), 0);
  const totalCompressed = visibleArchives.value.reduce((acc, a) => acc + Math.max(0, a.compressed_bytes), 0);
  const totalRaw = visibleArchives.value.reduce((acc, a) => acc + Math.max(0, a.raw_bytes), 0);
  return [
    { key: 'count', label: 'Indexed Archives', value: visibleArchives.value.length, tone: 'neutral', icon: 'lucide:archive' },
    { key: 'lines', label: 'Archived Lines', value: totalLines.toLocaleString('en-US'), tone: 'neutral', icon: 'file-text' },
    { key: 'comp', label: 'Compressed Size', value: formatBytes(totalCompressed), tone: 'neutral', icon: 'database' },
    { key: 'raw', label: 'Raw Uncompressed', value: formatBytes(totalRaw), tone: 'neutral', icon: 'hard-drive' },
  ];
});

const columns: TableColumn[] = [
  { key: 'node_id', label: 'Node', mono: true },
  { key: 'source', label: 'Source Path', mono: true },
  { key: 'window', label: 'Window (min..max)', mono: true },
  { key: 'line_count', label: 'Lines', align: 'right', mono: true },
  { key: 'size', label: 'Compressed / Raw', align: 'right', mono: true },
  { key: 'codec', label: 'Codec' },
  { key: 'sha256_hex', label: 'SHA-256', mono: true },
  { key: 'actions', label: 'Actions', align: 'right' },
];

const asArchive = (row: Record<string, unknown>): LogArchiveDto => row as unknown as LogArchiveDto;

function hostLabelFor(nodeId: string): string {
  return hostNames.value.get(nodeId) ?? nodeId.slice(0, 8);
}

function codecBadgeClass(codec: string): string {
  return codec === 'zstd' ? 'badge-k8s' : 'badge-docker';
}

async function loadArchives(append = false): Promise<void> {
  const wsAtStart = props.workspaceId;
  controller?.abort();
  const ctrl = new AbortController();
  controller = ctrl;
  const epoch = ++loadEpoch;

  if (append) {
    loadingMore.value = true;
  } else {
    loading.value = true;
  }
  loadError.value = null;

  try {
    const res = await listLogArchives(
      {
        node_id: selectedNodeId.value !== 'all' ? selectedNodeId.value : undefined,
        source: selectedSource.value !== 'all' ? selectedSource.value : undefined,
        cursor: append && nextCursor.value ? nextCursor.value : undefined,
        limit: 50,
      },
      ctrl.signal,
    );
    if (ctrl.signal.aborted || epoch !== loadEpoch || props.workspaceId !== wsAtStart) return;
    const incoming = Array.isArray(res.data) ? res.data : [];
    archives.value = append ? archives.value.concat(incoming) : incoming;
    hasMore.value = Boolean(res.meta?.has_more);
    nextCursor.value = res.meta?.next_cursor ?? null;
  } catch (err) {
    if (isAbortError(err) || ctrl.signal.aborted || epoch !== loadEpoch) return;
    loadError.value =
      err instanceof ApiError ? err.message : 'Failed to list S3 cold log archives.';
  } finally {
    if (epoch === loadEpoch) {
      loading.value = false;
      loadingMore.value = false;
    }
  }
}

async function handleShipArchives(): Promise<void> {
  if (!props.isOperatorOrHigher || shipping.value) return;
  const nodeId = effectiveShipNodeId.value;
  if (!nodeId) {
    shipError.value = 'Select an enrolled node before shipping rotated log segments.';
    return;
  }

  const wsAtStart = props.workspaceId;
  shipController?.abort();
  const ctrl = new AbortController();
  shipController = ctrl;

  shipping.value = true;
  shipError.value = null;
  shipNotice.value = null;

  try {
    const res = await shipLogArchives(nodeId, ctrl.signal);
    if (ctrl.signal.aborted || props.workspaceId !== wsAtStart) return;
    const shipped = Array.isArray(res.data) ? res.data : [];
    shipNotice.value =
      shipped.length > 0
        ? `Shipped ${shipped.length} rotated log archive(s) from ${hostLabelFor(nodeId)} to S3.`
        : `No unshipped rotated .gz/.zst log segments pending on ${hostLabelFor(nodeId)}.`;
    await loadArchives(false);
  } catch (err) {
    if (isAbortError(err) || ctrl.signal.aborted || props.workspaceId !== wsAtStart) return;
    shipError.value =
      err instanceof ApiError
        ? err.message
        : 'Failed to ship rotated log segments to S3.';
  } finally {
    if (shipController === ctrl) {
      shipController = null;
      shipping.value = false;
    }
  }
}

watch(
  () => props.workspaceId,
  (nextWs, prevWs) => {
    if (!nextWs || nextWs === prevWs) return;
    loadEpoch += 1;
    controller?.abort();
    shipController?.abort();
    shipController = null;
    archives.value = [];
    nextCursor.value = null;
    hasMore.value = false;
    selectedNodeId.value = 'all';
    selectedSource.value = 'all';
    search.value = '';
    inspectedArchive.value = null;
    loadError.value = null;
    shipError.value = null;
    shipNotice.value = null;
    shipping.value = false;
    void loadArchives(false);
  },
);

onMounted(() => {
  void loadArchives(false);
});

onUnmounted(() => {
  loadEpoch += 1;
  controller?.abort();
  shipController?.abort();
});

defineExpose({ refresh: () => loadArchives(false) });
</script>

<template>
  <div class="archives-tab">
    <CompactSummaryStrip :items="summaryItems" />

    <FilterToolbar v-model:search="search" search-placeholder="Search source, bucket, object key, SHA-256...">
      <template #filters>
        <USelectMenu
          :id="nodeSelectId"
          v-model="selectedNodeId"
          :items="[{ value: 'all', label: 'All Nodes' }, ...hosts.map((h) => ({ value: h.id, label: `${h.hostname} (${capitalizeLabel(h.status)})` }))]"
          value-key="value"
          label-key="label"
          :search-input="hosts.length > 5"
          size="sm"
          color="neutral"
          variant="outline"
          aria-label="Archive node filter"
          data-testid="archives-node-select"
          :ui="pageSelectUi"
          @update:model-value="loadArchives(false)"
        />

        <USelectMenu
          :id="sourceSelectId"
          v-model="selectedSource"
          :items="[{ value: 'all', label: 'All Sources' }, ...discoveredSources.map((s) => ({ value: s, label: s }))]"
          value-key="value"
          label-key="label"
          :search-input="discoveredSources.length > 5"
          size="sm"
          color="neutral"
          variant="outline"
          aria-label="Archive source filter"
          data-testid="archives-source-select"
          :ui="pageSelectUi"
          @update:model-value="loadArchives(false)"
        />
      </template>

      <template #actions>
        <button
          type="button"
          class="btn btn-secondary btn-sm"
          :disabled="loading"
          data-testid="archives-refresh-btn"
          @click="loadArchives(false)"
        >
          <span v-if="loading" class="spinner" aria-hidden="true" />
          <BaseIcon v-else name="refresh" :size="14" />
          <span>Refresh</span>
        </button>

        <button
          v-if="isOperatorOrHigher"
          type="button"
          class="btn btn-primary btn-sm"
          :disabled="shipping || !effectiveShipNodeId"
          data-testid="ship-archives-btn"
          @click="handleShipArchives"
        >
          <span v-if="shipping" class="spinner" aria-hidden="true" />
          <BaseIcon v-else name="backups" :size="14" />
          <span>Ship Rotated Logs</span>
        </button>
      </template>
    </FilterToolbar>

    <div v-if="shipNotice" class="notice-banner" role="status">
      <span class="banner-copy">{{ shipNotice }}</span>
      <button type="button" class="btn btn-ghost btn-xs" @click="shipNotice = null">
        Dismiss
      </button>
    </div>

    <div v-if="shipError" class="alert-banner" role="alert" data-testid="archive-ship-error">
      <BaseIcon name="alert-circle" :size="16" />
      <span class="banner-copy">{{ shipError }}</span>
      <button type="button" class="btn btn-ghost btn-xs" @click="shipError = null">
        Dismiss
      </button>
    </div>

    <OperationalTable
      :columns="columns"
      :rows="(visibleArchives as unknown as Record<string, unknown>[])"
      :loading="loading"
      :error="loadError"
      empty-title="No S3 Cold Log Archives Indexed"
      empty-description="Ship rotated log segments to search S3 archives."
      @retry="loadArchives(false)"
    >
      <template #empty>
        <EmptyState
          icon="lucide:archive"
          title="No S3 Cold Log Archives Indexed"
          description="Ship rotated log segments to search S3 archives."
        >
          <template v-if="isOperatorOrHigher && effectiveShipNodeId" #actions>
            <button
              type="button"
              class="btn btn-secondary btn-sm"
              :disabled="shipping"
              @click="handleShipArchives"
            >
              Ship Rotated Logs
            </button>
          </template>
        </EmptyState>
      </template>
      <template #cell-node_id="{ row }">
        {{ hostLabelFor(asArchive(row).node_id) }}
      </template>

      <template #cell-source="{ row }">
        <span class="inline-flex items-center gap-2 min-w-0">
          <span class="truncate source-col" :title="`s3://${asArchive(row).bucket}/${asArchive(row).object_key}`">
            {{ asArchive(row).source }}
          </span>
          <CopyButton :value="`s3://${asArchive(row).bucket}/${asArchive(row).object_key}`" size="xs" aria-label="Copy S3 archive URI" />
        </span>
      </template>

      <template #cell-window="{ row }">
        <span class="window-cell">
          <span>{{ formatUtcTimestamp(asArchive(row).min_ts) }}</span>
          <span class="window-sub">→ {{ formatUtcTimestamp(asArchive(row).max_ts) }}</span>
        </span>
      </template>

      <template #cell-line_count="{ row }">
        {{ asArchive(row).line_count.toLocaleString('en-US') }}
      </template>

      <template #cell-size="{ row }">
        {{ formatBytes(asArchive(row).compressed_bytes) }} / {{ formatBytes(asArchive(row).raw_bytes) }}
      </template>

      <template #cell-codec="{ row }">
        <span class="badge font-mono" :class="codecBadgeClass(asArchive(row).codec)">
          {{ asArchive(row).codec }}
        </span>
      </template>

      <template #cell-sha256_hex="{ row }">
        <span class="inline-flex items-center gap-2" :title="asArchive(row).sha256_hex">
          <span>{{ truncateDigest(asArchive(row).sha256_hex, 12) }}</span>
          <CopyButton :value="asArchive(row).sha256_hex" size="xs" aria-label="Copy SHA-256 digest" />
        </span>
      </template>

      <template #cell-actions="{ row }">
        <button
          type="button"
          class="btn btn-secondary btn-xs"
          :data-testid="`archive-search-btn-${asArchive(row).id}`"
          @click="inspectedArchive = asArchive(row)"
        >
          Search Archive
        </button>
      </template>

      <template #mobile-card="{ row }">
        <div class="m-head">
          <span class="font-mono font-semibold m-title-wrap">{{ asArchive(row).source }}</span>
          <span class="badge font-mono m-codec-pill" :class="codecBadgeClass(asArchive(row).codec)">
            {{ asArchive(row).codec }}
          </span>
        </div>
        <div class="m-meta font-mono">
          <span class="m-meta-item">{{ hostLabelFor(asArchive(row).node_id) }}</span>
          <span>{{ asArchive(row).line_count.toLocaleString('en-US') }} lines</span>
          <span>{{ formatBytes(asArchive(row).compressed_bytes) }} / {{ formatBytes(asArchive(row).raw_bytes) }}</span>
        </div>
        <div class="m-meta font-mono">
          <span class="m-meta-item">{{ formatUtcTimestamp(asArchive(row).min_ts) }} → {{ formatUtcTimestamp(asArchive(row).max_ts) }}</span>
        </div>
        <div class="m-foot">
          <span class="font-mono digest-muted">{{ truncateDigest(asArchive(row).sha256_hex, 12) }}</span>
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            @click="inspectedArchive = asArchive(row)"
          >
            Search Archive
          </button>
        </div>
      </template>
    </OperationalTable>

    <div v-if="hasMore && nextCursor" class="pagination-row">
      <button
        type="button"
        class="btn btn-secondary btn-sm"
        :disabled="loadingMore"
        data-testid="archives-load-more-btn"
        @click="loadArchives(true)"
      >
        <span v-if="loadingMore" class="spinner" aria-hidden="true" />
        <span>Load More Archives</span>
      </button>
    </div>

    <LogArchiveQueryDrawer
      :open="Boolean(inspectedArchive)"
      :archive="inspectedArchive"
      :host-name="inspectedArchive ? hostLabelFor(inspectedArchive.node_id) : undefined"
      :workspace-id="workspaceId"
      @close="inspectedArchive = null"
    />
  </div>
</template>

<style scoped>
.archives-tab {
  display: flex;
  flex-direction: column;
  gap: 12px;
  min-width: 0;
  max-width: 100%;
}

.filter-sel {
  width: auto;
  min-width: 150px;
}

.notice-banner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 8px 12px;
  border-radius: var(--rounded-md);
  background-color: var(--color-status-online-bg);
  border: 1px solid var(--color-border-subtle);
  color: var(--text-primary);
  font-size: var(--text-caption);
}

.banner-copy {
  flex: 1;
  min-width: 0;
}

.source-col {
  display: inline-block;
  max-width: 240px;
  vertical-align: middle;
}

.window-cell {
  display: flex;
  flex-direction: column;
  gap: 2px;
  font-size: 11px;
}

.window-sub {
  color: var(--text-muted);
}

.pagination-row {
  display: flex;
  justify-content: center;
}

.m-head {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-start;
  justify-content: space-between;
  gap: 8px;
  min-width: 0;
}

.m-title-wrap {
  flex: 1 1 160px;
  min-width: 0;
  overflow-wrap: anywhere;
  word-break: break-word;
}

.m-codec-pill {
  flex-shrink: 0;
}

.m-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 8px 12px;
  min-width: 0;
  font-size: 12px;
  color: var(--text-secondary);
}

.m-meta-item {
  min-width: 0;
  overflow-wrap: anywhere;
}

.m-foot {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  min-width: 0;
  margin-top: 2px;
}

.digest-muted {
  min-width: 0;
  overflow-wrap: anywhere;
  font-size: 11px;
  color: var(--text-muted);
}
</style>
