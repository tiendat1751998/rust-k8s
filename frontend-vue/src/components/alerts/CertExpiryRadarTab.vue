<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import {
  deleteCertEndpoint,
  listCertRadar,
  scanCertRadar,
  type CertRadarItemDto,
  type CertRadarSummaryDto,
} from '@/api/devsecops';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import CompactSummaryStrip, { type SummaryStripItem } from '@/components/common/CompactSummaryStrip.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import AddCertEndpointModal from '@/components/alerts/AddCertEndpointModal.vue';
import {
  certSourceKindLabel,
  certStatusLabel,
  certStatusTone,
  computeRatioPct,
  formatCertDaysRemaining,
  formatRelativeTime,
  formatUtcTimestamp,
  isAbortError,
  truncateDigest,
} from '@/utils/format';
import { PAGE_SELECT_UI } from '@/utils/selectUi';

const SOURCE_FILTER_ITEMS: { label: string; value: 'all' | 'node_cert' | 'cluster' | 'endpoint' }[] = [
  { label: 'All Sources', value: 'all' },
  { label: 'Node mTLS', value: 'node_cert' },
  { label: 'K8s Cluster', value: 'cluster' },
  { label: 'HTTPS Endpoint', value: 'endpoint' },
];

const STATUS_FILTER_ITEMS: { label: string; value: 'all' | 'critical' | 'warning' | 'ok' | 'error' }[] = [
  { label: 'All Statuses', value: 'all' },
  { label: 'Critical', value: 'critical' },
  { label: 'Warning', value: 'warning' },
  { label: 'OK', value: 'ok' },
  { label: 'Error', value: 'error' },
];

interface CertRadarRow extends CertRadarItemDto {
  _rowKey: string;
}

const props = withDefaults(
  defineProps<{
    isOperatorOrHigher?: boolean;
    workspaceId?: string;
  }>(),
  {
    isOperatorOrHigher: undefined,
    workspaceId: undefined,
  },
);

const auth = useAuthStore();

const canMutate = computed(() => props.isOperatorOrHigher ?? auth.isOperatorOrHigher);
const activeWorkspaceId = computed(() => props.workspaceId ?? auth.workspaceId);

const items = ref<CertRadarItemDto[]>([]);
const summary = ref<CertRadarSummaryDto>({
  total: 0,
  ok: 0,
  warning: 0,
  critical: 0,
  error: 0,
  unknown: 0,
});
const loading = ref(true);
const scanning = ref(false);
const busyEndpointId = ref<string | null>(null);
const errorMessage = ref<string | null>(null);
const actionNotice = ref<string | null>(null);
const search = ref('');
const sourceFilter = ref<'all' | 'node_cert' | 'cluster' | 'endpoint'>('all');
const statusFilter = ref<'all' | 'critical' | 'warning' | 'ok' | 'error'>('all');
const addModalOpen = ref(false);

let controller: AbortController | null = null;
let loadEpoch = 0;

const asCert = (row: Record<string, unknown>): CertRadarRow => row as unknown as CertRadarRow;

const columns: TableColumn[] = [
  { key: 'label', label: 'Certificate' },
  { key: 'source', label: 'Source' },
  { key: 'subject', label: 'Subject / Issuer' },
  { key: 'serial', label: 'Serial', mono: true },
  { key: 'expires', label: 'Expires', mono: true },
  { key: 'status', label: 'Status' },
  { key: 'actions', label: 'Actions', align: 'right' },
];

const summaryItems = computed<SummaryStripItem[]>(() => {
  const s = summary.value;
  return [
    {
      key: 'total',
      label: 'Total Certificates',
      value: s.total,
      tone: 'neutral',
      icon: 'shield',
      ...(s.error > 0 ? { subtitle: `${s.error} probe error(s)` } : {}),
    },
    {
      key: 'critical',
      label: 'Critical (< 7d / Expired)',
      value: s.critical,
      tone: s.critical > 0 ? 'danger' : 'neutral',
      pill: s.critical > 0,
      icon: 'alert-circle',
      ...(s.critical > 0 ? { subtitle: `${s.critical} expiring < 7d` } : {}),
    },
    {
      key: 'warning',
      label: 'Warning (< 30d)',
      value: s.warning,
      tone: s.warning > 0 ? 'warning' : 'neutral',
      pill: s.warning > 0,
      icon: 'alert-triangle',
      ...(s.warning > 0 ? { subtitle: `${s.warning} expiring < 30d` } : {}),
    },
    {
      key: 'ok',
      label: 'Healthy (OK)',
      value: s.ok,
      tone: s.ok > 0 ? 'success' : 'neutral',
      icon: 'check-circle',
      ...(s.total > 0 ? { subtitle: `${s.ok} of ${s.total} healthy` } : {}),
      ratioTone: 'emerald',
      ...(s.total > 0 ? { ratio: computeRatioPct(s.ok, s.total) } : {}),
    },
  ];
});

function resolvedSerial(item: CertRadarItemDto): string | null {
  if (item.serial && item.serial.trim()) return item.serial;
  if (item.source_kind === 'node_cert' && item.source_id.trim()) return item.source_id;
  return null;
}

function sourceBadgeClass(kind: string): string {
  if (kind === 'node_cert') return 'badge-agent';
  if (kind === 'cluster') return 'badge-k8s';
  return 'badge-neutral';
}

function daysBadgeClass(item: CertRadarItemDto): string {
  if (item.status === 'critical' || item.status === 'error') return 'badge-rose';
  if (item.status === 'warning') return 'badge-amber';
  return 'badge-neutral';
}

const filteredRows = computed<CertRadarRow[]>(() => {
  const q = search.value.trim().toLowerCase();
  return items.value
    .filter((item) => {
      if (sourceFilter.value !== 'all' && item.source_kind !== sourceFilter.value) return false;
      if (statusFilter.value !== 'all' && item.status !== statusFilter.value) return false;
      if (!q) return true;
      const serial = resolvedSerial(item) ?? '';
      return (
        item.label.toLowerCase().includes(q) ||
        (item.subject ?? '').toLowerCase().includes(q) ||
        (item.issuer ?? '').toLowerCase().includes(q) ||
        serial.toLowerCase().includes(q) ||
        (item.url ?? '').toLowerCase().includes(q)
      );
    })
    .map((item, idx) => ({
      ...item,
      _rowKey: `${item.source_kind}:${item.source_id}:${idx}`,
    }));
});

async function loadRadar(): Promise<void> {
  controller?.abort();
  const reqCtrl = new AbortController();
  controller = reqCtrl;
  const epoch = ++loadEpoch;
  const wsAtStart = activeWorkspaceId.value;
  loading.value = true;
  errorMessage.value = null;

  try {
    const res = await listCertRadar(reqCtrl.signal);
    if (epoch !== loadEpoch || reqCtrl.signal.aborted || activeWorkspaceId.value !== wsAtStart) {
      return;
    }
    items.value = Array.isArray(res.data?.items) ? res.data.items : [];
    summary.value = res.data?.summary ?? {
      total: items.value.length,
      ok: 0,
      warning: 0,
      critical: 0,
      error: 0,
      unknown: 0,
    };
  } catch (err) {
    if (isAbortError(err) || epoch !== loadEpoch) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to load certificate radar.';
  } finally {
    if (epoch === loadEpoch) {
      loading.value = false;
    }
  }
}

async function handleScan(): Promise<void> {
  if (!canMutate.value || scanning.value) return;
  const authWsAtStart = auth.workspaceId;
  const activeWsAtStart = activeWorkspaceId.value;
  scanning.value = true;
  errorMessage.value = null;
  try {
    const res = await scanCertRadar();
    if (auth.workspaceId !== authWsAtStart || activeWorkspaceId.value !== activeWsAtStart) return;
    const s = res.data;
    actionNotice.value = `Scanned ${s.evaluated_sources} certificate source(s): ${s.critical} critical, ${s.warning} warning, ${s.error} error.`;
    await loadRadar();
  } catch (err) {
    if (auth.workspaceId !== authWsAtStart || activeWorkspaceId.value !== activeWsAtStart) return;
    errorMessage.value = err instanceof Error ? err.message : 'Certificate radar scan failed.';
  } finally {
    scanning.value = false;
  }
}

async function handleRemoveEndpoint(item: CertRadarItemDto): Promise<void> {
  if (!canMutate.value || item.source_kind !== 'endpoint' || busyEndpointId.value === item.source_id) {
    return;
  }
  busyEndpointId.value = item.source_id;
  errorMessage.value = null;
  try {
    await deleteCertEndpoint(item.source_id);
    actionNotice.value = `Removed monitored endpoint "${item.label}".`;
    await loadRadar();
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to remove monitored endpoint.';
  } finally {
    busyEndpointId.value = null;
  }
}

function clearFilters(): void {
  search.value = '';
  sourceFilter.value = 'all';
  statusFilter.value = 'all';
}

watch(
  activeWorkspaceId,
  (nextWs, prevWs) => {
    if (!nextWs || nextWs === prevWs) return;
    loadEpoch += 1;
    controller?.abort();
    items.value = [];
    summary.value = { total: 0, ok: 0, warning: 0, critical: 0, error: 0, unknown: 0 };
    errorMessage.value = null;
    actionNotice.value = null;
    addModalOpen.value = false;
    void loadRadar();
  },
);

onMounted(() => void loadRadar());
onUnmounted(() => {
  loadEpoch += 1;
  controller?.abort();
});

defineExpose({ loadRadar });
</script>

<template>
  <div class="radar-stack">
    <div v-if="actionNotice" class="notice-banner" role="status">
      <span>{{ actionNotice }}</span>
      <button type="button" class="btn btn-ghost btn-xs" @click="actionNotice = null">Dismiss</button>
    </div>

    <div v-if="errorMessage" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="16" />
      <span class="err-copy">{{ errorMessage }}</span>
      <button type="button" class="btn btn-secondary btn-xs" @click="loadRadar">Retry</button>
    </div>

    <CompactSummaryStrip :items="summaryItems" />

    <FilterToolbar
      v-model:search="search"
      search-placeholder="Search certs by name, subject, issuer, serial, or URL..."
      search-test-id="cert-radar-search-input"
    >
      <template #filters>
        <USelect
          v-model="sourceFilter"
          :items="SOURCE_FILTER_ITEMS"
          value-key="value"
          label-key="label"
          size="sm"
          class="filter-sel"
          :ui="{ ...PAGE_SELECT_UI }"
          aria-label="Certificate source filter"
          data-testid="cert-source-filter"
        />
        <USelect
          v-model="statusFilter"
          :items="STATUS_FILTER_ITEMS"
          value-key="value"
          label-key="label"
          size="sm"
          class="filter-sel"
          :ui="{ ...PAGE_SELECT_UI }"
          aria-label="Certificate status filter"
          data-testid="cert-status-filter"
        />
      </template>
      <template #actions>
        <button
          v-if="canMutate"
          type="button"
          class="btn btn-secondary btn-sm"
          data-testid="cert-scan-btn"
          :disabled="scanning || loading"
          @click="handleScan"
        >
          <span v-if="scanning" class="spinner" aria-hidden="true" />
          <BaseIcon v-else name="refresh" :size="14" />
          <span>{{ scanning ? 'Scanning...' : 'Scan Radar' }}</span>
        </button>
        <button
          v-if="canMutate"
          type="button"
          class="btn btn-primary btn-sm"
          data-testid="cert-add-endpoint-btn"
          @click="addModalOpen = true"
        >
          <BaseIcon name="plus" :size="14" />
          <span>Monitor HTTPS Endpoint</span>
        </button>
      </template>
    </FilterToolbar>

    <OperationalTable
      :columns="columns"
      :rows="(filteredRows as unknown as Record<string, unknown>[])"
      row-key="_rowKey"
      :loading="loading"
      :error="errorMessage"
      @retry="loadRadar"
    >
      <template #empty>
        <EmptyState
          icon="shield"
          title="No certificates tracked"
          description="Enroll nodes, attach clusters, or add HTTPS endpoints."
        >
          <template #actions>
            <button
              v-if="canMutate"
              type="button"
              class="btn btn-secondary btn-sm"
              @click="addModalOpen = true"
            >
              Monitor HTTPS Endpoint
            </button>
            <button
              v-if="search || sourceFilter !== 'all' || statusFilter !== 'all'"
              type="button"
              class="btn btn-secondary btn-sm"
              @click="clearFilters"
            >
              Clear Filters
            </button>
          </template>
        </EmptyState>
      </template>

      <template #cell-label="{ row }">
        <div class="cell-col">
          <span class="font-semibold">{{ asCert(row).label }}</span>
          <span v-if="asCert(row).url" class="sub-copy font-mono">{{ asCert(row).url }}</span>
          <span v-else-if="asCert(row).last_error" class="err-sub-copy">
            {{ asCert(row).last_error }}
          </span>
        </div>
      </template>

      <template #cell-source="{ row }">
        <span class="badge font-mono" :class="sourceBadgeClass(asCert(row).source_kind)">
          {{ certSourceKindLabel(asCert(row).source_kind) }}
        </span>
      </template>

      <template #cell-subject="{ row }">
        <div class="cell-col">
          <span class="sub-primary font-mono">{{ asCert(row).subject ?? '--' }}</span>
          <span class="sub-copy font-mono">{{ asCert(row).issuer ?? '--' }}</span>
        </div>
      </template>

      <template #cell-serial="{ row }">
        <div class="serial-copy-wrap">
          <span :title="resolvedSerial(asCert(row)) ?? undefined">
            {{ truncateDigest(resolvedSerial(asCert(row)), 14) }}
          </span>
          <CopyButton
            v-if="resolvedSerial(asCert(row))"
            :value="resolvedSerial(asCert(row))!"
            size="xs"
            aria-label="Copy certificate serial"
          />
        </div>
      </template>

      <template #cell-expires="{ row }">
        <div class="cell-col">
          <span class="badge font-mono" :class="daysBadgeClass(asCert(row))">
            {{ formatCertDaysRemaining(asCert(row).days_remaining) }}
          </span>
          <span class="sub-copy font-mono">
            {{ asCert(row).not_after ? formatUtcTimestamp(asCert(row).not_after) : '--' }}
          </span>
        </div>
      </template>

      <template #cell-status="{ row }">
        <StatusDot
          :status="asCert(row).status"
          :variant="certStatusTone(asCert(row).status)"
          :label="certStatusLabel(asCert(row).status)"
        />
      </template>

      <template #cell-actions="{ row }">
        <div class="row-actions">
          <button
            v-if="canMutate && asCert(row).source_kind === 'endpoint'"
            type="button"
            class="btn btn-danger btn-xs"
            :data-testid="`cert-remove-endpoint-${asCert(row).source_id}`"
            :disabled="busyEndpointId === asCert(row).source_id"
            @click="handleRemoveEndpoint(asCert(row))"
          >
            Remove
          </button>
          <span v-else class="sub-copy">Managed</span>
        </div>
      </template>

      <template #mobile-card="{ row }">
        <div class="m-head">
          <span class="font-semibold m-title">{{ asCert(row).label }}</span>
          <StatusDot
            :status="asCert(row).status"
            :variant="certStatusTone(asCert(row).status)"
            :label="certStatusLabel(asCert(row).status)"
          />
        </div>
        <div class="m-meta font-mono">
          <span class="badge" :class="sourceBadgeClass(asCert(row).source_kind)">
            {{ certSourceKindLabel(asCert(row).source_kind) }}
          </span>
          <span class="badge" :class="daysBadgeClass(asCert(row))">
            {{ formatCertDaysRemaining(asCert(row).days_remaining) }}
          </span>
          <span v-if="asCert(row).last_checked_at">
            checked {{ formatRelativeTime(asCert(row).last_checked_at) }}
          </span>
        </div>
        <div v-if="asCert(row).url || asCert(row).subject" class="sub-copy font-mono">
          {{ asCert(row).url ?? asCert(row).subject }}
        </div>
        <div v-if="asCert(row).last_error" class="err-sub-copy">
          {{ asCert(row).last_error }}
        </div>
        <div v-if="canMutate && asCert(row).source_kind === 'endpoint'" class="row-actions mobile-actions m-actions">
          <button
            type="button"
            class="btn btn-danger btn-xs"
            :disabled="busyEndpointId === asCert(row).source_id"
            @click="handleRemoveEndpoint(asCert(row))"
          >
            Remove
          </button>
        </div>
      </template>
    </OperationalTable>

    <AddCertEndpointModal
      :open="addModalOpen"
      @close="addModalOpen = false"
      @created="actionNotice = `Added endpoint '${$event.name}'.`; void loadRadar()"
    />
  </div>
</template>

<style scoped>
.radar-stack { display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.notice-banner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 12px 16px;
  border-radius: var(--rounded-lg);
  background-color: var(--color-status-online-bg);
  border: 1px solid var(--color-border-subtle);
  box-shadow: var(--shadow-card-specular);
  font-size: var(--text-caption);
}
.err-copy { flex: 1; }
.filter-sel { width: auto; min-width: 132px; max-width: 100%; }
.serial-copy-wrap { display: inline-flex; align-items: center; gap: 8px; }
.cell-col { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
.sub-primary { font-size: var(--text-caption); color: var(--text-primary); overflow-wrap: anywhere; }
.sub-copy { font-size: 11px; color: var(--text-muted); overflow-wrap: anywhere; }
.err-sub-copy { font-size: 11px; color: var(--color-status-offline); overflow-wrap: anywhere; }
.row-actions { display: inline-flex; align-items: center; justify-content: flex-end; gap: 8px; flex-wrap: wrap; }
.m-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; min-width: 0; }
.m-title { min-width: 0; overflow-wrap: anywhere; }
.m-meta { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 12px; font-size: var(--text-caption); color: var(--text-secondary); min-width: 0; }
.m-actions { justify-content: flex-start; }
</style>
