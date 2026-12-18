<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import { isFourEyesApprovalRequiredError } from '@/api/approvals';
import {
  DRIFT_DIFF_CATEGORY,
  DRIFT_DIFF_SEVERITY,
  acceptDriftBaseline,
  checkDrift,
  classifyDriftDiffPath,
  deleteDriftBaseline,
  extractHidsBaselineSummary,
  listDriftBaselines,
  parseDriftDiffEntries,
  type DriftBaselineDto,
  type DriftTargetKind,
  type HidsBaselineSummary,
} from '@/api/devsecops';
import {
  listClusters,
  listHosts,
  type ClusterSummaryDto,
  type HostSummaryDto,
} from '@/api/hosts';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CompactSummaryStrip, { type SummaryStripItem } from '@/components/common/CompactSummaryStrip.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import DriftDiffDrawer from '@/components/hosts/DriftDiffDrawer.vue';
import {
  driftStatusLabel,
  driftStatusTone,
  driftTargetKindLabel,
  formatRelativeTime,
  isAbortError,
  truncateDigest,
} from '@/utils/format';
import { PAGE_SELECT_UI } from '@/utils/selectUi';

const pageSelectUi = { ...PAGE_SELECT_UI };

const props = withDefaults(
  defineProps<{
    hosts?: HostSummaryDto[];
    clusters?: ClusterSummaryDto[];
    isAdmin?: boolean;
    isOperatorOrHigher?: boolean;
    requireFourEyes?: boolean;
    workspaceId?: string;
  }>(),
  {
    hosts: undefined,
    clusters: undefined,
    isAdmin: undefined,
    isOperatorOrHigher: undefined,
    requireFourEyes: false,
    workspaceId: undefined,
  },
);

const app = useAppStore();
const auth = useAuthStore();

const canAdmin = computed(() => props.isAdmin ?? auth.isAdmin);
const canOperate = computed(() => props.isOperatorOrHigher ?? auth.isOperatorOrHigher);
const activeWorkspaceId = computed(() => props.workspaceId ?? auth.workspaceId);

const fallbackHosts = ref<HostSummaryDto[]>([]);
const fallbackClusters = ref<ClusterSummaryDto[]>([]);
const effectiveHosts = computed(() => props.hosts ?? fallbackHosts.value);
const effectiveK8sClusters = computed(() =>
  (props.clusters ?? fallbackClusters.value).filter((c) => c.kind === 'kubernetes'),
);

const baselines = ref<DriftBaselineDto[]>([]);
const loading = ref(true);
const checking = ref(false);
const busyId = ref<string | null>(null);
const errorMessage = ref<string | null>(null);
const actionNotice = ref<string | null>(null);

const captureKind = ref<DriftTargetKind>('node');
const captureTargetId = ref('');
const search = ref('');
const kindFilter = ref<'all' | 'node' | 'cluster'>('all');
const statusFilter = ref<'all' | 'in_sync' | 'drifted' | 'pending' | 'error'>('all');

const inspectTarget = ref<DriftBaselineDto | null>(null);
const drawerFourEyesPrompt = ref(false);
const drawerInitialError = ref<string | null>(null);

let controller: AbortController | null = null;
let loadEpoch = 0;
let awaitingStepUp = false;

const asBaseline = (row: Record<string, unknown>): DriftBaselineDto =>
  row as unknown as DriftBaselineDto;

const columns: TableColumn[] = [
  { key: 'target', label: 'Target' },
  { key: 'status', label: 'Status' },
  { key: 'baseline_sha', label: 'Baseline SHA-256', mono: true },
  { key: 'observed_sha', label: 'Observed SHA-256', mono: true },
  { key: 'checked', label: 'Checked', mono: true },
  { key: 'actions', label: 'Actions', align: 'right' },
];

const targetChoices = computed<{ id: string; label: string }[]>(() => {
  if (captureKind.value === 'node') {
    return effectiveHosts.value.map((h) => ({
      id: h.id,
      label: `${h.hostname} (${h.status})`,
    }));
  }
  return effectiveK8sClusters.value.map((c) => ({
    id: c.id,
    label: `${c.name} (${c.status})`,
  }));
});

watch(
  [captureKind, targetChoices],
  () => {
    const valid = targetChoices.value.some((t) => t.id === captureTargetId.value);
    if (!valid) {
      captureTargetId.value = targetChoices.value[0]?.id ?? '';
    }
  },
  { immediate: true },
);

const DRIFT_STATUS = {
  IN_SYNC: 'in_sync',
  DRIFTED: 'drifted',
  ERROR: 'error',
} as const;

const FILTER_ALL = 'all' as const;

const summaryItems = computed<SummaryStripItem[]>(() => {
  const total = baselines.value.length;
  const inSync = baselines.value.filter((b) => b.drift_status === DRIFT_STATUS.IN_SYNC).length;
  const drifted = baselines.value.filter((b) => b.drift_status === DRIFT_STATUS.DRIFTED).length;
  const errors = baselines.value.filter((b) => b.drift_status === DRIFT_STATUS.ERROR).length;
  return [
    {
      key: 'total',
      label: 'Baselines',
      value: total,
      tone: 'neutral',
      icon: 'lucide:shield-check',
    },
    {
      key: 'in_sync',
      label: 'In Sync',
      value: inSync,
      tone: inSync > 0 ? 'success' : 'neutral',
      icon: 'check-circle',
      ratio: total > 0 ? Math.round((inSync / total) * 100) : null,
      ratioTone: 'emerald',
    },
    {
      key: 'drifted',
      label: 'Drifted',
      value: drifted,
      tone: drifted > 0 ? 'warning' : 'neutral',
      pill: drifted > 0,
      icon: 'alert-triangle',
    },
    {
      key: 'errors',
      label: 'Errors',
      value: errors,
      tone: errors > 0 ? 'danger' : 'neutral',
      pill: errors > 0,
      icon: 'alert-circle',
    },
  ];
});

const filteredBaselines = computed(() => {
  const q = search.value.trim().toLowerCase();
  return baselines.value.filter((b) => {
    if (kindFilter.value !== 'all' && b.target_kind !== kindFilter.value) return false;
    if (statusFilter.value !== 'all' && b.drift_status !== statusFilter.value) return false;
    if (!q) return true;
    return (
      b.target_name.toLowerCase().includes(q) ||
      b.baseline_sha256.toLowerCase().includes(q) ||
      (b.last_observed_sha256 ?? '').toLowerCase().includes(q)
    );
  });
});

function canAcceptRow(b: DriftBaselineDto): boolean {
  return Boolean(b.last_observed_sha256) && b.drift_status !== 'in_sync';
}

function diffCount(b: DriftBaselineDto): number {
  return parseDriftDiffEntries(b.last_diff_json).length;
}

function hidsSummaryFor(b: DriftBaselineDto): HidsBaselineSummary {
  return extractHidsBaselineSummary(b.last_observed_json ?? b.baseline_json);
}

function hasCriticalHidsDiff(b: DriftBaselineDto): boolean {
  return parseDriftDiffEntries(b.last_diff_json).some(
    (entry) => classifyDriftDiffPath(entry.path).severity === DRIFT_DIFF_SEVERITY.CRITICAL,
  );
}

function hasFimDiff(b: DriftBaselineDto): boolean {
  return parseDriftDiffEntries(b.last_diff_json).some(
    (entry) => classifyDriftDiffPath(entry.path).category === DRIFT_DIFF_CATEGORY.FIM_TAMPER,
  );
}

async function loadDrift(): Promise<void> {
  controller?.abort();
  const reqCtrl = new AbortController();
  controller = reqCtrl;
  const epoch = ++loadEpoch;
  const wsAtStart = activeWorkspaceId.value;
  loading.value = true;
  errorMessage.value = null;

  try {
    const needHosts = props.hosts === undefined;
    const needClusters = props.clusters === undefined;
    const [driftRes, hRes, cRes] = await Promise.all([
      listDriftBaselines(reqCtrl.signal),
      needHosts ? listHosts({ limit: 100 }, reqCtrl.signal).catch(() => null) : Promise.resolve(null),
      needClusters ? listClusters(100, reqCtrl.signal).catch(() => null) : Promise.resolve(null),
    ]);
    if (epoch !== loadEpoch || reqCtrl.signal.aborted || activeWorkspaceId.value !== wsAtStart) {
      return;
    }
    baselines.value = Array.isArray(driftRes.data?.items) ? driftRes.data.items : [];
    if (hRes?.data) fallbackHosts.value = hRes.data;
    if (cRes?.data) fallbackClusters.value = cRes.data;
    if (inspectTarget.value) {
      inspectTarget.value =
        baselines.value.find((b) => b.id === inspectTarget.value?.id) ?? null;
    }
  } catch (err) {
    if (isAbortError(err) || epoch !== loadEpoch) return;
    errorMessage.value =
      err instanceof Error ? err.message : 'Failed to load configuration drift baselines.';
  } finally {
    if (epoch === loadEpoch) {
      loading.value = false;
    }
  }
}

async function handleCheckDrift(): Promise<void> {
  if (!canOperate.value || !captureTargetId.value || checking.value) return;
  checking.value = true;
  errorMessage.value = null;
  try {
    const res = await checkDrift({
      target_kind: captureKind.value,
      target_id: captureTargetId.value,
    });
    const updated = res.data;
    const exists = baselines.value.some((b) => b.id === updated.id);
    baselines.value = exists
      ? baselines.value.map((b) => (b.id === updated.id ? updated : b))
      : [updated, ...baselines.value];
    actionNotice.value = `Captured baseline check for ${updated.target_name} (${driftStatusLabel(updated.drift_status)}).`;
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to check configuration drift.';
  } finally {
    checking.value = false;
  }
}

function openDiffDrawer(b: DriftBaselineDto, fourEyes = false, initialErr: string | null = null): void {
  drawerFourEyesPrompt.value = fourEyes;
  drawerInitialError.value = initialErr;
  inspectTarget.value = b;
}

async function handleAcceptRow(b: DriftBaselineDto): Promise<void> {
  if (!canAdmin.value || !b.last_observed_sha256 || busyId.value === b.id) return;
  busyId.value = b.id;
  errorMessage.value = null;

  try {
    awaitingStepUp = true;
    let stepUpToken: string | null = null;
    try {
      stepUpToken = await app.requestStepUp({
        actionSummary: `Accept Drift Baseline (${b.target_name})`,
        resourceId: b.id,
        action: 'drift.accept_baseline',
        targetId: b.id,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stepUpToken) return;

    const res = await acceptDriftBaseline(
      b.id,
      { expected_observed_sha256: b.last_observed_sha256 },
      stepUpToken,
    );
    handleBaselineAccepted(res.data);
  } catch (err) {
    if (isFourEyesApprovalRequiredError(err)) {
      const msg = err instanceof Error ? err.message : '4-eyes approval required.';
      openDiffDrawer(b, true, msg);
      return;
    }
    errorMessage.value = err instanceof Error ? err.message : 'Failed to accept drift baseline.';
  } finally {
    busyId.value = null;
  }
}

function handleBaselineAccepted(updated: DriftBaselineDto): void {
  baselines.value = baselines.value.map((b) => (b.id === updated.id ? updated : b));
  if (inspectTarget.value?.id === updated.id) {
    inspectTarget.value = updated;
  }
  actionNotice.value = `Promoted observed state as approved baseline for "${updated.target_name}".`;
}

async function handleDeleteRow(b: DriftBaselineDto): Promise<void> {
  if (!canOperate.value || busyId.value === b.id) return;
  busyId.value = b.id;
  errorMessage.value = null;
  try {
    await deleteDriftBaseline(b.id);
    baselines.value = baselines.value.filter((item) => item.id !== b.id);
    if (inspectTarget.value?.id === b.id) inspectTarget.value = null;
    actionNotice.value = `Removed baseline for "${b.target_name}".`;
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to delete drift baseline.';
  } finally {
    busyId.value = null;
  }
}

function clearFilters(): void {
  search.value = '';
  kindFilter.value = 'all';
  statusFilter.value = 'all';
}

watch(
  activeWorkspaceId,
  (nextWs, prevWs) => {
    if (!nextWs || nextWs === prevWs) return;
    loadEpoch += 1;
    controller?.abort();
    if (awaitingStepUp) {
      awaitingStepUp = false;
      app.cancelStepUp();
    }
    baselines.value = [];
    fallbackHosts.value = [];
    fallbackClusters.value = [];
    inspectTarget.value = null;
    errorMessage.value = null;
    actionNotice.value = null;
    void loadDrift();
  },
);

onMounted(() => void loadDrift());
onUnmounted(() => {
  loadEpoch += 1;
  controller?.abort();
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
});

defineExpose({ loadDrift });
</script>

<template>
  <div class="drift-stack">
    <div v-if="actionNotice" class="notice-banner" role="status">
      <span>{{ actionNotice }}</span>
      <button type="button" class="btn btn-ghost btn-xs" @click="actionNotice = null">Dismiss</button>
    </div>

    <div v-if="errorMessage" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="16" />
      <span class="err-copy">{{ errorMessage }}</span>
      <button type="button" class="btn btn-secondary btn-xs" @click="loadDrift">Retry</button>
    </div>

    <CompactSummaryStrip :items="summaryItems" />

    <div v-if="canOperate" class="card capture-bar">
      <div class="capture-fields">
        <div class="capture-field">
          <span class="field-label">Target Kind</span>
          <USelectMenu
            :id="'drift-capture-kind'"
            v-model="captureKind"
            :items="[
              { value: 'node', label: 'Linux / Agent Node' },
              { value: 'cluster', label: 'Kubernetes Cluster' },
            ]"
            value-key="value"
            label-key="label"
            :search-input="false"
            size="sm"
            color="neutral"
            variant="outline"
            aria-label="Drift target kind"
            :disabled="checking"
            :ui="{
              ...PAGE_SELECT_UI,
              base: `${PAGE_SELECT_UI.base} min-w-[165px] max-md:h-11 max-md:min-h-11`,
            }"
          />
        </div>

        <div class="capture-field capture-target">
          <span class="field-label">Target</span>
          <USelectMenu
            :id="'drift-capture-target'"
            v-model="captureTargetId"
            :items="targetChoices.map((t) => ({ value: t.id, label: t.label }))"
            value-key="value"
            label-key="label"
            :search-input="targetChoices.length > 5"
            size="sm"
            color="neutral"
            variant="outline"
            :placeholder="captureKind === 'node' ? 'No nodes enrolled' : 'No Kubernetes clusters registered'"
            aria-label="Drift target selector"
            :disabled="checking || targetChoices.length === 0"
            :ui="{
              ...PAGE_SELECT_UI,
              base: `${PAGE_SELECT_UI.base} w-full max-md:h-11 max-md:min-h-11`,
              content: 'z-[60] min-w-[220px] bg-[var(--bg-elevated)] border border-[var(--color-border-strong)] shadow-[var(--shadow-elevated)]',
            }"
          />
        </div>
      </div>

      <button
        type="button"
        class="btn btn-primary btn-sm"
        data-testid="drift-check-btn"
        :disabled="checking || !captureTargetId"
        @click="handleCheckDrift"
      >
        <span v-if="checking" class="spinner" aria-hidden="true" />
        <BaseIcon v-else name="activity" :size="14" />
        <span>{{ checking ? 'Checking...' : 'Capture / Check Drift' }}</span>
      </button>
    </div>

    <FilterToolbar
      v-model:search="search"
      search-placeholder="Search baselines by target name or SHA-256..."
    >
      <template #filters>
        <USelectMenu
          v-model="kindFilter"
          :items="[
            { value: 'all', label: 'All Targets' },
            { value: 'node', label: 'Nodes' },
            { value: 'cluster', label: 'Clusters' },
          ]"
          value-key="value"
          label-key="label"
          :search-input="false"
          size="sm"
          color="neutral"
          variant="outline"
          aria-label="Drift target kind filter"
          :ui="pageSelectUi"
        />
        <USelectMenu
          v-model="statusFilter"
          :items="[
            { value: 'all', label: 'All Statuses' },
            { value: 'in_sync', label: 'In Sync' },
            { value: 'drifted', label: 'Drifted' },
            { value: 'pending', label: 'Pending' },
            { value: 'error', label: 'Error' },
          ]"
          value-key="value"
          label-key="label"
          :search-input="false"
          size="sm"
          color="neutral"
          variant="outline"
          aria-label="Drift status filter"
          :ui="pageSelectUi"
        />
      </template>
      <template #actions>
        <button
          type="button"
          class="btn btn-secondary btn-sm"
          :disabled="loading"
          @click="loadDrift"
        >
          <BaseIcon name="refresh" :size="14" />
          <span>Refresh</span>
        </button>
      </template>
    </FilterToolbar>

    <OperationalTable
      :columns="columns"
      :rows="(filteredBaselines as unknown as Record<string, unknown>[])"
      :loading="loading"
      :error="errorMessage"
      empty-title="No configuration drift baselines"
      empty-description="Capture a baseline from a node or cluster."
      @retry="loadDrift"
    >
      <template #empty>
        <EmptyState
          icon="lucide:shield-check"
          title="No configuration drift baselines"
          description="Capture a baseline from a node or cluster."
        >
          <template v-if="search || kindFilter !== FILTER_ALL || statusFilter !== FILTER_ALL" #actions>
            <button
              type="button"
              class="btn btn-secondary btn-sm"
              @click="clearFilters"
            >
              Clear Filters
            </button>
          </template>
        </EmptyState>
      </template>

      <template #cell-target="{ row }">
        <div class="cell-col">
          <span class="font-semibold">{{ asBaseline(row).target_name }}</span>
          <span class="sub-copy font-mono">{{ driftTargetKindLabel(asBaseline(row).target_kind) }}</span>
          <div
            v-if="hidsSummaryFor(asBaseline(row)).hasAny"
            class="hids-chip-row font-mono"
            data-testid="drift-hids-chips"
          >
            <span
              v-if="hidsSummaryFor(asBaseline(row)).fimFileCount !== null"
              class="badge"
              :class="hasFimDiff(asBaseline(row)) ? 'badge-rose' : 'badge-sky'"
            >
              FIM Files: {{ hidsSummaryFor(asBaseline(row)).fimFileCount }}
            </span>
            <span
              v-if="hidsSummaryFor(asBaseline(row)).wildcardListenerCount !== null"
              class="badge"
              :class="(hidsSummaryFor(asBaseline(row)).wildcardListenerCount ?? 0) > 0 ? 'badge-rose' : 'badge-emerald'"
            >
              Wildcard Listeners: {{ hidsSummaryFor(asBaseline(row)).wildcardListenerCount }}
            </span>
            <span
              v-if="hidsSummaryFor(asBaseline(row)).privilegedContainerCount !== null"
              class="badge"
              :class="(hidsSummaryFor(asBaseline(row)).privilegedContainerCount ?? 0) > 0 ? 'badge-rose' : 'badge-emerald'"
            >
              Privileged Containers: {{ hidsSummaryFor(asBaseline(row)).privilegedContainerCount }}
            </span>
          </div>
        </div>
      </template>

      <template #cell-status="{ row }">
        <div class="status-cell">
          <StatusDot
            :status="asBaseline(row).drift_status"
            :variant="driftStatusTone(asBaseline(row).drift_status)"
            :label="driftStatusLabel(asBaseline(row).drift_status)"
          />
          <span
            v-if="hasCriticalHidsDiff(asBaseline(row))"
            class="badge badge-rose font-mono"
          >
            Critical HIDS
          </span>
          <span v-if="diffCount(asBaseline(row)) > 0" class="badge badge-amber font-mono">
            {{ diffCount(asBaseline(row)) }} diffs
          </span>
        </div>
      </template>

      <template #cell-baseline_sha="{ row }">
        <span :title="asBaseline(row).baseline_sha256">
          {{ truncateDigest(asBaseline(row).baseline_sha256, 12) }}
        </span>
      </template>

      <template #cell-observed_sha="{ row }">
        <span :title="asBaseline(row).last_observed_sha256 ?? undefined">
          {{ truncateDigest(asBaseline(row).last_observed_sha256, 12) }}
        </span>
      </template>

      <template #cell-checked="{ row }">
        {{ formatRelativeTime(asBaseline(row).checked_at) }}
      </template>

      <template #cell-actions="{ row }">
        <div class="row-actions">
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            :data-testid="`drift-inspect-${asBaseline(row).id}`"
            @click="openDiffDrawer(asBaseline(row))"
          >
            Inspect Diff
          </button>
          <button
            v-if="canAdmin && canAcceptRow(asBaseline(row))"
            type="button"
            class="btn btn-secondary btn-xs"
            :data-testid="`drift-accept-${asBaseline(row).id}`"
            :disabled="busyId === asBaseline(row).id"
            @click="handleAcceptRow(asBaseline(row))"
          >
            Accept Baseline
          </button>
          <button
            v-if="canOperate"
            type="button"
            class="btn btn-danger btn-xs"
            :data-testid="`drift-delete-${asBaseline(row).id}`"
            :disabled="busyId === asBaseline(row).id"
            @click="handleDeleteRow(asBaseline(row))"
          >
            Remove
          </button>
        </div>
      </template>

      <template #mobile-card="{ row }">
        <div class="m-head">
          <span class="font-semibold m-title">{{ asBaseline(row).target_name }}</span>
          <StatusDot
            :status="asBaseline(row).drift_status"
            :variant="driftStatusTone(asBaseline(row).drift_status)"
            :label="driftStatusLabel(asBaseline(row).drift_status)"
          />
        </div>
        <div class="m-meta font-mono">
          <span>{{ driftTargetKindLabel(asBaseline(row).target_kind) }}</span>
          <span>base {{ truncateDigest(asBaseline(row).baseline_sha256, 10) }}</span>
          <span>obs {{ truncateDigest(asBaseline(row).last_observed_sha256, 10) }}</span>
        </div>
        <div
          v-if="hidsSummaryFor(asBaseline(row)).hasAny"
          class="hids-chip-row font-mono"
        >
          <span
            v-if="hidsSummaryFor(asBaseline(row)).fimFileCount !== null"
            class="badge"
            :class="hasFimDiff(asBaseline(row)) ? 'badge-rose' : 'badge-sky'"
          >
            FIM Files: {{ hidsSummaryFor(asBaseline(row)).fimFileCount }}
          </span>
          <span
            v-if="hidsSummaryFor(asBaseline(row)).wildcardListenerCount !== null"
            class="badge"
            :class="(hidsSummaryFor(asBaseline(row)).wildcardListenerCount ?? 0) > 0 ? 'badge-rose' : 'badge-emerald'"
          >
            Wildcard Listeners: {{ hidsSummaryFor(asBaseline(row)).wildcardListenerCount }}
          </span>
          <span
            v-if="hidsSummaryFor(asBaseline(row)).privilegedContainerCount !== null"
            class="badge"
            :class="(hidsSummaryFor(asBaseline(row)).privilegedContainerCount ?? 0) > 0 ? 'badge-rose' : 'badge-emerald'"
          >
            Privileged Containers: {{ hidsSummaryFor(asBaseline(row)).privilegedContainerCount }}
          </span>
        </div>
        <div class="row-actions m-actions">
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            @click="openDiffDrawer(asBaseline(row))"
          >
            Inspect Diff
          </button>
          <button
            v-if="canAdmin && canAcceptRow(asBaseline(row))"
            type="button"
            class="btn btn-secondary btn-xs"
            :disabled="busyId === asBaseline(row).id"
            @click="handleAcceptRow(asBaseline(row))"
          >
            Accept Baseline
          </button>
        </div>
      </template>
    </OperationalTable>

    <DriftDiffDrawer
      :open="Boolean(inspectTarget)"
      :baseline="inspectTarget"
      :is-admin="canAdmin"
      :require-four-eyes="requireFourEyes"
      :four-eyes-prompt="drawerFourEyesPrompt"
      :initial-error="drawerInitialError"
      @close="inspectTarget = null; drawerFourEyesPrompt = false; drawerInitialError = null"
      @accepted="handleBaselineAccepted"
    />
  </div>
</template>

<style scoped>
.drift-stack { display: flex; flex-direction: column; gap: 12px; min-width: 0; }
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
.err-copy { flex: 1; }
.capture-bar {
  padding: 12px 16px;
  border-radius: var(--rounded-xl);
  background-color: var(--surface-2);
  box-shadow: var(--shadow-card-specular);
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  min-width: 0;
}
.capture-fields { display: flex; align-items: flex-end; gap: 12px; flex: 1; min-width: 0; flex-wrap: wrap; }
.capture-field { display: flex; flex-direction: column; gap: 8px; }
.capture-target { flex: 1; min-width: 200px; }
.filter-sel { width: auto; min-width: 132px; max-width: 100%; }
.cell-col { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
.hids-chip-row { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; margin-top: 2px; }
.sub-copy { font-size: 11px; color: var(--text-muted); overflow-wrap: anywhere; }
.status-cell { display: inline-flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.row-actions { display: inline-flex; align-items: center; justify-content: flex-end; gap: 8px; flex-wrap: wrap; }
.m-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; min-width: 0; }
.m-title { min-width: 0; overflow-wrap: anywhere; }
.m-meta { display: flex; flex-wrap: wrap; gap: 8px 12px; font-size: var(--text-caption); color: var(--text-secondary); min-width: 0; }
.m-actions { justify-content: flex-start; }

@media (max-width: 767.98px) {
  .capture-target { min-width: 0; flex-basis: 100%; }
}
</style>
