<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import {
  fetchHostSystemdUnits,
  type HostSummaryDto,
  type SystemdUnitSummaryDto,
  type SystemdUnitsSnapshot,
} from '@/api/hosts';
import {
  RESCUE_MODAL_TARGET,
  SYSTEMD_ACTION,
  buildHostJournalStreamUrl,
  getHostJournal,
  type HostJournalResponse,
  type RescueModalTarget,
  type SystemdAction,
} from '@/api/k8sRescue';
import { useSseStream } from '@/composables/useSseStream';
import { useAuthStore } from '@/stores/authStore';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import LiveStreamTerminal from '@/components/common/LiveStreamTerminal.vue';
import { formatUtcTimestamp, isAbortError, runtimeLabel, splitRedactedSegments } from '@/utils/format';

const UNIT_FILTER = {
  ALL: 'all',
  ACTIVE: 'active',
  FAILED: 'failed',
} as const;

type UnitFilter = (typeof UNIT_FILTER)[keyof typeof UNIT_FILTER];

const UNIT_ACTIVE_STATE = {
  ACTIVE: 'active',
  FAILED: 'failed',
} as const;

const JOURNAL_LINES = 100;

const props = defineProps<{
  open: boolean;
  host: HostSummaryDto | null;
  isAdmin: boolean;
  isOperatorOrHigher: boolean;
}>();

const emit = defineEmits<{
  close: [];
  remediate: [target: RescueModalTarget];
}>();

const auth = useAuthStore();
const filterMode = ref<UnitFilter>(UNIT_FILTER.ALL);
const search = ref('');
const loading = ref(false);
const errorMessage = ref<string | null>(null);
const snapshot = ref<SystemdUnitsSnapshot | null>(null);

const journalUnit = ref<string | null>(null);
const journalLoading = ref(false);
const journalError = ref<string | null>(null);
const journalData = ref<HostJournalResponse | null>(null);
const journalFollowing = ref(false);
const journalSse = useSseStream();

let unitsController: AbortController | null = null;
let journalController: AbortController | null = null;
let unitsEpoch = 0;
let journalEpoch = 0;

function stopJournalFollow(): void {
  journalFollowing.value = false;
  journalSse.stop();
}

function abortAll(): void {
  unitsEpoch += 1;
  journalEpoch += 1;
  unitsController?.abort();
  journalController?.abort();
  unitsController = null;
  journalController = null;
  stopJournalFollow();
  loading.value = false;
  journalLoading.value = false;
}

const activeCount = computed(() =>
  (snapshot.value?.units ?? []).filter((u) => u.active_state.toLowerCase() === UNIT_ACTIVE_STATE.ACTIVE).length,
);

const failedCount = computed(() =>
  (snapshot.value?.units ?? []).filter((u) => u.active_state.toLowerCase() === UNIT_ACTIVE_STATE.FAILED).length,
);

const filteredUnits = computed<SystemdUnitSummaryDto[]>(() => {
  const list = snapshot.value?.units ?? [];
  const q = search.value.trim().toLowerCase();
  return list.filter((u) => {
    const st = u.active_state.toLowerCase();
    if (filterMode.value === UNIT_FILTER.ACTIVE && st !== UNIT_ACTIVE_STATE.ACTIVE) return false;
    if (filterMode.value === UNIT_FILTER.FAILED && st !== UNIT_ACTIVE_STATE.FAILED) return false;
    if (!q) return true;
    return u.unit.toLowerCase().includes(q) || u.description.toLowerCase().includes(q);
  });
});

function unitTone(activeState: string): 'online' | 'offline' | 'warning' {
  const lower = activeState.toLowerCase();
  if (lower === UNIT_ACTIVE_STATE.ACTIVE) return 'online';
  if (lower === UNIT_ACTIVE_STATE.FAILED) return 'offline';
  return 'warning';
}

function canMutateUnit(u: SystemdUnitSummaryDto): boolean {
  return props.isAdmin && !u.denied && u.mutation_allowed;
}

function mutationDisabledReason(u: SystemdUnitSummaryDto): string | undefined {
  if (u.denied) return 'Permanently protected system unit (denylisted)';
  if (!props.isAdmin) return 'Admin role required for systemd mutations';
  if (!u.mutation_allowed) return 'Requires a signed systemd_mutate capability lease on this node';
  return undefined;
}

async function loadUnits(force = false): Promise<void> {
  if (!props.open || !props.host) return;
  if (loading.value && !force) return;
  unitsEpoch += 1;
  const myEpoch = unitsEpoch;
  unitsController?.abort();
  unitsController = null;
  if (!props.host.tunnel_connected) {
    loading.value = false;
    snapshot.value = null;
    errorMessage.value = 'Agent tunnel is disconnected — systemd inspection requires a connected agent.';
    return;
  }
  const ctrl = new AbortController();
  unitsController = ctrl;
  const targetId = props.host.id;
  loading.value = true;
  errorMessage.value = null;

  try {
    const res = await fetchHostSystemdUnits(targetId, { limit: 300, signal: ctrl.signal });
    if (myEpoch !== unitsEpoch || ctrl.signal.aborted || props.host?.id !== targetId) return;
    snapshot.value = res.data;
  } catch (err) {
    if (isAbortError(err) || myEpoch !== unitsEpoch) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to list Linux systemd services.';
  } finally {
    if (myEpoch === unitsEpoch) loading.value = false;
  }
}

async function openJournal(unitName: string): Promise<void> {
  if (!props.host || !props.host.tunnel_connected) return;
  stopJournalFollow();
  journalSse.reset();
  journalUnit.value = unitName;
  journalData.value = null;
  journalError.value = null;
  journalEpoch += 1;
  const myEpoch = journalEpoch;
  journalController?.abort();
  const ctrl = new AbortController();
  journalController = ctrl;
  const targetId = props.host.id;
  journalLoading.value = true;

  try {
    const res = await getHostJournal(targetId, unitName, JOURNAL_LINES, ctrl.signal);
    if (myEpoch !== journalEpoch || ctrl.signal.aborted || props.host?.id !== targetId) return;
    journalData.value = res.data;
  } catch (err) {
    if (isAbortError(err) || myEpoch !== journalEpoch) return;
    journalError.value = err instanceof Error ? err.message : `Failed to load journal for ${unitName}.`;
  } finally {
    if (myEpoch === journalEpoch) journalLoading.value = false;
  }
}

function toggleJournalFollow(): void {
  if (!props.host || !props.host.tunnel_connected || !journalUnit.value) return;
  if (journalFollowing.value) {
    stopJournalFollow();
    return;
  }
  journalFollowing.value = true;
  void journalSse
    .start({
      url: buildHostJournalStreamUrl(props.host.id, journalUnit.value, JOURNAL_LINES, true),
    })
    .finally(() => {
      if (!journalSse.isStreaming.value) {
        journalFollowing.value = false;
      }
    });
}

function closeJournal(): void {
  stopJournalFollow();
  journalSse.reset();
  journalUnit.value = null;
  journalData.value = null;
  journalError.value = null;
}

function triggerSystemdAction(u: SystemdUnitSummaryDto, action: SystemdAction): void {
  if (!canMutateUnit(u)) return;
  const verb = action.charAt(0).toUpperCase() + action.slice(1);
  emit('remediate', {
    kind: RESCUE_MODAL_TARGET.SYSTEMD,
    unit: u.unit,
    action,
    label: `${verb} ${u.unit}`,
    description:
      action === SYSTEMD_ACTION.STOP
        ? `Stop Linux systemd service ${u.unit} under mandatory 4-Eyes peer approval + Step-Up TOTP.`
        : `Execute guarded systemctl ${action} on ${u.unit} under Step-Up TOTP.`,
    requiresFourEyes: action === SYSTEMD_ACTION.STOP,
  });
}

watch(
  [() => props.open, () => props.host?.id ?? null],
  ([isOpen]) => {
    if (isOpen && props.host) {
      filterMode.value = UNIT_FILTER.ALL;
      search.value = '';
      snapshot.value = null;
      errorMessage.value = null;
      journalUnit.value = null;
      journalData.value = null;
      journalError.value = null;
      void loadUnits(true);
    } else {
      abortAll();
      loading.value = false;
    }
  },
  { immediate: true },
);

watch(
  () => auth.workspaceId,
  () => {
    abortAll();
    snapshot.value = null;
  },
);

onUnmounted(() => {
  abortAll();
});
</script>

<template>
  <SlideOverDrawer
    :open="open"
    :title="host ? `Systemd Services · ${host.hostname}` : 'Systemd Services'"
    :subtitle="host ? `${runtimeLabel(host.runtime_kind)} · Live service manager` : undefined"
    width="min(860px, 100vw)"
    @close="emit('close')"
  >
    <template #header-extra>
      <button
        type="button"
        class="btn btn-secondary btn-sm"
        data-testid="systemd-refresh-btn"
        :disabled="loading"
        @click="loadUnits()"
      >
        <span v-if="loading" class="spinner" aria-hidden="true" />
        <BaseIcon v-else name="refresh" :size="13" />
        <span>Refresh</span>
      </button>
    </template>

    <div class="sys-stack" data-testid="host-systemd-drawer">
      <div class="sys-toolbar">
        <div class="segmented-control" role="group" aria-label="Filter systemd unit state">
          <button
            type="button"
            class="segmented-btn"
            :class="{ 'is-active': filterMode === UNIT_FILTER.ALL }"
            data-testid="systemd-filter-all"
            @click="filterMode = UNIT_FILTER.ALL"
          >
            All ({{ snapshot?.units.length ?? 0 }})
          </button>
          <button
            type="button"
            class="segmented-btn"
            :class="{ 'is-active': filterMode === UNIT_FILTER.ACTIVE }"
            data-testid="systemd-filter-active"
            @click="filterMode = UNIT_FILTER.ACTIVE"
          >
            Active ({{ activeCount }})
          </button>
          <button
            type="button"
            class="segmented-btn"
            :class="{ 'is-active': filterMode === UNIT_FILTER.FAILED }"
            data-testid="systemd-filter-failed"
            @click="filterMode = UNIT_FILTER.FAILED"
          >
            Failed ({{ failedCount }})
          </button>
        </div>
        <input
          v-model="search"
          type="search"
          class="input input-sm sys-search"
          data-testid="systemd-search-input"
          placeholder="Search service unit or description..."
          aria-label="Search systemd services"
        />
      </div>

      <div v-if="errorMessage" class="alert-banner" role="alert">
        <BaseIcon name="alert-circle" :size="15" />
        <span class="flex-1">{{ errorMessage }}</span>
        <button type="button" class="btn btn-secondary btn-xs" @click="loadUnits()">Retry</button>
      </div>

      <div v-if="journalUnit" class="journal-card" data-testid="systemd-inline-journal">
        <div class="journal-head">
          <span class="font-mono font-semibold text-xs">Journald · {{ journalUnit }} (last {{ JOURNAL_LINES }} lines)</span>
          <div class="journal-actions">
            <button
              type="button"
              class="btn btn-xs"
              :class="journalFollowing ? 'btn-primary' : 'btn-secondary'"
              :aria-pressed="journalFollowing"
              data-testid="systemd-journal-follow-toggle"
              :disabled="!host?.tunnel_connected"
              @click="toggleJournalFollow"
            >
              <BaseIcon :name="journalFollowing ? 'pause' : 'play'" :size="12" />
              <span>{{ journalFollowing ? 'Stop Follow' : 'Follow Live' }}</span>
            </button>
            <CopyButton v-if="!journalFollowing && journalData?.output" :value="journalData.output" size="xs" label="Copy" />
            <button type="button" class="btn btn-ghost btn-xs" @click="closeJournal">Close</button>
          </div>
        </div>
        <LiveStreamTerminal
          v-if="journalFollowing || journalSse.lines.value.length > 0 || Boolean(journalSse.errorMessage.value)"
          :title="`Live Follow · ${journalUnit}`"
          :state="journalSse.state.value"
          :lines="journalSse.lines.value"
          :evicted-lines="journalSse.evictedLines.value"
          :auto-scroll="journalSse.autoScroll.value"
          :error-message="journalSse.errorMessage.value"
          empty-text="Streaming journald entries..."
          max-height-class="sm"
          test-id="systemd-journal-live-terminal"
          @toggle-auto-scroll="journalSse.toggleAutoScroll()"
        />
        <template v-else>
          <div v-if="journalLoading" class="sub-copy">Fetching journald tail...</div>
          <div v-else-if="journalError" class="alert-banner" role="alert">{{ journalError }}</div>
          <pre v-else class="journal-pre font-mono"><template v-for="(seg, idx) in splitRedactedSegments(journalData?.output || 'No recent journal entries')" :key="idx"><span v-if="seg.redacted" class="redacted-chip">[REDACTED]</span><template v-else>{{ seg.text }}</template></template></pre>
        </template>
      </div>

      <div v-if="loading && !snapshot" class="sys-skeleton" aria-busy="true">
        <USkeleton class="h-14 w-full" />
        <USkeleton class="h-14 w-full" />
      </div>

      <EmptyState
        v-else-if="filteredUnits.length === 0"
        compact
        icon="server"
        title="No matching systemd services"
        description="Adjust the status filter or search query to inspect discovered Linux service units."
      />

      <div v-else class="table-scroll-wrapper">
        <table class="operational-table systemd-table">
          <thead>
            <tr>
              <th scope="col" class="col-unit">Service Unit</th>
              <th scope="col" class="col-state">State</th>
              <th scope="col" class="col-load">Load</th>
              <th scope="col" class="col-actions text-right">Actions</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="u in filteredUnits" :key="u.unit">
              <td class="col-unit">
                <div class="unit-cell">
                  <div class="unit-title-row">
                    <span class="font-mono font-semibold unit-name" :title="u.unit">{{ u.unit }}</span>
                    <span v-if="u.denied" class="badge badge-rose" title="Permanently protected unit">
                      <BaseIcon name="lock" :size="11" />
                      <span>Protected</span>
                    </span>
                  </div>
                  <span v-if="u.description" class="sub-copy unit-desc" :title="u.description">{{ u.description }}</span>
                </div>
              </td>
              <td class="col-state">
                <StatusDot :status="u.active_state" :variant="unitTone(u.active_state)" :label="`${u.active_state} (${u.sub_state})`" />
              </td>
              <td class="col-load font-mono text-xs">{{ u.load_state }}</td>
              <td class="col-actions text-right">
                <div class="row-actions">
                  <button
                    type="button"
                    class="btn btn-ghost btn-xs"
                    :data-testid="`systemd-journal-${u.unit}`"
                    :disabled="u.denied"
                    @click="openJournal(u.unit)"
                  >
                    Journal
                  </button>
                  <button
                    type="button"
                    class="btn btn-secondary btn-xs"
                    :data-testid="`systemd-start-${u.unit}`"
                    :disabled="!canMutateUnit(u)"
                    :title="mutationDisabledReason(u)"
                    @click="triggerSystemdAction(u, SYSTEMD_ACTION.START)"
                  >
                    Start
                  </button>
                  <button
                    type="button"
                    class="btn btn-secondary btn-xs"
                    :data-testid="`systemd-restart-${u.unit}`"
                    :disabled="!canMutateUnit(u)"
                    :title="mutationDisabledReason(u)"
                    @click="triggerSystemdAction(u, SYSTEMD_ACTION.RESTART)"
                  >
                    Restart
                  </button>
                  <button
                    type="button"
                    class="btn btn-danger btn-xs"
                    :data-testid="`systemd-stop-${u.unit}`"
                    :disabled="!canMutateUnit(u)"
                    :title="mutationDisabledReason(u)"
                    @click="triggerSystemdAction(u, SYSTEMD_ACTION.STOP)"
                  >
                    Stop
                  </button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <p v-if="snapshot" class="sub-copy font-mono">
        Showing {{ filteredUnits.length }} of {{ snapshot.total_matched }} units · Updated {{ formatUtcTimestamp(snapshot.checked_at) }}
        <span v-if="snapshot.truncated"> (truncated to 300)</span>
      </p>
    </div>
  </SlideOverDrawer>
</template>

<style scoped>
.sys-stack { display: flex; flex-direction: column; gap: 12px; }
.sys-toolbar, .journal-head, .journal-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.sys-toolbar, .journal-head { justify-content: space-between; }
.sys-search { width: min(280px, 100%); }
.sys-skeleton { display: flex; flex-direction: column; gap: 8px; }
.systemd-table { table-layout: fixed; width: 100%; min-width: 740px; }
.systemd-table th, .systemd-table td { padding: 8px 10px; vertical-align: middle; }
.systemd-table .col-unit { width: auto; }
.systemd-table .col-state { width: 164px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.systemd-table .col-load { width: 80px; white-space: nowrap; }
.systemd-table .col-actions { width: 268px; white-space: nowrap; }
.unit-cell { display: flex; flex-direction: column; gap: 2px; min-width: 0; max-width: 100%; }
.unit-title-row { display: flex; align-items: center; gap: 6px; min-width: 0; flex-wrap: nowrap; }
.unit-name { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; min-width: 0; }
.unit-desc { display: block; max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.row-actions { display: inline-flex; align-items: center; justify-content: flex-end; gap: 4px; flex-wrap: nowrap; }
.journal-card { display: flex; flex-direction: column; gap: 8px; padding: 10px 12px; border-radius: var(--rounded-md); background-color: var(--surface-2); border: 1px solid var(--color-border-subtle); }
.journal-pre { margin: 0; padding: 8px 10px; border-radius: var(--rounded-sm); background-color: var(--bg-terminal); border: 1px solid var(--color-border-subtle); font-size: 11px; max-height: 180px; overflow: auto; white-space: pre-wrap; word-break: break-word; }
.redacted-chip { display: inline-block; padding: 0 5px; margin: 0 1px; border-radius: var(--rounded-sm); background-color: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border); color: var(--color-status-warning); font-size: 11px; font-weight: 600; }
.sub-copy { font-size: 11px; color: var(--text-muted); }
@media (max-width: 767.98px) {
  .systemd-table { min-width: 800px; }
  .systemd-table .col-actions { width: 312px; }
}
</style>
