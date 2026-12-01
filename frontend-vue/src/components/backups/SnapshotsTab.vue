<script setup lang="ts">
import { computed, onUnmounted, ref } from 'vue';
import type { BackupPolicyDto, BackupRunDto, BackupRunStatus } from '@/api/backups';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import {
  backupDestLabel,
  backupDriverLabel,
  backupPhaseLabel,
  backupStatusLabel,
  formatBytes,
  formatRateBytes,
  formatUtcTimestamp,
  triggerKindLabel,
  truncateDigest,
} from '@/utils/format';

const STATUS_FILTER_OPTIONS: { value: 'all' | BackupRunStatus; label: string }[] = [
  { value: 'all', label: 'All' },
  { value: 'succeeded', label: 'Succeeded' },
  { value: 'running', label: 'Running' },
  { value: 'queued', label: 'Queued' },
  { value: 'failed', label: 'Failed' },
  { value: 'archived', label: 'Archived' },
];

const PHASE_PCT: Record<string, number> = {
  queued: 8,
  preflight: 16,
  dumping: 45,
  encrypting: 68,
  uploading: 84,
  verifying: 93,
  restoring: 62,
  swapping: 88,
  rolled_back: 100,
  completed: 100,
  failed: 100,
};

const props = defineProps<{
  runs: BackupRunDto[];
  policiesById: Map<string, BackupPolicyDto>;
  hostNames: Map<string, string>;
  loading: boolean;
  error: string | null;
  hasMore: boolean;
  busyRunId: string | null;
  isAdmin: boolean;
  isOperatorOrHigher: boolean;
  search: string;
  statusFilter: 'all' | BackupRunStatus;
}>();

const emit = defineEmits<{
  'update:search': [value: string];
  'update:statusFilter': [value: 'all' | BackupRunStatus];
  verify: [run: BackupRunDto];
  restore: [run: BackupRunDto];
  rollback: [run: BackupRunDto];
  logs: [run: BackupRunDto];
  'open-policies': [];
  retry: [];
  'load-more': [];
}>();

const copiedRunId = ref<string | null>(null);
const copyError = ref<string | null>(null);
let copyTimer: ReturnType<typeof setTimeout> | null = null;

const asRun = (row: Record<string, unknown>): BackupRunDto => row as unknown as BackupRunDto;

const columns: TableColumn[] = [
  { key: 'started_at', label: 'Run / Started', mono: true },
  { key: 'policy', label: 'Policy & Node' },
  { key: 'driver', label: 'Driver & Dest' },
  { key: 'size', label: 'Size & Rate', align: 'right', mono: true },
  { key: 'sha256', label: 'SHA-256', mono: true },
  { key: 'status', label: 'Status & Phase' },
  { key: 'actions', label: 'Actions', align: 'right' },
];

const filteredRuns = computed(() => {
  const q = props.search.trim().toLowerCase();
  return props.runs.filter((run) => {
    if (props.statusFilter !== 'all' && run.status !== props.statusFilter) return false;
    if (!q) return true;
    const pol = props.policiesById.get(run.policy_id);
    const node = props.hostNames.get(run.node_id) ?? run.node_id;
    return (
      run.id.toLowerCase().includes(q) ||
      (pol?.name ?? '').toLowerCase().includes(q) ||
      backupDriverLabel(pol?.driver).toLowerCase().includes(q) ||
      node.toLowerCase().includes(q)
    );
  });
});

const runsById = computed(() => {
  const m = new Map<string, BackupRunDto>();
  for (const run of props.runs) m.set(run.id, run);
  return m;
});

const isActiveRun = (r: BackupRunDto): boolean => r.status === 'queued' || r.status === 'running';

const phaseWidthPct = (r: BackupRunDto): number => PHASE_PCT[r.phase ?? r.status] ?? 40;

const canVerify = (r: BackupRunDto): boolean =>
  props.isOperatorOrHigher && r.status === 'succeeded' && Boolean(r.artifact_uri) && Boolean(r.sha256_manifest);

const canRestore = (r: BackupRunDto): boolean =>
  props.isAdmin && r.status === 'succeeded' && (r.trigger_kind === 'cron' || r.trigger_kind === 'manual');

const canRollback = (r: BackupRunDto): boolean => {
  if (!props.isAdmin || isActiveRun(r) || r.trigger_kind !== 'restore' || !r.pre_restore_run_id) {
    return false;
  }
  const preRun = runsById.value.get(r.pre_restore_run_id);
  return preRun ? preRun.status === 'succeeded' : true;
};

async function copySha256(run: BackupRunDto): Promise<void> {
  if (!run.sha256_manifest) return;
  copyError.value = null;
  try {
    await navigator.clipboard.writeText(run.sha256_manifest);
    copiedRunId.value = run.id;
    if (copyTimer) clearTimeout(copyTimer);
    copyTimer = setTimeout(() => {
      copiedRunId.value = null;
    }, 2000);
  } catch (err) {
    copyError.value = err instanceof Error ? err.message : 'Clipboard copy unavailable in this browser context.';
  }
}

onUnmounted(() => {
  if (copyTimer) clearTimeout(copyTimer);
});
</script>

<template>
  <div class="tab-stack">
    <div v-if="copyError" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="16" /><span>{{ copyError }}</span>
    </div>

    <FilterToolbar
      :search="search"
      search-placeholder="Search run ID, policy, driver, or node..."
      @update:search="emit('update:search', $event)"
    >
      <template #filters>
        <div class="segmented-control" role="group" aria-label="Backup status filter">
          <button
            v-for="st in STATUS_FILTER_OPTIONS"
            :key="st.value"
            type="button"
            class="segmented-btn"
            :class="{ 'is-active': statusFilter === st.value }"
            @click="emit('update:statusFilter', st.value)"
          >
            {{ st.label }}
          </button>
        </div>
      </template>
    </FilterToolbar>

    <OperationalTable
      :columns="columns"
      :rows="(filteredRuns as unknown as Record<string, unknown>[])"
      :loading="loading"
      :error="error"
      empty-title="No backup snapshots yet"
      empty-description="Create an encrypted backup policy targeting PostgreSQL, MySQL/MariaDB, MongoDB, Valkey, or Volume Directories."
      @retry="emit('retry')"
    >
      <template #empty-actions>
        <button v-if="isAdmin" type="button" class="btn btn-secondary btn-sm" @click="emit('open-policies')">
          Create First Backup Policy
        </button>
      </template>

      <template #cell-started_at="{ row }">
        <div class="cell-col">
          <div class="meta-line">
            <span>{{ asRun(row).id.slice(0, 8) }}</span>
            <span v-if="asRun(row).trigger_kind === 'pre_restore'" class="badge badge-neutral">Pre-Restore</span>
            <span v-else>· {{ triggerKindLabel(asRun(row).trigger_kind) }}</span>
          </div>
          <span class="sub-copy">{{ formatUtcTimestamp(asRun(row).started_at) }}</span>
        </div>
      </template>

      <template #cell-policy="{ row }">
        <div class="cell-col">
          <span class="font-semibold">{{ policiesById.get(asRun(row).policy_id)?.name ?? asRun(row).policy_id.slice(0, 8) }}</span>
          <div class="meta-line">
            <span class="sub-copy font-mono">{{ hostNames.get(asRun(row).node_id) ?? asRun(row).node_id.slice(0, 8) }}</span>
            <span v-if="policiesById.get(asRun(row).policy_id)" class="badge badge-neutral font-mono">
              {{ policiesById.get(asRun(row).policy_id)?.secret_ref }}
            </span>
          </div>
        </div>
      </template>

      <template #cell-driver="{ row }">
        <div class="cell-col">
          <span>
            {{ backupDriverLabel(policiesById.get(asRun(row).policy_id)?.driver) }} · {{ backupDestLabel(policiesById.get(asRun(row).policy_id)?.dest_kind) }}
          </span>
          <div class="meta-line">
            <StatusDot
              v-if="asRun(row).verified_at"
              status="verified"
              label="Verified"
              :title="formatUtcTimestamp(asRun(row).verified_at)"
            />
            <span v-else class="sub-copy font-mono">X25519 + AES-256-GCM</span>
          </div>
        </div>
      </template>

      <template #cell-size="{ row }">
        <div v-if="isActiveRun(asRun(row))" class="cell-col text-right">
          <span>{{ formatBytes(asRun(row).progress_bytes ?? 0) }}</span>
          <span class="sub-copy">
            {{
              asRun(row).throughput_bps !== null && asRun(row).throughput_bps !== undefined
                ? formatRateBytes(asRun(row).throughput_bps)
                : backupPhaseLabel(asRun(row).phase ?? asRun(row).status)
            }}
          </span>
        </div>
        <span v-else>
          {{ formatBytes(asRun(row).bytes_compressed) }} / {{ formatBytes(asRun(row).bytes_uncompressed) }}
        </span>
      </template>

      <template #cell-sha256="{ row }">
        <div v-if="asRun(row).sha256_manifest" class="sha-cell">
          <span>{{ truncateDigest(asRun(row).sha256_manifest) }}</span>
          <button
            type="button"
            class="btn btn-ghost btn-xs"
            :aria-label="`Copy SHA-256 for ${asRun(row).id}`"
            @click="copySha256(asRun(row))"
          >
            <BaseIcon :name="copiedRunId === asRun(row).id ? 'check' : 'copy'" :size="13" />
          </button>
        </div>
        <span v-else>--</span>
      </template>

      <template #cell-status="{ row }">
        <div class="cell-col">
          <div class="meta-line">
            <StatusDot :status="asRun(row).status" :label="backupStatusLabel(asRun(row).status)" />
            <span v-if="asRun(row).phase === 'rolled_back'" class="badge badge-amber">Rolled Back</span>
            <span v-else-if="isActiveRun(asRun(row))" class="badge badge-neutral">
              {{ backupPhaseLabel(asRun(row).phase ?? asRun(row).status) }}
            </span>
          </div>
          <div
            v-if="isActiveRun(asRun(row))"
            class="mini-progress-track"
            role="progressbar"
            :aria-label="`Progress for ${asRun(row).id}`"
            :aria-valuenow="phaseWidthPct(asRun(row))"
            aria-valuemin="0"
            aria-valuemax="100"
          >
            <div class="mini-progress-fill" :style="{ width: `${phaseWidthPct(asRun(row))}%` }" />
          </div>
          <span v-if="asRun(row).error_message" class="err-hint" :title="asRun(row).error_message ?? undefined">
            {{ asRun(row).error_message }}
          </span>
        </div>
      </template>

      <template #cell-actions="{ row }">
        <div class="row-actions">
          <button
            type="button"
            class="btn btn-ghost btn-xs"
            data-testid="backup-logs-btn"
            @click="emit('logs', asRun(row))"
          >
            Logs
          </button>
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            data-testid="backup-verify-btn"
            :disabled="!canVerify(asRun(row)) || busyRunId === asRun(row).id"
            @click="emit('verify', asRun(row))"
          >
            Verify
          </button>
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            data-testid="backup-restore-btn"
            :disabled="!canRestore(asRun(row)) || busyRunId === asRun(row).id"
            @click="emit('restore', asRun(row))"
          >
            Restore
          </button>
          <button
            v-if="canRollback(asRun(row))"
            type="button"
            class="btn btn-secondary btn-xs"
            data-testid="backup-rollback-btn"
            :disabled="busyRunId === asRun(row).id"
            @click="emit('rollback', asRun(row))"
          >
            Rollback
          </button>
        </div>
      </template>

      <template #mobile-card="{ row }">
        <div class="m-head">
          <span class="font-semibold">{{ policiesById.get(asRun(row).policy_id)?.name ?? asRun(row).id.slice(0, 8) }}</span>
          <div class="meta-line">
            <StatusDot :status="asRun(row).status" :label="backupStatusLabel(asRun(row).status)" />
            <span v-if="asRun(row).phase === 'rolled_back'" class="badge badge-amber">Rolled Back</span>
          </div>
        </div>
        <div class="sub-copy font-mono">
          {{ triggerKindLabel(asRun(row).trigger_kind) }}
          <template v-if="isActiveRun(asRun(row))">
            · {{ backupPhaseLabel(asRun(row).phase ?? asRun(row).status) }} · {{ formatBytes(asRun(row).progress_bytes ?? 0) }}
          </template>
          <template v-else>
            · {{ formatBytes(asRun(row).bytes_compressed) }} · {{ truncateDigest(asRun(row).sha256_manifest) }}
          </template>
        </div>
        <div v-if="asRun(row).verified_at" class="meta-line">
          <StatusDot status="verified" label="Verified" />
        </div>
        <div class="row-actions">
          <button type="button" class="btn btn-ghost btn-xs" @click="emit('logs', asRun(row))">Logs</button>
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            :disabled="!canVerify(asRun(row)) || busyRunId === asRun(row).id"
            @click="emit('verify', asRun(row))"
          >
            Verify
          </button>
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            :disabled="!canRestore(asRun(row)) || busyRunId === asRun(row).id"
            @click="emit('restore', asRun(row))"
          >
            Restore
          </button>
          <button
            v-if="canRollback(asRun(row))"
            type="button"
            class="btn btn-secondary btn-xs"
            :disabled="busyRunId === asRun(row).id"
            @click="emit('rollback', asRun(row))"
          >
            Rollback
          </button>
        </div>
      </template>
    </OperationalTable>

    <div v-if="hasMore" class="load-more-row">
      <button type="button" class="btn btn-secondary btn-sm" :disabled="loading" @click="emit('load-more')">
        Load More Runs
      </button>
    </div>
  </div>
</template>

<style scoped>
.tab-stack { display: flex; flex-direction: column; gap: 12px; }
.cell-col { display: flex; flex-direction: column; gap: 3px; }
.meta-line { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.sub-copy { font-size: 11px; color: var(--text-muted); }
.mini-progress-track {
  width: 110px;
  max-width: 100%;
  height: 4px;
  border-radius: 999px;
  background-color: var(--color-surface-active);
  overflow: hidden;
}
.mini-progress-fill {
  height: 100%;
  border-radius: 999px;
  background-color: var(--color-primary);
  transition: width 0.25s ease;
}
.err-hint {
  font-size: 11px;
  color: var(--color-status-offline);
  max-width: 220px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.sha-cell { display: inline-flex; align-items: center; gap: 4px; }
.row-actions { display: inline-flex; align-items: center; justify-content: flex-end; gap: 6px; flex-wrap: wrap; }
.m-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.load-more-row { display: flex; justify-content: center; }
</style>
