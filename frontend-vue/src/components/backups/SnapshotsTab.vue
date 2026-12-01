<script setup lang="ts">
import { computed, onUnmounted, ref } from 'vue';
import type { BackupPolicyDto, BackupRunDto, BackupRunStatus } from '@/api/backups';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import { backupDestLabel, backupDriverLabel, formatBytes, formatUtcTimestamp, triggerKindLabel, truncateDigest } from '@/utils/format';

const STATUS_FILTER_OPTIONS: { value: 'all' | BackupRunStatus; label: string }[] = [
  { value: 'all', label: 'All' },
  { value: 'succeeded', label: 'Succeeded' },
  { value: 'running', label: 'Running' },
  { value: 'queued', label: 'Queued' },
  { value: 'failed', label: 'Failed' },
];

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
  { key: 'size', label: 'Size', align: 'right', mono: true },
  { key: 'sha256', label: 'SHA-256', mono: true },
  { key: 'status', label: 'Status' },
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
      node.toLowerCase().includes(q)
    );
  });
});

const canVerify = (r: BackupRunDto): boolean =>
  props.isOperatorOrHigher && r.status === 'succeeded' && Boolean(r.artifact_uri) && Boolean(r.sha256_manifest);

const canRestore = (r: BackupRunDto): boolean =>
  props.isAdmin && r.status === 'succeeded' && (r.trigger_kind === 'cron' || r.trigger_kind === 'manual');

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
      search-placeholder="Search run ID, policy, or node..."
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
      empty-description="Create an encrypted backup policy targeting PostgreSQL or host volumes."
      @retry="emit('retry')"
    >
      <template #empty-actions>
        <button v-if="isAdmin" type="button" class="btn btn-secondary btn-sm" @click="emit('open-policies')">
          Create First Backup Policy
        </button>
      </template>

      <template #cell-started_at="{ row }">
        <div class="cell-col">
          <span>{{ asRun(row).id.slice(0, 8) }} · {{ triggerKindLabel(asRun(row).trigger_kind) }}</span>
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
          <span class="sub-copy enc-tag font-mono">
            <BaseIcon name="shield" :size="11" />
            <span>Zstd · X25519 + AES-256-GCM</span>
          </span>
        </div>
      </template>

      <template #cell-size="{ row }">
        {{ formatBytes(asRun(row).bytes_compressed) }} / {{ formatBytes(asRun(row).bytes_uncompressed) }}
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
          <StatusDot :status="asRun(row).status" />
          <span v-if="asRun(row).error_message" class="err-hint">{{ asRun(row).error_message }}</span>
        </div>
      </template>

      <template #cell-actions="{ row }">
        <div class="row-actions">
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
        </div>
      </template>

      <template #mobile-card="{ row }">
        <div class="m-head">
          <span class="font-semibold">{{ policiesById.get(asRun(row).policy_id)?.name ?? asRun(row).id.slice(0, 8) }}</span>
          <StatusDot :status="asRun(row).status" />
        </div>
        <div class="sub-copy font-mono">
          {{ triggerKindLabel(asRun(row).trigger_kind) }} · {{ formatBytes(asRun(row).bytes_compressed) }} · {{ truncateDigest(asRun(row).sha256_manifest) }}
        </div>
        <div class="row-actions">
          <button
            v-if="asRun(row).sha256_manifest"
            type="button"
            class="btn btn-ghost btn-xs"
            @click="copySha256(asRun(row))"
          >
            {{ copiedRunId === asRun(row).id ? 'Copied' : 'Copy SHA-256' }}
          </button>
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
.cell-col { display: flex; flex-direction: column; gap: 2px; }
.meta-line { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.sub-copy { font-size: 11px; color: var(--text-muted); }
.enc-tag { display: inline-flex; align-items: center; gap: 4px; color: var(--color-status-online); }
.err-hint { font-size: 11px; color: var(--color-status-offline); max-width: 220px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.sha-cell { display: inline-flex; align-items: center; gap: 4px; }
.row-actions { display: inline-flex; align-items: center; justify-content: flex-end; gap: 6px; flex-wrap: wrap; }
.m-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.load-more-row { display: flex; justify-content: center; }
</style>
