<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import { getBackupRun, type BackupPolicyDto, type BackupRunDto } from '@/api/backups';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import {
  backupDestLabel,
  backupDriverLabel,
  backupPhaseLabel,
  backupStatusLabel,
  capitalizeLabel,
  formatBytes,
  formatRateBytes,
  formatUtcTimestamp,
  isAbortError,
  triggerKindLabel,
} from '@/utils/format';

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

const KNOWN_META_LABELS: Record<string, string> = {
  replica_lag_secs: 'Replica Lag',
  binlog_file: 'Binlog File',
  binlog_pos: 'Binlog Position',
  gtid_executed: 'GTID Executed',
  oplog_ts: 'MongoDB Oplog TS',
  mongo_oplog: 'MongoDB Oplog',
  rdb_version: 'Valkey RDB Version',
  rdb_crc64: 'Valkey RDB CRC-64',
  effective_target_path_or_db: 'Effective Target',
  effective_secret_ref: 'Effective Secret Ref',
  dry_run: 'Dry-Run Mode',
  create_pre_restore_snapshot: 'Pre-Restore Snapshot Created',
  rollback_of_run_id: 'Rollback Of Run',
  pre_restore_run_id: 'Pre-Restore Run ID',
  restore_message: 'Restore Outcome',
};

const props = withDefaults(
  defineProps<{
    open: boolean;
    run: BackupRunDto | null;
    policy?: BackupPolicyDto | null;
    hostName?: string;
  }>(),
  {
    policy: null,
    hostName: undefined,
  },
);

const emit = defineEmits<{
  close: [];
  updated: [run: BackupRunDto];
}>();

const polledRun = ref<BackupRunDto | null>(null);
const pollError = ref<string | null>(null);
let pollTimer: ReturnType<typeof setInterval> | null = null;
let pollController: AbortController | null = null;
let pollInFlight = false;

const activeRun = computed(() => {
  if (polledRun.value && props.run && polledRun.value.id === props.run.id) {
    return polledRun.value;
  }
  return props.run;
});

const isActiveStatus = computed(() => {
  const st = activeRun.value?.status;
  return st === 'queued' || st === 'running';
});

const phasePct = computed(() => {
  const phase = activeRun.value?.phase ?? activeRun.value?.status ?? 'queued';
  return PHASE_PCT[phase] ?? 40;
});

const phaseBadgeClass = computed(() => {
  const phase = activeRun.value?.phase ?? activeRun.value?.status ?? '';
  if (phase === 'failed') return 'badge-rose';
  if (phase === 'rolled_back' || phase === 'queued') return 'badge-amber';
  return 'badge-neutral';
});

const logLines = computed<string[]>(() => {
  const tail = activeRun.value?.run_metadata?.log_tail;
  if (!Array.isArray(tail)) return [];
  return tail
    .filter((line): line is string => typeof line === 'string')
    .slice(-200);
});

const metadataItems = computed(() => {
  const meta = activeRun.value?.run_metadata;
  if (!meta || typeof meta !== 'object') return [];
  const items: { key: string; label: string; value: string }[] = [];
  for (const [key, rawVal] of Object.entries(meta)) {
    if (key === 'log_tail' || rawVal === null || rawVal === undefined) continue;
    const label = KNOWN_META_LABELS[key] ?? capitalizeLabel(key);
    let value: string;
    if (key === 'replica_lag_secs' && typeof rawVal === 'number') {
      value = `${rawVal}s`;
    } else if (typeof rawVal === 'object') {
      value = JSON.stringify(rawVal);
    } else {
      value = String(rawVal);
    }
    items.push({ key, label, value });
  }
  return items;
});

function stopPolling(): void {
  if (pollTimer) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
  pollController?.abort();
  pollController = null;
  pollInFlight = false;
}

async function pollSingleRun(): Promise<void> {
  const target = activeRun.value;
  if (!props.open || !target || pollInFlight) return;
  pollInFlight = true;
  pollController?.abort();
  const controllerUsed = new AbortController();
  pollController = controllerUsed;
  try {
    const res = await getBackupRun(target.id, controllerUsed.signal);
    if (!props.open || props.run?.id !== target.id || controllerUsed.signal.aborted) return;
    if (res.data && typeof res.data === 'object' && 'id' in res.data) {
      polledRun.value = res.data;
      pollError.value = null;
      emit('updated', res.data);
    }
  } catch (err) {
    if (!isAbortError(err) && props.open && props.run?.id === target.id && !controllerUsed.signal.aborted) {
      pollError.value = err instanceof Error ? err.message : 'Failed to refresh backup job logs.';
    }
  } finally {
    if (pollController === controllerUsed) {
      pollInFlight = false;
    }
  }
}

watch(
  () => [props.open, props.run?.id] as const,
  ([isOpen, nextId]) => {
    stopPolling();
    pollError.value = null;
    polledRun.value = isOpen && props.run ? props.run : null;
    if (isOpen && nextId && isActiveStatus.value) {
      pollTimer = setInterval(() => {
        void pollSingleRun();
      }, 2000);
    }
  },
  { immediate: true },
);

watch(isActiveStatus, (active) => {
  if (!active || !props.open) {
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
    return;
  }
  if (!pollTimer && activeRun.value) {
    pollTimer = setInterval(() => {
      void pollSingleRun();
    }, 2000);
  }
});

onUnmounted(() => {
  stopPolling();
});
</script>

<template>
  <SlideOverDrawer
    :open="open"
    :title="policy ? `Job Logs · ${policy.name}` : 'Backup Job Logs'"
    :subtitle="activeRun ? `Run ${activeRun.id.slice(0, 8)} · ${triggerKindLabel(activeRun.trigger_kind)}` : undefined"
    width="min(620px, 100vw)"
    @close="emit('close')"
  >
    <template #header-extra>
      <button
        v-if="activeRun"
        type="button"
        class="btn btn-ghost btn-sm icon-btn w-8 h-8 max-md:h-11 max-md:w-11"
        aria-label="Refresh job logs"
        @click="pollSingleRun"
      >
        <BaseIcon name="refresh" :size="14" />
      </button>
    </template>

    <div v-if="activeRun" class="log-drawer-stack">
      <div class="badge-row">
        <StatusDot :status="activeRun.status" :label="backupStatusLabel(activeRun.status)" />
        <span class="badge" :class="phaseBadgeClass">
          {{ backupPhaseLabel(activeRun.phase ?? activeRun.status) }}
        </span>
        <span class="badge badge-neutral">{{ triggerKindLabel(activeRun.trigger_kind) }}</span>
        <StatusDot
          v-if="activeRun.verified_at"
          status="verified"
          label="Verified"
          :title="formatUtcTimestamp(activeRun.verified_at)"
        />
        <span v-else class="unverified-copy">Unverified</span>
      </div>

      <div v-if="isActiveStatus || (activeRun.progress_bytes ?? 0) > 0" class="progress-panel">
        <div class="progress-head">
          <span class="font-semibold">{{ backupPhaseLabel(activeRun.phase ?? activeRun.status) }}</span>
          <span class="font-mono progress-stats">
            {{ formatBytes(activeRun.progress_bytes ?? 0) }}
            <template v-if="activeRun.throughput_bps !== null && activeRun.throughput_bps !== undefined">
              · {{ formatRateBytes(activeRun.throughput_bps) }}
            </template>
          </span>
        </div>
        <div
          class="progress-track"
          role="progressbar"
          aria-label="Backup job progress"
          :aria-valuenow="phasePct"
          aria-valuemin="0"
          aria-valuemax="100"
        >
          <div class="progress-fill" :style="{ width: `${phasePct}%` }" />
        </div>
      </div>

      <div v-if="activeRun.error_message" class="alert-banner" role="alert">
        <BaseIcon name="alert-circle" :size="16" /><span>{{ activeRun.error_message }}</span>
      </div>

      <div v-if="pollError" class="alert-banner" role="alert">
        <BaseIcon name="alert-circle" :size="16" /><span>{{ pollError }}</span>
      </div>

      <dl class="kv-grid">
        <div class="kv-row">
          <dt>Target Node</dt>
          <dd class="font-mono">{{ hostName ?? activeRun.node_id.slice(0, 8) }}</dd>
        </div>
        <div v-if="policy" class="kv-row">
          <dt>Driver &amp; Dest</dt>
          <dd class="font-mono">{{ backupDriverLabel(policy.driver) }} · {{ backupDestLabel(policy.dest_kind) }}</dd>
        </div>
        <div class="kv-row">
          <dt>Started At</dt>
          <dd class="font-mono">{{ formatUtcTimestamp(activeRun.started_at) }}</dd>
        </div>
        <div class="kv-row">
          <dt>Finished At</dt>
          <dd class="font-mono">{{ formatUtcTimestamp(activeRun.finished_at) }}</dd>
        </div>
        <div class="kv-row">
          <dt>Verified At</dt>
          <dd class="font-mono">{{ formatUtcTimestamp(activeRun.verified_at) }}</dd>
        </div>
        <div v-if="activeRun.artifact_uri" class="kv-row">
          <dt>Artifact URI</dt>
          <dd class="font-mono break-all uri-copy-wrap">
            <span>{{ activeRun.artifact_uri }}</span>
            <CopyButton
              :value="activeRun.artifact_uri"
              size="xs"
              aria-label="Copy artifact URI"
            />
          </dd>
        </div>
      </dl>

      <div v-if="metadataItems.length > 0" class="meta-block">
        <h3 class="meta-label font-mono">DRIVER &amp; RECOVERY METADATA</h3>
        <dl class="kv-grid">
          <div v-for="item in metadataItems" :key="item.key" class="kv-row">
            <dt>{{ item.label }}</dt>
            <dd class="font-mono break-all">{{ item.value }}</dd>
          </div>
        </dl>
      </div>

      <div class="meta-block">
        <div class="meta-head">
          <h3 class="meta-label font-mono">LIVE JOB LOG TAIL</h3>
          <span v-if="isActiveStatus" class="sub-copy font-mono">Polling 2s</span>
        </div>
        <pre class="meta-pre font-mono" data-testid="job-log-tail">{{
          logLines.length > 0 ? logLines.join('\n') : 'No log lines recorded yet.'
        }}</pre>
      </div>
    </div>
  </SlideOverDrawer>
</template>

<style scoped>
.log-drawer-stack { display: flex; flex-direction: column; gap: 16px; }
.badge-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.unverified-copy { font-size: var(--text-caption); color: var(--text-muted); }
.progress-panel {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 12px;
  border-radius: var(--rounded-md);
  background-color: var(--bg-surface);
  border: 1px solid var(--color-border-subtle);
}
.progress-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; font-size: var(--text-caption); }
.progress-stats { color: var(--text-secondary); }
.progress-track {
  width: 100%;
  height: 6px;
  border-radius: 999px;
  background-color: var(--color-surface-active);
  overflow: hidden;
}
.progress-fill {
  height: 100%;
  border-radius: 999px;
  background-color: var(--color-primary);
  transition: width 0.25s ease;
}
.kv-grid { margin: 0; display: flex; flex-direction: column; gap: 8px; }
.kv-row {
  display: flex;
  justify-content: space-between;
  gap: 12px;
  padding-bottom: 8px;
  border-bottom: 1px solid var(--color-border-subtle);
  font-size: var(--text-caption);
}
.kv-row dt { color: var(--text-muted); flex-shrink: 0; }
.kv-row dd { margin: 0; color: var(--text-primary); text-align: right; }
.uri-copy-wrap { display: inline-flex; align-items: center; justify-content: flex-end; flex-wrap: wrap; gap: 8px; }
.break-all { word-break: break-all; }
.meta-block { display: flex; flex-direction: column; gap: 8px; }
.meta-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.meta-label { margin: 0; font-size: 11px; font-weight: 600; color: var(--text-muted); }
.sub-copy { font-size: 11px; color: var(--text-muted); }
.meta-pre {
  margin: 0;
  padding: 12px;
  border-radius: var(--rounded-md);
  background-color: var(--bg-terminal);
  border: 1px solid var(--color-border-subtle);
  font-size: 12px;
  line-height: 1.5;
  max-height: 260px;
  overflow-y: auto;
  white-space: pre-wrap;
  word-break: break-word;
}
</style>
