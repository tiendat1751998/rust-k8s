<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import { ApiError } from '@/api/client';
import {
  KERNEL_JOURNAL_BOUNDS,
  KERNEL_JOURNAL_PRIORITY_OPTIONS,
  KERNEL_JOURNAL_SINCE_OPTIONS,
  readHostKernelJournal,
  type KernelPriorityJournalResponse,
} from '@/api/hostDiagnostics';
import type { HostSummaryDto } from '@/api/hosts';
import { CAPABILITY, RESOURCE_KIND } from '@/api/iam';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import { useAuthStore } from '@/stores/authStore';
import { formatUtcTimestamp, isAbortError, splitRedactedSegments } from '@/utils/format';

const props = defineProps<{
  host: HostSummaryDto;
  workspaceId?: string;
}>();

const auth = useAuthStore();

const PRIORITY_META: Readonly<Record<number, { label: string; cls: string }>> = {
  0: { label: 'EMERG', cls: 'badge-rose' },
  1: { label: 'ALERT', cls: 'badge-rose' },
  2: { label: 'CRIT', cls: 'badge-rose' },
  3: { label: 'ERR', cls: 'badge-rose' },
  4: { label: 'WARN', cls: 'badge-amber' },
  5: { label: 'NOTICE', cls: 'badge-sky' },
  6: { label: 'INFO', cls: 'badge-neutral' },
  7: { label: 'DEBUG', cls: 'badge-neutral' },
};

const LINES_OPTIONS = [50, 100, 200, 500] as const;

const kernelOnly = ref(true);
const maxPriorityStr = ref('4');
const unitFilter = ref('');
const grepFilter = ref('');
const linesLimit = ref<number>(KERNEL_JOURNAL_BOUNDS.DEFAULT_LINES);
const sinceSecsStr = ref('3600');

const loading = ref(false);
const errorMessage = ref<string | null>(null);
const response = ref<KernelPriorityJournalResponse | null>(null);

let activeController: AbortController | null = null;
let fetchEpoch = 0;

const canReadJournal = computed(() =>
  auth.can(CAPABILITY.SYSOPS_READ, {
    resourceKind: RESOURCE_KIND.NODE,
    resourceId: props.host.id,
    clusterId: props.host.cluster_id ?? null,
  }),
);

const copyableOutput = computed(() => {
  if (!response.value) return '';
  if (response.value.output) return response.value.output;
  return response.value.entries
    .map((e) => `${e.timestamp ?? ''} [${e.unit ?? 'kernel'}] ${e.message}`.trim())
    .join('\n');
});

function priorityMeta(prio: number | null | undefined): { label: string; cls: string } {
  if (prio === null || prio === undefined) {
    return { label: 'LOG', cls: 'badge-neutral' };
  }
  return PRIORITY_META[prio] ?? { label: `P${prio}`, cls: 'badge-neutral' };
}

async function fetchJournal(): Promise<void> {
  if (!canReadJournal.value) return;

  fetchEpoch += 1;
  const myEpoch = fetchEpoch;
  activeController?.abort();
  const ctrl = new AbortController();
  activeController = ctrl;

  loading.value = true;
  errorMessage.value = null;

  try {
    const parsedPriority = maxPriorityStr.value !== '' ? Number.parseInt(maxPriorityStr.value, 10) : null;
    const parsedSince = sinceSecsStr.value !== '' ? Number.parseInt(sinceSecsStr.value, 10) : null;
    const res = await readHostKernelJournal(
      props.host.id,
      {
        kernel_only: kernelOnly.value,
        max_priority: Number.isInteger(parsedPriority) ? parsedPriority : null,
        unit: kernelOnly.value ? undefined : unitFilter.value.trim() || undefined,
        lines: linesLimit.value,
        since_secs: Number.isInteger(parsedSince) ? parsedSince : null,
        grep: grepFilter.value.trim() || undefined,
      },
      ctrl.signal,
    );
    if (myEpoch !== fetchEpoch || ctrl.signal.aborted) return;
    response.value = res.data;
  } catch (err) {
    if (isAbortError(err) || myEpoch !== fetchEpoch) return;
    errorMessage.value =
      err instanceof ApiError || err instanceof Error
        ? err.message
        : 'Failed to query kernel journal from host.';
  } finally {
    if (myEpoch === fetchEpoch) {
      loading.value = false;
      activeController = null;
    }
  }
}

watch(
  () => [props.host.id, canReadJournal.value] as const,
  ([_id, allowed]) => {
    fetchEpoch += 1;
    activeController?.abort();
    activeController = null;
    response.value = null;
    errorMessage.value = null;
    if (allowed) {
      void fetchJournal();
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  fetchEpoch += 1;
  activeController?.abort();
  activeController = null;
});
function refresh(): void {
  void fetchJournal();
}

defineExpose({ refresh });
</script>

<template>
  <section class="diag-panel" data-testid="host-kernel-journal-panel" aria-label="Kernel and priority journal">
    <div class="panel-head">
      <div>
        <h3 class="panel-title">Kernel &amp; Priority Journal</h3>
        <p class="panel-sub">
          Inspect bounded <span class="font-mono">dmesg (-k)</span> and syslog priority entries on
          <span class="font-mono text-[var(--text-primary)]">{{ host.hostname }}</span> with in-stream secret redaction.
        </p>
      </div>
      <div class="head-actions">
        <CopyButton v-if="copyableOutput" :value="copyableOutput" label="Copy Output" size="xs" />
        <button
          type="button"
          class="btn btn-secondary btn-sm"
          data-testid="kernel-journal-refresh-btn"
          :disabled="loading || !canReadJournal"
          @click="fetchJournal"
        >
          <span v-if="loading" class="spinner" aria-hidden="true" />
          <BaseIcon v-else name="refresh" :size="14" />
          <span>Query</span>
        </button>
      </div>
    </div>

    <div v-if="!canReadJournal" class="tone-banner-info" role="status">
      <BaseIcon name="lock" :size="15" />
      <span>Kernel &amp; priority journal inspection requires <span class="font-mono">sysops:read</span> capability.</span>
    </div>

    <form v-else class="filter-card card" @submit.prevent="fetchJournal">
      <div class="filter-grid">
        <label class="toggle-field">
          <input
            v-model="kernelOnly"
            type="checkbox"
            data-testid="kernel-journal-k-toggle"
            :disabled="loading"
          />
          <span>Kernel ring buffer only (<span class="font-mono">-k</span>)</span>
        </label>

        <label class="field-group">
          <span class="field-label">Max Priority</span>
          <select
            v-model="maxPriorityStr"
            class="select font-mono"
            data-testid="kernel-journal-priority-select"
            :disabled="loading"
          >
            <option v-for="opt in KERNEL_JOURNAL_PRIORITY_OPTIONS" :key="opt.value" :value="opt.value">
              {{ opt.label }}
            </option>
          </select>
        </label>

        <label class="field-group">
          <span class="field-label">Systemd Unit</span>
          <input
            v-model="unitFilter"
            type="text"
            class="input font-mono"
            placeholder="e.g. kubelet.service"
            data-testid="kernel-journal-unit-input"
            :disabled="loading || kernelOnly"
          />
        </label>

        <label class="field-group">
          <span class="field-label">Substring Grep</span>
          <input
            v-model="grepFilter"
            type="text"
            :maxlength="KERNEL_JOURNAL_BOUNDS.MAX_GREP_LEN"
            class="input font-mono"
            placeholder="e.g. oom, segfault"
            data-testid="kernel-journal-grep-input"
            :disabled="loading"
          />
        </label>

        <label class="field-group">
          <span class="field-label">Time Window</span>
          <select v-model="sinceSecsStr" class="select font-mono" :disabled="loading">
            <option v-for="opt in KERNEL_JOURNAL_SINCE_OPTIONS" :key="opt.value" :value="opt.value">
              {{ opt.label }}
            </option>
          </select>
        </label>

        <label class="field-group">
          <span class="field-label">Lines</span>
          <select v-model.number="linesLimit" class="select font-mono" :disabled="loading">
            <option v-for="count in LINES_OPTIONS" :key="count" :value="count">
              {{ count }} lines
            </option>
          </select>
        </label>
      </div>
    </form>

    <div v-if="errorMessage" class="alert-banner" role="alert" data-testid="kernel-journal-error">
      <BaseIcon name="alert-circle" :size="15" />
      <span>{{ errorMessage }}</span>
    </div>

    <div v-if="loading && !response" class="empty-hint">
      Querying host journal...
    </div>

    <div v-else-if="response" class="card journal-card" data-testid="kernel-journal-results">
      <div class="journal-meta">
        <span class="font-mono text-xs text-[var(--text-secondary)]">
          {{ response.entry_count }} entry(ies) · {{ response.kernel_only ? 'kernel (-k)' : (response.unit || 'all units') }}
        </span>
        <span v-if="response.truncated" class="badge badge-amber font-mono" data-testid="kernel-journal-truncated-badge">
          Truncated
        </span>
      </div>

      <div v-if="response.entries.length > 0" class="entries-list">
        <div
          v-for="(entry, idx) in response.entries"
          :key="`${entry.timestamp ?? ''}-${idx}`"
          class="journal-row font-mono"
          data-testid="kernel-journal-entry"
        >
          <span class="badge badge-xs" :class="priorityMeta(entry.priority).cls">
            {{ priorityMeta(entry.priority).label }}
          </span>
          <span class="journal-ts">{{ formatUtcTimestamp(entry.timestamp) }}</span>
          <span v-if="entry.unit" class="journal-unit">{{ entry.unit }}</span>
          <span class="journal-msg"><template v-for="(seg, sIdx) in splitRedactedSegments(entry.message)" :key="sIdx"><span v-if="seg.redacted" class="redacted-chip" data-testid="redacted-chip">[REDACTED]</span><template v-else>{{ seg.text }}</template></template></span>
        </div>
      </div>

      <pre v-else-if="response.output" class="raw-pre font-mono"><template v-for="(seg, idx) in splitRedactedSegments(response.output)" :key="idx"><span v-if="seg.redacted" class="redacted-chip" data-testid="redacted-chip">[REDACTED]</span><template v-else>{{ seg.text }}</template></template></pre>

      <div v-else class="empty-hint">
        No matching journal entries for the current filter window.
      </div>
    </div>
  </section>
</template>

<style scoped>
.diag-panel { display: flex; flex-direction: column; gap: 12px; }
.panel-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.panel-title { font-size: var(--text-title-sm); font-weight: 600; color: var(--text-primary); margin: 0; }
.tone-banner-info { display: flex; align-items: center; gap: 8px; padding: 10px 12px; border-radius: var(--rounded-md); background: var(--bg-pill-sky); border: 1px solid var(--border-pill-sky); color: var(--fg-pill-sky); font-size: var(--text-caption); }
.panel-sub { font-size: var(--text-caption); color: var(--text-muted); margin: 2px 0 0; }
.head-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.filter-card { padding: 14px; }
.filter-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 10px; align-items: end; }
.toggle-field { grid-column: 1 / -1; display: inline-flex; align-items: center; gap: 8px; font-size: var(--text-caption); color: var(--text-primary); cursor: pointer; }
.field-group { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
.journal-card { overflow: hidden; }
.journal-meta { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 10px 14px; border-bottom: 1px solid var(--color-border-subtle); background: var(--surface-2); }
.entries-list { max-height: 440px; overflow: auto; background: var(--bg-terminal); }
.journal-row {
  display: flex;
  align-items: baseline;
  gap: 8px;
  padding: 6px 12px;
  border-bottom: 1px solid var(--color-border-row);
  font-size: 12px;
  line-height: 1.5;
  flex-wrap: wrap;
}
.journal-ts { color: var(--text-muted); flex-shrink: 0; font-size: 11px; }
.journal-unit { color: var(--fg-pill-sky); flex-shrink: 0; font-weight: 600; }
.journal-msg { color: var(--text-secondary); flex: 1 1 260px; word-break: break-word; }
.raw-pre { margin: 0; padding: 12px; background: var(--bg-terminal); color: var(--text-secondary); font-size: 12px; max-height: 420px; overflow: auto; white-space: pre-wrap; word-break: break-word; }
.redacted-chip {
  display: inline-block;
  padding: 0 5px;
  border-radius: var(--rounded-sm);
  background: var(--color-status-warning-bg);
  border: 1px solid var(--color-status-warning-border);
  color: var(--color-status-warning);
  font-size: 11px;
  font-weight: 600;
}
.empty-hint { padding: 18px; color: var(--text-muted); font-size: var(--text-body-sm); text-align: center; }
@media (max-width: 767px) {
  .btn { min-height: 44px; min-width: 44px; }
}
</style>
