<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, useId, watch } from 'vue';
import type { DbConnectionDto } from '@/api/dbOps';
import {
  DEFAULT_REDIS_SLOWLOG_COUNT,
  REDIS_SLOWLOG_COUNT_OPTIONS,
  getHostRedisDiagnostics,
  type RedisDiagnosticsResult,
} from '@/api/dbStudio';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CompactSummaryStrip, { type SummaryStripItem } from '@/components/common/CompactSummaryStrip.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import { useAuthStore } from '@/stores/authStore';
import { computeRatioPct, formatBytes, formatPct, formatUtcTimestamp, isAbortError } from '@/utils/format';
import { MODAL_SELECT_UI } from '@/utils/selectUi';

const SLOWLOG_WARN_US = 10_000;
const SLOWLOG_CRIT_US = 100_000;

const SLOWLOG_ITEMS: { label: string; value: number }[] = REDIS_SLOWLOG_COUNT_OPTIONS.map((n) => ({
  label: `Last ${n} entries`,
  value: n,
}));

const props = defineProps<{
  connection: DbConnectionDto;
}>();

const auth = useAuthStore();
const uid = useId();
const slowlogSelectId = `rd-slowlog-${uid}`;

const slowlogCount = ref<number>(DEFAULT_REDIS_SLOWLOG_COUNT);
const diag = ref<RedisDiagnosticsResult | null>(null);
const loading = ref(false);
const errorMessage = ref<string | null>(null);

let ctrl: AbortController | null = null;
let epoch = 0;

function abortAll(): void {
  epoch += 1;
  ctrl?.abort();
  ctrl = null;
  loading.value = false;
}

const hitRatePct = computed<number | null>(() => {
  const hits = diag.value?.keyspace_hits;
  const misses = diag.value?.keyspace_misses;
  if (hits === null || hits === undefined || misses === null || misses === undefined) return null;
  const total = hits + misses;
  return total > 0 ? (hits / total) * 100 : null;
});

const summaryItems = computed<SummaryStripItem[]>(() => {
  const d = diag.value;
  const memRatio =
    d?.used_memory_bytes && d?.maxmemory_bytes && d.maxmemory_bytes > 0
      ? computeRatioPct(d.used_memory_bytes, d.maxmemory_bytes)
      : undefined;
  const fragNum = d?.mem_fragmentation_ratio ? Number.parseFloat(d.mem_fragmentation_ratio) : NaN;
  const fragTone =
    Number.isFinite(fragNum) && fragNum >= 1.5
      ? 'warning'
      : Number.isFinite(fragNum) && fragNum < 1.0
        ? 'warning'
        : 'neutral';
  const evicted = d?.evicted_keys ?? null;

  return [
    {
      key: 'used_mem',
      label: 'Used Memory',
      value: d?.used_memory_bytes !== null && d?.used_memory_bytes !== undefined
        ? formatBytes(d.used_memory_bytes)
        : '--',
      tone: 'neutral',
      accent: 'sky',
      icon: 'cpu',
      ...(d?.maxmemory_bytes ? { subtitle: `Max ${formatBytes(d.maxmemory_bytes)}` } : {}),
      ...(memRatio !== undefined ? { ratio: memRatio, ratioTone: 'sky' } : {}),
    },
    {
      key: 'peak_mem',
      label: 'Peak Memory',
      value: d?.used_memory_peak_bytes !== null && d?.used_memory_peak_bytes !== undefined
        ? formatBytes(d.used_memory_peak_bytes)
        : '--',
      tone: 'neutral',
      accent: 'teal',
      icon: 'layers',
      ...(d?.used_memory_rss_bytes ? { subtitle: `RSS ${formatBytes(d.used_memory_rss_bytes)}` } : {}),
    },
    {
      key: 'frag',
      label: 'Frag Ratio',
      value: d?.mem_fragmentation_ratio ?? '--',
      tone: fragTone,
      icon: 'activity',
    },
    {
      key: 'ops',
      label: 'Ops / Sec',
      value:
        d?.instantaneous_ops_per_sec !== null && d?.instantaneous_ops_per_sec !== undefined
          ? d.instantaneous_ops_per_sec.toLocaleString('en-US')
          : '--',
      tone: 'neutral',
      accent: 'emerald',
      icon: 'zap',
      ...(d?.total_keys !== null && d?.total_keys !== undefined
        ? { subtitle: `${d.total_keys.toLocaleString('en-US')} total keys` }
        : {}),
    },
    {
      key: 'hit_rate',
      label: 'Hit Rate',
      value: hitRatePct.value !== null ? formatPct(hitRatePct.value, 1) : '--',
      tone:
        hitRatePct.value !== null
          ? hitRatePct.value >= 90
            ? 'success'
            : hitRatePct.value >= 70
              ? 'warning'
              : 'danger'
          : 'neutral',
      icon: 'check-circle',
      ...(hitRatePct.value !== null ? { ratio: hitRatePct.value, ratioTone: 'emerald' } : {}),
    },
    {
      key: 'clients',
      label: 'Clients',
      value:
        d?.connected_clients !== null && d?.connected_clients !== undefined
          ? d.connected_clients.toLocaleString('en-US')
          : '--',
      tone: (d?.blocked_clients ?? 0) > 0 ? 'warning' : 'neutral',
      icon: 'users',
      ...(d?.blocked_clients !== null && d?.blocked_clients !== undefined
        ? { subtitle: `${d.blocked_clients} blocked` }
        : {}),
    },
    {
      key: 'evicted',
      label: 'Evicted Keys',
      value: evicted !== null ? evicted.toLocaleString('en-US') : '--',
      tone: evicted !== null && evicted > 0 ? 'warning' : 'success',
      icon: 'trash',
      ...(d?.expired_keys !== null && d?.expired_keys !== undefined
        ? { subtitle: `${d.expired_keys.toLocaleString('en-US')} expired` }
        : {}),
    },
  ];
});

function latencyBadgeClass(durationUs: number): string {
  if (durationUs >= SLOWLOG_CRIT_US) return 'badge-rose';
  if (durationUs >= SLOWLOG_WARN_US) return 'badge-amber';
  return 'badge-emerald';
}

function formatDurationUs(durationUs: number): string {
  if (durationUs < 1_000) return `${durationUs} µs`;
  return `${(durationUs / 1_000).toFixed(2)} ms`;
}

function formatUnixSec(ts: number): string {
  if (!Number.isFinite(ts) || ts <= 0) return '--';
  return formatUtcTimestamp(new Date(ts * 1000).toISOString());
}

async function loadDiagnostics(): Promise<void> {
  const myEpoch = epoch;
  const conn = props.connection;
  ctrl?.abort();
  const nextCtrl = new AbortController();
  ctrl = nextCtrl;
  loading.value = true;
  errorMessage.value = null;

  try {
    const res = await getHostRedisDiagnostics(
      conn.node_id,
      { connection_id: conn.id, slowlog_count: slowlogCount.value },
      nextCtrl.signal,
    );
    if (myEpoch !== epoch || nextCtrl.signal.aborted) return;
    diag.value = res.data;
  } catch (err) {
    if (isAbortError(err) || myEpoch !== epoch) return;
    errorMessage.value =
      err instanceof Error ? err.message : 'Failed to load Redis INFO & SLOWLOG diagnostics.';
  } finally {
    if (myEpoch === epoch) loading.value = false;
  }
}

watch(slowlogCount, () => void loadDiagnostics());
watch(
  () => [props.connection.id, auth.workspaceId] as const,
  () => {
    abortAll();
    diag.value = null;
    errorMessage.value = null;
    void loadDiagnostics();
  },
);

onMounted(() => void loadDiagnostics());
onBeforeUnmount(() => abortAll());
</script>

<template>
  <div class="diag-stack">
    <div class="diag-toolbar">
      <div class="diag-meta">
        <span v-if="diag?.server_version" class="badge badge-sky font-mono">
          Redis {{ diag.server_version }}
        </span>
        <span v-if="diag?.captured_at" class="sub-copy font-mono">
          Captured {{ formatUtcTimestamp(diag.captured_at) }} · {{ diag.duration_ms }} ms
        </span>
      </div>
      <div class="diag-controls">
        <label :for="slowlogSelectId" class="sr-only">Slowlog entry limit</label>
        <div class="select-wrap">
          <USelect
            :id="slowlogSelectId"
            v-model="slowlogCount"
            :items="SLOWLOG_ITEMS"
            value-key="value"
            label-key="label"
            aria-label="Slowlog entry count"
            data-testid="redis-diag-slowlog-count"
            :ui="{ ...MODAL_SELECT_UI }"
          />
        </div>
        <button
          type="button"
          class="btn btn-secondary btn-sm"
          data-testid="redis-diag-refresh-btn"
          :disabled="loading"
          @click="loadDiagnostics"
        >
          <span v-if="loading" class="spinner" aria-hidden="true" />
          <BaseIcon v-else name="refresh" :size="13" />
          <span>Refresh</span>
        </button>
      </div>
    </div>

    <div v-if="errorMessage" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="16" />
      <span class="err-copy">{{ errorMessage }}</span>
      <button type="button" class="btn btn-secondary btn-xs" @click="loadDiagnostics">Retry</button>
    </div>

    <CompactSummaryStrip :items="summaryItems" />

    <section class="card pad-card">
      <header class="slowlog-head">
        <strong class="field-label">SLOWLOG GET ({{ diag?.slowlog_entries.length ?? 0 }})</strong>
        <span v-if="diag?.slowlog_truncated" class="badge badge-amber">Truncated</span>
      </header>

      <div v-if="loading && !diag" class="sub-copy">Fetching Redis INFO and SLOWLOG...</div>
      <EmptyState
        v-else-if="!diag || diag.slowlog_entries.length === 0"
        compact
        icon="check-circle"
        title="No slowlog commands recorded"
        description="Redis reported zero slowlog entries within the configured threshold."
      />
      <div v-else class="table-scroll-wrapper">
        <table class="operational-table">
          <thead>
            <tr>
              <th scope="col">ID</th>
              <th scope="col">Timestamp</th>
              <th scope="col" class="text-right">Duration</th>
              <th scope="col">Command Preview</th>
              <th scope="col">Client</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="entry in diag.slowlog_entries" :key="entry.id">
              <td class="font-mono">{{ entry.id }}</td>
              <td class="font-mono">{{ formatUnixSec(entry.timestamp_unix) }}</td>
              <td class="text-right">
                <span
                  class="badge font-mono"
                  :class="latencyBadgeClass(entry.duration_us)"
                  :data-testid="`slowlog-latency-${entry.id}`"
                >
                  {{ formatDurationUs(entry.duration_us) }}
                </span>
              </td>
              <td class="font-mono cmd-cell"><code>{{ entry.command_preview }}</code></td>
              <td class="font-mono">
                {{ entry.client_name || entry.client_addr || '--' }}
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>
  </div>
</template>

<style scoped>
.diag-stack { display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.diag-toolbar, .slowlog-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.diag-meta, .diag-controls { display: inline-flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.select-wrap { width: 164px; }
.pad-card { padding: 14px; display: flex; flex-direction: column; gap: 10px; }
.cmd-cell { max-width: 340px; word-break: break-word; font-size: 11px; }
.sub-copy { font-size: 11px; color: var(--text-muted); margin: 0; }
.err-copy { flex: 1; }
.sr-only { position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden; clip: rect(0, 0, 0, 0); border: 0; }
</style>
