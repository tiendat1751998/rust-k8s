<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import type { HostSummaryDto } from '@/api/hosts';
import {
  DEFAULT_NGINX_LOG_LIMIT,
  NGINX_LOG_KIND,
  NGINX_STATUS_CLASS,
  NGINX_TRAFFIC_WINDOWS,
  fetchHostNginxTraffic,
  queryHostNginxLogs,
  type HostNginxLogsResult,
  type HostNginxTrafficSnapshot,
  type NginxLogKind,
  type NginxStatusClass,
  type NginxVhostTrafficDto,
} from '@/api/observabilityDash';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CompactSummaryStrip, { type SummaryStripItem } from '@/components/common/CompactSummaryStrip.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import {
  computeRatioPct,
  formatBytes,
  formatCertDaysRemaining,
  formatPct,
  formatRateBytes,
  formatUtcTimestamp,
  isAbortError,
  splitRedactedSegments,
} from '@/utils/format';

const LOG_SEARCH_DEBOUNCE_MS = 250;
const SSL_OK_DAYS_THRESHOLD = 30;
const SSL_WARN_DAYS_THRESHOLD = 7;
const NGINX_CATCH_ALL_DOMAIN = '_';
const LOG_LIMIT_OPTIONS = [50, 100, 200] as const;
const STATUS_CLASS_OPTIONS: ReadonlyArray<{ id: NginxStatusClass; label: string }> = [
  { id: NGINX_STATUS_CLASS.ALL, label: 'All' },
  { id: NGINX_STATUS_CLASS.S2XX, label: '2xx' },
  { id: NGINX_STATUS_CLASS.S3XX, label: '3xx' },
  { id: NGINX_STATUS_CLASS.S4XX, label: '4xx' },
  { id: NGINX_STATUS_CLASS.S5XX, label: '5xx' },
];
const LOG_KIND_OPTIONS: ReadonlyArray<{ id: NginxLogKind; label: string }> = [
  { id: NGINX_LOG_KIND.ACCESS, label: 'Access Logs' },
  { id: NGINX_LOG_KIND.ERROR, label: 'Error Logs' },
];

const props = defineProps<{
  host: HostSummaryDto | null;
  workspaceId: string;
}>();

const windowSecs = ref<number>(NGINX_TRAFFIC_WINDOWS[1].secs);
const probeUpstreams = ref<boolean>(true);
const loading = ref<boolean>(false);
const errorMessage = ref<string | null>(null);
const snapshot = ref<HostNginxTrafficSnapshot | null>(null);
const expandedTopPaths = ref<Record<string, boolean>>({});

const logVhost = ref<string>('');
const logDomain = ref<string>('');
const logKind = ref<NginxLogKind>(NGINX_LOG_KIND.ACCESS);
const logStatusClass = ref<NginxStatusClass>(NGINX_STATUS_CLASS.ALL);
const logSearch = ref<string>('');
const logLimit = ref<number>(DEFAULT_NGINX_LOG_LIMIT);
const logsLoading = ref<boolean>(false);
const logsError = ref<string | null>(null);
const logsResult = ref<HostNginxLogsResult | null>(null);

let trafficController: AbortController | null = null;
let logsController: AbortController | null = null;
let searchDebounceTimer: ReturnType<typeof setTimeout> | null = null;

function clearSearchTimer(): void {
  if (searchDebounceTimer !== null) {
    clearTimeout(searchDebounceTimer);
    searchDebounceTimer = null;
  }
}

function abortAll(): void {
  clearSearchTimer();
  trafficController?.abort();
  trafficController = null;
  logsController?.abort();
  logsController = null;
  loading.value = false;
  logsLoading.value = false;
}

const allVhostRows = computed<NginxVhostTrafficDto[]>(() => {
  const snap = snapshot.value;
  if (!snap) return [];
  const rows = [...snap.vhosts];
  if (snap.default_unmatched && snap.default_unmatched.requests_total > 0) {
    rows.push(snap.default_unmatched);
  }
  return rows;
});

function formatRps(rps: number | null | undefined): string {
  if (rps === null || rps === undefined || !Number.isFinite(rps)) return '--';
  return `${rps.toFixed(2)} req/s`;
}

function formatLatencyMs(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return '--';
  return `${ms.toFixed(1)} ms`;
}

function sslBadgeClass(v: NginxVhostTrafficDto): string {
  const days = v.min_cert_days_remaining;
  if (days === null || days === undefined || !Number.isFinite(days)) return 'badge-neutral';
  if (days > SSL_OK_DAYS_THRESHOLD) return 'badge-emerald';
  if (days >= SSL_WARN_DAYS_THRESHOLD) return 'badge-amber';
  return 'badge-rose';
}

function sslBadgeText(v: NginxVhostTrafficDto): string {
  const days = v.min_cert_days_remaining;
  if (days === null || days === undefined || !Number.isFinite(days)) {
    return v.ssl_certs.length > 0 ? 'TLS Checked' : 'HTTP only';
  }
  return formatCertDaysRemaining(days);
}

function statusSegmentPct(count: number, total: number): number {
  if (!Number.isFinite(count) || !Number.isFinite(total) || total <= 0 || count <= 0) return 0;
  return Number(((count / total) * 100).toFixed(2));
}

function httpStatusBadgeClass(code: number | null): string {
  if (code === null || !Number.isFinite(code)) return 'badge-neutral';
  if (code >= 500) return 'badge-rose';
  if (code >= 400) return 'badge-amber';
  if (code >= 300) return 'badge-sky';
  if (code >= 200) return 'badge-emerald';
  return 'badge-neutral';
}

const summaryItems = computed<SummaryStripItem[]>(() => {
  const s = snapshot.value?.summary;
  if (!s) return [];
  const errTone =
    s.server_error_rate_pct >= 5 ? 'danger' : s.error_rate_pct >= 5 ? 'warning' : 'success';
  const upTone =
    s.upstreams_total === 0
      ? 'neutral'
      : s.upstreams_healthy === s.upstreams_total
        ? 'success'
        : 'danger';
  return [
    {
      key: 'rps',
      label: 'Total RPS',
      value: formatRps(s.total_rps),
      tone: 'neutral',
      accent: 'sky',
      icon: 'activity',
      subtitle: `${s.total_requests.toLocaleString()} req · ${s.vhosts_total} vhosts`,
    },
    {
      key: 'err',
      label: 'Error Rate %',
      value: formatPct(s.error_rate_pct, 2),
      tone: errTone,
      icon: 'alert-triangle',
      subtitle: `5xx: ${formatPct(s.server_error_rate_pct, 2)}`,
    },
    {
      key: 'bw',
      label: 'Bandwidth',
      value: formatRateBytes(s.total_bandwidth_bytes_sec),
      tone: 'neutral',
      accent: 'teal',
      icon: 'network',
      subtitle: `${formatBytes(snapshot.value?.bytes_scanned)} scanned`,
    },
    {
      key: 'upstreams',
      label: 'Healthy Upstreams',
      value: `${s.upstreams_healthy} / ${s.upstreams_total}`,
      tone: upTone,
      icon: 'server',
      ratio: s.upstreams_total > 0 ? computeRatioPct(s.upstreams_healthy, s.upstreams_total) : null,
      ratioTone: 'emerald',
    },
  ];
});

function toggleTopPaths(vhostName: string): void {
  expandedTopPaths.value = {
    ...expandedTopPaths.value,
    [vhostName]: !expandedTopPaths.value[vhostName],
  };
}

async function loadTraffic(): Promise<void> {
  trafficController?.abort();
  trafficController = null;
  if (!props.host) {
    snapshot.value = null;
    errorMessage.value = null;
    loading.value = false;
    return;
  }
  if (!props.host.tunnel_connected) {
    snapshot.value = null;
    loading.value = false;
    errorMessage.value = 'Agent tunnel is disconnected — Nginx traffic inspection requires an active tunnel.';
    return;
  }
  const hostId = props.host.id;
  const ctrl = new AbortController();
  trafficController = ctrl;
  loading.value = true;
  errorMessage.value = null;
  try {
    const res = await fetchHostNginxTraffic(
      hostId,
      { window_secs: windowSecs.value, probe_upstreams: probeUpstreams.value },
      ctrl.signal,
    );
    if (trafficController !== ctrl || ctrl.signal.aborted || props.host?.id !== hostId) return;
    snapshot.value = res.data;
  } catch (err) {
    if (isAbortError(err) || trafficController !== ctrl) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to load Nginx traffic telemetry.';
  } finally {
    if (trafficController === ctrl) {
      trafficController = null;
      loading.value = false;
    }
  }
}

async function loadLogs(): Promise<void> {
  clearSearchTimer();
  logsController?.abort();
  logsController = null;
  if (!props.host || !props.host.tunnel_connected) {
    logsLoading.value = false;
    return;
  }
  const hostId = props.host.id;
  const ctrl = new AbortController();
  logsController = ctrl;
  logsLoading.value = true;
  logsError.value = null;
  try {
    const res = await queryHostNginxLogs(
      hostId,
      {
        vhost: logVhost.value.trim() || undefined,
        domain: logDomain.value.trim() || undefined,
        log_kind: logKind.value,
        status_class:
          logKind.value === NGINX_LOG_KIND.ACCESS ? logStatusClass.value : NGINX_STATUS_CLASS.ALL,
        search: logSearch.value.trim() || undefined,
        limit: logLimit.value,
      },
      ctrl.signal,
    );
    if (logsController !== ctrl || ctrl.signal.aborted || props.host?.id !== hostId) return;
    logsResult.value = res.data;
  } catch (err) {
    if (isAbortError(err) || logsController !== ctrl) return;
    logsError.value = err instanceof Error ? err.message : 'Failed to query Nginx logs.';
  } finally {
    if (logsController === ctrl) {
      logsController = null;
      logsLoading.value = false;
    }
  }
}

function scheduleLogSearch(): void {
  clearSearchTimer();
  searchDebounceTimer = setTimeout(() => {
    searchDebounceTimer = null;
    void loadLogs();
  }, LOG_SEARCH_DEBOUNCE_MS);
}

function selectWindow(secs: number): void {
  if (windowSecs.value === secs) return;
  windowSecs.value = secs;
  void loadTraffic();
}

function selectLogKind(nextKind: NginxLogKind): void {
  logKind.value = nextKind;
  void loadLogs();
}

function selectStatusClass(nextStatus: NginxStatusClass): void {
  logStatusClass.value = nextStatus;
  void loadLogs();
}

function inspectVhostLogs(vhost: NginxVhostTrafficDto): void {
  logVhost.value = vhost.vhost_name;
  logDomain.value =
    vhost.server_names.length === 1 && vhost.server_names[0] !== NGINX_CATCH_ALL_DOMAIN
      ? vhost.server_names[0]
      : '';
  void loadLogs();
}

function refresh(): void {
  void loadTraffic();
  if (logsResult.value) {
    void loadLogs();
  }
}

watch(
  () => [props.host?.id ?? '', props.workspaceId] as const,
  () => {
    abortAll();
    snapshot.value = null;
    logsResult.value = null;
    errorMessage.value = null;
    logsError.value = null;
    expandedTopPaths.value = {};
    logVhost.value = '';
    logDomain.value = '';
    logSearch.value = '';
    void loadTraffic();
  },
  { immediate: true },
);

onUnmounted(() => {
  abortAll();
});

defineExpose({ refresh });
</script>

<template>
  <div class="traffic-panel" data-testid="host-nginx-traffic-panel">
    <div class="card traffic-toolbar">
      <div class="toolbar-left">
        <span class="toolbar-label font-mono">Window</span>
        <div class="segmented-control" role="group" aria-label="Nginx traffic window">
          <button
            v-for="w in NGINX_TRAFFIC_WINDOWS"
            :key="w.secs"
            type="button"
            class="segmented-btn font-mono"
            :class="{ 'is-active': windowSecs === w.secs }"
            :aria-pressed="windowSecs === w.secs"
            :data-testid="`nginx-traffic-window-${w.label}`"
            @click="selectWindow(w.secs)"
          >
            {{ w.label }}
          </button>
        </div>

        <label class="probe-toggle font-mono">
          <input
            v-model="probeUpstreams"
            type="checkbox"
            class="ui-switch"
            data-testid="nginx-probe-upstreams-toggle"
            @change="loadTraffic"
          />
          <span>Probe Upstreams</span>
        </label>
      </div>

      <div class="toolbar-right">
        <span v-if="snapshot" class="sub-copy font-mono tabular-nums">
          {{ snapshot.lines_parsed.toLocaleString() }} lines · {{ formatUtcTimestamp(snapshot.checked_at) }}
        </span>
        <button
          type="button"
          class="btn btn-secondary btn-sm"
          data-testid="nginx-traffic-refresh-btn"
          :disabled="!host || loading"
          @click="refresh"
        >
          <span v-if="loading" class="spinner" aria-hidden="true" />
          <BaseIcon v-else name="refresh" :size="13" />
          <span>Refresh</span>
        </button>
      </div>
    </div>

    <div v-if="errorMessage" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="15" />
      <span class="flex-1">{{ errorMessage }}</span>
      <button type="button" class="btn btn-secondary btn-xs" @click="loadTraffic">Retry</button>
    </div>

    <div v-if="loading && !snapshot" class="card skeleton-box" aria-busy="true">
      <USkeleton class="h-12 w-full" />
      <USkeleton class="h-24 w-full" />
    </div>

    <EmptyState
      v-else-if="snapshot && !snapshot.installed"
      compact
      icon="globe"
      title="Nginx is not installed on this host"
      description="Install Nginx to collect per-domain RPS, error rates, latency percentiles, and upstream health."
    />

    <template v-else-if="snapshot">
      <CompactSummaryStrip :items="summaryItems" />

      <div v-if="snapshot.truncated || snapshot.upstreams_truncated" class="warn-banner" role="status">
        <BaseIcon name="alert-triangle" :size="15" />
        <span>
          Telemetry scan bounded at edge cap
          <template v-if="snapshot.truncated"> (log scan truncated)</template>
          <template v-if="snapshot.upstreams_truncated"> (upstream probes truncated)</template>.
        </span>
      </div>

      <EmptyState
        v-if="allVhostRows.length === 0"
        compact
        icon="globe"
        title="No virtual host traffic recorded"
        description="No active vhost traffic observed within the selected window."
      />

      <div v-else class="vhost-cards" data-testid="nginx-traffic-vhosts">
        <article
          v-for="v in allVhostRows"
          :key="`${v.layout}:${v.vhost_name}`"
          class="card vhost-card"
          :data-testid="`nginx-traffic-vhost-${v.vhost_name}`"
        >
          <header class="vhost-head">
            <div class="vhost-identity">
              <strong class="vhost-name font-mono">{{ v.vhost_name }}</strong>
              <span class="badge font-mono" :class="v.enabled ? 'badge-emerald' : 'badge-neutral'">
                {{ v.enabled ? 'Enabled' : 'Disabled' }}
              </span>
              <span
                class="badge font-mono"
                :class="sslBadgeClass(v)"
                :data-testid="`nginx-traffic-ssl-${v.vhost_name}`"
              >
                SSL {{ sslBadgeText(v) }}
              </span>
              <span v-for="sn in v.server_names" :key="sn" class="badge badge-sky font-mono domain-pill">
                {{ sn }}
              </span>
            </div>

            <div class="vhost-actions">
              <button
                v-if="v.top_paths.length > 0"
                type="button"
                class="btn btn-ghost btn-xs"
                :data-testid="`nginx-top-paths-toggle-${v.vhost_name}`"
                :aria-expanded="Boolean(expandedTopPaths[v.vhost_name])"
                @click="toggleTopPaths(v.vhost_name)"
              >
                <BaseIcon :name="expandedTopPaths[v.vhost_name] ? 'chevron-up' : 'chevron-down'" :size="13" />
                <span>Top Paths ({{ v.top_paths.length }})</span>
              </button>
              <button
                type="button"
                class="btn btn-secondary btn-xs"
                :data-testid="`nginx-vhost-logs-btn-${v.vhost_name}`"
                @click="inspectVhostLogs(v)"
              >
                <BaseIcon name="logs" :size="13" />
                <span>Logs</span>
              </button>
            </div>
          </header>

          <div class="vhost-metrics-grid font-mono tabular-nums">
            <div class="metric-cell">
              <span class="cell-lbl">RPS</span>
              <strong class="cell-val">{{ formatRps(v.rps) }}</strong>
              <span class="sub-copy">{{ v.requests_total.toLocaleString() }} req</span>
            </div>
            <div class="metric-cell">
              <span class="cell-lbl">ERROR RATE</span>
              <strong
                class="cell-val"
                :class="v.server_error_rate_pct > 0 ? 'val-danger' : v.error_rate_pct > 0 ? 'val-warn' : ''"
              >
                {{ formatPct(v.error_rate_pct, 2) }}
              </strong>
              <span class="sub-copy">5xx {{ formatPct(v.server_error_rate_pct, 2) }}</span>
            </div>
            <div class="metric-cell">
              <span class="cell-lbl">BANDWIDTH</span>
              <strong class="cell-val">{{ formatRateBytes(v.bandwidth_bytes_sec) }}</strong>
              <span class="sub-copy">{{ formatBytes(v.bytes_sent_total) }}</span>
            </div>
            <div class="metric-cell">
              <span class="cell-lbl">LATENCY P50 / P95 / P99</span>
              <strong class="cell-val">
                {{ formatLatencyMs(v.latency_p50_ms) }} / {{ formatLatencyMs(v.latency_p95_ms) }} / {{ formatLatencyMs(v.latency_p99_ms) }}
              </strong>
            </div>
          </div>

          <div class="status-breakdown">
            <div class="status-bar" aria-label="HTTP status class distribution">
              <span class="seg-2xx" :style="{ width: `${statusSegmentPct(v.count_2xx, v.requests_total)}%` }" />
              <span class="seg-3xx" :style="{ width: `${statusSegmentPct(v.count_3xx, v.requests_total)}%` }" />
              <span class="seg-4xx" :style="{ width: `${statusSegmentPct(v.count_4xx, v.requests_total)}%` }" />
              <span class="seg-5xx" :style="{ width: `${statusSegmentPct(v.count_5xx, v.requests_total)}%` }" />
            </div>
            <div class="status-legend font-mono tabular-nums">
              <span class="leg-2xx">2xx: {{ v.count_2xx }}</span>
              <span class="leg-3xx">3xx: {{ v.count_3xx }}</span>
              <span class="leg-4xx">4xx: {{ v.count_4xx }}</span>
              <span class="leg-5xx">5xx: {{ v.count_5xx }}</span>
            </div>
          </div>

          <div v-if="v.upstreams.length > 0" class="upstreams-row">
            <span class="cell-lbl font-mono">UPSTREAMS</span>
            <div class="upstream-pills">
              <span v-for="u in v.upstreams" :key="u.target" class="badge font-mono tabular-nums" :class="u.reachable ? 'badge-emerald' : 'badge-rose'" :title="u.error ?? (u.reachable ? 'Reachable' : 'Unreachable')">
                <span class="status-dot-6px" :class="u.reachable ? 'dot-success' : 'dot-danger'" aria-hidden="true" />
                <span>{{ u.target }}</span>
                <span v-if="u.reachable && u.latency_ms !== null">· {{ u.latency_ms.toFixed(1) }}ms</span>
                <span v-else-if="!u.reachable">· Down</span>
              </span>
            </div>
          </div>

          <div v-if="expandedTopPaths[v.vhost_name] && v.top_paths.length > 0" class="top-paths-panel">
            <table class="operational-table">
              <thead><tr><th scope="col">Top Path</th><th scope="col" class="text-right">Requests</th><th scope="col" class="text-right">Errors</th></tr></thead>
              <tbody>
                <tr v-for="tp in v.top_paths" :key="tp.path">
                  <td class="font-mono path-cell">{{ tp.path }}</td>
                  <td class="text-right font-mono tabular-nums">{{ tp.requests.toLocaleString() }}</td>
                  <td class="text-right font-mono tabular-nums" :class="tp.error_count > 0 ? 'val-danger' : ''">{{ tp.error_count.toLocaleString() }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </article>
      </div>

      <section class="card log-explorer" data-testid="nginx-log-explorer" aria-label="Per-Domain Redacted Log Explorer">
        <header class="explorer-head">
          <div class="explorer-title-group">
            <h3 class="section-cap font-mono">PER-DOMAIN REDACTED LOG EXPLORER</h3>
            <span v-if="logsResult" class="badge badge-neutral font-mono tabular-nums">
              {{ logsResult.entries.length }} lines{{ logsResult.truncated ? ' (truncated)' : '' }}
            </span>
          </div>
          <div class="segmented-control" role="group" aria-label="Nginx log stream kind">
            <button
              v-for="lk in LOG_KIND_OPTIONS"
              :key="lk.id"
              type="button"
              class="segmented-btn"
              :class="{ 'is-active': logKind === lk.id }"
              :aria-pressed="logKind === lk.id"
              :data-testid="`nginx-logs-kind-${lk.id}`"
              @click="selectLogKind(lk.id)"
            >
              {{ lk.label }}
            </button>
          </div>
        </header>

        <div class="explorer-filters">
          <select v-model="logVhost" class="select select-sm font-mono filter-sel" aria-label="Filter logs by vhost" data-testid="nginx-logs-vhost-select" @change="loadLogs">
            <option value="">All Vhosts</option>
            <option v-for="v in allVhostRows" :key="v.vhost_name" :value="v.vhost_name">{{ v.vhost_name }}</option>
          </select>
          <input v-model="logDomain" type="text" maxlength="255" class="input input-sm font-mono filter-inp" placeholder="Domain (e.g. api.example.com)" aria-label="Filter logs by domain" data-testid="nginx-logs-domain-input" @input="scheduleLogSearch" />
          <input v-model="logSearch" type="search" maxlength="128" class="input input-sm font-mono filter-inp" placeholder="Search path, status, IP..." aria-label="Search Nginx log lines" data-testid="nginx-logs-search-input" @input="scheduleLogSearch" />
          <div v-if="logKind === NGINX_LOG_KIND.ACCESS" class="segmented-control" role="group" aria-label="HTTP status class filter">
            <button v-for="sc in STATUS_CLASS_OPTIONS" :key="sc.id" type="button" class="segmented-btn font-mono" :class="{ 'is-active': logStatusClass === sc.id }" :aria-pressed="logStatusClass === sc.id" :data-testid="`nginx-logs-status-${sc.id}`" @click="selectStatusClass(sc.id)">
              {{ sc.label }}
            </button>
          </div>
          <select v-model.number="logLimit" class="select select-sm font-mono limit-sel" aria-label="Max log lines" data-testid="nginx-logs-limit-select" @change="loadLogs">
            <option v-for="lim in LOG_LIMIT_OPTIONS" :key="lim" :value="lim">{{ lim }} lines</option>
          </select>
          <button type="button" class="btn btn-primary btn-sm" data-testid="nginx-logs-query-btn" :disabled="logsLoading" @click="loadLogs">
            <span v-if="logsLoading" class="spinner" aria-hidden="true" />
            <span>Query Logs</span>
          </button>
        </div>

        <div v-if="logsError" class="alert-banner" role="alert">
          <BaseIcon name="alert-circle" :size="15" />
          <span class="flex-1">{{ logsError }}</span>
          <button type="button" class="btn btn-secondary btn-xs" @click="loadLogs">Retry</button>
        </div>

        <div v-if="logsLoading && !logsResult" class="skeleton-box" aria-busy="true">
          <USkeleton class="h-8 w-full" />
          <USkeleton class="h-8 w-full" />
        </div>

        <EmptyState
          v-else-if="!logsResult"
          compact
          icon="logs"
          title="Query redacted Nginx logs"
          description="Select a vhost, status class, or click Query Logs to inspect secret-scrubbed access and error lines."
        />

        <EmptyState
          v-else-if="logsResult.entries.length === 0"
          compact
          icon="logs"
          title="No matching log entries"
          description="Adjust domain, status class, or search filters and retry."
        />

        <div v-else class="log-lines-box font-mono" data-testid="nginx-log-lines">
          <div v-for="(entry, idx) in logsResult.entries" :key="`${entry.ts ?? idx}-${idx}`" class="log-line-row">
            <div class="log-line-meta">
              <span v-if="entry.status !== null" class="badge font-mono" :class="httpStatusBadgeClass(entry.status)">
                {{ entry.status }}
              </span>
              <span v-if="entry.method" class="badge badge-neutral font-mono">{{ entry.method }}</span>
              <span v-if="entry.domain || entry.vhost_name" class="sub-copy">
                {{ entry.domain || entry.vhost_name }}
              </span>
              <span v-if="entry.latency_ms !== null" class="sub-copy tabular-nums">
                {{ entry.latency_ms.toFixed(1) }}ms
              </span>
              <span v-if="entry.ts" class="sub-copy tabular-nums">{{ formatUtcTimestamp(entry.ts) }}</span>
            </div>
            <div class="log-raw-line">
              <template v-for="(seg, sIdx) in splitRedactedSegments(entry.raw_line)" :key="sIdx">
                <span v-if="seg.redacted" class="redacted-chip">[REDACTED]</span>
                <template v-else>{{ seg.text }}</template>
              </template>
            </div>
          </div>
        </div>
      </section>
    </template>
  </div>
</template>

<style scoped>
.traffic-panel { display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.traffic-toolbar { padding: 12px 16px; display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.toolbar-left, .toolbar-right { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; min-width: 0; }
.toolbar-label { font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em; color: var(--text-muted); }
.probe-toggle { display: inline-flex; align-items: center; gap: 8px; font-size: 11.5px; color: var(--text-secondary); cursor: pointer; }
.warn-banner { display: flex; align-items: center; gap: 8px; padding: 8px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border); color: var(--color-status-warning); font-size: var(--text-caption); }
.skeleton-box { display: flex; flex-direction: column; gap: 8px; padding: 16px; }
.vhost-cards { display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.vhost-card { padding: 14px 16px; display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.vhost-head { display: flex; align-items: center; justify-content: space-between; gap: 8px 12px; flex-wrap: wrap; }
.vhost-identity, .vhost-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; min-width: 0; }
.vhost-name { font-size: var(--text-body-sm); color: var(--text-primary); }
.domain-pill { max-width: 240px; overflow: hidden; text-overflow: ellipsis; }
.vhost-metrics-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 10px; }
.metric-cell { padding: 8px 10px; border-radius: var(--rounded-md); background-color: var(--surface-1); border: 1px solid var(--color-border-subtle); display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.cell-lbl { font-size: 10px; font-weight: 600; letter-spacing: 0.05em; color: var(--text-muted); }
.cell-val { font-size: 13px; font-weight: 600; color: var(--text-primary); }
.val-danger { color: var(--color-status-offline); }
.val-warn { color: var(--color-status-warning); }
.status-breakdown { display: flex; flex-direction: column; gap: 6px; }
.status-bar { display: flex; width: 100%; height: 7px; border-radius: 999px; background-color: var(--bg-meter-track); overflow: hidden; }
.seg-2xx { background-color: var(--color-status-online); }
.seg-3xx { background-color: var(--color-primary); }
.seg-4xx { background-color: var(--color-status-warning); }
.seg-5xx { background-color: var(--color-status-offline); }
.status-legend { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; font-size: 11px; }
.leg-2xx { color: var(--color-status-online); }
.leg-3xx { color: var(--color-primary); }
.leg-4xx { color: var(--color-status-warning); }
.leg-5xx { color: var(--color-status-offline); }
.upstreams-row { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.upstream-pills { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.top-paths-panel { border-top: 1px solid var(--color-border-subtle); padding-top: 10px; overflow-x: auto; }
.path-cell { overflow-wrap: anywhere; font-size: 11.5px; }
.log-explorer { padding: 14px 16px; display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.explorer-head { display: flex; align-items: center; justify-content: space-between; gap: 8px 12px; flex-wrap: wrap; }
.explorer-title-group { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.section-cap { font-size: 11px; font-weight: 600; letter-spacing: 0.05em; color: var(--text-muted); margin: 0; }
.explorer-filters { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; min-width: 0; }
.filter-sel { width: auto; min-width: 150px; max-width: 220px; }
.filter-inp { width: auto; min-width: 170px; flex: 1 1 180px; }
.limit-sel { width: auto; min-width: 108px; }
.log-lines-box { display: flex; flex-direction: column; gap: 6px; max-height: 420px; overflow-y: auto; padding: 10px; border-radius: var(--rounded-md); background-color: var(--bg-terminal); border: 1px solid var(--color-border-subtle); font-size: 11.5px; }
.log-line-row { display: flex; flex-direction: column; gap: 4px; padding-bottom: 6px; border-bottom: 1px solid var(--color-border-row); }
.log-line-row:last-child { border-bottom: 0; padding-bottom: 0; }
.log-line-meta { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.log-raw-line { color: var(--text-primary); white-space: pre-wrap; overflow-wrap: anywhere; line-height: 1.45; }
.redacted-chip { display: inline-block; padding: 0 4px; border-radius: var(--rounded-sm); background-color: var(--bg-pill-amber); border: 1px solid var(--border-pill-amber); color: var(--fg-pill-amber); font-size: 10.5px; font-weight: 600; }
.sub-copy { font-size: 11px; color: var(--text-muted); }
</style>
