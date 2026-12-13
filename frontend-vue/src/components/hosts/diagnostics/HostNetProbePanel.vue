<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import { ApiError } from '@/api/client';
import {
  NET_PROBE_HTTP_METHOD,
  NET_PROBE_KIND,
  NET_PROBE_TIMEOUT_BOUNDS,
  runHostNetProbe,
  type NetProbeHttpMethod,
  type NetProbeKind,
  type NetProbeResult,
} from '@/api/hostDiagnostics';
import type { HostSummaryDto } from '@/api/hosts';
import { CAPABILITY, RESOURCE_KIND } from '@/api/iam';
import BaseIcon from '@/components/common/BaseIcon.vue';
import { useAuthStore } from '@/stores/authStore';
import { formatCertDaysRemaining, formatUtcTimestamp, isAbortError, splitRedactedSegments } from '@/utils/format';

const props = defineProps<{
  host: HostSummaryDto;
  workspaceId?: string;
}>();

const auth = useAuthStore();

const PROBE_KIND_OPTIONS: readonly { id: NetProbeKind; label: string; hint: string }[] = [
  { id: NET_PROBE_KIND.DNS, label: 'DNS', hint: 'Resolve A / AAAA records from host' },
  { id: NET_PROBE_KIND.TCP, label: 'TCP', hint: 'Measure TCP handshake reachability' },
  { id: NET_PROBE_KIND.TLS, label: 'TLS', hint: 'Inspect peer TLS handshake & certificate' },
  { id: NET_PROBE_KIND.HTTP, label: 'HTTP', hint: 'Execute bounded GET/HEAD probe' },
];

const probeKind = ref<NetProbeKind>(NET_PROBE_KIND.DNS);
const target = ref('');
const portText = ref('');
const httpMethod = ref<NetProbeHttpMethod>(NET_PROBE_HTTP_METHOD.GET);
const timeoutMs = ref<number>(NET_PROBE_TIMEOUT_BOUNDS.DEFAULT_MS);
const allowPrivateTargets = ref(false);

const running = ref(false);
const errorMessage = ref<string | null>(null);
const result = ref<NetProbeResult | null>(null);

let activeController: AbortController | null = null;
let runEpoch = 0;

const canExecuteProbe = computed(
  () =>
    (auth.isCustomPolicyOnly || auth.isOperatorOrHigher) &&
    auth.can(CAPABILITY.HOSTS_READ, {
      resourceKind: RESOURCE_KIND.NODE,
      resourceId: props.host.id,
      clusterId: props.host.cluster_id ?? null,
    }),
);

const needsPort = computed(
  () => probeKind.value === NET_PROBE_KIND.TCP || probeKind.value === NET_PROBE_KIND.TLS,
);
const isHttpProbe = computed(() => probeKind.value === NET_PROBE_KIND.HTTP);

const targetPlaceholder = computed(() => {
  if (probeKind.value === NET_PROBE_KIND.HTTP) return 'https://example.com/health';
  return 'example.com';
});

const portPlaceholder = computed(() =>
  probeKind.value === NET_PROBE_KIND.TLS ? '443 (default)' : 'e.g. 5432',
);

const resolvedIps = computed(() => result.value?.resolved_ips ?? []);
const hasTlsInfo = computed(() =>
  Boolean(
    result.value?.tls_subject ||
      result.value?.tls_issuer ||
      result.value?.tls_protocol ||
      result.value?.tls_not_after,
  ),
);

function selectProbeKind(kind: NetProbeKind): void {
  probeKind.value = kind;
  errorMessage.value = null;
  if (kind === NET_PROBE_KIND.TCP && !portText.value.trim()) {
    portText.value = '443';
  }
}

function validateInput(): string | null {
  const cleanTarget = target.value.trim();
  if (!cleanTarget) return 'Enter a target hostname, IP, or URL.';
  if (probeKind.value === NET_PROBE_KIND.TCP) {
    const parsedPort = Number.parseInt(portText.value.trim(), 10);
    if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
      return 'TCP probe requires a valid port between 1 and 65535.';
    }
  } else if (probeKind.value === NET_PROBE_KIND.TLS && portText.value.trim()) {
    const parsedPort = Number.parseInt(portText.value.trim(), 10);
    if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
      return 'TLS port must be between 1 and 65535.';
    }
  }
  const timeoutVal = Number(timeoutMs.value);
  if (
    !Number.isFinite(timeoutVal) ||
    timeoutVal < NET_PROBE_TIMEOUT_BOUNDS.MIN_MS ||
    timeoutVal > NET_PROBE_TIMEOUT_BOUNDS.MAX_MS
  ) {
    return `Timeout must be between ${NET_PROBE_TIMEOUT_BOUNDS.MIN_MS} and ${NET_PROBE_TIMEOUT_BOUNDS.MAX_MS} ms.`;
  }
  return null;
}

async function handleRunProbe(): Promise<void> {
  if (!canExecuteProbe.value || running.value) return;
  const validationErr = validateInput();
  if (validationErr) {
    errorMessage.value = validationErr;
    return;
  }

  runEpoch += 1;
  const myEpoch = runEpoch;
  activeController?.abort();
  const ctrl = new AbortController();
  activeController = ctrl;

  running.value = true;
  errorMessage.value = null;

  try {
    const parsedPort = portText.value.trim() ? Number.parseInt(portText.value.trim(), 10) : undefined;
    const res = await runHostNetProbe(
      props.host.id,
      {
        probe_kind: probeKind.value,
        target: target.value.trim(),
        ...(needsPort.value && parsedPort !== undefined ? { port: parsedPort } : {}),
        ...(isHttpProbe.value ? { http_method: httpMethod.value } : {}),
        timeout_ms: Math.trunc(Number(timeoutMs.value)),
        allow_private_targets: allowPrivateTargets.value,
      },
      ctrl.signal,
    );
    if (myEpoch !== runEpoch || ctrl.signal.aborted) return;
    result.value = res.data;
  } catch (err) {
    if (isAbortError(err) || myEpoch !== runEpoch) return;
    result.value = null;
    errorMessage.value =
      err instanceof ApiError || err instanceof Error
        ? err.message
        : 'Network probe failed on target host.';
  } finally {
    if (myEpoch === runEpoch) {
      running.value = false;
      activeController = null;
    }
  }
}

watch(
  () => props.host.id,
  () => {
    runEpoch += 1;
    activeController?.abort();
    activeController = null;
    running.value = false;
    result.value = null;
    errorMessage.value = null;
  },
);

onUnmounted(() => {
  runEpoch += 1;
  activeController?.abort();
  activeController = null;
});
function refresh(): void {
  if (target.value.trim() && result.value) {
    void handleRunProbe();
  }
}

defineExpose({ refresh });
</script>

<template>
  <section class="diag-panel" data-testid="host-net-probe-panel" aria-label="Host network probe">
    <div class="panel-head">
      <div>
        <h3 class="panel-title">Zero-SSH Network Probe</h3>
        <p class="panel-sub">
          Execute bounded DNS, TCP, TLS, or HTTP probes directly from
          <span class="font-mono text-[var(--text-primary)]">{{ host.hostname }}</span>.
        </p>
      </div>
      <span class="badge badge-neutral font-mono">SSRF Guarded</span>
    </div>

    <div v-if="!canExecuteProbe" class="tone-banner-info" role="status" data-testid="net-probe-readonly-banner">
      <BaseIcon name="lock" :size="15" />
      <span>Running host network probes requires Operator+ role (or explicit policy) and <span class="font-mono">hosts:read</span> capability.</span>
    </div>

    <form class="probe-form card" @submit.prevent="handleRunProbe">
      <div class="kind-row" role="group" aria-label="Probe protocol">
        <button
          v-for="opt in PROBE_KIND_OPTIONS"
          :key="opt.id"
          type="button"
          class="kind-pill"
          :class="{ 'is-active': probeKind === opt.id }"
          :data-testid="`net-probe-kind-${opt.id}`"
          :aria-pressed="probeKind === opt.id"
          @click="selectProbeKind(opt.id)"
        >
          {{ opt.label }}
        </button>
      </div>

      <div class="probe-grid">
        <label class="field-group field-target">
          <span class="field-label">Target</span>
          <input
            v-model="target"
            type="text"
            class="input font-mono"
            :placeholder="targetPlaceholder"
            autocomplete="off"
            data-testid="net-probe-target-input"
            :disabled="!canExecuteProbe || running"
          />
        </label>

        <label v-if="needsPort" class="field-group">
          <span class="field-label">Port</span>
          <input
            v-model="portText"
            type="number"
            min="1"
            max="65535"
            class="input font-mono"
            :placeholder="portPlaceholder"
            data-testid="net-probe-port-input"
            :disabled="!canExecuteProbe || running"
          />
        </label>

        <label v-if="isHttpProbe" class="field-group">
          <span class="field-label">Method</span>
          <select
            v-model="httpMethod"
            class="select font-mono"
            data-testid="net-probe-http-method"
            :disabled="!canExecuteProbe || running"
          >
            <option :value="NET_PROBE_HTTP_METHOD.GET">GET</option>
            <option :value="NET_PROBE_HTTP_METHOD.HEAD">HEAD</option>
          </select>
        </label>

        <label class="field-group">
          <span class="field-label">Timeout (ms)</span>
          <input
            v-model.number="timeoutMs"
            type="number"
            :min="NET_PROBE_TIMEOUT_BOUNDS.MIN_MS"
            :max="NET_PROBE_TIMEOUT_BOUNDS.MAX_MS"
            step="100"
            class="input font-mono"
            data-testid="net-probe-timeout-input"
            :disabled="!canExecuteProbe || running"
          />
        </label>
      </div>

      <div class="form-footer">
        <label class="toggle-label">
          <input
            v-model="allowPrivateTargets"
            type="checkbox"
            data-testid="net-probe-allow-private"
            :disabled="!canExecuteProbe || running"
          />
          <span>Allow RFC 1918 private targets (requires agent opt-in; cloud metadata stays blocked)</span>
        </label>
        <button
          type="submit"
          class="btn btn-primary"
          data-testid="net-probe-run-btn"
          :disabled="!canExecuteProbe || running || !target.trim()"
          @click.prevent="handleRunProbe"
        >
          <span v-if="running" class="spinner" aria-hidden="true" />
          <BaseIcon v-else name="globe" :size="14" />
          <span>{{ running ? 'Probing...' : 'Run Probe' }}</span>
        </button>
      </div>
    </form>

    <div v-if="errorMessage" class="alert-banner" role="alert" data-testid="net-probe-error">
      <BaseIcon name="alert-circle" :size="15" />
      <span>{{ errorMessage }}</span>
    </div>

    <div v-if="result" class="card result-card" data-testid="net-probe-result">
      <div class="result-head">
        <div class="result-badges">
          <span class="badge font-mono" :class="result.ok ? 'badge-emerald' : 'badge-rose'">
            {{ result.ok ? 'REACHABLE' : 'FAILED' }}
          </span>
          <span class="badge badge-sky font-mono">{{ result.probe_kind.toUpperCase() }}</span>
          <span class="badge badge-neutral font-mono tabular-nums">{{ result.latency_ms }} ms</span>
          <span v-if="result.http_status" class="badge font-mono" :class="result.http_status < 400 ? 'badge-emerald' : 'badge-amber'">
            HTTP {{ result.http_status }}
          </span>
        </div>
        <span class="font-mono text-xs text-[var(--text-secondary)] break-all">{{ result.target }}</span>
      </div>

      <div v-if="result.error" class="alert-banner" role="alert">
        <BaseIcon name="alert-triangle" :size="14" />
        <span class="font-mono">{{ result.error }}</span>
      </div>

      <div v-if="resolvedIps.length > 0" class="detail-section">
        <span class="detail-label">Resolved Addresses</span>
        <div class="chip-row">
          <span v-for="ip in resolvedIps" :key="ip" class="badge badge-neutral font-mono">{{ ip }}</span>
        </div>
      </div>

      <div v-if="hasTlsInfo" class="detail-section">
        <span class="detail-label">TLS Handshake &amp; Certificate</span>
        <dl class="kv-grid">
          <div v-if="result.tls_protocol" class="kv-item">
            <dt>Protocol</dt>
            <dd class="font-mono">{{ result.tls_protocol }}</dd>
          </div>
          <div v-if="result.tls_days_remaining !== undefined && result.tls_days_remaining !== null" class="kv-item">
            <dt>Expiry</dt>
            <dd class="font-mono">{{ formatCertDaysRemaining(result.tls_days_remaining) }}</dd>
          </div>
          <div v-if="result.tls_subject" class="kv-item kv-wide">
            <dt>Subject</dt>
            <dd class="font-mono break-all">{{ result.tls_subject }}</dd>
          </div>
          <div v-if="result.tls_issuer" class="kv-item kv-wide">
            <dt>Issuer</dt>
            <dd class="font-mono break-all">{{ result.tls_issuer }}</dd>
          </div>
          <div v-if="result.tls_not_after" class="kv-item kv-wide">
            <dt>Not After</dt>
            <dd class="font-mono">{{ formatUtcTimestamp(result.tls_not_after) }}</dd>
          </div>
        </dl>
      </div>

      <div v-if="result.body_snippet" class="detail-section">
        <span class="detail-label">Response Snippet (Redacted)</span>
        <pre class="snippet-pre font-mono"><template v-for="(seg, idx) in splitRedactedSegments(result.body_snippet)" :key="idx"><span v-if="seg.redacted" class="redacted-chip" data-testid="redacted-chip">[REDACTED]</span><template v-else>{{ seg.text }}</template></template></pre>
      </div>
    </div>

    <div v-else-if="!running && !errorMessage" class="empty-hint">
      Select a protocol and run a bounded probe to inspect DNS, TCP reachability, TLS certificates, or HTTP health from this host.
    </div>
  </section>
</template>

<style scoped>
.diag-panel { display: flex; flex-direction: column; gap: 12px; }
.panel-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.panel-title { font-size: var(--text-title-sm); font-weight: 600; color: var(--text-primary); margin: 0; }
.tone-banner-info { display: flex; align-items: center; gap: 8px; padding: 10px 12px; border-radius: var(--rounded-md); background: var(--bg-pill-sky); border: 1px solid var(--border-pill-sky); color: var(--fg-pill-sky); font-size: var(--text-caption); }
.panel-sub { font-size: var(--text-caption); color: var(--text-muted); margin: 2px 0 0; }
.probe-form { padding: 14px; display: flex; flex-direction: column; gap: 12px; }
.kind-row { display: flex; gap: 8px; flex-wrap: wrap; }
.kind-pill {
  min-height: 32px;
  padding: 0 12px;
  border-radius: var(--rounded-md);
  border: 1px solid var(--color-border-subtle);
  background: var(--surface-2);
  color: var(--text-secondary);
  font-size: var(--text-caption);
  font-weight: 600;
  cursor: pointer;
}
.kind-pill.is-active {
  background: var(--bg-pill-sky);
  border-color: var(--border-pill-sky);
  color: var(--fg-pill-sky);
}
.probe-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; }
.field-target { grid-column: span 2; }
.field-group { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
.form-footer { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.toggle-label { display: inline-flex; align-items: center; gap: 8px; font-size: var(--text-caption); color: var(--text-secondary); cursor: pointer; }
.result-card { padding: 14px; display: flex; flex-direction: column; gap: 12px; }
.result-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
.result-badges, .chip-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.detail-section { display: flex; flex-direction: column; gap: 6px; padding-top: 8px; border-top: 1px solid var(--color-border-row); }
.detail-label { font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.04em; color: var(--text-muted); }
.kv-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 8px 12px; margin: 0; }
.kv-item { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.kv-wide { grid-column: span 2; }
.kv-item dt { font-size: 11px; color: var(--text-muted); }
.kv-item dd { margin: 0; font-size: var(--text-caption); color: var(--text-primary); }
.snippet-pre {
  margin: 0;
  padding: 10px 12px;
  border-radius: var(--rounded-sm);
  background: var(--bg-terminal);
  border: 1px solid var(--color-border-subtle);
  color: var(--text-secondary);
  font-size: 12px;
  max-height: 200px;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-word;
}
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
.empty-hint {
  padding: 18px;
  border-radius: var(--rounded-md);
  border: 1px dashed var(--color-border-subtle);
  color: var(--text-muted);
  font-size: var(--text-body-sm);
  text-align: center;
}
@media (max-width: 767px) {
  .field-target, .kv-wide { grid-column: span 1; }
  .kind-pill, .btn { min-height: 44px; min-width: 44px; }
}
</style>
