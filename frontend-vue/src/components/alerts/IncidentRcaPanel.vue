<script setup lang="ts">
import { computed, getCurrentInstance, onUnmounted, ref, watch } from 'vue';
import type { IncidentDto } from '@/api/alerts';
import {
  ALERT_SEVERITY_LEVEL,
  RCA_ENGINE,
  RCA_STATUS,
  RCA_TIMELINE_KIND,
  getIncidentRca,
  triggerIncidentRca,
  type IncidentRcaEvidence,
  type IncidentRcaReportDto,
  type IncidentRcaTimelineEntry,
} from '@/api/m6Gov';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import { capitalizeLabel, formatBytes, formatUtcTimestamp, isAbortError } from '@/utils/format';

const MAX_POLL_ATTEMPTS = 24;
const POLL_INTERVAL_MS = 2_500;

const props = defineProps<{
  incident: IncidentDto;
  isOperatorOrHigher: boolean;
}>();

const report = ref<IncidentRcaReportDto | null>(null);
const loading = ref(false);
const triggering = ref(false);
const errorMessage = ref<string | null>(null);

let activeController: AbortController | null = null;
let pollTimer: ReturnType<typeof setTimeout> | null = null;
let pollAttempts = 0;
let epoch = 0;

function clearPollTimer(): void {
  if (pollTimer !== null) {
    clearTimeout(pollTimer);
    pollTimer = null;
  }
}

function abortInFlight(): void {
  clearPollTimer();
  activeController?.abort();
  activeController = null;
}

function containsRedactedMarker(value: unknown): boolean {
  if (value === null || value === undefined) return false;
  if (typeof value === 'string') {
    return value.includes('[REDACTED') || value.includes('***REDACTED');
  }
  try {
    const serialized = JSON.stringify(value);
    return serialized.includes('[REDACTED') || serialized.includes('***REDACTED');
  } catch {
    return false;
  }
}

function isInProgressStatus(status: string | null | undefined): boolean {
  return status === RCA_STATUS.QUEUED || status === RCA_STATUS.RUNNING;
}

const isInProgress = computed(() => isInProgressStatus(report.value?.status));

const engineLabel = computed(() => {
  switch (report.value?.engine) {
    case RCA_ENGINE.LLM:
      return 'LLM (Redacted)';
    case RCA_ENGINE.DETERMINISTIC:
      return 'Deterministic';
    default:
      return report.value?.engine ? capitalizeLabel(report.value.engine) : 'Deterministic';
  }
});

const isLlmEngine = computed(() => report.value?.engine === RCA_ENGINE.LLM);

const engineBadgeClass = computed(() =>
  isLlmEngine.value ? 'badge-k8s' : 'badge-docker',
);

const hasAnyRedaction = computed(
  () =>
    containsRedactedMarker(report.value?.root_cause_summary) ||
    containsRedactedMarker(report.value?.timeline_json) ||
    containsRedactedMarker(report.value?.evidence_json),
);

const sortedTimeline = computed<IncidentRcaTimelineEntry[]>(() => {
  const entries = Array.isArray(report.value?.timeline_json) ? report.value.timeline_json : [];
  return [...entries].sort((a, b) => {
    const ta = Date.parse(a.ts);
    const tb = Date.parse(b.ts);
    if (Number.isNaN(ta) || Number.isNaN(tb)) return 0;
    return ta - tb;
  });
});

const evidence = computed<IncidentRcaEvidence>(() => report.value?.evidence_json ?? {});

const remediationSteps = computed<string[]>(() =>
  Array.isArray(report.value?.remediation_steps) ? report.value.remediation_steps : [],
);

const remediationCopyText = computed(() =>
  remediationSteps.value.map((step, idx) => `${idx + 1}. ${step}`).join('\n'),
);

const instance = getCurrentInstance();

const doctorHref = computed(() => {
  const nodeId = props.incident.node_id?.trim();
  if (!nodeId) return null;
  return `/hosts?tab=doctor&node=${encodeURIComponent(nodeId)}`;
});

function navigateToDoctor(event: MouseEvent): void {
  const nodeId = props.incident.node_id?.trim();
  if (!nodeId) return;
  const router = instance?.appContext.config.globalProperties.$router as
    | { push?: (to: { path: string; query: Record<string, string> }) => Promise<unknown> | void }
    | undefined;
  if (router?.push) {
    event.preventDefault();
    void router.push({ path: '/hosts', query: { tab: 'doctor', node: nodeId } });
  }
}

function schedulePollIfActive(myEpoch: number): void {
  clearPollTimer();
  if (!isInProgressStatus(report.value?.status) || pollAttempts >= MAX_POLL_ATTEMPTS) {
    return;
  }
  pollTimer = setTimeout(() => {
    if (myEpoch !== epoch) return;
    pollAttempts += 1;
    void fetchRcaStatus(false);
  }, POLL_INTERVAL_MS);
}

async function fetchRcaStatus(resetPollCount = true): Promise<void> {
  const myEpoch = epoch;
  const incidentId = props.incident.id;
  clearPollTimer();
  activeController?.abort();
  const controller = new AbortController();
  activeController = controller;

  if (resetPollCount) {
    pollAttempts = 0;
  }
  if (!report.value) {
    loading.value = true;
  }
  errorMessage.value = null;

  try {
    const res = await getIncidentRca(incidentId, controller.signal);
    if (myEpoch !== epoch || controller.signal.aborted || props.incident.id !== incidentId) {
      return;
    }
    report.value = res;
    if (res && isInProgressStatus(res.status)) {
      schedulePollIfActive(myEpoch);
    }
  } catch (err) {
    if (isAbortError(err) || myEpoch !== epoch) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to load incident RCA.';
  } finally {
    if (myEpoch === epoch) {
      loading.value = false;
    }
  }
}

async function handleTriggerRca(): Promise<void> {
  if (!props.isOperatorOrHigher || triggering.value) return;
  const myEpoch = epoch;
  const incidentId = props.incident.id;
  triggering.value = true;
  errorMessage.value = null;
  clearPollTimer();
  activeController?.abort();
  const controller = new AbortController();
  activeController = controller;
  pollAttempts = 0;

  try {
    const env = await triggerIncidentRca(incidentId, controller.signal);
    if (myEpoch !== epoch || controller.signal.aborted || props.incident.id !== incidentId) {
      return;
    }
    report.value = env.data;
    if (isInProgressStatus(env.data.status)) {
      schedulePollIfActive(myEpoch);
    }
  } catch (err) {
    if (isAbortError(err) || myEpoch !== epoch) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to enqueue RCA job.';
  } finally {
    if (myEpoch === epoch) {
      triggering.value = false;
    }
  }
}

function timelineKindLabel(kind: string): string {
  switch (kind) {
    case RCA_TIMELINE_KIND.INCIDENT:
      return 'Incident Opened';
    case RCA_TIMELINE_KIND.OTEL_SPAN:
      return 'OTel Error Span';
    case RCA_TIMELINE_KIND.AUDIT_EVENT:
      return 'Audit';
    case RCA_TIMELINE_KIND.FAILED_BACKUP:
      return 'Backup Fail';
    case RCA_TIMELINE_KIND.CONFIG_DRIFT:
      return 'Config Drift';
    case RCA_TIMELINE_KIND.METRIC_SAMPLE:
      return 'Metric';
    case RCA_TIMELINE_KIND.SIBLING_INCIDENT:
      return 'Sibling';
    default:
      return capitalizeLabel(kind.replaceAll('_', ' '));
  }
}

function timelineEntrySummary(entry: IncidentRcaTimelineEntry): string {
  switch (entry.kind) {
    case RCA_TIMELINE_KIND.INCIDENT:
      return [entry.title, entry.summary, entry.fingerprint].filter(Boolean).join(' — ') || 'Incident opened';
    case RCA_TIMELINE_KIND.OTEL_SPAN: {
      const status = entry.http_status ? `HTTP ${entry.http_status}` : '';
      const dur = typeof entry.duration_us === 'number' ? `${Math.round(entry.duration_us / 1000)} ms` : '';
      return [entry.service, entry.span, status, dur].filter(Boolean).join(' · ');
    }
    case RCA_TIMELINE_KIND.AUDIT_EVENT:
      return [entry.action, entry.target_type, entry.target_id].filter(Boolean).join(' · ');
    case RCA_TIMELINE_KIND.FAILED_BACKUP:
      return [entry.run_id ? `Run ${entry.run_id.slice(0, 8)}` : '', entry.error].filter(Boolean).join(' — ');
    default:
      return [entry.title, entry.summary, entry.error].filter(Boolean).join(' — ') || entry.kind;
  }
}

function timelineBadgeClass(entry: IncidentRcaTimelineEntry): string {
  if (
    entry.kind === RCA_TIMELINE_KIND.FAILED_BACKUP ||
    entry.kind === RCA_TIMELINE_KIND.OTEL_SPAN ||
    (entry.http_status ?? 0) >= 500 ||
    entry.severity === ALERT_SEVERITY_LEVEL.CRITICAL
  ) {
    return 'badge-rose';
  }
  if (entry.kind === RCA_TIMELINE_KIND.CONFIG_DRIFT || entry.severity === ALERT_SEVERITY_LEVEL.WARNING) {
    return 'badge-amber';
  }
  return 'badge-neutral';
}

watch(
  () => props.incident.id,
  () => {
    epoch += 1;
    abortInFlight();
    report.value = null;
    errorMessage.value = null;
    triggering.value = false;
    pollAttempts = 0;
    void fetchRcaStatus(true);
  },
  { immediate: true },
);

onUnmounted(() => {
  epoch += 1;
  abortInFlight();
});
</script>

<template>
  <section class="rca-panel card" data-testid="incident-rca-panel" aria-label="Incident Root Cause Analysis">
    <header class="rca-header">
      <div class="rca-title-group">
        <BaseIcon name="activity" :size="15" />
        <h3 class="section-cap font-mono">ROOT CAUSE ANALYSIS</h3>
        <span
          v-if="report?.status === RCA_STATUS.COMPLETED"
          class="badge"
          :class="engineBadgeClass"
          data-testid="rca-engine-badge"
        >
          {{ engineLabel }}
        </span>
        <span
          v-if="hasAnyRedaction"
          class="badge badge-amber"
          title="Sensitive strings scrubbed via InStreamRedactor"
          data-testid="rca-redacted-badge"
        >
          Redacted
        </span>
      </div>

      <div class="rca-header-actions">
        <span v-if="report?.completed_at" class="rca-timestamp font-mono">
          {{ formatUtcTimestamp(report.completed_at) }}
        </span>
        <a
          v-if="doctorHref"
          :href="doctorHref"
          class="btn btn-secondary btn-xs"
          data-testid="rca-open-doctor-link"
          @click="navigateToDoctor"
        >
          <BaseIcon name="lucide:stethoscope" :size="12" />
          <span>Open Cluster Doctor / Node Rescue</span>
        </a>
        <button
          v-if="report?.status === RCA_STATUS.COMPLETED && isOperatorOrHigher"
          type="button"
          class="btn btn-secondary btn-xs"
          data-testid="rca-rerun-btn"
          :disabled="triggering"
          @click="handleTriggerRca"
        >
          <span v-if="triggering" class="spinner" aria-hidden="true" />
          <BaseIcon v-else name="refresh" :size="12" />
          <span>Re-run RCA</span>
        </button>
      </div>
    </header>

    <div v-if="loading && !report" class="rca-state-box" data-testid="rca-loading-state" aria-busy="true">
      <USkeleton class="h-4 w-2/3" />
      <USkeleton class="h-3 w-full" />
      <USkeleton class="h-3 w-4/5" />
    </div>

    <div v-else-if="isInProgress" class="rca-state-box" data-testid="rca-running-state">
      <div class="rca-running-head">
        <span class="spinner" aria-hidden="true" />
        <span class="rca-running-title">
          {{
            report?.status === RCA_STATUS.QUEUED
              ? 'Queued for RCA correlation...'
              : 'Correlating telemetry, OTel spans, drift, and audit signals...'
          }}
        </span>
      </div>
      <USkeleton class="h-3 w-full" />
      <USkeleton class="h-3 w-5/6" />
      <div class="rca-inline-actions">
        <button
          type="button"
          class="btn btn-secondary btn-xs"
          data-testid="rca-refresh-btn"
          @click="fetchRcaStatus(false)"
        >
          <BaseIcon name="refresh" :size="12" />
          <span>Refresh Status</span>
        </button>
      </div>
    </div>

    <div v-else-if="report?.status === RCA_STATUS.FAILED || errorMessage" class="rca-state-box" data-testid="rca-failed-state">
      <UAlert
        color="error"
        variant="subtle"
        :title="report?.status === RCA_STATUS.FAILED ? 'RCA analysis failed' : 'Unable to complete RCA request'"
        :description="report?.error_message || errorMessage || 'RCA job did not complete.'"
      />
      <div v-if="isOperatorOrHigher" class="rca-inline-actions">
        <button
          type="button"
          class="btn btn-secondary btn-xs"
          data-testid="rca-retry-btn"
          :disabled="triggering"
          @click="handleTriggerRca"
        >
          <span v-if="triggering" class="spinner" aria-hidden="true" />
          <BaseIcon v-else name="refresh" :size="12" />
          <span>Retry RCA</span>
        </button>
      </div>
    </div>

    <div v-else-if="report?.status === RCA_STATUS.COMPLETED" class="rca-completed-stack" data-testid="rca-completed-state">
      <div
        role="note"
        data-testid="rca-untrusted-telemetry-notice"
        class="rca-advisory-notice"
        :class="isLlmEngine ? 'is-llm' : 'is-deterministic'"
      >
        <BaseIcon
          :name="isLlmEngine ? 'alert-triangle' : 'info'"
          :size="15"
          class="rca-advisory-icon"
          aria-hidden="true"
        />
        <div class="rca-advisory-body">
          <span v-if="isLlmEngine" class="rca-advisory-title">LLM-Assisted Telemetry Advisory</span>
          <p class="rca-advisory-copy">
            AI-assisted RCA summaries and remediation steps are generated from untrusted host/cluster telemetry. Verify commands and root cause independently before executing.
          </p>
        </div>
      </div>

      <div v-if="report.root_cause_summary" class="rca-summary-box">
        <div class="rca-subhead">
          <span class="rca-label font-mono">SUMMARY</span>
          <CopyButton :value="report.root_cause_summary" size="xs" label="Copy" aria-label="Copy RCA summary" />
        </div>
        <p class="rca-summary-copy">{{ report.root_cause_summary }}</p>
      </div>

      <div v-if="remediationSteps.length > 0" class="rca-block">
        <div class="rca-subhead">
          <span class="rca-label font-mono">REMEDIATION STEPS ({{ remediationSteps.length }})</span>
          <CopyButton :value="remediationCopyText" size="xs" label="Copy Steps" aria-label="Copy remediation steps" />
        </div>
        <ol class="rca-steps-list">
          <li v-for="(step, idx) in remediationSteps" :key="idx">{{ step }}</li>
        </ol>
      </div>

      <div v-if="sortedTimeline.length > 0" class="rca-block">
        <div class="rca-subhead">
          <span class="rca-label font-mono">CHRONOLOGICAL TIMELINE ({{ sortedTimeline.length }})</span>
        </div>
        <ul class="rca-timeline-list">
          <li v-for="(entry, idx) in sortedTimeline" :key="`${entry.ts}-${idx}`" class="rca-timeline-item">
            <span class="rca-tl-ts font-mono">{{ formatUtcTimestamp(entry.ts) }}</span>
            <span class="badge" :class="timelineBadgeClass(entry)">{{ timelineKindLabel(entry.kind) }}</span>
            <span class="rca-tl-desc">{{ timelineEntrySummary(entry) }}</span>
          </li>
        </ul>
      </div>

      <div class="rca-block">
        <div class="rca-subhead">
          <span class="rca-label font-mono">CORRELATED EVIDENCE</span>
        </div>

        <div v-if="evidence.signals && evidence.signals.length > 0" class="rca-evidence-card">
          <h4 class="rca-ev-title">Signals ({{ evidence.signals.length }})</h4>
          <ul class="rca-ev-list">
            <li v-for="(sig, idx) in evidence.signals" :key="idx">{{ sig }}</li>
          </ul>
        </div>

        <div class="rca-evidence-grid">
          <div v-if="evidence.metrics_samples && evidence.metrics_samples.length > 0" class="rca-evidence-card">
            <h4 class="rca-ev-title">Metrics Samples ({{ evidence.metrics_samples.length }})</h4>
            <ul class="rca-ev-list font-mono">
              <li v-for="(sample, idx) in evidence.metrics_samples.slice(0, 5)" :key="idx">
                {{ formatUtcTimestamp(sample.recorded_at) }} ·
                CPU {{ typeof sample.cpu_pct === 'number' ? `${sample.cpu_pct.toFixed(1)}%` : '--' }} ·
                Load {{ typeof sample.load_1m === 'number' ? sample.load_1m.toFixed(2) : '--' }}
                <template v-if="typeof sample.mem_used_bytes === 'number'">
                  · Mem {{ formatBytes(sample.mem_used_bytes) }}
                </template>
              </li>
            </ul>
          </div>

          <div v-if="evidence.otel_spans && evidence.otel_spans.length > 0" class="rca-evidence-card">
            <h4 class="rca-ev-title">OTel Spans ({{ evidence.otel_spans.length }})</h4>
            <ul class="rca-ev-list font-mono">
              <li v-for="(span, idx) in evidence.otel_spans.slice(0, 5)" :key="idx">
                <template v-if="span.started_at">{{ formatUtcTimestamp(span.started_at) }} · </template>
                {{ span.service_name || 'service' }} · {{ span.span_name || 'span' }}
                <span v-if="span.http_status" class="badge badge-rose">HTTP {{ span.http_status }}</span>
                <template v-if="typeof span.duration_us === 'number'">
                  · {{ Math.round(span.duration_us / 1000) }}ms
                </template>
              </li>
            </ul>
          </div>

          <div v-if="evidence.audit_events && evidence.audit_events.length > 0" class="rca-evidence-card">
            <h4 class="rca-ev-title">Audit Events ({{ evidence.audit_events.length }})</h4>
            <ul class="rca-ev-list font-mono">
              <li v-for="(ev, idx) in evidence.audit_events.slice(0, 5)" :key="idx" class="rca-ev-row">
                <span>{{ ev.action }} · {{ ev.target_type }}:{{ ev.target_id }}</span>
                <span v-if="containsRedactedMarker(ev)" class="badge badge-amber">Redacted</span>
                <CopyButton :value="ev.target_id" size="xs" aria-label="Copy audit target ID" />
              </li>
            </ul>
          </div>

          <div v-if="evidence.config_drift" class="rca-evidence-card">
            <h4 class="rca-ev-title">Config Drift</h4>
            <p class="rca-ev-meta font-mono">
              Status: <strong>{{ capitalizeLabel(evidence.config_drift.drift_status.replaceAll('_', ' ')) }}</strong>
              <template v-if="evidence.config_drift.checked_at">
                · {{ formatUtcTimestamp(evidence.config_drift.checked_at) }}
              </template>
            </p>
            <p v-if="evidence.config_drift.last_error" class="rca-ev-err">{{ evidence.config_drift.last_error }}</p>
          </div>

          <div v-if="evidence.failed_backups && evidence.failed_backups.length > 0" class="rca-evidence-card">
            <h4 class="rca-ev-title">Failed Backups (24h: {{ evidence.failed_backups.length }})</h4>
            <ul class="rca-ev-list font-mono">
              <li v-for="bk in evidence.failed_backups.slice(0, 5)" :key="bk.run_id" class="rca-ev-row">
                <span>{{ bk.run_id.slice(0, 8) }} · {{ bk.error_message || 'failed' }}</span>
                <CopyButton :value="bk.run_id" size="xs" aria-label="Copy backup run ID" />
              </li>
            </ul>
          </div>

          <div v-if="evidence.sibling_incidents && evidence.sibling_incidents.length > 0" class="rca-evidence-card">
            <h4 class="rca-ev-title">Sibling Incidents ({{ evidence.sibling_incidents.length }})</h4>
            <ul class="rca-ev-list">
              <li v-for="sib in evidence.sibling_incidents.slice(0, 5)" :key="sib.id" class="rca-ev-row">
                <span>{{ sib.title }} (<code class="font-mono">{{ sib.fingerprint }}</code>)</span>
                <CopyButton :value="sib.fingerprint" size="xs" aria-label="Copy sibling fingerprint" />
              </li>
            </ul>
          </div>
        </div>
      </div>
    </div>

    <EmptyState
      v-else
      compact
      icon="activity"
      title="Root cause correlation ready"
      description="Correlates telemetry, traces, drift, and audits via InStreamRedactor."
      data-testid="rca-empty-state"
    >
      <template #actions>
        <button
          v-if="isOperatorOrHigher"
          type="button"
          class="btn btn-secondary btn-sm"
          data-testid="rca-generate-btn"
          :disabled="triggering"
          @click="handleTriggerRca"
        >
          <span v-if="triggering" class="spinner" aria-hidden="true" />
          <BaseIcon v-else name="activity" :size="14" />
          <span>Generate RCA</span>
        </button>
        <span v-else class="rca-viewer-note">Operator role or higher required to trigger RCA.</span>
      </template>
    </EmptyState>
  </section>
</template>

<style scoped>
.rca-panel {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 16px;
  background-color: var(--surface-1);
  border: 1px solid var(--color-border-subtle);
  border-radius: var(--rounded-lg);
  box-shadow: var(--shadow-card-specular);
  min-width: 0;
}

.rca-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px;
}

.rca-title-group {
  display: inline-flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  color: var(--text-primary);
}

.rca-header-actions {
  display: inline-flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}

.rca-timestamp {
  font-size: var(--text-caption);
  color: var(--text-muted);
  font-variant-numeric: tabular-nums;
}

.section-cap {
  margin: 0;
  font-size: 11px;
  font-weight: 600;
  letter-spacing: 0.06em;
  color: var(--text-muted);
}

.rca-state-box {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.rca-running-head {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: var(--text-caption);
  color: var(--text-primary);
}

.rca-empty-copy,
.rca-viewer-note {
  margin: 0;
  font-size: var(--text-caption);
  color: var(--text-secondary);
  line-height: 1.5;
}

.rca-inline-actions {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}

.rca-completed-stack {
  display: flex;
  flex-direction: column;
  gap: 12px;
  min-width: 0;
}

.rca-advisory-notice {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  padding: 8px 12px;
  border-radius: var(--rounded-md);
  border: 1px solid var(--border-pill-sky);
  background-color: var(--bg-pill-sky);
  color: var(--text-primary);
  font-size: var(--text-caption);
  line-height: 1.45;
  min-width: 0;
}

.rca-advisory-notice.is-llm {
  border-color: var(--color-status-warning-border);
  background-color: var(--color-status-warning-bg);
}

.rca-advisory-icon {
  flex-shrink: 0;
  margin-top: 2px;
  color: var(--fg-pill-sky);
}

.rca-advisory-notice.is-llm .rca-advisory-icon {
  color: var(--color-status-warning);
}

.rca-advisory-body {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
}

.rca-advisory-title {
  font-weight: 600;
  color: var(--text-primary);
}

.rca-advisory-notice.is-llm .rca-advisory-title {
  color: var(--color-status-warning);
}

.rca-advisory-copy {
  margin: 0;
  color: var(--text-secondary);
  overflow-wrap: anywhere;
}

.rca-summary-box,
.rca-evidence-card {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 12px;
  background-color: var(--surface-2);
  border: 1px solid var(--color-border-subtle);
  border-radius: var(--rounded-lg);
  box-shadow: var(--shadow-card-specular);
  min-width: 0;
}

.rca-block {
  display: flex;
  flex-direction: column;
  gap: 8px;
  min-width: 0;
}

.rca-subhead {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.rca-label {
  font-size: 11px;
  font-weight: 600;
  letter-spacing: 0.05em;
  color: var(--text-muted);
}

.rca-summary-copy {
  margin: 0;
  font-size: var(--text-body-sm);
  color: var(--text-primary);
  line-height: 1.5;
  overflow-wrap: anywhere;
}

.rca-steps-list {
  margin: 0;
  padding-left: 18px;
  display: flex;
  flex-direction: column;
  gap: 4px;
  font-size: var(--text-caption);
  color: var(--text-primary);
}

.rca-timeline-list {
  margin: 0;
  padding: 0;
  list-style: none;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.rca-timeline-item {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  padding: 8px 12px;
  background-color: var(--surface-2);
  border: 1px solid var(--color-border-subtle);
  border-radius: var(--rounded-md);
  box-shadow: var(--shadow-xs);
  font-size: var(--text-caption);
  min-width: 0;
}

.rca-tl-ts {
  padding: 4px 8px;
  border-radius: var(--rounded-sm);
  background-color: var(--bg-field);
  border: 1px solid var(--color-border-row);
  color: var(--text-muted);
  font-size: 11px;
  font-variant-numeric: tabular-nums;
}

.rca-tl-desc {
  color: var(--text-primary);
  overflow-wrap: anywhere;
}

.rca-evidence-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 8px;
  min-width: 0;
}

.rca-ev-title {
  margin: 0;
  font-size: var(--text-caption);
  font-weight: 600;
  color: var(--text-primary);
}

.rca-ev-list {
  margin: 0;
  padding-left: 16px;
  display: flex;
  flex-direction: column;
  gap: 4px;
  font-size: 12px;
  color: var(--text-secondary);
  overflow-wrap: anywhere;
}

.rca-ev-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  list-style: none;
  margin-left: -16px;
}

.rca-ev-meta {
  margin: 0;
  font-size: 12px;
  color: var(--text-secondary);
}

.rca-ev-err {
  margin: 0;
  font-size: 12px;
  color: var(--color-status-offline);
}
</style>
