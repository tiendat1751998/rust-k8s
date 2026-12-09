<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import {
  CLUSTER_DOCTOR_FINDING_CODE,
  RUNBOOK_STEP_KIND,
  runClusterDoctor,
  type ClusterDoctorNodeReport,
  type ClusterDoctorReportDto,
  type ClusterSummaryDto,
  type GuidedRunbookStepDto,
  type HostSummaryDto,
} from '@/api/hosts';
import {
  K8S_FINDING_SEVERITY,
  RESCUE_MODAL_TARGET,
  doesK8sRemediationRequireFourEyes,
  formatK8sRemediationLabel,
  type RescueModalTarget,
} from '@/api/k8sRescue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CompactSummaryStrip, { type SummaryStripItem } from '@/components/common/CompactSummaryStrip.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import { formatUtcTimestamp, isAbortError } from '@/utils/format';
import { PAGE_SELECT_UI } from '@/utils/selectUi';

const ALL_CLUSTERS = 'all' as const;
const CLUSTER_KIND_K8S = 'kubernetes' as const;

const props = defineProps<{
  hosts: HostSummaryDto[];
  clusters: ClusterSummaryDto[];
  isAdmin: boolean;
  isOperatorOrHigher: boolean;
  workspaceId: string;
}>();

const emit = defineEmits<{
  'open-rescue': [host: HostSummaryDto, opts?: { tab?: 'pods' | 'pki' | 'journald'; unit?: string }];
  remediate: [payload: { host: HostSummaryDto; target: RescueModalTarget }];
}>();

const selectedClusterId = ref<string>(ALL_CLUSTERS);
const running = ref(false);
const errorMessage = ref<string | null>(null);
const report = ref<ClusterDoctorReportDto | null>(null);

let controller: AbortController | null = null;
let runEpoch = 0;

function abortInFlight(): void {
  runEpoch += 1;
  controller?.abort();
  controller = null;
  running.value = false;
}

const k8sClusters = computed(() =>
  props.clusters.filter((c) => c.kind === CLUSTER_KIND_K8S),
);

const clusterItems = computed(() => [
  { value: ALL_CLUSTERS, label: 'All Kubernetes Nodes' },
  ...k8sClusters.value.map((c) => ({ value: c.id, label: c.name })),
]);

const hostById = computed(() => {
  const map = new Map<string, HostSummaryDto>();
  for (const h of props.hosts) map.set(h.id, h);
  return map;
});

const summaryItems = computed<SummaryStripItem[]>(() => {
  const r = report.value;
  const apiText = !r?.api_plane
    ? 'Not Configured'
    : r.api_plane.api_plane_reachable
      ? 'Reachable (:6443)'
      : 'Unreachable';
  const apiTone = !r?.api_plane
    ? 'neutral'
    : r.api_plane.api_plane_reachable
      ? 'success'
      : 'danger';
  const actionableFindings = (r?.findings ?? []).filter(
    (f) => f.code !== CLUSTER_DOCTOR_FINDING_CODE.CLUSTER_HEALTHY,
  ).length;
  return [
    { key: 'total', label: 'Nodes Checked', value: r ? r.total_nodes : '--', icon: 'server', accent: 'sky' },
    {
      key: 'reachable',
      label: 'Reachable',
      value: r ? r.reachable_nodes : '--',
      tone: r && r.unreachable_nodes === 0 ? 'success' : 'warning',
      icon: 'check-circle',
      accent: 'emerald',
    },
    {
      key: 'unreachable',
      label: 'Unreachable',
      value: r ? r.unreachable_nodes : '--',
      tone: r && r.unreachable_nodes > 0 ? 'danger' : 'neutral',
      icon: 'alert-circle',
    },
    {
      key: 'findings',
      label: 'Active Findings',
      value: r ? actionableFindings : '--',
      tone: actionableFindings > 0 ? 'danger' : r ? 'success' : 'neutral',
      icon: 'alert-triangle',
    },
    { key: 'api', label: 'API Plane (:6443)', value: r ? apiText : '--', tone: apiTone, icon: 'globe', accent: 'teal' },
  ];
});

function inferNodeRole(node: ClusterDoctorNodeReport): 'Control Plane' | 'Worker' {
  const snap = node.snapshot;
  if (!snap) return 'Worker';
  const hasCpPort = snap.ports.some((p) => p.port === 6443 || p.port === 2379);
  const hasCpPod = snap.static_pods.some((p) => p.is_control_plane);
  const hasEtcd = snap.services.some((s) => s.installed && s.unit.toLowerCase().startsWith('etcd'));
  return hasCpPort || hasCpPod || hasEtcd ? 'Control Plane' : 'Worker';
}

function nodePort6443Status(node: ClusterDoctorNodeReport): string {
  const p = node.snapshot?.ports.find((entry) => entry.port === 6443);
  if (!p) return 'Worker / N/A';
  return p.listening ? ':6443 Listening' : ':6443 Down';
}

function findingBadgeClass(severity: string): string {
  if (severity === K8S_FINDING_SEVERITY.CRITICAL) return 'badge-rose';
  if (severity === K8S_FINDING_SEVERITY.WARNING) return 'badge-amber';
  return 'badge-sky';
}

function stepBadgeLabel(kind: string): string {
  if (kind === RUNBOOK_STEP_KIND.PRE_CHECK) return 'Pre-Check';
  if (kind === RUNBOOK_STEP_KIND.GUARDED_ACTION) return 'Guarded Action';
  return 'Post-Check';
}

function stepBadgeClass(kind: string): string {
  if (kind === RUNBOOK_STEP_KIND.GUARDED_ACTION) return 'badge-amber';
  if (kind === RUNBOOK_STEP_KIND.POST_CHECK) return 'badge-agent';
  return 'badge-sky';
}

function resolveStepHost(step: GuidedRunbookStepDto): HostSummaryDto | null {
  if (!step.target_node_id) return null;
  return hostById.value.get(step.target_node_id) ?? null;
}

async function handleRunDoctor(): Promise<void> {
  if (running.value) return;
  abortInFlight();
  const myEpoch = runEpoch;
  const ctrl = new AbortController();
  controller = ctrl;
  running.value = true;
  errorMessage.value = null;

  try {
    const payload =
      selectedClusterId.value !== ALL_CLUSTERS ? { cluster_id: selectedClusterId.value } : {};
    const res = await runClusterDoctor(payload, ctrl.signal);
    if (myEpoch !== runEpoch || ctrl.signal.aborted) return;
    report.value = res.data;
  } catch (err) {
    if (isAbortError(err) || myEpoch !== runEpoch) return;
    errorMessage.value = err instanceof Error ? err.message : 'Cluster Doctor inspection failed.';
  } finally {
    if (myEpoch === runEpoch) running.value = false;
  }
}

function triggerStepRemediation(step: GuidedRunbookStepDto): void {
  if (!props.isAdmin || !step.remediation_action) return;
  const host = resolveStepHost(step);
  if (!host) return;
  const action = step.remediation_action;
  emit('remediate', {
    host,
    target: {
      kind: RESCUE_MODAL_TARGET.K8S,
      action,
      label: formatK8sRemediationLabel(action),
      description: step.description,
      requiresFourEyes: step.requires_four_eyes || doesK8sRemediationRequireFourEyes(action),
    },
  });
}

function triggerStepJournal(step: GuidedRunbookStepDto): void {
  const host = resolveStepHost(step);
  if (!host) return;
  emit('open-rescue', host, { tab: 'journald', unit: step.systemd_unit ?? undefined });
}

watch(
  () => props.workspaceId,
  (nextWs, prevWs) => {
    if (!nextWs || nextWs === prevWs) return;
    abortInFlight();
    selectedClusterId.value = ALL_CLUSTERS;
    report.value = null;
    errorMessage.value = null;
  },
);

onUnmounted(() => {
  abortInFlight();
});

defineExpose({ handleRunDoctor });
</script>

<template>
  <div class="doctor-stack" data-testid="cluster-doctor-tab">
    <div class="doctor-bar">
      <div class="doctor-controls">
        <USelectMenu
          v-model="selectedClusterId"
          :items="clusterItems"
          value-key="value"
          label-key="label"
          :search-input="false"
          size="sm"
          color="neutral"
          variant="outline"
          aria-label="Target Kubernetes cluster"
          data-testid="cluster-doctor-cluster-select"
          :ui="{ ...PAGE_SELECT_UI }"
        />
        <button
          type="button"
          class="btn btn-primary btn-sm"
          data-testid="cluster-doctor-run-btn"
          :disabled="running"
          @click="handleRunDoctor"
        >
          <span v-if="running" class="spinner" aria-hidden="true" />
          <BaseIcon v-else name="activity" :size="14" />
          <span>{{ running ? 'Running Doctor...' : 'Run Cluster Doctor' }}</span>
        </button>
      </div>
      <span v-if="report" class="sub-copy font-mono">
        Last inspected {{ formatUtcTimestamp(report.checked_at) }}
      </span>
    </div>

    <div v-if="errorMessage" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="15" />
      <span class="flex-1">{{ errorMessage }}</span>
      <button type="button" class="btn btn-secondary btn-xs" @click="handleRunDoctor">Retry</button>
    </div>

    <CompactSummaryStrip v-if="report" :items="summaryItems" />

    <EmptyState
      v-if="!report && !running"
      icon="activity"
      title="Multi-Node Cluster Doctor Ready"
      description="Fan-out live agent-tunnel health checks across control-plane and worker nodes, correlate :6443 API posture, and synthesize ordered recovery runbooks."
    >
      <template #actions>
        <button type="button" class="btn btn-primary btn-sm" @click="handleRunDoctor">
          Run Cluster Doctor
        </button>
      </template>
    </EmptyState>

    <div v-else-if="running && !report" class="doctor-skeleton" aria-busy="true">
      <USkeleton class="h-24 w-full" />
      <USkeleton class="h-32 w-full" />
    </div>

    <template v-else-if="report">
      <section class="panel-card">
        <h3 class="panel-cap font-mono">NODE POSTURE &amp; ROLES ({{ report.nodes.length }})</h3>
        <div class="node-grid">
          <article v-for="node in report.nodes" :key="node.node_id" class="node-card">
            <div class="node-head">
              <div class="node-title-row">
                <strong class="font-semibold">{{ node.hostname }}</strong>
                <span class="badge font-mono" :class="inferNodeRole(node) === 'Control Plane' ? 'badge-k8s' : 'badge-neutral'">
                  {{ inferNodeRole(node) }}
                </span>
              </div>
              <StatusDot
                :status="node.reachable ? 'online' : 'offline'"
                :variant="node.reachable ? 'online' : 'offline'"
                :label="node.reachable ? 'Reachable' : 'Unreachable'"
              />
            </div>
            <div class="node-meta font-mono">
              <span>{{ node.reachable ? nodePort6443Status(node) : (node.error || 'Agent tunnel disconnected') }}</span>
            </div>
            <div v-if="hostById.get(node.node_id)" class="node-actions">
              <button
                type="button"
                class="btn btn-secondary btn-xs"
                @click="emit('open-rescue', hostById.get(node.node_id)!)"
              >
                Open Rescue Workbench
              </button>
            </div>
          </article>
        </div>
      </section>

      <section class="panel-card">
        <h3 class="panel-cap font-mono">CORRELATED CROSS-NODE FINDINGS ({{ report.findings.length }})</h3>
        <ul class="finding-list">
          <li v-for="(f, idx) in report.findings" :key="`${f.code}-${idx}`" class="finding-card">
            <div class="finding-head">
              <span class="badge font-mono" :class="findingBadgeClass(f.severity)">{{ f.severity }}</span>
              <strong class="finding-title">{{ f.title }}</strong>
            </div>
            <p class="finding-detail">{{ f.detail }}</p>
            <div v-if="f.affected_nodes.length > 0" class="affected-row">
              <span v-for="hn in f.affected_nodes" :key="hn" class="badge badge-neutral font-mono">{{ hn }}</span>
            </div>
          </li>
        </ul>
      </section>

      <section class="panel-card">
        <div class="runbook-head">
          <h3 class="panel-cap font-mono">GUIDED RECOVERY RUNBOOK ({{ report.runbook.steps.length }} STEPS)</h3>
          <span class="sub-copy">{{ report.runbook.summary }}</span>
        </div>
        <ol class="runbook-list">
          <li v-for="step in report.runbook.steps" :key="step.step_order" class="runbook-step">
            <div class="step-head">
              <div class="step-badges">
                <span class="badge badge-neutral font-mono">Step {{ step.step_order }}</span>
                <span class="badge" :class="stepBadgeClass(step.step_kind)">{{ stepBadgeLabel(step.step_kind) }}</span>
                <span v-if="step.target_hostname" class="badge badge-k8s font-mono">{{ step.target_hostname }}</span>
                <span v-if="step.requires_four_eyes" class="badge badge-rose">4-Eyes + Step-Up</span>
                <span v-else-if="step.requires_step_up" class="badge badge-neutral">Step-Up TOTP</span>
              </div>
              <div class="step-cta">
                <button
                  v-if="step.remediation_action && resolveStepHost(step)"
                  type="button"
                  class="btn btn-primary btn-xs"
                  :data-testid="`doctor-runbook-action-${step.step_order}`"
                  :disabled="!isAdmin"
                  @click="triggerStepRemediation(step)"
                >
                  Execute Guarded Action
                </button>
                <button
                  v-else-if="step.systemd_unit && resolveStepHost(step)"
                  type="button"
                  class="btn btn-secondary btn-xs"
                  :data-testid="`doctor-runbook-journal-${step.step_order}`"
                  @click="triggerStepJournal(step)"
                >
                  Inspect Journal
                </button>
                <button
                  v-else-if="step.step_kind === RUNBOOK_STEP_KIND.POST_CHECK"
                  type="button"
                  class="btn btn-secondary btn-xs"
                  data-testid="doctor-postcheck-rerun-btn"
                  :disabled="running"
                  @click="handleRunDoctor"
                >
                  Re-Run Doctor
                </button>
              </div>
            </div>
            <strong class="step-title">{{ step.title }}</strong>
            <p class="step-desc">{{ step.description }}</p>
          </li>
        </ol>
      </section>
    </template>
  </div>
</template>

<style scoped>
.doctor-stack { display: flex; flex-direction: column; gap: 16px; min-width: 0; }
.doctor-bar, .doctor-controls, .node-head, .node-title-row, .finding-head, .affected-row, .runbook-head, .step-head, .step-badges, .step-cta {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.doctor-bar, .node-head, .runbook-head, .step-head { justify-content: space-between; }
.doctor-skeleton { display: flex; flex-direction: column; gap: 12px; }
.panel-card {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 16px;
  border-radius: var(--rounded-lg);
  background-color: var(--surface-1);
  border: 1px solid var(--color-border-subtle);
  box-shadow: var(--shadow-card-specular);
}
.panel-cap { margin: 0; font-size: 11px; font-weight: 600; letter-spacing: 0.05em; color: var(--text-muted); }
.node-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(260px, 1fr)); gap: 12px; }
.node-card, .finding-card, .runbook-step {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 12px;
  border-radius: var(--rounded-md);
  background-color: var(--surface-2);
  border: 1px solid var(--color-border-subtle);
}
.node-meta, .sub-copy { font-size: 11px; color: var(--text-muted); }
.node-actions { display: flex; justify-content: flex-start; padding-top: 2px; }
.finding-list, .runbook-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 10px; }
.finding-title, .step-title { font-size: var(--text-body-sm); color: var(--text-primary); }
.finding-detail, .step-desc { margin: 0; font-size: var(--text-caption); color: var(--text-secondary); line-height: 1.45; }
</style>
