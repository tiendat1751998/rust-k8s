<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import { NODE_LEASE_CAPABILITY } from '@/api/approvals';
import {
  DEFAULT_SYSTEMD_UNITS,
  JOURNAL_LINE_PRESETS,
  K8S_FINDING_CODE,
  K8S_FINDING_SEVERITY,
  K8S_REMEDIATION_KIND,
  K8S_RESCUE_DEFAULT_JOURNAL_LINES,
  K8S_RESCUE_SYSTEMD_STOP_UNITS,
  RESCUE_MODAL_TARGET,
  SYSTEMD_ACTION,
  buildHostJournalStreamUrl,
  doesK8sRemediationRequireFourEyes,
  formatK8sRemediationLabel,
  getHostJournal,
  inspectK8sNodeHealth,
  k8sCertStatusLabel,
  k8sCertStatusTone,
  runHostSystemdOp,
  type HostJournalResponse,
  type HostSystemdOpResponse,
  type K8sCriContainerSummary,
  type K8sDiagnosticFinding,
  type K8sNodeHealthSnapshot,
  type K8sRemediationAction,
  type K8sServiceStatus,
  type RescueModalTarget,
} from '@/api/k8sRescue';
import type { HostSummaryDto } from '@/api/hosts';
import { CAPABILITY, RESOURCE_KIND } from '@/api/iam';
import { useSseStream } from '@/composables/useSseStream';
import { useAuthStore } from '@/stores/authStore';
import AgentLeaseQuickBar from '@/components/common/AgentLeaseQuickBar.vue';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import MetricBar from '@/components/common/MetricBar.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import LiveStreamTerminal from '@/components/common/LiveStreamTerminal.vue';
import {
  formatBytes,
  formatCertDaysRemaining,
  formatPct,
  formatRelativeTime,
  formatUtcTimestamp,
  isAbortError,
  splitRedactedSegments,
  truncateDigest,
} from '@/utils/format';
import { PAGE_SELECT_UI } from '@/utils/selectUi';

const EVIDENCE_TAB = { PODS: 'pods', PKI: 'pki', JOURNALD: 'journald' } as const;
export type RescueEvidenceTab = (typeof EVIDENCE_TAB)[keyof typeof EVIDENCE_TAB];

const SYSTEMD_ACTIVE_STATE = { ACTIVE: 'active', FAILED: 'failed' } as const;
const CRI_STATE = { RUNNING: 'running', READY: 'ready' } as const;

const CONTROL_PLANE_PORTS = [
  { port: 6443, label: 'API Server' },
  { port: 2379, label: 'etcd' },
  { port: 10250, label: 'kubelet' },
] as const;

const SELECT_UI = {
  ...PAGE_SELECT_UI,
  base: `${PAGE_SELECT_UI.base} min-w-[136px] max-md:h-11 max-md:min-h-11`,
  content: 'z-[130] min-w-[160px] bg-[var(--bg-elevated)] border border-[var(--color-border-strong)] rounded-[var(--rounded-md)] shadow-[var(--shadow-elevated)]',
};

const UNIT_ITEMS: { value: string; label: string }[] = DEFAULT_SYSTEMD_UNITS.map((unit) => ({
  value: unit,
  label: unit.replace(/\.service$/, ''),
}));

const STOP_UNIT_ITEMS: { value: string; label: string }[] = K8S_RESCUE_SYSTEMD_STOP_UNITS.map((unit) => ({
  value: unit,
  label: unit,
}));

const LINE_ITEMS: { value: number; label: string }[] = JOURNAL_LINE_PRESETS.map((n) => ({
  value: n,
  label: `${n} lines`,
}));

interface RemediationCardSpec {
  testId: string;
  icon: string;
  title: string;
  subtitle: string;
  description: string;
  action: K8sRemediationAction;
  critical?: boolean;
}

const STANDARD_REMEDIATION_CARDS: readonly RemediationCardSpec[] = [
  {
    testId: 'rescue-card-restart_kubelet',
    icon: 'lucide:rotate-cw',
    title: 'Restart kubelet',
    subtitle: 'Step-Up TOTP · systemctl restart kubelet.service',
    description: 'Restart kubelet.service cleanly via systemd.',
    action: { kind: K8S_REMEDIATION_KIND.RESTART_KUBELET },
  },
  {
    testId: 'rescue-card-restart_containerd',
    icon: 'lucide:rotate-cw',
    title: 'Restart containerd',
    subtitle: 'Step-Up TOTP · systemctl restart containerd.service',
    description: 'Restart containerd.service CRI runtime.',
    action: { kind: K8S_REMEDIATION_KIND.RESTART_CONTAINERD },
  },
  {
    testId: 'rescue-card-disable_swap',
    icon: 'lucide:power',
    title: 'Disable Swap (swapoff -a)',
    subtitle: 'Step-Up TOTP · clears /proc/swaps violations',
    description: 'Disable active Linux swap immediately (swapoff -a).',
    action: { kind: K8S_REMEDIATION_KIND.DISABLE_SWAP },
  },
  {
    testId: 'rescue-card-renew_kubeadm_certs-dry',
    icon: 'lucide:shield-check',
    title: 'Check Cert Expiration (Dry-Run)',
    subtitle: 'Step-Up TOTP · read-only kubeadm check',
    description: 'Run non-mutating kubeadm certs check-expiration.',
    action: { kind: K8S_REMEDIATION_KIND.RENEW_KUBEADM_CERTS, dry_run: true },
  },
];

const CRITICAL_BUTTON_CARDS: readonly RemediationCardSpec[] = [
  {
    testId: 'rescue-card-restart_etcd',
    icon: 'lucide:shield-alert',
    title: 'Restart etcd',
    subtitle: 'Mandatory peer approval + TOTP · etcd quorum caution',
    description: 'Restart etcd.service quorum member (high-impact control-plane mutation).',
    action: { kind: K8S_REMEDIATION_KIND.RESTART_ETCD },
    critical: true,
  },
  {
    testId: 'rescue-card-renew_kubeadm_certs-live',
    icon: 'lucide:shield-alert',
    title: 'Renew Kubeadm Certs (All)',
    subtitle: 'Mandatory peer approval · mutates node PKI',
    description: 'Renew all kubeadm control-plane certificates in the node Kubernetes PKI directory.',
    action: { kind: K8S_REMEDIATION_KIND.RENEW_KUBEADM_CERTS, dry_run: false },
    critical: true,
  },
];

const props = withDefaults(
  defineProps<{
    open: boolean;
    host: HostSummaryDto | null;
    isAdmin: boolean;
    isOperatorOrHigher: boolean;
    requireFourEyes?: boolean;
    initialTab?: RescueEvidenceTab;
    initialJournalUnit?: string;
    autoCheckSystemd?: boolean;
    embedded?: boolean;
  }>(),
  {
    requireFourEyes: false,
    initialTab: 'pods',
    initialJournalUnit: DEFAULT_SYSTEMD_UNITS[0],
    autoCheckSystemd: false,
    embedded: false,
  },
);

const emit = defineEmits<{ close: []; remediate: [target: RescueModalTarget] }>();
const auth = useAuthStore();

const snapshot = ref<K8sNodeHealthSnapshot | null>(null);
const inspecting = ref(false);
const inspectError = ref<string | null>(null);
const activeTab = ref<RescueEvidenceTab>(EVIDENCE_TAB.PODS);
const selectedUnit = ref<string>(DEFAULT_SYSTEMD_UNITS[0]);
const selectedLines = ref<number>(K8S_RESCUE_DEFAULT_JOURNAL_LINES);
const journalLoading = ref(false);
const journalError = ref<string | null>(null);
const journalResult = ref<HostJournalResponse | null>(null);
const journalFollowing = ref(false);
const journalSse = useSseStream();
const systemdCheckingUnit = ref<string | null>(null);
const systemdStatusResult = ref<HostSystemdOpResponse | null>(null);
const systemdStatusError = ref<string | null>(null);
const pruneIncludeImages = ref(false);
const allowEtcdCleanRebootstrap = ref(false);
const stopTargetUnit = ref<string>(K8S_RESCUE_SYSTEMD_STOP_UNITS[0]);

let inspectController: AbortController | null = null;
let journalController: AbortController | null = null;
let systemdController: AbortController | null = null;
let inspectEpoch = 0;
let journalEpoch = 0;
let systemdEpoch = 0;

function stopJournalFollow(): void {
  journalFollowing.value = false;
  journalSse.stop();
}

function abortInFlight(): void {
  inspectEpoch += 1;
  journalEpoch += 1;
  systemdEpoch += 1;
  inspectController?.abort();
  journalController?.abort();
  systemdController?.abort();
  inspectController = null;
  journalController = null;
  systemdController = null;
  stopJournalFollow();
  inspecting.value = false;
  journalLoading.value = false;
  systemdCheckingUnit.value = null;
}

const tunnelConnected = computed(() => Boolean(props.host?.tunnel_connected));
const nodeScope = computed(() =>
  props.host
    ? {
        resourceKind: RESOURCE_KIND.NODE,
        resourceId: props.host.id,
        clusterId: props.host.cluster_id ?? null,
      }
    : undefined,
);
const canReadSysops = computed(
  () => Boolean(props.host) && auth.can(CAPABILITY.SYSOPS_READ, nodeScope.value),
);

const trackedServices = computed(() =>
  DEFAULT_SYSTEMD_UNITS.map((unitName) => {
    const stem = unitName.replace(/\.service$/, '');
    const matched = (snapshot.value?.services ?? []).find(
      (s) => s.unit === unitName || s.unit === stem || s.unit.startsWith(`${stem}@`),
    );
    return { unit: unitName, shortName: stem, status: matched ?? null };
  }),
);

const trackedPorts = computed(() => {
  const probed = snapshot.value?.ports ?? [];
  const base = CONTROL_PLANE_PORTS.map((spec) => {
    const match = probed.find((p) => p.port === spec.port);
    return { port: spec.port, label: match?.label ?? spec.label, listening: match?.listening ?? null };
  });
  const extras = probed
    .filter((p) => !CONTROL_PLANE_PORTS.some((c) => c.port === p.port))
    .map((p) => ({ port: p.port, label: p.label, listening: p.listening as boolean | null }));
  return [...base, ...extras];
});

const FINDING_CODE_LABELS: Record<string, string> = {
  [K8S_FINDING_CODE.KUBELET_INACTIVE]: 'Kubelet Inactive',
  [K8S_FINDING_CODE.CONTAINERD_INACTIVE]: 'Containerd Inactive',
  [K8S_FINDING_CODE.ETCD_INACTIVE]: 'Etcd Inactive',
  [K8S_FINDING_CODE.SERVICE_MISSING]: 'Service Missing',
  [K8S_FINDING_CODE.PORT_NOT_LISTENING]: 'Port Not Listening',
  [K8S_FINDING_CODE.SWAP_ACTIVE]: 'Swap Active',
  [K8S_FINDING_CODE.DISK_PRESSURE]: 'Disk Pressure',
  [K8S_FINDING_CODE.CRICTL_UNAVAILABLE]: 'CRI Runtime Unavailable',
  [K8S_FINDING_CODE.CONTROL_PLANE_POD_UNHEALTHY]: 'Control-Plane Pod Unhealthy',
  [K8S_FINDING_CODE.PKI_DIR_MISSING]: 'PKI Directory Missing',
  [K8S_FINDING_CODE.PKI_CERT_EXPIRING_SOON]: 'Certificate Expiring Soon',
  [K8S_FINDING_CODE.PKI_CERT_CRITICAL]: 'Certificate Critical',
  [K8S_FINDING_CODE.PKI_CERT_EXPIRED]: 'Certificate Expired',
  [K8S_FINDING_CODE.PKI_CERT_INVALID]: 'Certificate Invalid',
  [K8S_FINDING_CODE.JOURNAL_READ_FAILED]: 'Journal Read Failed',
  [K8S_FINDING_CODE.ETCD_BBOLT_CORRUPTION]: 'Etcd bbolt Corruption',
  [K8S_FINDING_CODE.NODE_HEALTHY]: 'Node Healthy',
};

function formatFindingCodeLabel(code: string): string {
  const key = code.trim().toLowerCase();
  if (key in FINDING_CODE_LABELS) return FINDING_CODE_LABELS[key];
  return key
    .split(/[_\-]+/)
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(' ');
}

const hasDiskPressure = computed(() => (snapshot.value?.disk_checks ?? []).some((d) => d.pressure));
const actionableFindings = computed(() =>
  (snapshot.value?.findings ?? []).filter((f) => f.code !== K8S_FINDING_CODE.NODE_HEALTHY),
);
const hasCrictlFinding = computed(() =>
  actionableFindings.value.some((f) => f.code === K8S_FINDING_CODE.CRICTL_UNAVAILABLE),
);

const journalLines = computed<string[]>(() => {
  if (journalResult.value?.unit === selectedUnit.value) return journalResult.value.lines;
  const stem = selectedUnit.value.replace(/\.service$/, '');
  return (
    (snapshot.value?.journal_tails ?? []).find((t) => t.unit === selectedUnit.value || t.unit === stem)?.lines ?? []
  );
});
const journalOutputText = computed(() => journalLines.value.join('\n'));

function serviceTone(svc: K8sServiceStatus | null): 'online' | 'warning' | 'offline' | 'neutral' {
  if (!svc || !svc.installed) return 'neutral';
  const active = svc.active_state.trim().toLowerCase();
  if (active === SYSTEMD_ACTIVE_STATE.ACTIVE) return 'online';
  return active === SYSTEMD_ACTIVE_STATE.FAILED ? 'offline' : 'warning';
}

function serviceLabel(svc: K8sServiceStatus | null): string {
  if (!svc) return '--';
  return svc.installed ? `${svc.active_state} (${svc.sub_state})` : 'Not Installed';
}

function podTone(pod: K8sCriContainerSummary): 'online' | 'offline' {
  const st = pod.state.trim().toLowerCase();
  return st === CRI_STATE.RUNNING || st === CRI_STATE.READY ? 'online' : 'offline';
}

function findingTone(finding: K8sDiagnosticFinding): 'warning' | 'offline' | 'neutral' {
  if (finding.severity === K8S_FINDING_SEVERITY.CRITICAL) return 'offline';
  return finding.severity === K8S_FINDING_SEVERITY.WARNING ? 'warning' : 'neutral';
}

async function inspectHealth(): Promise<void> {
  if (!props.host || !tunnelConnected.value || !canReadSysops.value || inspecting.value) return;
  inspectController?.abort();
  const reqCtrl = new AbortController();
  inspectController = reqCtrl;
  const epoch = ++inspectEpoch;
  const targetId = props.host.id;
  inspecting.value = true;
  inspectError.value = null;
  try {
    const res = await inspectK8sNodeHealth(targetId, {
      journalLines: K8S_RESCUE_DEFAULT_JOURNAL_LINES,
      signal: reqCtrl.signal,
    });
    if (epoch !== inspectEpoch || reqCtrl.signal.aborted || props.host?.id !== targetId) return;
    snapshot.value = res.data;
  } catch (err) {
    if (isAbortError(err) || epoch !== inspectEpoch) return;
    inspectError.value = err instanceof Error ? err.message : 'Failed to inspect Kubernetes node health.';
  } finally {
    if (epoch === inspectEpoch) inspecting.value = false;
  }
}

async function fetchJournal(): Promise<void> {
  journalResult.value = null;
  if (!props.host || !tunnelConnected.value || !canReadSysops.value) return;
  journalController?.abort();
  const reqCtrl = new AbortController();
  journalController = reqCtrl;
  const epoch = ++journalEpoch;
  const targetId = props.host.id;
  journalLoading.value = true;
  journalError.value = null;
  try {
    const res = await getHostJournal(targetId, selectedUnit.value, selectedLines.value, reqCtrl.signal);
    if (epoch !== journalEpoch || reqCtrl.signal.aborted || props.host?.id !== targetId) return;
    journalResult.value = res.data;
  } catch (err) {
    if (isAbortError(err) || epoch !== journalEpoch) return;
    journalError.value = err instanceof Error ? err.message : 'Failed to fetch systemd journal.';
  } finally {
    if (epoch === journalEpoch) journalLoading.value = false;
  }
}

async function handleCheckSystemdStatus(unit: string): Promise<void> {
  if (!props.host || !props.isOperatorOrHigher || !tunnelConnected.value || !canReadSysops.value || systemdCheckingUnit.value) return;
  systemdController?.abort();
  const reqCtrl = new AbortController();
  systemdController = reqCtrl;
  const epoch = ++systemdEpoch;
  const targetId = props.host.id;
  systemdCheckingUnit.value = unit;
  systemdStatusError.value = null;
  try {
    const res = await runHostSystemdOp(targetId, { unit, action: SYSTEMD_ACTION.STATUS }, { signal: reqCtrl.signal });
    if (epoch !== systemdEpoch || reqCtrl.signal.aborted || props.host?.id !== targetId) return;
    systemdStatusResult.value = res.data;
  } catch (err) {
    if (isAbortError(err) || epoch !== systemdEpoch) return;
    systemdStatusError.value = err instanceof Error ? err.message : `Failed to read ${unit} status.`;
  } finally {
    if (epoch === systemdEpoch) systemdCheckingUnit.value = null;
  }
}

function jumpToJournal(unit: string): void {
  stopJournalFollow();
  journalSse.reset();
  selectedUnit.value = unit;
  activeTab.value = EVIDENCE_TAB.JOURNALD;
  if (tunnelConnected.value) void fetchJournal();
}

function handleJournalControlChange(): void {
  if (journalFollowing.value && props.host && tunnelConnected.value) {
    void startJournalFollow();
    return;
  }
  journalSse.reset();
  if (props.open && activeTab.value === EVIDENCE_TAB.JOURNALD && tunnelConnected.value) void fetchJournal();
}

async function startJournalFollow(): Promise<void> {
  if (!props.host || !tunnelConnected.value || !canReadSysops.value) return;
  journalFollowing.value = true;
  await journalSse.start({
    url: buildHostJournalStreamUrl(props.host.id, selectedUnit.value, selectedLines.value, true),
  });
  if (!journalSse.isStreaming.value) {
    journalFollowing.value = false;
  }
}

function toggleJournalFollow(): void {
  if (!props.host || !tunnelConnected.value) return;
  if (journalFollowing.value) {
    stopJournalFollow();
    return;
  }
  void startJournalFollow();
}

function openRemediationModal(action: K8sRemediationAction, description: string): void {
  if (!props.isAdmin || !tunnelConnected.value) return;
  emit('remediate', {
    kind: RESCUE_MODAL_TARGET.K8S,
    action,
    label: formatK8sRemediationLabel(action),
    description,
    requiresFourEyes: doesK8sRemediationRequireFourEyes(action),
  });
}

function openSystemdStopModal(): void {
  if (!props.isAdmin || !tunnelConnected.value) return;
  const unit = stopTargetUnit.value;
  emit('remediate', {
    kind: RESCUE_MODAL_TARGET.SYSTEMD,
    unit,
    action: SYSTEMD_ACTION.STOP,
    label: `Stop ${unit}`,
    description: `Stop ${unit} via systemctl stop (mandatory 4-Eyes + Step-Up TOTP).`,
    requiresFourEyes: true,
  });
}

function remediationLockTitle(): string | undefined {
  if (!props.isAdmin) return 'Admin role required to execute node remediations';
  return tunnelConnected.value ? undefined : 'Agent tunnel must be connected';
}

watch(
  [() => props.open, () => props.host?.id ?? null],
  ([isOpen, hostId]) => {
    abortInFlight();
    journalSse.reset();
    snapshot.value = null;
    inspectError.value = null;
    journalResult.value = null;
    journalError.value = null;
    systemdStatusResult.value = null;
    systemdStatusError.value = null;
    pruneIncludeImages.value = false;
    allowEtcdCleanRebootstrap.value = false;
    stopTargetUnit.value = K8S_RESCUE_SYSTEMD_STOP_UNITS[0];
    if (!isOpen || !hostId) return;
    activeTab.value = props.initialTab;
    selectedUnit.value = props.initialJournalUnit || DEFAULT_SYSTEMD_UNITS[0];
    selectedLines.value = K8S_RESCUE_DEFAULT_JOURNAL_LINES;
    if (tunnelConnected.value && canReadSysops.value) {
      void inspectHealth();
      if (props.initialTab === EVIDENCE_TAB.JOURNALD) void fetchJournal();
      else if (props.autoCheckSystemd && props.isOperatorOrHigher) void handleCheckSystemdStatus(DEFAULT_SYSTEMD_UNITS[0]);
    }
  },
  { immediate: true },
);

watch(activeTab, (tab) => {
  if (tab !== EVIDENCE_TAB.JOURNALD) {
    stopJournalFollow();
  }
});

onUnmounted(() => abortInFlight());
defineExpose({ inspectHealth });
</script>

<template>
  <component
    :is="embedded ? 'div' : SlideOverDrawer"
    v-bind="
      embedded
        ? { class: 'rescue-embedded', 'data-testid': 'k8s-rescue-embedded' }
        : {
            open,
            title: host ? `K8s Node Rescue · ${host.hostname}` : 'K8s Node Rescue',
            subtitle: host ? `Agent ${host.agent_version ?? '--'} · ${host.os_arch ?? '--'}` : undefined,
            width: 'min(680px, 100vw)',
          }
    "
    @close="emit('close')"
  >
    <template v-if="host && !embedded" #header-extra>
      <button type="button" class="btn btn-secondary btn-sm" data-testid="k8s-rescue-reinspect-btn" :disabled="inspecting || !tunnelConnected" @click="inspectHealth">
        <span v-if="inspecting" class="spinner" aria-hidden="true" /><BaseIcon v-else name="lucide:refresh-cw" :size="13" /><span>Re-Inspect Health</span>
      </button>
    </template>

    <div v-if="host" class="rescue-stack">
      <div class="rescue-meta-bar">
        <div class="meta-pills">
          <StatusDot :status="host.status" />
          <span class="badge badge-neutral font-mono">{{ host.id.slice(0, 8) }}</span>
          <CopyButton :value="host.id" size="xs" aria-label="Copy node ID" />
          <span v-if="snapshot" class="sub-copy font-mono">Probed {{ formatRelativeTime(snapshot.checked_at) }}</span>
        </div>
        <div class="meta-pills">
          <span v-if="requireFourEyes" class="badge badge-amber font-mono">Workspace 4-Eyes Policy Active</span>
          <button
            v-if="embedded"
            type="button"
            class="btn btn-secondary btn-sm"
            data-testid="k8s-rescue-reinspect-btn"
            :disabled="inspecting || !tunnelConnected"
            @click="inspectHealth"
          >
            <span v-if="inspecting" class="spinner" aria-hidden="true" /><BaseIcon v-else name="lucide:refresh-cw" :size="13" /><span>Re-Inspect Health</span>
          </button>
        </div>
      </div>

      <AgentLeaseQuickBar
        :node-id="host.id"
        :hostname="host.hostname"
        :required-capabilities="[NODE_LEASE_CAPABILITY.K8S_CONTROL_PLANE_RESCUE]"
        compact
      />

      <div
        v-if="snapshot?.etcd_corruption_detail"
        class="etcd-corrupt-banner"
        role="alert"
        data-testid="etcd-corruption-banner"
      >
        <div class="etcd-corrupt-copy">
          <div class="etcd-corrupt-title">
            <BaseIcon name="shield-alert" :size="15" />
            <strong>Etcd bbolt Corruption Detected</strong>
          </div>
          <p class="etcd-corrupt-detail font-mono">{{ snapshot.etcd_corruption_detail }}</p>
        </div>
        <button
          type="button"
          class="btn btn-danger btn-sm"
          data-testid="etcd-corrupt-repair-cta"
          :disabled="!isAdmin || !tunnelConnected"
          :title="remediationLockTitle()"
          @click="openRemediationModal({ kind: K8S_REMEDIATION_KIND.REPAIR_ETCD_DATA_DIR, allow_clean_rebootstrap_on_unrecoverable: allowEtcdCleanRebootstrap }, 'Repair corrupted etcd bbolt data directory (Tier 1 backup + utl defrag; optional Tier 2 clean re-bootstrap preserving PKI).')"
        >
          Repair Etcd Control-Plane
        </button>
      </div>

      <UAlert v-if="!tunnelConnected" color="warning" variant="soft" icon="lucide:alert-triangle" title="Agent tunnel is disconnected" description="Outbound WSS tunnel is offline for this node. Reconnect k8s-agent before running live health inspection, journal queries, or remediations." />

      <UAlert v-if="inspectError" color="error" variant="soft" icon="lucide:alert-circle" title="Node health inspection failed" :description="inspectError">
        <template #actions>
          <button type="button" class="btn btn-secondary btn-xs" data-testid="k8s-rescue-retry-btn" :disabled="!tunnelConnected || inspecting" @click="inspectHealth">Retry</button>
        </template>
      </UAlert>

      <div v-if="inspecting && !snapshot" class="health-matrix" aria-busy="true">
        <div v-for="n in 4" :key="n" class="health-cell space-y-2"><USkeleton class="h-3 w-24" /><USkeleton class="h-4 w-full" /><USkeleton class="h-3 w-2/3" /></div>
      </div>

      <section v-else class="health-matrix" aria-label="Node health summary">
        <article class="health-cell">
          <header class="cell-head"><span class="cell-label font-mono">SYSTEMD SERVICES</span><BaseIcon name="lucide:cpu" :size="14" class="text-[var(--text-muted)]" /></header>
          <ul class="svc-list">
            <li v-for="svc in trackedServices" :key="svc.unit" class="svc-row">
              <div class="svc-info">
                <StatusDot :status="svc.status?.active_state ?? 'unknown'" :variant="serviceTone(svc.status)" :label="svc.shortName" />
                <span class="sub-copy font-mono svc-state-copy" :title="serviceLabel(svc.status)">{{ serviceLabel(svc.status) }}</span>
              </div>
              <div class="svc-actions">
                <button type="button" class="btn btn-secondary btn-xs" :data-testid="`svc-journal-btn-${svc.shortName}`" :disabled="!tunnelConnected" @click="jumpToJournal(svc.unit)">Journal</button>
                <button v-if="isOperatorOrHigher" type="button" class="btn btn-secondary btn-xs" :data-testid="`svc-status-btn-${svc.shortName}`" :disabled="!tunnelConnected || systemdCheckingUnit !== null" @click="handleCheckSystemdStatus(svc.unit)">Status</button>
              </div>
            </li>
          </ul>
        </article>

        <article class="health-cell">
          <header class="cell-head"><span class="cell-label font-mono">CONTROL PLANE PORTS</span><BaseIcon name="lucide:network" :size="14" class="text-[var(--text-muted)]" /></header>
          <ul class="port-list">
            <li v-for="probe in trackedPorts" :key="probe.port" class="port-row">
              <span class="font-mono font-semibold tabular-nums">:{{ probe.port }}</span>
              <span class="sub-copy truncate">{{ probe.label }}</span>
              <StatusDot :status="probe.listening === true ? 'online' : probe.listening === false ? 'offline' : 'unknown'" :variant="probe.listening === true ? 'online' : probe.listening === false ? 'offline' : 'neutral'" :label="probe.listening === true ? 'Listening' : probe.listening === false ? 'Closed' : '--'" />
            </li>
          </ul>
        </article>

        <article class="health-cell">
          <header class="cell-head"><span class="cell-label font-mono">SWAP INVARIANT</span><BaseIcon name="lucide:hard-drive" :size="14" class="text-[var(--text-muted)]" /></header>
          <div class="cell-main">
            <StatusDot v-if="snapshot" :status="snapshot.swap_active ? 'offline' : 'online'" :variant="snapshot.swap_active ? 'offline' : 'online'" :label="snapshot.swap_active ? 'Swap ON' : 'Swap OFF'" />
            <span v-else class="sub-copy font-mono">--</span>
            <ul v-if="snapshot?.swap_entries?.length" class="mini-list font-mono">
              <li v-for="entry in snapshot.swap_entries.slice(0, 2)" :key="entry.filename" class="truncate">{{ entry.filename }} ({{ formatBytes(entry.size_bytes) }})</li>
            </ul>
            <p v-else-if="snapshot" class="sub-copy">Kubelet swap invariant satisfied.</p>
          </div>
        </article>

        <article class="health-cell">
          <header class="cell-head"><span class="cell-label font-mono">DISK PRESSURE</span><BaseIcon name="lucide:hard-drive" :size="14" class="text-[var(--text-muted)]" /></header>
          <div class="cell-main">
            <StatusDot v-if="snapshot" :status="hasDiskPressure ? 'offline' : 'online'" :variant="hasDiskPressure ? 'offline' : 'online'" :label="hasDiskPressure ? 'Disk Pressure' : 'Healthy'" />
            <span v-else class="sub-copy font-mono">--</span>
            <ul v-if="snapshot?.disk_checks?.length" class="mini-list font-mono tabular-nums">
              <li v-for="dc in snapshot.disk_checks.slice(0, 3)" :key="dc.path" class="disk-row">
                <div class="disk-row-head">
                  <span class="truncate">{{ dc.path }}</span>
                  <span :class="dc.pressure ? 'text-[var(--color-status-offline)] font-semibold' : ''">{{ formatPct(dc.used_pct) }}</span>
                </div>
                <MetricBar
                  :value="dc.used_pct"
                  :tone="dc.pressure ? 'danger' : 'auto'"
                  :segments="5"
                  :show-value="false"
                  :label="`Disk usage ${dc.path}`"
                />
              </li>
            </ul>
          </div>
        </article>
      </section>

      <UAlert v-if="systemdStatusError" color="error" variant="soft" icon="lucide:alert-circle" title="Systemd status probe failed" :description="systemdStatusError" />
      <div v-else-if="systemdStatusResult" class="card systemd-probe-card" data-testid="systemd-status-output">
        <div class="probe-head">
          <span class="font-mono text-xs font-semibold">systemctl status {{ systemdStatusResult.unit }}</span>
          <CopyButton :value="systemdStatusResult.output" size="xs" aria-label="Copy systemd status output" />
        </div>
        <pre class="terminal-pre font-mono"><template v-for="(seg, idx) in splitRedactedSegments(systemdStatusResult.output || 'No output')" :key="idx"><span v-if="seg.redacted" class="redacted-chip">[REDACTED]</span><template v-else>{{ seg.text }}</template></template></pre>
      </div>

      <section class="section-block" aria-label="Diagnostic findings">
        <div class="section-head">
          <h3 class="section-title font-mono">DIAGNOSTIC FINDINGS</h3>
          <span v-if="snapshot" class="sub-copy font-mono">{{ actionableFindings.length }} issue(s)</span>
        </div>
        <div v-if="inspecting && !snapshot" class="space-y-2" aria-busy="true"><USkeleton class="h-12 w-full" /><USkeleton class="h-12 w-full" /></div>
        <div v-else-if="snapshot && actionableFindings.length === 0" class="card healthy-empty-card">
          <StatusDot status="online" variant="online" label="Node Healthy" />
          <span class="sub-copy">All monitored Kubernetes node services, ports, swap invariants, disk thresholds, and PKI certs passed checks.</span>
        </div>
        <ul v-else-if="snapshot" class="findings-list">
          <li v-for="(finding, idx) in actionableFindings" :key="`${finding.code}:${idx}`" class="card finding-card">
            <div class="finding-main">
              <div class="finding-head">
                <StatusDot :status="finding.severity" :variant="findingTone(finding)" :label="finding.severity.toUpperCase()" />
                <span class="font-semibold text-[13px]">{{ finding.summary }}</span>
                <span class="badge badge-neutral">{{ formatFindingCodeLabel(finding.code) }}</span>
              </div>
              <p v-if="finding.detail" class="sub-copy font-mono">{{ finding.detail }}</p>
            </div>
            <button v-if="finding.suggested_action" type="button" class="btn btn-secondary btn-xs" :data-testid="`finding-remediate-btn-${idx}`" :disabled="!isAdmin || !tunnelConnected" :title="remediationLockTitle()" @click="openRemediationModal(finding.suggested_action, finding.detail ?? finding.summary)">
              <BaseIcon :name="isAdmin ? 'lucide:wrench' : 'lucide:lock'" :size="12" /><span>Remediate: {{ formatK8sRemediationLabel(finding.suggested_action) }}</span>
            </button>
          </li>
        </ul>
      </section>

      <section class="section-block" aria-label="Node diagnostic evidence">
        <div class="segmented-control" role="tablist" aria-label="Evidence tabs">
          <button type="button" role="tab" :aria-selected="activeTab === EVIDENCE_TAB.PODS" class="segmented-btn" :class="{ 'is-active': activeTab === EVIDENCE_TAB.PODS }" @click="activeTab = EVIDENCE_TAB.PODS">Static Pods (crictl)</button>
          <button type="button" role="tab" :aria-selected="activeTab === EVIDENCE_TAB.PKI" class="segmented-btn" :class="{ 'is-active': activeTab === EVIDENCE_TAB.PKI }" @click="activeTab = EVIDENCE_TAB.PKI">PKI Certs</button>
          <button type="button" role="tab" :aria-selected="activeTab === EVIDENCE_TAB.JOURNALD" class="segmented-btn" :class="{ 'is-active': activeTab === EVIDENCE_TAB.JOURNALD }" @click="activeTab = EVIDENCE_TAB.JOURNALD">Journald</button>
        </div>

        <div v-if="activeTab === EVIDENCE_TAB.PODS" class="evidence-body">
          <UAlert v-if="snapshot && (!snapshot.crictl_available || snapshot.crictl_error) && !hasCrictlFinding" color="warning" variant="soft" icon="lucide:alert-triangle" title="CRI runtime inspection unavailable" :description="snapshot.crictl_error ?? 'crictl is unavailable on this node.'" />

          <div
            v-if="snapshot?.static_pod_diagnostics?.length"
            class="static-pod-diag-list"
            data-testid="static-pod-diagnostics-list"
          >
            <article
              v-for="diag in snapshot.static_pod_diagnostics"
              :key="diag.name"
              class="card static-pod-diag-card"
            >
              <div class="static-pod-diag-head">
                <span class="font-mono font-semibold">{{ diag.name }}</span>
                <div class="meta-pills">
                  <span class="badge" :class="diag.manifest_present ? 'badge-emerald' : 'badge-amber'">
                    {{ diag.manifest_present ? 'Manifest OK' : 'No Manifest' }}
                  </span>
                  <span class="badge badge-neutral font-mono">
                    {{ diag.status }}
                  </span>
                </div>
              </div>
              <pre
                v-if="diag.last_error"
                class="terminal-pre static-pod-diag-log font-mono"
              ><template v-for="(seg, sIdx) in splitRedactedSegments(diag.last_error)" :key="sIdx"><span v-if="seg.redacted" class="redacted-chip">[REDACTED]</span><template v-else>{{ seg.text }}</template></template></pre>
            </article>
          </div>

          <EmptyState
            v-if="!snapshot?.static_pods?.length"
            compact
            icon="layers"
            title="No CRI containers reported"
            :description="hasCrictlFinding ? 'crictl is unavailable on this node — see Diagnostic Findings above for details.' : 'No CRI containers reported by crictl.'"
          />
          <template v-else>
            <div class="table-scroll-wrapper">
              <table class="operational-table">
                <thead><tr><th scope="col">Pod / Container</th><th scope="col">Namespace</th><th scope="col">Container ID</th><th scope="col">State</th><th scope="col">Created</th></tr></thead>
                <tbody>
                  <tr v-for="pod in snapshot.static_pods" :key="pod.id">
                    <td><div class="pod-name-cell"><span class="font-semibold">{{ pod.name }}</span><span v-if="pod.is_control_plane" class="badge badge-k8s font-mono">Control Plane</span></div></td>
                    <td class="font-mono">{{ pod.namespace || '--' }}</td>
                    <td class="font-mono"><span class="inline-flex items-center gap-2"><span>{{ truncateDigest(pod.id, 14) }}</span><CopyButton :value="pod.id" size="xs" aria-label="Copy container ID" /></span></td>
                    <td><StatusDot :status="pod.state" :variant="podTone(pod)" /></td>
                    <td class="font-mono">{{ pod.created_at ? formatRelativeTime(pod.created_at) : '--' }}</td>
                  </tr>
                </tbody>
              </table>
            </div>
            <div class="mobile-card-grid">
              <article v-for="pod in snapshot.static_pods" :key="pod.id" class="card mobile-evidence-card">
                <div class="m-card-head"><span class="font-semibold truncate">{{ pod.name }}</span><StatusDot :status="pod.state" :variant="podTone(pod)" /></div>
                <div class="m-card-meta font-mono"><span>{{ pod.namespace || '--' }}</span><span v-if="pod.is_control_plane" class="badge badge-k8s">Control Plane</span><CopyButton :value="pod.id" size="xs" aria-label="Copy container ID" /></div>
              </article>
            </div>
          </template>
        </div>

        <div v-else-if="activeTab === EVIDENCE_TAB.PKI" class="evidence-body">
          <UAlert v-if="snapshot && !snapshot.pki_dir_present" color="warning" variant="soft" icon="lucide:alert-triangle" title="Kubernetes PKI directory missing" description="The node Kubernetes PKI directory was not found on this host." />
          <EmptyState
            v-if="!snapshot?.pki_certs?.length"
            compact
            icon="lucide:shield-check"
            title="No X.509 certificates found"
            description="No X.509 certificates enumerated in the node Kubernetes PKI directory."
          />
          <template v-else>
            <div class="table-scroll-wrapper">
              <table class="operational-table">
                <thead><tr><th scope="col">Certificate</th><th scope="col">Subject</th><th scope="col">Expires</th><th scope="col">Status</th></tr></thead>
                <tbody>
                  <tr v-for="(cert, idx) in snapshot.pki_certs" :key="`${cert.file_name}:${idx}`">
                    <td class="font-mono font-semibold">{{ cert.file_name }}</td>
                    <td class="font-mono">{{ cert.subject || '--' }}</td>
                    <td class="font-mono"><span>{{ formatCertDaysRemaining(cert.days_remaining) }}</span><span v-if="cert.not_after" class="sub-copy block">{{ formatUtcTimestamp(cert.not_after) }}</span></td>
                    <td><StatusDot :status="cert.status" :variant="k8sCertStatusTone(cert.status)" :label="k8sCertStatusLabel(cert.status)" /></td>
                  </tr>
                </tbody>
              </table>
            </div>
            <div class="mobile-card-grid">
              <article v-for="(cert, idx) in snapshot.pki_certs" :key="`${cert.file_name}:${idx}`" class="card mobile-evidence-card">
                <div class="m-card-head"><span class="font-mono font-semibold truncate">{{ cert.file_name }}</span><StatusDot :status="cert.status" :variant="k8sCertStatusTone(cert.status)" :label="k8sCertStatusLabel(cert.status)" /></div>
                <div class="m-card-meta font-mono"><span>{{ formatCertDaysRemaining(cert.days_remaining) }}</span><span class="truncate">{{ cert.subject || '--' }}</span></div>
              </article>
            </div>
          </template>
        </div>

        <div v-else class="evidence-body">
          <div class="journal-toolbar">
            <USelectMenu v-model="selectedUnit" :items="UNIT_ITEMS" value-key="value" label-key="label" :search-input="false" size="sm" color="neutral" variant="outline" aria-label="Journald unit" data-testid="journal-unit-select" :ui="SELECT_UI" @update:model-value="handleJournalControlChange" />
            <USelectMenu v-model="selectedLines" :items="LINE_ITEMS" value-key="value" label-key="label" :search-input="false" size="sm" color="neutral" variant="outline" aria-label="Journald tail lines" data-testid="journal-lines-select" :ui="SELECT_UI" @update:model-value="handleJournalControlChange" />
            <button type="button" class="btn btn-secondary btn-sm" data-testid="journal-refresh-btn" :disabled="!tunnelConnected || journalLoading || journalFollowing" @click="fetchJournal">
              <span v-if="journalLoading" class="spinner" aria-hidden="true" /><BaseIcon v-else name="lucide:refresh-cw" :size="13" /><span>Refresh</span>
            </button>
            <button
              type="button"
              class="btn btn-sm"
              :class="journalFollowing ? 'btn-primary' : 'btn-secondary'"
              :aria-pressed="journalFollowing"
              data-testid="rescue-journal-follow-toggle"
              :disabled="!tunnelConnected"
              @click="toggleJournalFollow"
            >
              <BaseIcon :name="journalFollowing ? 'pause' : 'play'" :size="13" />
              <span>{{ journalFollowing ? 'Stop Follow' : 'Follow Live' }}</span>
            </button>
            <CopyButton v-if="!journalFollowing" :value="journalOutputText" size="md" label="Copy Logs" aria-label="Copy journal logs" />
          </div>
          <LiveStreamTerminal
            v-if="journalFollowing || journalSse.lines.value.length > 0 || Boolean(journalSse.errorMessage.value)"
            :title="`Live Follow · ${selectedUnit}`"
            :state="journalSse.state.value"
            :lines="journalSse.lines.value"
            :evicted-lines="journalSse.evictedLines.value"
            :auto-scroll="journalSse.autoScroll.value"
            :error-message="journalSse.errorMessage.value"
            empty-text="Streaming journald entries..."
            max-height-class="md"
            test-id="rescue-journal-live-terminal"
            @toggle-auto-scroll="journalSse.toggleAutoScroll()"
          />
          <template v-else>
            <UAlert v-if="journalError" color="error" variant="soft" icon="lucide:alert-circle" title="Journald query failed" :description="journalError" />
            <div v-if="journalLoading && journalLines.length === 0" class="space-y-2" aria-busy="true"><USkeleton class="h-4 w-full" /><USkeleton class="h-4 w-5/6" /></div>
            <pre v-else class="terminal-pre journal-terminal font-mono" data-testid="journal-terminal-pre"><template v-if="journalLines.length === 0">No journal lines returned for {{ selectedUnit }}.</template><template v-for="(line, lIdx) in journalLines" v-else :key="lIdx"><span class="journal-line"><template v-for="(seg, sIdx) in splitRedactedSegments(line)" :key="sIdx"><span v-if="seg.redacted" class="redacted-chip">[REDACTED]</span><template v-else>{{ seg.text }}</template></template></span>{{ '\n' }}</template></pre>
          </template>
        </div>
      </section>

      <section class="section-block" aria-label="Guarded node remediations">
        <div class="section-head">
          <h3 class="section-title font-mono">GUARDED NODE REMEDIATIONS</h3>
          <span v-if="!isAdmin" class="badge badge-neutral font-mono"><BaseIcon name="lucide:lock" :size="11" /><span>Admin Role Required</span></span>
        </div>
        <div class="remediation-grid">
          <button
            v-for="card in STANDARD_REMEDIATION_CARDS"
            :key="card.testId"
            type="button"
            class="rem-row"
            :data-testid="card.testId"
            :disabled="!isAdmin || !tunnelConnected"
            :title="remediationLockTitle()"
            @click="openRemediationModal(card.action, card.description)"
          >
            <div class="rem-row-main">
              <span class="rem-icon-wrap" aria-hidden="true"><BaseIcon :name="card.icon" :size="14" /></span>
              <div class="rem-copy">
                <span class="rem-title">{{ card.title }}</span>
                <span class="sub-copy font-mono">{{ card.subtitle }}</span>
              </div>
            </div>
            <div class="rem-row-end">
              <span class="badge badge-neutral font-mono">Step-Up</span>
              <BaseIcon name="chevron-right" :size="14" class="rem-chevron" />
            </div>
          </button>

          <button
            v-for="card in CRITICAL_BUTTON_CARDS"
            :key="card.testId"
            type="button"
            class="rem-row rem-row-critical"
            :data-testid="card.testId"
            :disabled="!isAdmin || !tunnelConnected"
            :title="remediationLockTitle()"
            @click="openRemediationModal(card.action, card.description)"
          >
            <div class="rem-row-main">
              <span class="rem-icon-wrap is-critical" aria-hidden="true"><BaseIcon :name="card.icon" :size="14" /></span>
              <div class="rem-copy">
                <span class="rem-title">{{ card.title }}</span>
                <span class="sub-copy font-mono">{{ card.subtitle }}</span>
              </div>
            </div>
            <div class="rem-row-end">
              <span class="badge badge-rose">4-Eyes + Step-Up</span>
              <BaseIcon name="chevron-right" :size="14" class="rem-chevron" />
            </div>
          </button>

          <div class="rem-row rem-row-critical rem-row-composite">
            <button
              type="button"
              class="rem-row-trigger"
              data-testid="rescue-card-repair_etcd_data_dir"
              :disabled="!isAdmin || !tunnelConnected"
              :title="remediationLockTitle()"
              @click="openRemediationModal({ kind: K8S_REMEDIATION_KIND.REPAIR_ETCD_DATA_DIR, allow_clean_rebootstrap_on_unrecoverable: allowEtcdCleanRebootstrap }, '2-Tier Etcd Control-Plane Repair: archives corrupt member dir, attempts etcdutl defrag/recover, and optionally re-bootstraps a clean single-node etcd while preserving all PKI & certs.')"
            >
              <span class="rem-icon-wrap is-critical" aria-hidden="true"><BaseIcon name="lucide:database" :size="14" /></span>
              <div class="rem-copy">
                <span class="rem-title">Repair Etcd Control-Plane</span>
                <span class="sub-copy font-mono">2-Tier bbolt recovery + optional clean re-bootstrap (preserves PKI)</span>
              </div>
            </button>
            <div class="rem-row-end">
              <label class="rem-inline-opt">
                <input
                  v-model="allowEtcdCleanRebootstrap"
                  type="checkbox"
                  class="ui-switch"
                  data-testid="rescue-etcd-clean-rebootstrap-toggle"
                  :disabled="!isAdmin || !tunnelConnected"
                />
                <span>Allow clean etcd re-bootstrap if bbolt is unrecoverable (preserves all PKI &amp; certs)</span>
              </label>
              <span class="badge badge-rose">4-Eyes + Step-Up</span>
            </div>
          </div>

          <div class="rem-row rem-row-critical rem-row-composite">
            <button
              type="button"
              class="rem-row-trigger"
              data-testid="rescue-card-prune_dead_containers"
              :disabled="!isAdmin || !tunnelConnected"
              :title="remediationLockTitle()"
              @click="openRemediationModal({ kind: K8S_REMEDIATION_KIND.PRUNE_DEAD_CONTAINERS, include_unused_images: pruneIncludeImages }, 'Remove stopped/exited CRI containers via crictl.')"
            >
              <span class="rem-icon-wrap is-critical" aria-hidden="true"><BaseIcon name="lucide:trash-2" :size="14" /></span>
              <div class="rem-copy">
                <span class="rem-title">Prune Dead Containers (crictl)</span>
                <span class="sub-copy font-mono">Reclaim exited CRI container storage</span>
              </div>
            </button>
            <div class="rem-row-end">
              <label class="rem-inline-opt">
                <input v-model="pruneIncludeImages" type="checkbox" class="ui-switch" data-testid="rescue-prune-images-toggle" :disabled="!isAdmin || !tunnelConnected" />
                <span>Include unused images</span>
              </label>
              <span class="badge badge-rose">4-Eyes + Step-Up</span>
            </div>
          </div>

          <div class="rem-row rem-row-critical rem-row-composite">
            <div class="rem-row-main">
              <span class="rem-icon-wrap is-critical" aria-hidden="true"><BaseIcon name="lucide:shield-alert" :size="14" /></span>
              <div class="rem-copy">
                <div class="rem-title-line">
                  <span class="rem-title">Stop Service</span>
                  <span class="badge badge-rose">4-Eyes + Step-Up</span>
                </div>
                <span class="sub-copy font-mono">systemctl stop target unit</span>
              </div>
            </div>
            <div class="stop-unit-row">
              <USelectMenu v-model="stopTargetUnit" :items="STOP_UNIT_ITEMS" value-key="value" label-key="label" :search-input="false" size="sm" color="neutral" variant="outline" aria-label="Systemd unit to stop" data-testid="rescue-stop-unit-select" :disabled="!isAdmin || !tunnelConnected" :ui="SELECT_UI" />
              <button type="button" class="btn btn-danger btn-sm" data-testid="rescue-card-systemd-stop" :disabled="!isAdmin || !tunnelConnected" :title="remediationLockTitle()" @click="openSystemdStopModal">Stop</button>
            </div>
          </div>
        </div>
      </section>
    </div>
  </component>
</template>

<style scoped>
.rescue-embedded { display: flex; flex-direction: column; min-width: 0; }
.etcd-corrupt-banner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  padding: 12px 14px;
  border-radius: var(--rounded-md);
  background-color: var(--color-status-offline-bg);
  border: 1px solid var(--color-status-offline-border);
  color: var(--color-status-offline);
}
.etcd-corrupt-copy { display: flex; flex-direction: column; gap: 4px; flex: 1; min-width: 0; }
.etcd-corrupt-title { display: inline-flex; align-items: center; gap: 6px; font-size: var(--text-body-sm); }
.etcd-corrupt-detail { margin: 0; font-size: 11px; color: var(--text-primary); overflow-wrap: anywhere; }
.static-pod-diag-list { display: flex; flex-direction: column; gap: 8px; }
.static-pod-diag-card { padding: 10px 12px; border-radius: var(--rounded-md); background-color: var(--surface-2); display: flex; flex-direction: column; gap: 8px; }
.static-pod-diag-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.static-pod-diag-log { max-height: 150px; }
.rescue-stack { display: flex; flex-direction: column; gap: 16px; min-width: 0; }
.rescue-meta-bar, .section-head, .cell-head, .probe-head, .m-card-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.svc-row { display: grid; grid-template-columns: minmax(0, 1fr) auto; align-items: center; gap: 8px; min-height: 28px; }
.disk-row { display: flex; flex-direction: column; gap: 4px; }
.disk-row-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.meta-pills, .pod-name-cell { display: inline-flex; align-items: center; gap: 8px; min-width: 0; flex-wrap: wrap; }
.svc-info { display: flex; align-items: center; gap: 6px; min-width: 0; overflow: hidden; flex-wrap: nowrap; }
.svc-state-copy { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.svc-actions { display: inline-flex; align-items: center; gap: 4px; flex-shrink: 0; flex-wrap: nowrap; }
.sub-copy { font-size: 11px; color: var(--text-muted); }
.health-matrix {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 1px;
  background-color: var(--color-border-subtle);
  border: 1px solid var(--color-border-subtle);
  border-radius: var(--rounded-lg);
  overflow: hidden;
  box-shadow: var(--shadow-card-specular);
}
.health-cell { padding: 12px 14px; background-color: var(--surface-1); display: flex; flex-direction: column; gap: 8px; min-width: 0; }
.remediation-grid {
  display: flex;
  flex-direction: column;
  border: 1px solid var(--color-border-subtle);
  border-radius: var(--rounded-lg);
  overflow: hidden;
  background-color: var(--surface-1);
  box-shadow: var(--shadow-card-specular);
}
.cell-label, .section-title { font-size: 11px; font-weight: 600; letter-spacing: 0.05em; color: var(--text-muted); }
.cell-main, .section-block, .evidence-body, .finding-main { display: flex; flex-direction: column; gap: 8px; min-width: 0; flex: 1; }
.svc-list, .port-list, .mini-list, .findings-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 8px; }
.port-row { display: grid; grid-template-columns: auto minmax(0, 1fr) auto; align-items: center; gap: 8px; font-size: var(--text-caption); }
.healthy-empty-card { padding: 12px 16px; border-radius: var(--rounded-lg); display: flex; align-items: center; gap: 12px; flex-wrap: wrap; border-color: var(--color-badge-agent-border); background-color: var(--color-status-online-bg); }
.finding-card { padding: 12px 16px; border-radius: var(--rounded-lg); background-color: var(--surface-2); box-shadow: var(--shadow-card-specular); display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; min-width: 0; max-width: 100%; overflow: hidden; }
.finding-head { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; min-width: 0; max-width: 100%; }
.finding-card .sub-copy { overflow-wrap: anywhere; word-break: break-word; }
.finding-card .btn { white-space: normal; height: auto; min-height: 28px; padding: 4px 8px; max-width: 100%; text-align: left; }
.journal-toolbar, .stop-unit-row, .m-card-meta { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.systemd-probe-card { padding: 12px 16px; border-radius: var(--rounded-lg); background-color: var(--surface-2); box-shadow: var(--shadow-card-specular); display: flex; flex-direction: column; gap: 8px; }
.terminal-pre { margin: 0; padding: 12px; border-radius: var(--rounded-md); background-color: var(--bg-terminal); border: 1px solid var(--color-border-subtle); font-size: 12px; line-height: 1.5; max-height: 260px; overflow: auto; white-space: pre-wrap; word-break: break-word; }
.journal-terminal { max-height: 320px; }
.redacted-chip { display: inline-block; padding: 0 4px; margin: 0 1px; border-radius: var(--rounded-sm); background-color: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border); color: var(--color-status-warning); font-size: 11px; font-weight: 600; }
.rem-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  min-height: 48px;
  width: 100%;
  padding: 10px 14px;
  border: 0;
  border-bottom: 1px solid var(--color-border-row);
  background: transparent;
  text-align: left;
  font-size: var(--text-caption);
  color: var(--text-primary);
  transition: background-color 0.14s ease;
}
.rem-row:last-child { border-bottom: 0; }
.rem-row:not(.rem-row-composite):hover:not(:disabled) { background-color: var(--bg-card-hover); }
.rem-row:disabled, .rem-row-trigger:disabled { opacity: 0.55; cursor: not-allowed; }
.rem-row-critical { box-shadow: inset 2px 0 0 var(--color-status-offline); }
.rem-row-composite { flex-wrap: wrap; }
.rem-row-main, .rem-row-trigger { display: flex; align-items: center; gap: 10px; min-width: 0; flex: 1 1 220px; text-align: left; }
.rem-row-trigger { padding: 0; border: 0; background: transparent; color: inherit; }
.rem-row-trigger:hover:not(:disabled) .rem-title { color: var(--color-primary); }
.rem-icon-wrap {
  width: 28px;
  height: 28px;
  flex-shrink: 0;
  border-radius: var(--rounded-md);
  background-color: var(--bg-tonal-subtle);
  color: var(--text-secondary);
  display: inline-flex;
  align-items: center;
  justify-content: center;
}
.rem-icon-wrap.is-critical { background-color: var(--color-status-offline-bg); color: var(--color-status-offline); }
.rem-copy { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.rem-title-line { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.rem-title { font-size: var(--text-body-sm); font-weight: 600; color: var(--text-primary); }
.rem-row-end { display: inline-flex; align-items: center; gap: 10px; flex-shrink: 0; flex-wrap: wrap; }
.rem-chevron { color: var(--text-muted); transition: transform 0.14s ease, color 0.14s ease; }
.rem-row:not(.rem-row-composite):hover:not(:disabled) .rem-chevron { transform: translateX(2px); color: var(--text-primary); }
.rem-inline-opt { display: inline-flex; min-height: 24px; align-items: center; gap: 8px; font-size: 12px; color: var(--text-secondary); cursor: pointer; }
.mobile-card-grid { display: none; grid-template-columns: minmax(0, 1fr); gap: 8px; width: 100%; min-width: 0; }
.mobile-evidence-card { padding: 12px 16px; border-radius: var(--rounded-lg); background-color: var(--surface-2); box-shadow: var(--shadow-card-specular); display: flex; flex-direction: column; gap: 8px; min-width: 0; max-width: 100%; overflow: hidden; box-sizing: border-box; }
.m-card-meta { font-size: 11px; color: var(--text-secondary); }
@media (max-width: 639.98px) {
  .health-matrix { grid-template-columns: minmax(0, 1fr); }
}
@media (max-width: 767.98px) {
  .table-scroll-wrapper { display: none; }
  .mobile-card-grid { display: grid; grid-template-columns: minmax(0, 1fr); width: 100%; min-width: 0; }
  .finding-card .btn { min-height: 44px; padding: 8px 12px; }
  .rem-inline-opt { min-height: 44px; }
}
@media (prefers-reduced-motion: reduce) {
  .rem-chevron { transition: none; }
  .rem-row:not(.rem-row-composite):hover:not(:disabled) .rem-chevron { transform: none; }
}
</style>
