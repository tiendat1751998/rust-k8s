<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import {
  APPROVAL_UUID_REGEX,
  computeCanonicalSha256Hex,
} from '@/api/approvals';
import {
  ACTION_HOST_FLEET_SYSTEMD_STEP_UP,
  ACTION_HOST_PACKAGES_MUTATE,
  ACTION_HOST_SYSTEMD_STOP,
  FLEET_PACKAGES_OP_KIND,
  MAX_FLEET_SYSOPS_NODES,
  SYSTEMD_ACTION,
  buildFleetPackagesApprovalPayload,
  buildFleetSystemdApprovalPayload,
  computeFleetPackagesTargetBinding,
  computeFleetSystemdTargetBinding,
  runFleetPackages,
  runFleetSystemd,
  type FleetPackagesOp,
  type FleetPackagesOpKind,
  type FleetPackagesResponse,
  type FleetSystemdResponse,
  type SystemdAction,
} from '@/api/cicd';
import { listAllWorkspaceHosts, type HostSummaryDto } from '@/api/hosts';
import { CAPABILITY, RESOURCE_KIND } from '@/api/iam';
import BaseIcon from '@/components/common/BaseIcon.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import { isAbortError } from '@/utils/format';

const NODE_STATUS_VALUE = {
  ONLINE: 'online',
  DEGRADED: 'degraded',
  OFFLINE: 'offline',
} as const;

const SYSTEMD_UNIT_PRESETS = [
  'docker.service',
  'nginx.service',
  'kubelet.service',
  'postgresql.service',
] as const;

const SYSTEMD_ACTION_OPTIONS: readonly { value: SystemdAction; label: string }[] = [
  { value: SYSTEMD_ACTION.STATUS, label: 'Status' },
  { value: SYSTEMD_ACTION.START, label: 'Start' },
  { value: SYSTEMD_ACTION.RESTART, label: 'Restart' },
  { value: SYSTEMD_ACTION.STOP, label: 'Stop' },
];

const PACKAGE_MUTATE_OPTIONS: readonly { value: FleetPackagesOpKind; label: string }[] = [
  { value: FLEET_PACKAGES_OP_KIND.REFRESH_INDEX, label: 'Refresh APT Index' },
  { value: FLEET_PACKAGES_OP_KIND.UPGRADE_SECURITY, label: 'Upgrade Security Updates' },
];

const props = withDefaults(
  defineProps<{
    hosts?: HostSummaryDto[];
    isAdmin?: boolean;
    workspaceId?: string;
  }>(),
  {
    hosts: undefined,
    isAdmin: undefined,
    workspaceId: undefined,
  },
);

const auth = useAuthStore();
const app = useAppStore();
const uid = useId();
const unitInputId = `fleet-unit-${uid}`;

const canAdmin = computed(() => props.isAdmin ?? auth.isAdmin);
const activeWorkspaceId = computed(() => props.workspaceId ?? auth.workspaceId);
const canReadHosts = computed(() => auth.can(CAPABILITY.HOSTS_READ));
const canReadSysops = computed(() => auth.can(CAPABILITY.SYSOPS_READ));

const fallbackHosts = ref<HostSummaryDto[]>([]);
const effectiveHosts = computed<HostSummaryDto[]>(() => props.hosts ?? fallbackHosts.value);
const selectedNodeIds = ref<string[]>([]);

// Batch Systemd state
const unitName = ref('nginx.service');
const systemdAction = ref<SystemdAction>(SYSTEMD_ACTION.STATUS);
const systemdRunning = ref(false);
const systemdError = ref<string | null>(null);
const systemdResult = ref<FleetSystemdResponse | null>(null);
const systemdApprovalId = ref('');
const systemdTargetBinding = ref('');
const systemdApprovalPayload = ref<Record<string, unknown> | null>(null);
const systemdApprovalSha256 = ref<string | null>(null);
const systemdComputing = ref(false);

// Fleet OS Packages state
const pkgMutateKind = ref<FleetPackagesOpKind>(FLEET_PACKAGES_OP_KIND.UPGRADE_SECURITY);
const pkgInspectRunning = ref(false);
const pkgMutateRunning = ref(false);
const pkgError = ref<string | null>(null);
const pkgResult = ref<FleetPackagesResponse | null>(null);
const pkgApprovalId = ref('');
const pkgTargetBinding = ref('');
const pkgApprovalPayload = ref<Record<string, unknown> | null>(null);
const pkgApprovalSha256 = ref<string | null>(null);
const pkgComputing = ref(false);

let hostsCtrl: AbortController | null = null;
let systemdCtrl: AbortController | null = null;
let pkgCtrl: AbortController | null = null;
let epoch = 0;
let systemdHashSeq = 0;
let pkgHashSeq = 0;
let awaitingStepUp = false;

const isSystemdMutating = computed(() => systemdAction.value !== SYSTEMD_ACTION.STATUS);

const canWriteAllSelected = computed<boolean>(() => {
  if (!canAdmin.value || selectedNodeIds.value.length === 0) return false;
  return selectedNodeIds.value.every((nodeId) =>
    auth.can(CAPABILITY.SYSOPS_WRITE, {
      resourceKind: RESOURCE_KIND.NODE,
      resourceId: nodeId,
    }),
  );
});

const canRunSystemd = computed<boolean>(() => {
  if (systemdRunning.value || selectedNodeIds.value.length === 0 || !unitName.value.trim()) {
    return false;
  }
  if (!isSystemdMutating.value) return canReadSysops.value;
  if (!canWriteAllSelected.value || systemdComputing.value || !systemdTargetBinding.value || !systemdApprovalPayload.value) {
    return false;
  }
  if (systemdAction.value === SYSTEMD_ACTION.STOP && !auth.canBypassFourEyes) {
    return APPROVAL_UUID_REGEX.test(systemdApprovalId.value.trim());
  }
  return true;
});

const canRunPkgMutate = computed<boolean>(() => {
  if (pkgMutateRunning.value || pkgInspectRunning.value || !canWriteAllSelected.value) return false;
  if (pkgComputing.value || !pkgTargetBinding.value || !pkgApprovalPayload.value) return false;
  return auth.canBypassFourEyes || APPROVAL_UUID_REGEX.test(pkgApprovalId.value.trim());
});

function statusDotTone(status: string): 'online' | 'warning' | 'offline' | 'neutral' {
  if (status === NODE_STATUS_VALUE.ONLINE) return 'online';
  if (status === NODE_STATUS_VALUE.DEGRADED) return 'warning';
  if (status === NODE_STATUS_VALUE.OFFLINE) return 'offline';
  return 'neutral';
}

function toggleNode(nodeId: string): void {
  if (selectedNodeIds.value.includes(nodeId)) {
    selectedNodeIds.value = selectedNodeIds.value.filter((id) => id !== nodeId);
  } else if (selectedNodeIds.value.length < MAX_FLEET_SYSOPS_NODES) {
    selectedNodeIds.value = [...selectedNodeIds.value, nodeId];
  }
}

function selectAllOnline(): void {
  selectedNodeIds.value = effectiveHosts.value
    .filter((h) => h.status === NODE_STATUS_VALUE.ONLINE)
    .slice(0, MAX_FLEET_SYSOPS_NODES)
    .map((h) => h.id);
}

function abortAll(): void {
  epoch += 1;
  hostsCtrl?.abort();
  hostsCtrl = null;
  systemdCtrl?.abort();
  systemdCtrl = null;
  pkgCtrl?.abort();
  pkgCtrl = null;
  systemdRunning.value = false;
  pkgInspectRunning.value = false;
  pkgMutateRunning.value = false;
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
}

async function loadFallbackHosts(): Promise<void> {
  if (props.hosts !== undefined || !canReadHosts.value || !auth.isAuthenticated) return;
  const myEpoch = epoch;
  hostsCtrl?.abort();
  const ctrl = new AbortController();
  hostsCtrl = ctrl;
  try {
    const res = await listAllWorkspaceHosts(ctrl.signal);
    if (myEpoch !== epoch || ctrl.signal.aborted) return;
    fallbackHosts.value = res.data;
    if (selectedNodeIds.value.length === 0) selectAllOnline();
  } catch (err) {
    if (isAbortError(err) || myEpoch !== epoch) return;
    systemdError.value = err instanceof Error ? err.message : 'Failed to load workspace hosts.';
  }
}

async function recomputeSystemdGovernance(): Promise<void> {
  const seq = ++systemdHashSeq;
  // LES-030: synchronously clear stale binding, payload, digest, and ticket BEFORE awaiting WebCrypto SHA-256.
  systemdTargetBinding.value = '';
  systemdApprovalPayload.value = null;
  systemdApprovalSha256.value = null;
  systemdApprovalId.value = '';

  const unit = unitName.value.trim();
  if (!isSystemdMutating.value || !unit || selectedNodeIds.value.length === 0) {
    systemdComputing.value = false;
    return;
  }

  systemdComputing.value = true;
  try {
    const payload = buildFleetSystemdApprovalPayload({
      unit,
      action: systemdAction.value,
      node_ids: selectedNodeIds.value,
    });
    const [binding, sha] = await Promise.all([
      computeFleetSystemdTargetBinding(unit, systemdAction.value, selectedNodeIds.value),
      computeCanonicalSha256Hex(payload),
    ]);
    if (seq !== systemdHashSeq) return;
    systemdTargetBinding.value = binding;
    systemdApprovalPayload.value = payload;
    systemdApprovalSha256.value = sha;
  } catch {
    if (seq === systemdHashSeq) {
      systemdTargetBinding.value = '';
      systemdApprovalPayload.value = null;
      systemdApprovalSha256.value = null;
    }
  } finally {
    if (seq === systemdHashSeq) systemdComputing.value = false;
  }
}

async function recomputePackagesGovernance(): Promise<void> {
  const seq = ++pkgHashSeq;
  // LES-030: synchronously clear stale binding, payload, digest, and ticket BEFORE awaiting WebCrypto SHA-256.
  pkgTargetBinding.value = '';
  pkgApprovalPayload.value = null;
  pkgApprovalSha256.value = null;
  pkgApprovalId.value = '';

  if (selectedNodeIds.value.length === 0) {
    pkgComputing.value = false;
    return;
  }

  const op: FleetPackagesOp =
    pkgMutateKind.value === FLEET_PACKAGES_OP_KIND.REFRESH_INDEX
      ? { kind: FLEET_PACKAGES_OP_KIND.REFRESH_INDEX }
      : { kind: FLEET_PACKAGES_OP_KIND.UPGRADE_SECURITY };

  pkgComputing.value = true;
  try {
    const payload = buildFleetPackagesApprovalPayload({
      op,
      node_ids: selectedNodeIds.value,
    });
    const [binding, sha] = await Promise.all([
      computeFleetPackagesTargetBinding(op.kind, selectedNodeIds.value),
      computeCanonicalSha256Hex(payload),
    ]);
    if (seq !== pkgHashSeq) return;
    pkgTargetBinding.value = binding;
    pkgApprovalPayload.value = payload;
    pkgApprovalSha256.value = sha;
  } catch {
    if (seq === pkgHashSeq) {
      pkgTargetBinding.value = '';
      pkgApprovalPayload.value = null;
      pkgApprovalSha256.value = null;
    }
  } finally {
    if (seq === pkgHashSeq) pkgComputing.value = false;
  }
}

async function handleRunSystemd(): Promise<void> {
  if (!canRunSystemd.value) return;
  const myEpoch = epoch;
  const unit = unitName.value.trim();
  const action = systemdAction.value;
  const binding = systemdTargetBinding.value;
  systemdRunning.value = true;
  systemdError.value = null;
  systemdCtrl?.abort();
  const ctrl = new AbortController();
  systemdCtrl = ctrl;

  try {
    let stepUpToken: string | undefined;
    if (isSystemdMutating.value) {
      awaitingStepUp = true;
      try {
        const token = await app.requestStepUp({
          actionSummary: `Fleet Systemd ${action} ${unit} (${selectedNodeIds.value.length} hosts)`,
          resourceId: binding,
          action: ACTION_HOST_FLEET_SYSTEMD_STEP_UP,
          targetId: binding,
        });
        if (!token || myEpoch !== epoch) return;
        stepUpToken = token;
      } finally {
        awaitingStepUp = false;
      }
    }

    const res = await runFleetSystemd(
      { node_ids: selectedNodeIds.value, unit, action },
      {
        stepUpToken,
        approvalRequestId: systemdApprovalId.value.trim() || undefined,
        targetBinding: binding || undefined,
        signal: ctrl.signal,
      },
    );
    if (myEpoch !== epoch || ctrl.signal.aborted) return;
    systemdResult.value = res.data;
    if (isSystemdMutating.value) systemdApprovalId.value = '';
  } catch (err) {
    if (isAbortError(err) || myEpoch !== epoch) return;
    systemdError.value = err instanceof Error ? err.message : 'Fleet systemd command failed.';
  } finally {
    if (myEpoch === epoch) systemdRunning.value = false;
  }
}

async function handleInspectPackages(): Promise<void> {
  if (!canReadSysops.value || selectedNodeIds.value.length === 0 || pkgInspectRunning.value) return;
  const myEpoch = epoch;
  pkgInspectRunning.value = true;
  pkgError.value = null;
  pkgCtrl?.abort();
  const ctrl = new AbortController();
  pkgCtrl = ctrl;

  try {
    const res = await runFleetPackages(
      { node_ids: selectedNodeIds.value, op: { kind: FLEET_PACKAGES_OP_KIND.INSPECT } },
      { signal: ctrl.signal },
    );
    if (myEpoch !== epoch || ctrl.signal.aborted) return;
    pkgResult.value = res.data;
  } catch (err) {
    if (isAbortError(err) || myEpoch !== epoch) return;
    pkgError.value = err instanceof Error ? err.message : 'Fleet OS package inspection failed.';
  } finally {
    if (myEpoch === epoch) pkgInspectRunning.value = false;
  }
}

async function handleMutatePackages(): Promise<void> {
  if (!canRunPkgMutate.value) return;
  const myEpoch = epoch;
  const binding = pkgTargetBinding.value;
  const op: FleetPackagesOp =
    pkgMutateKind.value === FLEET_PACKAGES_OP_KIND.REFRESH_INDEX
      ? { kind: FLEET_PACKAGES_OP_KIND.REFRESH_INDEX }
      : { kind: FLEET_PACKAGES_OP_KIND.UPGRADE_SECURITY };

  pkgMutateRunning.value = true;
  pkgError.value = null;
  pkgCtrl?.abort();
  const ctrl = new AbortController();
  pkgCtrl = ctrl;

  try {
    awaitingStepUp = true;
    let stepUpToken: string | null = null;
    try {
      stepUpToken = await app.requestStepUp({
        actionSummary: `Fleet OS Packages ${op.kind} (${selectedNodeIds.value.length} hosts)`,
        resourceId: binding,
        action: ACTION_HOST_PACKAGES_MUTATE,
        targetId: binding,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stepUpToken || myEpoch !== epoch) return;

    const res = await runFleetPackages(
      { node_ids: selectedNodeIds.value, op },
      {
        stepUpToken,
        approvalRequestId: pkgApprovalId.value.trim() || undefined,
        targetBinding: binding,
        signal: ctrl.signal,
      },
    );
    if (myEpoch !== epoch || ctrl.signal.aborted) return;
    pkgResult.value = res.data;
    pkgApprovalId.value = '';
  } catch (err) {
    if (isAbortError(err) || myEpoch !== epoch) return;
    pkgError.value = err instanceof Error ? err.message : 'Fleet OS package operation failed.';
  } finally {
    if (myEpoch === epoch) pkgMutateRunning.value = false;
  }
}

watch(
  effectiveHosts,
  (list) => {
    const validIds = new Set(list.map((h) => h.id));
    selectedNodeIds.value = selectedNodeIds.value.filter((id) => validIds.has(id));
    if (selectedNodeIds.value.length === 0 && list.length > 0) {
      selectAllOnline();
    }
  },
  { immediate: true },
);

watch(
  [unitName, systemdAction, () => selectedNodeIds.value.join(',')],
  () => {
    void recomputeSystemdGovernance();
  },
  { immediate: true },
);

watch(
  [pkgMutateKind, () => selectedNodeIds.value.join(',')],
  () => {
    void recomputePackagesGovernance();
  },
  { immediate: true },
);

watch(
  activeWorkspaceId,
  () => {
    abortAll();
    systemdResult.value = null;
    systemdError.value = null;
    pkgResult.value = null;
    pkgError.value = null;
    selectedNodeIds.value = [];
    void loadFallbackHosts();
  },
  { immediate: true },
);

onUnmounted(() => abortAll());
</script>

<template>
  <section class="fleet-sysops-stack" aria-label="Multi-Host Fleet SysOps" data-testid="fleet-sysops-tab">
    <div class="card selector-card">
      <div class="card-head">
        <div class="title-group">
          <strong class="section-title">Target Fleet Hosts</strong>
          <span class="badge badge-neutral font-mono">
            {{ selectedNodeIds.length }} / {{ Math.min(effectiveHosts.length, MAX_FLEET_SYSOPS_NODES) }} selected
          </span>
        </div>
        <div class="chip-row">
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            data-testid="fleet-select-all-online-btn"
            @click="selectAllOnline"
          >
            Select All Online
          </button>
          <button
            type="button"
            class="btn btn-ghost btn-xs"
            :disabled="selectedNodeIds.length === 0"
            @click="selectedNodeIds = []"
          >
            Clear
          </button>
        </div>
      </div>

      <EmptyState
        v-if="effectiveHosts.length === 0"
        icon="server"
        title="No managed hosts available"
        description="Enroll hosts or verify hosts:read permissions to run fleet SysOps actions."
        compact
      />

      <div v-else class="host-chips-grid">
        <button
          v-for="h in effectiveHosts"
          :key="h.id"
          type="button"
          class="host-chip font-mono"
          :class="{ 'is-selected': selectedNodeIds.includes(h.id) }"
          :data-testid="`fleet-node-chip-${h.hostname}`"
          @click="toggleNode(h.id)"
        >
          <StatusDot :status="statusDotTone(h.status)" />
          <span>{{ h.hostname }}</span>
        </button>
      </div>
    </div>

    <!-- CARD 1: BATCH SYSTEMD CONTROL -->
    <div class="card op-card" data-testid="fleet-systemd-card">
      <div class="card-head">
        <h2 class="section-title">Batch Systemd Control</h2>
        <div class="chip-row">
          <button
            v-for="preset in SYSTEMD_UNIT_PRESETS"
            :key="preset"
            type="button"
            class="btn btn-ghost btn-xs font-mono"
            :disabled="systemdRunning"
            @click="unitName = preset"
          >
            {{ preset }}
          </button>
        </div>
      </div>

      <div class="systemd-controls">
        <div class="field-group is-full-width">
          <label :for="unitInputId" class="field-label">Systemd Unit Name</label>
          <input
            :id="unitInputId"
            v-model="unitName"
            type="text"
            class="input font-mono"
            placeholder="e.g. nginx.service"
            :disabled="systemdRunning"
            data-testid="fleet-systemd-unit-input"
          />
        </div>

        <div class="field-group is-full-width">
          <span class="field-label">Action</span>
          <div class="segmented-control" role="tablist" aria-label="Fleet systemd action">
            <button
              v-for="opt in SYSTEMD_ACTION_OPTIONS"
              :key="opt.value"
              type="button"
              role="tab"
              class="segmented-btn"
              :class="{ 'is-active': systemdAction === opt.value }"
              :aria-selected="systemdAction === opt.value"
              :data-testid="`fleet-systemd-action-${opt.value}`"
              @click="systemdAction = opt.value"
            >
              {{ opt.label }}
            </button>
          </div>
        </div>
      </div>

      <FourEyesApprovalBar
        v-if="isSystemdMutating && canWriteAllSelected && systemdTargetBinding"
        v-model="systemdApprovalId"
        :action-kind="ACTION_HOST_SYSTEMD_STOP"
        :target-id="systemdTargetBinding"
        :target-label="`${unitName.trim()} (${selectedNodeIds.length} hosts)`"
        :payload="systemdApprovalPayload"
        :payload-sha256="systemdApprovalSha256"
        :mandatory="systemdAction === SYSTEMD_ACTION.STOP"
        :reason="`Fleet systemd ${systemdAction} ${unitName.trim()}`"
        input-test-id="fleet-systemd-approval-input"
        :disabled="systemdRunning || systemdComputing"
      />

      <div class="card-footer">
        <span class="sub-copy">
          Anti-brick denylist protects sshd, k8s-agent, systemd, and firewall services.
        </span>
        <button
          type="button"
          class="btn btn-sm"
          :class="systemdAction === SYSTEMD_ACTION.STOP ? 'btn-danger' : 'btn-primary'"
          data-testid="fleet-systemd-run-btn"
          :disabled="!canRunSystemd"
          @click="handleRunSystemd"
        >
          <span v-if="systemdRunning" class="spinner" aria-hidden="true" />
          <BaseIcon v-else name="play" :size="13" />
          <span>Run {{ systemdAction }} on {{ selectedNodeIds.length }} host{{ selectedNodeIds.length === 1 ? '' : 's' }}</span>
        </button>
      </div>

      <div v-if="systemdError" class="alert-banner" role="alert">
        <BaseIcon name="alert-circle" :size="15" />
        <span class="flex-1">{{ systemdError }}</span>
      </div>

      <div v-if="systemdResult" class="table-scroll-wrapper" data-testid="fleet-systemd-results">
        <table class="operational-table">
          <thead>
            <tr>
              <th scope="col">Host</th>
              <th scope="col">Status</th>
              <th scope="col">Output / Error</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="r in systemdResult.results" :key="r.node_id">
              <td class="font-mono">{{ r.hostname }}</td>
              <td>
                <span class="badge" :class="r.ok ? 'badge-emerald' : 'badge-rose'">
                  {{ r.ok ? 'Succeeded' : 'Failed' }}
                </span>
              </td>
              <td class="font-mono output-cell">{{ r.error || r.output || 'OK' }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- CARD 2: FLEET OS SECURITY PATCHING -->
    <div class="card op-card" data-testid="fleet-packages-card">
      <div class="card-head">
        <h2 class="section-title">Fleet OS Security Patching (APT)</h2>
        <button
          type="button"
          class="btn btn-secondary btn-sm"
          data-testid="fleet-pkg-inspect-btn"
          :disabled="!canReadSysops || selectedNodeIds.length === 0 || pkgInspectRunning || pkgMutateRunning"
          @click="handleInspectPackages"
        >
          <span v-if="pkgInspectRunning" class="spinner" aria-hidden="true" />
          <BaseIcon v-else name="search" :size="13" />
          <span>Inspect Pending Updates</span>
        </button>
      </div>

      <div v-if="canWriteAllSelected" class="pkg-mutate-box">
        <div class="segmented-control" role="tablist" aria-label="Fleet package mutation mode">
          <button
            v-for="opt in PACKAGE_MUTATE_OPTIONS"
            :key="opt.value"
            type="button"
            role="tab"
            class="segmented-btn"
            :class="{ 'is-active': pkgMutateKind === opt.value }"
            :aria-selected="pkgMutateKind === opt.value"
            :data-testid="`fleet-pkg-mode-${opt.value}`"
            @click="pkgMutateKind = opt.value"
          >
            {{ opt.label }}
          </button>
        </div>

        <FourEyesApprovalBar
          v-if="pkgTargetBinding"
          v-model="pkgApprovalId"
          :action-kind="ACTION_HOST_PACKAGES_MUTATE"
          :target-id="pkgTargetBinding"
          :target-label="`${pkgMutateKind} (${selectedNodeIds.length} hosts)`"
          :payload="pkgApprovalPayload"
          :payload-sha256="pkgApprovalSha256"
          mandatory
          :reason="`Fleet OS package operation: ${pkgMutateKind}`"
          input-test-id="fleet-pkg-approval-input"
          :disabled="pkgMutateRunning || pkgComputing"
        />

        <div class="card-footer">
          <span class="sub-copy">
            Mandatory 4-Eyes + Step-Up governance; per-node APT locks prevent concurrent dpkg corruption.
          </span>
          <button
            type="button"
            class="btn btn-primary btn-sm"
            data-testid="fleet-pkg-mutate-btn"
            :disabled="!canRunPkgMutate"
            @click="handleMutatePackages"
          >
            <span v-if="pkgMutateRunning" class="spinner" aria-hidden="true" />
            <BaseIcon v-else name="wrench" :size="13" />
            <span>
              {{ pkgMutateKind === FLEET_PACKAGES_OP_KIND.REFRESH_INDEX ? 'Refresh APT Index' : 'Upgrade Security Updates' }}
            </span>
          </button>
        </div>
      </div>

      <div v-if="pkgError" class="alert-banner" role="alert">
        <BaseIcon name="alert-circle" :size="15" />
        <span class="flex-1">{{ pkgError }}</span>
      </div>

      <div v-if="pkgResult" class="table-scroll-wrapper" data-testid="fleet-packages-results">
        <table class="operational-table">
          <thead>
            <tr>
              <th scope="col">Host</th>
              <th scope="col">Status</th>
              <th scope="col" class="text-right">Security / Total Upgradable</th>
              <th scope="col">Reboot Required</th>
              <th scope="col">Output / Error</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="r in pkgResult.results" :key="r.node_id">
              <td class="font-mono">{{ r.hostname }}</td>
              <td>
                <span class="badge" :class="r.ok ? 'badge-emerald' : 'badge-rose'">
                  {{ r.ok ? 'Succeeded' : 'Failed' }}
                </span>
              </td>
              <td class="text-right font-mono">
                <template v-if="r.snapshot">
                  <span :class="r.snapshot.security_upgradable > 0 ? 'badge badge-amber' : 'badge badge-emerald'">
                    {{ r.snapshot.security_upgradable }} sec
                  </span>
                  <span class="sub-copy"> / {{ r.snapshot.total_upgradable }} total</span>
                </template>
                <span v-else class="sub-copy">--</span>
              </td>
              <td>
                <span
                  v-if="r.snapshot"
                  class="badge"
                  :class="r.snapshot.reboot_required ? 'badge-rose' : 'badge-emerald'"
                >
                  {{ r.snapshot.reboot_required ? 'Reboot Needed' : 'No Reboot' }}
                </span>
                <span v-else class="sub-copy">--</span>
              </td>
              <td class="font-mono output-cell">
                {{ r.error || r.op_result?.output || (r.snapshot ? `${r.snapshot.upgradable.length} listed` : '--') }}
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </section>
</template>

<style scoped>
.fleet-sysops-stack { display: flex; flex-direction: column; gap: 14px; min-width: 0; }
.selector-card, .op-card { padding: 14px; display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.card-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
.title-group, .chip-row { display: inline-flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.section-title { font-size: var(--text-title-sm); font-weight: 600; color: var(--text-primary); margin: 0; }
.host-chips-grid { display: flex; flex-wrap: wrap; gap: 6px; }
.host-chip {
  display: inline-flex; align-items: center; gap: 6px; height: 30px; padding: 0 10px;
  border-radius: var(--rounded-full); border: 1px solid var(--border-interactive);
  background-color: var(--surface-1); color: var(--text-secondary); font-size: 12px; cursor: pointer;
}
.host-chip.is-selected {
  border-color: var(--border-pill-sky); background-color: var(--bg-pill-sky); color: var(--fg-pill-sky);
}
.systemd-controls { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 12px; align-items: end; }
.pkg-mutate-box {
  display: flex; flex-direction: column; gap: 10px; padding-top: 8px;
  border-top: 1px solid var(--color-border-row);
}
.card-footer { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
.sub-copy { font-size: 11px; color: var(--text-muted); }
.output-cell { max-width: 340px; word-break: break-word; font-size: 11px; color: var(--text-secondary); }
@media (max-width: 1023.98px) {
  .systemd-controls { grid-template-columns: minmax(0, 1fr); }
}
@media (max-width: 767.98px) {
  .host-chip { min-height: 44px; }
}
</style>
