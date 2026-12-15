<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import {
  ACTION_HOST_CAPABILITY_LEASE_GRANT,
  APPROVAL_UUID_REGEX,
  NODE_LEASE_CAPABILITY,
  NODE_LEASE_MODE,
  buildNodeCapabilityLeaseGrantApprovalPayload,
  type NodeLeaseCapability,
  type NodeLeaseMode,
} from '@/api/approvals';
import {
  ACTION_HOST_CAPABILITY_LEASE_REVOKE,
  DEFAULT_JIT_LEASE_TTL_SECS,
  DEFAULT_MANAGED_LEASE_TTL_SECS,
  MAX_JIT_LEASE_TTL_SECS,
  MAX_WORKSPACE_MANAGED_LEASE_TTL_SECS,
  MIN_LEASE_TTL_SECS,
  grantHostCapabilityLease,
  listHostCapabilityLeases,
  revokeHostCapabilityLease,
  type NodeCapabilityLeaseDto,
} from '@/api/hosts';
import { CAPABILITY } from '@/api/iam';
import { bumpAgentLeaseRevision, getAgentLeaseRevision } from '@/composables/useAgentLeaseSync';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import { isAbortError } from '@/utils/format';
import BaseIcon from '@/components/common/BaseIcon.vue';
import DurationUnitInput from '@/components/common/DurationUnitInput.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';

const LEASE_TICK_INTERVAL_MS = 1000;

const CAPABILITY_LABELS: Record<NodeLeaseCapability, string> = {
  [NODE_LEASE_CAPABILITY.K8S_CONTROL_PLANE_RESCUE]: 'K8s Rescue',
  [NODE_LEASE_CAPABILITY.K8S_LOCAL_RELAY]: 'K8s Relay',
  [NODE_LEASE_CAPABILITY.SYSCTL_WRITE]: 'Sysctl Write',
  [NODE_LEASE_CAPABILITY.ETCD_SNAPSHOT]: 'Etcd Snapshot',
  [NODE_LEASE_CAPABILITY.SYSTEMD_MUTATE]: 'Systemd Ops',
  [NODE_LEASE_CAPABILITY.CERTBOT_ISSUE]: 'Certbot TLS',
  [NODE_LEASE_CAPABILITY.DB_MUTATIONS]: 'DB Mutations',
  [NODE_LEASE_CAPABILITY.HOST_PTY]: 'Host PTY Shell',
  [NODE_LEASE_CAPABILITY.SCRIPT_RUNNER]: 'Script Runner',
  [NODE_LEASE_CAPABILITY.HOST_FILES_MUTATE]: 'Host Files Write',
  [NODE_LEASE_CAPABILITY.FIREWALL_AND_HARDENING]: 'Firewall & Hardening',
  [NODE_LEASE_CAPABILITY.ROOT_CONTAINER_EXEC]: 'Root Container Exec',
};

const ALL_LEASE_CAPABILITIES: readonly NodeLeaseCapability[] = Object.values(
  NODE_LEASE_CAPABILITY,
);

const props = withDefaults(
  defineProps<{
    nodeId: string;
    hostname?: string;
    requiredCapabilities?: readonly NodeLeaseCapability[];
    compact?: boolean;
    testId?: string;
  }>(),
  {
    hostname: '',
    requiredCapabilities: () => [],
    compact: false,
    testId: 'agent-lease-quickbar',
  },
);

const emit = defineEmits<{
  updated: [lease: NodeCapabilityLeaseDto | null];
}>();

const auth = useAuthStore();
const app = useAppStore();

const loading = ref(false);
const submitting = ref(false);
const revoking = ref(false);
const errorMsg = ref<string | null>(null);
const activeLease = ref<NodeCapabilityLeaseDto | null>(null);
const nowMs = ref(Date.now());

const trayOpen = ref(false);
const draftMode = ref<NodeLeaseMode>(NODE_LEASE_MODE.JIT);
const draftCapabilities = ref<NodeLeaseCapability[]>([]);
const draftTtlSecs = ref<number>(DEFAULT_JIT_LEASE_TTL_SECS);
const draftReason = ref('');
const approvalId = ref('');

let fetchCtrl: AbortController | null = null;
let fetchEpoch = 0;
let tickHandle: ReturnType<typeof setInterval> | null = null;
let awaitingStepUp = false;
let lastSeenRevision = getAgentLeaseRevision(props.nodeId);

const canReadLeases = computed(
  () =>
    auth.isAuthenticated &&
    auth.canAny([CAPABILITY.HOSTS_READ, CAPABILITY.SETTINGS_MANAGE]),
);

const canMutateLeases = computed(
  () => auth.isAuthenticated && auth.isAdmin && auth.can(CAPABILITY.HOSTS_WRITE),
);

const remainingSecs = computed(() => {
  if (!activeLease.value?.active || !activeLease.value.expires_at) return 0;
  const expiresMs = Date.parse(activeLease.value.expires_at);
  if (Number.isNaN(expiresMs)) return 0;
  return Math.max(0, Math.floor((expiresMs - nowMs.value) / 1000));
});

const remainingLabel = computed(() => {
  const secs = remainingSecs.value;
  if (secs <= 0) return 'Expired';
  const days = Math.floor(secs / 86_400);
  const hours = Math.floor((secs % 86_400) / 3600);
  const mins = Math.floor((secs % 3600) / 60);
  const rem = secs % 60;
  if (days > 0) return `${days}d ${hours}h`;
  if (hours > 0) return `${hours}h ${mins}m`;
  if (mins > 0) return `${mins}m ${String(rem).padStart(2, '0')}s`;
  return `${rem}s`;
});

const missingRequiredCapabilities = computed(() => {
  if (!props.requiredCapabilities.length) return [];
  const activeSet = new Set<NodeLeaseCapability>(
    activeLease.value?.active && remainingSecs.value > 0
      ? activeLease.value.capabilities
      : [],
  );
  return props.requiredCapabilities.filter((cap) => !activeSet.has(cap));
});

const maxTtlSecs = computed(() =>
  draftMode.value === NODE_LEASE_MODE.WORKSPACE_MANAGED
    ? MAX_WORKSPACE_MANAGED_LEASE_TTL_SECS
    : MAX_JIT_LEASE_TTL_SECS,
);

const approvalPayload = computed<Record<string, unknown> | null>(() => {
  if (!props.nodeId || draftCapabilities.value.length === 0) return null;
  try {
    return buildNodeCapabilityLeaseGrantApprovalPayload({
      node_id: props.nodeId,
      capabilities: draftCapabilities.value,
      lease_mode: draftMode.value,
      ttl_secs: Math.max(MIN_LEASE_TTL_SECS, Math.trunc(draftTtlSecs.value)),
      reason: draftReason.value,
    });
  } catch {
    return null;
  }
});

const approvalValid = computed(
  () => auth.canBypassFourEyes || APPROVAL_UUID_REGEX.test(approvalId.value.trim()),
);

const canSubmitGrant = computed(
  () =>
    canMutateLeases.value &&
    draftCapabilities.value.length > 0 &&
    Boolean(approvalPayload.value) &&
    approvalValid.value &&
    !submitting.value,
);

function formatCapabilityLabel(cap: NodeLeaseCapability): string {
  return CAPABILITY_LABELS[cap] ?? cap;
}

function toggleCapability(cap: NodeLeaseCapability): void {
  if (draftCapabilities.value.includes(cap)) {
    draftCapabilities.value = draftCapabilities.value.filter((item) => item !== cap);
  } else {
    draftCapabilities.value = [...draftCapabilities.value, cap];
  }
}

function openGrantTray(mode: NodeLeaseMode): void {
  draftMode.value = mode;
  draftTtlSecs.value =
    mode === NODE_LEASE_MODE.WORKSPACE_MANAGED
      ? DEFAULT_MANAGED_LEASE_TTL_SECS
      : DEFAULT_JIT_LEASE_TTL_SECS;

  const seed = new Set<NodeLeaseCapability>();
  if (props.requiredCapabilities.length > 0) {
    for (const cap of props.requiredCapabilities) seed.add(cap);
  } else if (activeLease.value?.active && activeLease.value.capabilities.length > 0) {
    for (const cap of activeLease.value.capabilities) seed.add(cap);
  } else if (mode === NODE_LEASE_MODE.WORKSPACE_MANAGED) {
    seed.add(NODE_LEASE_CAPABILITY.K8S_LOCAL_RELAY);
    seed.add(NODE_LEASE_CAPABILITY.K8S_CONTROL_PLANE_RESCUE);
    seed.add(NODE_LEASE_CAPABILITY.SYSTEMD_MUTATE);
    seed.add(NODE_LEASE_CAPABILITY.FIREWALL_AND_HARDENING);
  } else {
    seed.add(NODE_LEASE_CAPABILITY.K8S_CONTROL_PLANE_RESCUE);
  }

  draftCapabilities.value = Array.from(seed);
  approvalId.value = '';
  errorMsg.value = null;
  trayOpen.value = true;
}

function closeGrantTray(): void {
  trayOpen.value = false;
  approvalId.value = '';
  errorMsg.value = null;
}

async function refreshLeases(): Promise<void> {
  fetchEpoch += 1;
  const epoch = fetchEpoch;
  fetchCtrl?.abort();
  fetchCtrl = null;

  if (!canReadLeases.value || !props.nodeId.trim()) {
    activeLease.value = null;
    loading.value = false;
    return;
  }

  const ctrl = new AbortController();
  fetchCtrl = ctrl;
  loading.value = true;
  errorMsg.value = null;
  try {
    const res = await listHostCapabilityLeases(props.nodeId, ctrl.signal);
    if (epoch !== fetchEpoch || ctrl.signal.aborted) return;
    activeLease.value = res.data?.active_lease ?? null;
  } catch (err) {
    if (isAbortError(err) || epoch !== fetchEpoch) return;
    errorMsg.value =
      err instanceof Error ? err.message : 'Unable to fetch signed capability leases.';
  } finally {
    if (epoch === fetchEpoch) {
      loading.value = false;
    }
  }
}

async function handleGrantSubmit(): Promise<void> {
  if (!canSubmitGrant.value) return;
  const targetNodeId = props.nodeId;
  const wsAtStart = auth.workspaceId;
  submitting.value = true;
  errorMsg.value = null;
  try {
    awaitingStepUp = true;
    let stepUpToken: string | null = null;
    try {
      stepUpToken = await app.requestStepUp({
        actionSummary: `Grant ${draftMode.value === NODE_LEASE_MODE.JIT ? 'JIT' : 'Workspace-Managed'} Capability Lease (${props.hostname || targetNodeId.slice(0, 8)})`,
        resourceId: targetNodeId,
        action: ACTION_HOST_CAPABILITY_LEASE_GRANT,
        targetId: targetNodeId,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stepUpToken || props.nodeId !== targetNodeId || auth.workspaceId !== wsAtStart) return;

    const res = await grantHostCapabilityLease(
      targetNodeId,
      {
        capabilities: draftCapabilities.value,
        lease_mode: draftMode.value,
        ttl_secs: Math.max(MIN_LEASE_TTL_SECS, Math.trunc(draftTtlSecs.value)),
        reason: draftReason.value.trim(),
      },
      {
        stepUpToken,
        approvalRequestId: approvalId.value.trim() || undefined,
      },
    );
    if (props.nodeId === targetNodeId && auth.workspaceId === wsAtStart) {
      lastSeenRevision = getAgentLeaseRevision(targetNodeId) + 1;
      lastSeenRevision = bumpAgentLeaseRevision(targetNodeId);
      activeLease.value = res.data;
      emit('updated', res.data);
      closeGrantTray();
    } else {
      bumpAgentLeaseRevision(targetNodeId);
    }
  } catch (err) {
    if (props.nodeId === targetNodeId && auth.workspaceId === wsAtStart) {
      errorMsg.value =
        err instanceof Error ? err.message : 'Failed to issue signed capability lease.';
    }
  } finally {
    submitting.value = false;
  }
}

async function handleRevoke(): Promise<void> {
  if (!activeLease.value || !canMutateLeases.value || revoking.value) return;
  const targetNodeId = props.nodeId;
  const wsAtStart = auth.workspaceId;
  const leaseToRevoke = activeLease.value;
  revoking.value = true;
  errorMsg.value = null;
  try {
    awaitingStepUp = true;
    let stepUpToken: string | null = null;
    try {
      stepUpToken = await app.requestStepUp({
        actionSummary: `Revoke Capability Lease #${leaseToRevoke.lease_seq} (${props.hostname || targetNodeId.slice(0, 8)})`,
        resourceId: leaseToRevoke.id,
        action: ACTION_HOST_CAPABILITY_LEASE_REVOKE,
        targetId: leaseToRevoke.id,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stepUpToken || props.nodeId !== targetNodeId || auth.workspaceId !== wsAtStart) return;

    await revokeHostCapabilityLease(targetNodeId, leaseToRevoke.id, { stepUpToken });
    if (props.nodeId === targetNodeId && auth.workspaceId === wsAtStart) {
      lastSeenRevision = getAgentLeaseRevision(targetNodeId) + 1;
      lastSeenRevision = bumpAgentLeaseRevision(targetNodeId);
      activeLease.value = null;
      emit('updated', null);
    } else {
      bumpAgentLeaseRevision(targetNodeId);
    }
  } catch (err) {
    if (props.nodeId === targetNodeId && auth.workspaceId === wsAtStart) {
      errorMsg.value =
        err instanceof Error ? err.message : 'Failed to revoke signed capability lease.';
    }
  } finally {
    revoking.value = false;
  }
}

watch(
  () => [draftMode.value, draftCapabilities.value.join(','), draftTtlSecs.value, draftReason.value],
  () => {
    approvalId.value = '';
  },
);

watch(
  [() => props.nodeId, () => auth.workspaceId, canReadLeases],
  () => {
    if (awaitingStepUp) {
      awaitingStepUp = false;
      app.cancelStepUp();
    }
    closeGrantTray();
    lastSeenRevision = getAgentLeaseRevision(props.nodeId);
    void refreshLeases();
  },
  { immediate: true },
);

watch(
  () => getAgentLeaseRevision(props.nodeId),
  (nextRev) => {
    if (nextRev === lastSeenRevision) return;
    lastSeenRevision = nextRev;
    if (canReadLeases.value && props.nodeId.trim()) {
      void refreshLeases();
    }
  },
);

onMounted(() => {
  tickHandle = setInterval(() => {
    nowMs.value = Date.now();
  }, LEASE_TICK_INTERVAL_MS);
});

onUnmounted(() => {
  fetchEpoch += 1;
  fetchCtrl?.abort();
  fetchCtrl = null;
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
  if (tickHandle !== null) {
    clearInterval(tickHandle);
    tickHandle = null;
  }
});

defineExpose({ refreshLeases });
</script>

<template>
  <div
    v-if="canReadLeases"
    class="lease-quickbar"
    :class="{ 'is-compact': compact }"
    :data-testid="testId"
  >
    <div class="lease-bar-main">
      <div class="lease-bar-status">
        <BaseIcon name="key-round" :size="14" class="lease-bar-icon" />

        <template v-if="loading && !activeLease">
          <span class="lease-muted">Checking signed agent capability lease...</span>
        </template>

        <template v-else-if="activeLease && activeLease.active && remainingSecs > 0">
          <span
            class="badge"
            :class="
              activeLease.lease_mode === NODE_LEASE_MODE.WORKSPACE_MANAGED
                ? 'badge-teal'
                : 'badge-sky'
            "
          >
            {{
              activeLease.lease_mode === NODE_LEASE_MODE.WORKSPACE_MANAGED
                ? 'Workspace-Managed'
                : 'JIT Lease'
            }}
            #{{ activeLease.lease_seq }}
          </span>
          <span class="lease-ttl font-mono" data-testid="lease-ttl-countdown">
            {{ remainingLabel }} left
          </span>
          <div class="lease-cap-chips">
            <span
              v-for="cap in activeLease.capabilities"
              :key="cap"
              class="lease-cap-chip"
            >
              {{ formatCapabilityLabel(cap) }}
            </span>
          </div>
        </template>

        <template v-else>
          <span class="lease-muted">No active capability lease</span>
          <span class="lease-hint">Zero-SSH Ed25519 signed leases unlock privileged operations</span>
        </template>
      </div>

      <div v-if="canMutateLeases" class="lease-bar-actions">
        <button
          type="button"
          class="btn btn-primary btn-xs"
          data-testid="lease-grant-jit-btn"
          :disabled="submitting || revoking"
          @click="openGrantTray(NODE_LEASE_MODE.JIT)"
        >
          <BaseIcon name="zap" :size="12" />
          <span>Grant 4h JIT Lease</span>
        </button>
        <button
          type="button"
          class="btn btn-secondary btn-xs"
          data-testid="lease-grant-managed-btn"
          :disabled="submitting || revoking"
          @click="openGrantTray(NODE_LEASE_MODE.WORKSPACE_MANAGED)"
        >
          <span>Enable Workspace-Managed</span>
        </button>
        <button
          v-if="activeLease && activeLease.active"
          type="button"
          class="btn btn-ghost btn-xs lease-revoke-btn"
          data-testid="lease-revoke-btn"
          :disabled="revoking || submitting"
          @click="handleRevoke"
        >
          <span v-if="revoking" class="spinner" aria-hidden="true" />
          <span>{{ revoking ? 'Revoking...' : 'Revoke' }}</span>
        </button>
      </div>
    </div>

    <div
      v-if="missingRequiredCapabilities.length > 0"
      class="lease-missing-row"
      role="status"
    >
      <BaseIcon name="shield-alert" :size="13" />
      <span>
        Requires signed lease:
        <strong>
          {{ missingRequiredCapabilities.map(formatCapabilityLabel).join(', ') }}
        </strong>
      </span>
    </div>

    <div v-if="errorMsg" class="lease-err-row" role="alert">
      <BaseIcon name="alert-circle" :size="13" />
      <span>{{ errorMsg }}</span>
    </div>

    <div v-if="trayOpen" class="lease-grant-tray" data-testid="lease-grant-tray">
      <div class="lease-tray-head">
        <span class="lease-tray-title">
          {{
            draftMode === NODE_LEASE_MODE.WORKSPACE_MANAGED
              ? 'Enable Workspace-Managed Capability Lease'
              : 'Grant Time-Bounded JIT Capability Lease'
          }}
          <span v-if="hostname" class="font-mono lease-tray-host">· {{ hostname }}</span>
        </span>
        <button type="button" class="btn btn-ghost btn-xs" @click="closeGrantTray">
          Close
        </button>
      </div>

      <div class="lease-cap-grid" role="group" aria-label="Agent capabilities">
        <label
          v-for="cap in ALL_LEASE_CAPABILITIES"
          :key="cap"
          class="lease-cap-option"
          :class="{ 'is-checked': draftCapabilities.includes(cap) }"
        >
          <input
            type="checkbox"
            :checked="draftCapabilities.includes(cap)"
            :disabled="submitting"
            @change="toggleCapability(cap)"
          />
          <span>{{ formatCapabilityLabel(cap) }}</span>
        </label>
      </div>

      <div class="lease-tray-fields">
        <div class="field-group is-full-width">
          <span class="field-label">Lease TTL</span>
          <DurationUnitInput
            v-model="draftTtlSecs"
            :min-secs="MIN_LEASE_TTL_SECS"
            :max-secs="maxTtlSecs"
            :disabled="submitting"
            test-id="lease-ttl"
          />
        </div>
        <div class="field-group is-full-width">
          <label class="field-label" :for="`lease-reason-${nodeId}`">Audit Reason</label>
          <input
            :id="`lease-reason-${nodeId}`"
            v-model="draftReason"
            type="text"
            class="input"
            maxlength="512"
            placeholder="e.g. Zero-SSH etcd rescue & firewall hardening window"
            :disabled="submitting"
            data-testid="lease-reason-input"
          />
        </div>
      </div>

      <FourEyesApprovalBar
        v-model="approvalId"
        :action-kind="ACTION_HOST_CAPABILITY_LEASE_GRANT"
        :target-id="nodeId"
        :target-label="hostname || nodeId"
        :payload="approvalPayload"
        :mandatory="true"
        :reason="draftReason || 'Grant signed Zero-SSH agent capability lease'"
        :disabled="submitting"
      />

      <div class="lease-tray-footer">
        <button type="button" class="btn btn-ghost btn-sm" :disabled="submitting" @click="closeGrantTray">
          Cancel
        </button>
        <button
          type="button"
          class="btn btn-primary btn-sm"
          data-testid="lease-submit-btn"
          :disabled="!canSubmitGrant"
          @click="handleGrantSubmit"
        >
          <span v-if="submitting" class="spinner" aria-hidden="true" />
          <span>{{ submitting ? 'Signing & Pushing Lease...' : 'Sign & Push Lease' }}</span>
        </button>
      </div>
    </div>
  </div>
</template>

<style scoped>
.lease-quickbar {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 10px 12px;
  border-radius: var(--rounded-md);
  background-color: var(--surface-1);
  border: 1px solid var(--color-border-subtle);
}

.lease-quickbar.is-compact {
  padding: 8px 10px;
}

.lease-bar-main {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
}

.lease-bar-status {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  min-width: 0;
  flex: 1;
}

.lease-bar-icon {
  color: var(--text-muted);
  flex-shrink: 0;
}

.lease-ttl {
  font-size: var(--text-caption);
  color: var(--text-secondary);
  font-variant-numeric: tabular-nums;
}

.lease-cap-chips {
  display: flex;
  align-items: center;
  gap: 4px;
  flex-wrap: wrap;
}

.lease-cap-chip {
  display: inline-flex;
  align-items: center;
  padding: 2px 7px;
  border-radius: var(--rounded-full);
  background-color: var(--surface-2);
  border: 1px solid var(--color-border-subtle);
  font-size: 11px;
  color: var(--text-secondary);
  white-space: nowrap;
}

.lease-muted {
  font-size: var(--text-caption);
  font-weight: 600;
  color: var(--text-secondary);
}

.lease-hint {
  font-size: 11px;
  color: var(--text-muted);
}

.lease-bar-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.lease-revoke-btn {
  color: var(--color-status-offline);
}

.lease-missing-row {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 6px 8px;
  border-radius: var(--rounded-sm);
  background-color: var(--color-status-warning-bg);
  border: 1px solid var(--color-status-warning-border);
  font-size: var(--text-caption);
  color: var(--color-status-warning);
}

.lease-err-row {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: var(--text-caption);
  color: var(--color-status-offline);
}

.lease-grant-tray {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding-top: 10px;
  border-top: 1px solid var(--color-border-subtle);
}

.lease-tray-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.lease-tray-title {
  font-size: var(--text-caption);
  font-weight: 600;
  color: var(--text-primary);
}

.lease-tray-host {
  color: var(--text-muted);
  font-weight: 400;
}

.lease-cap-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(165px, 1fr));
  gap: 6px;
}

.lease-cap-option {
  display: flex;
  align-items: center;
  gap: 6px;
  padding: 6px 8px;
  border-radius: var(--rounded-sm);
  background-color: var(--surface-2);
  border: 1px solid var(--color-border-subtle);
  font-size: 12px;
  color: var(--text-secondary);
  cursor: pointer;
  user-select: none;
}

.lease-cap-option.is-checked {
  border-color: var(--border-pill-sky);
  background-color: var(--bg-pill-sky);
  color: var(--fg-pill-sky);
}

.lease-tray-fields {
  display: grid;
  grid-template-columns: 240px 1fr;
  gap: 10px;
}

.lease-tray-footer {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
}

@media (max-width: 768px) {
  .lease-tray-fields {
    grid-template-columns: 1fr;
  }
}
</style>
