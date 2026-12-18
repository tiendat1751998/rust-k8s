<script lang="ts">
export const COCKPIT_TAB = {
  VITALS: 'vitals',
  SERVICES: 'services',
  NETWORK: 'network',
  FILES: 'files',
  HARDENING: 'hardening',
  K8S_RESCUE: 'k8s-rescue',
} as const;

export type CockpitTabId = (typeof COCKPIT_TAB)[keyof typeof COCKPIT_TAB];

export interface OpenCockpitRequest {
  nodeId: string;
  tab: CockpitTabId;
}
</script>

<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import { useRouter } from 'vue-router';
import {
  DISCOVERY_ITEM_KIND,
  DISCOVERY_SEVERITY,
  ONBOARD_DISCOVERED_TARGET,
  buildOnboardDiscoveredApprovalPayload,
  listHostDiscoveries,
  listHosts,
  onboardDiscoveredHost,
  type HostDiscoveryItemDto,
  type HostSummaryDto,
  type OnboardDiscoveredResponse,
  type OnboardDiscoveredTarget,
} from '@/api/hosts';
import { CAPABILITY } from '@/api/iam';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import { isAbortError } from '@/utils/format';
import BaseIcon from '@/components/common/BaseIcon.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';

const SEVERITY_ORDER: Record<string, number> = {
  [DISCOVERY_SEVERITY.CRITICAL]: 0,
  [DISCOVERY_SEVERITY.WARNING]: 1,
  [DISCOVERY_SEVERITY.INFO]: 2,
};

const VALID_DISCOVERY_KINDS: ReadonlySet<string> = new Set(Object.values(DISCOVERY_ITEM_KIND));
const VALID_DISCOVERY_SEVERITIES: ReadonlySet<string> = new Set(Object.values(DISCOVERY_SEVERITY));

const props = withDefaults(
  defineProps<{
    hosts?: readonly HostSummaryDto[];
    compact?: boolean;
  }>(),
  {
    hosts: undefined,
    compact: false,
  },
);

const emit = defineEmits<{
  'open-cockpit': [req: OpenCockpitRequest];
  onboarded: [result: OnboardDiscoveredResponse];
}>();

const auth = useAuthStore();
const app = useAppStore();
const router = useRouter();

const loading = ref(false);
const items = ref<HostDiscoveryItemDto[]>([]);
const errorMsg = ref<string | null>(null);

const onboardTargetItem = ref<HostDiscoveryItemDto | null>(null);
const onboardClusterName = ref('');
const onboardWorkerIds = ref<string[]>([]);
const onboardApprovalId = ref('');
const onboardSubmitting = ref(false);
const onboardError = ref<string | null>(null);
const onboardHostsFallback = ref<HostSummaryDto[]>([]);

let fetchCtrl: AbortController | null = null;
let fetchEpoch = 0;
let hostsFallbackCtrl: AbortController | null = null;
let hostsFallbackEpoch = 0;
let awaitingStepUp = false;

const canReadHosts = computed(
  () => auth.isAuthenticated && auth.can(CAPABILITY.HOSTS_READ),
);

const canWriteHosts = computed(
  () => auth.isAuthenticated && auth.can(CAPABILITY.HOSTS_WRITE),
);

const canReadSysops = computed(
  () => auth.isAuthenticated && auth.can(CAPABILITY.SYSOPS_READ),
);

const canOnboardK8s = computed(
  () =>
    auth.isAuthenticated &&
    auth.isAdmin &&
    canWriteHosts.value &&
    auth.can(CAPABILITY.K8S_WRITE),
);

const canOnboardSwarm = computed(
  () =>
    auth.isAuthenticated &&
    auth.isAdmin &&
    canWriteHosts.value &&
    auth.can(CAPABILITY.DOCKER_WRITE),
);

function canOnboardKind(kind: HostDiscoveryItemDto['kind']): boolean {
  if (kind === DISCOVERY_ITEM_KIND.K8S_CLUSTER_READY_TO_ONBOARD) return canOnboardK8s.value;
  if (kind === DISCOVERY_ITEM_KIND.SWARM_MANAGER_ACTIVE) return canOnboardSwarm.value;
  return false;
}

const resolvedHosts = computed<readonly HostSummaryDto[]>(() =>
  props.hosts && props.hosts.length > 0 ? props.hosts : onboardHostsFallback.value,
);

const HARDENING_RISK_KINDS: ReadonlySet<string> = new Set([
  DISCOVERY_ITEM_KIND.UNAUTH_DOCKER_TCP_2375,
  DISCOVERY_ITEM_KIND.UNPROTECTED_REDIS_6379,
  DISCOVERY_ITEM_KIND.EXPOSED_TMP_HTTP_8765,
  DISCOVERY_ITEM_KIND.UNPROTECTED_INTERNAL_SERVICES,
  DISCOVERY_ITEM_KIND.UNPROTECTED_K8S_CONTROL_PORTS,
  DISCOVERY_ITEM_KIND.SSH_PORT_22_UNTHROTTLED,
]);

const mergedItems = computed<HostDiscoveryItemDto[]>(() => {
  const byKey = new Map<string, HostDiscoveryItemDto>();
  for (const item of items.value) {
    byKey.set(`${item.node_id}:${item.kind}`, item);
  }
  for (const host of resolvedHosts.value) {
    const caps = host.discovered_capabilities;
    if (!caps) continue;
    const policyPersisted = Boolean(caps.hardening_policy_persisted);
    if (caps.exposed_tmp_http_8765) {
      const key = `${host.id}:${DISCOVERY_ITEM_KIND.EXPOSED_TMP_HTTP_8765}`;
      if (!byKey.has(key)) {
        byKey.set(key, {
          node_id: host.id,
          hostname: host.hostname,
          kind: DISCOVERY_ITEM_KIND.EXPOSED_TMP_HTTP_8765,
          severity: DISCOVERY_SEVERITY.CRITICAL,
          title: `Exposed :8765 /tmp HTTP leak on ${host.hostname}`,
          summary: 'Port 8765 is reachable beyond loopback; lock down via Zero-SSH Host Hardening.',
          recommended_action: 'apply_host_security_hardening',
          already_onboarded: false,
          hardening_policy_persisted: policyPersisted,
        });
      }
    }
    const internalPorts = Array.isArray(caps.unprotected_internal_service_ports)
      ? caps.unprotected_internal_service_ports.filter((p) => Number.isInteger(p) && p > 0)
      : [];
    if (internalPorts.length > 0) {
      const key = `${host.id}:${DISCOVERY_ITEM_KIND.UNPROTECTED_INTERNAL_SERVICES}`;
      if (!byKey.has(key)) {
        byKey.set(key, {
          node_id: host.id,
          hostname: host.hostname,
          kind: DISCOVERY_ITEM_KIND.UNPROTECTED_INTERNAL_SERVICES,
          severity: DISCOVERY_SEVERITY.CRITICAL,
          title: `Unprotected internal service ports on ${host.hostname}`,
          summary: `Exposed ports ${internalPorts.map((p) => `:${p}`).join(', ')} reachable outside loopback/LAN.`,
          recommended_action: 'apply_host_security_hardening',
          already_onboarded: false,
          hardening_policy_persisted: policyPersisted,
        });
      }
    }
    const k8sPorts = Array.isArray(caps.unprotected_k8s_control_ports)
      ? caps.unprotected_k8s_control_ports.filter((p) => Number.isInteger(p) && p > 0)
      : [];
    if (k8sPorts.length > 0) {
      const key = `${host.id}:${DISCOVERY_ITEM_KIND.UNPROTECTED_K8S_CONTROL_PORTS}`;
      if (!byKey.has(key)) {
        byKey.set(key, {
          node_id: host.id,
          hostname: host.hostname,
          kind: DISCOVERY_ITEM_KIND.UNPROTECTED_K8S_CONTROL_PORTS,
          severity: DISCOVERY_SEVERITY.CRITICAL,
          title: `Unprotected K8s control-plane ports on ${host.hostname}`,
          summary: `K8s ports ${k8sPorts.map((p) => `:${p}`).join(', ')} should be restricted to private LAN.`,
          recommended_action: 'apply_host_security_hardening',
          already_onboarded: false,
          hardening_policy_persisted: policyPersisted,
        });
      }
    }
    if (caps.ssh_port_22_unthrottled) {
      const key = `${host.id}:${DISCOVERY_ITEM_KIND.SSH_PORT_22_UNTHROTTLED}`;
      if (!byKey.has(key)) {
        byKey.set(key, {
          node_id: host.id,
          hostname: host.hostname,
          kind: DISCOVERY_ITEM_KIND.SSH_PORT_22_UNTHROTTLED,
          severity: DISCOVERY_SEVERITY.WARNING,
          title: `Unthrottled SSH port :22 on ${host.hostname}`,
          summary: 'SSH port 22 is exposed without host-level hashlimit/UFW brute-force rate limiting.',
          recommended_action: 'apply_host_security_hardening',
          already_onboarded: false,
          hardening_policy_persisted: policyPersisted,
        });
      }
    }
  }
  return Array.from(byKey.values());
});

const actionableItems = computed(() =>
  mergedItems.value
    .filter((item) => !item.already_onboarded)
    .sort((a, b) => (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9)),
);

interface SecurityRiskChip {
  kind: HostDiscoveryItemDto['kind'];
  label: string;
  count: number;
  severity: HostDiscoveryItemDto['severity'];
  firstNodeId: string;
}

const RISK_CHIP_META: Record<string, { label: string; severity: HostDiscoveryItemDto['severity'] }> = {
  [DISCOVERY_ITEM_KIND.EXPOSED_TMP_HTTP_8765]: {
    label: ':8765 /tmp Leak',
    severity: DISCOVERY_SEVERITY.CRITICAL,
  },
  [DISCOVERY_ITEM_KIND.UNPROTECTED_INTERNAL_SERVICES]: {
    label: 'Internal Ports',
    severity: DISCOVERY_SEVERITY.CRITICAL,
  },
  [DISCOVERY_ITEM_KIND.UNPROTECTED_K8S_CONTROL_PORTS]: {
    label: 'K8s Control Ports',
    severity: DISCOVERY_SEVERITY.CRITICAL,
  },
  [DISCOVERY_ITEM_KIND.SSH_PORT_22_UNTHROTTLED]: {
    label: 'SSH :22 Unthrottled',
    severity: DISCOVERY_SEVERITY.WARNING,
  },
  [DISCOVERY_ITEM_KIND.UNAUTH_DOCKER_TCP_2375]: {
    label: 'Docker :2375',
    severity: DISCOVERY_SEVERITY.CRITICAL,
  },
  [DISCOVERY_ITEM_KIND.UNPROTECTED_REDIS_6379]: {
    label: 'Redis :6379',
    severity: DISCOVERY_SEVERITY.CRITICAL,
  },
};

const securityRiskChips = computed<SecurityRiskChip[]>(() => {
  const counts = new Map<HostDiscoveryItemDto['kind'], { count: number; firstNodeId: string }>();
  for (const item of actionableItems.value) {
    if (!HARDENING_RISK_KINDS.has(item.kind)) continue;
    const prev = counts.get(item.kind);
    if (prev) {
      prev.count += 1;
    } else {
      counts.set(item.kind, { count: 1, firstNodeId: item.node_id });
    }
  }
  return Array.from(counts.entries()).map(([kind, info]) => {
    const meta = RISK_CHIP_META[kind] ?? { label: kind, severity: DISCOVERY_SEVERITY.WARNING };
    return {
      kind,
      label: meta.label,
      count: info.count,
      severity: meta.severity,
      firstNodeId: info.firstNodeId,
    };
  });
});

const onboardKind = computed<OnboardDiscoveredTarget>(() =>
  onboardTargetItem.value?.kind === DISCOVERY_ITEM_KIND.SWARM_MANAGER_ACTIVE
    ? ONBOARD_DISCOVERED_TARGET.DOCKER_SWARM
    : ONBOARD_DISCOVERED_TARGET.K8S_HOST_LOCAL,
);

const eligibleWorkers = computed(() => {
  const masterId = onboardTargetItem.value?.node_id;
  if (!masterId || onboardKind.value !== ONBOARD_DISCOVERED_TARGET.K8S_HOST_LOCAL) return [];
  return resolvedHosts.value.filter(
    (h) => h.id !== masterId && !h.cluster_id,
  );
});

const onboardApprovalPayload = computed<Record<string, unknown> | null>(() => {
  const item = onboardTargetItem.value;
  if (!item) return null;
  return buildOnboardDiscoveredApprovalPayload({
    node_id: item.node_id,
    target: onboardKind.value,
    cluster_name: onboardClusterName.value.trim() || null,
    worker_node_ids: onboardWorkerIds.value,
  });
});

function severityBadgeClass(sev: string): string {
  if (sev === DISCOVERY_SEVERITY.CRITICAL) return 'badge-rose';
  if (sev === DISCOVERY_SEVERITY.WARNING) return 'badge-amber';
  return 'badge-sky';
}

function severityIconName(sev: string): 'alert-octagon' | 'alert-triangle' | 'radar' {
  if (sev === DISCOVERY_SEVERITY.CRITICAL) return 'alert-octagon';
  if (sev === DISCOVERY_SEVERITY.WARNING) return 'alert-triangle';
  return 'radar';
}

async function loadDiscoveries(): Promise<void> {
  fetchEpoch += 1;
  const epoch = fetchEpoch;
  fetchCtrl?.abort();
  fetchCtrl = null;

  if (!canReadHosts.value) {
    items.value = [];
    loading.value = false;
    errorMsg.value = null;
    return;
  }

  const ctrl = new AbortController();
  fetchCtrl = ctrl;
  loading.value = true;
  errorMsg.value = null;
  try {
    const res = await listHostDiscoveries(ctrl.signal);
    if (epoch !== fetchEpoch || ctrl.signal.aborted) return;
    const raw = Array.isArray(res.data) ? res.data : [];
    items.value = raw.filter(
      (item): item is HostDiscoveryItemDto =>
        Boolean(item) &&
        typeof item.node_id === 'string' &&
        VALID_DISCOVERY_KINDS.has(item.kind) &&
        VALID_DISCOVERY_SEVERITIES.has(item.severity) &&
        typeof item.title === 'string',
    );
  } catch (err) {
    if (isAbortError(err) || epoch !== fetchEpoch) return;
    errorMsg.value = err instanceof Error ? err.message : 'Unable to load discovered infrastructure.';
  } finally {
    if (epoch === fetchEpoch) {
      loading.value = false;
    }
  }
}

async function openOnboardModal(item: HostDiscoveryItemDto): Promise<void> {
  if (!canOnboardKind(item.kind)) return;
  hostsFallbackEpoch += 1;
  const fallbackEpoch = hostsFallbackEpoch;
  hostsFallbackCtrl?.abort();
  hostsFallbackCtrl = null;

  onboardTargetItem.value = item;
  const baseSlug = item.hostname
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, '-')
    .replace(/^-+|-+$/g, '');
  const suffix = item.kind === DISCOVERY_ITEM_KIND.SWARM_MANAGER_ACTIVE ? 'swarm' : 'k8s';
  onboardClusterName.value = baseSlug ? `${baseSlug}-${suffix}` : `discovered-${suffix}`;
  onboardApprovalId.value = '';
  onboardError.value = null;

  if ((!props.hosts || props.hosts.length === 0) && canReadHosts.value) {
    const ctrl = new AbortController();
    hostsFallbackCtrl = ctrl;
    try {
      const res = await listHosts({ limit: 100 }, ctrl.signal);
      if (
        fallbackEpoch !== hostsFallbackEpoch ||
        ctrl.signal.aborted ||
        onboardTargetItem.value?.node_id !== item.node_id
      ) {
        return;
      }
      onboardHostsFallback.value = Array.isArray(res.data) ? res.data : [];
    } catch (err) {
      if (isAbortError(err) || fallbackEpoch !== hostsFallbackEpoch) return;
      onboardHostsFallback.value = [];
    }
  }

  if (fallbackEpoch !== hostsFallbackEpoch || onboardTargetItem.value?.node_id !== item.node_id) {
    return;
  }
  if (item.kind === DISCOVERY_ITEM_KIND.K8S_CLUSTER_READY_TO_ONBOARD) {
    onboardWorkerIds.value = resolvedHosts.value
      .filter(
        (h) =>
          h.id !== item.node_id &&
          !h.cluster_id &&
          Boolean(h.discovered_capabilities?.k8s_worker),
      )
      .map((h) => h.id);
  } else {
    onboardWorkerIds.value = [];
  }
}

function closeOnboardModal(): void {
  if (onboardSubmitting.value) return;
  hostsFallbackEpoch += 1;
  hostsFallbackCtrl?.abort();
  hostsFallbackCtrl = null;
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
  onboardTargetItem.value = null;
  onboardApprovalId.value = '';
  onboardError.value = null;
  onboardWorkerIds.value = [];
}

function toggleWorkerId(nodeId: string): void {
  if (onboardWorkerIds.value.includes(nodeId)) {
    onboardWorkerIds.value = onboardWorkerIds.value.filter((id) => id !== nodeId);
  } else {
    onboardWorkerIds.value = [...onboardWorkerIds.value, nodeId];
  }
}

async function handleConfirmOnboard(): Promise<void> {
  const item = onboardTargetItem.value;
  if (!item || onboardSubmitting.value || !canOnboardKind(item.kind)) return;

  onboardSubmitting.value = true;
  onboardError.value = null;
  try {
    awaitingStepUp = true;
    let stepUpToken: string | null = null;
    try {
      stepUpToken = await app.requestStepUp({
        actionSummary: `Onboard Zero-SSH Cluster (${onboardClusterName.value.trim() || item.hostname})`,
        resourceId: item.node_id,
        action: 'cluster.mutate',
        targetId: item.node_id,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stepUpToken) return;

    const res = await onboardDiscoveredHost(
      item.node_id,
      {
        target: onboardKind.value,
        cluster_name: onboardClusterName.value.trim() || null,
        worker_node_ids: onboardWorkerIds.value,
      },
      {
        stepUpToken,
        approvalRequestId: onboardApprovalId.value.trim() || undefined,
      },
    );
    emit('onboarded', res.data);
    onboardTargetItem.value = null;
    onboardApprovalId.value = '';
    onboardWorkerIds.value = [];
    void loadDiscoveries();
  } catch (err) {
    onboardError.value =
      err instanceof Error ? err.message : 'Failed to onboard discovered cluster.';
  } finally {
    onboardSubmitting.value = false;
  }
}

function handleFindingAction(item: HostDiscoveryItemDto): void {
  if (item.kind === DISCOVERY_ITEM_KIND.K8S_ETCD_CORRUPT) {
    emit('open-cockpit', { nodeId: item.node_id, tab: COCKPIT_TAB.K8S_RESCUE });
    return;
  }
  if (HARDENING_RISK_KINDS.has(item.kind)) {
    emit('open-cockpit', { nodeId: item.node_id, tab: COCKPIT_TAB.HARDENING });
    return;
  }
  if (
    item.kind === DISCOVERY_ITEM_KIND.K8S_CLUSTER_READY_TO_ONBOARD ||
    item.kind === DISCOVERY_ITEM_KIND.SWARM_MANAGER_ACTIVE
  ) {
    void openOnboardModal(item);
    return;
  }
  if (
    item.kind === DISCOVERY_ITEM_KIND.LOCAL_POSTGRES_DETECTED ||
    item.kind === DISCOVERY_ITEM_KIND.LOCAL_REDIS_DETECTED
  ) {
    void router.push('/backups');
    return;
  }
  emit('open-cockpit', { nodeId: item.node_id, tab: COCKPIT_TAB.VITALS });
}

function actionLabelFor(item: HostDiscoveryItemDto): string {
  switch (item.kind) {
    case DISCOVERY_ITEM_KIND.K8S_ETCD_CORRUPT:
      return 'Open K8s Rescue v2';
    case DISCOVERY_ITEM_KIND.UNAUTH_DOCKER_TCP_2375:
    case DISCOVERY_ITEM_KIND.UNPROTECTED_REDIS_6379:
    case DISCOVERY_ITEM_KIND.EXPOSED_TMP_HTTP_8765:
    case DISCOVERY_ITEM_KIND.UNPROTECTED_INTERNAL_SERVICES:
    case DISCOVERY_ITEM_KIND.UNPROTECTED_K8S_CONTROL_PORTS:
    case DISCOVERY_ITEM_KIND.SSH_PORT_22_UNTHROTTLED:
      return 'Harden Node';
    case DISCOVERY_ITEM_KIND.K8S_CLUSTER_READY_TO_ONBOARD:
    case DISCOVERY_ITEM_KIND.SWARM_MANAGER_ACTIVE:
      return 'Onboard Zero-SSH';
    case DISCOVERY_ITEM_KIND.LOCAL_POSTGRES_DETECTED:
    case DISCOVERY_ITEM_KIND.LOCAL_REDIS_DETECTED:
      return 'Open DB Studio';
    default:
      return 'Inspect Node';
  }
}

function actionTestIdFor(item: HostDiscoveryItemDto): string {
  switch (item.kind) {
    case DISCOVERY_ITEM_KIND.K8S_ETCD_CORRUPT:
      return 'discovery-action-etcd-rescue';
    case DISCOVERY_ITEM_KIND.UNAUTH_DOCKER_TCP_2375:
    case DISCOVERY_ITEM_KIND.UNPROTECTED_REDIS_6379:
    case DISCOVERY_ITEM_KIND.EXPOSED_TMP_HTTP_8765:
    case DISCOVERY_ITEM_KIND.UNPROTECTED_INTERNAL_SERVICES:
    case DISCOVERY_ITEM_KIND.UNPROTECTED_K8S_CONTROL_PORTS:
    case DISCOVERY_ITEM_KIND.SSH_PORT_22_UNTHROTTLED:
      return 'discovery-action-hardening';
    case DISCOVERY_ITEM_KIND.K8S_CLUSTER_READY_TO_ONBOARD:
    case DISCOVERY_ITEM_KIND.SWARM_MANAGER_ACTIVE:
      return 'discovery-action-onboard';
    default:
      return 'discovery-action-inspect';
  }
}

function canClickAction(item: HostDiscoveryItemDto): boolean {
  if (item.kind === DISCOVERY_ITEM_KIND.K8S_CLUSTER_READY_TO_ONBOARD) {
    return canOnboardK8s.value;
  }
  if (item.kind === DISCOVERY_ITEM_KIND.SWARM_MANAGER_ACTIVE) {
    return canOnboardSwarm.value;
  }
  if (item.kind === DISCOVERY_ITEM_KIND.K8S_ETCD_CORRUPT) {
    return canReadSysops.value;
  }
  return true;
}

watch(
  [() => auth.workspaceId, canReadHosts],
  () => {
    closeOnboardModal();
    void loadDiscoveries();
  },
  { immediate: true },
);

onUnmounted(() => {
  fetchEpoch += 1;
  fetchCtrl?.abort();
  fetchCtrl = null;
  hostsFallbackEpoch += 1;
  hostsFallbackCtrl?.abort();
  hostsFallbackCtrl = null;
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
});

defineExpose({ refresh: loadDiscoveries });
</script>

<template>
  <div v-if="canReadHosts" class="discovery-host-wrapper">
    <section
      v-if="actionableItems.length > 0 || errorMsg"
      class="discovery-strip"
      :class="{ 'is-compact': compact }"
      aria-label="Discovered Infrastructure and Risks"
      data-testid="discovered-infra-banner"
    >
    <div class="discovery-strip-head">
      <div class="discovery-strip-title">
        <BaseIcon name="radar" :size="15" />
        <span>Discovered Infrastructure &amp; Risks</span>
        <span class="badge badge-neutral font-mono">{{ actionableItems.length }}</span>
      </div>
      <button
        type="button"
        class="btn btn-ghost btn-xs"
        :disabled="loading"
        data-testid="discovery-refresh-btn"
        @click="loadDiscoveries"
      >
        <BaseIcon name="refresh-cw" :size="12" />
        <span>{{ loading ? 'Scanning...' : 'Refresh' }}</span>
      </button>
    </div>

    <div v-if="securityRiskChips.length > 0" class="discovery-risk-chips" data-testid="discovery-risk-chips">
      <button
        v-for="chip in securityRiskChips"
        :key="chip.kind"
        type="button"
        class="badge discovery-risk-chip font-mono"
        :class="severityBadgeClass(chip.severity)"
        :data-testid="`discovery-risk-chip-${chip.kind}`"
        @click="emit('open-cockpit', { nodeId: chip.firstNodeId, tab: COCKPIT_TAB.HARDENING })"
      >
        <BaseIcon :name="severityIconName(chip.severity)" :size="11" />
        <span>{{ chip.label }} ({{ chip.count }})</span>
      </button>
    </div>

    <div v-if="errorMsg" class="discovery-err" role="alert">
      <BaseIcon name="alert-circle" :size="13" />
      <span>{{ errorMsg }}</span>
    </div>

    <div class="discovery-list">
      <article
        v-for="item in actionableItems"
        :key="`${item.node_id}-${item.kind}`"
        class="discovery-row"
        :data-kind="item.kind"
        :data-severity="item.severity"
        data-testid="discovery-item-row"
      >
        <div class="discovery-row-main">
          <span class="badge" :class="severityBadgeClass(item.severity)">
            <BaseIcon :name="severityIconName(item.severity)" :size="11" />
            <span>{{ item.severity }}</span>
          </span>
          <span class="discovery-host font-mono">{{ item.hostname }}</span>
          <strong class="discovery-title">{{ item.title }}</strong>
          <span class="discovery-summary">{{ item.summary }}</span>
        </div>

        <button
          v-if="canClickAction(item)"
          type="button"
          class="btn btn-sm discovery-cta"
          :class="
            item.severity === DISCOVERY_SEVERITY.CRITICAL ? 'btn-danger' : 'btn-secondary'
          "
          :data-testid="actionTestIdFor(item)"
          @click="handleFindingAction(item)"
        >
          <span>{{ actionLabelFor(item) }}</span>
          <BaseIcon name="arrow-right" :size="13" />
        </button>
      </article>
    </div>
    </section>

    <Teleport to="body">
      <div
        v-if="onboardTargetItem"
        class="modal-backdrop"
        role="dialog"
        aria-modal="true"
        aria-label="Onboard Discovered Cluster"
        data-testid="onboard-discovered-modal"
        @click.self="closeOnboardModal"
      >
        <div class="modal-card modal-card-md">
          <div class="modal-header">
            <div class="modal-title-group">
              <BaseIcon name="server" :size="16" />
              <h3 class="modal-title">Zero-SSH Cluster Onboarding</h3>
            </div>
            <button
              type="button"
              class="btn btn-ghost btn-icon btn-sm"
              aria-label="Close modal"
              :disabled="onboardSubmitting"
              @click="closeOnboardModal"
            >
              <BaseIcon name="x" :size="16" />
            </button>
          </div>

          <div class="modal-body onboard-modal-body">
            <p class="onboard-desc">
              Registers
              <strong class="font-mono">{{ onboardTargetItem.hostname }}</strong>
              as a
              <strong>
                {{
                  onboardKind === ONBOARD_DISCOVERED_TARGET.DOCKER_SWARM
                    ? 'Docker Swarm Manager'
                    : 'Zero-SSH Kubernetes Master (HostLocalKubeconfig)'
                }}
              </strong>
              cluster over the existing Ed25519-signed agent tunnel.
            </p>

            <div class="field-group">
              <label for="onboard-cluster-name" class="field-label">Cluster Name</label>
              <input
                id="onboard-cluster-name"
                v-model="onboardClusterName"
                type="text"
                class="input"
                maxlength="128"
                placeholder="e.g. prod-k8s"
                :disabled="onboardSubmitting"
                data-testid="onboard-cluster-name-input"
              />
            </div>

            <div
              v-if="onboardKind === ONBOARD_DISCOVERED_TARGET.K8S_HOST_LOCAL"
              class="field-group is-full-width"
            >
              <span class="field-label">
                Confirm Worker Nodes to Attach ({{ onboardWorkerIds.length }} selected)
              </span>
              <p v-if="eligibleWorkers.length === 0" class="onboard-hint">
                No unassigned sibling nodes detected. You can bind worker nodes later from the
                Nodes table.
              </p>
              <div v-else class="onboard-worker-list" role="group" aria-label="Eligible worker nodes">
                <label
                  v-for="worker in eligibleWorkers"
                  :key="worker.id"
                  class="onboard-worker-item"
                  :class="{ 'is-selected': onboardWorkerIds.includes(worker.id) }"
                >
                  <input
                    type="checkbox"
                    :checked="onboardWorkerIds.includes(worker.id)"
                    :disabled="onboardSubmitting"
                    :data-testid="`onboard-worker-checkbox-${worker.hostname}`"
                    @change="toggleWorkerId(worker.id)"
                  />
                  <span class="font-mono">{{ worker.hostname }}</span>
                  <span class="onboard-worker-meta">
                    {{
                      worker.discovered_capabilities?.k8s_worker
                        ? 'Detected K8s Worker'
                        : worker.runtime_kind
                    }}
                    · {{ worker.status }}
                  </span>
                </label>
              </div>
            </div>

            <FourEyesApprovalBar
              v-model="onboardApprovalId"
              action-kind="cluster.mutate"
              :target-id="onboardTargetItem.node_id"
              :target-label="onboardClusterName || onboardTargetItem.hostname"
              :payload="onboardApprovalPayload"
              :mandatory="false"
              :disabled="onboardSubmitting"
            />

            <div v-if="onboardError" class="alert-banner" role="alert">
              <BaseIcon name="alert-circle" :size="14" />
              <span>{{ onboardError }}</span>
            </div>
          </div>

          <div class="modal-footer">
            <button
              type="button"
              class="btn btn-ghost"
              :disabled="onboardSubmitting"
              @click="closeOnboardModal"
            >
              Cancel
            </button>
            <button
              type="button"
              class="btn btn-primary"
              data-testid="onboard-confirm-btn"
              :disabled="onboardSubmitting || !onboardClusterName.trim()"
              @click="handleConfirmOnboard"
            >
              <span v-if="onboardSubmitting" class="spinner" aria-hidden="true" />
              <span>{{ onboardSubmitting ? 'Onboarding...' : 'Confirm & Onboard Cluster' }}</span>
            </button>
          </div>
        </div>
      </div>
    </Teleport>
  </div>
</template>

<style scoped>
.discovery-host-wrapper {
  display: contents;
}
.discovery-strip {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 10px 12px;
  border-radius: var(--rounded-md);
  background-color: var(--surface-1);
  border: 1px solid var(--color-border-elevated);
}

.discovery-strip-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.discovery-strip-title {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: var(--text-caption);
  font-weight: 600;
  color: var(--text-primary);
}

.discovery-risk-chips {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.discovery-risk-chip {
  cursor: pointer;
  transition: opacity var(--duration-micro) var(--ease-fluid);
}

.discovery-risk-chip:hover {
  opacity: 0.86;
}

.discovery-err {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: var(--text-caption);
  color: var(--color-status-offline);
}

.discovery-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.discovery-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 8px 10px;
  border-radius: var(--rounded-sm);
  background-color: var(--surface-2);
  border: 1px solid var(--color-border-subtle);
}

.discovery-row[data-severity='critical'] {
  border-color: var(--color-status-offline-border);
}

.discovery-row[data-severity='warning'] {
  border-color: var(--color-status-warning-border);
}

.discovery-row-main {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  min-width: 0;
  flex: 1;
}

.discovery-host {
  font-size: 12px;
  color: var(--text-primary);
  padding: 2px 6px;
  border-radius: var(--rounded-sm);
  background-color: var(--surface-3);
}

.discovery-title {
  font-size: var(--text-body-sm);
  color: var(--text-primary);
}

.discovery-summary {
  font-size: var(--text-caption);
  color: var(--text-secondary);
}

.discovery-cta {
  flex-shrink: 0;
  white-space: nowrap;
}

.onboard-modal-body {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.onboard-desc {
  margin: 0;
  font-size: var(--text-body-sm);
  color: var(--text-secondary);
  line-height: 1.5;
}

.onboard-hint {
  margin: 0;
  font-size: var(--text-caption);
  color: var(--text-muted);
}

.onboard-worker-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.onboard-worker-item {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 8px 10px;
  border-radius: var(--rounded-sm);
  background-color: var(--surface-2);
  border: 1px solid var(--color-border-subtle);
  font-size: var(--text-body-sm);
  cursor: pointer;
}

.onboard-worker-item.is-selected {
  border-color: var(--border-pill-sky);
  background-color: var(--bg-pill-sky);
}

.onboard-worker-meta {
  font-size: var(--text-caption);
  color: var(--text-muted);
  margin-left: auto;
}

@media (max-width: 768px) {
  .discovery-row {
    flex-direction: column;
    align-items: flex-start;
  }

  .discovery-cta {
    width: 100%;
    justify-content: center;
  }
}
</style>
