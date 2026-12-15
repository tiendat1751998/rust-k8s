<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref, useId, watch } from 'vue';
import { validateOptionalApprovalUuid } from '@/api/approvals';
import {
  buildClusterMutateApprovalHelper,
  createCluster,
  DEFAULT_IN_CLUSTER_ENDPOINT,
  discoverHostK8sCluster,
  extractKubeconfigServer,
  updateCluster,
  type ClusterAuthMode,
  type ClusterConnectionMode,
  type ClusterKind,
  type ClusterSummaryDto,
  type CreateClusterRequest,
  type HostSummaryDto,
  type K8sClusterDiscoverySnapshot,
  type UpdateClusterRequest,
} from '@/api/hosts';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import EntityTargetSelect, {
  ENTITY_TARGET_KIND,
  type EntityTargetItem,
} from '@/components/common/EntityTargetSelect.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import { isAbortError, runtimeLabel } from '@/utils/format';
import { MODAL_SELECT_UI } from '@/utils/selectUi';

const CLUSTER_KIND_ENUM = {
  KUBERNETES: 'kubernetes',
  DOCKER_SWARM: 'docker_swarm',
} as const;

const CLUSTER_CONN_ENUM = {
  DIRECT: 'direct',
  AGENT_TUNNEL: 'agent_tunnel',
} as const;

const CLUSTER_AUTH_ENUM = {
  HOST_LOCAL_KUBECONFIG: 'host_local_kubeconfig',
  KUBECONFIG: 'kubeconfig',
  EKS_STS: 'eks_sts',
  IN_CLUSTER_SA: 'in_cluster_sa',
} as const;

const modalSelectUi = { ...MODAL_SELECT_UI };

const props = withDefaults(
  defineProps<{
    open: boolean;
    hosts?: HostSummaryDto[];
    cluster?: ClusterSummaryDto | null;
    requireFourEyes?: boolean;
  }>(),
  {
    hosts: () => [],
    cluster: null,
    requireFourEyes: false,
  },
);

const emit = defineEmits<{
  close: [];
  created: [];
  saved: [];
}>();

const app = useAppStore();
const auth = useAuthStore();
const uid = useId();
const titleId = `cluster-title-${uid}`;
const nameId = `cluster-name-${uid}`;
const kindId = `cluster-kind-${uid}`;
const relayIdAttr = `cluster-relay-${uid}`;
const endpointId = `cluster-ep-${uid}`;
const kubeconfigId = `cluster-kc-${uid}`;
const tokenId = `cluster-tok-${uid}`;
const eksNameId = `cluster-eks-name-${uid}`;
const eksRegionId = `cluster-eks-reg-${uid}`;
const eksRoleId = `cluster-eks-role-${uid}`;
const eksExtId = `cluster-eks-ext-${uid}`;
const caPemId = `cluster-ca-${uid}`;
const clearCredsId = `cluster-clr-${uid}`;

const closeBtnRef = ref<HTMLButtonElement | null>(null);
const name = ref('');
const kind = ref<ClusterKind>(CLUSTER_KIND_ENUM.KUBERNETES);
const connectionMode = ref<ClusterConnectionMode>(CLUSTER_CONN_ENUM.DIRECT);
const relayNodeId = ref('');
const authMode = ref<ClusterAuthMode>(CLUSTER_AUTH_ENUM.KUBECONFIG);
const apiEndpoint = ref('');
const kubeconfig = ref('');
const bearerToken = ref('');
const eksClusterName = ref('');
const awsRegion = ref('');
const eksAssumeRoleArn = ref('');
const eksExternalId = ref('');
const caCertPem = ref('');
const clearCredentials = ref(false);
const approvalRequestId = ref('');

const discoverHostId = ref('');
const discovering = ref(false);
const discoverySnapshot = ref<K8sClusterDiscoverySnapshot | null>(null);
const discoveryNotice = ref<string | null>(null);

const submitting = ref(false);
const errorMessage = ref<string | null>(null);

let awaitingStepUp = false;
let discoverController: AbortController | null = null;
let previousFocused: HTMLElement | null = null;

const isEditMode = computed(() => Boolean(props.cluster));

const sortedHosts = computed(() => {
  const rank = (h: HostSummaryDto): number => (h.tunnel_connected ? 0 : 1);
  return [...props.hosts].sort((a, b) => rank(a) - rank(b) || a.hostname.localeCompare(b.hostname));
});

const k8sHosts = computed(() =>
  sortedHosts.value.filter((h) => h.runtime_kind === CLUSTER_KIND_ENUM.KUBERNETES),
);

const relayTargetItems = computed<EntityTargetItem[]>(() =>
  sortedHosts.value.map((host) => ({
    id: host.id,
    name: host.hostname,
    meta: `${runtimeLabel(host.runtime_kind)} · ${host.tunnel_connected ? 'Online' : 'Offline'}${host.discovered_capabilities?.k8s_control_plane ? ' · K8s Master' : ''}`,
  })),
);

const showCaCertInput = computed(
  () =>
    kind.value === CLUSTER_KIND_ENUM.KUBERNETES &&
    (Boolean(caCertPem.value.trim()) ||
      (authMode.value !== CLUSTER_AUTH_ENUM.HOST_LOCAL_KUBECONFIG &&
        (authMode.value === CLUSTER_AUTH_ENUM.EKS_STS ||
          authMode.value === CLUSTER_AUTH_ENUM.IN_CLUSTER_SA ||
          Boolean(bearerToken.value.trim())))),
);

const needsMutationGate = computed(
  () =>
    isEditMode.value ||
    (kind.value === 'kubernetes' && connectionMode.value === 'agent_tunnel'),
);

const approvalError = computed(() => {
  if (!needsMutationGate.value) return null;
  return validateOptionalApprovalUuid(approvalRequestId.value);
});

const validationError = computed(() => {
  if (!name.value.trim()) return 'Cluster name is required.';
  if (kind.value === 'kubernetes' && connectionMode.value === 'agent_tunnel' && !relayNodeId.value) {
    return 'Select an enrolled agent host to relay tunnel traffic.';
  }
  if (kind.value === 'kubernetes' && authMode.value === 'eks_sts') {
    if (!eksClusterName.value.trim()) return 'EKS cluster name is required.';
    if (!awsRegion.value.trim()) return 'AWS region is required.';
    if (!apiEndpoint.value.trim()) return 'Cluster API endpoint URL is required for EKS STS.';
    if (eksAssumeRoleArn.value.trim() && !eksExternalId.value.trim()) {
      return 'External ID is required when Assume Role ARN is set.';
    }
  }
  if (
    kind.value === 'kubernetes' &&
    authMode.value === 'kubeconfig' &&
    !isEditMode.value &&
    !apiEndpoint.value.trim() &&
    !kubeconfig.value.trim()
  ) {
    return 'Provide an API endpoint URL or a kubeconfig containing a server URL.';
  }
  return approvalError.value;
});

const approvalHelper = computed(() => {
  if (!needsMutationGate.value || !name.value.trim()) return null;
  const newKcServer =
    authMode.value === CLUSTER_AUTH_ENUM.KUBECONFIG
      ? extractKubeconfigServer(kubeconfig.value)
      : null;
  const effectiveApiEndpoint =
    apiEndpoint.value.trim() ||
    (isEditMode.value && !newKcServer ? props.cluster?.api_endpoint ?? null : null);
  return buildClusterMutateApprovalHelper({
    mode: isEditMode.value ? 'update' : 'create',
    cluster_id: props.cluster?.id,
    name: name.value,
    kind: kind.value,
    kubeconfig: kubeconfig.value,
    connection_mode: connectionMode.value,
    relay_node_id: connectionMode.value === 'agent_tunnel' ? relayNodeId.value || null : null,
    auth_mode: authMode.value,
    api_endpoint: effectiveApiEndpoint,
  });
});

const approvalPayload = computed<Record<string, unknown> | null>(() => {
  if (!approvalHelper.value) return null;
  return JSON.parse(approvalHelper.value.canonical_json) as Record<string, unknown>;
});

function pickDefaultRelayId(): string {
  const k8sMaster = sortedHosts.value.find(
    (h) => h.tunnel_connected && h.discovered_capabilities?.k8s_control_plane,
  );
  if (k8sMaster) return k8sMaster.id;
  const k8sOnline = k8sHosts.value.find((h) => h.tunnel_connected);
  if (k8sOnline) return k8sOnline.id;
  const firstOnline = sortedHosts.value.find((h) => h.tunnel_connected);
  return firstOnline?.id ?? sortedHosts.value[0]?.id ?? '';
}

function resetForm(): void {
  discoverController?.abort();
  discoverController = null;
  discovering.value = false;
  discoverySnapshot.value = null;
  discoveryNotice.value = null;
  const c = props.cluster;
  if (c) {
    name.value = c.name;
    kind.value = c.kind;
    connectionMode.value = c.connection_mode ?? CLUSTER_CONN_ENUM.DIRECT;
    relayNodeId.value =
      c.relay_node_id ?? (c.connection_mode === CLUSTER_CONN_ENUM.AGENT_TUNNEL ? pickDefaultRelayId() : '');
    authMode.value = c.auth_mode ?? CLUSTER_AUTH_ENUM.KUBECONFIG;
    apiEndpoint.value = c.api_endpoint ?? '';
    eksClusterName.value = c.eks_cluster_name ?? '';
    awsRegion.value = c.aws_region ?? '';
  } else {
    name.value = '';
    kind.value = CLUSTER_KIND_ENUM.KUBERNETES;
    const defaultRelay = pickDefaultRelayId();
    if (defaultRelay) {
      connectionMode.value = CLUSTER_CONN_ENUM.AGENT_TUNNEL;
      relayNodeId.value = defaultRelay;
      authMode.value = CLUSTER_AUTH_ENUM.HOST_LOCAL_KUBECONFIG;
    } else {
      connectionMode.value = CLUSTER_CONN_ENUM.DIRECT;
      relayNodeId.value = '';
      authMode.value = CLUSTER_AUTH_ENUM.KUBECONFIG;
    }
    apiEndpoint.value = '';
    eksClusterName.value = '';
    awsRegion.value = '';
  }
  discoverHostId.value = k8sHosts.value[0]?.id ?? '';
  kubeconfig.value = '';
  bearerToken.value = '';
  eksAssumeRoleArn.value = '';
  eksExternalId.value = '';
  caCertPem.value = '';
  clearCredentials.value = false;
  approvalRequestId.value = '';
  errorMessage.value = null;
}

async function handleAutoDiscover(): Promise<void> {
  const targetHostId = discoverHostId.value || k8sHosts.value[0]?.id || '';
  if (!targetHostId || discovering.value || submitting.value) return;
  discoverController?.abort();
  const ctrl = new AbortController();
  discoverController = ctrl;
  discovering.value = true;
  errorMessage.value = null;
  discoveryNotice.value = null;
  try {
    const res = await discoverHostK8sCluster(targetHostId, ctrl.signal);
    if (ctrl.signal.aborted) return;
    const snap = res.data;
    discoverySnapshot.value = snap;
    kind.value = CLUSTER_KIND_ENUM.KUBERNETES;
    connectionMode.value = CLUSTER_CONN_ENUM.AGENT_TUNNEL;
    relayNodeId.value = targetHostId;
    if (snap.api_server_url) {
      apiEndpoint.value = snap.api_server_url;
    }
    if (snap.ca_cert_pem) {
      caCertPem.value = snap.ca_cert_pem;
    }
    if (snap.suggested_cluster_name && !name.value.trim()) {
      name.value = snap.suggested_cluster_name;
    }
    discoveryNotice.value = snap.kubeconfig_found
      ? `Discovered public cluster endpoint & CA from ${snap.source_path ?? 'host kubeconfig'} (no private keys transferred).`
      : `Probed node (${snap.apiserver_port_listening ? ':6443 listening' : ':6443 closed'}) — provide credentials or choose In-Cluster ServiceAccount.`;
  } catch (err) {
    if (isAbortError(err)) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to auto-discover cluster metadata from host.';
  } finally {
    if (discoverController === ctrl) {
      discovering.value = false;
    }
  }
}

function selectConnectionMode(mode: ClusterConnectionMode): void {
  if (submitting.value || kind.value !== CLUSTER_KIND_ENUM.KUBERNETES) return;
  connectionMode.value = mode;
  if (mode === CLUSTER_CONN_ENUM.DIRECT) {
    relayNodeId.value = '';
    if (
      authMode.value === CLUSTER_AUTH_ENUM.IN_CLUSTER_SA ||
      authMode.value === CLUSTER_AUTH_ENUM.HOST_LOCAL_KUBECONFIG
    ) {
      authMode.value = CLUSTER_AUTH_ENUM.KUBECONFIG;
    }
  } else if (!relayNodeId.value) {
    relayNodeId.value = pickDefaultRelayId();
  }
}

function selectAuthMode(mode: ClusterAuthMode): void {
  if (submitting.value) return;
  if (mode === CLUSTER_AUTH_ENUM.HOST_LOCAL_KUBECONFIG) {
    connectionMode.value = CLUSTER_CONN_ENUM.AGENT_TUNNEL;
    if (!relayNodeId.value) relayNodeId.value = pickDefaultRelayId();
  } else if (
    mode === CLUSTER_AUTH_ENUM.IN_CLUSTER_SA &&
    connectionMode.value !== CLUSTER_CONN_ENUM.AGENT_TUNNEL
  ) {
    return;
  }
  authMode.value = mode;
  if (mode === CLUSTER_AUTH_ENUM.IN_CLUSTER_SA && !apiEndpoint.value.trim()) {
    apiEndpoint.value = DEFAULT_IN_CLUSTER_ENDPOINT;
  }
}

function handleKindChange(): void {
  if (kind.value === 'docker_swarm') {
    connectionMode.value = 'direct';
    relayNodeId.value = '';
    authMode.value = 'kubeconfig';
  }
}

function handleClose(): void {
  if (submitting.value) return;
  resetForm();
  emit('close');
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && props.open && !submitting.value && !app.stepUpPrompt) {
    event.preventDefault();
    handleClose();
  }
}

watch(
  [() => props.open, () => props.cluster?.id],
  async ([isOpen]) => {
    if (isOpen) {
      previousFocused =
        document.activeElement instanceof HTMLElement ? document.activeElement : null;
      resetForm();
      window.addEventListener('keydown', onKeydown);
      await nextTick();
      closeBtnRef.value?.focus();
    } else {
      window.removeEventListener('keydown', onKeydown);
      if (awaitingStepUp) {
        awaitingStepUp = false;
        app.cancelStepUp();
      }
      resetForm();
      previousFocused?.focus();
      previousFocused = null;
    }
  },
  { immediate: true },
);

watch(
  () => auth.workspaceId,
  () => {
    if (awaitingStepUp) {
      awaitingStepUp = false;
      app.cancelStepUp();
    }
    resetForm();
  },
);

onUnmounted(() => {
  discoverController?.abort();
  window.removeEventListener('keydown', onKeydown);
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
  resetForm();
});

async function obtainStepUpToken(actionSummary: string, targetId: string): Promise<string | null> {
  awaitingStepUp = true;
  try {
    return await app.requestStepUp({
      actionSummary,
      resourceId: targetId,
      action: 'cluster.mutate',
      targetId,
    });
  } finally {
    awaitingStepUp = false;
  }
}

async function submitCluster(): Promise<void> {
  if (submitting.value || validationError.value) return;
  if (needsMutationGate.value && !auth.isAdmin) {
    errorMessage.value = 'Admin role is required for cluster topology and tunnel relay mutations.';
    return;
  }

  submitting.value = true;
  errorMessage.value = null;

  const cleanName = name.value.trim();
  const cleanEp = apiEndpoint.value.trim() || null;
  const cleanRelay = connectionMode.value === 'agent_tunnel' ? relayNodeId.value || null : null;
  const cleanApproval = approvalRequestId.value.trim() || undefined;

  try {
    let stepUpToken: string | undefined;
    if (needsMutationGate.value) {
      const targetId = isEditMode.value && props.cluster ? props.cluster.id : cleanName;
      const summary = isEditMode.value
        ? `Update Cluster (${cleanName})`
        : `Register Tunnel Relay Cluster (${cleanName})`;
      const token = await obtainStepUpToken(summary, targetId);
      if (!token) {
        errorMessage.value = 'Step-up TOTP verification was cancelled.';
        return;
      }
      stepUpToken = token;
    }

    if (isEditMode.value && props.cluster) {
      const payload: UpdateClusterRequest = {
        name: cleanName,
        connection_mode: connectionMode.value,
        relay_node_id: cleanRelay,
        auth_mode: authMode.value,
        ...(cleanEp ? { api_endpoint: cleanEp } : {}),
      };
      if (clearCredentials.value) payload.clear_credentials = true;
      if (authMode.value === CLUSTER_AUTH_ENUM.KUBECONFIG) {
        if (kubeconfig.value.trim()) payload.kubeconfig = kubeconfig.value.trim();
        if (bearerToken.value.trim()) payload.bearer_token = bearerToken.value.trim();
        if (caCertPem.value.trim()) payload.ca_cert_pem = caCertPem.value.trim();
      } else if (authMode.value === CLUSTER_AUTH_ENUM.EKS_STS) {
        payload.eks_cluster_name = eksClusterName.value.trim();
        payload.aws_region = awsRegion.value.trim();
        if (eksAssumeRoleArn.value.trim()) payload.eks_assume_role_arn = eksAssumeRoleArn.value.trim();
        if (eksExternalId.value.trim()) payload.eks_external_id = eksExternalId.value.trim();
        if (caCertPem.value.trim()) payload.ca_cert_pem = caCertPem.value.trim();
      } else if (authMode.value === CLUSTER_AUTH_ENUM.IN_CLUSTER_SA) {
        if (caCertPem.value.trim()) payload.ca_cert_pem = caCertPem.value.trim();
      }
      await updateCluster(props.cluster.id, payload, stepUpToken, cleanApproval);
    } else {
      const payload: CreateClusterRequest = {
        name: cleanName,
        kind: kind.value,
        connection_mode: connectionMode.value,
        ...(cleanRelay ? { relay_node_id: cleanRelay } : {}),
        auth_mode: authMode.value,
        ...(cleanEp ? { api_endpoint: cleanEp } : {}),
      };
      if (kind.value === CLUSTER_KIND_ENUM.KUBERNETES) {
        if (authMode.value === CLUSTER_AUTH_ENUM.KUBECONFIG) {
          if (kubeconfig.value.trim()) payload.kubeconfig = kubeconfig.value.trim();
          if (bearerToken.value.trim()) payload.bearer_token = bearerToken.value.trim();
          if (caCertPem.value.trim()) payload.ca_cert_pem = caCertPem.value.trim();
        } else if (authMode.value === CLUSTER_AUTH_ENUM.EKS_STS) {
          payload.eks_cluster_name = eksClusterName.value.trim();
          payload.aws_region = awsRegion.value.trim();
          if (eksAssumeRoleArn.value.trim()) payload.eks_assume_role_arn = eksAssumeRoleArn.value.trim();
          if (eksExternalId.value.trim()) payload.eks_external_id = eksExternalId.value.trim();
          if (caCertPem.value.trim()) payload.ca_cert_pem = caCertPem.value.trim();
        } else if (authMode.value === CLUSTER_AUTH_ENUM.IN_CLUSTER_SA && caCertPem.value.trim()) {
          payload.ca_cert_pem = caCertPem.value.trim();
        }
      }
      await createCluster(payload, stepUpToken, cleanApproval);
      emit('created');
    }

    emit('saved');
    resetForm();
    emit('close');
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to save cluster configuration.';
  } finally {
    submitting.value = false;
  }
}
</script>

<template>
  <Teleport to="body">
    <div v-if="open" class="modal-backdrop" @click.self="handleClose">
      <section class="modal-dialog cluster-dialog" role="dialog" aria-modal="true" :aria-labelledby="titleId">
        <header class="modal-head">
          <h2 :id="titleId" class="modal-title">
            {{ isEditMode ? `Edit Cluster · ${cluster?.name}` : 'Register Kubernetes or Swarm Cluster' }}
          </h2>
          <button
            ref="closeBtnRef"
            type="button"
            class="btn btn-ghost icon-btn"
            aria-label="Close modal"
            :disabled="submitting"
            @click="handleClose"
          >
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <div v-if="errorMessage" class="alert-banner modal-alert" role="alert">
          <BaseIcon name="alert-circle" :size="16" />
          <span class="err-copy">{{ errorMessage }}</span>
        </div>

        <form class="cluster-form" data-testid="cluster-form" @submit.prevent="submitCluster">
          <div
            v-if="!isEditMode && kind === CLUSTER_KIND_ENUM.KUBERNETES && k8sHosts.length > 0"
            class="discover-bar"
            data-testid="cluster-autodiscover-bar"
          >
            <div class="discover-head">
              <div class="discover-title-row">
                <BaseIcon name="lucide:sparkles" :size="14" />
                <span class="field-label">1-Click Auto-Discover from Enrolled K8s Host</span>
              </div>
              <span class="helper-copy">Reads public endpoint &amp; CA only (zero private keys)</span>
            </div>
            <div class="discover-controls">
              <USelectMenu
                v-model="discoverHostId"
                :items="k8sHosts.map((host) => ({
                  value: host.id,
                  label: `${host.hostname} (${host.tunnel_connected ? 'Online' : 'Offline'})`,
                }))"
                value-key="value"
                label-key="label"
                :search-input="k8sHosts.length > 5"
                size="sm"
                color="neutral"
                variant="outline"
                data-testid="cluster-discover-host-select"
                aria-label="Kubernetes host to discover"
                :disabled="discovering || submitting"
                :ui="modalSelectUi"
              />
              <button
                type="button"
                class="btn btn-secondary btn-sm"
                data-testid="cluster-autodiscover-btn"
                :disabled="discovering || submitting || !discoverHostId"
                @click="handleAutoDiscover"
              >
                <span v-if="discovering" class="spinner" aria-hidden="true" />
                <BaseIcon v-else name="search" :size="14" />
                <span>{{ discovering ? 'Discovering...' : 'Auto-Discover from Host' }}</span>
              </button>
            </div>
            <p v-if="discoveryNotice" class="discover-notice" role="status">{{ discoveryNotice }}</p>
            <ul v-if="discoverySnapshot && discoverySnapshot.notes.length > 0" class="discover-notes">
              <li v-for="(note, idx) in discoverySnapshot.notes" :key="idx">{{ note }}</li>
            </ul>
          </div>

          <div class="form-grid-2">
            <div class="field-group">
              <label :for="nameId" class="field-label">Cluster Name</label>
              <input
                :id="nameId"
                v-model="name"
                data-testid="cluster-name-input"
                type="text"
                class="input"
                placeholder="prod-lan-k8s"
                :disabled="submitting"
                required
              />
            </div>

            <div class="field-group">
              <span class="field-label">Cluster Kind</span>
              <USelectMenu
                :id="kindId"
                v-model="kind"
                :items="[
                  { value: 'kubernetes', label: 'Kubernetes (:6443 / EKS / Relay)' },
                  { value: 'docker_swarm', label: 'Docker Swarm (via Edge Agent)' },
                ]"
                value-key="value"
                label-key="label"
                :search-input="false"
                size="sm"
                color="neutral"
                variant="outline"
                data-testid="cluster-kind-select"
                aria-label="Cluster Kind"
                :disabled="isEditMode || submitting"
                :ui="modalSelectUi"
                @update:model-value="handleKindChange"
              />
            </div>
          </div>

          <template v-if="kind === 'kubernetes'">
            <div class="field-group">
              <span class="field-label">Connection Mode</span>
              <div class="segmented-control mode-seg" role="group" aria-label="Cluster Connection Mode">
                <button
                  type="button"
                  class="segmented-btn"
                  :class="{ 'is-active': connectionMode === 'direct' }"
                  data-testid="cluster-mode-direct"
                  :aria-pressed="connectionMode === 'direct'"
                  :disabled="submitting"
                  @click="selectConnectionMode('direct')"
                >
                  Direct API (:6443 / EKS)
                </button>
                <button
                  type="button"
                  class="segmented-btn"
                  :class="{ 'is-active': connectionMode === 'agent_tunnel' }"
                  data-testid="cluster-mode-agent_tunnel"
                  :aria-pressed="connectionMode === 'agent_tunnel'"
                  :disabled="submitting"
                  @click="selectConnectionMode('agent_tunnel')"
                >
                  Agent Tunnel Relay (NAT-Private)
                </button>
              </div>
            </div>

            <div v-if="connectionMode === 'agent_tunnel'" class="field-group">
              <label :for="relayIdAttr" class="field-label">Master / Relay Agent Node</label>
              <EntityTargetSelect
                :id="relayIdAttr"
                v-model="relayNodeId"
                :entity-kind="ENTITY_TARGET_KIND.NODE"
                :items="relayTargetItems"
                placeholder="Select enrolled K8s master / relay node..."
                test-id="cluster-relay-select"
                :disabled="submitting"
              />
              <p v-if="sortedHosts.length === 0" class="helper-copy">
                Enroll an edge host before using Agent Tunnel Relay.
              </p>
            </div>

            <div class="field-group">
              <span class="field-label">Authentication Mode</span>
              <div class="segmented-control mode-seg" role="group" aria-label="Cluster Auth Mode">
                <button
                  v-if="connectionMode === 'agent_tunnel'"
                  type="button"
                  class="segmented-btn"
                  :class="{ 'is-active': authMode === 'host_local_kubeconfig' }"
                  data-testid="cluster-auth-host_local_kubeconfig"
                  :aria-pressed="authMode === 'host_local_kubeconfig'"
                  :disabled="submitting"
                  @click="selectAuthMode('host_local_kubeconfig')"
                >
                  Zero-SSH Master Relay (Recommended)
                </button>
                <button
                  type="button"
                  class="segmented-btn"
                  :class="{ 'is-active': authMode === 'kubeconfig' }"
                  data-testid="cluster-auth-kubeconfig"
                  :aria-pressed="authMode === 'kubeconfig'"
                  :disabled="submitting"
                  @click="selectAuthMode('kubeconfig')"
                >
                  Kubeconfig
                </button>
                <button
                  type="button"
                  class="segmented-btn"
                  :class="{ 'is-active': authMode === 'eks_sts' }"
                  data-testid="cluster-auth-eks_sts"
                  :aria-pressed="authMode === 'eks_sts'"
                  :disabled="submitting"
                  @click="selectAuthMode('eks_sts')"
                >
                  EKS STS
                </button>
                <button
                  v-if="connectionMode === 'agent_tunnel'"
                  type="button"
                  class="segmented-btn"
                  :class="{ 'is-active': authMode === 'in_cluster_sa' }"
                  data-testid="cluster-auth-in_cluster_sa"
                  :aria-pressed="authMode === 'in_cluster_sa'"
                  :disabled="submitting"
                  @click="selectAuthMode('in_cluster_sa')"
                >
                  In-Cluster ServiceAccount
                </button>
              </div>
            </div>

            <div
              v-if="authMode === 'host_local_kubeconfig'"
              class="discover-bar"
              role="status"
              data-testid="cluster-host-local-notice"
            >
              <div class="discover-title-row">
                <BaseIcon name="shield-check" :size="14" />
                <span class="field-label">Zero-SSH Local Master Relay Active</span>
              </div>
              <p class="helper-copy">
                The managed master agent proxies Kubernetes API calls locally using its host kubeconfig over the signed tunnel — no manual <code>admin.conf</code> upload or client private key transfer required.
              </p>
            </div>
          </template>

          <div class="field-group">
            <div class="label-with-helper">
              <label :for="endpointId" class="field-label">
                {{ authMode === 'host_local_kubeconfig' ? 'API Endpoint (Optional Override)' : 'API Endpoint' }}
              </label>
              <button
                v-if="kind === 'kubernetes' && connectionMode === 'agent_tunnel' && authMode === 'in_cluster_sa'"
                type="button"
                class="btn btn-ghost btn-xs"
                data-testid="cluster-autofill-svc-btn"
                :disabled="submitting"
                @click="apiEndpoint = DEFAULT_IN_CLUSTER_ENDPOINT"
              >
                Use kubernetes.default.svc:443
              </button>
            </div>
            <input
              :id="endpointId"
              v-model="apiEndpoint"
              data-testid="cluster-endpoint-input"
              type="url"
              class="input font-mono"
              :placeholder="
                authMode === 'host_local_kubeconfig'
                  ? 'Auto-resolved from master host kubeconfig'
                  : authMode === 'in_cluster_sa'
                    ? DEFAULT_IN_CLUSTER_ENDPOINT
                    : 'https://<cluster-api-host>:6443'
              "
              :disabled="submitting"
            />
          </div>

          <template v-if="kind === 'kubernetes' && authMode === 'kubeconfig'">
            <div class="field-group">
              <label :for="kubeconfigId" class="field-label">Kubeconfig YAML</label>
              <textarea
                :id="kubeconfigId"
                v-model="kubeconfig"
                rows="4"
                class="input textarea-field font-mono"
                placeholder="Paste kubeconfig YAML (or supply Bearer Token below)"
                :disabled="submitting"
              />
            </div>

            <div class="field-group">
              <label :for="tokenId" class="field-label">ServiceAccount Bearer Token</label>
              <input
                :id="tokenId"
                v-model="bearerToken"
                type="password"
                class="input font-mono"
                autocomplete="off"
                :disabled="submitting"
              />
            </div>
          </template>

          <template v-else-if="kind === 'kubernetes' && authMode === 'eks_sts'">
            <div class="form-grid-2">
              <div class="field-group">
                <label :for="eksNameId" class="field-label">EKS Cluster Name</label>
                <input :id="eksNameId" v-model="eksClusterName" type="text" class="input font-mono" :disabled="submitting" required />
              </div>
              <div class="field-group">
                <label :for="eksRegionId" class="field-label">AWS Region</label>
                <input :id="eksRegionId" v-model="awsRegion" type="text" class="input font-mono" placeholder="us-east-1" :disabled="submitting" required />
              </div>
            </div>
            <div class="form-grid-2">
              <div class="field-group">
                <label :for="eksRoleId" class="field-label">Assume Role ARN</label>
                <input :id="eksRoleId" v-model="eksAssumeRoleArn" type="text" class="input font-mono" :disabled="submitting" />
              </div>
              <div class="field-group">
                <label :for="eksExtId" class="field-label">External ID</label>
                <input :id="eksExtId" v-model="eksExternalId" type="text" class="input font-mono" :disabled="submitting" />
              </div>
            </div>
          </template>

          <div v-if="showCaCertInput" class="field-group">
            <label :for="caPemId" class="field-label">Cluster CA Certificate PEM</label>
            <textarea
              :id="caPemId"
              v-model="caCertPem"
              data-testid="cluster-ca-pem-input"
              rows="3"
              class="input textarea-field font-mono"
              placeholder="-----BEGIN CERTIFICATE-----"
              :disabled="submitting"
            />
          </div>

          <label v-if="isEditMode && cluster?.has_credentials" :for="clearCredsId" class="check-row">
            <input :id="clearCredsId" v-model="clearCredentials" type="checkbox" class="ui-switch" :disabled="submitting" />
            <span>Clear stored cluster credentials</span>
          </label>

          <div v-if="needsMutationGate" class="gate-section">
            <div class="warn-banner" role="status">
              <BaseIcon name="shield" :size="16" />
              <div class="gate-copy">
                <strong>Step-Up &amp; 4-Eyes Policy Gate</strong>
                <p>
                  {{ isEditMode ? 'Updating cluster topology or credentials' : 'Registering an Agent Tunnel Relay cluster' }}
                  requires <strong>Admin</strong> role and <strong>30s Step-Up TOTP</strong> (<code>cluster.mutate</code>).
                </p>
              </div>
            </div>

            <FourEyesApprovalBar
              v-model="approvalRequestId"
              action-kind="cluster.mutate"
              :target-id="approvalHelper?.target_id || name.trim() || 'cluster'"
              :target-label="name.trim() || cluster?.name || 'cluster'"
              :payload="approvalPayload"
              :mandatory="requireFourEyes"
              :reason="isEditMode ? `Update cluster ${name.trim()}` : `Register relay cluster ${name.trim()}`"
              input-test-id="cluster-approval-id-input"
              queue-btn-test-id="cluster-queue-approval-btn"
              toggle-helper-test-id="cluster-toggle-approval-helper"
              helper-test-id="cluster-approval-helper"
              :disabled="submitting"
            />
          </div>

          <div class="modal-actions">
            <button type="button" class="btn btn-secondary" :disabled="submitting" @click="handleClose">
              Cancel
            </button>
            <button
              type="submit"
              class="btn btn-primary"
              data-testid="cluster-submit-btn"
              :disabled="submitting || Boolean(validationError)"
            >
              <span v-if="submitting" class="spinner" aria-hidden="true" />
              <span>{{ isEditMode ? 'Save Cluster' : 'Register Cluster' }}</span>
            </button>
          </div>
        </form>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.cluster-dialog { width: min(640px, 95vw); }
.modal-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; }
.modal-alert { margin-top: 12px; }
.err-copy { flex: 1; }
.cluster-form { margin-top: 16px; display: flex; flex-direction: column; gap: 12px; }
.form-grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
.mode-seg { width: fit-content; max-width: 100%; min-height: 36px; padding: 2px; gap: 4px; }
.mode-seg .segmented-btn { height: 30px; }
.label-with-helper { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.textarea-field { height: auto; padding: 8px 12px; resize: vertical; }
.helper-copy { font-size: 11px; color: var(--text-muted); }
.field-err { font-size: var(--text-caption); color: var(--color-status-offline); }
.check-row { display: inline-flex; min-height: 24px; align-items: center; gap: 8px; font-size: var(--text-caption); cursor: pointer; }
.gate-section { display: flex; flex-direction: column; gap: 8px; }
.warn-banner {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  padding: 8px 12px;
  border-radius: var(--rounded-md);
  background-color: var(--color-status-warning-bg);
  border: 1px solid var(--color-status-warning-border);
  color: var(--color-status-warning);
  font-size: var(--text-caption);
}
.gate-copy p { margin-top: 4px; }
.discover-bar {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 12px;
  border-radius: var(--rounded-md);
  background-color: var(--surface-1);
  border: 1px solid var(--color-border-subtle);
}
.discover-head,
.discover-title-row,
.discover-controls {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.discover-head { justify-content: space-between; }
.discover-controls > :first-child { flex: 1; min-width: 200px; }
.discover-notice { margin: 0; font-size: var(--text-caption); color: var(--fg-pill-emerald); }
.discover-notes { margin: 0; padding-left: 16px; font-size: 11px; color: var(--text-muted); display: flex; flex-direction: column; gap: 2px; }
.modal-actions { display: flex; justify-content: flex-end; gap: 8px; flex-wrap: wrap; margin-top: 4px; }
@media (max-width: 767.98px) {
  .form-grid-2 { grid-template-columns: 1fr; }
  .mode-seg { min-height: 44px; padding: 4px; }
  .mode-seg .segmented-btn { min-height: 34px; height: 34px; }
  .check-row { min-height: 44px; }
}
</style>
