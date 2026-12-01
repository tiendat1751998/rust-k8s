<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref, useId, watch } from 'vue';
import { computeCanonicalSha256Hex, validateOptionalApprovalUuid } from '@/api/approvals';
import {
  buildClusterMutateApprovalHelper,
  createCluster,
  DEFAULT_IN_CLUSTER_ENDPOINT,
  updateCluster,
  type ClusterAuthMode,
  type ClusterConnectionMode,
  type ClusterKind,
  type ClusterSummaryDto,
  type CreateClusterRequest,
  type HostSummaryDto,
  type UpdateClusterRequest,
} from '@/api/hosts';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import { runtimeLabel, truncateDigest } from '@/utils/format';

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
const approvalIdAttr = `cluster-apr-${uid}`;
const approvalErrId = `cluster-apr-err-${uid}`;

const closeBtnRef = ref<HTMLButtonElement | null>(null);
const name = ref('');
const kind = ref<ClusterKind>('kubernetes');
const connectionMode = ref<ClusterConnectionMode>('direct');
const relayNodeId = ref('');
const authMode = ref<ClusterAuthMode>('kubeconfig');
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

const submitting = ref(false);
const errorMessage = ref<string | null>(null);
const helperSha256 = ref<string | null>(null);
const helperExpanded = ref(false);
const copiedField = ref<'json' | 'sha' | null>(null);

let awaitingStepUp = false;
let copyTimer: ReturnType<typeof setTimeout> | null = null;
let previousFocused: HTMLElement | null = null;

const isEditMode = computed(() => Boolean(props.cluster));

const sortedHosts = computed(() => {
  const rank = (h: HostSummaryDto): number => (h.status === 'online' || h.tunnel_connected ? 0 : 1);
  return [...props.hosts].sort((a, b) => rank(a) - rank(b) || a.hostname.localeCompare(b.hostname));
});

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
  return buildClusterMutateApprovalHelper({
    mode: isEditMode.value ? 'update' : 'create',
    cluster_id: props.cluster?.id,
    name: name.value,
    kind: kind.value,
    kubeconfig: kubeconfig.value,
    connection_mode: connectionMode.value,
    relay_node_id: connectionMode.value === 'agent_tunnel' ? relayNodeId.value || null : null,
    auth_mode: authMode.value,
    api_endpoint: apiEndpoint.value.trim() || null,
  });
});

watch(
  () => approvalHelper.value?.canonical_json,
  async (jsonStr) => {
    if (!jsonStr) {
      helperSha256.value = null;
      return;
    }
    helperSha256.value = await computeCanonicalSha256Hex(JSON.parse(jsonStr) as Record<string, unknown>);
  },
);

function pickDefaultRelayId(): string {
  const firstOnline = sortedHosts.value.find((h) => h.status === 'online' || h.tunnel_connected);
  return firstOnline?.id ?? sortedHosts.value[0]?.id ?? '';
}

function resetForm(): void {
  const c = props.cluster;
  if (c) {
    name.value = c.name;
    kind.value = c.kind;
    connectionMode.value = c.connection_mode ?? 'direct';
    relayNodeId.value = c.relay_node_id ?? (c.connection_mode === 'agent_tunnel' ? pickDefaultRelayId() : '');
    authMode.value = c.auth_mode ?? 'kubeconfig';
    apiEndpoint.value = c.api_endpoint ?? '';
    eksClusterName.value = c.eks_cluster_name ?? '';
    awsRegion.value = c.aws_region ?? '';
  } else {
    name.value = '';
    kind.value = 'kubernetes';
    connectionMode.value = 'direct';
    relayNodeId.value = '';
    authMode.value = 'kubeconfig';
    apiEndpoint.value = '';
    eksClusterName.value = '';
    awsRegion.value = '';
  }
  kubeconfig.value = '';
  bearerToken.value = '';
  eksAssumeRoleArn.value = '';
  eksExternalId.value = '';
  caCertPem.value = '';
  clearCredentials.value = false;
  approvalRequestId.value = '';
  helperExpanded.value = false;
  errorMessage.value = null;
}

function selectConnectionMode(mode: ClusterConnectionMode): void {
  if (submitting.value || kind.value !== 'kubernetes') return;
  connectionMode.value = mode;
  if (mode === 'direct') {
    relayNodeId.value = '';
    if (authMode.value === 'in_cluster_sa') {
      authMode.value = 'kubeconfig';
    }
  } else if (!relayNodeId.value) {
    relayNodeId.value = pickDefaultRelayId();
  }
}

function selectAuthMode(mode: ClusterAuthMode): void {
  if (submitting.value) return;
  if (mode === 'in_cluster_sa' && connectionMode.value !== 'agent_tunnel') return;
  authMode.value = mode;
  if (mode === 'in_cluster_sa' && !apiEndpoint.value.trim()) {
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

async function copyHelperText(kindField: 'json' | 'sha', text: string | null | undefined): Promise<void> {
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    copiedField.value = kindField;
    if (copyTimer) clearTimeout(copyTimer);
    copyTimer = setTimeout(() => {
      copiedField.value = null;
    }, 2000);
  } catch {
    errorMessage.value = 'Clipboard copy unavailable in this browser context.';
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
  if (copyTimer) clearTimeout(copyTimer);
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
      if (authMode.value === 'kubeconfig') {
        if (kubeconfig.value.trim()) payload.kubeconfig = kubeconfig.value.trim();
        if (bearerToken.value.trim()) payload.bearer_token = bearerToken.value.trim();
        if (clearCredentials.value) payload.clear_credentials = true;
      } else if (authMode.value === 'eks_sts') {
        payload.eks_cluster_name = eksClusterName.value.trim();
        payload.aws_region = awsRegion.value.trim();
        if (eksAssumeRoleArn.value.trim()) payload.eks_assume_role_arn = eksAssumeRoleArn.value.trim();
        if (eksExternalId.value.trim()) payload.eks_external_id = eksExternalId.value.trim();
        if (caCertPem.value.trim()) payload.ca_cert_pem = caCertPem.value.trim();
        if (clearCredentials.value) payload.clear_credentials = true;
      } else if (authMode.value === 'in_cluster_sa') {
        if (caCertPem.value.trim()) payload.ca_cert_pem = caCertPem.value.trim();
        if (clearCredentials.value) payload.clear_credentials = true;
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
      if (kind.value === 'kubernetes') {
        if (authMode.value === 'kubeconfig') {
          if (kubeconfig.value.trim()) payload.kubeconfig = kubeconfig.value.trim();
          if (bearerToken.value.trim()) payload.bearer_token = bearerToken.value.trim();
        } else if (authMode.value === 'eks_sts') {
          payload.eks_cluster_name = eksClusterName.value.trim();
          payload.aws_region = awsRegion.value.trim();
          if (eksAssumeRoleArn.value.trim()) payload.eks_assume_role_arn = eksAssumeRoleArn.value.trim();
          if (eksExternalId.value.trim()) payload.eks_external_id = eksExternalId.value.trim();
          if (caCertPem.value.trim()) payload.ca_cert_pem = caCertPem.value.trim();
        } else if (authMode.value === 'in_cluster_sa' && caCertPem.value.trim()) {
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
          <div>
            <h2 :id="titleId" class="modal-title">
              {{ isEditMode ? `Edit Cluster · ${cluster?.name}` : 'Register Kubernetes or Swarm Cluster' }}
            </h2>
            <p class="modal-sub">
              Direct API (:6443 / EKS) or NAT-private Kubernetes proxied through an enrolled Agent Tunnel Relay.
            </p>
          </div>
          <button
            ref="closeBtnRef"
            type="button"
            class="btn btn-ghost btn-xs"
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
          <div class="form-grid-2">
            <div class="field-group">
              <label :for="nameId" class="field-label">Cluster Name</label>
              <input
                :id="nameId"
                v-model="name"
                data-testid="cluster-name-input"
                type="text"
                class="input input-sm"
                placeholder="prod-lan-k8s"
                :disabled="submitting"
                required
              />
            </div>

            <div class="field-group">
              <label :for="kindId" class="field-label">Cluster Kind</label>
              <select
                :id="kindId"
                v-model="kind"
                data-testid="cluster-kind-select"
                class="select select-sm"
                :disabled="isEditMode || submitting"
                @change="handleKindChange"
              >
                <option value="kubernetes">Kubernetes (:6443 / EKS / Relay)</option>
                <option value="docker_swarm">Docker Swarm (via Edge Agent)</option>
              </select>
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
              <label :for="relayIdAttr" class="field-label">Relay Agent Node</label>
              <select
                :id="relayIdAttr"
                v-model="relayNodeId"
                data-testid="cluster-relay-select"
                class="select select-sm"
                :disabled="submitting"
                required
              >
                <option value="" disabled>Select enrolled agent host...</option>
                <option v-for="host in sortedHosts" :key="host.id" :value="host.id">
                  {{ host.hostname }} · {{ runtimeLabel(host.runtime_kind) }} ({{ host.status === 'online' || host.tunnel_connected ? 'Online' : 'Offline' }})
                </option>
              </select>
              <p v-if="sortedHosts.length === 0" class="helper-copy">
                Enroll at least one edge host in Linux &amp; Agent Nodes before using Agent Tunnel Relay.
              </p>
            </div>

            <div class="field-group">
              <span class="field-label">Authentication Mode</span>
              <div class="segmented-control mode-seg" role="group" aria-label="Cluster Auth Mode">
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
          </template>

          <div class="field-group">
            <div class="label-with-helper">
              <label :for="endpointId" class="field-label">
                API Endpoint {{ authMode === 'kubeconfig' && kind === 'kubernetes' ? '(Optional if in kubeconfig)' : '' }}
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
              class="input input-sm font-mono"
              :placeholder="authMode === 'in_cluster_sa' ? DEFAULT_IN_CLUSTER_ENDPOINT : 'https://10.0.0.10:6443'"
              :disabled="submitting"
            />
          </div>

          <template v-if="kind === 'kubernetes' && authMode === 'kubeconfig'">
            <div class="field-group">
              <label :for="kubeconfigId" class="field-label">
                Kubeconfig YAML {{ isEditMode && cluster?.has_credentials ? '(Leave blank to preserve encrypted credentials)' : '(Encrypted at rest)' }}
              </label>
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
              <label :for="tokenId" class="field-label">ServiceAccount Bearer Token (Optional)</label>
              <input
                :id="tokenId"
                v-model="bearerToken"
                type="password"
                class="input input-sm font-mono"
                autocomplete="off"
                :disabled="submitting"
              />
            </div>
          </template>

          <template v-else-if="kind === 'kubernetes' && authMode === 'eks_sts'">
            <div class="form-grid-2">
              <div class="field-group">
                <label :for="eksNameId" class="field-label">EKS Cluster Name</label>
                <input :id="eksNameId" v-model="eksClusterName" type="text" class="input input-sm font-mono" :disabled="submitting" required />
              </div>
              <div class="field-group">
                <label :for="eksRegionId" class="field-label">AWS Region</label>
                <input :id="eksRegionId" v-model="awsRegion" type="text" class="input input-sm font-mono" placeholder="us-east-1" :disabled="submitting" required />
              </div>
            </div>
            <div class="form-grid-2">
              <div class="field-group">
                <label :for="eksRoleId" class="field-label">Assume Role ARN (Optional)</label>
                <input :id="eksRoleId" v-model="eksAssumeRoleArn" type="text" class="input input-sm font-mono" :disabled="submitting" />
              </div>
              <div class="field-group">
                <label :for="eksExtId" class="field-label">External ID (If Role ARN set)</label>
                <input :id="eksExtId" v-model="eksExternalId" type="text" class="input input-sm font-mono" :disabled="submitting" />
              </div>
            </div>
          </template>

          <div
            v-if="kind === 'kubernetes' && (authMode === 'eks_sts' || authMode === 'in_cluster_sa')"
            class="field-group"
          >
            <label :for="caPemId" class="field-label">Cluster CA Certificate PEM (Optional)</label>
            <textarea
              :id="caPemId"
              v-model="caCertPem"
              rows="3"
              class="input textarea-field font-mono"
              placeholder="-----BEGIN CERTIFICATE-----"
              :disabled="submitting"
            />
          </div>

          <label v-if="isEditMode && cluster?.has_credentials" :for="clearCredsId" class="check-row">
            <input :id="clearCredsId" v-model="clearCredentials" type="checkbox" :disabled="submitting" />
            <span>Clear stored encrypted cluster credentials</span>
          </label>

          <div v-if="needsMutationGate" class="gate-section">
            <div class="warn-banner" role="status">
              <BaseIcon name="shield" :size="16" />
              <div class="gate-copy">
                <strong>Step-Up &amp; 4-Eyes Policy Gate</strong>
                <p>
                  {{ isEditMode ? 'Updating cluster topology or credentials' : 'Registering an Agent Tunnel Relay cluster' }}
                  requires <strong>Admin</strong> role, <strong>30s Step-Up TOTP</strong> (<code>cluster.mutate</code>),
                  and optional 4-Eyes <code>X-Approval-Request-Id</code>.
                </p>
              </div>
            </div>

            <div class="field-group">
              <label :for="approvalIdAttr" class="field-label">
                4-Eyes Approval Request ID (X-Approval-Request-Id{{ requireFourEyes ? ' — Required by Policy' : ' — Optional UUID' }})
              </label>
              <input
                :id="approvalIdAttr"
                v-model="approvalRequestId"
                data-testid="cluster-approval-id-input"
                type="text"
                class="input input-sm font-mono"
                placeholder="01935a7b-4f10-7000-8000-000000000088"
                autocomplete="off"
                :disabled="submitting"
                :aria-invalid="Boolean(approvalError)"
                :aria-describedby="approvalError ? approvalErrId : undefined"
              />
              <span v-if="approvalError" :id="approvalErrId" class="field-err">{{ approvalError }}</span>
            </div>

            <div v-if="approvalHelper" class="helper-wrap">
              <button
                type="button"
                class="btn btn-ghost btn-xs"
                data-testid="cluster-toggle-approval-helper"
                @click="helperExpanded = !helperExpanded"
              >
                {{ helperExpanded ? 'Hide' : 'Show' }} Canonical 4-Eyes Payload Helper
              </button>
              <div v-if="helperExpanded" class="helper-payload">
                <div class="helper-row">
                  <span>Action: <code>{{ approvalHelper.action_kind }}</code></span>
                  <span>Target: <code>{{ approvalHelper.target_id }}</code></span>
                </div>
                <pre class="helper-json font-mono">{{ approvalHelper.canonical_json }}</pre>
                <div class="helper-actions">
                  <button type="button" class="btn btn-secondary btn-xs" @click="copyHelperText('json', approvalHelper.canonical_json)">
                    {{ copiedField === 'json' ? 'Copied JSON' : 'Copy Canonical JSON' }}
                  </button>
                  <button
                    v-if="helperSha256"
                    type="button"
                    class="btn btn-secondary btn-xs"
                    @click="copyHelperText('sha', helperSha256)"
                  >
                    {{ copiedField === 'sha' ? 'Copied SHA-256' : `Copy SHA-256 (${truncateDigest(helperSha256, 10)})` }}
                  </button>
                </div>
              </div>
            </div>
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
.modal-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 8px; }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; }
.modal-sub { margin-top: 3px; font-size: var(--text-caption); color: var(--text-muted); }
.modal-alert { margin-top: 12px; }
.err-copy { flex: 1; }
.cluster-form { margin-top: 14px; display: flex; flex-direction: column; gap: 12px; }
.form-grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
.mode-seg { width: fit-content; max-width: 100%; }
.label-with-helper { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.textarea-field { height: auto; padding: 8px 10px; resize: vertical; }
.helper-copy { font-size: 11px; color: var(--text-muted); }
.field-err { font-size: var(--text-caption); color: var(--color-status-offline); }
.check-row { display: inline-flex; align-items: center; gap: 8px; font-size: var(--text-caption); cursor: pointer; }
.gate-section { display: flex; flex-direction: column; gap: 8px; }
.warn-banner {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  padding: 9px 11px;
  border-radius: var(--rounded-md);
  background-color: var(--color-status-warning-bg);
  border: 1px solid var(--color-status-warning-border);
  color: var(--color-status-warning);
  font-size: var(--text-caption);
}
.gate-copy p { margin-top: 3px; }
.helper-wrap { display: flex; flex-direction: column; align-items: flex-start; gap: 6px; }
.helper-payload {
  width: 100%;
  padding: 8px 10px;
  border-radius: var(--rounded-sm);
  background-color: var(--bg-terminal);
  border: 1px solid var(--color-border-subtle);
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.helper-row { display: flex; flex-wrap: wrap; gap: 12px; font-size: 11px; color: var(--text-secondary); }
.helper-json { margin: 0; font-size: 11px; white-space: pre-wrap; word-break: break-all; }
.helper-actions { display: flex; gap: 6px; flex-wrap: wrap; }
.modal-actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 4px; }
@media (max-width: 767.98px) {
  .form-grid-2 { grid-template-columns: 1fr; }
}
</style>
