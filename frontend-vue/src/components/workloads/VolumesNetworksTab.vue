<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, useId, watch } from 'vue';
import {
  buildApprovalHelper,
  createDockerNetwork,
  createDockerVolume,
  deleteDockerNetwork,
  deleteDockerVolume,
  isReservedNetworkName,
  listDockerNetworks,
  listDockerVolumes,
  parseKeyValueLines,
  pruneDockerNetworks,
  pruneDockerVolumes,
  validateDockerResourceName,
  validateOptionalApprovalUuid,
  type DockerNetworkDto,
  type DockerVolumeDto,
} from '@/api/workloads';
import type { HostSummaryDto } from '@/api/hosts';
import { useAppStore } from '@/stores/appStore';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import DockerVolumeUsageDrawer from '@/components/workloads/DockerVolumeUsageDrawer.vue';
import DockerNetworkDetailDrawer from '@/components/workloads/DockerNetworkDetailDrawer.vue';
import { formatBytes, formatRelativeTime, isAbortError, truncateDigest } from '@/utils/format';
import { MODAL_SELECT_UI, PAGE_SELECT_UI } from '@/utils/selectUi';

const modalSelectUi = { ...MODAL_SELECT_UI };
const pageSelectUi = { ...PAGE_SELECT_UI };

export type ResourceSubMode = 'volumes' | 'networks';

const RESOURCE_ACTION = {
  DELETE_VOLUME: 'delete_volume',
} as const;

type DestructiveAction =
  | { kind: 'delete_volume'; name: string }
  | { kind: 'prune_volumes' }
  | { kind: 'delete_network'; id: string; name: string }
  | { kind: 'prune_networks' };

const props = withDefaults(
  defineProps<{
    dockerNodes: HostSummaryDto[];
    isAdmin: boolean;
    isOperatorOrHigher: boolean;
    requireFourEyes?: boolean;
    workspaceId: string;
  }>(),
  {
    requireFourEyes: false,
  },
);

const emit = defineEmits<{
  notice: [message: string];
  error: [message: string];
  'update:subMode': [mode: ResourceSubMode];
}>();

const app = useAppStore();
const uid = useId();
const createTitleId = `res-cr-title-${uid}`;
const volNameId = `vol-name-${uid}`;
const volLabelsId = `vol-lbl-${uid}`;
const netNameId = `net-name-${uid}`;
const netDriverId = `net-drv-${uid}`;
const netLabelsId = `net-lbl-${uid}`;
const confirmTitleId = `res-cf-title-${uid}`;
const forceCheckId = `res-force-${uid}`;

const subMode = ref<ResourceSubMode>('volumes');
const selectedNodeId = ref('');
const search = ref('');
const volumes = ref<DockerVolumeDto[]>([]);
const volumesTruncated = ref(false);
const volumesTotalCount = ref<number | null>(null);
const networks = ref<DockerNetworkDto[]>([]);
const networksTruncated = ref(false);
const networksTotalCount = ref<number | null>(null);
const loading = ref(false);
const loadError = ref<string | null>(null);

const createVolumeOpen = ref(false);
const volName = ref('');
const volLabelsRaw = ref('');
const createNetOpen = ref(false);
const netName = ref('');
const netDriver = ref<'bridge' | 'overlay'>('bridge');
const netInternal = ref(false);
const netAttachable = ref(false);
const netLabelsRaw = ref('');
const createSubmitting = ref(false);
const createError = ref<string | null>(null);

const pendingAction = ref<DestructiveAction | null>(null);
const forceRemove = ref(false);
const inspectingVolumeName = ref<string | null>(null);
const inspectingNetwork = ref<{ id: string; name: string } | null>(null);

const selectedNodeLabel = computed(() => {
  const host = props.dockerNodes.find((n) => n.id === selectedNodeId.value);
  return host?.hostname ?? selectedNodeId.value;
});
const approvalRequestId = ref('');
const actionSubmitting = ref(false);
const actionError = ref<string | null>(null);

let controller: AbortController | null = null;
let requestEpoch = 0;
let awaitingStepUp = false;

const asVolume = (row: Record<string, unknown>): DockerVolumeDto => row as unknown as DockerVolumeDto;
const asNetwork = (row: Record<string, unknown>): DockerNetworkDto => row as unknown as DockerNetworkDto;

const volumeColumns: TableColumn[] = [
  { key: 'name', label: 'Volume Name' },
  { key: 'driver', label: 'Driver', mono: true },
  { key: 'mountpoint', label: 'Mountpoint', mono: true },
  { key: 'scope', label: 'Scope' },
  { key: 'created_at', label: 'Created', mono: true },
  { key: 'actions', label: 'Actions', align: 'right' },
];

const networkColumns: TableColumn[] = [
  { key: 'name', label: 'Network Name' },
  { key: 'id', label: 'ID', mono: true },
  { key: 'driver', label: 'Driver', mono: true },
  { key: 'flags', label: 'Isolation' },
  { key: 'containers_count', label: 'Containers', align: 'right', mono: true },
  { key: 'actions', label: 'Actions', align: 'right' },
];

function pickPreferredNodeId(nodes: HostSummaryDto[]): string {
  const online = nodes.find((n) => n.status === 'online' || n.tunnel_connected);
  return online?.id ?? nodes[0]?.id ?? '';
}

function setSubMode(mode: ResourceSubMode): void {
  subMode.value = mode;
  emit('update:subMode', mode);
}

const filteredVolumes = computed(() => {
  const q = search.value.trim().toLowerCase();
  return volumes.value.filter(
    (v) =>
      !q ||
      v.name.toLowerCase().includes(q) ||
      v.mountpoint.toLowerCase().includes(q) ||
      v.driver.toLowerCase().includes(q),
  );
});

const filteredNetworks = computed(() => {
  const q = search.value.trim().toLowerCase();
  return networks.value.filter(
    (n) =>
      !q ||
      n.name.toLowerCase().includes(q) ||
      n.driver.toLowerCase().includes(q) ||
      n.id.toLowerCase().includes(q),
  );
});

const volNameError = computed(() => validateDockerResourceName(volName.value, 'Volume name'));
const volLabelsParsed = computed(() => parseKeyValueLines(volLabelsRaw.value));
const volFormError = computed(() => volNameError.value ?? volLabelsParsed.value.error ?? null);

const netNameError = computed(() => {
  const baseErr = validateDockerResourceName(netName.value, 'Network name');
  if (baseErr) return baseErr;
  if (isReservedNetworkName(netName.value)) {
    return 'Built-in network names (bridge, host, none) cannot be created.';
  }
  return null;
});
const netLabelsParsed = computed(() => parseKeyValueLines(netLabelsRaw.value));
const netFormError = computed(() => netNameError.value ?? netLabelsParsed.value.error ?? null);

const requiresStepUpForAction = computed(
  () => pendingAction.value !== null && pendingAction.value.kind !== 'delete_network',
);

const confirmApprovalError = computed(() =>
  requiresStepUpForAction.value ? validateOptionalApprovalUuid(approvalRequestId.value) : null,
);

const confirmHelper = computed(() => {
  const act = pendingAction.value;
  if (!act || !selectedNodeId.value) return null;
  if (act.kind === 'delete_volume') {
    return buildApprovalHelper('docker.volume.remove', `${selectedNodeId.value}:${act.name}`, {
      node_id: selectedNodeId.value,
      name: act.name,
      force: forceRemove.value,
    });
  }
  if (act.kind === 'prune_volumes') {
    return buildApprovalHelper('docker.volume.prune', selectedNodeId.value, {
      node_id: selectedNodeId.value,
    });
  }
  if (act.kind === 'prune_networks') {
    return buildApprovalHelper('docker.network.prune', selectedNodeId.value, {
      node_id: selectedNodeId.value,
    });
  }
  return null;
});

const confirmApprovalPayload = computed<Record<string, unknown> | null>(() =>
  confirmHelper.value ? (JSON.parse(confirmHelper.value.canonical_json) as Record<string, unknown>) : null,
);

async function loadResources(): Promise<void> {
  if (!selectedNodeId.value) {
    volumes.value = [];
    volumesTruncated.value = false;
    volumesTotalCount.value = null;
    networks.value = [];
    networksTruncated.value = false;
    networksTotalCount.value = null;
    loadError.value = null;
    loading.value = false;
    return;
  }
  const nodeId = selectedNodeId.value;
  const ws = props.workspaceId;
  controller?.abort();
  const reqController = new AbortController();
  controller = reqController;
  const epoch = ++requestEpoch;
  loading.value = true;
  loadError.value = null;

  try {
    const [volRes, netRes] = await Promise.all([
      listDockerVolumes(nodeId, reqController.signal),
      listDockerNetworks(nodeId, reqController.signal),
    ]);
    if (epoch !== requestEpoch || reqController.signal.aborted || props.workspaceId !== ws) return;
    volumes.value = Array.isArray(volRes.data?.items) ? volRes.data.items : [];
    volumesTruncated.value = Boolean(volRes.data?.truncated);
    volumesTotalCount.value = typeof volRes.data?.total_count === 'number' ? volRes.data.total_count : null;
    networks.value = Array.isArray(netRes.data?.items) ? netRes.data.items : [];
    networksTruncated.value = Boolean(netRes.data?.truncated);
    networksTotalCount.value = typeof netRes.data?.total_count === 'number' ? netRes.data.total_count : null;
  } catch (err) {
    if (isAbortError(err) || epoch !== requestEpoch || reqController.signal.aborted) return;
    loadError.value = err instanceof Error ? err.message : 'Failed to load Docker volumes and networks.';
  } finally {
    if (epoch === requestEpoch) {
      loading.value = false;
    }
  }
}

function openCreateModal(): void {
  if (!selectedNodeId.value || !props.isOperatorOrHigher) return;
  createError.value = null;
  if (subMode.value === 'volumes') {
    volName.value = '';
    volLabelsRaw.value = '';
    createVolumeOpen.value = true;
  } else {
    netName.value = '';
    netDriver.value = 'bridge';
    netInternal.value = false;
    netAttachable.value = false;
    netLabelsRaw.value = '';
    createNetOpen.value = true;
  }
}

function closeCreateModals(): void {
  if (createSubmitting.value) return;
  createVolumeOpen.value = false;
  createNetOpen.value = false;
  createError.value = null;
}

function openConfirmAction(act: DestructiveAction): void {
  pendingAction.value = act;
  forceRemove.value = false;
  approvalRequestId.value = '';
  actionError.value = null;
}

function closeConfirmModal(): void {
  if (actionSubmitting.value) return;
  pendingAction.value = null;
  actionError.value = null;
}

async function submitCreateVolume(): Promise<void> {
  if (!selectedNodeId.value || volFormError.value || createSubmitting.value) return;
  createSubmitting.value = true;
  createError.value = null;
  try {
    const res = await createDockerVolume({
      node_id: selectedNodeId.value,
      name: volName.value.trim(),
      driver: 'local',
      labels: volLabelsParsed.value.labels,
    });
    createVolumeOpen.value = false;
    emit('notice', `Created Docker volume "${res.data.name}".`);
    await loadResources();
  } catch (err) {
    createError.value = err instanceof Error ? err.message : 'Failed to create Docker volume.';
  } finally {
    createSubmitting.value = false;
  }
}

async function submitCreateNetwork(): Promise<void> {
  if (!selectedNodeId.value || netFormError.value || createSubmitting.value) return;
  createSubmitting.value = true;
  createError.value = null;
  try {
    const res = await createDockerNetwork({
      node_id: selectedNodeId.value,
      name: netName.value.trim(),
      driver: netDriver.value,
      internal: netInternal.value,
      attachable: netAttachable.value,
      labels: netLabelsParsed.value.labels,
    });
    createNetOpen.value = false;
    emit('notice', `Created Docker network "${res.data.name}" (${res.data.driver}).`);
    await loadResources();
  } catch (err) {
    createError.value = err instanceof Error ? err.message : 'Failed to create Docker network.';
  } finally {
    createSubmitting.value = false;
  }
}

async function submitConfirmAction(): Promise<void> {
  const act = pendingAction.value;
  if (!act || !selectedNodeId.value || actionSubmitting.value || confirmApprovalError.value) return;
  if (act.kind !== 'delete_network' && !props.isAdmin) {
    actionError.value = 'Admin role is required for destructive Docker volume or prune operations.';
    return;
  }

  actionSubmitting.value = true;
  actionError.value = null;
  const nodeId = selectedNodeId.value;
  const cleanApproval =
    requiresStepUpForAction.value && approvalRequestId.value.trim()
      ? approvalRequestId.value.trim()
      : undefined;

  try {
    let stepUpToken: string | undefined;
    if (act.kind !== 'delete_network') {
      const stepUpCfg =
        act.kind === 'delete_volume'
          ? {
              actionSummary: `Remove Docker Volume (${act.name})`,
              resourceId: `${nodeId}:${act.name}`,
              action: 'volume.remove',
              targetId: `${nodeId}:${act.name}`,
            }
          : act.kind === 'prune_volumes'
            ? {
                actionSummary: 'Prune Unused Docker Volumes',
                resourceId: nodeId,
                action: 'volume.prune',
                targetId: nodeId,
              }
            : {
                actionSummary: 'Prune Unused Docker Networks',
                resourceId: nodeId,
                action: 'network.prune',
                targetId: nodeId,
              };
      awaitingStepUp = true;
      try {
        const token = await app.requestStepUp(stepUpCfg);
        if (!token) {
          actionError.value = 'Step-up TOTP verification was cancelled.';
          return;
        }
        stepUpToken = token;
      } finally {
        awaitingStepUp = false;
      }
    }

    if (act.kind === 'delete_volume') {
      await deleteDockerVolume(act.name, {
        nodeId,
        force: forceRemove.value,
        stepUpToken,
        approvalRequestId: cleanApproval,
      });
      emit('notice', `Removed Docker volume "${act.name}".`);
    } else if (act.kind === 'prune_volumes') {
      const res = await pruneDockerVolumes(nodeId, stepUpToken, cleanApproval);
      emit(
        'notice',
        `Pruned ${res.data.removed_count} unused volumes (reclaimed ${formatBytes(res.data.reclaimed_bytes)}).`,
      );
    } else if (act.kind === 'delete_network') {
      await deleteDockerNetwork(act.name, nodeId);
      emit('notice', `Removed Docker network "${act.name}".`);
    } else {
      const res = await pruneDockerNetworks(nodeId, stepUpToken, cleanApproval);
      emit('notice', `Pruned ${res.data.removed_count} unused networks.`);
    }

    pendingAction.value = null;
    await loadResources();
  } catch (err) {
    actionError.value = err instanceof Error ? err.message : 'Docker resource operation failed.';
  } finally {
    actionSubmitting.value = false;
  }
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key !== 'Escape' || app.stepUpPrompt) return;
  if ((createVolumeOpen.value || createNetOpen.value) && !createSubmitting.value) {
    event.preventDefault();
    closeCreateModals();
  } else if (pendingAction.value && !actionSubmitting.value) {
    event.preventDefault();
    closeConfirmModal();
  }
}

watch(
  () => props.dockerNodes,
  (nodes) => {
    if (nodes.length === 0) {
      selectedNodeId.value = '';
      volumes.value = [];
      networks.value = [];
      return;
    }
    if (!nodes.some((n) => n.id === selectedNodeId.value)) {
      selectedNodeId.value = pickPreferredNodeId(nodes);
    }
  },
  { immediate: true },
);

watch(selectedNodeId, () => {
  void loadResources();
});

watch(
  () => props.workspaceId,
  () => {
    requestEpoch += 1;
    controller?.abort();
    volumes.value = [];
    volumesTruncated.value = false;
    volumesTotalCount.value = null;
    networks.value = [];
    networksTruncated.value = false;
    networksTotalCount.value = null;
    search.value = '';
    loadError.value = null;
    createVolumeOpen.value = false;
    createNetOpen.value = false;
    pendingAction.value = null;
    selectedNodeId.value = pickPreferredNodeId(props.dockerNodes);
    if (awaitingStepUp) {
      awaitingStepUp = false;
      app.cancelStepUp();
    }
    if (selectedNodeId.value) {
      void loadResources();
    }
  },
);

watch(
  () => Boolean(createVolumeOpen.value || createNetOpen.value || pendingAction.value),
  (hasModal) => {
    if (hasModal) {
      window.addEventListener('keydown', onKeydown);
    } else {
      window.removeEventListener('keydown', onKeydown);
    }
  },
);

onMounted(() => {
  if (selectedNodeId.value) {
    void loadResources();
  }
});

onUnmounted(() => {
  requestEpoch += 1;
  controller?.abort();
  window.removeEventListener('keydown', onKeydown);
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
});

defineExpose({
  subMode,
  selectedNodeId,
  openCreateModal,
  refresh: loadResources,
});
</script>

<template>
  <div class="tab-stack">
    <EmptyState
      v-if="dockerNodes.length === 0"
      icon="hard-drive"
      title="No Docker or Swarm Nodes Enrolled"
      description="Enroll a Docker host in Nodes & Clusters."
    >
      <template #actions>
        <router-link to="/hosts" class="btn btn-secondary btn-sm">Go to Nodes &amp; Clusters</router-link>
      </template>
    </EmptyState>

    <template v-else>
      <FilterToolbar
        v-model:search="search"
        :search-placeholder="subMode === 'volumes' ? 'Search volumes or mountpoints...' : 'Search networks or drivers...'"
      >
        <template #filters>
          <USelectMenu
            v-model="selectedNodeId"
            :items="dockerNodes.map((n) => ({ value: n.id, label: `${n.hostname} (${n.tunnel_connected ? 'Online' : 'Offline'})` }))"
            value-key="value"
            label-key="label"
            :search-input="dockerNodes.length > 5"
            size="sm"
            color="neutral"
            variant="outline"
            aria-label="Docker node selector"
            data-testid="docker-node-select"
            :ui="pageSelectUi"
          />

          <div class="segmented-control" role="group" aria-label="Docker resource type">
            <button
              type="button"
              class="segmented-btn"
              :class="{ 'is-active': subMode === 'volumes' }"
              data-testid="res-toggle-volumes"
              @click="setSubMode('volumes')"
            >
              Volumes ({{ volumes.length }})
            </button>
            <button
              type="button"
              class="segmented-btn"
              :class="{ 'is-active': subMode === 'networks' }"
              data-testid="res-toggle-networks"
              @click="setSubMode('networks')"
            >
              Networks ({{ networks.length }})
            </button>
          </div>
        </template>

        <template #actions>
          <button
            v-if="isAdmin && subMode === 'volumes'"
            type="button"
            class="btn btn-danger btn-sm"
            data-testid="volumes-prune-btn"
            :disabled="loading || !selectedNodeId"
            @click="openConfirmAction({ kind: 'prune_volumes' })"
          >
            Prune Volumes
          </button>
          <button
            v-if="isAdmin && subMode === 'networks'"
            type="button"
            class="btn btn-danger btn-sm"
            data-testid="networks-prune-btn"
            :disabled="loading || !selectedNodeId"
            @click="openConfirmAction({ kind: 'prune_networks' })"
          >
            Prune Networks
          </button>
        </template>
      </FilterToolbar>

      <div
        v-if="subMode === 'volumes' && volumesTruncated"
        class="truncation-notice"
        role="status"
        data-testid="volumes-truncated-notice"
      >
        <BaseIcon name="info" :size="14" />
        <span>
          Showing {{ volumes.length }} of {{ volumesTotalCount ?? volumes.length }} Docker volumes on this node.
        </span>
      </div>

      <div
        v-else-if="subMode === 'networks' && networksTruncated"
        class="truncation-notice"
        role="status"
        data-testid="networks-truncated-notice"
      >
        <BaseIcon name="info" :size="14" />
        <span>
          Showing {{ networks.length }} of {{ networksTotalCount ?? networks.length }} Docker networks on this node.
        </span>
      </div>

      <OperationalTable
        v-if="subMode === 'volumes'"
        :columns="volumeColumns"
        :rows="(filteredVolumes as unknown as Record<string, unknown>[])"
        row-key="name"
        :loading="loading"
        :error="loadError"
        empty-title="No Docker volumes on node"
        empty-description="Create a local volume or deploy a stack."
        @retry="loadResources"
      >
        <template #empty>
          <EmptyState
            icon="hard-drive"
            title="No Docker volumes on node"
            description="Create a local volume or deploy a stack."
          >
            <template v-if="isOperatorOrHigher" #actions>
              <button type="button" class="btn btn-secondary btn-sm" @click="openCreateModal">Create Volume</button>
            </template>
          </EmptyState>
        </template>

        <template #cell-name="{ row }">
          <span class="font-semibold font-mono">{{ asVolume(row).name }}</span>
        </template>
        <template #cell-mountpoint="{ row }">
          <span class="truncate path-col" :title="asVolume(row).mountpoint">{{ asVolume(row).mountpoint }}</span>
        </template>
        <template #cell-created_at="{ row }">
          {{ formatRelativeTime(asVolume(row).created_at) }}
        </template>
        <template #cell-actions="{ row }">
          <div class="row-actions">
            <button
              type="button"
              class="btn btn-secondary btn-xs"
              :data-testid="`volume-usage-${asVolume(row).name}`"
              @click="inspectingVolumeName = asVolume(row).name"
            >
              Usage
            </button>
            <button
              v-if="isAdmin"
              type="button"
              class="btn btn-danger btn-xs"
              :data-testid="`volume-delete-${asVolume(row).name}`"
              @click="openConfirmAction({ kind: 'delete_volume', name: asVolume(row).name })"
            >
              Delete
            </button>
          </div>
        </template>

        <template #mobile-card="{ row }">
          <div class="m-head">
            <span class="font-semibold font-mono truncate">{{ asVolume(row).name }}</span>
            <span class="badge badge-neutral font-mono">{{ asVolume(row).driver }}</span>
          </div>
          <div class="helper-copy font-mono truncate">{{ asVolume(row).mountpoint }}</div>
          <div class="row-actions mobile-actions">
            <button
              type="button"
              class="btn btn-secondary btn-xs"
              @click="inspectingVolumeName = asVolume(row).name"
            >
              Usage
            </button>
            <button
              v-if="isAdmin"
              type="button"
              class="btn btn-danger btn-xs"
              @click="openConfirmAction({ kind: 'delete_volume', name: asVolume(row).name })"
            >
              Delete
            </button>
          </div>
        </template>
      </OperationalTable>

      <OperationalTable
        v-else
        :columns="networkColumns"
        :rows="(filteredNetworks as unknown as Record<string, unknown>[])"
        :loading="loading"
        :error="loadError"
        empty-title="No Docker networks found"
        empty-description="Create a bridge or overlay Docker network."
        @retry="loadResources"
      >
        <template #empty>
          <EmptyState
            icon="network"
            title="No Docker networks found"
            description="Create a bridge or overlay Docker network."
          >
            <template v-if="isOperatorOrHigher" #actions>
              <button type="button" class="btn btn-secondary btn-sm" @click="openCreateModal">Create Network</button>
            </template>
          </EmptyState>
        </template>

        <template #cell-name="{ row }">
          <div class="net-name-cell">
            <span class="font-semibold font-mono">{{ asNetwork(row).name }}</span>
            <span v-if="isReservedNetworkName(asNetwork(row).name)" class="badge badge-neutral">
              Built-in
            </span>
          </div>
        </template>
        <template #cell-id="{ row }">
          <span :title="asNetwork(row).id">{{ truncateDigest(asNetwork(row).id, 12) }}</span>
        </template>
        <template #cell-flags="{ row }">
          <div class="flag-pills">
            <span v-if="asNetwork(row).internal" class="badge badge-neutral">Internal</span>
            <span v-if="asNetwork(row).attachable" class="badge badge-docker">Attachable</span>
            <span v-if="!asNetwork(row).internal && !asNetwork(row).attachable" class="helper-copy">Standard</span>
          </div>
        </template>
        <template #cell-actions="{ row }">
          <div class="row-actions">
            <button
              type="button"
              class="btn btn-secondary btn-xs"
              :data-testid="`network-detail-${asNetwork(row).name}`"
              @click="inspectingNetwork = { id: asNetwork(row).id, name: asNetwork(row).name }"
            >
              Detail
            </button>
            <button
              v-if="isOperatorOrHigher"
              type="button"
              class="btn btn-danger btn-xs"
              :data-testid="`network-delete-${asNetwork(row).name}`"
              :disabled="isReservedNetworkName(asNetwork(row).name)"
              :title="
                isReservedNetworkName(asNetwork(row).name)
                  ? 'Built-in Docker networks (bridge/host/none) cannot be deleted'
                  : 'Delete network'
              "
              @click="openConfirmAction({ kind: 'delete_network', id: asNetwork(row).id, name: asNetwork(row).name })"
            >
              Delete
            </button>
          </div>
        </template>

        <template #mobile-card="{ row }">
          <div class="m-head">
            <span class="font-semibold font-mono truncate">{{ asNetwork(row).name }}</span>
            <span class="badge badge-neutral font-mono">{{ asNetwork(row).driver }}</span>
          </div>
          <div class="m-meta font-mono">
            <span>{{ asNetwork(row).containers_count }} containers</span>
            <span v-if="isReservedNetworkName(asNetwork(row).name)">Built-in</span>
          </div>
          <div class="row-actions mobile-actions">
            <button
              type="button"
              class="btn btn-secondary btn-xs"
              @click="inspectingNetwork = { id: asNetwork(row).id, name: asNetwork(row).name }"
            >
              Detail
            </button>
            <button
              v-if="isOperatorOrHigher"
              type="button"
              class="btn btn-danger btn-xs"
              :disabled="isReservedNetworkName(asNetwork(row).name)"
              @click="openConfirmAction({ kind: 'delete_network', id: asNetwork(row).id, name: asNetwork(row).name })"
            >
              Delete
            </button>
          </div>
        </template>
      </OperationalTable>
    </template>

    <DockerVolumeUsageDrawer
      :open="Boolean(inspectingVolumeName)"
      :volume-name="inspectingVolumeName ?? ''"
      :node-id="selectedNodeId"
      :node-label="selectedNodeLabel"
      @close="inspectingVolumeName = null"
    />

    <DockerNetworkDetailDrawer
      :open="Boolean(inspectingNetwork)"
      :network-id-or-name="inspectingNetwork?.id ?? ''"
      :network-name="inspectingNetwork?.name"
      :node-id="selectedNodeId"
      :node-label="selectedNodeLabel"
      @close="inspectingNetwork = null"
    />

    <!-- Create Volume Modal -->
    <Teleport to="body">
      <div v-if="createVolumeOpen" class="modal-backdrop" @click.self="closeCreateModals">
        <section class="modal-dialog res-dialog" role="dialog" aria-modal="true" :aria-labelledby="createTitleId">
          <header class="modal-head">
            <h2 :id="createTitleId" class="modal-title">Create Docker Volume</h2>
            <button type="button" class="btn btn-ghost icon-btn" aria-label="Close modal" :disabled="createSubmitting" @click="closeCreateModals">
              <BaseIcon name="x" :size="16" />
            </button>
          </header>

          <div v-if="createError" class="alert-banner modal-alert" role="alert">
            <BaseIcon name="alert-circle" :size="16" /><span>{{ createError }}</span>
          </div>

          <form class="res-form" data-testid="create-volume-form" @submit.prevent="submitCreateVolume">
            <div class="field-group">
              <label :for="volNameId" class="field-label">Volume Name</label>
              <input :id="volNameId" v-model="volName" data-testid="create-volume-name" type="text" class="input font-mono" placeholder="app_data" required />
              <span v-if="volNameError" class="field-err">{{ volNameError }}</span>
            </div>

            <div class="field-group">
              <span class="field-label">Driver Policy</span>
              <div class="driver-pill-row">
                <span class="badge badge-neutral font-mono">local</span>
                <span class="helper-copy">Local driver only.</span>
              </div>
            </div>

            <div class="field-group">
              <label :for="volLabelsId" class="field-label">Labels (Optional, key=value per line)</label>
              <textarea :id="volLabelsId" v-model="volLabelsRaw" rows="3" class="input yaml-area font-mono" placeholder="env=production" />
              <span v-if="volLabelsParsed.error" class="field-err">{{ volLabelsParsed.error }}</span>
            </div>

            <div class="modal-actions">
              <button type="button" class="btn btn-secondary" :disabled="createSubmitting" @click="closeCreateModals">Cancel</button>
              <button type="submit" class="btn btn-primary" :disabled="createSubmitting || Boolean(volFormError)">
                <span v-if="createSubmitting" class="spinner" aria-hidden="true" />
                <span>Create Volume</span>
              </button>
            </div>
          </form>
        </section>
      </div>
    </Teleport>

    <!-- Create Network Modal -->
    <Teleport to="body">
      <div v-if="createNetOpen" class="modal-backdrop" @click.self="closeCreateModals">
        <section class="modal-dialog res-dialog" role="dialog" aria-modal="true" :aria-labelledby="createTitleId">
          <header class="modal-head">
            <h2 :id="createTitleId" class="modal-title">Create Docker Network</h2>
            <button type="button" class="btn btn-ghost icon-btn" aria-label="Close modal" :disabled="createSubmitting" @click="closeCreateModals">
              <BaseIcon name="x" :size="16" />
            </button>
          </header>

          <div v-if="createError" class="alert-banner modal-alert" role="alert">
            <BaseIcon name="alert-circle" :size="16" /><span>{{ createError }}</span>
          </div>

          <form class="res-form" data-testid="create-network-form" @submit.prevent="submitCreateNetwork">
            <div class="form-grid-2">
              <div class="field-group">
                <label :for="netNameId" class="field-label">Network Name</label>
                <input :id="netNameId" v-model="netName" data-testid="create-network-name" type="text" class="input font-mono" placeholder="backend-net" required />
                <span v-if="netNameError" class="field-err">{{ netNameError }}</span>
              </div>
              <div class="field-group">
                <span class="field-label">Driver</span>
                <USelectMenu
                  :id="netDriverId"
                  v-model="netDriver"
                  :items="[
                    { value: 'bridge', label: 'bridge' },
                    { value: 'overlay', label: 'overlay' },
                  ]"
                  value-key="value"
                  label-key="label"
                  :search-input="false"
                  size="sm"
                  color="neutral"
                  variant="outline"
                  aria-label="Network driver"
                  :ui="modalSelectUi"
                />
              </div>
            </div>

            <div class="check-group">
              <label class="check-row">
                <input v-model="netInternal" type="checkbox" class="ui-switch" />
                <span>Internal (restrict external gateway routing)</span>
              </label>
              <label class="check-row">
                <input v-model="netAttachable" type="checkbox" class="ui-switch" />
                <span>Attachable (allow standalone containers on overlay)</span>
              </label>
            </div>

            <div class="field-group">
              <label :for="netLabelsId" class="field-label">Labels (Optional, key=value per line)</label>
              <textarea :id="netLabelsId" v-model="netLabelsRaw" rows="3" class="input yaml-area font-mono" placeholder="tier=backend" />
              <span v-if="netLabelsParsed.error" class="field-err">{{ netLabelsParsed.error }}</span>
            </div>

            <div class="modal-actions">
              <button type="button" class="btn btn-secondary" :disabled="createSubmitting" @click="closeCreateModals">Cancel</button>
              <button type="submit" class="btn btn-primary" :disabled="createSubmitting || Boolean(netFormError)">
                <span v-if="createSubmitting" class="spinner" aria-hidden="true" />
                <span>Create Network</span>
              </button>
            </div>
          </form>
        </section>
      </div>
    </Teleport>

    <!-- Destructive Confirm / Step-Up Modal -->
    <Teleport to="body">
      <div v-if="pendingAction" class="modal-backdrop" @click.self="closeConfirmModal">
        <section class="modal-dialog res-dialog" role="dialog" aria-modal="true" :aria-labelledby="confirmTitleId">
          <header class="modal-head">
            <h2 :id="confirmTitleId" class="modal-title">
              {{
                pendingAction.kind === 'delete_volume'
                  ? `Delete Volume · ${pendingAction.name}`
                  : pendingAction.kind === 'prune_volumes'
                    ? 'Prune Unused Volumes'
                    : pendingAction.kind === 'delete_network'
                      ? `Delete Network · ${pendingAction.name}`
                      : 'Prune Unused Networks'
              }}
            </h2>
            <button type="button" class="btn btn-ghost icon-btn" aria-label="Close modal" :disabled="actionSubmitting" @click="closeConfirmModal">
              <BaseIcon name="x" :size="16" />
            </button>
          </header>

          <p class="modal-copy">
            {{
              pendingAction.kind === 'delete_network'
                ? `Remove custom network "${pendingAction.name}" on selected Docker host?`
                : 'This destructive Docker operation requires Admin 30s Step-Up TOTP verification (and optional 4-Eyes X-Approval-Request-Id).'
            }}
          </p>

          <div v-if="actionError" class="alert-banner modal-alert" role="alert">
            <BaseIcon name="alert-circle" :size="16" /><span>{{ actionError }}</span>
          </div>

          <form class="res-form" data-testid="resource-confirm-form" @submit.prevent="submitConfirmAction">
            <label v-if="pendingAction.kind === 'delete_volume'" :for="forceCheckId" class="check-row">
              <input :id="forceCheckId" v-model="forceRemove" type="checkbox" class="ui-switch" :disabled="actionSubmitting" />
              <span>Force removal</span>
            </label>

            <FourEyesApprovalBar
              v-if="requiresStepUpForAction && confirmHelper"
              v-model="approvalRequestId"
              :action-kind="confirmHelper.action_kind"
              :target-id="confirmHelper.target_id"
              :target-label="pendingAction.kind === RESOURCE_ACTION.DELETE_VOLUME ? pendingAction.name : confirmHelper.target_id"
              :payload="confirmApprovalPayload"
              :mandatory="requireFourEyes"
              input-test-id="resource-approval-id-input"
              :disabled="actionSubmitting"
            />

            <div class="modal-actions">
              <button type="button" class="btn btn-secondary" :disabled="actionSubmitting" @click="closeConfirmModal">Cancel</button>
              <button
                type="submit"
                class="btn btn-danger"
                data-testid="resource-confirm-submit-btn"
                :disabled="actionSubmitting || Boolean(confirmApprovalError)"
              >
                <span v-if="actionSubmitting" class="spinner" aria-hidden="true" />
                <span>Confirm</span>
              </button>
            </div>
          </form>
        </section>
      </div>
    </Teleport>
  </div>
</template>

<style scoped>
.tab-stack { display: flex; flex-direction: column; gap: 16px; }
.truncation-notice { display: flex; align-items: center; gap: 8px; padding: 8px 12px; border-radius: var(--rounded-md); background-color: var(--bg-tonal-subtle); border: 1px solid var(--color-border-subtle); color: var(--text-secondary); font-size: var(--text-caption); }
.path-col { display: inline-block; max-width: 280px; vertical-align: middle; }
.net-name-cell { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.flag-pills { display: inline-flex; align-items: center; gap: 4px; flex-wrap: wrap; }
.m-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.m-meta { display: flex; flex-wrap: wrap; gap: 8px 12px; font-size: var(--text-caption); color: var(--text-secondary); }
.row-actions { display: inline-flex; align-items: center; justify-content: flex-end; gap: 8px; flex-wrap: wrap; }
.mobile-actions { justify-content: flex-start; }
.res-dialog { width: min(500px, 95vw); }
.modal-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; }
.modal-copy { margin-top: 8px; font-size: var(--text-body-sm); color: var(--text-secondary); }
.modal-alert { margin-top: 12px; }
.res-form { margin-top: 16px; display: flex; flex-direction: column; gap: 12px; }
.form-grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
.driver-pill-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.check-group { display: flex; flex-direction: column; gap: 8px; }
.check-row { display: inline-flex; min-height: 24px; align-items: center; gap: 8px; font-size: var(--text-caption); cursor: pointer; }
.yaml-area { height: auto; padding: 8px 12px; font-size: 12px; resize: vertical; }
.field-err { font-size: var(--text-caption); color: var(--color-status-offline); }
.helper-copy { font-size: 11px; color: var(--text-muted); word-break: break-all; }
.modal-actions { display: flex; justify-content: flex-end; gap: 8px; flex-wrap: wrap; }
@media (max-width: 767.98px) {
  .form-grid-2 { grid-template-columns: minmax(0, 1fr); }
  .check-row { min-height: 44px; }
  .mobile-actions { justify-content: flex-start; }
}
</style>
