<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import { isFourEyesApprovalRequiredError } from '@/api/approvals';
import { CAPABILITY } from '@/api/iam';
import {
  listK8sEvents,
  WORKLOAD_RUNTIME,
  type K8sExplorerItemDto,
  type WorkloadSummary,
} from '@/api/workloads';
import {
  K8S_OPS_EXPLORER_KIND,
  K8S_OPS_EXPLORER_KINDS_LIST,
  isElevatedK8sSecret,
  isExtendedInspectableK8sKind,
  isHelmReleaseSecret,
  isK8sOpsClusterScoped,
  isK8sOpsRolloutKind,
  isKubeSystemNamespace,
  isPrivilegedK8sResource,
  listK8sOpsExplorerResources,
  normalizeK8sOpsKind,
  parseSecretTypeFromSummary,
  toK8sMultiPodLogKind,
  triggerK8sCronJob,
  type K8sMultiPodLogKind,
  type K8sOpsExplorerKind,
} from '@/api/k8sOps';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import K8sConfigMapEditorDrawer from '@/components/workloads/K8sConfigMapEditorDrawer.vue';
import K8sCreateSecretDrawer from '@/components/workloads/K8sCreateSecretDrawer.vue';
import K8sExplorerGuardModal from '@/components/workloads/K8sExplorerGuardModal.vue';
import K8sExtendedResourceInspectorDrawer from '@/components/workloads/K8sExtendedResourceInspectorDrawer.vue';
import K8sLiveYamlDrawer from '@/components/workloads/K8sLiveYamlDrawer.vue';
import K8sNodeDrainModal from '@/components/workloads/K8sNodeDrainModal.vue';
import K8sRolloutDrawer from '@/components/workloads/K8sRolloutDrawer.vue';
import K8sSecretInspectorDrawer from '@/components/workloads/K8sSecretInspectorDrawer.vue';
import {
  formatRelativeTime,
  isAbortError,
  splitRedactedSegments,
  workloadKindLabel,
} from '@/utils/format';

const EVENT_SEVERITY = { WARNING: 'warning' } as const;
const FILTER_STATUS = { HEALTHY: 'healthy', DEGRADED: 'degraded' } as const;
const INSPECTABLE_K8S_KINDS: ReadonlySet<K8sOpsExplorerKind> = new Set([
  K8S_OPS_EXPLORER_KIND.POD,
  K8S_OPS_EXPLORER_KIND.DEPLOYMENT,
  K8S_OPS_EXPLORER_KIND.STATEFULSET,
  K8S_OPS_EXPLORER_KIND.DAEMONSET,
  K8S_OPS_EXPLORER_KIND.JOB,
  K8S_OPS_EXPLORER_KIND.SERVICE,
  K8S_OPS_EXPLORER_KIND.INGRESS,
  K8S_OPS_EXPLORER_KIND.PVC,
  K8S_OPS_EXPLORER_KIND.CONFIGMAP,
]);
const MENU_UI = {
  content: 'z-[60] min-w-[160px] bg-[var(--bg-elevated)] border border-[var(--color-border-strong)] shadow-[var(--shadow-elevated)]',
};

const props = withDefaults(
  defineProps<{
    clusterId?: string;
    namespace?: string;
    search?: string;
    statusFilter?: 'all' | 'healthy' | 'degraded';
    fallbackItems?: WorkloadSummary[];
    isAdmin: boolean;
    isOperatorOrHigher: boolean;
    requireFourEyes: boolean;
    workspaceId?: string;
  }>(),
  {
    clusterId: 'all',
    namespace: 'all',
    search: '',
    statusFilter: 'all',
    fallbackItems: () => [],
    workspaceId: '',
  },
);

const emit = defineEmits<{
  inspect: [workload: WorkloadSummary];
  'open-exec': [workload: WorkloadSummary, container?: string];
  'open-logs': [workload: WorkloadSummary, container?: string];
  'open-multipod-logs': [payload: { kind: K8sMultiPodLogKind; namespace: string; name: string; clusterId?: string }];
  notice: [message: string];
  error: [message: string];
  'count-change': [count: number];
}>();

const auth = useAuthStore();
const selectedKind = ref<K8sOpsExplorerKind>(K8S_OPS_EXPLORER_KIND.POD);
const items = ref<K8sExplorerItemDto[]>([]);
const resolvedClusterId = ref<string>('');
const loading = ref(false);
const loadError = ref<string | null>(null);
const selectedContainers = ref<Record<string, string>>({});
const deleteTarget = ref<K8sExplorerItemDto | null>(null);
const cordonTarget = ref<K8sExplorerItemDto | null>(null);
const yamlTarget = ref<K8sExplorerItemDto | null>(null);
const secretTarget = ref<K8sExplorerItemDto | null>(null);
const createSecretOpen = ref(false);
const extendedInspectTarget = ref<K8sExplorerItemDto | null>(null);
const configMapTarget = ref<K8sExplorerItemDto | null>(null);
const rolloutTarget = ref<K8sExplorerItemDto | null>(null);
const drainTarget = ref<K8sExplorerItemDto | null>(null);
const cronTriggerTarget = ref<K8sExplorerItemDto | null>(null);
const triggeringCronKey = ref<string | null>(null);

const canManageSecrets = computed(() => auth.can(CAPABILITY.K8S_SECRETS_MANAGE));
const canReadK8s = computed(() => auth.can(CAPABILITY.K8S_READ));

let activeController: AbortController | null = null;
let loadEpoch = 0;

const isEventKind = computed(() => selectedKind.value === K8S_OPS_EXPLORER_KIND.EVENT);
const isNodeKind = computed(() => selectedKind.value === K8S_OPS_EXPLORER_KIND.NODE);
const isPodKind = computed(() => selectedKind.value === K8S_OPS_EXPLORER_KIND.POD);
const isSecretKind = computed(() => selectedKind.value === K8S_OPS_EXPLORER_KIND.SECRET);
const isConfigMapKind = computed(() => selectedKind.value === K8S_OPS_EXPLORER_KIND.CONFIGMAP);
const isCronJobKind = computed(() => selectedKind.value === K8S_OPS_EXPLORER_KIND.CRONJOB);
const isRolloutKind = computed(() => isK8sOpsRolloutKind(selectedKind.value));

const isHealthyStatus = (st: string): boolean =>
  ['ready', 'running', 'available', 'active', 'clusterip', 'succeeded', 'bound', 'normal'].includes(
    st.trim().toLowerCase(),
  );

function itemKey(item: K8sExplorerItemDto): string {
  return `${item.kind}:${item.namespace ?? '_'}:${item.name}`;
}

function chosenContainer(item: K8sExplorerItemDto): string | undefined {
  if (!item.containers || item.containers.length === 0) return undefined;
  return selectedContainers.value[itemKey(item)] || item.containers[0];
}

function setChosenContainer(item: K8sExplorerItemDto, value: string): void {
  selectedContainers.value = { ...selectedContainers.value, [itemKey(item)]: value };
}

function toWorkloadSummary(item: K8sExplorerItemDto): WorkloadSummary {
  const normKind = normalizeK8sOpsKind(item.kind);
  const ns = item.namespace || 'default';
  const id =
    normKind === K8S_OPS_EXPLORER_KIND.POD
      ? `pod:${ns}:${item.name}`
      : `${normKind}:${item.namespace ?? '_'}:${item.name}`;
  const concreteClusterId =
    item.cluster_id || resolvedClusterId.value || (props.clusterId && props.clusterId !== 'all' ? props.clusterId : null);
  return {
    id,
    runtime: WORKLOAD_RUNTIME.K8S,
    kind: normKind,
    name: item.name,
    namespace: item.namespace,
    cluster_id: concreteClusterId,
    node_id: null,
    node_name: item.node_name,
    image: item.summary || null,
    status: item.status,
    replicas_desired: null,
    replicas_ready: null,
    created_at: item.created_at,
  };
}

function canInspectItem(item: K8sExplorerItemDto): boolean {
  return INSPECTABLE_K8S_KINDS.has(normalizeK8sOpsKind(item.kind));
}

function handleInspectItem(item: K8sExplorerItemDto): void {
  if (isExtendedInspectableK8sKind(item.kind)) {
    extendedInspectTarget.value = item;
    return;
  }
  emit('inspect', toWorkloadSummary(item));
}

function canStreamMultiPodLogs(item: K8sExplorerItemDto): boolean {
  return canReadK8s.value && toK8sMultiPodLogKind(item.kind) !== null;
}

function openMultiPodLogsForItem(item: K8sExplorerItemDto): void {
  const kind = toK8sMultiPodLogKind(item.kind);
  if (!kind) return;
  emit('open-multipod-logs', {
    kind,
    namespace: item.namespace || 'default',
    name: item.name,
    clusterId: item.cluster_id || resolvedClusterId.value || (props.clusterId !== 'all' ? props.clusterId : undefined),
  });
}

function mapFallbackItems(kind: K8sOpsExplorerKind): K8sExplorerItemDto[] {
  const fallbackCid = props.clusterId && props.clusterId !== 'all' ? props.clusterId : '';
  return props.fallbackItems
    .filter((w) => normalizeK8sOpsKind(w.kind) === kind)
    .map((w) => ({
      cluster_id: fallbackCid,
      kind: normalizeK8sOpsKind(w.kind),
      namespace: w.namespace,
      name: w.name,
      status: w.status,
      summary: w.image ?? '',
      created_at: w.created_at,
      unschedulable: null,
      containers: [],
      node_name: w.node_name,
      reason: null,
      message: null,
      event_type: null,
      count: null,
      involved_object: null,
    }));
}

const visibleItems = computed(() => {
  const q = props.search.trim().toLowerCase();
  return items.value.filter((item) => {
    if (props.statusFilter === FILTER_STATUS.HEALTHY && !isHealthyStatus(item.status)) return false;
    if (props.statusFilter === FILTER_STATUS.DEGRADED && isHealthyStatus(item.status)) return false;
    if (!q) return true;
    return (
      item.name.toLowerCase().includes(q) ||
      (item.namespace ?? '').toLowerCase().includes(q) ||
      item.summary.toLowerCase().includes(q) ||
      (item.node_name ?? '').toLowerCase().includes(q) ||
      (item.reason ?? '').toLowerCase().includes(q) ||
      (item.message ?? '').toLowerCase().includes(q) ||
      (item.involved_object ?? '').toLowerCase().includes(q)
    );
  });
});

function canDeleteItem(item: K8sExplorerItemDto): boolean {
  const norm = normalizeK8sOpsKind(item.kind);
  if (norm === K8S_OPS_EXPLORER_KIND.EVENT) return false;
  if (norm === K8S_OPS_EXPLORER_KIND.SECRET) {
    const secType = parseSecretTypeFromSummary(item.summary);
    if (isHelmReleaseSecret(item.name, secType)) return false;
    if (isElevatedK8sSecret(item.namespace ?? 'default', secType)) return props.isAdmin;
    return props.isOperatorOrHigher;
  }
  if (isPrivilegedK8sResource(norm, item.namespace)) return props.isAdmin;
  return props.isOperatorOrHigher;
}

function canTriggerCronJob(item: K8sExplorerItemDto): boolean {
  return isKubeSystemNamespace(item.namespace) ? props.isAdmin : props.isOperatorOrHigher;
}

async function handleTriggerCronJob(item: K8sExplorerItemDto): Promise<void> {
  const key = itemKey(item);
  if (triggeringCronKey.value !== null || !canTriggerCronJob(item)) return;
  const ns = item.namespace?.trim() || 'default';
  if (isKubeSystemNamespace(ns) && props.requireFourEyes) {
    cronTriggerTarget.value = item;
    return;
  }
  const cid =
    item.cluster_id || resolvedClusterId.value || (props.clusterId && props.clusterId !== 'all' ? props.clusterId : undefined);
  triggeringCronKey.value = key;
  try {
    const res = await triggerK8sCronJob(ns, item.name, { cluster_id: cid });
    emit('notice', `Triggered CronJob "${ns}/${item.name}" → created Job "${res.data.job_name}".`);
    void refresh();
  } catch (err) {
    if (isKubeSystemNamespace(ns) && isFourEyesApprovalRequiredError(err)) {
      cronTriggerTarget.value = item;
      return;
    }
    emit('error', err instanceof Error ? err.message : `Failed to trigger CronJob "${item.name}".`);
  } finally {
    triggeringCronKey.value = null;
  }
}

function openSecretFromYaml(item: K8sExplorerItemDto): void {
  yamlTarget.value = null;
  secretTarget.value = item;
}

function podMenuItems(item: K8sExplorerItemDto) {
  const summary = toWorkloadSummary(item);
  const ctr = chosenContainer(item);
  const entries: { label: string; icon: string; onSelect: () => void }[] = [
    {
      label: 'Inspect',
      icon: 'lucide:eye',
      onSelect: () => emit('inspect', summary),
    },
    {
      label: 'Edit YAML',
      icon: 'lucide:file-code',
      onSelect: () => { yamlTarget.value = item; },
    },
  ];
  if (props.isOperatorOrHigher) {
    entries.push({
      label: 'Exec WS',
      icon: 'lucide:terminal',
      onSelect: () => emit('open-exec', summary, ctr),
    });
  }
  entries.push({
    label: 'Logs',
    icon: 'lucide:scroll-text',
    onSelect: () => emit('open-logs', summary, ctr),
  });
  return [entries];
}

async function refresh(): Promise<void> {
  loadEpoch += 1;
  const myEpoch = loadEpoch;
  activeController?.abort();
  const ctrl = new AbortController();
  activeController = ctrl;
  loading.value = true;
  loadError.value = null;

  try {
    const reqCluster = props.clusterId && props.clusterId !== 'all' ? props.clusterId : undefined;
    const reqNs =
      !isK8sOpsClusterScoped(selectedKind.value) && props.namespace && props.namespace !== 'all'
        ? props.namespace
        : undefined;

    if (selectedKind.value === K8S_OPS_EXPLORER_KIND.EVENT) {
      const res = await listK8sEvents({ cluster_id: reqCluster, namespace: reqNs, limit: 200 }, ctrl.signal);
      if (myEpoch !== loadEpoch || ctrl.signal.aborted) return;
      resolvedClusterId.value = res.data?.cluster_id ?? '';
      items.value = Array.isArray(res.data?.items) ? res.data.items : [];
    } else {
      const res = await listK8sOpsExplorerResources(
        { cluster_id: reqCluster, namespace: reqNs, kind: selectedKind.value, limit: 200 },
        ctrl.signal,
      );
      if (myEpoch !== loadEpoch || ctrl.signal.aborted) return;
      if (res.data && 'cluster_id' in res.data && Array.isArray(res.data.items)) {
        resolvedClusterId.value = res.data.cluster_id ?? '';
        items.value = res.data.items;
      } else {
        items.value = mapFallbackItems(selectedKind.value);
      }
    }
    emit('count-change', items.value.length);
  } catch (err) {
    if (isAbortError(err) || myEpoch !== loadEpoch) return;
    loadError.value = err instanceof Error ? err.message : 'Failed to load Kubernetes resources.';
  } finally {
    if (myEpoch === loadEpoch) {
      loading.value = false;
    }
  }
}

function selectKind(kind: K8sOpsExplorerKind): void {
  if (selectedKind.value === kind) return;
  selectedKind.value = kind;
  void refresh();
}

function handleGuardCompleted(message: string): void {
  emit('notice', message);
  void refresh();
}

watch(
  [() => props.clusterId, () => props.namespace, () => props.workspaceId],
  () => {
    deleteTarget.value = null;
    cordonTarget.value = null;
    yamlTarget.value = null;
    secretTarget.value = null;
    createSecretOpen.value = false;
    extendedInspectTarget.value = null;
    rolloutTarget.value = null;
    drainTarget.value = null;
    cronTriggerTarget.value = null;
    void refresh();
  },
  { immediate: true },
);

watch(
  () => props.fallbackItems,
  () => {
    if (!loading.value && items.value.length === 0 && props.fallbackItems.length > 0 && !isEventKind.value) {
      items.value = mapFallbackItems(selectedKind.value);
    }
  },
);

onUnmounted(() => {
  loadEpoch += 1;
  activeController?.abort();
  activeController = null;
});

defineExpose({ refresh });
</script>

<template>
  <section class="k8s-explorer-panel" data-testid="k8s-resource-explorer-panel">
    <div class="explorer-head">
      <div class="kind-pill-bar" role="group" aria-label="Kubernetes Resource Kinds">
        <button
          v-for="entry in K8S_OPS_EXPLORER_KINDS_LIST"
          :key="entry.kind"
          type="button"
          class="kind-pill"
          :class="{ 'is-active': selectedKind === entry.kind }"
          :aria-pressed="selectedKind === entry.kind"
          :data-testid="`k8s-kind-pill-${entry.kind}`"
          @click="selectKind(entry.kind)"
        >
          {{ entry.label }}
        </button>
      </div>
      <div class="explorer-head-actions">
        <button
          v-if="isSecretKind && canManageSecrets"
          type="button"
          class="btn btn-primary btn-sm"
          data-testid="k8s-create-secret-btn"
          @click="createSecretOpen = true"
        >
          <BaseIcon name="plus" :size="14" />
          <span>Create Secret</span>
        </button>
        <span class="badge badge-neutral font-mono">{{ visibleItems.length }} items</span>
        <button
          type="button"
          class="btn btn-secondary btn-sm"
          data-testid="k8s-explorer-refresh-btn"
          :disabled="loading"
          @click="refresh"
        >
          <span v-if="loading" class="spinner" aria-hidden="true" />
          <BaseIcon v-else name="refresh" :size="14" />
          <span>Refresh</span>
        </button>
      </div>
    </div>

    <div v-if="loadError" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="15" />
      <span class="flex-1">{{ loadError }}</span>
      <button type="button" class="btn btn-secondary btn-xs" @click="refresh">Retry</button>
    </div>

    <div v-if="loading && visibleItems.length === 0" class="explorer-skeleton" aria-busy="true">
      <USkeleton class="h-12 w-full" />
      <USkeleton class="h-12 w-full" />
      <USkeleton class="h-12 w-full" />
    </div>

    <EmptyState
      v-else-if="visibleItems.length === 0"
      compact
      icon="network"
      :title="`No ${workloadKindLabel(selectedKind)} resources found`"
      description="Switch resource kind, adjust namespace or search filters, or sync the cluster."
    />

    <!-- Dedicated Kubernetes Events Stream Table -->
    <div v-else-if="isEventKind" class="table-scroll-wrapper" data-testid="k8s-events-table">
      <table class="operational-table">
        <thead>
          <tr>
            <th scope="col">Severity</th>
            <th scope="col">Involved Object</th>
            <th scope="col">Reason &amp; Message</th>
            <th scope="col" class="text-right">Count</th>
            <th scope="col" class="text-right">Age</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="ev in visibleItems" :key="itemKey(ev)">
            <td>
              <span
                class="badge"
                :class="(ev.event_type ?? ev.status).toLowerCase() === EVENT_SEVERITY.WARNING ? 'badge-amber' : 'badge-neutral'"
              >
                {{ ev.event_type || ev.status }}
              </span>
            </td>
            <td>
              <div class="res-cell">
                <span class="font-mono font-semibold">{{ ev.involved_object || ev.name }}</span>
                <span v-if="ev.namespace" class="sub-copy font-mono">{{ ev.namespace }}</span>
              </div>
            </td>
            <td class="event-msg-col">
              <span v-if="ev.reason" class="font-semibold">{{ ev.reason }}: </span>
              <span class="font-mono text-xs">
                <template v-for="(seg, idx) in splitRedactedSegments(ev.message || ev.summary || '--')" :key="idx">
                  <span v-if="seg.redacted" class="redacted-chip" data-testid="redacted-chip">[REDACTED]</span>
                  <template v-else>{{ seg.text }}</template>
                </template>
              </span>
            </td>
            <td class="text-right font-mono">
              <span class="badge badge-neutral">x{{ ev.count ?? 1 }}</span>
            </td>
            <td class="text-right font-mono">{{ formatRelativeTime(ev.created_at) }}</td>
          </tr>
        </tbody>
      </table>
    </div>

    <!-- General 12-Kind Kubernetes Resource Table -->
    <div v-else class="table-scroll-wrapper" data-testid="k8s-resources-table">
      <table class="operational-table">
        <thead>
          <tr>
            <th scope="col">Resource</th>
            <th scope="col">Status</th>
            <th scope="col">Summary / Node</th>
            <th scope="col">Age</th>
            <th scope="col" class="text-right">Actions</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="item in visibleItems" :key="itemKey(item)">
            <td>
              <div class="res-cell">
                <div class="res-title-row">
                  <span class="font-semibold">{{ item.name }}</span>
                  <CopyButton :value="item.name" size="xs" aria-label="Copy resource name" />
                </div>
                <span v-if="item.namespace" class="sub-copy font-mono">{{ item.namespace }}</span>
              </div>
            </td>
            <td>
              <div class="status-cell">
                <StatusDot :status="item.status" />
                <span v-if="isNodeKind && item.unschedulable" class="badge badge-amber">Cordoned</span>
              </div>
            </td>
            <td class="font-mono text-xs">
              <div class="res-cell">
                <span>{{ item.summary || '--' }}</span>
                <span v-if="item.node_name && !isNodeKind" class="sub-copy">Node: {{ item.node_name }}</span>
              </div>
            </td>
            <td class="font-mono text-xs">{{ formatRelativeTime(item.created_at) }}</td>
            <td>
              <div class="row-actions">
                <template v-if="isPodKind">
                  <select
                    v-if="item.containers.length > 1"
                    :value="chosenContainer(item)"
                    class="input input-xs ctr-select font-mono"
                    :aria-label="`Container for pod ${item.name}`"
                    :data-testid="`k8s-pod-container-select-${item.namespace ?? 'default'}-${item.name}`"
                    @change="setChosenContainer(item, ($event.target as HTMLSelectElement).value)"
                  >
                    <option v-for="c in item.containers" :key="c" :value="c">{{ c }}</option>
                  </select>
                  <button
                    type="button"
                    class="btn btn-ghost btn-xs"
                    :data-testid="`k8s-pod-logs-btn-${item.namespace ?? 'default'}-${item.name}`"
                    @click="emit('open-logs', toWorkloadSummary(item), chosenContainer(item))"
                  >
                    Logs
                  </button>
                  <button
                    v-if="isOperatorOrHigher"
                    type="button"
                    class="btn btn-secondary btn-xs"
                    :data-testid="`k8s-pod-exec-btn-${item.namespace ?? 'default'}-${item.name}`"
                    @click="emit('open-exec', toWorkloadSummary(item), chosenContainer(item))"
                  >
                    Exec
                  </button>
                  <button
                    type="button"
                    class="btn btn-ghost btn-xs"
                    :data-testid="`k8s-edit-yaml-btn-${item.namespace ?? 'default'}-${item.name}`"
                    @click="yamlTarget = item"
                  >
                    Edit YAML
                  </button>
                  <UDropdownMenu :items="podMenuItems(item)" :content="{ align: 'end', sideOffset: 6 }" :ui="MENU_UI">
                    <button
                      type="button"
                      class="btn btn-secondary btn-xs icon-btn"
                      :aria-label="`Actions for ${item.name}`"
                      :data-testid="`wl-actions-menu-pod:${item.namespace ?? 'default'}:${item.name}`"
                    >
                      <BaseIcon name="lucide:more-vertical" :size="14" />
                    </button>
                  </UDropdownMenu>
                </template>
                <template v-else>
                  <button
                    v-if="isSecretKind"
                    type="button"
                    class="btn btn-primary btn-xs"
                    :data-testid="`k8s-secret-inspect-btn-${item.namespace ?? 'default'}-${item.name}`"
                    @click="secretTarget = item"
                  >
                    Inspect Secret
                  </button>
                  <button
                    v-if="isConfigMapKind"
                    type="button"
                    class="btn btn-primary btn-xs"
                    :data-testid="`k8s-configmap-edit-btn-${item.namespace ?? 'default'}-${item.name}`"
                    @click="configMapTarget = item"
                  >
                    Edit K/V
                  </button>
                  <button
                    v-if="isRolloutKind"
                    type="button"
                    class="btn btn-secondary btn-xs"
                    :data-testid="`k8s-rollout-btn-${item.namespace ?? 'default'}-${item.name}`"
                    @click="rolloutTarget = item"
                  >
                    Scale / Rollout
                  </button>
                  <button
                    v-if="isCronJobKind && canTriggerCronJob(item)"
                    type="button"
                    class="btn btn-primary btn-xs"
                    :data-testid="`k8s-cronjob-trigger-btn-${item.namespace ?? 'default'}-${item.name}`"
                    :disabled="triggeringCronKey !== null"
                    @click="handleTriggerCronJob(item)"
                  >
                    <span v-if="triggeringCronKey === itemKey(item)" class="spinner" aria-hidden="true" />
                    <span>Trigger Now</span>
                  </button>
                  <button
                    v-if="isNodeKind && isAdmin"
                    type="button"
                    class="btn btn-secondary btn-xs"
                    :data-testid="`k8s-node-cordon-btn-${item.name}`"
                    @click="cordonTarget = item"
                  >
                    {{ item.unschedulable ? 'Uncordon' : 'Cordon' }}
                  </button>
                  <button
                    v-if="isNodeKind && isAdmin"
                    type="button"
                    class="btn btn-secondary btn-xs"
                    :data-testid="`k8s-node-drain-btn-${item.name}`"
                    @click="drainTarget = item"
                  >
                    Drain
                  </button>
                  <button
                    v-if="canStreamMultiPodLogs(item)"
                    type="button"
                    class="btn btn-ghost btn-xs"
                    :data-testid="`k8s-multipod-logs-btn-${item.namespace ?? 'default'}-${item.name}`"
                    @click="openMultiPodLogsForItem(item)"
                  >
                    Multi-Pod Logs
                  </button>
                  <button
                    v-if="canInspectItem(item)"
                    type="button"
                    class="btn btn-secondary btn-xs"
                    :data-testid="`${isExtendedInspectableK8sKind(item.kind) ? 'k8s-detail-inspect-btn' : 'k8s-inspect-btn'}-${item.namespace ?? '_'}-${item.name}`"
                    @click="handleInspectItem(item)"
                  >
                    Inspect
                  </button>
                  <button
                    type="button"
                    class="btn btn-ghost btn-xs"
                    :data-testid="`k8s-edit-yaml-btn-${item.namespace ?? '_'}-${item.name}`"
                    @click="yamlTarget = item"
                  >
                    Edit YAML
                  </button>
                </template>

                <button
                  v-if="canDeleteItem(item)"
                  type="button"
                  class="btn btn-danger btn-xs"
                  :data-testid="`k8s-delete-btn-${item.namespace ?? '_'}-${item.name}`"
                  @click="deleteTarget = item"
                >
                  Delete
                </button>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <K8sConfigMapEditorDrawer
      :open="Boolean(configMapTarget)"
      :cluster-id="configMapTarget?.cluster_id || resolvedClusterId || (clusterId !== 'all' ? clusterId : '')"
      :namespace="configMapTarget?.namespace || (namespace !== 'all' ? namespace : 'default')"
      :initial-config-map-name="configMapTarget?.name"
      :can-mutate="isOperatorOrHigher"
      :is-admin="isAdmin"
      :require-four-eyes="requireFourEyes"
      @close="configMapTarget = null"
      @saved="emit('notice', `Updated ConfigMap ${$event.namespace}/${$event.name}.`); refresh()"
    />

    <K8sExplorerGuardModal
      :delete-target="deleteTarget"
      :cordon-target="cordonTarget"
      :cron-trigger-target="cronTriggerTarget"
      :cluster-id="resolvedClusterId || clusterId"
      :require-four-eyes="requireFourEyes"
      @close-delete="deleteTarget = null"
      @close-cordon="cordonTarget = null"
      @close-cron-trigger="cronTriggerTarget = null"
      @completed="handleGuardCompleted"
    />

    <K8sLiveYamlDrawer
      :open="Boolean(yamlTarget)"
      :target="yamlTarget"
      :cluster-id="resolvedClusterId || clusterId"
      :is-admin="isAdmin"
      :is-operator-or-higher="isOperatorOrHigher"
      :require-four-eyes="requireFourEyes"
      @close="yamlTarget = null"
      @applied="handleGuardCompleted"
      @open-secret-inspector="openSecretFromYaml"
    />

    <K8sSecretInspectorDrawer
      :open="Boolean(secretTarget)"
      :target="secretTarget"
      :cluster-id="resolvedClusterId || clusterId"
      :is-admin="isAdmin"
      :is-operator-or-higher="isOperatorOrHigher"
      :require-four-eyes="requireFourEyes"
      @close="secretTarget = null"
      @updated="handleGuardCompleted"
    />

    <K8sRolloutDrawer
      :open="Boolean(rolloutTarget)"
      :target="rolloutTarget"
      :cluster-id="resolvedClusterId || clusterId"
      :is-admin="isAdmin"
      :is-operator-or-higher="isOperatorOrHigher"
      :require-four-eyes="requireFourEyes"
      @close="rolloutTarget = null"
      @mutated="handleGuardCompleted"
    />

    <K8sNodeDrainModal
      :open="Boolean(drainTarget)"
      :node="drainTarget"
      :cluster-id="resolvedClusterId || clusterId"
      :require-four-eyes="requireFourEyes"
      @close="drainTarget = null"
      @drained="handleGuardCompleted"
    />

    <K8sCreateSecretDrawer
      :open="createSecretOpen"
      :cluster-id="resolvedClusterId || (clusterId !== 'all' ? clusterId : '')"
      :default-namespace="namespace !== 'all' ? namespace : 'default'"
      :require-four-eyes="requireFourEyes"
      @close="createSecretOpen = false"
      @created="handleGuardCompleted"
    />

    <K8sExtendedResourceInspectorDrawer
      :open="Boolean(extendedInspectTarget)"
      :cluster-id="resolvedClusterId || (clusterId !== 'all' ? clusterId : '')"
      :target="extendedInspectTarget"
      @close="extendedInspectTarget = null"
      @open-multipod-logs="extendedInspectTarget = null; emit('open-multipod-logs', $event)"
    />
  </section>
</template>

<style scoped>
.k8s-explorer-panel { display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.explorer-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.kind-pill-bar { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; min-width: 0; }
.kind-pill { height: 28px; padding: 0 10px; border-radius: 999px; border: 1px solid var(--color-border-subtle); background-color: var(--surface-1); color: var(--text-secondary); font-size: var(--text-caption); font-weight: 500; cursor: pointer; transition: background-color 0.14s ease, color 0.14s ease, border-color 0.14s ease; }
.kind-pill:hover { color: var(--text-primary); border-color: var(--color-border-strong); }
.kind-pill.is-active { background-color: var(--bg-pill-sky); color: var(--fg-pill-sky); border-color: var(--border-pill-sky); font-weight: 600; }
.explorer-head-actions { display: inline-flex; align-items: center; gap: 8px; }
.explorer-skeleton { display: flex; flex-direction: column; gap: 8px; }
.res-cell { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.res-title-row { display: inline-flex; align-items: center; gap: 6px; }
.status-cell { display: inline-flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.sub-copy { font-size: 11px; color: var(--text-muted); }
.event-msg-col { max-width: 480px; white-space: normal; word-break: break-word; }
.row-actions { display: inline-flex; align-items: center; justify-content: flex-end; gap: 6px; flex-wrap: nowrap; }
.ctr-select { width: 132px; height: 28px; padding: 0 8px; font-size: 12px; }
.redacted-chip { display: inline-block; padding: 0 5px; margin: 0 2px; border-radius: var(--rounded-sm); background-color: var(--bg-pill-amber); color: var(--fg-pill-amber); border: 1px solid var(--border-pill-amber); font-weight: 600; }
</style>
